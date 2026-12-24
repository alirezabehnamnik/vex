//! The filters belong to a dynamic WFP session, so Windows removes them when the guard is dropped or the process ends.

use std::io;
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

use uuid::Uuid;
use vex_core::config::{LAN, TUN_ADDRESSES};
use vex_core::vpn::protocol::VpnError;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL,
    FWP_MATCH_FLAGS_ALL_SET, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_V4_ADDR_AND_MASK,
    FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
    FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_ADDRESS,
    FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER0,
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
    FwpmSubLayerAdd0, FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

use crate::session::StrictMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

/// Conditions of one filter on the same thing are alternatives. On different
/// things, all must hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    App(PathBuf),
    Loopback,
    /// TCP 6, UDP 17, ICMPv6 58.
    Protocol(u8),
    LocalPort(u16),
    RemotePort(u16),
    /// Windows keeps the type where the local port is.
    IcmpType(u16),
    Local(IpAddr, u8),
    Remote(IpAddr, u8),
}

/// What to do with a new outbound connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    pub name: &'static str,
    pub family: Family,
    pub block: bool,
    /// The matching filter with the highest weight decides.
    pub weight: u8,
    pub when: Vec<Condition>,
}

const TRUSTED: u8 = 4;
const LAN_DNS: u8 = 3;
const LOCAL: u8 = 2;
const DEFAULT: u8 = 0;

const DNS_PORT: u16 = 53;
const UDP: u8 = 17;
const ICMP_V6: u8 = 58;

/// `prefix/length`, from our own constants.
fn range(text: &str) -> Option<(IpAddr, u8)> {
    let (ip, length) = text.split_once('/')?;
    Some((ip.parse().ok()?, length.parse().ok()?))
}

pub fn strict_filters(sing_box: &Path) -> Vec<Filter> {
    use Condition::*;
    let mut filters = Vec::new();
    for family in [Family::V4, Family::V6] {
        let ours = |ip: &IpAddr| ip.is_ipv4() == (family == Family::V4);
        let mut add = |name, block, weight, when| {
            filters.push(Filter {
                name,
                family,
                block,
                weight,
                when,
            });
        };
        let lan: Vec<_> = LAN
            .iter()
            .filter_map(|text| range(text))
            .filter(|(ip, _)| ours(ip))
            .map(|(ip, length)| Remote(ip, length))
            .collect();
        let tun: Vec<_> = TUN_ADDRESSES
            .iter()
            .filter_map(|text| range(text))
            .filter(|(ip, _)| ours(ip))
            .map(|(ip, _)| Local(ip, if ip.is_ipv4() { 32 } else { 128 }))
            .collect();

        add("sing-box", false, TRUSTED, vec![App(sing_box.into())]);
        // Above the DNS block: the adapter's IPv6 address looks like a LAN one.
        add("Vex adapter", false, TRUSTED, tun);
        let mut dns = lan.clone();
        dns.push(RemotePort(DNS_PORT));
        add("LAN DNS", true, LAN_DNS, dns);
        add("loopback", false, LOCAL, vec![Loopback]);
        add("LAN", false, LOCAL, lan);
        let (client, server) = match family {
            Family::V4 => (68, 67),
            Family::V6 => (546, 547),
        };
        let dhcp = vec![Protocol(UDP), LocalPort(client), RemotePort(server)];
        add("DHCP", false, LOCAL, dhcp);
        if family == Family::V6 {
            // Finding routers and neighbours.
            let types = [133, 135, 136].map(IcmpType);
            let when = [Protocol(ICMP_V6)].into_iter().chain(types).collect();
            add("neighbours", false, LOCAL, when);
        }
        add("everything else", true, DEFAULT, Vec::new());
    }
    filters
}

/// Windows drops all of it with the session.
const SESSION_FLAGS: u32 = FWPM_SESSION_FLAG_DYNAMIC;

/// A block is final, whatever other programs' filters allow.
fn filter_flags(filter: &Filter) -> u32 {
    if filter.block {
        FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
    } else {
        0
    }
}

/// Real filters. Made only in the `main` of the service.
pub struct WindowsFilters {
    pub sing_box: PathBuf,
}

impl StrictMode for WindowsFilters {
    fn block(&self) -> Result<Box<dyn Send>, VpnError> {
        match apply(&strict_filters(&self.sing_box)) {
            Ok(session) => Ok(Box::new(session)),
            Err(_) => Err(VpnError::Strict),
        }
    }
}

struct Session(HANDLE);

// SAFETY: the handle may be used from any thread.
unsafe impl Send for Session {}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

/// The id Windows gives a program, freed when dropped.
struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn of(program: &Path) -> io::Result<Self> {
        let path: Vec<u16> = program.as_os_str().encode_wide().chain([0]).collect();
        let mut id = ptr::null_mut();
        // SAFETY: `path` ends in a zero and the result pointer is valid.
        check(unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut id) })?;
        Ok(Self(id))
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        // SAFETY: Windows allocated it for us and it is freed once.
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
    }
}

fn check(code: u32) -> io::Result<()> {
    match code {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

fn apply(filters: &[Filter]) -> io::Result<Session> {
    let mut title: Vec<u16> = "Vex strict mode\0".encode_utf16().collect();
    let display = FWPM_DISPLAY_DATA0 {
        name: title.as_mut_ptr(),
        description: ptr::null_mut(),
    };
    let wanted = FWPM_SESSION0 {
        displayData: display,
        flags: SESSION_FLAGS,
        ..Default::default()
    };
    let mut handle = ptr::null_mut();
    check(unsafe {
        FwpmEngineOpen0(
            ptr::null(),
            RPC_C_AUTHN_WINNT,
            ptr::null(),
            &wanted,
            &mut handle,
        )
    })?;
    let session = Session(handle);
    // All at once or not at all.
    // SAFETY: the handle is open.
    check(unsafe { FwpmTransactionBegin0(session.0, 0) })?;
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: GUID::from_u128(Uuid::new_v4().as_u128()),
        displayData: display,
        weight: u16::MAX,
        ..Default::default()
    };
    // SAFETY: the handle is open and `sublayer` is valid.
    check(unsafe { FwpmSubLayerAdd0(session.0, &sublayer, ptr::null_mut()) })?;
    for filter in filters {
        add(&session, sublayer.subLayerKey, display, filter)?;
    }
    check(unsafe { FwpmTransactionCommit0(session.0) })?;
    Ok(session)
}

fn add(
    session: &Session,
    sublayer: GUID,
    display: FWPM_DISPLAY_DATA0,
    filter: &Filter,
) -> io::Result<()> {
    // What the conditions point at. Boxed, so that nothing moves.
    let mut apps = Vec::new();
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut conditions = Vec::new();
    for condition in &filter.when {
        let mut equal = |field, kind, value| {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: field,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: kind,
                    Anonymous: value,
                },
            });
        };
        match condition {
            Condition::App(program) => {
                let id = AppId::of(program)?;
                let value = FWP_CONDITION_VALUE0_0 { byteBlob: id.0 };
                equal(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, value);
                apps.push(id);
            }
            Condition::Loopback => {
                let value = FWP_CONDITION_VALUE0_0 {
                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                };
                equal(FWPM_CONDITION_FLAGS, FWP_UINT32, value);
                if let Some(last) = conditions.last_mut() {
                    last.matchType = FWP_MATCH_FLAGS_ALL_SET;
                }
            }
            Condition::Protocol(number) => {
                let value = FWP_CONDITION_VALUE0_0 { uint8: *number };
                equal(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, value);
            }
            Condition::LocalPort(port) | Condition::IcmpType(port) => {
                let value = FWP_CONDITION_VALUE0_0 { uint16: *port };
                equal(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, value);
            }
            Condition::RemotePort(port) => {
                let value = FWP_CONDITION_VALUE0_0 { uint16: *port };
                equal(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, value);
            }
            Condition::Local(ip, length) | Condition::Remote(ip, length) => {
                let field = match condition {
                    Condition::Local(..) => FWPM_CONDITION_IP_LOCAL_ADDRESS,
                    _ => FWPM_CONDITION_IP_REMOTE_ADDRESS,
                };
                match ip {
                    IpAddr::V4(ip) => {
                        let mask = u32::MAX.checked_shl(32 - u32::from(*length)).unwrap_or(0);
                        let mut range = Box::new(FWP_V4_ADDR_AND_MASK {
                            addr: u32::from(*ip),
                            mask,
                        });
                        let pointer = &raw mut *range;
                        let value = FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: pointer,
                        };
                        equal(field, FWP_V4_ADDR_MASK, value);
                        v4.push(range);
                    }
                    IpAddr::V6(ip) => {
                        let mut range = Box::new(FWP_V6_ADDR_AND_MASK {
                            addr: ip.octets(),
                            prefixLength: *length,
                        });
                        let pointer = &raw mut *range;
                        let value = FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: pointer,
                        };
                        equal(field, FWP_V6_ADDR_MASK, value);
                        v6.push(range);
                    }
                }
            }
        }
    }
    let raw = FWPM_FILTER0 {
        displayData: display,
        flags: filter_flags(filter),
        layerKey: match filter.family {
            Family::V4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Family::V6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        },
        subLayerKey: sublayer,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 {
                uint8: filter.weight,
            },
        },
        numFilterConditions: conditions.len() as u32,
        filterCondition: conditions.as_mut_ptr(),
        action: FWPM_ACTION0 {
            r#type: if filter.block {
                FWP_ACTION_BLOCK
            } else {
                FWP_ACTION_PERMIT
            },
            ..Default::default()
        },
        ..Default::default()
    };
    // SAFETY: the handle is open, and everything the filter points at is alive
    // until the end of this function.
    check(unsafe { FwpmFilterAdd0(session.0, &raw, ptr::null_mut(), ptr::null_mut()) })
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT,
    };

    use super::*;

    const SING_BOX: &str = r"C:\made-up\sing-box.exe";

    #[derive(Clone)]
    struct To {
        app: &'static str,
        local: &'static str,
        remote: &'static str,
        /// Protocol, local port or ICMP type, remote port.
        ports: (u8, u16, u16),
    }

    /// From the network card of a home network, over TCP.
    fn to(remote: &'static str, port: u16) -> To {
        To {
            app: r"C:\made-up\app.exe",
            local: if remote.contains(':') {
                "2001:db8::5"
            } else {
                "192.168.1.5"
            },
            remote,
            ports: (6, 50000, port),
        }
    }

    fn inside(range: (&IpAddr, u8), ip: &str) -> bool {
        let bits = |ip: IpAddr| match ip {
            IpAddr::V4(ip) => (u128::from(u32::from(ip)) << 96, 32),
            IpAddr::V6(ip) => (u128::from(ip), 128),
        };
        let ((net, size), (ip, other)) = (bits(*range.0), bits(ip.parse().unwrap()));
        size == other && (net ^ ip).leading_zeros() >= u32::from(range.1)
    }

    fn matches(filter: &Filter, to: &To) -> bool {
        let field = |c: &Condition| match c {
            Condition::App(_) => 0,
            Condition::Loopback => 1,
            Condition::Protocol(_) => 2,
            Condition::LocalPort(_) | Condition::IcmpType(_) => 3,
            Condition::RemotePort(_) => 4,
            Condition::Local(..) => 5,
            Condition::Remote(..) => 6,
        };
        let holds = |c: &Condition| match c {
            Condition::App(path) => path == Path::new(to.app),
            Condition::Loopback => to.remote.parse::<IpAddr>().unwrap().is_loopback(),
            Condition::Protocol(p) => *p == to.ports.0,
            Condition::LocalPort(p) | Condition::IcmpType(p) => *p == to.ports.1,
            Condition::RemotePort(p) => *p == to.ports.2,
            Condition::Local(ip, length) => inside((ip, *length), to.local),
            Condition::Remote(ip, length) => inside((ip, *length), to.remote),
        };
        let v4 = to.remote.parse::<IpAddr>().unwrap().is_ipv4();
        v4 == (filter.family == Family::V4)
            && (0..7).all(|f| {
                let mut same = filter.when.iter().filter(|c| field(c) == f).peekable();
                same.peek().is_none() || same.any(holds)
            })
    }

    /// As Windows decides: the matching filter with the highest weight.
    fn allowed(to: &To) -> bool {
        let filters = strict_filters(Path::new(SING_BOX));
        let best = filters
            .iter()
            .filter(|f| matches(f, to))
            .max_by_key(|f| f.weight);
        !best.unwrap().block
    }

    #[test]
    fn allows_loopback_lan_dhcp_tun_and_sing_box() {
        for (remote, port) in [
            ("127.0.0.1", 2080),
            ("127.0.0.1", 53),
            ("::1", 80),
            ("10.1.2.3", 445),
            ("172.31.0.1", 80),
            ("192.168.1.1", 443),
            ("169.254.1.1", 80),
            ("239.255.255.250", 1900),
            ("fd12::1", 445),
            ("fe80::1", 80),
            ("ff02::fb", 5353),
        ] {
            assert!(allowed(&to(remote, port)), "{remote}");
        }
        let dhcp = |remote, client, server| To {
            ports: (17, client, server),
            ..to(remote, 0)
        };
        assert!(allowed(&dhcp("255.255.255.255", 68, 67)));
        assert!(allowed(&dhcp("203.0.113.1", 68, 67)));
        assert!(allowed(&dhcp("2001:db8::1", 546, 547)));
        assert!(!allowed(&dhcp("203.0.113.1", 5000, 67)));
        for kind in [133, 135, 136] {
            let ask = To {
                ports: (58, kind, 0),
                ..to("2001:db8::1", 0)
            };
            assert!(allowed(&ask), "{kind}");
        }

        for (local, remote) in [
            ("198.18.0.1", "203.0.113.1"),
            ("fdfe:dcba:9876::1", "2001:db8::1"),
            // Its own DNS servers.
            ("198.18.0.1", "198.18.0.2"),
            ("fdfe:dcba:9876::1", "fdfe:dcba:9876::2"),
        ] {
            for port in [53, 443] {
                let tunnel = To {
                    local,
                    ..to(remote, port)
                };
                assert!(allowed(&tunnel), "{local} {remote} {port}");
            }
        }
        for remote in ["203.0.113.1", "2001:db8::1", "192.168.1.1"] {
            for port in [53, 443] {
                let engine = To {
                    app: SING_BOX,
                    ..to(remote, port)
                };
                assert!(allowed(&engine), "{remote}");
            }
        }
    }

    #[test]
    fn blocks_lan_dns_above_lan_allow() {
        for remote in ["192.168.1.1", "10.0.0.1", "fd12::1", "fe80::1"] {
            for protocol in [6, 17] {
                let ask = To {
                    ports: (protocol, 50000, 53),
                    ..to(remote, 53)
                };
                assert!(!allowed(&ask), "{remote}");
            }
        }
    }

    #[test]
    fn default_is_block_for_v4_and_v6() {
        for remote in [
            "203.0.113.1",
            "2001:db8::1",
            "172.32.0.1",
            "198.18.0.2",
            "1.1.1.1",
        ] {
            for port in [53, 80, 443] {
                assert!(!allowed(&to(remote, port)), "{remote}");
            }
        }
        // Another program of that name.
        let other = To {
            app: r"C:\other\sing-box.exe",
            ..to("203.0.113.1", 443)
        };
        assert!(!allowed(&other));
        let filters = strict_filters(Path::new(SING_BOX));
        for family in [Family::V4, Family::V6] {
            let last = filters
                .iter()
                .filter(|f| f.family == family)
                .min_by_key(|f| f.weight)
                .unwrap();
            assert!(last.block && last.when.is_empty());
        }
        // No other filter is for everything because its conditions got lost.
        assert_eq!(filters.iter().filter(|f| f.when.is_empty()).count(), 2);
    }

    #[test]
    fn nothing_is_persistent() {
        assert_eq!(SESSION_FLAGS, FWPM_SESSION_FLAG_DYNAMIC);
        for filter in strict_filters(Path::new(SING_BOX)) {
            let stays = FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_BOOTTIME;
            assert_eq!(filter_flags(&filter) & stays, 0);
        }
    }
}
