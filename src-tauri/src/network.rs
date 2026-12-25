//! The home network this PC is in, as Windows knows it. This only reads.

use std::net::Ipv4Addr;
use std::ptr;

use windows::Win32::Networking::NetworkListManager::{
    INetworkListManager, NLM_NETWORK_CATEGORY_PRIVATE, NetworkListManager,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_PROP_VIRTUAL,
    IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN, SOCKET_ADDRESS};

/// The network a phone at home is in as well.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Lan {
    /// The PC's own address in it.
    pub address: Ipv4Addr,
    /// Set to Private in Windows. False if that could not be learned.
    pub private: bool,
}

pub trait Network: Send + Sync {
    fn lan(&self) -> Option<Lan>;
}

pub struct WindowsNetwork;

/// The DNS server of the card that carries the internet, never a VPN's.
pub fn card_dns() -> Option<Ipv4Addr> {
    pick_card(&adapters())?.dns
}

impl Network for WindowsNetwork {
    fn lan(&self) -> Option<Lan> {
        let adapters = adapters();
        let adapter = pick(&adapters)?;
        Some(Lan {
            address: adapter.address?,
            private: all_private(&categories(adapter.id).unwrap_or_default()),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Adapter {
    id: u128,
    up: bool,
    /// The interface type of Windows.
    kind: u32,
    /// Has an IPv4 gateway.
    gateway: bool,
    /// Its first private IPv4 address.
    address: Option<Ipv4Addr>,
    metric: u32,
    /// Its first IPv4 DNS server.
    dns: Option<Ipv4Addr>,
}

/// The choice among adapters, without Windows. The adapter of a VPN is of
/// another type, or has no gateway.
fn pick(adapters: &[Adapter]) -> Option<&Adapter> {
    adapters
        .iter()
        .filter(|a| {
            a.up && matches!(a.kind, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
                && a.gateway
                && a.address.is_some_and(|address| address.is_private())
        })
        .min_by_key(|a| a.metric)
}

/// A card with a gateway first, then by metric. Dial-up links may have none.
fn pick_card(adapters: &[Adapter]) -> Option<&Adapter> {
    adapters
        .iter()
        .filter(|a| {
            let virtual_one = matches!(
                a.kind,
                IF_TYPE_PROP_VIRTUAL | IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL
            );
            a.up && !virtual_one && a.dns.is_some()
        })
        .min_by_key(|a| (!a.gateway, a.metric))
}

/// Not knowing any category counts as a public network.
fn all_private(categories: &[bool]) -> bool {
    !categories.is_empty() && categories.iter().all(|private| *private)
}

fn adapters() -> Vec<Adapter> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 16 * 1024u32;
    // The list may grow between two calls.
    for _ in 0..4 {
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let first: *mut IP_ADAPTER_ADDRESSES_LH = buffer.as_mut_ptr().cast();
        // SAFETY: the buffer is aligned for the list, and at least `size` long.
        let status = unsafe {
            GetAdaptersAddresses(u32::from(AF_INET), flags, ptr::null(), first, &mut size)
        };
        match status {
            // SAFETY: Windows filled the list, which points into the buffer.
            NO_ERROR => return unsafe { read_list(first) },
            ERROR_BUFFER_OVERFLOW => {}
            _ => break,
        }
    }
    Vec::new()
}

/// # Safety
/// `next` is null or a valid list of `GetAdaptersAddresses`.
unsafe fn read_list(mut next: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<Adapter> {
    let mut found = Vec::new();
    // SAFETY: every pointer in the list is null or valid, as the caller says.
    unsafe {
        while let Some(adapter) = next.as_ref() {
            next = adapter.Next;
            let mut addresses = Vec::new();
            let mut unicast = adapter.FirstUnicastAddress;
            while let Some(entry) = unicast.as_ref() {
                addresses.extend(ipv4(&entry.Address));
                unicast = entry.Next;
            }
            let mut gateway = false;
            let mut hop = adapter.FirstGatewayAddress;
            while let Some(entry) = hop.as_ref() {
                gateway |= ipv4(&entry.Address).is_some_and(|a| !a.is_unspecified());
                hop = entry.Next;
            }
            let mut dns = None;
            let mut server = adapter.FirstDnsServerAddress;
            while let Some(entry) = server.as_ref() {
                dns = dns.or_else(|| ipv4(&entry.Address).filter(|a| !a.is_unspecified()));
                server = entry.Next;
            }
            let Some(id) = adapter_id(adapter.AdapterName) else {
                continue;
            };
            found.push(Adapter {
                id,
                up: adapter.OperStatus == IfOperStatusUp,
                kind: adapter.IfType,
                gateway,
                address: addresses.into_iter().find(Ipv4Addr::is_private),
                metric: adapter.Ipv4Metric,
                dns,
            });
        }
    }
    found
}

/// # Safety
/// The address is one that Windows filled in.
unsafe fn ipv4(address: &SOCKET_ADDRESS) -> Option<Ipv4Addr> {
    // SAFETY: null or a socket address, whose family says how to read it.
    unsafe {
        let family = address.lpSockaddr.as_ref()?.sa_family;
        if family != AF_INET || (address.iSockaddrLength as usize) < size_of::<SOCKADDR_IN>() {
            return None;
        }
        let v4 = address.lpSockaddr.cast::<SOCKADDR_IN>().read_unaligned();
        Some(Ipv4Addr::from(u32::from_be(v4.sin_addr.S_un.S_addr)))
    }
}

/// # Safety
/// `name` is null or ends in a zero.
unsafe fn adapter_id(name: *const u8) -> Option<u128> {
    if name.is_null() {
        return None;
    }
    // SAFETY: as the caller says.
    let name = unsafe { std::ffi::CStr::from_ptr(name.cast()) };
    guid(name.to_str().ok()?)
}

/// `{8-4-4-4-12}` as a number.
fn guid(name: &str) -> Option<u128> {
    let id = name.strip_prefix('{')?.strip_suffix('}')?;
    uuid::Uuid::try_parse(id).ok().map(|id| id.as_u128())
}

/// Leaves COM when dropped, so it has to outlive what is made with it.
struct Com {
    entered: bool,
}

impl Com {
    fn enter() -> Self {
        // SAFETY: undone once, below, if it worked. If this thread is already in
        // COM in another way, that serves as well.
        let entered = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.is_ok();
        Self { entered }
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.entered {
            // SAFETY: pairs with the call in `enter`, on the same thread.
            unsafe { CoUninitialize() };
        }
    }
}

/// For each network the adapter is in, whether Windows has it as Private.
fn categories(adapter: u128) -> windows::core::Result<Vec<bool>> {
    let _com = Com::enter();
    let mut found = Vec::new();
    // SAFETY: plain calls on interfaces that are released before COM is left.
    unsafe {
        let manager: INetworkListManager = CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL)?;
        let connections = manager.GetNetworkConnections()?;
        loop {
            let mut next = [None];
            let mut count = 0;
            connections.Next(&mut next, Some(&mut count))?;
            let [Some(connection)] = next else { break };
            if connection.GetAdapterId()? == GUID::from_u128(adapter) {
                let category = connection.GetNetwork()?.GetCategory()?;
                found.push(category == NLM_NETWORK_CATEGORY_PRIVATE);
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(id: u128) -> Adapter {
        Adapter {
            id,
            up: true,
            kind: IF_TYPE_IEEE80211,
            gateway: true,
            address: Some(Ipv4Addr::new(192, 168, 1, 20)),
            metric: 30,
            dns: Some(Ipv4Addr::new(192, 168, 1, 1)),
        }
    }

    #[test]
    fn pick_ignores_vpn_adapters_and_those_without_a_gateway() {
        let unfit = [
            // The type Windows gives to the adapters of most VPNs, and a tunnel.
            Adapter {
                kind: 53,
                metric: 1,
                ..adapter(1)
            },
            Adapter {
                kind: 131,
                metric: 1,
                ..adapter(2)
            },
            Adapter {
                gateway: false,
                metric: 1,
                ..adapter(3)
            },
            Adapter {
                up: false,
                metric: 1,
                ..adapter(4)
            },
            Adapter {
                address: None,
                metric: 1,
                ..adapter(5)
            },
            Adapter {
                address: Some(Ipv4Addr::new(203, 0, 113, 5)),
                metric: 1,
                ..adapter(6)
            },
        ];
        assert_eq!(pick(&unfit), None);

        let mut all = unfit.to_vec();
        all.push(adapter(7));
        assert_eq!(pick(&all).map(|a| a.id), Some(7));
    }

    #[test]
    fn pick_takes_the_lowest_metric() {
        let wired = Adapter {
            kind: IF_TYPE_ETHERNET_CSMACD,
            metric: 25,
            ..adapter(2)
        };
        assert_eq!(pick(&[adapter(1), wired.clone()]).map(|a| a.id), Some(2));
        assert_eq!(pick(&[wired, adapter(1)]).map(|a| a.id), Some(2));
    }

    #[test]
    fn the_dns_server_is_never_taken_from_a_vpn() {
        let vpn = Adapter {
            kind: IF_TYPE_PROP_VIRTUAL,
            metric: 1,
            ..adapter(1)
        };
        let dial_up = Adapter {
            kind: 23,
            gateway: false,
            metric: 1,
            ..adapter(2)
        };
        assert_eq!(pick_card(std::slice::from_ref(&vpn)), None);
        let all = [vpn.clone(), dial_up.clone(), adapter(3)];
        assert_eq!(pick_card(&all).map(|a| a.id), Some(3));
        assert_eq!(pick_card(&[vpn, dial_up]).map(|a| a.id), Some(2));
    }

    #[test]
    fn unknown_category_counts_as_public() {
        assert!(!all_private(&[]));
        assert!(!all_private(&[true, false]));
        assert!(all_private(&[true]));
        // No adapter has this id.
        assert!(!all_private(&categories(0).unwrap_or_default()));
    }

    #[test]
    fn adapter_names_are_read_as_ids() {
        assert_eq!(guid("{00000000-0000-0000-0000-0000000000FF}"), Some(0xff));
        assert_eq!(guid("Wi-Fi"), None);
    }

    /// Only reads, and holds on a PC without a network too.
    #[test]
    fn this_pc_can_be_asked() {
        if let Some(lan) = WindowsNetwork.lan() {
            assert!(lan.address.is_private());
        }
    }
}
