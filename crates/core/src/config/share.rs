//! Shares the running VPN with phones: a second sing-box takes Shadowsocks from the home network. Its only way out is the VPN, so there is no fallback.

use std::net::Ipv4Addr;
use std::{fmt, io, ptr};

use base64::prelude::{BASE64_STANDARD, Engine as _};
use serde_json::{Value, json};
use uuid::Uuid;
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};

use super::singbox::{REMOTE_DNS, remote_dns};
use super::{BuildError, EngineConfig, RunPlan, TUN_ADDRESSES, unsupported};
use crate::model::{EngineKind, Profile, Protocol, Security, Transport};

/// TCP and UDP. The helper's firewall rule covers this port only.
pub const SHARE_PORT: u16 = 2091;
/// The one method every v2ray app knows.
const METHOD: &str = "chacha20-ietf-poly1305";
const UPSTREAM: &str = "vex-up";
/// Special ranges that `ip_is_private` does not cover.
const NOT_PUBLIC: [&str; 4] = ["0.0.0.0/8", "100.64.0.0/10", "198.18.0.0/15", "240.0.0.0/4"];

/// How phone traffic enters the VPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upstream {
    /// The local proxy port of System proxy mode.
    Proxy(u16),
    /// The adapter of Whole PC mode.
    Tunnel,
}

#[derive(Clone)]
pub struct ShareOptions {
    pub address: Ipv4Addr,
    pub key: String,
    pub upstream: Upstream,
    pub api_port: u16,
    pub api_secret: String,
}

impl fmt::Debug for ShareOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareOptions")
            .field("address", &self.address)
            .field("upstream", &self.upstream)
            .field("api_port", &self.api_port)
            .finish_non_exhaustive()
    }
}

pub fn new_share_key() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    // SAFETY: the buffer is as long as said. No handle is needed with this flag.
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(io::ErrorKind::Other.into());
    }
    Ok(BASE64_STANDARD.encode(bytes))
}

/// One sing-box process, ready when its API port answers.
pub fn build_share(o: &ShareOptions) -> Result<RunPlan, BuildError> {
    // Loopback is for the tests.
    if !o.address.is_private() && !o.address.is_loopback() {
        return Err(unsupported("sharing on this address"));
    }
    if o.key.is_empty() || o.api_secret.is_empty() {
        return Err(unsupported("sharing without a code"));
    }
    if o.api_port == 0 || o.upstream == Upstream::Proxy(0) {
        return Err(unsupported("port 0"));
    }
    let json = json!({
        "log": { "level": "error" },
        "dns": { "servers": [remote_dns(UPSTREAM)], "strategy": "ipv4_only" },
        "inbounds": [{
            "type": "shadowsocks", "tag": "vex-phone",
            "listen": o.address.to_string(), "listen_port": SHARE_PORT,
            "method": METHOD, "password": o.key,
        }],
        "outbounds": [outbound(o.upstream)],
        "route": {
            // A phone may use the internet, never this PC or the home network:
            // names are looked up first, then judged by address.
            "rules": [
                { "port": 53, "action": "hijack-dns" },
                { "ip_version": 6, "action": "reject" },
                { "action": "resolve", "server": REMOTE_DNS, "strategy": "ipv4_only" },
                { "ip_is_private": true, "action": "reject" },
                { "ip_cidr": NOT_PUBLIC, "action": "reject" },
                // The rules only judge the first packet of a UDP session; this pins it to that address so later packets cannot reach the home network.
                { "action": "route-options", "udp_connect": true },
            ],
            "final": UPSTREAM,
        },
        "experimental": { "clash_api": {
            "external_controller": format!("127.0.0.1:{}", o.api_port),
            "secret": o.api_secret,
        }},
    });
    Ok(RunPlan {
        processes: vec![EngineConfig {
            kind: EngineKind::SingBox,
            json,
        }],
        ready_port: o.api_port,
    })
}

fn outbound(upstream: Upstream) -> Value {
    match upstream {
        Upstream::Proxy(port) => json!({
            "type": "socks", "tag": UPSTREAM,
            "server": "127.0.0.1", "server_port": port,
        }),
        // The address exists only while the adapter does, so the dial fails instead of leaving through the network card.
        Upstream::Tunnel => json!({
            "type": "direct", "tag": UPSTREAM,
            "inet4_bind_address": TUN_ADDRESSES[0].split('/').next(),
        }),
    }
}

/// The entry the phone adds.
pub fn share_profile(o: &ShareOptions) -> Profile {
    Profile {
        id: Uuid::new_v4(),
        group_id: Uuid::nil(),
        name: "Vex on this PC".into(),
        server: o.address.to_string(),
        port: SHARE_PORT,
        protocol: Protocol::Shadowsocks {
            method: METHOD.into(),
            password: o.key.clone(),
        },
        transport: Transport::Tcp {
            http_host: None,
            http_path: None,
        },
        security: Security::None,
        insecure_confirmed: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::links::{parse_link, to_link};

    const KEY: &str = "ab+cd/efghijklmnopqrst==";

    #[test]
    fn every_new_code_is_another_one_of_16_bytes() {
        let codes = [new_share_key().unwrap(), new_share_key().unwrap()];
        assert_ne!(codes[0], codes[1]);
        for code in codes {
            let bytes = BASE64_STANDARD.decode(code).unwrap();
            assert_eq!(bytes.len(), 16);
            assert_ne!(bytes, [0; 16]);
        }
    }

    fn options(upstream: Upstream) -> ShareOptions {
        ShareOptions {
            address: Ipv4Addr::new(192, 168, 1, 20),
            key: KEY.into(),
            upstream,
            api_port: 40001,
            api_secret: "made-up-secret".into(),
        }
    }

    fn json(o: &ShareOptions) -> Value {
        let mut plan = build_share(o).unwrap();
        assert_eq!(plan.processes.len(), 1);
        assert_eq!(plan.ready_port, o.api_port);
        plan.processes.remove(0).json
    }

    #[test]
    fn share_listens_on_the_given_address_only() {
        let json = json(&options(Upstream::Proxy(2090)));

        assert_eq!(
            json["inbounds"],
            json!([{
                "type": "shadowsocks", "tag": "vex-phone",
                "listen": "192.168.1.20", "listen_port": 2091,
                "method": "chacha20-ietf-poly1305", "password": KEY,
            }])
        );
        assert_eq!(
            json["experimental"],
            json!({ "clash_api": {
                "external_controller": "127.0.0.1:40001", "secret": "made-up-secret",
            }})
        );
    }

    #[test]
    fn share_refuses_a_public_or_unspecified_address() {
        for address in [
            "0.0.0.0",
            "255.255.255.255",
            "8.8.8.8",
            "100.64.0.1",
            "169.254.1.1",
            "172.32.0.1",
            "198.18.0.1",
            "224.0.0.1",
        ] {
            let o = ShareOptions {
                address: address.parse().unwrap(),
                ..options(Upstream::Tunnel)
            };
            assert!(build_share(&o).is_err(), "{address}");
        }
        for address in ["10.0.0.2", "172.16.0.2", "192.168.0.2", "127.0.0.1"] {
            let o = ShareOptions {
                address: address.parse().unwrap(),
                ..options(Upstream::Tunnel)
            };
            assert!(build_share(&o).is_ok(), "{address}");
        }
    }

    #[test]
    fn share_refuses_an_empty_code_or_port_0() {
        let o = options(Upstream::Proxy(2090));
        for bad in [
            ShareOptions {
                key: String::new(),
                ..o.clone()
            },
            ShareOptions {
                api_secret: String::new(),
                ..o.clone()
            },
            ShareOptions {
                api_port: 0,
                ..o.clone()
            },
            ShareOptions {
                upstream: Upstream::Proxy(0),
                ..o
            },
        ] {
            assert!(build_share(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn share_has_one_outbound_and_it_is_the_final_one() {
        for upstream in [Upstream::Proxy(2090), Upstream::Tunnel] {
            let json = json(&options(upstream));
            assert_eq!(json["outbounds"].as_array().unwrap().len(), 1);
            assert_eq!(json["outbounds"][0]["tag"], "vex-up");
            assert_eq!(json["route"]["final"], "vex-up");
            assert!(json.get("endpoints").is_none());
            assert_eq!(json["dns"]["servers"].as_array().unwrap().len(), 1);
            assert_eq!(json["dns"]["servers"][0]["detour"], "vex-up");
        }
    }

    #[test]
    fn proxy_upstream_is_the_local_port() {
        assert_eq!(
            json(&options(Upstream::Proxy(2090)))["outbounds"][0],
            json!({ "type": "socks", "tag": "vex-up", "server": "127.0.0.1", "server_port": 2090 })
        );
    }

    #[test]
    fn tunnel_upstream_is_bound_to_the_adapter() {
        assert_eq!(
            json(&options(Upstream::Tunnel))["outbounds"][0],
            json!({ "type": "direct", "tag": "vex-up", "inet4_bind_address": "198.18.0.1" })
        );
    }

    #[test]
    fn share_rules_are_in_order() {
        assert_eq!(
            json(&options(Upstream::Tunnel))["route"]["rules"],
            json!([
                { "port": 53, "action": "hijack-dns" },
                { "ip_version": 6, "action": "reject" },
                { "action": "resolve", "server": "vex-remote", "strategy": "ipv4_only" },
                { "ip_is_private": true, "action": "reject" },
                { "ip_cidr": ["0.0.0.0/8", "100.64.0.0/10", "198.18.0.0/15", "240.0.0.0/4"],
                  "action": "reject" },
                { "action": "route-options", "udp_connect": true },
            ])
        );
    }

    #[test]
    fn share_link_round_trips() {
        let profile = share_profile(&options(Upstream::Tunnel));

        let link = to_link(&profile).unwrap();
        let read = parse_link(&link).unwrap();

        assert!(link.starts_with("ss://"), "{link}");
        // The part every app reads: base64 of `method:password`.
        assert!(!link.contains(METHOD), "{link}");
        assert_eq!(read.name, "Vex on this PC");
        assert_eq!((read.server.as_str(), read.port), ("192.168.1.20", 2091));
        assert_eq!(read.protocol, profile.protocol);
        assert_eq!(
            (read.transport, read.security),
            (profile.transport, profile.security)
        );
    }

    #[test]
    fn share_options_debug_hides_the_key() {
        let text = format!("{:?}", options(Upstream::Tunnel));
        assert!(!text.contains(KEY) && !text.contains("made-up-secret"));
        assert!(text.contains("192.168.1.20"));
    }
}
