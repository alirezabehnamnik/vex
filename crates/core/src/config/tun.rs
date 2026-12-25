//! Whole PC mode: sing-box takes the traffic through a TUN adapter. Xray, and probes that must not enter the tunnel, dial through a loopback port of sing-box that goes straight to the network card.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::custom::member;
use super::{BuildError, RunOptions, RunPlan, build, singbox, unsupported};
use crate::model::{EngineKind, Profile, Protocol};
use crate::rules::{Rules, tunnelled};

const EGRESS: &str = "vex-egress";
/// The app stays outside the tunnel, or Xray, which runs inside it, would loop.
const OWN_PACKAGE: &str = "ir.reyden.vex";
/// A test range, so it cannot clash with a home network.
pub const TUN_ADDRESSES: [&str; 2] = ["198.18.0.1/30", "fdfe:dcba:9876::1/126"];
/// Never routed into the tunnel.
pub const LAN: [&str; 9] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    #[default]
    SystemProxy,
    WholePc,
}

/// The loopback port Xray dials through, and its login for this run.
#[derive(Clone)]
pub struct TunOptions {
    pub egress_port: u16,
    pub egress_user: String,
    pub egress_pass: String,
}

pub(super) fn inbound(o: &RunOptions) -> Result<Value, BuildError> {
    let mut inbound = json!({
        "type": "tun", "tag": "vex-tun",
        "address": TUN_ADDRESSES,
        "auto_route": true, "strict_route": true, "dns_mode": "hijack",
        // The other stacks leave a firewall rule behind.
        "stack": "gvisor",
        "route_exclude_address": LAN,
    });
    if o.phone {
        let apps = tunnelled(&o.rules, OWN_PACKAGE).map_err(|_| unsupported("an app"))?;
        if apps.include.is_empty() {
            inbound["exclude_package"] = json!(apps.exclude);
        } else {
            inbound["include_package"] = json!(apps.include);
        }
    } else {
        inbound["interface_name"] = "Vex".into();
    }
    Ok(inbound)
}

pub(super) fn egress_inbound(t: &TunOptions) -> Value {
    json!({
        "type": "socks", "tag": EGRESS, "listen": "127.0.0.1", "listen_port": t.egress_port,
        "users": [{ "username": t.egress_user, "password": t.egress_pass }],
    })
}

pub(super) fn egress_rule() -> Value {
    json!({ "inbound": [EGRESS], "outbound": singbox::DIRECT })
}

/// Makes every connection of Xray's proxy go through sing-box.
pub(super) fn dial_through_egress(config: &mut Value, t: &TunOptions) {
    let sockopt = json!({ "dialerProxy": EGRESS });
    if let Some(outbounds) = config["outbounds"].as_array_mut() {
        for outbound in outbounds.iter_mut().filter_map(Value::as_object_mut) {
            // One that goes through another of the user's outbounds stays so.
            if is_chained(outbound) {
                continue;
            }
            // Xray reads keys without case.
            let name = outbound
                .keys()
                .find(|k| k.eq_ignore_ascii_case("streamSettings"))
                .cloned()
                .unwrap_or_else(|| "streamSettings".into());
            let stream = outbound.entry(name).or_insert(Value::Null);
            if !stream.is_object() {
                *stream = json!({});
            }
            downloads(stream, &sockopt);
            set_sockopt(stream, &sockopt);
        }
        outbounds.push(json!({
            "tag": EGRESS, "protocol": "socks",
            "settings": {
                "address": "127.0.0.1", "port": t.egress_port,
                "user": t.egress_user, "pass": t.egress_pass,
            },
        }));
    }
}

/// Whether the user's outbound names another one to go through.
fn is_chained(outbound: &Map<String, Value>) -> bool {
    let names = |object: Option<&Value>, key| {
        object
            .and_then(Value::as_object)
            .and_then(|map| member(map, key))
            .and_then(Value::as_str)
            .is_some_and(|tag| !tag.is_empty())
    };
    let sockopt = member(outbound, "streamSettings")
        .and_then(Value::as_object)
        .and_then(|stream| member(stream, "sockopt"));
    names(member(outbound, "proxySettings"), "tag") || names(sockopt, "dialerProxy")
}

fn set_sockopt(stream: &mut Value, sockopt: &Value) {
    if let Some(stream) = stream.as_object_mut() {
        stream.retain(|k, _| !k.eq_ignore_ascii_case("sockopt"));
        stream.insert("sockopt".into(), sockopt.clone());
    }
}

/// XHTTP downloads do not inherit the dialer. Whatever the link says there is
/// replaced.
fn downloads(value: &mut Value, sockopt: &Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(|v| downloads(v, sockopt)),
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                downloads(value, sockopt);
                if key.eq_ignore_ascii_case("downloadSettings") {
                    set_sockopt(value, sockopt);
                }
            }
        }
        _ => {}
    }
}

/// Probe plan for a phone: no adapter or user rules. The caller talks to sing-box directly, so no port is opened for it; Xray's needs a login.
pub fn phone_probe(p: &Profile, o: &RunOptions) -> Result<RunPlan, BuildError> {
    if !o.phone {
        return Err(unsupported("a phone probe on a PC"));
    }
    let mut plan = build(
        p,
        &RunOptions {
            rules: Rules::default(),
            rules_dir: None,
            ..o.clone()
        },
    )?;
    for engine in &mut plan.processes {
        if engine.kind != EngineKind::SingBox {
            continue;
        }
        if let Some(inbounds) = engine.json["inbounds"].as_array_mut() {
            inbounds.retain(|inbound| inbound["type"] != "tun");
        }
        // Both are for what comes from the apps.
        if let Some(rules) = engine.json["route"]["rules"].as_array_mut() {
            rules.retain(|rule| rule["action"] != "sniff" && rule["action"] != "hijack-dns");
        }
    }
    Ok(plan)
}

const DIRECT_DNS: &str = "vex-direct-dns";

/// Probe plan while Whole PC is on: sing-box binds to the network card so nothing enters the tunnel, and asks `dns`, the card's own server, instead of Windows, whose lookups go through the tunnel.
pub(crate) fn bypass(
    p: &Profile,
    o: &RunOptions,
    egress: &TunOptions,
    dns: Option<SocketAddr>,
) -> Result<RunPlan, BuildError> {
    if matches!(p.protocol, Protocol::Custom { .. }) {
        return Err(unsupported("testing a custom profile in Whole PC mode"));
    }
    let named = p.server.parse::<IpAddr>().is_err();
    if named && dns.is_none() {
        return Err(unsupported("a server name without a DNS server to ask"));
    }
    let mut plan = build(p, o)?;
    for engine in &mut plan.processes {
        let config = &mut engine.json;
        if engine.kind == EngineKind::Xray {
            dial_through_egress(config, egress);
            continue;
        }
        let resolver = match dns {
            Some(dns) => json!({ "type": "udp", "tag": DIRECT_DNS,
                "server": dns.ip(), "server_port": dns.port() }),
            None => json!({ "type": "hosts", "tag": DIRECT_DNS, "predefined": {} }),
        };
        config["dns"] = json!({ "servers": [resolver] });
        config["route"]["default_domain_resolver"] = DIRECT_DNS.into();
        config["route"]["auto_detect_interface"] = true.into();
        // WireGuard needs the target address, which is resolved through the probe's own tunnel.
        if matches!(p.protocol, Protocol::WireGuard { .. }) {
            if let Some(servers) = config["dns"]["servers"].as_array_mut() {
                servers.push(singbox::remote_dns("proxy"));
            }
            if let Some(rules) = config["route"]["rules"].as_array_mut() {
                rules.push(json!({ "action": "resolve", "server": singbox::REMOTE_DNS }));
            }
        }
    }
    if plan.processes.iter().any(|c| c.kind == EngineKind::Xray) {
        for engine in &mut plan.processes {
            if engine.kind != EngineKind::SingBox {
                continue;
            }
            if let Some(inbounds) = engine.json["inbounds"].as_array_mut() {
                inbounds.push(egress_inbound(egress));
            }
            if let Some(rules) = engine.json["route"]["rules"].as_array_mut() {
                rules.insert(0, egress_rule());
            }
        }
    }
    Ok(plan)
}
