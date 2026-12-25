//! sing-box 1.14 config.

use std::path::Path;

use serde_json::{Value, json};

use super::{BuildError, RunOptions, custom, needs_http1, tun, unsupported};
use crate::model::{EngineKind, Profile, Protocol, Security, Transport};
use crate::rules::{
    Action, AppMode, Match, Preset, matcher, normalize_apps_on, normalize_on, path_pattern,
};

pub(super) const DIRECT: &str = "vex-direct";
const DNS: &str = "vex-dns";
pub(super) const REMOTE_DNS: &str = "vex-remote";
/// Rule files of the Iranian preset, in `rules_dir`, with their tags.
const IRAN_FILES: [(&str, &str); 2] = [
    ("vex-geoip-ir", "geoip-ir.srs"),
    ("vex-geosite-ir", "geosite-category-ir.srs"),
];
const FINGERPRINTS: [&str; 10] = [
    "chrome",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
];

pub(super) fn remote_dns(proxy: &str) -> Value {
    json!({ "type": "https", "tag": REMOTE_DNS, "server": "1.1.1.1", "detour": proxy })
}

fn base(
    o: &RunOptions,
    mut outbounds: Vec<Value>,
    endpoints: Vec<Value>,
    proxy: &str,
    xray: bool,
) -> Result<Value, BuildError> {
    outbounds.push(json!({ "type": "direct", "tag": DIRECT }));
    let rules = Traffic::new(o, proxy)?;
    let mut route = Vec::new();
    let mut inbounds = Vec::new();
    let mut dns = json!({ "servers": [{ "type": "local", "tag": DNS }] });
    if let Some(t) = &o.tun {
        inbounds.push(tun::inbound(o)?);
        if xray {
            inbounds.push(tun::egress_inbound(t));
            route.push(tun::egress_rule());
        }
        route.extend([
            json!({ "action": "sniff" }),
            json!({ "protocol": "dns", "action": "hijack-dns" }),
        ]);
        let mut local = json!({ "type": "local", "tag": DNS });
        if !o.phone {
            // A second guard, should Xray ever dial by itself.
            let xray_path = o.engine_dir.join("xray.exe");
            route.push(
                json!({ "process_path_regex": [path_pattern(&xray_path.to_string_lossy())],
                        "outbound": DIRECT }),
            );
            local["prefer_go"] = true.into();
        }
        dns = json!({
            "servers": [local, remote_dns(proxy)],
            "rules": rules.dns,
            "final": REMOTE_DNS,
            "strategy": "ipv4_only",
        });
    } else {
        inbounds.push(json!({
            "type": "mixed", "tag": "vex-in",
            "listen": "127.0.0.1", "listen_port": o.mixed_port,
        }));
        if !rules.route.is_empty() {
            route.push(json!({ "action": "sniff" }));
        }
    }
    // No rule resolves a name, so in System proxy mode `ip_cidr` and geoip see
    // literal addresses only.
    route.push(json!({ "ip_is_private": true, "outbound": DIRECT }));
    route.extend(rules.route);
    let mut config = json!({
        "log": { "level": "warn", "timestamp": true },
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": route,
            "final": proxy,
            "default_domain_resolver": DNS,
        },
    });
    if !o.phone {
        config["experimental"] = json!({ "clash_api": {
            "external_controller": format!("127.0.0.1:{}", o.api_port),
            "secret": o.api_secret,
        }});
        config["route"]["find_process"] = true.into();
    }
    if o.tun.is_some() {
        config["route"]["auto_detect_interface"] = true.into();
    }
    if !rules.sets.is_empty() {
        config["route"]["rule_set"] = rules.sets.into();
    }
    if !endpoints.is_empty() {
        config["endpoints"] = endpoints.into();
    }
    Ok(config)
}

struct Traffic {
    route: Vec<Value>,
    /// Only used in Whole PC mode, where sing-box answers DNS.
    dns: Vec<Value>,
    sets: Vec<Value>,
}

impl Traffic {
    fn new(o: &RunOptions, proxy: &str) -> Result<Self, BuildError> {
        let mut traffic = Self {
            route: Vec::new(),
            dns: Vec::new(),
            sets: Vec::new(),
        };
        for rule in o.rules.custom.iter().filter(|r| r.enabled) {
            let target =
                normalize_on(rule.target.clone(), o.phone).map_err(|_| unsupported("a rule"))?;
            let mut route = matcher(&target);
            match rule.action {
                Action::Vpn => route["outbound"] = proxy.into(),
                Action::Direct => route["outbound"] = DIRECT.into(),
                Action::Block => route["action"] = "reject".into(),
            }
            traffic.route.push(route);
            if matches!(target, Match::Domain(_)) {
                let mut dns = matcher(&target);
                match rule.action {
                    // Listed too, so that a later rule cannot take the name.
                    Action::Vpn => dns["server"] = REMOTE_DNS.into(),
                    Action::Direct => dns["server"] = DNS.into(),
                    Action::Block => dns["action"] = "reject".into(),
                }
                traffic.dns.push(dns);
            }
        }
        // A phone sorts the apps at the adapter.
        let apps = if o.phone {
            Vec::new()
        } else {
            normalize_apps_on(o.rules.apps.clone(), false).map_err(|_| unsupported("an app"))?
        };
        let apps: Vec<String> = apps
            .iter()
            .filter(|a| a.on)
            .map(|a| path_pattern(&a.path))
            .collect();
        if !apps.is_empty() {
            let mut route = json!({ "process_path_regex": apps, "outbound": DIRECT });
            // An app that cannot be told is not one of the listed ones.
            if o.rules.app_mode == AppMode::Only {
                route["invert"] = true.into();
            }
            traffic.route.push(route);
        }
        if o.rules.preset == Preset::IranDirect {
            traffic.iran(o.rules_dir.as_deref());
        }
        Ok(traffic)
    }

    fn iran(&mut self, dir: Option<&Path>) {
        self.route
            .push(json!({ "domain_suffix": [".ir"], "outbound": DIRECT }));
        self.dns
            .push(json!({ "domain_suffix": [".ir"], "server": DNS }));
        let Some(dir) = dir else { return };
        for (tag, file) in IRAN_FILES {
            let path = dir.join(file);
            if !path.is_file() {
                continue;
            }
            self.sets.push(json!({
                "type": "local", "tag": tag, "format": "binary", "path": path,
            }));
            self.route
                .push(json!({ "rule_set": [tag], "outbound": DIRECT }));
            // Addresses say nothing about a name that is being looked up.
            if tag == "vex-geosite-ir" {
                self.dns.push(json!({ "rule_set": [tag], "server": DNS }));
            }
        }
    }
}

pub(super) fn front(o: &RunOptions) -> Result<Value, BuildError> {
    let mut socks = json!({
        "type": "socks", "tag": "proxy",
        "server": "127.0.0.1", "server_port": o.xray_port, "version": "5",
    });
    // In Whole PC mode no port on loopback is open to every program.
    if let Some(t) = &o.tun {
        socks["username"] = t.egress_user.clone().into();
        socks["password"] = t.egress_pass.clone().into();
    }
    base(o, vec![socks], Vec::new(), "proxy", true)
}

pub(super) fn config(p: &Profile, o: &RunOptions) -> Result<Value, BuildError> {
    match &p.protocol {
        Protocol::Custom { json, .. } => {
            let s = custom::select(EngineKind::SingBox, json)?;
            base(o, s.outbounds, s.endpoints, &s.proxy, false)
        }
        Protocol::WireGuard { .. } => base(o, Vec::new(), vec![wireguard(p)?], "proxy", false),
        _ => base(o, vec![outbound(p)?], Vec::new(), "proxy", false),
    }
}

fn is_plain_tcp(transport: &Transport) -> bool {
    matches!(
        transport,
        Transport::Tcp {
            http_host: None,
            http_path: None
        }
    )
}

fn wireguard(p: &Profile) -> Result<Value, BuildError> {
    let Protocol::WireGuard {
        private_key,
        peer_public_key,
        addresses,
        reserved,
        mtu,
    } = &p.protocol
    else {
        return Err(unsupported("protocol"));
    };
    if !is_plain_tcp(&p.transport) || p.security != Security::None {
        return Err(unsupported("WireGuard with a transport or TLS"));
    }
    let mut peer = json!({
        "address": p.server, "port": p.port, "public_key": peer_public_key,
        "allowed_ips": ["0.0.0.0/0", "::/0"],
    });
    if let Some(reserved) = reserved {
        peer["reserved"] = json!(reserved);
    }
    Ok(json!({
        "type": "wireguard", "tag": "proxy", "system": false,
        "mtu": mtu, "address": addresses, "private_key": private_key, "peers": [peer],
    }))
}

/// sing-box's "auto" sends VMess unencrypted inside TLS, which Xray servers
/// refuse, so a real cipher is named.
fn vmess_cipher(cipher: &str) -> &str {
    match cipher {
        "auto" => "aes-128-gcm",
        other => other,
    }
}

fn outbound(p: &Profile) -> Result<Value, BuildError> {
    let (mut out, takes_transport) = match &p.protocol {
        Protocol::Vless {
            uuid,
            flow,
            encryption: _,
        } => {
            let mut out = json!({ "type": "vless", "uuid": uuid });
            if let Some(flow) = flow.as_deref().filter(|f| !f.is_empty()) {
                if flow != "xtls-rprx-vision" {
                    return Err(unsupported("flow"));
                }
                if !is_plain_tcp(&p.transport) || p.security == Security::None {
                    return Err(unsupported("flow without plain TCP and TLS"));
                }
                out["flow"] = flow.into();
            }
            (out, true)
        }
        Protocol::Vmess {
            uuid,
            alter_id,
            cipher,
        } => (
            json!({ "type": "vmess", "uuid": uuid, "alter_id": alter_id, "security": vmess_cipher(cipher) }),
            true,
        ),
        Protocol::Trojan { password } => (json!({ "type": "trojan", "password": password }), true),
        Protocol::Shadowsocks { method, password } => {
            if p.security != Security::None {
                return Err(unsupported("Shadowsocks with TLS"));
            }
            (
                json!({ "type": "shadowsocks", "method": method, "password": password }),
                false,
            )
        }
        Protocol::Hysteria2 {
            password,
            obfs_password,
        } => {
            let mut out = json!({ "type": "hysteria2", "password": password });
            if let Some(obfs) = obfs_password {
                out["obfs"] = json!({ "type": "salamander", "password": obfs });
            }
            (out, false)
        }
        Protocol::Tuic {
            uuid,
            password,
            congestion,
        } => (
            json!({ "type": "tuic", "uuid": uuid, "password": password,
                    "congestion_control": congestion }),
            false,
        ),
        Protocol::AnyTls { password } => (json!({ "type": "anytls", "password": password }), false),
        Protocol::WireGuard { .. } | Protocol::Custom { .. } => {
            return Err(unsupported("protocol"));
        }
    };
    out["tag"] = "proxy".into();
    out["server"] = p.server.clone().into();
    out["server_port"] = p.port.into();

    let quic = matches!(
        p.protocol,
        Protocol::Hysteria2 { .. } | Protocol::Tuic { .. }
    );
    let needs_tls = quic || matches!(p.protocol, Protocol::AnyTls { .. });
    if needs_tls && !matches!(p.security, Security::Tls { .. }) {
        return Err(unsupported("this protocol needs TLS"));
    }
    if let Some(mut tls) = tls(&p.security, quic)? {
        if needs_http1(&p.transport) && matches!(p.security, Security::Tls { .. }) {
            tls["alpn"] = json!(["http/1.1"]);
        }
        out["tls"] = tls;
    }
    if takes_transport {
        if let Some(transport) = transport(p)? {
            out["transport"] = transport;
        }
    } else if !is_plain_tcp(&p.transport) {
        return Err(unsupported("transport for this protocol"));
    }
    Ok(out)
}

fn utls(fingerprint: &str) -> Result<Value, BuildError> {
    let fingerprint = fingerprint.to_ascii_lowercase();
    if !FINGERPRINTS.contains(&fingerprint.as_str()) {
        return Err(unsupported("TLS fingerprint"));
    }
    Ok(json!({ "enabled": true, "fingerprint": fingerprint }))
}

fn tls(security: &Security, quic: bool) -> Result<Option<Value>, BuildError> {
    let tls = match security {
        Security::None => return Ok(None),
        Security::Tls {
            sni,
            alpn,
            fingerprint,
            insecure,
        } => {
            let mut tls = json!({ "enabled": true });
            if let Some(sni) = sni {
                tls["server_name"] = sni.clone().into();
            }
            if !alpn.is_empty() {
                tls["alpn"] = json!(alpn);
            }
            if let Some(fingerprint) = fingerprint.as_deref().filter(|f| !f.is_empty()) {
                if quic {
                    return Err(unsupported("TLS fingerprint over QUIC"));
                }
                tls["utls"] = utls(fingerprint)?;
            }
            if *insecure {
                tls["insecure"] = true.into();
            }
            tls
        }
        Security::Reality {
            sni,
            public_key,
            short_id,
            fingerprint,
            spider_x: _,
            mldsa65_verify: _,
        } => {
            if quic {
                return Err(unsupported("REALITY over QUIC"));
            }
            let fingerprint = if fingerprint.is_empty() {
                "chrome"
            } else {
                fingerprint
            };
            json!({
                "enabled": true, "server_name": sni, "utls": utls(fingerprint)?,
                "reality": { "enabled": true, "public_key": public_key, "short_id": short_id },
            })
        }
    };
    Ok(Some(tls))
}

fn transport(p: &Profile) -> Result<Option<Value>, BuildError> {
    // CDN links often give only the TLS name; Xray sends it as the Host then.
    let tls_name = match &p.security {
        Security::Tls { sni, .. } => sni.as_deref(),
        Security::Reality { sni, .. } => Some(sni.as_str()),
        Security::None => None,
    };
    let or_tls_name = |host: &Option<String>| host.clone().or_else(|| tls_name.map(String::from));
    let transport = match &p.transport {
        Transport::Tcp {
            http_host: None,
            http_path: None,
        } => return Ok(None),
        Transport::Tcp {
            http_host,
            http_path,
        } => {
            // With TLS sing-box would speak HTTP/2, which is something else.
            if p.security != Security::None {
                return Err(unsupported("HTTP obfuscation with TLS"));
            }
            let path = http_path.as_deref().unwrap_or("/");
            if path.contains(',') {
                return Err(unsupported("several HTTP paths"));
            }
            let mut http = json!({ "type": "http", "method": "GET", "path": path });
            if let Some(host) = http_host {
                http["host"] = json!(host.split(',').map(str::trim).collect::<Vec<_>>());
            }
            http
        }
        Transport::Ws {
            path,
            host,
            early_data,
        } => {
            let mut ws = json!({ "type": "ws", "path": path });
            if let Some(host) = or_tls_name(host) {
                ws["headers"] = json!({ "Host": host });
            }
            if *early_data > 0 {
                ws["max_early_data"] = (*early_data).into();
                ws["early_data_header_name"] = "Sec-WebSocket-Protocol".into();
            }
            ws
        }
        Transport::Grpc { service_name } => {
            // Xray reads a leading slash as a custom path; sing-box cannot.
            if service_name.starts_with('/') {
                return Err(unsupported("gRPC custom path"));
            }
            json!({ "type": "grpc", "service_name": service_name })
        }
        Transport::HttpUpgrade { path, host } => {
            let mut upgrade = json!({ "type": "httpupgrade", "path": path });
            if let Some(host) = or_tls_name(host) {
                upgrade["host"] = host.into();
            }
            upgrade
        }
        Transport::Xhttp { .. } => return Err(unsupported("XHTTP")),
    };
    Ok(Some(transport))
}
