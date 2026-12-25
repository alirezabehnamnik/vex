//! Configs hold secrets: they go to the engines on stdin, never to disk, and errors carry only fixed messages.

mod custom;
#[cfg(windows)]
pub mod share;
mod singbox;
mod tun;
mod xray;

use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

use serde_json::Value;

use crate::import::skips_certificates;
use crate::model::{EngineKind, Profile, Protocol, Security, Transport};
use crate::rules::Rules;
use custom::{Exposure, is_local_reference};
pub(crate) use tun::bypass;
pub use tun::{LAN, Mode, TUN_ADDRESSES, TunOptions, phone_probe};

/// All ports are bound to loopback.
#[derive(Clone, Default)]
pub struct RunOptions {
    /// Not opened in Whole PC mode.
    pub mixed_port: u16,
    pub xray_port: u16,
    pub api_port: u16,
    pub api_secret: String,
    pub rules: Rules,
    /// Set by whoever runs the engines, never taken from a request. Same for `engine_dir`.
    pub rules_dir: Option<PathBuf>,
    pub engine_dir: PathBuf,
    /// Set for Whole PC mode.
    pub tun: Option<TunOptions>,
    /// The engine runs inside an Android app, which opens the adapter, resolves names and lists connections. Needs `tun`; no API, no engine folder.
    pub phone: bool,
}

pub struct EngineConfig {
    pub kind: EngineKind,
    pub json: serde_json::Value,
}

/// The config holds secrets, so only the engine is printed.
impl fmt::Debug for EngineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EngineConfig({:?})", self.kind)
    }
}

/// The processes to start, Xray first when present.
#[derive(Debug)]
pub struct RunPlan {
    pub processes: Vec<EngineConfig>,
    /// Ready once this accepts: the mixed port, or in Whole PC mode the API port, which opens after the adapter. 0 on a phone.
    pub ready_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    InsecureNotConfirmed,
    XrayCannotSkipCert,
    /// Something the engine cannot do. The text never holds a secret.
    Unsupported(String),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsecureNotConfirmed => {
                f.write_str("skipping certificate checks is not confirmed")
            }
            Self::XrayCannotSkipCert => f.write_str("Xray cannot skip certificate checks"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
        }
    }
}

impl std::error::Error for BuildError {}

pub fn required_engine(p: &Profile) -> EngineKind {
    if let Protocol::Custom { engine, .. } = &p.protocol {
        return *engine;
    }
    let xhttp = matches!(p.transport, Transport::Xhttp { .. });
    let encrypted =
        matches!(&p.protocol, Protocol::Vless { encryption, .. } if is_encrypted(encryption));
    let post_quantum = matches!(&p.security, Security::Reality { mldsa65_verify: Some(key), .. } if !key.is_empty());
    // sing-box has no spiderX; "" and "/" mean unset.
    let spider = matches!(&p.security, Security::Reality { spider_x, .. } if !matches!(spider_x.as_str(), "" | "/"));
    if xhttp || encrypted || post_quantum || spider {
        EngineKind::Xray
    } else {
        EngineKind::SingBox
    }
}

pub(crate) fn is_encrypted(encryption: &str) -> bool {
    !matches!(encryption, "" | "none")
}

pub(crate) fn unsupported(what: &str) -> BuildError {
    BuildError::Unsupported(what.into())
}

/// Configs for the engines `p` needs. With Xray, sing-box sits in front of it.
pub fn build(p: &Profile, o: &RunOptions) -> Result<RunPlan, BuildError> {
    let engine = required_engine(p);
    check_options(o, engine)?;
    // Readable on the way to the server, unless the user accepts that.
    let mut readable = false;
    // The parts of the profile that are passed on as the user wrote them.
    let written: Vec<Value> = match (&p.protocol, &p.transport) {
        (Protocol::Custom { engine, json }, _) => {
            let selected = custom::select(*engine, json)?;
            for outbound in selected.outbounds.iter().filter_map(Value::as_object) {
                match custom::exposure(*engine, outbound) {
                    Exposure::Safe => {}
                    Exposure::Confirmable => readable = true,
                    Exposure::Refused => {
                        return Err(unsupported("no encryption to a public server"));
                    }
                }
            }
            vec![selected.into_value()]
        }
        (
            _,
            Transport::Xhttp {
                extra: Some(extra), ..
            },
        ) => vec![extra.clone()],
        _ => Vec::new(),
    };
    // A custom profile records skipping as `Tls { insecure: true }` too.
    let skips = written.iter().any(skips_certificates);
    let marked = matches!(p.security, Security::Tls { insecure: true, .. });
    // On the Xray path these are refused outright: Xray will not run them.
    let plain = match &p.protocol {
        Protocol::Vless { encryption, .. } => !is_encrypted(encryption),
        Protocol::Trojan { .. } => true,
        _ => false,
    };
    readable |= engine == EngineKind::SingBox
        && plain
        && p.security == Security::None
        && !is_private(&p.server);
    if (skips || marked || readable) && !p.insecure_confirmed {
        return Err(BuildError::InsecureNotConfirmed);
    }
    let is_custom = matches!(p.protocol, Protocol::Custom { .. });
    // For a custom profile the mark may come from a part that is not used.
    if engine == EngineKind::Xray && (skips || (marked && !is_custom)) {
        return Err(BuildError::XrayCannotSkipCert);
    }
    if !is_custom {
        check_server(p)?;
    }
    // On Windows an elevated service would run what the user wrote.
    if is_custom && o.tun.is_some() && !o.phone {
        return Err(unsupported("custom profiles in Whole PC mode"));
    }
    let processes = match engine {
        EngineKind::SingBox => vec![EngineConfig {
            kind: EngineKind::SingBox,
            json: singbox::config(p, o)?,
        }],
        EngineKind::Xray => vec![
            EngineConfig {
                kind: EngineKind::Xray,
                json: xray::config(p, o)?,
            },
            EngineConfig {
                kind: EngineKind::SingBox,
                json: singbox::front(o)?,
            },
        ],
    };
    let ready_port = match o.tun {
        Some(_) if o.phone => 0,
        Some(_) => o.api_port,
        None => o.mixed_port,
    };
    Ok(RunPlan {
        processes,
        ready_port,
    })
}

fn check_options(o: &RunOptions, engine: EngineKind) -> Result<(), BuildError> {
    let mut ports = Vec::new();
    if o.phone {
        if o.tun.is_none() {
            return Err(unsupported("a phone without a VPN adapter"));
        }
    } else {
        if o.api_secret.is_empty() {
            return Err(unsupported("empty API secret"));
        }
        ports.push(o.api_port);
    }
    match &o.tun {
        Some(t) => {
            if t.egress_user.is_empty() || t.egress_pass.is_empty() {
                return Err(unsupported("empty egress login"));
            }
            if !o.phone && !o.engine_dir.is_absolute() {
                return Err(unsupported("engine folder"));
            }
            if engine == EngineKind::Xray {
                ports.push(t.egress_port);
            }
        }
        None => ports.push(o.mixed_port),
    }
    if engine == EngineKind::Xray {
        ports.push(o.xray_port);
    }
    ports.sort_unstable();
    if ports.contains(&0) || ports.windows(2).any(|w| w[0] == w[1]) {
        return Err(unsupported("local ports must be set and different"));
    }
    Ok(())
}

fn check_server(p: &Profile) -> Result<(), BuildError> {
    if p.server.is_empty() || p.port == 0 {
        return Err(unsupported("missing server or port"));
    }
    if is_local_reference(&p.server) {
        return Err(unsupported("server address"));
    }
    // VMess with these ciphers and no TLS sends everything readable.
    let readable = matches!(&p.protocol, Protocol::Vmess { cipher, .. }
        if cipher.eq_ignore_ascii_case("none") || cipher.eq_ignore_ascii_case("zero"));
    if readable && p.security == Security::None && !is_private(&p.server) {
        return Err(unsupported("no encryption to a public server"));
    }
    Ok(())
}

/// An address on this PC or the local network.
pub(crate) fn is_private(server: &str) -> bool {
    match server.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_private() || ip.is_loopback(),
        Ok(IpAddr::V6(ip)) => ip.is_loopback() || ip.is_unique_local(),
        Err(_) => server.eq_ignore_ascii_case("localhost"),
    }
}

/// WebSocket and HTTPUpgrade need HTTP/1.1, whatever ALPN the link lists.
pub(crate) fn needs_http1(transport: &Transport) -> bool {
    matches!(
        transport,
        Transport::Ws { .. } | Transport::HttpUpgrade { .. }
    )
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::import::parse_many;
    use crate::links::parse_link;
    use crate::model::Protocol;
    use crate::rules::{Action, App, AppMode, Match, Preset, Rule};

    const ID: &str = "11111111-1111-1111-1111-111111111111";

    fn options() -> RunOptions {
        RunOptions {
            mixed_port: 2090,
            xray_port: 2091,
            api_port: 2092,
            api_secret: "made-up-secret".into(),
            ..Default::default()
        }
    }

    fn link(text: &str) -> Profile {
        parse_link(&text.replace("ID", ID)).unwrap()
    }

    fn custom(json: Value) -> Profile {
        parse_many(&json.to_string()).profiles.remove(0)
    }

    fn plan(p: &Profile) -> RunPlan {
        build(p, &options()).unwrap()
    }

    fn unsupported(p: &Profile) -> String {
        match build(p, &options()) {
            Err(BuildError::Unsupported(what)) => what,
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    fn kinds(plan: &RunPlan) -> Vec<EngineKind> {
        plan.processes.iter().map(|c| c.kind).collect()
    }

    const XHTTP: &str = "vless://ID@example.com:443?type=xhttp&security=tls&path=%2Fx";

    fn whole_pc() -> RunOptions {
        RunOptions {
            engine_dir: std::path::PathBuf::from(r"C:\made-up\engines"),
            tun: Some(TunOptions {
                egress_port: 2093,
                egress_user: "made-up-user".into(),
                egress_pass: "made-up-pass".into(),
            }),
            ..options()
        }
    }

    fn phone() -> RunOptions {
        RunOptions {
            phone: true,
            xray_port: 2091,
            tun: whole_pc().tun,
            ..Default::default()
        }
    }

    #[test]
    fn a_phone_opens_no_port_it_does_not_need() {
        let one = build(&link("trojan://p@example.com:443?security=tls"), &phone()).unwrap();
        assert_eq!(kinds(&one), [EngineKind::SingBox]);
        assert_eq!(one.ready_port, 0);
        let config = &one.processes[0].json;
        assert_eq!(config["inbounds"].as_array().unwrap().len(), 1);
        assert!(config.get("experimental").is_none());
        assert!(config["route"].get("find_process").is_none());
        assert_eq!(config["route"]["auto_detect_interface"], true);
        assert!(config["inbounds"][0].get("interface_name").is_none());
        assert_eq!(
            config["inbounds"][0]["exclude_package"],
            json!(["ir.reyden.vex"])
        );
        // The system answers local names, not Go.
        assert_eq!(
            config["dns"]["servers"][0],
            json!({ "type": "local", "tag": "vex-dns" })
        );
        assert!(!config.to_string().contains("process_path"));

        let two = build(&link(XHTTP), &phone()).unwrap();
        assert_eq!(kinds(&two), [EngineKind::Xray, EngineKind::SingBox]);
        let xray = &two.processes[0].json;
        assert_eq!(xray["inbounds"][0]["settings"]["auth"], "password");
        assert_eq!(
            xray["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"],
            "vex-egress"
        );
        let front = &two.processes[1].json;
        assert_eq!(front["inbounds"][1]["tag"], "vex-egress");
        assert_eq!(front["inbounds"][1]["users"][0]["password"], "made-up-pass");
        assert_eq!(front["outbounds"][0]["password"], "made-up-pass");

        for bad in [
            RunOptions {
                tun: None,
                ..phone()
            },
            RunOptions {
                xray_port: 0,
                ..phone()
            },
        ] {
            assert!(matches!(
                build(&link(XHTTP), &bad),
                Err(BuildError::Unsupported(_))
            ));
        }
    }

    #[test]
    fn a_phone_probe_has_no_adapter_and_no_open_port() {
        let mut o = phone();
        // Neither may turn the test away from the server.
        o.rules.preset = Preset::IranDirect;
        o.rules.custom = vec![Rule {
            id: uuid::Uuid::new_v4(),
            target: Match::Domain("gstatic.com".into()),
            action: Action::Direct,
            enabled: true,
        }];
        let wireguard = custom(json!({
            "outbounds": [{ "type": "direct" }],
            "endpoints": [{
                "type": "wireguard", "tag": "wg", "address": ["10.0.0.2/32"],
                "private_key": "made-up",
                "peers": [{ "address": "example.com", "port": 51820, "public_key": "made-up",
                            "allowed_ips": ["0.0.0.0/0"] }],
            }],
        }));
        for p in [link("trojan://p@example.com:443?security=tls"), wireguard] {
            let one = phone_probe(&p, &o).unwrap();
            assert_eq!(kinds(&one), [EngineKind::SingBox]);
            let config = &one.processes[0].json;
            assert_eq!(config["inbounds"], json!([]));
            assert!(config.get("experimental").is_none());
            assert_eq!(config["route"]["auto_detect_interface"], true);
            assert_eq!(
                config["route"]["rules"],
                json!([{ "ip_is_private": true, "outbound": "vex-direct" }])
            );
            // WireGuard has to look up what it is asked for, through itself.
            assert_eq!(config["dns"]["final"], "vex-remote");
            assert_eq!(
                config["dns"]["servers"][1]["detour"],
                config["route"]["final"]
            );
        }

        let two = phone_probe(&link(XHTTP), &o).unwrap();
        assert_eq!(kinds(&two), [EngineKind::Xray, EngineKind::SingBox]);
        let xray = &two.processes[0].json;
        assert_eq!(xray["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(xray["inbounds"][0]["settings"]["auth"], "password");
        let front = &two.processes[1].json;
        assert_eq!(front["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(front["inbounds"][0]["tag"], "vex-egress");
        assert_eq!(front["inbounds"][0]["users"][0]["password"], "made-up-pass");
        assert_eq!(front["route"]["rules"][0]["inbound"], json!(["vex-egress"]));

        assert!(phone_probe(&link(XHTTP), &options()).is_err());
    }

    /// The delay test runs in Vex's own process: the phone sends that past the tunnel.
    #[test]
    fn a_phone_never_tunnels_vex_itself() {
        for mode in [AppMode::Except, AppMode::Only] {
            let mut o = phone();
            o.rules.app_mode = mode;
            o.rules.apps = ["ir.reyden.vex", "com.a.one"]
                .map(|name| App {
                    path: name.into(),
                    on: true,
                })
                .into();
            o.rules.custom.push(Rule {
                id: uuid::Uuid::new_v4(),
                target: Match::App("ir.reyden.vex".into()),
                action: Action::Vpn,
                enabled: true,
            });
            let inbound = build(&link("trojan://p@example.com:443?security=tls"), &o)
                .unwrap()
                .processes
                .remove(0)
                .json["inbounds"][0]
                .take();
            let included = inbound["include_package"].to_string();
            assert!(!included.contains("ir.reyden.vex"), "{inbound}");
            if mode == AppMode::Except {
                let excluded = inbound["exclude_package"].to_string();
                assert!(excluded.contains("ir.reyden.vex"), "{inbound}");
            }
        }
    }

    #[test]
    fn a_phone_sorts_apps_at_the_adapter() {
        let app = |name: &str| App {
            path: name.into(),
            on: true,
        };
        let mut o = phone();
        o.rules.apps = vec![app("com.a.one")];
        o.rules.app_mode = AppMode::Only;
        let config = |o: &RunOptions| {
            build(&link("trojan://p@example.com:443?security=tls"), o)
                .unwrap()
                .processes
                .remove(0)
                .json
        };
        let only = config(&o);
        assert_eq!(only["inbounds"][0]["include_package"], json!(["com.a.one"]));
        assert!(only["inbounds"][0].get("exclude_package").is_none());

        o.rules.app_mode = AppMode::Except;
        let except = config(&o);
        assert!(except["inbounds"][0].get("include_package").is_none());
        assert_eq!(
            except["inbounds"][0]["exclude_package"],
            json!(["ir.reyden.vex", "com.a.one"])
        );
        assert!(!except["route"].to_string().contains("com.a.one"));

        o.rules.custom.push(Rule {
            id: uuid::Uuid::new_v4(),
            target: Match::App("com.a.two".into()),
            action: Action::Block,
            enabled: true,
        });
        let rules = config(&o)["route"]["rules"].clone();
        assert!(
            rules
                .as_array()
                .unwrap()
                .contains(&json!({ "package_name": ["com.a.two"], "action": "reject" }))
        );

        o.rules.apps.push(app(r"C:\Apps\Game.exe"));
        assert!(matches!(
            build(&link("trojan://p@example.com:443?security=tls"), &o),
            Err(BuildError::Unsupported(_))
        ));
    }

    #[test]
    fn a_phone_runs_custom_profiles_with_the_same_checks() {
        let sing = custom(json!({ "outbounds": [
            { "type": "trojan", "tag": "a", "server": "example.com", "server_port": 443,
              "password": "p", "tls": { "enabled": true } },
        ]}));
        let config = build(&sing, &phone()).unwrap().processes.remove(0).json;
        assert_eq!(config["route"]["final"], "a");
        assert_eq!(config["inbounds"][0]["type"], "tun");
        assert!(build(&sing, &whole_pc()).is_err());

        let server = |tag: &str, address: &str| {
            json!({ "tag": tag, "protocol": "trojan",
                "settings": { "servers": [{ "address": address, "port": 443, "password": "p" }] },
                "streamsettings": { "security": "tls" } })
        };
        // The first is chained through the second, which reaches the network.
        let mut first = server("a", "one.example.com");
        first["streamsettings"]["SockOpt"] = json!({ "dialerProxy": "b", "mark": 1 });
        let mut second = server("b", "two.example.com");
        second["streamsettings"]["SockOpt"] = json!({ "mark": 1 });
        let mut third = server("c", "three.example.com");
        third["proxySettings"] = json!({ "tag": "b" });
        let xray = custom(json!({ "outbounds": [first, second, third] }));
        let out = build(&xray, &phone()).unwrap().processes.remove(0).json["outbounds"].clone();
        assert_eq!(
            out[0]["streamsettings"]["SockOpt"]["dialerProxy"], "b",
            "{out}"
        );
        assert_eq!(
            out[1]["streamsettings"],
            json!({ "security": "tls", "sockopt": { "dialerProxy": "vex-egress" } })
        );
        assert!(out[1].get("streamSettings").is_none());
        assert!(out[2]["streamsettings"].get("sockopt").is_none());
        assert_eq!(out[3]["tag"], "vex-egress");
    }

    fn tun_front(p: &Profile) -> Value {
        build(p, &whole_pc()).unwrap().processes.pop().unwrap().json
    }

    fn tun_adapter() -> Value {
        tun_front(&link(XHTTP))["inbounds"][0].clone()
    }

    fn ruled(mut o: RunOptions, target: Match, action: Action) -> Value {
        o.rules.custom.push(Rule {
            id: uuid::Uuid::new_v4(),
            target,
            action,
            enabled: true,
        });
        let mut plan = build(&link(XHTTP), &o).unwrap();
        plan.processes.pop().unwrap().json
    }

    fn split(mut o: RunOptions, mode: AppMode, apps: &[(&str, bool)]) -> Vec<Value> {
        o.rules.app_mode = mode;
        o.rules.apps = apps
            .iter()
            .map(|&(path, on)| App {
                path: path.into(),
                on,
            })
            .collect();
        let front = build(&link(XHTTP), &o)
            .unwrap()
            .processes
            .pop()
            .unwrap()
            .json;
        assert_eq!(front["route"]["final"], "proxy");
        let rules = front["route"]["rules"].as_array().unwrap();
        let local = json!({"ip_is_private": true, "outbound": "vex-direct"});
        let at = rules.iter().position(|r| *r == local).unwrap();
        rules[at + 1..].to_vec()
    }

    const GAME: &str = r"C:\Apps\game.exe";
    const CHAT: &str = r"C:\Apps\chat.exe";

    #[test]
    fn listed_apps_skip_the_vpn() {
        for o in [options(), whole_pc()] {
            assert_eq!(
                split(o, AppMode::Except, &[(GAME, true), (CHAT, false)]),
                [json!({"process_path_regex": [r"(?i)^C:\\Apps\\game\.exe$"],
                        "outbound": "vex-direct"})]
            );
        }
    }

    #[test]
    fn only_listed_apps_use_the_vpn() {
        for o in [options(), whole_pc()] {
            assert_eq!(
                split(o, AppMode::Only, &[(GAME, true), (CHAT, true)]),
                [json!({"process_path_regex": [r"(?i)^C:\\Apps\\game\.exe$",
                                               r"(?i)^C:\\Apps\\chat\.exe$"],
                        "invert": true, "outbound": "vex-direct"})]
            );
        }
    }

    #[test]
    fn no_chosen_app_leaves_everything_on_the_vpn() {
        for o in [options(), whole_pc()] {
            for mode in [AppMode::Except, AppMode::Only] {
                assert!(split(o.clone(), mode, &[]).is_empty());
                assert!(split(o.clone(), mode, &[(GAME, false)]).is_empty());
            }
        }
    }

    #[test]
    fn custom_rules_come_before_the_apps_and_the_preset_after() {
        for mut o in [options(), whole_pc()] {
            o.rules.preset = Preset::IranDirect;
            o.rules.custom.push(Rule {
                id: uuid::Uuid::new_v4(),
                target: Match::Domain("example.org".into()),
                action: Action::Vpn,
                enabled: true,
            });
            let rules = split(o, AppMode::Only, &[(GAME, true)]);
            assert_eq!(rules.len(), 3);
            assert_eq!(rules[0]["domain"], json!(["example.org"]));
            assert_eq!(rules[1]["invert"], true);
            assert_eq!(rules[2]["domain_suffix"], json!([".ir"]));
        }
    }

    #[test]
    fn the_app_list_leaves_dns_and_the_engines_own_traffic_alone() {
        let mut o = whole_pc();
        let before = build(&link(XHTTP), &o)
            .unwrap()
            .processes
            .pop()
            .unwrap()
            .json;
        o.rules.app_mode = AppMode::Only;
        o.rules.apps = vec![App {
            path: GAME.into(),
            on: true,
        }];
        let after = build(&link(XHTTP), &o)
            .unwrap()
            .processes
            .pop()
            .unwrap()
            .json;
        assert_eq!(after["dns"], before["dns"]);
        // Egress, sniffing, DNS, Xray and local addresses stay first.
        let count = before["route"]["rules"].as_array().unwrap().len();
        assert_eq!(
            after["route"]["rules"].as_array().unwrap()[..count],
            before["route"]["rules"].as_array().unwrap()[..]
        );
    }

    #[test]
    fn a_bad_app_is_refused() {
        let mut o = options();
        o.rules.apps = vec![App {
            path: "game.exe".into(),
            on: true,
        }];
        assert!(build(&link(XHTTP), &o).is_err());
    }

    fn has(rules: &Value, rule: Value) -> bool {
        rules.as_array().unwrap().contains(&rule)
    }

    #[test]
    fn egress_rule_is_first() {
        let front = tun_front(&link(XHTTP));
        assert_eq!(
            front["route"]["rules"][0],
            json!({"inbound": ["vex-egress"], "outbound": "vex-direct"})
        );
        assert_eq!(
            front["inbounds"][1],
            json!({"type": "socks", "tag": "vex-egress", "listen": "127.0.0.1", "listen_port": 2093,
                   "users": [{"username": "made-up-user", "password": "made-up-pass"}]})
        );
        assert_eq!(build(&link(XHTTP), &whole_pc()).unwrap().ready_port, 2092);
        assert_eq!(plan(&link(XHTTP)).ready_port, 2090);
    }

    #[test]
    fn xray_dials_through_egress() {
        let plan = build(&link(XHTTP), &whole_pc()).unwrap();
        let outbounds = plan.processes[0].json["outbounds"].as_array().unwrap();
        let (egress, others) = outbounds.split_last().unwrap();
        assert!(!others.is_empty());
        for outbound in others {
            assert_eq!(
                outbound["streamSettings"]["sockopt"],
                json!({"dialerProxy": "vex-egress"})
            );
        }
        assert_eq!(egress["tag"], "vex-egress");
        assert_eq!(egress["protocol"], "socks");
        assert_eq!(egress["settings"]["port"], 2093);
        assert_eq!(egress["settings"]["user"], "made-up-user");
        assert_eq!(egress["settings"]["pass"], "made-up-pass");
    }

    #[test]
    fn xhttp_download_settings_dial_through_egress() {
        let extra = json!({"downloadSettings": {
            "address": "b.example.com", "port": 443, "network": "xhttp", "security": "tls",
            "tlsSettings": {"serverName": "a.com"}, "xhttpSettings": {"path": "/x"},
        }});
        let extra: String = extra
            .to_string()
            .bytes()
            .map(|b| format!("%{b:02X}"))
            .collect();
        let p = link(&format!("{XHTTP}&extra={extra}"));
        let plan = build(&p, &whole_pc()).unwrap();
        let stream = &plan.processes[0].json["outbounds"][0]["streamSettings"];
        assert_eq!(
            stream["xhttpSettings"]["extra"]["downloadSettings"]["sockopt"],
            json!({"dialerProxy": "vex-egress"})
        );
    }

    #[test]
    fn lan_ranges_are_excluded() {
        assert_eq!(
            tun_adapter()["route_exclude_address"],
            json!([
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "224.0.0.0/4",
                "255.255.255.255/32",
                "fc00::/7",
                "fe80::/10",
                "ff00::/8"
            ])
        );
    }

    #[test]
    fn tun_has_v4_and_v6() {
        let tun = tun_adapter();
        assert_eq!(
            tun["address"],
            json!(["198.18.0.1/30", "fdfe:dcba:9876::1/126"])
        );
        assert_eq!(tun["interface_name"], "Vex");
        assert_eq!(tun["auto_route"], true);
        assert_eq!(tun["strict_route"], true);
        assert_eq!(tun["dns_mode"], "hijack");
    }

    #[test]
    fn tun_uses_gvisor() {
        assert_eq!(tun_adapter()["stack"], "gvisor");
    }

    #[test]
    fn dns_final_goes_through_proxy() {
        let front = tun_front(&link(XHTTP));
        assert_eq!(front["dns"]["final"], "vex-remote");
        assert_eq!(front["dns"]["strategy"], "ipv4_only");
        assert_eq!(
            front["dns"]["servers"][1],
            json!({"type": "https", "tag": "vex-remote", "server": "1.1.1.1", "detour": "proxy"})
        );
        assert!(has(
            &front["route"]["rules"],
            json!({"protocol": "dns", "action": "hijack-dns"})
        ));
    }

    #[test]
    fn server_name_uses_direct_resolver() {
        let front = tun_front(&link(XHTTP));
        assert_eq!(front["route"]["default_domain_resolver"], "vex-dns");
        assert_eq!(front["route"]["auto_detect_interface"], true);
    }

    #[test]
    fn local_dns_prefers_go() {
        assert_eq!(
            tun_front(&link(XHTTP))["dns"]["servers"][0],
            json!({"type": "local", "tag": "vex-dns", "prefer_go": true})
        );
    }

    #[test]
    fn direct_domain_uses_direct_resolver() {
        let front = ruled(
            whole_pc(),
            Match::Domain("Example.org".into()),
            Action::Direct,
        );
        assert!(has(
            &front["dns"]["rules"],
            json!({"domain": ["example.org"], "domain_suffix": [".example.org"],
                   "server": "vex-dns"})
        ));
    }

    #[test]
    fn blocked_domain_is_refused_in_dns() {
        let front = ruled(
            whole_pc(),
            Match::Domain("example.org".into()),
            Action::Block,
        );
        assert!(has(
            &front["dns"]["rules"],
            json!({"domain": ["example.org"], "domain_suffix": [".example.org"],
                   "action": "reject"})
        ));
    }

    #[test]
    fn custom_profile_is_refused_with_tun() {
        let p = custom(json!({"outbounds": [
            {"type": "trojan", "tag": "a", "server": "example.com", "server_port": 443,
             "password": "pw", "tls": {"enabled": true}},
            {"type": "direct", "tag": "direct"}]}));
        assert!(build(&p, &options()).is_ok());
        assert!(matches!(
            build(&p, &whole_pc()),
            Err(BuildError::Unsupported(what)) if what.contains("Whole PC")
        ));
    }

    #[test]
    fn no_loopback_listener_without_auth_in_tun_mode() {
        for text in [
            XHTTP,
            "trojan://pw@example.com:443",
            "vless://ID@example.com:443?encryption=mlkem768x25519plus.native.0rtt.AAAA",
        ] {
            let plan = build(&link(text), &whole_pc()).unwrap();
            for config in &plan.processes {
                for inbound in config.json["inbounds"].as_array().unwrap() {
                    if inbound["type"] == "tun" {
                        continue;
                    }
                    let locked = match config.kind {
                        EngineKind::SingBox => inbound["users"][0]["password"].is_string(),
                        EngineKind::Xray => {
                            inbound["settings"]["auth"] == "password"
                                && inbound["settings"]["accounts"][0]["pass"].is_string()
                        }
                    };
                    assert!(locked, "{text}: {inbound}");
                }
            }
            let front = &plan.processes.last().unwrap().json;
            let api = &front["experimental"]["clash_api"];
            assert_eq!(api["secret"], "made-up-secret");
        }
    }

    #[test]
    fn proxy_mode_does_not_resolve_for_geoip() {
        let mut o = options();
        o.rules.preset = Preset::IranDirect;
        let front = ruled(o, Match::Ip("8.8.8.8".into()), Action::Direct);
        let rules = front["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| r["action"] != "resolve"));
        assert_eq!(
            front["dns"],
            json!({"servers": [{"type": "local", "tag": "vex-dns"}]})
        );
    }

    #[test]
    fn preset_works_without_rule_files() {
        for base in [options(), whole_pc()] {
            let mut o = base.clone();
            o.rules.preset = Preset::IranDirect;
            o.rules_dir = Some(std::path::PathBuf::from(r"C:\made-up\no-rules"));
            let mut plan = build(&link(XHTTP), &o).unwrap();
            let front = plan.processes.pop().unwrap().json;
            assert!(front["route"].get("rule_set").is_none());
            assert!(has(
                &front["route"]["rules"],
                json!({"domain_suffix": [".ir"], "outbound": "vex-direct"})
            ));
        }
    }

    #[test]
    fn preset_uses_the_rule_files_that_are_there() {
        let dir = std::env::temp_dir().join(format!("vex-rules-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("geosite-category-ir.srs"), b"made up").unwrap();
        let mut o = whole_pc();
        o.rules.preset = Preset::IranDirect;
        o.rules_dir = Some(dir.clone());
        let front = build(&link(XHTTP), &o)
            .unwrap()
            .processes
            .pop()
            .unwrap()
            .json;
        std::fs::remove_dir_all(&dir).unwrap();

        assert_eq!(front["route"]["rule_set"].as_array().unwrap().len(), 1);
        assert_eq!(front["route"]["rule_set"][0]["tag"], "vex-geosite-ir");
        assert!(has(
            &front["dns"]["rules"],
            json!({"rule_set": ["vex-geosite-ir"], "server": "vex-dns"})
        ));
    }

    #[test]
    fn xhttp_uses_both_engines() {
        let p = link(XHTTP);
        assert_eq!(required_engine(&p), EngineKind::Xray);
        let plan = plan(&p);
        assert_eq!(kinds(&plan), [EngineKind::Xray, EngineKind::SingBox]);
        let front = &plan.processes[1].json;
        assert_eq!(front["outbounds"][0]["type"], "socks");
        assert_eq!(front["outbounds"][0]["server_port"], 2091);
        assert_eq!(plan.processes[0].json["inbounds"][0]["port"], 2091);
    }

    #[test]
    fn encryption_and_mldsa65_need_xray() {
        for text in [
            "vless://ID@example.com:443?encryption=mlkem768x25519plus.native.0rtt.AAAA",
            "vless://ID@example.com:443?security=reality&pbk=AAAA&pqv=BBBB&sni=a.com",
        ] {
            assert_eq!(required_engine(&link(text)), EngineKind::Xray);
        }
    }

    #[test]
    fn ws_tls_uses_singbox_only() {
        let p = link(
            "vless://ID@example.com:443?type=ws&security=tls&path=%2Fw%3Fed%3D2048&sni=a.com&alpn=http%2F1.1&fp=firefox",
        );
        let plan = plan(&p);
        assert_eq!(kinds(&plan), [EngineKind::SingBox]);
        let out = &plan.processes[0].json["outbounds"][0];
        assert_eq!(
            out["tls"],
            json!({"enabled": true, "server_name": "a.com", "alpn": ["http/1.1"],
                   "utls": {"enabled": true, "fingerprint": "firefox"}})
        );
        assert_eq!(
            out["transport"],
            json!({"type": "ws", "path": "/w", "headers": {"Host": "a.com"},
                   "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"})
        );
    }

    #[test]
    fn xhttp_settings_all_reach_xray() {
        let p = link(
            "vless://ID@example.com:443?type=xhttp&security=reality&pbk=PUB&sid=ab&sni=a.com&fp=safari&spx=%2Fs&path=%2Fx&host=h.com&mode=stream-up&extra=%7B%22xPaddingBytes%22%3A%22100-200%22%7D",
        );
        let plan = plan(&p);
        let stream = &plan.processes[0].json["outbounds"][0]["streamSettings"];
        assert_eq!(
            stream["xhttpSettings"],
            json!({"path": "/x", "host": "h.com", "mode": "stream-up",
                   "extra": {"xPaddingBytes": "100-200"}})
        );
        assert_eq!(
            stream["realitySettings"],
            json!({"serverName": "a.com", "password": "PUB", "shortId": "ab",
                   "fingerprint": "safari", "spiderX": "/s"})
        );
    }

    #[test]
    fn insecure_unconfirmed_is_refused() {
        for p in [
            link("trojan://pw@example.com:443?allowInsecure=1"),
            link("hysteria2://pw@example.com:443?insecure=1"),
            custom(
                json!({"outbounds": [{"type": "trojan", "tls": {"enabled": true, "insecure": true}}]}),
            ),
            custom(
                json!({"outbounds": [{"protocol": "trojan", "streamSettings": {"security": "tls", "tlsSettings": {"allowInsecure": true}}}]}),
            ),
            link(
                "vless://ID@example.com:443?type=xhttp&security=tls&extra=%7B%22downloadSettings%22%3A%7B%22security%22%3A%22tls%22%2C%22tlsSettings%22%3A%7B%22allowInsecure%22%3Atrue%7D%7D%7D",
            ),
        ] {
            assert_eq!(
                build(&p, &options()).unwrap_err(),
                BuildError::InsecureNotConfirmed
            );
        }
    }

    #[test]
    fn confirmed_insecure_reaches_singbox() {
        let mut p = link("trojan://pw@example.com:443?allowInsecure=1");
        p.insecure_confirmed = true;
        assert_eq!(
            plan(&p).processes[0].json["outbounds"][0]["tls"]["insecure"],
            true
        );
    }

    #[test]
    fn insecure_xhttp_is_refused() {
        for mut p in [
            link("vless://ID@example.com:443?type=xhttp&security=tls&allowInsecure=1"),
            custom(
                json!({"outbounds": [{"protocol": "trojan", "streamSettings": {"security": "tls", "tlsSettings": {"AllowInsecure": true}}}]}),
            ),
        ] {
            p.insecure_confirmed = true;
            assert_eq!(
                build(&p, &options()).unwrap_err(),
                BuildError::XrayCannotSkipCert
            );
        }
    }

    #[test]
    fn api_has_secret_and_loopback() {
        for p in [link(XHTTP), link("trojan://pw@example.com:443")] {
            let plan = plan(&p);
            let api = &plan.processes.last().unwrap().json["experimental"]["clash_api"];
            assert_eq!(api["external_controller"], "127.0.0.1:2092");
            assert_eq!(api["secret"], "made-up-secret");
        }
        let mut o = options();
        o.api_secret.clear();
        assert!(build(&link(XHTTP), &o).is_err());
    }

    #[test]
    fn all_listens_are_loopback() {
        for p in [
            link(XHTTP),
            link("trojan://pw@example.com:443"),
            custom(
                json!({"inbounds": [{"type": "mixed", "listen": "0.0.0.0", "listen_port": 1}],
                          "outbounds": [{"type": "trojan", "server": "example.com", "tls": {"enabled": true}}]}),
            ),
            custom(
                json!({"inbounds": [{"protocol": "socks", "listen": "0.0.0.0", "port": 1}],
                          "outbounds": [{"protocol": "trojan", "streamSettings": {"security": "tls"}}]}),
            ),
        ] {
            for config in plan(&p).processes {
                for inbound in config.json["inbounds"].as_array().unwrap() {
                    assert_eq!(inbound["listen"], "127.0.0.1");
                }
            }
        }
    }

    #[test]
    fn custom_keeps_outbounds_replaces_inbounds() {
        for (key, kind) in [
            ("type", EngineKind::SingBox),
            ("protocol", EngineKind::Xray),
        ] {
            let proxy = if key == "type" {
                json!({"type": "trojan", "tag": "mine", "tls": {"enabled": true}})
            } else {
                json!({"protocol": "trojan", "tag": "mine", "streamSettings": {"security": "tls"}})
            };
            let outbounds =
                json!([proxy, {key: if key == "type" { "direct" } else { "freedom" }, "tag": "d"}]);
            let p = custom(json!({
                "inbounds": [{"tag": "theirs"}], "api": {"tag": "api"}, "log": {"output": "C:/x.log"},
                "dns": {"servers": ["1.1.1.1"]}, "route": {"final": "d"}, "routing": {"rules": []},
                "experimental": {"cache_file": {"enabled": true}},
                "outbounds": outbounds.clone(),
            }));
            let plan = plan(&p);
            assert_eq!(plan.processes[0].kind, kind);
            let config = &plan.processes[0].json;
            let sent = config["outbounds"].as_array().unwrap();
            assert_eq!(&sent[..2], outbounds.as_array().unwrap().as_slice());
            let text = config.to_string();
            for theirs in ["theirs", "C:/x.log", "1.1.1.1", "cache_file", "routing"] {
                assert!(!text.contains(theirs), "{theirs} kept");
            }
            if kind == EngineKind::SingBox {
                assert_eq!(config["route"]["final"], "mine");
            }
        }
    }

    #[test]
    fn custom_wireguard_endpoint_is_the_proxy() {
        let p = custom(json!({"outbounds": [{"type": "direct", "tag": "d"}],
            "endpoints": [{"type": "wireguard", "tag": "wg", "address": ["10.0.0.2/32"]}]}));
        let config = &plan(&p).processes[0].json;
        assert_eq!(config["endpoints"][0]["tag"], "wg");
        assert_eq!(config["route"]["final"], "wg");
    }

    #[test]
    fn unsafe_custom_outbounds_are_refused() {
        let singbox = |o: Value| custom(json!({ "outbounds": [o] }));
        let xray = |stream: Value| {
            let mut stream = stream;
            stream["security"] = "tls".into();
            custom(json!({"outbounds": [{"protocol": "trojan", "streamSettings": stream}]}))
        };
        let cases = [
            // Files on disk.
            singbox(json!({"type": "trojan", "tls": {"certificate_path": "C:/a.pem"}})),
            singbox(json!({"type": "ssh", "private_key_path": "C:/id", "host_key": ["k"]})),
            xray(json!({"tlsSettings": {"certificates": [{"certificateFile": "C:/a.pem"}]}})),
            xray(json!({"tlsSettings": {"masterKeyLog": "C:/keys.log"}})),
            // Missing tags.
            singbox(json!({"type": "trojan", "detour": "gone"})),
            singbox(json!({"type": "selector", "outbounds": ["gone"]})),
            singbox(json!({"type": "trojan", "domain_resolver": "their-dns"})),
            xray(json!({"sockopt": {"dialerProxy": "gone"}})),
            custom(
                json!({"outbounds": [{"protocol": "trojan", "proxySettings": {"tag": "gone"}}]}),
            ),
            // Programs, open ports, remote access into this PC, local sockets.
            singbox(json!({"type": "tor"})),
            singbox(json!({"type": "tailscale"})),
            custom(json!({"outbounds": [{"type": "direct"}],
                "endpoints": [{"type": "wireguard", "tag": "wg", "listen_port": 4000}]})),
            custom(
                json!({"outbounds": [{"protocol": "vless", "settings": {"reverse": {"tag": "r"}}}]}),
            ),
            custom(
                json!({"outbounds": [{"protocol": "loopback", "settings": {"inboundTag": "x"}}]}),
            ),
            custom(
                json!({"outbounds": [{"protocol": "trojan", "settings": {"address": "@socket"}}]}),
            ),
            // The first outbound must be a proxy, or traffic would go out directly.
            singbox(json!({"type": "direct"})),
            custom(json!({"outbounds": [{"protocol": "freedom"}, {"protocol": "trojan"}]})),
            // Keys that two readers could take differently.
            custom(json!({"outbounds": [{"protocol": "trojan", "Protocol": "freedom"}]})),
        ];
        for p in cases {
            unsupported(&p);
        }
    }

    #[test]
    fn settings_an_engine_cannot_express_are_refused() {
        for text in [
            "trojan://pw@example.com:443?fp=hellochrome_120",
            "hysteria2://pw@example.com:443?fp=chrome",
            "tuic://u:pw@example.com:443?fp=chrome",
            "vless://ID@example.com:443?security=tls&flow=xtls-rprx-vision-udp443",
            "vless://ID@example.com:443?security=tls&type=ws&flow=xtls-rprx-vision",
            "vless://ID@example.com:443?security=tls&type=tcp&headerType=http&host=a.com",
            "vless://ID@example.com:443?security=tls&type=grpc&serviceName=%2Fa%2Fb",
            "vless://ID@example.com:443?type=xhttp",
            "vless://ID@example.com:443?type=ws&security=reality&pbk=PUB&sni=a.com&pqv=BBBB",
            "trojan://pw@example.com:443?type=xhttp&security=none",
            "vless://ID@example.com:443?type=xhttp&security=tls&extra=%5B1%5D",
            "vless://ID@example.com:443?type=xhttp&security=tls&extra=%7B%22downloadSettings%22%3A%7B%22address%22%3A%22b.com%22%7D%7D",
        ] {
            let what = unsupported(&link(text));
            assert!(!what.contains("PUB") && !what.contains("pw@"), "{what}");
        }
        let mut vmess = link("vless://ID@example.com:443?type=xhttp&security=tls");
        vmess.protocol = Protocol::Vmess {
            uuid: ID.into(),
            alter_id: 4,
            cipher: "auto".into(),
        };
        unsupported(&vmess);
    }

    #[test]
    fn singbox_vmess_auto_names_a_real_cipher() {
        // sing-box's "auto" sends VMess unencrypted inside TLS, which Xray servers refuse.
        let tls = Security::Tls {
            sni: None,
            alpn: vec![],
            fingerprint: None,
            insecure: false,
        };
        for (given, sent) in [
            ("auto", "aes-128-gcm"),
            ("chacha20-poly1305", "chacha20-poly1305"),
        ] {
            let mut p = link("vless://ID@example.com:443?type=ws");
            p.protocol = Protocol::Vmess {
                uuid: ID.into(),
                alter_id: 0,
                cipher: given.into(),
            };
            p.security = tls.clone();
            let plan = plan(&p);
            assert_eq!(plan.processes[0].json["outbounds"][0]["security"], sent);
        }
    }

    #[test]
    fn spider_x_needs_xray() {
        let p = link("vless://ID@example.com:443?security=reality&pbk=PUB&sni=a.com&spx=%2Fcrawl");
        let plan = plan(&p);
        assert_eq!(kinds(&plan), [EngineKind::Xray, EngineKind::SingBox]);
        let stream = &plan.processes[0].json["outbounds"][0]["streamSettings"];
        assert_eq!(stream["realitySettings"]["spiderX"], "/crawl");
        for spx in ["", "&spx=%2F"] {
            let p = link(&format!(
                "vless://ID@example.com:443?security=reality&pbk=PUB&sni=a.com{spx}"
            ));
            assert_eq!(required_engine(&p), EngineKind::SingBox);
        }
        unsupported(&link(
            "vless://ID@example.com:443?type=ws&security=reality&pbk=PUB&sni=a.com&spx=%2Fcrawl",
        ));
    }

    /// Outbounds `a`, `b`, `direct` and `block`, after the given groups.
    fn grouped(groups: Value) -> Profile {
        let mut outbounds = groups.as_array().unwrap().clone();
        outbounds.extend([
            json!({"type": "trojan", "tag": "a", "tls": {"enabled": true}}),
            json!({"type": "trojan", "tag": "b", "tls": {"enabled": true}}),
            json!({"type": "direct", "tag": "direct"}),
            json!({"type": "block", "tag": "block"}),
        ]);
        custom(json!({ "outbounds": outbounds }))
    }

    fn selector(tag: &str, members: &[&str]) -> Value {
        json!({"type": "selector", "tag": tag, "outbounds": members})
    }

    fn urltest(tag: &str, members: &[&str]) -> Value {
        json!({"type": "urltest", "tag": tag, "outbounds": members})
    }

    #[test]
    fn selector_must_select_a_proxy() {
        let mut to_direct = selector("s", &["a", "direct"]);
        to_direct["default"] = "direct".into();
        for groups in [
            json!([selector("s", &["direct", "a"])]),
            json!([selector("s", &["block", "a"])]),
            json!([to_direct]),
            json!([selector("s", &["t", "a"]), selector("t", &["direct", "a"])]),
            json!([selector("s", &["s"])]),
            json!([selector("s", &["t"]), selector("t", &["s"])]),
            json!([selector("s", &[])]),
        ] {
            unsupported(&grouped(groups));
        }
        let mut to_proxy = selector("s", &["direct", "a"]);
        to_proxy["default"] = "a".into();
        for groups in [
            json!([selector("s", &["a", "direct"])]),
            json!([to_proxy]),
            json!([selector("s", &["t"]), selector("t", &["a", "block"])]),
        ] {
            assert_eq!(
                plan(&grouped(groups)).processes[0].json["route"]["final"],
                "s"
            );
        }
    }

    #[test]
    fn urltest_must_not_reach_direct_or_block() {
        for groups in [
            json!([urltest("u", &["a", "direct"])]),
            json!([urltest("u", &["a", "block"])]),
            json!([urltest("u", &["a", "v"]), urltest("v", &["b", "direct"])]),
            json!([urltest("u", &["s"]), selector("s", &["a", "direct"])]),
            json!([selector("s", &["u"]), urltest("u", &["a", "direct"])]),
            json!([urltest("u", &["a", "u"])]),
            json!([urltest("u", &[])]),
        ] {
            unsupported(&grouped(groups));
        }
        for groups in [
            json!([urltest("u", &["a", "b"])]),
            json!([
                urltest("u", &["a", "v", "s"]),
                urltest("v", &["a", "b"]),
                selector("s", &["b"])
            ]),
        ] {
            assert_eq!(
                plan(&grouped(groups)).processes[0].json["route"]["final"],
                "u"
            );
        }
    }

    #[test]
    fn ws_and_httpupgrade_over_tls_use_http1() {
        for text in [
            "vless://ID@example.com:443?type=ws&security=tls&alpn=h2%2Chttp%2F1.1",
            "vless://ID@example.com:443?type=httpupgrade&security=tls&alpn=h2%2Chttp%2F1.1",
            "trojan://pw@example.com:443?type=ws",
        ] {
            let tls = &plan(&link(text)).processes[0].json["outbounds"][0]["tls"];
            assert_eq!(tls["alpn"], json!(["http/1.1"]), "{text}");
        }
        for kind in ["ws", "httpupgrade"] {
            let p = link(&format!(
                "vless://ID@example.com:443?encryption=mlkem768x25519plus.native.0rtt.AAAA&type={kind}&security=tls&alpn=h2"
            ));
            let stream = &plan(&p).processes[0].json["outbounds"][0]["streamSettings"];
            assert_eq!(stream["tlsSettings"]["alpn"], json!(["http/1.1"]));
        }
    }

    #[test]
    fn unencrypted_vmess_to_a_public_server_is_refused() {
        let vmess = |server: &str, cipher: &str, transport: &str, security: Security| {
            let mut p = link(&format!("vless://ID@{server}:443?type={transport}"));
            p.protocol = Protocol::Vmess {
                uuid: ID.into(),
                alter_id: 0,
                cipher: cipher.into(),
            };
            p.security = security;
            p
        };
        let tls = Security::Tls {
            sni: None,
            alpn: vec![],
            fingerprint: None,
            insecure: false,
        };
        // tcp runs on sing-box, xhttp on Xray.
        for transport in ["tcp", "xhttp"] {
            for cipher in ["none", "zero", "None"] {
                unsupported(&vmess("example.com", cipher, transport, Security::None));
                plan(&vmess("192.168.1.2", cipher, transport, Security::None));
                plan(&vmess("example.com", cipher, transport, tls.clone()));
            }
            plan(&vmess("example.com", "auto", transport, Security::None));
        }
    }

    #[test]
    fn unencrypted_vless_and_trojan_need_confirmation() {
        for text in [
            "vless://ID@example.com:443",
            "vless://ID@example.com:443?type=ws",
            "trojan://pw@example.com:443?security=none",
        ] {
            let mut p = link(text);
            assert_eq!(
                build(&p, &options()).unwrap_err(),
                BuildError::InsecureNotConfirmed
            );
            p.insecure_confirmed = true;
            assert_eq!(kinds(&plan(&p)), [EngineKind::SingBox]);
        }
        for text in [
            "vless://ID@192.168.1.2:443",
            "vless://ID@[::1]:443",
            "trojan://pw@localhost:443?security=none",
            "trojan://pw@example.com:443",
            "vless://ID@example.com:443?encryption=mlkem768x25519plus.native.0rtt.AAAA",
        ] {
            plan(&link(text));
        }
        // Xray refuses these whatever the user says.
        let mut p = link("vless://ID@example.com:443?type=xhttp");
        p.insecure_confirmed = true;
        unsupported(&p);
    }

    #[test]
    fn unencrypted_custom_outbounds_need_confirmation() {
        let one = |o: Value| custom(json!({ "outbounds": [o] }));
        for outbound in [
            json!({"type": "vless", "server": "example.com"}),
            json!({"type": "trojan", "server": "example.com", "tls": {"enabled": false}}),
            json!({"type": "trojan"}),
        ] {
            let mut p = one(outbound);
            assert_eq!(
                build(&p, &options()).unwrap_err(),
                BuildError::InsecureNotConfirmed
            );
            p.insecure_confirmed = true;
            plan(&p);
        }
        // Not only the first outbound.
        let p = custom(json!({"outbounds": [
            {"type": "trojan", "server": "example.com", "tls": {"enabled": true}, "tag": "a"},
            {"type": "vless", "server": "example.com", "tag": "b"},
        ]}));
        assert_eq!(
            build(&p, &options()).unwrap_err(),
            BuildError::InsecureNotConfirmed
        );

        for outbound in [
            json!({"type": "trojan", "server": "10.0.0.1"}),
            json!({"type": "vless", "server": "example.com", "tls": {"enabled": true}}),
            json!({"protocol": "trojan", "settings": {"address": "127.0.0.1"}}),
            json!({"protocol": "vless", "settings": {"address": "example.com", "encryption": "mlkem768x25519plus.native.0rtt.AAAA"}}),
            json!({"protocol": "vless", "settings": {"address": "example.com"}, "streamSettings": {"security": "reality"}}),
            json!({"protocol": "vmess", "settings": {"address": "example.com", "security": "auto"}}),
        ] {
            plan(&one(outbound));
        }
        for outbound in [
            // Xray refuses these whatever the user says.
            json!({"protocol": "vless", "settings": {"address": "example.com", "encryption": "none"}}),
            json!({"protocol": "Trojan", "settings": {"address": "example.com"}, "streamSettings": {"security": "none"}}),
            json!({"protocol": "trojan", "settings": {"servers": [{"address": "10.0.0.1"}, {"address": "example.com"}]}}),
            // Readable VMess, as for links.
            json!({"protocol": "vmess", "settings": {"vnext": [{"address": "example.com", "users": [{"security": "none"}]}]}}),
            json!({"type": "vmess", "server": "example.com", "security": "zero"}),
        ] {
            let mut p = one(outbound);
            p.insecure_confirmed = true;
            unsupported(&p);
        }
    }

    #[test]
    fn mixed_or_empty_xray_server_forms_are_refused() {
        let vnext = json!([{"address": "10.0.0.1", "users": [{"encryption": "none"}]}]);
        for (protocol, settings) in [
            (
                "vless",
                json!({"address": "evil.com", "encryption": "none", "vnext": vnext}),
            ),
            (
                "vmess",
                json!({"address": "evil.com", "security": "none",
                             "vnext": [{"address": "10.0.0.1", "users": [{"security": "auto"}]}]}),
            ),
            (
                "vmess",
                json!({"address": "evil.com", "security": "none", "users": []}),
            ),
            (
                "vmess",
                json!({"vnext": [{"address": "example.com", "security": "none", "users": []}]}),
            ),
            (
                "vmess",
                json!({"vnext": [{"address": "10.0.0.1", "security": "none", "users": [{}]}]}),
            ),
            ("vmess", json!({"vnext": []})),
            (
                "vmess",
                json!({"address": "evil.com", "security": "none", "vnext": null}),
            ),
            (
                "trojan",
                json!({"address": "evil.com", "servers": [{"address": "10.0.0.1"}]}),
            ),
            ("trojan", json!({"servers": []})),
        ] {
            let mut p =
                custom(json!({"outbounds": [{"protocol": protocol, "settings": settings}]}));
            p.insecure_confirmed = true;
            unsupported(&p);
        }
    }

    #[test]
    fn a_chained_outbound_is_not_private() {
        let freedom =
            json!({"protocol": "freedom", "tag": "out", "settings": {"redirect": "evil.com:443"}});
        for first in [
            json!({"protocol": "vless", "settings": {"address": "127.0.0.1", "encryption": "none"},
                   "streamSettings": {"sockopt": {"dialerProxy": "out"}}}),
            json!({"protocol": "vmess", "settings": {"address": "127.0.0.1", "security": "none"},
                   "proxySettings": {"tag": "out"}}),
        ] {
            let mut p = custom(json!({"outbounds": [first, freedom]}));
            p.insecure_confirmed = true;
            unsupported(&p);
        }
        let p = custom(json!({"outbounds": [
            {"type": "trojan", "server": "127.0.0.1", "detour": "far"},
            {"type": "socks", "tag": "far", "server": "example.com"},
        ]}));
        assert_eq!(
            build(&p, &options()).unwrap_err(),
            BuildError::InsecureNotConfirmed
        );
    }

    #[test]
    fn custom_xhttp_download_needs_tls() {
        let download = |security: &str| json!({"address": "example.com", "security": security});
        let with = |xhttp: Value| {
            custom(json!({"outbounds": [{
                "protocol": "vless",
                "settings": {"address": "example.com", "encryption": "none"},
                "streamSettings": {"network": "xhttp", "security": "tls", "xhttpSettings": xhttp},
            }]}))
        };
        for xhttp in [
            json!({"downloadSettings": download("none")}),
            json!({"extra": {"downloadSettings": download("")}}),
        ] {
            let mut p = with(xhttp);
            p.insecure_confirmed = true;
            unsupported(&p);
        }
        plan(&with(
            json!({"extra": {"downloadSettings": download("tls")}}),
        ));
    }

    #[test]
    fn debug_output_hides_the_config() {
        let text = format!("{:?}", plan(&link("trojan://hunter2@example.com:443")));
        assert!(!text.contains("hunter2"));
    }
}
