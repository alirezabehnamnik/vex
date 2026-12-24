//! Every combination must pass the engine's check command, which neither starts anything nor connects. All keys are made up.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};
use uuid::Uuid;
use vex_core::config::share::{ShareOptions, Upstream, build_share};
use vex_core::config::{EngineConfig, RunOptions, RunPlan, TunOptions, build, phone_probe};
use vex_core::engine::{Runner, Running};
use vex_core::import::parse_many;
use vex_core::links::parse_link;
use vex_core::model::{EngineKind, Profile};
use vex_core::rules::{Action, App, AppMode, Match, Preset, Rule, Rules};
use vex_core::usage::{Accumulator, Tally, watch_usage};

const ID: &str = "11111111-1111-1111-1111-111111111111";

fn engine(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../engines")
        .join(name)
}

fn run(name: &str, args: &[&str]) -> String {
    let out = Command::new(engine(name))
        .args(args)
        .output()
        .expect("engine binary");
    assert!(out.status.success(), "{name} {args:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// The value after `label:` in a key generator's output.
fn field(output: &str, label: &str) -> String {
    let line = output.lines().find(|l| l.starts_with(label)).expect(label);
    line.split_once(':').unwrap().1.trim().to_string()
}

struct Keys {
    reality: String,
    mldsa65: String,
    encryption: String,
    wg_private: String,
    wg_public: String,
}

fn keys() -> Keys {
    let x25519 = run("xray.exe", &["x25519"]);
    let vlessenc = run("xray.exe", &["vlessenc"]);
    let line = vlessenc
        .lines()
        .find(|l| l.contains("\"encryption\""))
        .unwrap();
    let wg = run("sing-box.exe", &["generate", "wg-keypair"]);
    Keys {
        reality: field(&x25519, "Password"),
        mldsa65: field(&run("xray.exe", &["mldsa65"]), "Verify"),
        encryption: line.split('"').nth(3).unwrap().to_string(),
        wg_private: field(&wg, "PrivateKey"),
        wg_public: field(&wg, "PublicKey"),
    }
}

fn check(config: &EngineConfig) -> Result<(), String> {
    let (name, args): (_, &[&str]) = match config.kind {
        EngineKind::SingBox => ("sing-box.exe", &["check", "-c", "stdin"]),
        EngineKind::Xray => ("xray.exe", &["run", "-test", "-c", "stdin:"]),
    };
    let mut child = Command::new(engine(name))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("engine binary");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(config.json.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    if out.status.success() {
        return Ok(());
    }
    Err(format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ))
}

fn options() -> RunOptions {
    RunOptions {
        mixed_port: 2090,
        xray_port: 2091,
        api_port: 2092,
        api_secret: "made-up-secret".into(),
        ..Default::default()
    }
}

fn egress(port: u16) -> TunOptions {
    TunOptions {
        egress_port: port,
        egress_user: "made-up-user".into(),
        egress_pass: "made-up-pass".into(),
    }
}

/// `%`-encodes a query value.
fn enc(text: &str) -> String {
    text.bytes().map(|b| format!("%{b:02X}")).collect()
}

fn links(k: &Keys) -> Vec<String> {
    let reality = format!(
        "security=reality&pbk={}&sid=0123abcd&sni=a.com&fp=chrome",
        k.reality
    );
    let pq = format!("{reality}&pqv={}", k.mldsa65);
    let tls = "security=tls&sni=a.com&alpn=h2%2Chttp%2F1.1&fp=chrome";
    let extra = enc(&json!({
        "xPaddingBytes": "100-1000",
        "xmux": {"maxConcurrency": "16-32"},
        "downloadSettings": {"address": "b.example.com", "port": 443, "network": "xhttp",
            "security": "tls", "tlsSettings": {"serverName": "a.com"},
            "xhttpSettings": {"path": "/x"}},
    })
    .to_string());
    let encryption = &k.encryption;

    let mut links = Vec::new();
    let transports = [
        "type=tcp",
        "type=ws&path=%2Fw%3Fed%3D2048&host=h.com",
        "type=grpc&serviceName=svc",
        "type=httpupgrade&path=%2Fu&host=h.com",
    ];
    for base in [
        format!("vless://{ID}@example.com:443"),
        "trojan://pw@example.com:443".into(),
    ] {
        for transport in transports {
            for security in ["security=none", tls, "security=tls", &reality] {
                links.push(format!("{base}?{transport}&{security}"));
            }
        }
        links.push(format!(
            "{base}?type=tcp&headerType=http&host=a.com%2Cb.com&path=%2F&security=none"
        ));
        for security in [tls, "security=tls", &reality] {
            for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
                links.push(format!(
                    "{base}?type=xhttp&path=%2Fx&host=h.com&mode={mode}&{security}"
                ));
            }
        }
        links.push(format!("{base}?type=xhttp&path=%2Fx&extra={extra}&{tls}"));
        for transport in [
            "type=tcp",
            "type=grpc&serviceName=svc",
            "type=xhttp&path=%2Fx",
        ] {
            links.push(format!("{base}?{transport}&{pq}"));
            links.push(format!("{base}?{transport}&{reality}&spx=%2Fcrawl"));
        }
    }
    links.push(format!(
        "vless://{ID}@example.com:443?flow=xtls-rprx-vision&{tls}"
    ));
    links.push(format!(
        "vless://{ID}@example.com:443?flow=xtls-rprx-vision&{reality}"
    ));
    links.push(format!(
        "vless://{ID}@example.com:443?flow=xtls-rprx-vision&{pq}"
    ));
    // VLESS Encryption runs in Xray with every transport.
    for transport in transports.iter().copied().chain(["type=xhttp&path=%2Fx"]) {
        links.push(format!(
            "vless://{ID}@example.com:443?encryption={encryption}&{transport}&{tls}"
        ));
    }
    links.push(format!(
        "vless://{ID}@example.com:443?encryption={encryption}"
    ));
    links.push(format!(
        "vless://{ID}@example.com:443?encryption={encryption}&type=tcp&headerType=http&host=a.com&{tls}"
    ));

    // VMess: every cipher and transport on sing-box, XHTTP on Xray.
    let vmess = |net: &str, tls: &str, cipher: &str, kind: &str| {
        use base64::Engine as _;
        let data = json!({"add": "example.com", "port": 443, "id": ID, "aid": 0, "scy": cipher,
            "net": net, "type": kind, "path": if net == "grpc" { "p" } else { "/p" }, "tls": tls, "sni": "a.com",
            "host": if net == "grpc" { "" } else { "h.com" }});
        format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(data.to_string())
        )
    };
    for net in ["tcp", "ws", "grpc", "httpupgrade", "xhttp"] {
        for security in ["", "tls"] {
            links.push(vmess(net, security, "auto", "none"));
        }
    }
    for cipher in ["none", "zero", "aes-128-gcm", "chacha20-poly1305"] {
        links.push(vmess("tcp", "tls", cipher, "none"));
    }
    links.push(vmess("tcp", "", "auto", "http"));

    for method in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
        links.push(format!("ss://{method}:pw@example.com:8388"));
    }
    links.push(format!(
        "ss://2022-blake3-aes-128-gcm:{}@example.com:8388",
        enc("AAAAAAAAAAAAAAAAAAAAAA==")
    ));
    links.push("hysteria2://pw@example.com:443?sni=a.com&alpn=h3".into());
    links.push("hysteria2://pw@example.com:443?obfs=salamander&obfs-password=made-up".into());
    for congestion in ["cubic", "new_reno", "bbr"] {
        links.push(format!(
            "tuic://{ID}:pw@example.com:443?congestion_control={congestion}&alpn=h3"
        ));
    }
    links.push("anytls://pw@example.com:443?sni=a.com&fp=chrome".into());
    links.push(format!(
        "wireguard://{}@example.com:51820?publickey={}&address=10.0.0.2%2F32%2Cfd00%3A%3A2%2F128&reserved=1%2C2%2C3&mtu=1280",
        enc(&k.wg_private),
        enc(&k.wg_public)
    ));
    links
}

fn customs(k: &Keys) -> Vec<Profile> {
    let singbox = json!({
        "inbounds": [{"type": "tun"}],
        "outbounds": [
            {"type": "selector", "tag": "pick", "outbounds": ["a", "direct"], "default": "a"},
            {"type": "trojan", "tag": "a", "server": "example.com", "server_port": 443,
             "password": "pw", "tls": {"enabled": true}, "detour": "direct"},
            {"type": "direct", "tag": "direct", "bind_interface": "made-up"},
        ],
    });
    let wireguard = json!({
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "endpoints": [{"type": "wireguard", "tag": "wg", "address": ["10.0.0.2/32"],
            "private_key": k.wg_private, "peers": [{"address": "example.com", "port": 51820,
            "public_key": k.wg_public, "allowed_ips": ["0.0.0.0/0"]}]}],
    });
    let xray = json!({
        "inbounds": [{"protocol": "http", "listen": "0.0.0.0", "port": 1}],
        "outbounds": [
            {"protocol": "vless", "tag": "proxy", "settings": {"address": "example.com", "port": 443,
             "id": ID, "encryption": "none"}, "streamSettings": {"network": "raw", "security": "tls",
             "sockopt": {"dialerProxy": "direct"}}},
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "block"},
        ],
    });
    [singbox, wireguard, xray]
        .map(|c| parse_many(&c.to_string()).profiles.remove(0))
        .into()
}

/// The plain VLESS and Trojan cases are confirmed by the user.
fn confirmed(mut p: Profile) -> Profile {
    p.insecure_confirmed = true;
    p
}

#[test]
fn every_combination_passes_engine_check() {
    check_all(&options(), true);
}

/// A rule of every kind, and the Iranian preset with its files if the fetch
/// script has put them there.
fn ruled() -> Rules {
    let rule = |target, action| Rule {
        id: Uuid::new_v4(),
        target,
        action,
        enabled: true,
    };
    Rules {
        preset: Preset::IranDirect,
        app_mode: AppMode::Only,
        apps: vec![App {
            path: r"C:\Made Up (x86)\game.exe".into(),
            on: true,
        }],
        custom: vec![
            rule(
                Match::App(r"C:\Made Up (x86)\app-1.2.3\a+b.exe".into()),
                Action::Vpn,
            ),
            rule(Match::Domain("blocked.example".into()), Action::Block),
            rule(Match::Domain("direct.example".into()), Action::Direct),
            rule(Match::Ip("203.0.113.0/24".into()), Action::Vpn),
        ],
    }
}

/// `sing-box check` only: a TUN config is never run.
#[test]
fn every_combination_passes_engine_check_with_tun() {
    let o = RunOptions {
        rules: ruled(),
        rules_dir: Some(engine("rules")),
        engine_dir: std::path::absolute(engine("")).unwrap(),
        tun: Some(egress(2093)),
        ..options()
    };
    check_all(&o, false);
}

/// The phone runs the same engines, so their check speaks for its configs too.
#[test]
fn every_combination_passes_engine_check_on_a_phone() {
    let app = |package: &str| Match::App(package.into());
    let mut rules = ruled();
    for app in &mut rules.apps {
        app.path = "com.example.game".into();
    }
    rules.custom[0].target = app("com.example.browser");
    let mut o = RunOptions {
        phone: true,
        rules,
        rules_dir: Some(engine("rules")),
        tun: Some(egress(2093)),
        ..options()
    };
    check_all(&o, true);
    o.rules.app_mode = AppMode::Except;
    check_all(&o, true);
}

/// Custom profiles are left out of Whole PC mode. On a phone, the config of a
/// delay test is checked as well.
fn check_all(o: &RunOptions, with_custom: bool) {
    let k = keys();
    let profiles: Vec<(String, Profile)> = links(&k)
        .into_iter()
        .map(|l| {
            (
                l.clone(),
                confirmed(parse_link(&l).unwrap_or_else(|e| panic!("{e}: {l}"))),
            )
        })
        .chain(
            customs(&k)
                .into_iter()
                .filter(|_| with_custom)
                .enumerate()
                .map(|(i, p)| (format!("custom {i}"), p)),
        )
        .collect();
    let mut failures = Vec::new();
    for (label, profile) in &profiles {
        let probe = o.phone.then(|| phone_probe(profile, o));
        for plan in [Some(build(profile, o)), probe].into_iter().flatten() {
            match plan {
                Ok(plan) => {
                    for config in &plan.processes {
                        if let Err(error) = check(config) {
                            failures.push(format!("{label}\n{error}\n{}", config.json));
                        }
                    }
                }
                Err(error) => failures.push(format!("{label}\n{error}")),
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} failed:\n{}",
        failures.len(),
        profiles.len(),
        failures
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n\n")
    );
}

/// Guards the test above: a check command that accepts anything proves nothing.
#[test]
fn engine_checks_reject_a_bad_config() {
    for kind in [EngineKind::SingBox, EngineKind::Xray] {
        let json = json!({"outbounds": [{"type": "nope", "protocol": "nope"}]});
        assert!(check(&EngineConfig { kind, json }).is_err());
    }
}

// The tests below run the engines on loopback only, never with a TUN inbound.

fn free_port() -> u16 {
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.local_addr().unwrap().port()
}

fn run_options() -> RunOptions {
    RunOptions {
        mixed_port: free_port(),
        xray_port: free_port(),
        api_port: free_port(),
        api_secret: "made-up-secret".into(),
        engine_dir: std::path::absolute(engine("")).unwrap(),
        ..Default::default()
    }
}

/// A web server that answers `ok` to everything.
fn web() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for socket in listener.incoming() {
            let Ok(mut socket) = socket else { continue };
            thread::spawn(move || {
                let mut request = Vec::new();
                let mut buffer = [0; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut buffer) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buffer[..n]),
                    }
                }
                let _ = socket.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    port
}

/// An Xray VLESS server; whatever it is asked for goes to `web`.
fn vless_server(web: u16, port: u16, stream: Value) -> Running {
    // The start waits for a TCP port, and HTTP/3 listens on UDP only.
    let ready = free_port();
    let json = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": { "clients": [{ "id": ID }], "decryption": "none" },
            "streamSettings": stream,
        }, {
            "listen": "127.0.0.1", "port": ready, "protocol": "dokodemo-door",
            "settings": { "address": "127.0.0.1", "port": web, "network": "tcp" },
        }],
        "outbounds": [{ "protocol": "freedom", "settings": {
            "redirect": format!("127.0.0.1:{web}"),
            "finalRules": [{ "action": "allow" }],
        }}],
    });
    let plan = RunPlan {
        processes: vec![EngineConfig {
            kind: EngineKind::Xray,
            json,
        }],
        ready_port: ready,
    };
    let o = RunOptions {
        xray_port: ready,
        ..run_options()
    };
    Runner::new().start(&plan, &engine(""), &o).unwrap()
}

fn fetch(curl: &Path, proxy: u16) -> String {
    let out = Command::new(curl)
        .args(["-s", "-f", "--max-time", "20", "--noproxy", "", "-x"])
        .arg(format!("http://127.0.0.1:{proxy}"))
        .arg("http://app-test.invalid/")
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn system_curl() -> PathBuf {
    PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\curl.exe")
}

/// Xray cannot skip certificate checks, so the made-up one is made trusted.
fn trust(value: &mut Value, certificate: &Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(|v| trust(v, certificate)),
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                trust(value, certificate);
                if key == "tlsSettings" {
                    value["certificates"] =
                        json!([{ "usage": "verify", "certificate": certificate }]);
                    value["disableSystemRoot"] = true.into();
                }
            }
        }
        _ => {}
    }
}

/// The server name only resolves in sing-box, so a request succeeds only if Xray dials through the egress port.
fn through_egress(alpn: &str, separate_download: bool) -> String {
    const NAME: &str = "vex-server.invalid";
    let out = run("xray.exe", &["tls", "cert", &format!("--domain={NAME}")]);
    let pair: Value = serde_json::from_str(&out).unwrap();
    let port = free_port();
    let _server = vless_server(
        web(),
        port,
        json!({
            "network": "xhttp", "security": "tls",
            "tlsSettings": { "alpn": [alpn], "certificates": [
                { "certificate": pair["certificate"], "key": pair["key"] },
            ]},
            "xhttpSettings": { "path": "/x" },
        }),
    );
    let mut link = format!(
        "vless://{ID}@{NAME}:{port}?type=xhttp&path=%2Fx&security=tls&sni={NAME}&alpn={}",
        enc(alpn)
    );
    if separate_download {
        let extra = json!({ "downloadSettings": {
            "address": NAME, "port": port, "network": "xhttp", "security": "tls",
            "tlsSettings": { "serverName": NAME, "alpn": [alpn] },
            "xhttpSettings": { "path": "/x" },
        }});
        link.push_str(&format!(
            "&mode=packet-up&extra={}",
            enc(&extra.to_string())
        ));
    }
    let o = RunOptions {
        tun: Some(egress(free_port())),
        ..run_options()
    };
    let mut plan = build(&parse_link(&link).unwrap(), &o).unwrap();
    for config in &mut plan.processes {
        let json = &mut config.json;
        if config.kind == EngineKind::Xray {
            trust(json, &pair["certificate"]);
            continue;
        }
        let inbounds = json["inbounds"].as_array_mut().unwrap();
        inbounds.retain(|i| i["type"] != "tun");
        inbounds.push(json!({ "type": "mixed", "tag": "test-in",
            "listen": "127.0.0.1", "listen_port": o.mixed_port }));
        json["dns"]["servers"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "type": "hosts", "tag": "test-hosts",
                    "predefined": { NAME: ["127.0.0.1"] } }));
        json["route"]["default_domain_resolver"] = "test-hosts".into();
    }
    plan.ready_port = o.mixed_port;
    let _running = Runner::new().start(&plan, &engine(""), &o).unwrap();
    fetch(&system_curl(), o.mixed_port)
}

#[test]
fn xray_reaches_server_only_through_egress() {
    for alpn in ["http/1.1", "h2", "h3"] {
        for separate_download in [false, true] {
            let got = through_egress(alpn, separate_download);
            assert_eq!(got, "ok", "{alpn}, separate download: {separate_download}");
        }
    }
}

#[test]
fn app_rule_works_in_system_proxy_mode() {
    let port = free_port();
    let _server = vless_server(web(), port, json!({ "network": "tcp" }));
    // A copy of curl in a folder with the characters that need care.
    let root = std::env::temp_dir().join(format!("vex-app-{}", Uuid::new_v4()));
    let folder = root.join("made up (x86) +1.0 \u{641}\u{627}\u{631}\u{633}\u{6cc}");
    std::fs::create_dir_all(folder.join("app-1.2.3")).unwrap();
    let program = folder.join(r"app-1.2.3\curl.exe");
    std::fs::copy(system_curl(), &program).unwrap();
    // As Windows reports the path of a process: no short names, no prefix.
    let folder = std::fs::canonicalize(&folder).unwrap();
    let folder = folder
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_owned();

    let link = format!("vless://{ID}@127.0.0.1:{port}?type=tcp");
    let profile = confirmed(parse_link(&link).unwrap());
    let mut o = run_options();
    // The rule was made when the app was in the previous version's folder.
    o.rules.custom.push(Rule {
        id: Uuid::new_v4(),
        target: Match::App(format!(r"{folder}\app-1.0.0\curl.exe")),
        action: Action::Block,
        enabled: true,
    });
    let plan = build(&profile, &o).unwrap();
    let running = Runner::new().start(&plan, &engine(""), &o).unwrap();
    let blocked = fetch(&program, o.mixed_port);
    let other = fetch(&system_curl(), o.mixed_port);
    drop(running);

    o.rules.custom.clear();
    let plan = build(&profile, &o).unwrap();
    let _running = Runner::new().start(&plan, &engine(""), &o).unwrap();
    let allowed = fetch(&program, o.mixed_port);
    let _ = std::fs::remove_dir_all(&root);

    assert_eq!(blocked, "", "the blocked program got through");
    assert_eq!(other, "ok");
    assert_eq!(allowed, "ok", "the copy does not work without the rule");
}

// A second sing-box plays the phone and a small SOCKS server plays the VPN. Nothing leaves the PC.

const SHARE_KEY: &str = "bWFkZS11cC1zaGFyZS1rZXk=";
/// A test address that leads nowhere.
const OUTSIDE: &str = "203.0.113.5";

/// What the phone may never reach, as written in a URL.
const HOME: [&str; 10] = [
    "127.0.0.1",
    "192.168.1.1",
    "10.0.0.1",
    "172.16.0.1",
    "169.254.1.1",
    "100.64.0.1",
    "198.18.0.1",
    "[::1]",
    "[fe80::1]",
    "[::ffff:192.168.1.1]",
];

fn share_options(upstream: Upstream) -> ShareOptions {
    ShareOptions {
        address: Ipv4Addr::LOCALHOST,
        key: SHARE_KEY.into(),
        upstream,
        api_port: free_port(),
        api_secret: "made-up-secret".into(),
    }
}

struct Vpn {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Vpn {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let notes = Arc::clone(&seen);
        thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                let notes = Arc::clone(&notes);
                thread::spawn(move || serve_socks(socket, &notes));
            }
        });
        Self { port, seen }
    }

    fn seen(&self) -> Vec<String> {
        std::mem::take(&mut self.seen.lock().unwrap())
    }
}

/// `host:port` at the start of a SOCKS address, and its length.
fn socks_target(b: &[u8]) -> Option<(String, usize)> {
    let (host, end) = match *b.first()? {
        1 => (
            IpAddr::from(<[u8; 4]>::try_from(b.get(1..5)?).ok()?).to_string(),
            5,
        ),
        3 => {
            let end = 2 + usize::from(*b.get(1)?);
            (String::from_utf8_lossy(b.get(2..end)?).into_owned(), end)
        }
        4 => (
            IpAddr::from(<[u8; 16]>::try_from(b.get(1..17)?).ok()?).to_string(),
            17,
        ),
        _ => return None,
    };
    let port = u16::from_be_bytes(b.get(end..end + 2)?.try_into().ok()?);
    Some((format!("{host}:{port}"), end + 2))
}

fn serve_socks(mut socket: TcpStream, seen: &Mutex<Vec<String>>) -> Option<()> {
    let mut buffer = [0; 2048];
    (socket.read(&mut buffer).ok()? > 0).then_some(())?;
    socket.write_all(&[5, 0]).ok()?;
    let read = socket.read(&mut buffer).ok()?;
    let command = *buffer.get(1)?;
    let (target, _) = socks_target(buffer.get(3..read)?)?;
    if command == 1 {
        seen.lock().unwrap().push(format!("tcp {target}"));
        socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).ok()?;
        (socket.read(&mut buffer).ok()? > 0).then_some(())?;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .ok()?;
        return Some(());
    }
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
    let port = udp.local_addr().ok()?.port().to_be_bytes();
    socket
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]])
        .ok()?;
    udp.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    while let Ok((read, from)) = udp.recv_from(&mut buffer) {
        let (target, _) = socks_target(&buffer[3..read])?;
        seen.lock().unwrap().push(format!("udp {target}"));
        udp.send_to(&buffer[..read], from).ok()?;
    }
    Some(())
}

struct Shared {
    phone: u16,
    _running: [Running; 2],
}

/// `change` sees the config of the share engine before it starts.
fn share(upstream: Upstream, phone_key: &str, change: impl Fn(&mut Value)) -> Shared {
    share_with(upstream, json!({ "password": phone_key }), change)
}

/// `phone` is merged into the phone's outbound.
fn share_with(upstream: Upstream, phone: Value, change: impl Fn(&mut Value)) -> Shared {
    let mut outbound = phone;
    let o = share_options(upstream);
    let mut plan = build_share(&o).unwrap();
    let port = free_port();
    plan.processes[0].json["inbounds"][0]["listen_port"] = port.into();
    change(&mut plan.processes[0].json);
    let run = RunOptions {
        api_port: o.api_port,
        ..run_options()
    };
    let share = Runner::new().start(&plan, &engine(""), &run).unwrap();

    let phone = free_port();
    outbound["type"] = "shadowsocks".into();
    outbound["server"] = "127.0.0.1".into();
    outbound["server_port"] = port.into();
    outbound["method"] = "chacha20-ietf-poly1305".into();
    let json = json!({
        "log": { "level": "error" },
        "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": phone }],
        "outbounds": [outbound],
    });
    let plan = RunPlan {
        processes: vec![EngineConfig {
            kind: EngineKind::SingBox,
            json,
        }],
        ready_port: phone,
    };
    let client = Runner::new()
        .start(&plan, &engine(""), &run_options())
        .unwrap();
    Shared {
        phone,
        _running: [client, share],
    }
}

impl Shared {
    /// What the phone gets for `http://target/`; nothing when it is refused.
    fn get(&self, target: &str) -> String {
        let out = Command::new(system_curl())
            .args(["-s", "-f", "-g", "--max-time", "6", "--noproxy", "", "-x"])
            .arg(format!("socks5h://127.0.0.1:{}", self.phone))
            .arg(format!("http://{target}/"))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn udp(&self) -> PhoneUdp {
        let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, self.phone)).unwrap();
        let mut buffer = [0; 64];
        control.write_all(&[5, 1, 0]).unwrap();
        control.read_exact(&mut buffer[..2]).unwrap();
        control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        control.read_exact(&mut buffer[..10]).unwrap();
        let port = u16::from_be_bytes([buffer[8], buffer[9]]);
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        PhoneUdp {
            socket,
            _control: control,
        }
    }
}

struct PhoneUdp {
    socket: UdpSocket,
    _control: TcpStream,
}

impl PhoneUdp {
    /// Whether `target` answers a packet.
    fn ask(&self, target: SocketAddr, wait: Duration) -> bool {
        let mut packet = vec![0, 0, 0];
        match target.ip() {
            IpAddr::V4(ip) => {
                packet.push(1);
                packet.extend(ip.octets());
            }
            IpAddr::V6(ip) => {
                packet.push(4);
                packet.extend(ip.octets());
            }
        }
        packet.extend(target.port().to_be_bytes());
        packet.extend(b"hello");
        self.socket.send(&packet).unwrap();
        self.socket.set_read_timeout(Some(wait)).unwrap();
        let mut buffer = [0; 256];
        self.socket
            .recv(&mut buffer)
            .is_ok_and(|read| buffer[..read].ends_with(b"hello"))
    }
}

const PATIENT: Duration = Duration::from_secs(5);
/// Long enough on loopback to see an answer that should not come.
const SHORT: Duration = Duration::from_millis(700);

fn outside(port: u16) -> SocketAddr {
    SocketAddr::new(OUTSIDE.parse().unwrap(), port)
}

#[test]
fn share_configs_pass_check() {
    for upstream in [Upstream::Proxy(2090), Upstream::Tunnel] {
        let plan = build_share(&share_options(upstream)).unwrap();
        check(&plan.processes[0]).unwrap_or_else(|e| panic!("{upstream:?}: {e}"));
    }
}

#[test]
fn phone_reaches_the_upstream() {
    let vpn = Vpn::start();
    let shared = share(Upstream::Proxy(vpn.port), SHARE_KEY, |_| {});

    assert_eq!(shared.get(OUTSIDE), "ok");
    assert_eq!(vpn.seen(), [format!("tcp {OUTSIDE}:80")]);

    assert!(shared.udp().ask(outside(443), PATIENT));
    assert_eq!(vpn.seen(), [format!("udp {OUTSIDE}:443")]);
}

#[test]
fn phone_cannot_reach_home() {
    let vpn = Vpn::start();
    let web = web();
    let shared = share(Upstream::Proxy(vpn.port), SHARE_KEY, |_| {});

    assert_eq!(shared.get(&format!("127.0.0.1:{web}")), "");
    for host in HOME {
        assert_eq!(shared.get(host), "", "{host}");
        let target = format!("{host}:4000").parse().unwrap();
        assert!(!shared.udp().ask(target, SHORT), "{host}");
    }
    assert_eq!(vpn.seen(), [""; 0]);
}

/// Later packets to another address must not slip through behind the first, however the app carries UDP.
#[test]
fn an_open_udp_session_cannot_turn_to_home() {
    let vpn = Vpn::start();
    for carried in [
        json!(false),
        json!({ "enabled": true, "version": 1 }),
        json!({ "enabled": true, "version": 2 }),
    ] {
        let phone = json!({ "password": SHARE_KEY, "udp_over_tcp": carried });
        let shared = share_with(Upstream::Proxy(vpn.port), phone, |_| {});
        // Port 53 is answered by the engine, by another way through the rules.
        for first in [443, 53] {
            let udp = shared.udp();
            let answered = udp.ask(outside(first), SHORT);
            assert!(answered || first == 53 || carried["version"] == 1);
            for host in HOME {
                udp.ask(format!("{host}:4000").parse().unwrap(), SHORT / 7);
            }
        }
        let seen = vpn.seen();
        let allowed = format!("udp {OUTSIDE}:443");
        assert!(seen.iter().all(|s| *s == allowed), "{carried}: {seen:?}");
    }
}

/// Same for Whole PC mode. Local servers stand in for the internet and the home, so only the last rule is kept.
#[test]
fn an_open_udp_session_stays_with_its_address_in_whole_pc_mode() {
    let server = || {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.set_read_timeout(Some(SHORT)).unwrap();
        let address = socket.local_addr().unwrap();
        (socket, address)
    };
    let reaches_home = |keep_rule: bool| {
        let shared = share(Upstream::Tunnel, SHARE_KEY, |json| {
            let last = json["route"]["rules"].as_array_mut().unwrap().pop();
            json["route"]["rules"] = if keep_rule { json!([last]) } else { json!([]) };
            json["outbounds"][0]["inet4_bind_address"] = "127.0.0.1".into();
        });
        let (outside, outside_address) = server();
        let (home, home_address) = server();
        let udp = shared.udp();
        let mut buffer = [0; 64];
        udp.ask(outside_address, SHORT / 7);
        assert!(outside.recv(&mut buffer).is_ok());
        udp.ask(home_address, SHORT / 7);
        home.recv(&mut buffer).is_ok()
    };

    assert!(reaches_home(false), "the test does not see the problem");
    assert!(!reaches_home(true));
}

#[test]
fn a_name_that_points_home_is_refused() {
    let vpn = Vpn::start();
    let shared = share(Upstream::Proxy(vpn.port), SHARE_KEY, |json| {
        json["dns"]["servers"] = json!([{ "type": "hosts", "tag": "vex-remote", "predefined": {
            "home.test": ["192.168.1.1"],
            "both.test": [OUTSIDE, "192.168.1.1"],
            "out.test": [OUTSIDE],
        }}]);
    });

    assert_eq!(shared.get("home.test"), "");
    assert_eq!(shared.get("both.test"), "");
    assert_eq!(vpn.seen(), [""; 0]);
    assert_eq!(shared.get("out.test"), "ok");
    assert_eq!(vpn.seen(), [format!("tcp {OUTSIDE}:80")]);
}

#[test]
fn wrong_key_gets_nothing() {
    let vpn = Vpn::start();
    let shared = share(Upstream::Proxy(vpn.port), "bm90LXRoZS1rZXk=", |_| {});

    assert_eq!(shared.get(OUTSIDE), "");
    assert!(!shared.udp().ask(outside(443), SHORT));
    assert_eq!(vpn.seen(), [""; 0]);
}

#[test]
fn no_upstream_no_traffic() {
    let shared = share(Upstream::Proxy(free_port()), SHARE_KEY, |_| {});

    assert_eq!(shared.get(OUTSIDE), "");
    assert!(!shared.udp().ask(outside(443), SHORT));
}

/// The share engine must be listed, or a phone would show the home address.
#[test]
fn a_phone_stays_in_the_vpn_when_only_listed_apps_use_it() {
    let port = free_port();
    let _server = vless_server(web(), port, json!({ "network": "tcp" }));
    let link = format!("vless://{ID}@127.0.0.1:{port}?type=tcp");
    let profile = confirmed(parse_link(&link).unwrap());
    // Stands for the way around the VPN.
    let around = Vpn::start();
    let through = |rules: Rules| {
        let o = RunOptions {
            rules,
            ..run_options()
        };
        let mut plan = build(&profile, &o).unwrap();
        let main = &mut plan.processes.last_mut().unwrap().json;
        let outbounds = main["outbounds"].as_array_mut().unwrap();
        let direct = outbounds.iter_mut().find(|o| o["tag"] == "vex-direct");
        *direct.unwrap() = json!({
            "type": "socks", "tag": "vex-direct",
            "server": "127.0.0.1", "server_port": around.port,
        });
        let _main = Runner::new().start(&plan, &engine(""), &o).unwrap();
        let shared = share(Upstream::Proxy(o.mixed_port), SHARE_KEY, |_| {});
        assert_eq!(shared.get(OUTSIDE), "ok");
        around.seen()
    };

    let rules = Rules {
        app_mode: AppMode::Only,
        apps: vec![App {
            path: r"C:\Apps\game.exe".into(),
            on: true,
        }],
        ..Default::default()
    };
    let seen = through(rules.clone());
    assert_eq!(seen, [format!("tcp {OUTSIDE}:80")], "the test sees nothing");

    let share_engine = std::fs::canonicalize(engine("sing-box.exe")).unwrap();
    let share_engine = share_engine.to_str().unwrap().trim_start_matches(r"\\?\");
    assert_eq!(through(rules.with_own_app(share_engine)), [""; 0]);
}

/// After the adapter is gone its address no longer exists. Rules are removed so a local server can stand for the internet.
#[test]
fn without_the_tunnel_address_nothing_is_dialled() {
    let web = web();
    let through = |address: &str| {
        let shared = share(Upstream::Tunnel, SHARE_KEY, |json| {
            json["route"]["rules"] = json!([]);
            json["outbounds"][0]["inet4_bind_address"] = address.into();
        });
        shared.get(&format!("127.0.0.1:{web}"))
    };

    assert_eq!(through("127.0.0.1"), "ok");
    assert_eq!(through("198.18.77.1"), "");
}

#[test]
fn the_running_engine_says_which_program_sent_what() {
    // Takes the request, and answers only after the counts have been read.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let web = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let _ = socket.read(&mut [0; 1024]);
        thread::sleep(Duration::from_secs(4));
        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    });
    let o = run_options();
    let profile = parse_link(&format!(
        "vless://{ID}@nowhere.invalid:443?security=tls&sni=nowhere.invalid"
    ))
    .unwrap();
    let plan = build(&profile, &o).unwrap();
    let _running = Runner::new().start(&plan, &engine(""), &o).unwrap();
    let tally = Tally::default();
    let watch = watch_usage(
        o.api_port,
        o.api_secret.clone(),
        Accumulator::new(&o.rules, &o.engine_dir),
        tally.clone(),
    );
    // Runs until the test process ends.
    thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(watch)
    });
    let curl = system_curl();
    let answer = Command::new(&curl)
        .args(["-s", "--max-time", "20", "--noproxy", "", "-x"])
        .arg(format!("http://127.0.0.1:{}", o.mixed_port))
        .arg(format!("http://127.0.0.1:{web}/"))
        .output()
        .unwrap();
    assert_eq!(answer.stdout, b"ok");
    thread::sleep(Duration::from_secs(2));
    let tally = tally.lock().unwrap();
    let (path, bytes) = tally
        .iter()
        .find(|(path, _)| path.to_lowercase().ends_with(r"\curl.exe"))
        .unwrap_or_else(|| panic!("no curl in {tally:?}"));
    assert!(
        bytes.direct.up > 0 && bytes.vpn.up == 0,
        "{path}: {bytes:?}"
    );
}
