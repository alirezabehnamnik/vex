//! Temporary engines on free ports and a request through their local proxy; nothing is requested directly.
//! `latency` and `speed` block: call them from a blocking thread.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use uuid::Uuid;

use crate::config::{RunOptions, TunOptions, build, bypass};
use crate::engine::{EngineError, Running, START_LIMIT, redact, start_unless};
use crate::model::Profile;

pub const LATENCY_URL: &str = "https://www.gstatic.com/generate_204";
const SPEED_URL: &str = "https://speed.cloudflare.com/__down?bytes=10000000";
/// The latency request, once the engines run. Starting them has its own limit,
/// `START_LIMIT` per engine.
pub const LATENCY_LIMIT: Duration = Duration::from_secs(10);
/// The speed request, once the engines run. A slow server is measured on what
/// arrived by then.
const SPEED_LIMIT: Duration = Duration::from_secs(15);
/// How many servers `latency_all` is meant to test at once.
pub const CONCURRENCY: usize = 5;

/// The sender of `latency_all` results: once it is closed, nobody wants them.
pub type Results = mpsc::UnboundedSender<(Uuid, Result<u32, String>)>;

/// How a probe gets past a tunnel that carries the whole PC.
#[derive(Debug, Clone)]
pub struct Bypass {
    /// The DNS server of the network card.
    pub dns: Option<SocketAddr>,
    /// Engines that the tunnel's own rules let out.
    pub engines: PathBuf,
}

#[derive(Clone, Default)]
pub struct ProbeOptions {
    /// Set while Whole PC is on so the probe skips the tunnel: the server's addresses, resolved beforehand.
    pub bypass: Option<Bypass>,
}

pub fn latency(p: &Profile, engine_dir: &Path) -> Result<u32, String> {
    latency_with(p, engine_dir, &ProbeOptions::default())
}

pub fn latency_with(p: &Profile, engine_dir: &Path, how: &ProbeOptions) -> Result<u32, String> {
    latency_at(p, engine_dir, how, LATENCY_URL, LATENCY_LIMIT, None)
}

pub fn speed(p: &Profile, engine_dir: &Path) -> Result<f64, String> {
    speed_with(p, engine_dir, &ProbeOptions::default())
}

pub fn speed_with(p: &Profile, engine_dir: &Path, how: &ProbeOptions) -> Result<f64, String> {
    speed_at(p, engine_dir, how, SPEED_URL, SPEED_LIMIT)
}

/// Dropping the receiver stops pending and running probes and their engines.
pub fn latency_all(
    profiles: Vec<Profile>,
    engine_dir: &Path,
    concurrency: usize,
) -> mpsc::UnboundedReceiver<(Uuid, Result<u32, String>)> {
    let profiles = profiles
        .into_iter()
        .map(|p| (p, ProbeOptions::default()))
        .collect();
    latency_all_with(profiles, engine_dir, concurrency)
}

/// `latency_all`, each profile with its own options.
pub fn latency_all_with(
    profiles: Vec<(Profile, ProbeOptions)>,
    engine_dir: &Path,
    concurrency: usize,
) -> mpsc::UnboundedReceiver<(Uuid, Result<u32, String>)> {
    all_at(
        profiles,
        engine_dir,
        concurrency,
        LATENCY_URL,
        LATENCY_LIMIT,
    )
}

fn all_at(
    profiles: Vec<(Profile, ProbeOptions)>,
    engine_dir: &Path,
    concurrency: usize,
    url: &str,
    limit: Duration,
) -> mpsc::UnboundedReceiver<(Uuid, Result<u32, String>)> {
    let (dir, url) = (engine_dir.to_path_buf(), url.to_string());
    latency_each(profiles, concurrency, move |p, how, results| {
        latency_at(p, &dir, how, &url, limit, Some(results))
    })
}

/// `latency_all` with a custom probe, for platforms where the engines are not separate programs. `test` must give up once the sender closes.
pub fn latency_each<H: Send + 'static>(
    profiles: Vec<(Profile, H)>,
    concurrency: usize,
    test: impl Fn(&Profile, &H, &Results) -> Result<u32, String> + Send + Sync + 'static,
) -> mpsc::UnboundedReceiver<(Uuid, Result<u32, String>)> {
    let (results, receiver) = mpsc::unbounded_channel();
    let workers = concurrency.max(1).min(profiles.len());
    let queue = Arc::new(Mutex::new(VecDeque::from(profiles)));
    let test = Arc::new(test);
    for _ in 0..workers {
        let (queue, results, test) = (queue.clone(), results.clone(), test.clone());
        thread::spawn(move || {
            while !results.is_closed() {
                let next = queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
                let Some((p, how)) = next else { break };
                // Fails only when the receiver was dropped meanwhile.
                let result = test(&p, &how, &results);
                let _ = results.send((p.id, result));
            }
        });
    }
    receiver
}

fn latency_at(
    p: &Profile,
    dir: &Path,
    how: &ProbeOptions,
    url: &str,
    limit: Duration,
    results: Option<&Results>,
) -> Result<u32, String> {
    Engines::start(p, dir, how, results)?.latency(p, url, limit, results)
}

fn speed_at(
    p: &Profile,
    dir: &Path,
    how: &ProbeOptions,
    url: &str,
    limit: Duration,
) -> Result<f64, String> {
    Engines::start(p, dir, how, None)?.speed(p, url, limit)
}

impl Engines {
    fn latency(
        &self,
        p: &Profile,
        url: &str,
        limit: Duration,
        results: Option<&Results>,
    ) -> Result<u32, String> {
        self.request(p, results, |client| async move {
            let started = Instant::now();
            let response = client.get(url).timeout(limit).send().await;
            let taken = started.elapsed();
            check(response, limit)?;
            Ok(u32::try_from(taken.as_millis()).unwrap_or(u32::MAX))
        })
    }

    fn speed(&self, p: &Profile, url: &str, limit: Duration) -> Result<f64, String> {
        self.request(p, None, |client| async move {
            let response = client.get(url).timeout(limit).send().await;
            let mut response = check(response, limit)?;
            let started = Instant::now();
            let mut bytes = 0;
            loop {
                match response.chunk().await {
                    Ok(Some(chunk)) => bytes += chunk.len(),
                    Ok(None) => break,
                    // Cut off by the limit or the other end: what arrived counts.
                    Err(_) if bytes > 0 => break,
                    Err(e) => return Err(failure(&e, limit)),
                }
            }
            if bytes == 0 {
                return Err("no data was received".into());
            }
            let seconds = started.elapsed().as_secs_f64().max(1e-6);
            Ok(bytes as f64 * 8.0 / seconds / 1e6)
        })
    }
}

fn check(
    response: reqwest::Result<reqwest::Response>,
    limit: Duration,
) -> Result<reqwest::Response, String> {
    let response = response.map_err(|e| failure(&e, limit))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("the test address answered {status}"));
    }
    Ok(response)
}

fn failure(error: &reqwest::Error, limit: Duration) -> String {
    if error.is_timeout() {
        format!("no answer within {} s", limit.as_secs())
    } else {
        "could not connect through the server".into()
    }
}

struct Engines {
    // Dropped in this order: the ports are given back once the engines are gone.
    running: Running,
    ports: Ports,
}

impl Engines {
    fn start(
        p: &Profile,
        dir: &Path,
        how: &ProbeOptions,
        results: Option<&Results>,
    ) -> Result<Self, String> {
        let cancelled = || results.is_some_and(Results::is_closed);
        let mut tries = 0;
        loop {
            let ports = Ports::reserve(4)?;
            let o = RunOptions {
                mixed_port: ports.0[0],
                xray_port: ports.0[1],
                api_port: ports.0[2],
                api_secret: Uuid::new_v4().to_string(),
                ..Default::default()
            };
            let (plan, dir) = match &how.bypass {
                Some(direct) => {
                    let egress = TunOptions {
                        egress_port: ports.0[3],
                        egress_user: Uuid::new_v4().to_string(),
                        egress_pass: Uuid::new_v4().to_string(),
                    };
                    let plan = bypass(p, &o, &egress, direct.dns);
                    (plan, direct.engines.as_path())
                }
                None => (build(p, &o), dir),
            };
            let plan = plan.map_err(|e| redact(&e.to_string(), p))?;
            tries += 1;
            match start_unless(&plan, dir, &o, START_LIMIT, &cancelled) {
                Ok(running) => return Ok(Self { running, ports }),
                // Someone else took the port since it was found free.
                Err(EngineError::PortInUse(_)) if tries < 3 => {}
                Err(e) => return Err(describe(&e, p)),
            }
        }
    }

    fn request<T, F>(
        &self,
        p: &Profile,
        results: Option<&Results>,
        send: impl FnOnce(reqwest::Client) -> F,
    ) -> Result<T, String>
    where
        F: Future<Output = Result<T, String>>,
    {
        let result = (|| {
            let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{}", self.ports.0[0]))
                .map_err(|e| e.to_string())?;
            let client = reqwest::Client::builder()
                .proxy(proxy)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| e.to_string())?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                tokio::select! {
                    result = send(client) => result,
                    () = closed(results) => Err("cancelled".into()),
                }
            })
        })();
        // An engine that quit says more than the failed request does.
        result.map_err(|error| {
            let exited = self.running.exited().borrow().clone();
            redact(&exited.unwrap_or(error), p)
        })
    }
}

/// Returns once nobody wants the result any more.
async fn closed(results: Option<&Results>) {
    match results {
        Some(results) => results.closed().await,
        None => std::future::pending().await,
    }
}

fn describe(error: &EngineError, p: &Profile) -> String {
    redact(&error.to_string(), p)
}

pub struct Ports(pub Vec<u16>);

static RESERVED: Mutex<Vec<u16>> = Mutex::new(Vec::new());

impl Ports {
    pub fn reserve(count: usize) -> Result<Self, String> {
        let mut ports = Self(Vec::new());
        // Windows may hand out ports whose UDP side is taken, so try often.
        for _ in 0..100 {
            if ports.0.len() == count {
                return Ok(ports);
            }
            let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)) else {
                continue;
            };
            let Ok(port) = listener.local_addr().map(|a| a.port()) else {
                continue;
            };
            let mut reserved = RESERVED.lock().unwrap_or_else(|e| e.into_inner());
            if !reserved.contains(&port) && UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
                reserved.push(port);
                ports.0.push(port);
            }
        }
        Err("no free local port".into())
    }
}

impl Drop for Ports {
    fn drop(&mut self) {
        let mut reserved = RESERVED.lock().unwrap_or_else(|e| e.into_inner());
        reserved.retain(|port| !self.0.contains(port));
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    use serde_json::{Value, json};

    use super::*;
    use crate::config::{EngineConfig, RunPlan};
    use crate::links::parse_link;
    use crate::model::EngineKind;

    const ID: &str = "11111111-1111-1111-1111-111111111111";
    /// It does not resolve, so only the test server can answer for it.
    const URL: &str = "http://probe.invalid/test";
    const AMPLE: Duration = Duration::from_secs(90);

    fn dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../engines")
    }

    /// A local web server. It sends `response` and, when `stall` is set, keeps
    /// the connection open afterwards.
    fn web(response: Vec<u8>, stall: bool) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(mut socket) = socket else { continue };
                let response = response.clone();
                thread::spawn(move || {
                    let mut request = Vec::new();
                    let mut buffer = [0; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buffer) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buffer[..n]),
                        }
                    }
                    let _ = socket.write_all(&response);
                    if stall {
                        thread::sleep(AMPLE);
                    }
                });
            }
        });
        port
    }

    fn plain() -> ProbeOptions {
        ProbeOptions::default()
    }

    fn each(profiles: Vec<Profile>) -> Vec<(Profile, ProbeOptions)> {
        profiles.into_iter().map(|p| (p, plain())).collect()
    }

    fn answer(status: &str, length: usize, body: usize) -> Vec<u8> {
        let head =
            format!("HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n");
        [head.into_bytes(), vec![b'x'; body]].concat()
    }

    struct Server {
        _running: Running,
        ports: Ports,
    }

    impl Server {
        fn port(&self) -> u16 {
            self.ports.0[0]
        }
    }

    fn server(web: u16, protocol: &str, settings: Value, stream: Value) -> Server {
        let ports = Ports::reserve(3).unwrap();
        let json = json!({
            "log": { "loglevel": "warning" },
            "inbounds": [{
                "listen": "127.0.0.1", "port": ports.0[0], "protocol": protocol,
                "settings": settings, "streamSettings": stream,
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
            ready_port: ports.0[1],
        };
        let o = RunOptions {
            xray_port: ports.0[0],
            mixed_port: ports.0[1],
            api_port: ports.0[2],
            api_secret: "made-up-secret".into(),
            ..Default::default()
        };
        let running = start_unless(&plan, &dir(), &o, AMPLE, &|| false).unwrap();
        Server {
            _running: running,
            ports,
        }
    }

    fn vless_server(web: u16, stream: Value) -> Server {
        let settings = json!({ "clients": [{ "id": ID }], "decryption": "none" });
        server(web, "vless", settings, stream)
    }

    fn vless(port: u16, query: &str) -> Profile {
        parse_link(&format!("vless://{ID}@127.0.0.1:{port}?{query}")).unwrap()
    }

    fn no_content() -> u16 {
        web(answer("204 No Content", 0, 0), false)
    }

    fn works(server: &Server, p: &Profile) {
        let result = latency_at(p, &dir(), &plain(), URL, AMPLE, None);
        assert!(result.is_ok(), "port {}: {result:?}", server.port());
    }

    #[test]
    fn latency_over_vless_tcp() {
        let server = vless_server(no_content(), json!({ "network": "tcp" }));
        works(&server, &vless(server.port(), "type=tcp"));
    }

    #[test]
    fn latency_over_vless_ws() {
        let stream = json!({ "network": "ws", "wsSettings": { "path": "/w" } });
        let server = vless_server(no_content(), stream);
        works(&server, &vless(server.port(), "type=ws&path=%2Fw"));
    }

    #[test]
    fn latency_over_vless_xhttp() {
        let stream = json!({ "network": "xhttp", "xhttpSettings": { "path": "/x" } });
        let server = vless_server(no_content(), stream);
        works(&server, &vless(server.port(), "type=xhttp&path=%2Fx"));
    }

    #[test]
    fn latency_over_trojan_tls() {
        let out = Command::new(dir().join("xray.exe"))
            .args(["tls", "cert"])
            .output()
            .unwrap();
        let pair: Value = serde_json::from_slice(&out.stdout).unwrap();
        let stream = json!({ "network": "tcp", "security": "tls", "tlsSettings": {
            "certificates": [{ "certificate": pair["certificate"], "key": pair["key"] }],
        }});
        let settings = json!({ "clients": [{ "password": "made-up-password" }] });
        let server = server(no_content(), "trojan", settings, stream);
        let link = format!(
            "trojan://made-up-password@127.0.0.1:{}?sni=localhost&allowInsecure=1",
            server.port()
        );
        let mut p = parse_link(&link).unwrap();
        p.insecure_confirmed = true;
        works(&server, &p);
    }

    /// Counted from when the engines are ready: starting them has its own limit.
    #[test]
    fn closed_port_fails_within_11_seconds() {
        let closed = Ports::reserve(1).unwrap();
        let silent = hole();
        for (port, query) in [
            (closed.0[0], "type=tcp"),
            (closed.0[0], "type=xhttp&path=%2Fx"),
            (silent.port, "type=tcp"),
        ] {
            let p = vless(port, query);
            let engines = Engines::start(&p, &dir(), &plain(), None).unwrap();
            let ready = Instant::now();
            let result = engines.latency(&p, URL, LATENCY_LIMIT, None);
            let taken = ready.elapsed();
            assert!(result.is_err(), "{result:?}");
            assert!(taken < Duration::from_secs(11), "{taken:?}");
        }
    }

    #[test]
    fn a_refusing_answer_is_an_error() {
        let web = web(answer("503 Service Unavailable", 0, 0), false);
        let server = vless_server(web, json!({ "network": "tcp" }));
        let p = vless(server.port(), "type=tcp");
        let error = latency_at(&p, &dir(), &plain(), URL, AMPLE, None).unwrap_err();
        assert!(error.contains("503"), "{error}");
        let error = speed_at(&p, &dir(), &plain(), URL, AMPLE).unwrap_err();
        assert!(error.contains("503"), "{error}");
    }

    #[test]
    fn speed_is_measured_through_the_server() {
        let web = web(answer("200 OK", 2_000_000, 2_000_000), false);
        let server = vless_server(web, json!({ "network": "tcp" }));
        let result = speed_at(
            &vless(server.port(), "type=tcp"),
            &dir(),
            &plain(),
            URL,
            AMPLE,
        );
        assert!(matches!(result, Ok(mbit) if mbit > 0.0), "{result:?}");
    }

    #[test]
    fn a_download_cut_by_the_limit_still_counts() {
        let web = web(answer("200 OK", 2_000_000, 500_000), true);
        let server = vless_server(web, json!({ "network": "tcp" }));
        let p = vless(server.port(), "type=tcp");
        let result = speed_at(&p, &dir(), &plain(), URL, Duration::from_secs(8));
        assert!(matches!(result, Ok(mbit) if mbit > 0.0), "{result:?}");
    }

    #[test]
    fn all_profiles_get_a_result() {
        let server = vless_server(no_content(), json!({ "network": "tcp" }));
        let closed = Ports::reserve(1).unwrap();
        let mut profiles: Vec<Profile> = (0..3).map(|_| vless(server.port(), "type=tcp")).collect();
        profiles.push(vless(closed.0[0], "type=tcp"));
        let ids: Vec<Uuid> = profiles.iter().map(|p| p.id).collect();
        let mut results = all_at(each(profiles), &dir(), 2, URL, AMPLE);
        let mut got = Vec::new();
        while let Some((id, result)) = results.blocking_recv() {
            assert_eq!(result.is_ok(), id != ids[3], "{result:?}");
            got.push(id);
        }
        got.sort();
        let mut expected = ids.clone();
        expected.sort();
        assert_eq!(got, expected);
    }

    /// Accepts and never answers. `open` counts connections still open.
    struct Hole {
        port: u16,
        open: Arc<AtomicUsize>,
        clients: std::sync::mpsc::Receiver<u16>,
    }

    fn hole() -> Hole {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let open = Arc::new(AtomicUsize::new(0));
        let (seen, clients) = std::sync::mpsc::channel();
        let count = open.clone();
        thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(mut socket) = socket else { continue };
                count.fetch_add(1, SeqCst);
                let _ = seen.send(socket.peer_addr().unwrap().port());
                let count = count.clone();
                thread::spawn(move || {
                    let mut buffer = [0; 1024];
                    while matches!(socket.read(&mut buffer), Ok(n) if n > 0) {}
                    count.fetch_sub(1, SeqCst);
                });
            }
        });
        Hole {
            port,
            open,
            clients,
        }
    }

    fn output(program: &str, args: &[&str]) -> String {
        let out = Command::new(program).args(args).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// The process that owns the loopback connection `from` -> `to`.
    fn owner(from: u16, to: u16) -> String {
        let (from, to) = (format!("127.0.0.1:{from}"), format!("127.0.0.1:{to}"));
        let table = output("netstat", &["-ano", "-p", "TCP"]);
        table
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .find(|c| c.len() == 5 && c[1] == from && c[2] == to)
            .map(|c| c[4].to_string())
            .expect("the engine's connection")
    }

    fn running(pid: &str) -> bool {
        output("tasklist", &["/NH", "/FI", &format!("PID eq {pid}")]).contains(".exe")
    }

    fn wait_until(what: impl Fn() -> bool) -> bool {
        // Far less than the request limit of the tests that use it.
        let end = Instant::now() + Duration::from_secs(40);
        while !what() {
            if Instant::now() > end {
                return false;
            }
            thread::sleep(Duration::from_millis(100));
        }
        true
    }

    #[test]
    fn the_limit_covers_the_request_not_the_engine_start() {
        let server = vless_server(no_content(), json!({ "network": "tcp" }));
        let p = vless(server.port(), "type=tcp");
        let error =
            latency_at(&p, &dir(), &plain(), URL, Duration::from_millis(1), None).unwrap_err();
        assert!(error.starts_with("no answer"), "{error}");
    }

    #[test]
    fn a_download_cut_off_by_the_server_still_counts() {
        let web = web(answer("200 OK", 2_000_000, 500_000), false);
        let server = vless_server(web, json!({ "network": "tcp" }));
        let result = speed_at(
            &vless(server.port(), "type=tcp"),
            &dir(),
            &plain(),
            URL,
            AMPLE,
        );
        assert!(matches!(result, Ok(mbit) if mbit > 0.0), "{result:?}");
    }

    #[test]
    fn concurrency_is_limited_and_a_drop_stops_probes_in_flight() {
        let hole = hole();
        let profiles = (0..4).map(|_| vless(hole.port, "type=tcp")).collect();
        let results = all_at(each(profiles), &dir(), 2, URL, AMPLE);
        let engines: Vec<String> = (0..2)
            .map(|_| owner(hole.clients.recv_timeout(AMPLE).unwrap(), hole.port))
            .collect();
        assert!(hole.clients.recv_timeout(Duration::from_secs(5)).is_err());
        assert_eq!(hole.open.load(SeqCst), 2);
        assert!(engines.iter().all(|pid| running(pid)), "{engines:?}");
        drop(results);
        assert!(wait_until(|| engines.iter().all(|pid| !running(pid))));
        assert!(wait_until(|| hole.open.load(SeqCst) == 0));
        assert!(hole.clients.try_recv().is_err());
    }

    /// Answers every A question with 127.0.0.1 and any other with nothing.
    fn fake_dns() -> SocketAddr {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = socket.local_addr().unwrap();
        thread::spawn(move || {
            let mut buffer = [0u8; 512];
            while let Ok((length, from)) = socket.recv_from(&mut buffer) {
                // The question ends after the name, its type and its class.
                let Some(end) = buffer[12..length].iter().position(|b| *b == 0) else {
                    continue;
                };
                let end = 12 + end + 5;
                let a = buffer[end - 4..end - 2] == [0, 1];
                let mut reply = buffer[..end].to_vec();
                reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(a), 0, 0, 0, 0]);
                if a {
                    reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
                }
                let _ = socket.send_to(&reply, from);
            }
        });
        address
    }

    /// A name Windows cannot answer: only the server given to the probe can.
    #[test]
    fn bypass_probe_never_uses_system_dns() {
        const NAME: &str = "vex-server.invalid";
        let dns = fake_dns();
        let how = ProbeOptions {
            bypass: Some(Bypass {
                dns: Some(dns),
                engines: dir(),
            }),
        };
        let server = vless_server(no_content(), json!({ "network": "tcp" }));
        let link = format!("vless://{ID}@{NAME}:{}?type=tcp", server.port());
        let mut p = parse_link(&link).unwrap();
        p.insecure_confirmed = true;

        let egress = TunOptions {
            egress_port: 4,
            egress_user: "made-up-user".into(),
            egress_pass: "made-up-pass".into(),
        };
        let o = RunOptions {
            mixed_port: 1,
            xray_port: 2,
            api_port: 3,
            api_secret: "made-up-secret".into(),
            ..Default::default()
        };
        let plan = bypass(&p, &o, &egress, Some(dns)).unwrap();
        let config = &plan.processes[0].json;
        assert_eq!(
            config["dns"],
            json!({ "servers": [{ "type": "udp", "tag": "vex-direct-dns",
                    "server": "127.0.0.1", "server_port": dns.port() }] })
        );
        assert_eq!(config["route"]["default_domain_resolver"], "vex-direct-dns");
        assert_eq!(config["route"]["auto_detect_interface"], true);
        let inbounds = config["inbounds"].as_array().unwrap();
        assert!(inbounds.iter().all(|i| i["type"] != "tun"));
        let text = config.to_string();
        assert!(!text.contains(r#""type":"local""#), "{text}");

        // The engine folder of the probe is used, not the app's.
        let result = latency_at(&p, Path::new("no-such-folder"), &how, URL, AMPLE, None);
        assert!(result.is_ok(), "{result:?}");
        assert!(bypass(&p, &o, &egress, None).is_err());
    }

    #[test]
    fn errors_are_redacted() {
        let p = parse_link("trojan://hunter2@secret.example.com:443").unwrap();
        let error = EngineError::Exited {
            kind: EngineKind::SingBox,
            last_log: "dial secret.example.com: bad password hunter2".into(),
        };
        let shown = describe(&error, &p);
        assert!(
            !shown.contains("hunter2") && !shown.contains("secret.example"),
            "{shown}"
        );
        let error =
            latency_at(&p, Path::new("no-such-folder"), &plain(), URL, AMPLE, None).unwrap_err();
        assert!(error.contains("sing-box"), "{error}");
    }
}
