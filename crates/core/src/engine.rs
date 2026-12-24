//! Configs go in on stdin. On Windows the engines sit in a Job Object closed with this process, so they never outlive the app. Log lines are passed on as printed: `redact` them before copying or exporting.

use std::collections::VecDeque;
#[cfg(windows)]
use std::ffi::OsString;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
#[cfg(windows)]
use std::os::windows::{ffi::OsStringExt, io::AsRawHandle, process::CommandExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde_json::Value;
use tokio::sync::{broadcast, watch};
#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
#[cfg(windows)]
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
#[cfg(windows)]
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

use crate::config::{EngineConfig, RunOptions, RunPlan, is_private};
use crate::model::{EngineKind, Profile};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const POLL: Duration = Duration::from_millis(50);
/// Android only runs programs that were installed as native libraries.
const XRAY_FILE: &str = if cfg!(windows) {
    "xray.exe"
} else {
    "libxray.so"
};
const TAIL: usize = 10;
/// Start timeout per engine. Just launching can take over 7 s on a busy PC, and an engine that exits is reported at once, so only a hung one waits this long.
pub(crate) const START_LIMIT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub enum EngineError {
    /// Taken, or in a range Windows keeps for itself.
    PortInUse(u16),
    /// `last_log` is as the engine printed it.
    Exited {
        kind: EngineKind,
        last_log: String,
    },
    Timeout,
    /// A Whole PC plan given to a runner that may not create the adapter.
    TunRefused,
    /// The engine could not be run or given its config.
    Spawn {
        kind: EngineKind,
        message: String,
    },
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PortInUse(port) => write!(f, "port {port} is in use or blocked by Windows"),
            Self::Exited { kind, last_log } => write!(f, "{} exited: {last_log}", name(*kind)),
            Self::Timeout => f.write_str("the engine did not start in time"),
            Self::TunRefused => f.write_str("Whole PC mode is not allowed here"),
            Self::Spawn { kind, message } => {
                write!(f, "{} could not be started: {message}", name(*kind))
            }
        }
    }
}

impl std::error::Error for EngineError {}

fn name(kind: EngineKind) -> &'static str {
    match kind {
        EngineKind::SingBox => "sing-box",
        EngineKind::Xray => "Xray",
    }
}

/// A job that kills its processes when its last handle closes.
#[cfg(windows)]
struct Job(HANDLE);

// SAFETY: a job handle may be used from any thread.
#[cfg(windows)]
unsafe impl Send for Job {}

#[cfg(windows)]
impl Job {
    fn new() -> io::Result<Self> {
        // SAFETY: no attributes and no name, so the handle is not inherited.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self(handle);
        // SAFETY: the struct is plain data, for which zero means no limit.
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the pointer and size describe `limits`.
        let set = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            )
        };
        if set == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    fn assign(&self, child: &Child) -> io::Result<()> {
        // SAFETY: both handles are open.
        if unsafe { AssignProcessToJobObject(self.0, child.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn end(&self) {
        // SAFETY: the handle is open.
        unsafe { TerminateJobObject(self.0, 1) };
    }
}

#[cfg(windows)]
impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Elsewhere each process is only ended by itself.
#[cfg(not(windows))]
struct Job;

#[cfg(not(windows))]
impl Job {
    fn new() -> io::Result<Self> {
        Ok(Self)
    }

    fn assign(&self, _: &Child) -> io::Result<()> {
        Ok(())
    }

    fn end(&self) {}
}

type Tail = Arc<Mutex<VecDeque<String>>>;

struct Engine {
    kind: EngineKind,
    child: Child,
    readers: Vec<JoinHandle<()>>,
    tail: Tail,
}

impl Engine {
    fn has_exited(&mut self) -> bool {
        // A child that cannot be asked counts as gone.
        !matches!(self.child.try_wait(), Ok(None))
    }
}

struct Engines {
    job: Job,
    as_service: bool,
    list: Vec<Engine>,
}

impl Engines {
    fn kill(&mut self) {
        self.job.end();
        for engine in &mut self.list {
            // Also covers a child that never made it into the job. Both calls
            // fail only when it is already gone.
            let _ = engine.child.kill();
            let _ = engine.child.wait();
            for reader in engine.readers.drain(..) {
                let _ = reader.join();
            }
        }
    }

    /// Stops everything, then reports `index` with its last lines.
    fn failed(&mut self, index: usize) -> (EngineKind, String) {
        self.kill();
        let engine = &self.list[index];
        let tail = engine.tail.lock().unwrap_or_else(|e| e.into_inner());
        let lines: Vec<&str> = tail.iter().map(String::as_str).collect();
        (engine.kind, lines.join("\n"))
    }

    fn exited(&mut self) -> Option<usize> {
        self.list.iter_mut().position(Engine::has_exited)
    }

    fn spawn(
        &mut self,
        config: &EngineConfig,
        dir: &Path,
        logs: &broadcast::Sender<String>,
    ) -> io::Result<()> {
        let (file, args): (_, &[&str]) = match config.kind {
            EngineKind::SingBox => ("sing-box.exe", &["run", "--disable-color", "-c", "stdin"]),
            EngineKind::Xray => (XRAY_FILE, &["run", "-c", "stdin:"]),
        };
        let mut command = if self.as_service {
            service_command(&dir.join(file), dir)?
        } else {
            let mut command = Command::new(dir.join(file));
            // Xray takes settings from these, among them a folder of configs
            // that it merges into ours. sing-box takes its configs from flags
            // only.
            for (key, _) in std::env::vars_os() {
                let lower = key.to_string_lossy().to_ascii_lowercase();
                if lower.starts_with("xray.") || lower.starts_with("xray_") {
                    command.env_remove(key);
                }
            }
            // The certificates of newer Androids are kept in the first folder,
            // which Go does not know.
            if cfg!(target_os = "android") {
                command.env("SSL_CERT_DIR", crate::http::CERTIFICATES.join(":"));
            }
            command
        };
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);
        let mut child = command.spawn()?;
        let tail = Tail::default();
        let mut readers = Vec::new();
        if let Some(out) = child.stdout.take() {
            readers.push(read_lines(out, tail.clone(), logs.clone()));
        }
        if let Some(err) = child.stderr.take() {
            readers.push(read_lines(err, tail.clone(), logs.clone()));
        }
        let stdin = child.stdin.take();
        let assigned = self.job.assign(&child);
        self.list.push(Engine {
            kind: config.kind,
            child,
            readers,
            tail,
        });
        // The engine waits for its config, so it does nothing before this point.
        assigned?;
        let written = stdin
            .ok_or_else(|| io::Error::other("no stdin"))
            .and_then(|mut stdin| stdin.write_all(config.json.to_string().as_bytes()));
        match written {
            // It already quit; its own message says why.
            Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e),
            _ => Ok(()),
        }
    }
}

/// The program as SYSTEM should run it: with nothing from our own environment,
/// and `dir`, which only administrators can write, to work and put files in.
#[cfg(windows)]
fn service_command(program: &Path, dir: &Path) -> io::Result<Command> {
    let mut buffer = [0; 260];
    let length = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    let windows = match buffer.get(..length as usize) {
        Some(path) if length > 0 => OsString::from_wide(path),
        _ => return Err(io::Error::last_os_error()),
    };
    let temp = dir.join("temp");
    std::fs::create_dir_all(&temp)?;
    let mut command = Command::new(program);
    command
        .current_dir(dir)
        .env_clear()
        .env("SystemRoot", &windows)
        .env("windir", &windows)
        .env("TEMP", &temp)
        .env("TMP", &temp);
    Ok(command)
}

#[cfg(not(windows))]
fn service_command(_: &Path, _: &Path) -> io::Result<Command> {
    Err(io::ErrorKind::Unsupported.into())
}

impl Drop for Engines {
    fn drop(&mut self) {
        self.kill();
    }
}

fn read_lines(
    from: impl Read + Send + 'static,
    tail: Tail,
    logs: broadcast::Sender<String>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut from = BufReader::new(from);
        let mut bytes = Vec::new();
        // Also covers a child that never made it into the job. Fails only if it is already gone.
        while from.read_until(b'\n', &mut bytes).is_ok_and(|n| n > 0) {
            let line = String::from_utf8_lossy(&bytes).trim_end().to_string();
            bytes.clear();
            if line.is_empty() {
                continue;
            }
            let mut tail = tail.lock().unwrap_or_else(|e| e.into_inner());
            if tail.len() == TAIL {
                tail.pop_front();
            }
            tail.push_back(line.clone());
            drop(tail);
            // Fails only when nobody is listening.
            let _ = logs.send(line);
        }
    })
}

/// Xray reads settings from these, including a config folder it merges into ours. sing-box takes configs from flags only.
fn bind_error(port: u16, _: io::Error) -> EngineError {
    EngineError::PortInUse(port)
}

/// Newer Androids keep certificates in the first folder, which Go does not know about.
pub fn free_port(taken: &[u16]) -> Option<u16> {
    (0..100).find_map(|_| {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
        let port = listener.local_addr().ok()?.port();
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok();
        (udp && !taken.contains(&port)).then_some(port)
    })
}

fn check_port(port: u16, udp: bool) -> Result<(), EngineError> {
    let address = (Ipv4Addr::LOCALHOST, port);
    TcpListener::bind(address).map_err(|e| bind_error(port, e))?;
    if udp {
        UdpSocket::bind(address).map_err(|e| bind_error(port, e))?;
    }
    Ok(())
}

/// Starts plans. Only the Windows service may run one that creates the TUN
/// adapter, and builds its runner with `allow_tun`.
#[derive(Default)]
pub struct Runner {
    tun: bool,
}

pub struct Running {
    pids: Vec<u32>,
    stop: Option<mpsc::Sender<()>>,
    monitor: Option<JoinHandle<()>>,
    logs: broadcast::Sender<String>,
    exited: watch::Receiver<Option<String>>,
}

impl Runner {
    pub fn new() -> Self {
        Self::default()
    }

    /// For the service's `main` only. The engines also get an environment of
    /// their own and the engine folder to work in.
    pub fn allow_tun() -> Self {
        Self { tun: true }
    }

    /// For running as SYSTEM: an empty environment, with `dir` (writable only by administrators) as working folder.
    pub fn start(
        &self,
        plan: &RunPlan,
        dir: &Path,
        o: &RunOptions,
    ) -> Result<Running, EngineError> {
        self.start_cancellable(plan, dir, o, &|| false)
    }

    pub fn start_cancellable(
        &self,
        plan: &RunPlan,
        dir: &Path,
        o: &RunOptions,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Running, EngineError> {
        if !self.tun && creates_adapter(plan) {
            return Err(EngineError::TunRefused);
        }
        start_all(plan, dir, o, START_LIMIT, cancelled, self.tun)
    }
}

fn creates_adapter(plan: &RunPlan) -> bool {
    plan.processes.iter().any(|config| {
        let inbounds = config.json["inbounds"].as_array();
        inbounds.into_iter().flatten().any(|inbound| {
            ["type", "protocol"].iter().any(|key| {
                inbound[key]
                    .as_str()
                    .is_some_and(|v| v.eq_ignore_ascii_case("tun"))
            })
        })
    })
}

/// `Runner::start` with a `limit` per engine, which also gives up, with
/// `Timeout`, once `cancelled` says so. It does not look for a TUN inbound:
/// only the runner and probes, which never build one, call it.
pub(crate) fn start_unless(
    plan: &RunPlan,
    dir: &Path,
    o: &RunOptions,
    limit: Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<Running, EngineError> {
    start_all(plan, dir, o, limit, cancelled, false)
}

fn start_all(
    plan: &RunPlan,
    dir: &Path,
    o: &RunOptions,
    limit: Duration,
    cancelled: &dyn Fn() -> bool,
    as_service: bool,
) -> Result<Running, EngineError> {
    for config in &plan.processes {
        match config.kind {
            EngineKind::SingBox => {
                check_port(plan.ready_port, false)?;
                check_port(o.api_port, false)?;
                if let (Some(t), true) = (&o.tun, plan.processes.len() > 1) {
                    check_port(t.egress_port, true)?;
                }
            }
            // Windows excluded port ranges give "permission denied"; any other bind failure is just as fatal for the port.
            EngineKind::Xray => check_port(o.xray_port, true)?,
        }
    }
    let Some(first) = plan.processes.first() else {
        return Err(EngineError::Spawn {
            kind: EngineKind::SingBox,
            message: "nothing to run".into(),
        });
    };
    let spawn_error = |kind, error: io::Error| EngineError::Spawn {
        kind,
        message: error.to_string(),
    };
    let (logs, _) = broadcast::channel(256);
    let mut engines = Engines {
        job: Job::new().map_err(|e| spawn_error(first.kind, e))?,
        as_service,
        list: Vec::new(),
    };
    for config in &plan.processes {
        let deadline = Instant::now() + limit;
        engines
            .spawn(config, dir, &logs)
            .map_err(|e| spawn_error(config.kind, e))?;
        let port = match config.kind {
            EngineKind::SingBox => plan.ready_port,
            EngineKind::Xray => o.xray_port,
        };
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        loop {
            let accepts = TcpStream::connect_timeout(&address, POLL).is_ok();
            // Checked after connecting: the answer may not have been ours.
            if let Some(index) = engines.exited() {
                let (kind, last_log) = engines.failed(index);
                return Err(EngineError::Exited { kind, last_log });
            }
            if Instant::now() >= deadline || cancelled() {
                return Err(EngineError::Timeout);
            }
            if accepts {
                break;
            }
            thread::sleep(POLL);
        }
    }

    let pids = engines.list.iter().map(|e| e.child.id()).collect();
    let (stop, stopped) = mpsc::channel::<()>();
    let (exit, exited) = watch::channel(None);
    // Owns the engines: returning stops them all.
    let monitor = thread::spawn(move || {
        while stopped.recv_timeout(POLL) == Err(mpsc::RecvTimeoutError::Timeout) {
            if let Some(index) = engines.exited() {
                let (kind, last_log) = engines.failed(index);
                exit.send_replace(Some(format!("{} exited: {last_log}", name(kind))));
                return;
            }
        }
    });
    Ok(Running {
        pids,
        stop: Some(stop),
        monitor: Some(monitor),
        logs,
        exited,
    })
}

impl Running {
    pub fn stop(self) {}

    pub fn logs(&self) -> broadcast::Receiver<String> {
        self.logs.subscribe()
    }

    /// `allow_tun` is for the service's `main` only; the engines also get a clean environment.
    pub fn exited(&self) -> watch::Receiver<Option<String>> {
        self.exited.clone()
    }
}

impl fmt::Debug for Running {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Running({:?})", self.pids)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // Blocks until each engine accepts connections, at most 30 s per engine.
        self.stop = None;
        if let Some(monitor) = self.monitor.take() {
            // Does not check for a TUN inbound: only the runner and probes, which never build one, call it.
            let _ = monitor.join();
        }
    }
}

const HIDDEN: &str = "[hidden]";

/// Settings whose values must not leave this PC, without `_` or `-`.
const SECRET_KEYS: [&str; 35] = [
    "endpoint",
    "server",
    "serveraddress",
    "servername",
    "sni",
    "address",
    "addresses",
    "host",
    "httphost",
    "path",
    "httppath",
    "servicename",
    "spiderx",
    "uuid",
    "id",
    "user",
    "username",
    "password",
    "pass",
    "obfspassword",
    "auth",
    "authstr",
    "token",
    "secret",
    "authorization",
    "encryption",
    "privatekey",
    "secretkey",
    "publickey",
    "peerpublickey",
    "presharedkey",
    "shortid",
    "shortids",
    "mldsa65verify",
    "headers",
];

/// What Go leaves as it is when it escapes a part of a URL.
const UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
const QUERY_WITH_SLASHES: &AsciiSet = &UNRESERVED.remove(b'/');
/// A URL path keeps more.
const PATH: &AsciiSet = &QUERY_WITH_SLASHES
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b',')
    .remove(b':')
    .remove(b';')
    .remove(b'=')
    .remove(b'@');

/// `host` of `host:port` or `[host]:port`.
fn without_port(text: &str) -> Option<&str> {
    let (host, port) = text.rsplit_once(':')?;
    if port.parse::<u16>().is_err() {
        return None;
    }
    match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(inner) => Some(inner),
        None => (!host.is_empty() && !host.contains(':')).then_some(host),
    }
}

fn add_forms(text: &str, found: &mut Vec<String>) {
    // Lists are written with commas; queries, masks and ports may be dropped.
    for part in text.split(',').map(str::trim) {
        let bare = part.split(['?', '/']).next().unwrap_or_default();
        let before_query = part.split('?').next().unwrap_or_default();
        let host = without_port(bare).unwrap_or_default();
        for value in [part, bare, before_query, host] {
            if matches!(value, "" | "/" | "none" | "auto") {
                continue;
            }
            let decoded = percent_decode_str(value).decode_utf8_lossy();
            for set in [PATH, UNRESERVED, QUERY_WITH_SLASHES] {
                let encoded = utf8_percent_encode(&decoded, set).to_string();
                // Queries write a space as `+`.
                found.push(encoded.replace("%20", "+").to_ascii_lowercase());
                found.push(encoded.to_ascii_lowercase());
            }
            found.push(decoded.to_ascii_lowercase());
            found.push(value.to_ascii_lowercase());
        }
    }
}

/// The strings under secret keys, at any depth.
fn secrets(value: &Value, secret: bool, found: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                let key = key.to_ascii_lowercase().replace(['_', '-'], "");
                match value {
                    // `name=value;name=value`; the modes say nothing about the server.
                    Value::String(options) if key == "pluginopts" => options
                        .split(';')
                        .filter_map(|option| option.split_once('='))
                        .filter(|(name, _)| !matches!(*name, "obfs" | "mode"))
                        .for_each(|(_, value)| add_forms(value, found)),
                    _ => secrets(value, secret || SECRET_KEYS.contains(&key.as_str()), found),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|v| secrets(v, secret, found)),
        Value::String(text) if secret => add_forms(text, found),
        _ => {}
    }
}

/// Where public IP addresses are written: an engine logs the address a server
/// name resolved to.
fn public_addresses(line: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut start = 0;
    let part_of_address = |c: char| c.is_ascii_hexdigit() || c == '.' || c == ':';
    for token in line.split(|c| !part_of_address(c)) {
        let trimmed = token.trim_end_matches(['.', ':']);
        // A prefix such as `tcp:` leaves its end on the token, so also try
        // after each `:` and `.`, longest first.
        let after = trimmed.match_indices([':', '.']).map(|(at, _)| at + 1);
        let address = std::iter::once(0).chain(after).find_map(|from| {
            let text = &trimmed[from..];
            if let Ok(ip) = text.parse::<IpAddr>() {
                return Some((ip, from, text.len()));
            }
            let with_port = text.parse::<SocketAddr>().ok()?;
            Some((with_port.ip(), from, text.rfind(':')?))
        });
        if let Some((ip, from, length)) = address
            && !ip.is_unspecified()
            && !is_private(&ip.to_string())
        {
            spans.push((start + from, start + from + length));
        }
        // Every separator is one character.
        let next = start + token.len();
        start = next + line[next..].chars().next().map_or(0, char::len_utf8);
    }
    spans
}

/// `line` without the server, keys and passwords of `p`, or any public address.
pub fn redact(line: &str, p: &Profile) -> String {
    let mut found = Vec::new();
    match serde_json::to_value(p) {
        Ok(value) => secrets(&value, false, &mut found),
        // Nothing to compare against, so nothing can be shown safely.
        Err(_) => return HIDDEN.into(),
    }
    // ASCII lowercasing keeps every position.
    let lower = line.to_ascii_lowercase();
    let mut spans = public_addresses(line);
    for secret in &found {
        spans.extend(
            lower
                .match_indices(secret)
                .map(|(at, _)| (at, at + secret.len())),
        );
    }
    spans.sort_unstable();
    let mut out = String::new();
    let (mut copied, mut hidden_to) = (0, None);
    for (from, to) in spans {
        match hidden_to {
            // Overlaps the last one.
            Some(end) if from < end => {
                copied = copied.max(to);
                hidden_to = Some(end.max(to));
            }
            _ => {
                out.push_str(&line[copied..from]);
                out.push_str(HIDDEN);
                copied = to;
                hidden_to = Some(to);
            }
        }
    }
    out.push_str(&line[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, ErrorKind};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    use serde_json::json;

    use super::*;
    use crate::config::{EngineConfig, build};
    use crate::import::parse_many;
    use crate::links::parse_link;

    const ID: &str = "11111111-1111-1111-1111-111111111111";

    fn dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../engines")
    }

    #[test]
    fn a_port_taken_on_udp_is_not_picked() {
        let held = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert!(!usable(held.local_addr().unwrap().port()));
    }

    #[test]
    fn free_ports_differ() {
        let a = free_port(&[]).unwrap();
        assert_ne!(free_port(&[a]).unwrap(), a);
    }

    #[test]
    fn engine_environment_is_built_from_scratch() {
        let dir = std::env::temp_dir().join(format!("vex-env-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let cmd = Path::new(r"C:\Windows\System32\cmd.exe");
        let run = |args: &[&str]| {
            let mut command = service_command(cmd, &dir).unwrap();
            let output = command.args(args).output().unwrap();
            String::from_utf8_lossy(&output.stdout).to_ascii_lowercase()
        };
        let set = run(&["/d", "/c", "set"]);
        let names: Vec<_> = set.lines().filter_map(|l| l.split('=').next()).collect();
        // cmd.exe adds three of its own. This process has far more.
        for name in names {
            let ours = ["systemroot", "windir", "temp", "tmp"].contains(&name);
            assert!(
                ours || ["comspec", "pathext", "prompt", "path"].contains(&name),
                "{name}"
            );
        }
        let folder = dir.to_str().unwrap().to_ascii_lowercase();
        assert!(set.contains(&format!("temp={folder}\\temp")), "{set}");
        assert!(!set.contains("cargo"), "{set}");
        assert_eq!(run(&["/d", "/c", "cd"]).trim(), folder);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Free on TCP and UDP, as the runner needs. Windows may hand out a TCP port
    /// whose UDP side the system holds, such as 4500.
    fn usable(port: u16) -> bool {
        free(port) && UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
    }

    /// A port no other test of this run has been given.
    fn pick() -> u16 {
        static GIVEN: Mutex<Vec<u16>> = Mutex::new(Vec::new());
        loop {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let mut given = GIVEN.lock().unwrap_or_else(|e| e.into_inner());
            if usable(port) && !given.contains(&port) {
                given.push(port);
                return port;
            }
        }
    }

    fn options() -> RunOptions {
        RunOptions {
            mixed_port: pick(),
            xray_port: pick(),
            api_port: pick(),
            api_secret: "made-up-secret".into(),
            ..Default::default()
        }
    }

    fn profile(link: &str) -> Profile {
        parse_link(&link.replace("ID", ID)).unwrap()
    }

    fn plan(o: &RunOptions) -> RunPlan {
        build(&profile("trojan://pw@example.com:443"), o).unwrap()
    }

    fn both(o: &RunOptions) -> RunPlan {
        let link = "vless://ID@example.com:443?type=xhttp&security=tls&path=%2Fx";
        build(&profile(link), o).unwrap()
    }

    fn free(port: u16) -> bool {
        TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
    }

    fn accepts(port: u16) -> bool {
        TcpStream::connect_timeout(
            &(Ipv4Addr::LOCALHOST, port).into(),
            Duration::from_millis(200),
        )
        .is_ok()
    }

    fn wait_until(what: impl Fn() -> bool) -> bool {
        // Generous for a busy PC; a passing test does not wait it out.
        let end = Instant::now() + START_LIMIT;
        while !what() {
            if Instant::now() > end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        true
    }

    #[test]
    fn port_in_use_is_reported() {
        for index in 0..3 {
            let o = options();
            let port = [o.mixed_port, o.api_port, o.xray_port][index];
            let _held = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
            let error = Runner::new().start(&both(&o), &dir(), &o).err().unwrap();
            assert!(
                matches!(error, EngineError::PortInUse(p) if p == port),
                "{error:?}"
            );
        }
    }

    #[test]
    fn refused_bind_counts_as_port_in_use() {
        for kind in [ErrorKind::PermissionDenied, ErrorKind::AddrInUse] {
            assert!(matches!(
                bind_error(3920, kind.into()),
                EngineError::PortInUse(3920)
            ));
        }
    }

    #[test]
    fn bad_config_returns_engine_message() {
        for kind in [EngineKind::SingBox, EngineKind::Xray] {
            let o = options();
            let json = json!({"outbounds": [{"type": "made-up-kind", "protocol": "made-up-kind"}]});
            let bad = RunPlan {
                processes: vec![EngineConfig { kind, json }],
                ready_port: o.mixed_port,
            };
            match Runner::new().start(&bad, &dir(), &o) {
                Err(EngineError::Exited { kind: k, last_log }) => {
                    assert_eq!(k, kind);
                    assert!(last_log.contains("made-up-kind"), "{last_log}");
                }
                other => panic!("{:?}", other.err()),
            }
        }
    }

    #[test]
    fn runner_refuses_tun_by_default() {
        let mut o = options();
        o.engine_dir = dir();
        o.tun = Some(crate::config::TunOptions {
            egress_port: pick(),
            egress_user: "made-up-user".into(),
            egress_pass: "made-up-pass".into(),
        });
        let plan = build(&profile("trojan://pw@example.com:443"), &o).unwrap();
        // No folder: nothing could be started even if it were allowed.
        let none = Path::new("no-such-folder");
        let error = Runner::new().start(&plan, none, &o).err();
        assert!(matches!(error, Some(EngineError::TunRefused)), "{error:?}");
        let error = Runner::allow_tun().start(&plan, none, &o).err();
        assert!(
            matches!(error, Some(EngineError::Spawn { .. })),
            "{error:?}"
        );
    }

    #[test]
    fn missing_engine_is_reported() {
        let o = options();
        let error = Runner::new().start(&plan(&o), Path::new("no-such-folder"), &o);
        assert!(matches!(error.err(), Some(EngineError::Spawn { .. })));
    }

    #[test]
    fn slow_start_times_out_and_leaves_nothing() {
        let o = options();
        let error = start_unless(&plan(&o), &dir(), &o, Duration::ZERO, &|| false);
        assert!(matches!(error.err(), Some(EngineError::Timeout)));
        assert!(free(o.mixed_port) && free(o.api_port));
    }

    #[test]
    fn a_cancelled_start_leaves_nothing() {
        let o = options();
        let started = Instant::now();
        let error = start_unless(&both(&o), &dir(), &o, START_LIMIT, &|| true);
        assert!(matches!(error.err(), Some(EngineError::Timeout)));
        assert!(started.elapsed() < START_LIMIT);
        assert!(free(o.mixed_port) && free(o.xray_port) && free(o.api_port));
    }

    #[test]
    fn second_engine_failing_stops_the_first() {
        let o = options();
        let mut plan = both(&o);
        plan.processes[1].json = json!({"outbounds": [{"type": "made-up-kind"}]});
        let error = Runner::new().start(&plan, &dir(), &o).err();
        assert!(
            matches!(
                error,
                Some(EngineError::Exited {
                    kind: EngineKind::SingBox,
                    ..
                })
            ),
            "{error:?}"
        );
        assert!(free(o.xray_port));
    }

    #[test]
    fn stop_frees_port() {
        let o = options();
        let running = Runner::new().start(&both(&o), &dir(), &o).unwrap();
        assert!(accepts(o.mixed_port) && accepts(o.xray_port));
        let exited = running.exited();
        running.stop();
        assert!(free(o.mixed_port) && free(o.xray_port) && free(o.api_port));
        // Stopping on purpose is not an engine exit.
        assert_eq!(*exited.borrow(), None);
    }

    #[test]
    fn one_engine_exiting_stops_the_other() {
        for (killed, other_is_xray) in [(0, false), (1, true)] {
            let o = options();
            let running = Runner::new().start(&both(&o), &dir(), &o).unwrap();
            let exited = running.exited();
            // Our own child.
            let status = Command::new("taskkill")
                .args(["/F", "/PID", &running.pids[killed].to_string()])
                .stdout(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success());
            assert!(wait_until(|| exited.borrow().is_some()));
            let message = exited.borrow().clone().unwrap();
            let name = if killed == 0 { "Xray" } else { "sing-box" };
            assert!(message.starts_with(name), "{message}");
            let other = if other_is_xray {
                o.xray_port
            } else {
                o.mixed_port
            };
            assert!(free(other));
        }
    }

    #[test]
    fn logs_are_streamed() {
        let o = options();
        let running = Runner::new().start(&plan(&o), &dir(), &o).unwrap();
        let mut logs = running.logs();
        // A request the local port cannot parse gets logged.
        let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, o.mixed_port)).unwrap();
        std::io::Write::write_all(&mut socket, b"\x05\x01\x7f\r\n\r\n").unwrap();
        drop(socket);
        assert!(wait_until(|| !logs.is_empty()));
        assert!(!logs.try_recv().unwrap().is_empty());
    }

    const HELPER: &str = "VEX_TEST_HELPER_PORTS";

    /// Run as a separate process by the test below; does nothing otherwise.
    #[test]
    fn helper_app() {
        let Ok(ports) = std::env::var(HELPER) else {
            return;
        };
        let ports: Vec<u16> = ports.split(',').map(|p| p.parse().unwrap()).collect();
        let o = RunOptions {
            mixed_port: ports[0],
            xray_port: ports[1],
            api_port: ports[2],
            api_secret: "made-up-secret".into(),
            ..Default::default()
        };
        let _running = Runner::new().start(&both(&o), &dir(), &o).unwrap();
        println!("\nvex-ready");
        // Until the parent test kills this process.
        std::thread::sleep(4 * START_LIMIT);
    }

    #[test]
    fn redact_hides_endpoints_and_plugin_options() {
        let wireguard = json!({"outbounds": [{"protocol": "wireguard", "settings": {
            "peers": [{"endpoint": "wg.secret.example:51820"},
                      {"endpoint": "[2001:db8::9]:51820"}]}}]});
        hidden(
            &parse_many(&wireguard.to_string()).profiles.remove(0),
            &[
                "wg.secret.example:51820",
                "wg.secret.example",
                "2001:db8::9",
            ],
        );
        let plugin = json!({"outbounds": [{"type": "shadowsocks", "server": "s.example",
            "plugin": "obfs-local",
            "plugin_opts": "obfs=http;obfs-host=front.secret.example;path=/obfs-path"}]});
        let p = parse_many(&plugin.to_string()).profiles.remove(0);
        hidden(&p, &["front.secret.example", "/obfs-path"]);
        // The option values that say nothing about the server stay readable.
        assert_eq!(redact("http obfs", &p), "http obfs");
    }

    #[test]
    fn redact_hides_encoded_and_port_stripped_forms() {
        let p = profile(
            "vless://ID@example.com:443?type=ws&security=tls&path=%2Fsecret%20path%2F%C3%BC&host=cdn.example%3A8443",
        );
        hidden(
            &p,
            &[
                "/secret path/\u{fc}",
                "/secret%20path/%C3%BC",
                "%2Fsecret%20path%2F%C3%BC",
                "%2Fsecret+path%2F%C3%BC",
                "cdn.example:8443",
                "cdn.example",
            ],
        );
    }

    #[test]
    fn redact_hides_addresses_behind_a_prefix() {
        let p = profile("trojan://hunter2@secret.example.com:443");
        for (line, out) in [
            ("tcp:203.0.113.9:443", "tcp:[hidden]:443"),
            ("udp:203.0.113.9:53 ok", "udp:[hidden]:53 ok"),
            ("addr:203.0.113.9.", "addr:[hidden]."),
            ("from.203.0.113.9", "from.[hidden]"),
            ("tcp:2001:db8::7", "tcp:[hidden]"),
            ("tcp:127.0.0.1:2090", "tcp:127.0.0.1:2090"),
            ("tcp:192.168.1.2:80", "tcp:192.168.1.2:80"),
        ] {
            assert_eq!(redact(line, &p), out);
        }
    }

    /// Xray merges a config folder named in the environment into ours.
    #[test]
    fn engine_ignores_config_from_the_environment() {
        let folder = std::env::temp_dir().join(format!("vex-test-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(
            folder.join("extra.json"),
            r#"{"outbounds": [{"protocol": "made-up-kind"}]}"#,
        )
        .unwrap();
        let started: Vec<bool> = ["XRAY_LOCATION_CONFDIR", "xray.location.confdir"]
            .iter()
            .map(|name| {
                let o = options();
                let mut app = helper(&o).env(name, &folder).spawn().unwrap();
                let ready = says_ready(&mut app);
                app.kill().unwrap();
                app.wait().unwrap();
                ready
            })
            .collect();
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!(started, [true, true]);
    }

    /// This test binary as a separate app running both engines.
    fn helper(o: &RunOptions) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "engine::tests::helper_app", "--nocapture"])
            .env(
                HELPER,
                format!("{},{},{}", o.mixed_port, o.xray_port, o.api_port),
            )
            .stdout(Stdio::piped());
        command
    }

    fn says_ready(app: &mut std::process::Child) -> bool {
        BufReader::new(app.stdout.take().unwrap())
            .lines()
            .any(|line| line.unwrap() == "vex-ready")
    }

    /// The app is killed: no destructor runs, only the job handle closes.
    #[test]
    fn dropping_parent_job_kills_children() {
        let o = options();
        let mut app = helper(&o).spawn().unwrap();
        let ready = says_ready(&mut app);
        let started = ready && accepts(o.mixed_port) && accepts(o.xray_port);
        app.kill().unwrap();
        app.wait().unwrap();
        assert!(started);
        assert!(wait_until(|| free(o.mixed_port) && free(o.xray_port)));
    }

    fn hidden(p: &Profile, secrets: &[&str]) {
        for secret in secrets {
            let upper = secret.to_ascii_uppercase();
            let line = format!("ERROR dial {secret}: refused ({upper})");
            let out = redact(&line, p);
            assert_eq!(out, "ERROR dial [hidden]: refused ([hidden])", "{secret}");
        }
    }

    #[test]
    fn redact_hides_server_uuid_password() {
        hidden(
            &profile("vless://ID@secret.example.com:443?security=tls&sni=front.example.net"),
            &["secret.example.com", ID, "front.example.net"],
        );
        hidden(
            &profile("trojan://hunter2@secret.example.com:443"),
            &["hunter2", "secret.example.com"],
        );
        hidden(
            &profile("hysteria2://hunter2@h.example:443?obfs=salamander&obfs-password=mud-pie"),
            &["hunter2", "mud-pie"],
        );
    }

    #[test]
    fn redact_hides_reality_xhttp_and_wireguard() {
        hidden(
            &profile(
                "vless://ID@example.com:443?type=xhttp&security=reality&pbk=PUBKEY123&sid=abcd0123&sni=a.example&pqv=VERIFY456&path=%2Fhidden-path&host=cdn.example&extra=%7B%22downloadSettings%22%3A%7B%22address%22%3A%22down.example%22%2C%22security%22%3A%22tls%22%7D%7D",
            ),
            &[
                "PUBKEY123",
                "abcd0123",
                "VERIFY456",
                "/hidden-path",
                "cdn.example",
                "down.example",
            ],
        );
        hidden(
            &profile("vless://ID@example.com:443?encryption=mlkem768x25519plus.native.0rtt.KEYKEY"),
            &["mlkem768x25519plus.native.0rtt.KEYKEY"],
        );
        hidden(
            &profile(
                "wireguard://PRIVKEY%3D@wg.example:51820?publickey=PEERKEY%3D&address=10.7.0.2%2F32",
            ),
            &["PRIVKEY=", "PEERKEY=", "10.7.0.2", "wg.example"],
        );
        let custom = json!({"outbounds": [{"protocol": "vless", "settings": {"vnext": [
            {"address": "c.example", "users": [{"id": "custom-id-value", "encryption": "none"}]}]}}],
            "endpoints": [{"private_key": "CUSTOMPRIV", "peers": [{"pre_shared_key": "CUSTOMPSK"}]}]});
        hidden(
            &parse_many(&custom.to_string()).profiles.remove(0),
            &["c.example", "custom-id-value", "CUSTOMPRIV", "CUSTOMPSK"],
        );
    }

    #[test]
    fn redact_hides_resolved_addresses_but_not_local_ones() {
        let p = profile("trojan://hunter2@secret.example.com:443");
        assert_eq!(
            redact(
                "12:30:05 dial tcp 203.0.113.9:443: via [2001:db8::7]:443, 127.0.0.1:2090 none",
                &p
            ),
            "12:30:05 dial tcp [hidden]:443: via [[hidden]]:443, 127.0.0.1:2090 none"
        );
    }
}
