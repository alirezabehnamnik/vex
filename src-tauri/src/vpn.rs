//! Whole PC mode: the link to the Vex service, and the elevated setup program
//! that installs it.

use std::collections::BTreeMap;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};
use std::{mem, ptr};

use serde::Serialize;
use vex_core::config::Mode;
use vex_core::model::Profile;
use vex_core::usage::{self, Entry, Split};
use vex_core::vpn::client::{self, Client, ConnectError, ServerIdentity};
use vex_core::vpn::pipe::PIPE_NAME;
use vex_core::vpn::protocol::{PROTOCOL, Reply, Request, VpnError};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_CANCELLED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
    GetLastError,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_START,
    SERVICE_STATUS_PROCESS, StartServiceW,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

use crate::error::AppError;
use crate::state::{Session, StartOptions, State};

/// The name `vex-setup` installs the service under.
const SERVICE_NAME: &str = "VexService";
/// Where setup puts it, in Program Files.
const SERVICE_FOLDER: &str = "Vex Service";
/// The service is updated together with the app.
const VERSION: &str = env!("CARGO_PKG_VERSION");
const STEP: Duration = Duration::from_millis(100);
const HELLO_LIMIT: Duration = Duration::from_secs(10);
const START_LIMIT: Duration = Duration::from_secs(90);
const STOP_LIMIT: Duration = Duration::from_secs(10);
/// Kept until `poll` takes them.
const MAX_PENDING: usize = 500;

/// What has to be done before Whole PC mode can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum VpnSetup {
    Missing,
    /// The service is gone and some of its files are not: Remove finishes it.
    Leftover,
    NeedsUpdate,
    /// Installed, but it does not start or answer: setup puts it right.
    Broken,
    Ready,
}

pub trait Pipe: Send {
    fn send(&self, request: &Request) -> Result<(), VpnError>;
    fn receive(&self, limit: Duration) -> Result<Reply, RecvTimeoutError>;
}

impl Pipe for Client {
    fn send(&self, request: &Request) -> Result<(), VpnError> {
        Client::send(self, request)
    }

    fn receive(&self, limit: Duration) -> Result<Reply, RecvTimeoutError> {
        Client::receive(self, limit)
    }
}

pub trait Service: Send + Sync {
    fn installed(&self) -> bool;
    /// Files of a service that is not installed any more.
    fn leftover(&self) -> bool {
        false
    }
    fn present(&self) -> bool {
        self.installed() || self.leftover()
    }
    /// Starts it if it does not run, and connects.
    fn open(&self) -> Result<Box<dyn Pipe>, AppError>;
}

#[derive(Default)]
struct Link {
    pipe: Option<Box<dyn Pipe>>,
    /// Counts the starts, so that an older session knows it was replaced.
    generation: u32,
    logs: Vec<String>,
    traffic: Vec<(u64, u64)>,
    usage: BTreeMap<String, Split>,
    /// Why the running connection is over, and whether strict mode still blocks.
    ended: Option<(AppError, bool)>,
    /// A strict session has worked and the service has not lifted its block, so
    /// a failed strict start stays blocked.
    protected: bool,
}

impl Link {
    fn log(&mut self, line: String) {
        if self.logs.len() < MAX_PENDING {
            self.logs.push(line);
        }
    }

    /// Takes in what the service has said.
    fn pump(&mut self) {
        while let Some(pipe) = &self.pipe {
            match pipe.receive(Duration::ZERO) {
                Ok(Reply::Log(line)) => self.log(line),
                Ok(Reply::Usage(entries)) => usage::put(&mut self.usage, entries),
                Ok(Reply::Traffic { up, down }) => {
                    if self.traffic.len() < MAX_PENDING {
                        self.traffic.push((up, down));
                    }
                }
                Ok(Reply::Ended { error, blocked }) => {
                    self.ended = Some((app_error(error), blocked));
                    self.protected = blocked;
                }
                Ok(_) => {}
                Err(RecvTimeoutError::Timeout) => return,
                Err(RecvTimeoutError::Disconnected) => {
                    // A block goes with the service that held it.
                    let error = match self.ended.take() {
                        Some((error, _)) => error,
                        None => AppError::new("vpnGone"),
                    };
                    self.ended = Some((error, false));
                    self.protected = false;
                    self.pipe = None;
                }
            }
        }
    }

    /// Ends what the service runs, and lets go of it.
    fn stop(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.logs.clear();
        self.traffic.clear();
        self.usage.clear();
        self.ended = None;
        self.protected = false;
        let Some(pipe) = self.pipe.take() else {
            return;
        };
        if pipe.send(&Request::Stop).is_err() {
            return;
        }
        // Until the engines are gone, so that their ports are free again.
        let until = Instant::now() + STOP_LIMIT;
        while Instant::now() < until {
            match pipe.receive(STEP) {
                Ok(Reply::Stopped) | Err(RecvTimeoutError::Disconnected) => return,
                _ => {}
            }
        }
    }
}

pub struct Vpn {
    service: Box<dyn Service>,
    link: Arc<Mutex<Link>>,
    /// Whether the service is the app's version, once it has said.
    current: Mutex<Option<bool>>,
    start_limit: Duration,
}

impl Vpn {
    pub fn new(service: Box<dyn Service>) -> Self {
        Self {
            service,
            link: Arc::default(),
            current: Mutex::default(),
            start_limit: START_LIMIT,
        }
    }

    /// Why Whole PC mode cannot start, as far as it is known without waiting.
    pub fn check(&self) -> Result<(), AppError> {
        if !self.service.installed() {
            return Err(AppError::new("vpnSetup"));
        }
        if *lock(&self.current) == Some(false) {
            return Err(AppError::new("vpnUpdate"));
        }
        Ok(())
    }

    /// Asks an installed service for its version once, which starts it.
    pub fn setup_state(&self) -> VpnSetup {
        if !self.service.installed() {
            return if self.service.leftover() {
                VpnSetup::Leftover
            } else {
                VpnSetup::Missing
            };
        }
        if lock(&self.current).is_none() {
            let link = match self.link.try_lock() {
                Ok(link) => Some(link),
                Err(TryLockError::Poisoned(e)) => Some(e.into_inner()),
                // A start is under way, and will find out.
                Err(TryLockError::WouldBlock) => None,
            };
            if link.is_some_and(|link| link.pipe.is_none())
                && let Err(error) = self.hello(&|| false)
                // An older version, or one that works for somebody else.
                && !matches!(error.code, "vpnUpdate" | "vpnBusy")
            {
                return VpnSetup::Broken;
            }
        }
        match *lock(&self.current) {
            Some(false) => VpnSetup::NeedsUpdate,
            _ => VpnSetup::Ready,
        }
    }

    /// Forgets the version seen, after setup has changed it.
    pub fn forget(&self) {
        *lock(&self.current) = None;
    }

    fn hello(&self, cancelled: &dyn Fn() -> bool) -> Result<Box<dyn Pipe>, AppError> {
        let pipe = self.service.open()?;
        pipe.send(&Request::Hello { protocol: PROTOCOL })
            .map_err(app_error)?;
        let until = Instant::now() + HELLO_LIMIT;
        let reply = loop {
            match pipe.receive(STEP) {
                Ok(reply) => break reply,
                Err(RecvTimeoutError::Timeout) if !cancelled() && Instant::now() < until => {}
                Err(_) => return Err(AppError::new("vpnGone")),
            }
        };
        match reply {
            Reply::Hello { protocol, version } => {
                let current = protocol == PROTOCOL && version == VERSION;
                *lock(&self.current) = Some(current);
                if current {
                    Ok(pipe)
                } else {
                    Err(AppError::new("vpnUpdate"))
                }
            }
            _ => Err(AppError::new("vpnGone")),
        }
    }

    /// Replaces whatever the service runs. A start that is given up is left
    /// running, for the next one to take over or `release` to end. One that
    /// failed while strict mode still blocks is a session that has ended.
    pub fn start(
        &self,
        profile: &Profile,
        options: &StartOptions,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn Session>, AppError> {
        let mut link = lock(&self.link);
        link.pump();
        if link.pipe.is_none() {
            link.protected = false;
            link.pipe = Some(self.hello(cancelled)?);
        }
        link.generation = link.generation.wrapping_add(1);
        let id = link.generation;
        link.ended = None;
        link.traffic.clear();
        link.protected &= options.strict;
        let request = Request::Start {
            id,
            profile: profile.clone(),
            rules: crate::apps::engine_rules(&options.rules),
            strict: options.strict,
        };
        let pipe = link.pipe.take().ok_or_else(|| AppError::new("vpnGone"))?;
        pipe.send(&request).map_err(app_error)?;
        let until = Instant::now() + self.start_limit;
        // What ended the session before, if the service gives up without a
        // word on this one.
        let mut before = None;
        loop {
            if cancelled() {
                link.pipe = Some(pipe);
                return Err(AppError::new("vpnGone"));
            }
            if Instant::now() >= until {
                let error = AppError::new("vpnTimeout");
                link.pipe = Some(pipe);
                if link.protected {
                    link.ended = Some((error, true));
                    return Ok(self.session(id));
                }
                link.stop();
                return Err(error);
            }
            match pipe.receive(STEP) {
                Ok(Reply::Started { id: started }) if started == id => break,
                Ok(Reply::Failed {
                    id: failed,
                    error,
                    blocked,
                }) if failed == id => {
                    link.protected = blocked;
                    if !blocked {
                        // Nothing is left there, so the pipe is done with.
                        return Err(app_error(error));
                    }
                    // Letting go of the pipe would lift the block.
                    link.pipe = Some(pipe);
                    link.ended = Some((app_error(error), true));
                    return Ok(self.session(id));
                }
                Ok(Reply::Log(line)) => link.log(line),
                Ok(Reply::Ended { error, blocked }) => {
                    link.protected &= blocked;
                    before = Some(app_error(error));
                }
                Ok(_) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(before.unwrap_or_else(|| AppError::new("vpnGone")));
                }
            }
        }
        link.pipe = Some(pipe);
        link.protected = options.strict;
        Ok(self.session(id))
    }

    fn session(&self, generation: u32) -> Box<dyn Session> {
        Box::new(VpnSession {
            link: Arc::clone(&self.link),
            generation,
        })
    }

    /// Ends what a given up start may have left running.
    pub fn release(&self) {
        lock(&self.link).stop();
    }
}

struct VpnSession {
    link: Arc<Mutex<Link>>,
    generation: u32,
}

impl VpnSession {
    /// The link, unless a newer start has taken it over.
    fn link(&self) -> Option<MutexGuard<'_, Link>> {
        Some(lock(&self.link)).filter(|link| link.generation == self.generation)
    }
}

impl Session for VpnSession {
    fn exit(&self) -> Option<AppError> {
        let Some(mut link) = self.link() else {
            return Some(AppError::new("vpnGone"));
        };
        link.pump();
        link.ended.as_ref().map(|(error, _)| error.clone())
    }

    fn blocked(&self) -> bool {
        self.link()
            .is_some_and(|link| link.ended.as_ref().is_some_and(|(_, blocked)| *blocked))
    }

    fn logs(&mut self) -> Vec<String> {
        self.link()
            .map(|mut link| mem::take(&mut link.logs))
            .unwrap_or_default()
    }

    fn usage(&mut self) -> Vec<Entry> {
        self.link()
            .map(|mut link| usage::take(&mut link.usage, usize::MAX))
            .unwrap_or_default()
    }

    fn traffic(&mut self) -> Vec<(u64, u64)> {
        self.link()
            .map(|mut link| mem::take(&mut link.traffic))
            .unwrap_or_default()
    }
}

impl Drop for VpnSession {
    fn drop(&mut self) {
        if let Some(mut link) = self.link() {
            link.stop();
        }
    }
}

fn app_error(error: VpnError) -> AppError {
    match error {
        VpnError::Version => AppError::new("vpnUpdate"),
        VpnError::BadRequest => AppError::new("vpnRefused"),
        VpnError::Refused(why) => AppError::with("vpnRefused", why),
        VpnError::Engine(text) => AppError::with("engineExited", text),
        VpnError::Timeout => AppError::new("vpnTimeout"),
        VpnError::Strict => AppError::new("vpnStrict"),
        VpnError::Internal => AppError::new("vpnFailed"),
    }
}

/// Where setup puts the service and its engines. Only an administrator can
/// change what is in there.
pub fn service_folder() -> Option<PathBuf> {
    std::env::var_os("ProgramFiles").map(|dir| Path::new(&dir).join(SERVICE_FOLDER))
}

pub struct WindowsService;

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: opened by us, and closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// The service, opened for what the owner of the install may do.
fn open_service(access: u32) -> Result<ScHandle, u32> {
    let name = wide(SERVICE_NAME);
    // SAFETY: the null pointers mean this PC and its service database.
    let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        // SAFETY: reads the calling thread's last error.
        return Err(unsafe { GetLastError() });
    }
    let manager = ScHandle(manager);
    // SAFETY: the manager is open and `name` ends in a zero.
    let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), access) };
    if service.is_null() {
        // SAFETY: as above.
        return Err(unsafe { GetLastError() });
    }
    Ok(ScHandle(service))
}

impl ServerIdentity for WindowsService {
    fn service_pid(&self) -> Option<u32> {
        let service = open_service(SERVICE_QUERY_STATUS).ok()?;
        let mut status = SERVICE_STATUS_PROCESS::default();
        let size = size_of::<SERVICE_STATUS_PROCESS>() as u32;
        let mut needed = 0;
        let ok = unsafe {
            QueryServiceStatusEx(
                service.0,
                SC_STATUS_PROCESS_INFO,
                (&raw mut status).cast(),
                size,
                &mut needed,
            )
        };
        (ok != 0 && status.dwProcessId != 0).then_some(status.dwProcessId)
    }

    fn installed(&self) -> bool {
        !matches!(
            open_service(SERVICE_QUERY_STATUS),
            Err(ERROR_SERVICE_DOES_NOT_EXIST)
        )
    }
}

impl Service for WindowsService {
    fn installed(&self) -> bool {
        ServerIdentity::installed(self)
    }

    fn leftover(&self) -> bool {
        service_folder().is_some_and(|dir| dir.exists())
    }

    fn open(&self) -> Result<Box<dyn Pipe>, AppError> {
        let failed = |code: u32| match code {
            ERROR_SERVICE_DOES_NOT_EXIST => AppError::new("vpnSetup"),
            code => AppError::with("vpnStopped", code.to_string()),
        };
        let service = open_service(SERVICE_START | SERVICE_QUERY_STATUS).map_err(failed)?;
        // SAFETY: the service is open, and it takes no arguments.
        if unsafe { StartServiceW(service.0, 0, ptr::null()) } == 0 {
            // SAFETY: reads the calling thread's last error.
            let code = unsafe { GetLastError() };
            if code != ERROR_SERVICE_ALREADY_RUNNING {
                return Err(failed(code));
            }
        }
        match client::connect(PIPE_NAME, self) {
            Ok(client) => Ok(Box::new(client)),
            Err(error) => Err(AppError::new(match error {
                ConnectError::NotInstalled => "vpnSetup",
                ConnectError::Stopped => "vpnStopped",
                ConnectError::WrongServer => "vpnWrongServer",
                ConnectError::Busy => "vpnBusy",
                ConnectError::Io(_) => "vpnFailed",
            })),
        }
    }
}

/// Runs a program as administrator.
pub trait Elevator: Send + Sync {
    /// Its exit code, or `None` if the user said no to the Windows prompt.
    fn run(&self, exe: &Path, arguments: &str) -> io::Result<Option<u32>>;
}

pub struct RunAs;

impl Elevator for RunAs {
    fn run(&self, exe: &Path, arguments: &str) -> io::Result<Option<u32>> {
        let verb = wide("runas");
        let file: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
        let arguments = wide(arguments);
        // SAFETY: a plain C struct, for which zero is a valid start.
        let mut info: SHELLEXECUTEINFOW = unsafe { mem::zeroed() };
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = arguments.as_ptr();
        info.nShow = SW_HIDE;
        // SAFETY: the strings end in a zero and outlive the call.
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                Ok(None)
            } else {
                Err(error)
            };
        }
        if info.hProcess.is_null() {
            return Err(io::ErrorKind::Other.into());
        }
        let mut code = 0;
        // SAFETY: the process handle is ours, and closed once below.
        let ok = unsafe {
            WaitForSingleObject(info.hProcess, INFINITE);
            GetExitCodeProcess(info.hProcess, &mut code)
        };
        let result = if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Some(code))
        };
        // SAFETY: as above.
        unsafe { CloseHandle(info.hProcess) };
        result
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupAction {
    /// Installs or updates, for the user with this SID.
    Install,
    Remove,
}

pub struct Setup {
    pub elevator: Box<dyn Elevator>,
    /// `vex-setup.exe` beside the app. Never searched for.
    pub exe: PathBuf,
    pub engines: PathBuf,
}

impl Setup {
    /// Runs the setup program, which shows the Windows prompt. False if the
    /// user said no.
    pub fn run(&self, action: SetupAction, user: &str, state: &State) -> Result<bool, AppError> {
        let free = match state {
            State::Disconnected { .. } => true,
            // The service is not in use, and is about to be.
            State::Connected { mode, .. } => {
                action == SetupAction::Install && *mode == Mode::SystemProxy
            }
            _ => false,
        };
        if !free {
            return Err(AppError::new("setupConnected"));
        }
        let arguments = match action {
            SetupAction::Install => {
                // Setup takes nothing but a plain path on a drive. Tauri gives
                // `\\?\C:\...`, and the folder of a debug build has `..` in it.
                let engines = self
                    .engines
                    .to_str()
                    .and_then(|folder| std::path::absolute(crate::apps::plain(folder)).ok())
                    .and_then(|folder| folder.into_os_string().into_string().ok())
                    .ok_or_else(|| AppError::new("setupFiles"))?;
                ["install", "--user", user, "--engines", &engines]
                    .map(quote)
                    .join(" ")
            }
            SetupAction::Remove => "uninstall".to_owned(),
        };
        if !self.exe.is_file() {
            return Err(AppError::new("setupFiles"));
        }
        let code = self
            .elevator
            .run(&self.exe, &arguments)
            .map_err(|e| AppError::with("setupFailed", e.kind().to_string()))?;
        let failed = match code {
            None => return Ok(false),
            Some(0) => return Ok(true),
            Some(2) => "setupArguments",
            Some(3) => "setupFiles",
            Some(4) => "setupService",
            Some(5) => "setupRolledBack",
            Some(6) => "setupRestart",
            Some(7) => "setupBroken",
            Some(8) => "setupInUse",
            Some(9) => "setupFirewall",
            Some(_) => "setupFailed",
        };
        Err(AppError::new(failed))
    }
}

/// For the uninstaller: removes the helper, whatever state it is in. What is
/// left afterwards decides, as a "restart Windows" from setup can mean either.
/// A firewall rule on its own is worth a try but does not count as left: its
/// program is gone, so it opens nothing, and it cannot be removed at all while
/// the firewall service is off. The codes are explained at
/// `system::remove_helper`.
pub fn remove_helper(
    present: &dyn Fn() -> bool,
    rule_left: &dyn Fn() -> bool,
    elevator: &dyn Elevator,
    exe: &Path,
) -> i32 {
    // No prompt for those who never set it up.
    if !present() && !rule_left() {
        return 0;
    }
    if exe.is_file() && matches!(elevator.run(exe, "uninstall"), Ok(None)) {
        return 1;
    }
    if present() { 2 } else { 0 }
}

/// One argument, as `CommandLineToArgvW` reads it back.
fn quote(argument: &str) -> String {
    if !argument.is_empty() && !argument.contains([' ', '\t', '"']) {
        return argument.to_owned();
    }
    let mut quoted = String::from('"');
    let mut slashes = 0;
    for c in argument.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                // Those before a quote have to be doubled, and the quote escaped.
                quoted.extend(std::iter::repeat_n('\\', slashes + 1));
                slashes = 0;
            }
            _ => slashes = 0,
        }
        quoted.push(c);
    }
    // Or they would escape the closing quote.
    quoted.extend(std::iter::repeat_n('\\', slashes));
    quoted.push('"');
    quoted
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use vex_core::import::parse_many;
    use vex_core::rules::Rules;

    use super::*;

    type Sent = Arc<Mutex<Vec<Request>>>;

    struct FakePipe {
        sent: Sent,
        answer: Answer,
        replies: mpsc::Sender<Reply>,
        incoming: mpsc::Receiver<Reply>,
    }

    /// What the service says to each request.
    type Answer = Arc<dyn Fn(&Request) -> Vec<Reply> + Send + Sync>;

    impl Pipe for FakePipe {
        fn send(&self, request: &Request) -> Result<(), VpnError> {
            lock(&self.sent).push(request.clone());
            for reply in (self.answer)(request) {
                let _ = self.replies.send(reply);
            }
            Ok(())
        }

        fn receive(&self, limit: Duration) -> Result<Reply, RecvTimeoutError> {
            self.incoming.recv_timeout(limit)
        }
    }

    /// A service that cannot be reached, or is gone.
    struct Unreachable {
        installed: bool,
        leftover: bool,
        why: &'static str,
    }

    impl Service for Unreachable {
        fn installed(&self) -> bool {
            self.installed
        }

        fn leftover(&self) -> bool {
            self.leftover
        }

        fn open(&self) -> Result<Box<dyn Pipe>, AppError> {
            Err(AppError::new(self.why))
        }
    }

    struct FakeService {
        sent: Sent,
        answer: Answer,
    }

    impl Service for FakeService {
        fn installed(&self) -> bool {
            true
        }

        fn open(&self) -> Result<Box<dyn Pipe>, AppError> {
            let (replies, incoming) = mpsc::channel();
            Ok(Box::new(FakePipe {
                sent: Arc::clone(&self.sent),
                answer: Arc::clone(&self.answer),
                replies,
                incoming,
            }))
        }
    }

    /// A service of `version` that answers a start with `start`.
    fn vpn(
        version: &'static str,
        start: impl Fn(u32) -> Vec<Reply> + Send + Sync + 'static,
    ) -> (Vpn, Sent) {
        let sent = Sent::default();
        let service = FakeService {
            sent: Arc::clone(&sent),
            answer: Arc::new(move |request| match request {
                Request::Hello { .. } => vec![Reply::Hello {
                    protocol: PROTOCOL,
                    version: version.to_owned(),
                }],
                Request::Start { id, .. } => start(*id),
                Request::Stop => vec![Reply::Stopped],
            }),
        };
        (Vpn::new(Box::new(service)), sent)
    }

    fn kinds(sent: &Sent) -> Vec<String> {
        lock(sent).iter().map(|r| format!("{r:?}")).collect()
    }

    fn start(vpn: &Vpn, cancelled: bool) -> Result<Box<dyn Session>, AppError> {
        start_with(vpn, cancelled, false)
    }

    fn start_with(vpn: &Vpn, cancelled: bool, strict: bool) -> Result<Box<dyn Session>, AppError> {
        let profile = parse_many("trojan://pw@example.com:443#A")
            .profiles
            .remove(0);
        let options = StartOptions {
            mode: Mode::WholePc,
            mixed_port: 2090,
            rules: Rules::default(),
            strict,
        };
        vpn.start(&profile, &options, &|| cancelled)
    }

    #[test]
    fn a_session_reports_the_service_and_stops_it_when_dropped() {
        let (vpn, sent) = vpn(VERSION, |id| {
            vec![
                Reply::Log("starting".into()),
                Reply::Started { id },
                Reply::Traffic { up: 1, down: 2 },
            ]
        });
        let mut session = start(&vpn, false).unwrap();
        assert_eq!(session.exit(), None);
        assert_eq!(session.logs(), ["starting"]);
        assert_eq!(session.traffic(), [(1, 2)]);
        drop(session);
        assert_eq!(kinds(&sent), ["Hello(4)", "Start(1)", "Stop"]);
    }

    #[test]
    fn a_replaced_session_leaves_the_new_one_alone() {
        let (vpn, sent) = vpn(VERSION, |id| vec![Reply::Started { id }]);
        let old = start(&vpn, false).unwrap();
        let new = start(&vpn, false).unwrap();
        assert_eq!(old.exit(), Some(AppError::new("vpnGone")));
        drop(old);
        assert_eq!(new.exit(), None);
        assert_eq!(kinds(&sent), ["Hello(4)", "Start(1)", "Start(2)"]);
    }

    #[test]
    fn a_strict_block_is_told_apart_from_an_end() {
        let (vpn, _) = vpn(VERSION, |id| {
            vec![
                Reply::Started { id },
                Reply::Ended {
                    error: VpnError::Engine("boom".into()),
                    blocked: true,
                },
            ]
        });
        let session = start(&vpn, false).unwrap();
        assert_eq!(
            session.exit(),
            Some(AppError::with("engineExited", "boom".to_owned()))
        );
        assert!(session.blocked());
    }

    #[test]
    fn a_failed_start_says_why() {
        let (vpn, _) = vpn(VERSION, |id| {
            vec![Reply::Failed {
                id,
                error: VpnError::Refused("no".into()),
                blocked: false,
            }]
        });
        assert_eq!(
            start(&vpn, false).err(),
            Some(AppError::with("vpnRefused", "no".to_owned()))
        );
    }

    /// Works once, then answers with `then`.
    fn works_once(then: impl Fn(u32) -> Vec<Reply> + Send + Sync + 'static) -> (Vpn, Sent) {
        vpn(VERSION, move |id| match id {
            1 => vec![Reply::Started { id }],
            id => then(id),
        })
    }

    #[test]
    fn a_failed_switch_that_stays_blocked_is_a_blocked_session() {
        let (vpn, sent) = works_once(|id| {
            vec![Reply::Failed {
                id,
                error: VpnError::Engine("boom".into()),
                blocked: true,
            }]
        });
        let old = start_with(&vpn, false, true).unwrap();
        let new = start_with(&vpn, false, true).unwrap();
        drop(old);
        assert_eq!(
            new.exit(),
            Some(AppError::with("engineExited", "boom".to_owned()))
        );
        assert!(new.blocked());
        // Letting go of the pipe would lift the block.
        assert_eq!(kinds(&sent), ["Hello(4)", "Start(1)", "Start(2)"]);
        drop(new);
        assert_eq!(kinds(&sent).last().unwrap(), "Stop");
    }

    #[test]
    fn a_strict_switch_that_takes_too_long_stays_blocked() {
        let (mut vpn, sent) = works_once(|_| Vec::new());
        vpn.start_limit = Duration::ZERO;
        let old = start_with(&vpn, false, true);
        // The first start: nothing worked yet, so nothing stays blocked.
        assert_eq!(old.err(), Some(AppError::new("vpnTimeout")));
        assert_eq!(kinds(&sent), ["Hello(4)", "Start(1)", "Stop"]);

        let (mut vpn, sent) = works_once(|_| Vec::new());
        let old = start_with(&vpn, false, true).unwrap();
        vpn.start_limit = Duration::ZERO;
        let new = start_with(&vpn, false, true).unwrap();
        drop(old);
        assert_eq!(new.exit(), Some(AppError::new("vpnTimeout")));
        assert!(new.blocked());
        assert_eq!(kinds(&sent), ["Hello(4)", "Start(1)", "Start(2)"]);

        // Without strict mode there is nothing to keep.
        let (mut vpn, sent) = works_once(|_| Vec::new());
        let old = start_with(&vpn, false, true).unwrap();
        vpn.start_limit = Duration::ZERO;
        assert_eq!(
            start_with(&vpn, false, false).err(),
            Some(AppError::new("vpnTimeout"))
        );
        drop(old);
        assert_eq!(kinds(&sent).last().unwrap(), "Stop");
    }

    #[test]
    fn a_given_up_start_runs_until_it_is_released() {
        let (vpn, sent) = vpn(VERSION, |_| Vec::new());
        assert!(start(&vpn, true).is_err());
        assert_eq!(kinds(&sent), ["Hello(4)", "Start(1)"]);
        vpn.release();
        assert_eq!(kinds(&sent), ["Hello(4)", "Start(1)", "Stop"]);
    }

    #[test]
    fn another_version_asks_for_an_update() {
        let (vpn, sent) = vpn("0.0.0", |_| Vec::new());
        assert_eq!(vpn.check(), Ok(()));
        assert_eq!(vpn.setup_state(), VpnSetup::NeedsUpdate);
        assert_eq!(vpn.check(), Err(AppError::new("vpnUpdate")));
        assert_eq!(start(&vpn, false).err(), Some(AppError::new("vpnUpdate")));
        assert_eq!(kinds(&sent), ["Hello(4)", "Hello(4)"]);
        vpn.forget();
        assert_eq!(vpn.check(), Ok(()));
    }

    #[test]
    fn a_service_that_does_not_answer_is_broken() {
        let state = |installed, leftover, why| {
            let service = Unreachable {
                installed,
                leftover,
                why,
            };
            Vpn::new(Box::new(service)).setup_state()
        };
        assert_eq!(state(true, false, "vpnStopped"), VpnSetup::Broken);
        assert_eq!(state(true, false, "vpnFailed"), VpnSetup::Broken);
        // Another user of this PC has it, so it works.
        assert_eq!(state(true, false, "vpnBusy"), VpnSetup::Ready);
        assert_eq!(state(false, true, "vpnSetup"), VpnSetup::Leftover);
        assert_eq!(state(false, false, "vpnSetup"), VpnSetup::Missing);
    }

    #[test]
    fn cancel_does_not_wait_for_the_service_to_answer() {
        let service = FakeService {
            sent: Sent::default(),
            answer: Arc::new(|_| Vec::new()),
        };
        let vpn = Vpn::new(Box::new(service));
        let began = Instant::now();
        assert_eq!(start(&vpn, true).err(), Some(AppError::new("vpnGone")));
        assert!(began.elapsed() < HELLO_LIMIT / 2);
    }

    struct FakeElevator {
        code: Option<u32>,
        runs: Arc<Mutex<Vec<String>>>,
    }

    impl Elevator for FakeElevator {
        fn run(&self, _: &Path, arguments: &str) -> io::Result<Option<u32>> {
            lock(&self.runs).push(arguments.to_owned());
            Ok(self.code)
        }
    }

    fn setup(code: Option<u32>) -> (Setup, Arc<Mutex<Vec<String>>>) {
        let runs = Arc::default();
        let setup = Setup {
            elevator: Box::new(FakeElevator {
                code,
                runs: Arc::clone(&runs),
            }),
            // Any file that exists.
            exe: std::env::current_exe().unwrap(),
            engines: PathBuf::from(r"C:\Program Files\Vex\engines"),
        };
        (setup, runs)
    }

    const OFF: State = State::Disconnected {
        error: None,
        proxy_error: None,
    };

    #[test]
    fn cancelled_prompt_is_not_an_error() {
        let (setup, _) = setup(None);
        assert_eq!(
            setup.run(SetupAction::Install, "S-1-5-21-1", &OFF),
            Ok(false)
        );
    }

    #[test]
    fn setup_is_refused_while_connected() {
        let (setup, runs) = setup(Some(0));
        for state in [
            State::Connecting {
                id: uuid::Uuid::nil(),
            },
            State::Blocked {
                error: AppError::new("vpnGone"),
            },
        ] {
            assert_eq!(
                setup.run(SetupAction::Remove, "S-1-5-21-1", &state),
                Err(AppError::new("setupConnected"))
            );
            assert_eq!(
                setup.run(SetupAction::Install, "S-1-5-21-1", &state),
                Err(AppError::new("setupConnected"))
            );
        }
        assert_eq!(
            setup.run(
                SetupAction::Install,
                "S-1-5-21-1",
                &connected(Mode::WholePc)
            ),
            Err(AppError::new("setupConnected"))
        );
        assert_eq!(
            setup.run(
                SetupAction::Remove,
                "S-1-5-21-1",
                &connected(Mode::SystemProxy)
            ),
            Err(AppError::new("setupConnected"))
        );
        assert!(lock(&runs).is_empty());
    }

    fn connected(mode: Mode) -> State {
        State::Connected {
            id: uuid::Uuid::nil(),
            since: 0,
            mode,
            proxy_error: None,
        }
    }

    #[test]
    fn setup_works_while_connected_in_system_proxy_mode() {
        let (setup, runs) = setup(Some(0));
        let state = connected(Mode::SystemProxy);
        assert_eq!(
            setup.run(SetupAction::Install, "S-1-5-21-1", &state),
            Ok(true)
        );
        assert_eq!(lock(&runs).len(), 1);
    }

    #[test]
    fn exit_codes_map_to_messages() {
        for (code, expected) in [
            (2, "setupArguments"),
            (3, "setupFiles"),
            (4, "setupService"),
            (5, "setupRolledBack"),
            (6, "setupRestart"),
            (7, "setupBroken"),
            (8, "setupInUse"),
            (9, "setupFirewall"),
            (1, "setupFailed"),
        ] {
            let (setup, _) = setup(Some(code));
            assert_eq!(
                setup.run(SetupAction::Remove, "S-1-5-21-1", &OFF),
                Err(AppError::new(expected)),
                "{code}"
            );
        }
        let (setup, _) = setup(Some(0));
        assert_eq!(setup.run(SetupAction::Remove, "S-1-5-21-1", &OFF), Ok(true));
    }

    #[test]
    fn arguments_are_quoted() {
        let (setup, runs) = setup(Some(0));
        setup.run(SetupAction::Install, "S-1-5-21-1", &OFF).unwrap();
        setup.run(SetupAction::Remove, "S-1-5-21-1", &OFF).unwrap();
        assert_eq!(
            *lock(&runs),
            [
                r#"install --user S-1-5-21-1 --engines "C:\Program Files\Vex\engines""#,
                "uninstall",
            ]
        );
        assert_eq!(quote(r"D:\a b\"), r#""D:\a b\\""#);
        assert_eq!(quote(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(quote(""), r#""""#);
    }

    /// The setup program takes a folder on a drive and nothing else, and Tauri
    /// reports the folder of the app as `\\?\C:\...`.
    #[test]
    fn the_setup_program_gets_a_plain_folder() {
        use std::path::{Component, Prefix};

        let (mut setup, runs) = setup(Some(0));
        let real = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        assert!(real.to_str().unwrap().starts_with(r"\\?\"));
        for engines in [real, crate::desktop::source_engines()] {
            setup.engines = engines;
            setup.run(SetupAction::Install, "S-1-5-21-1", &OFF).unwrap();
            let sent = lock(&runs).pop().unwrap();
            let (_, folder) = sent.split_once("--engines ").unwrap();
            let folder = PathBuf::from(folder.trim_matches('"'));
            // The same test as `is_local` in the setup program.
            let mut parts = folder.components();
            assert!(
                matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_))),
                "{folder:?}"
            );
            assert_eq!(parts.next(), Some(Component::RootDir));
            assert!(
                parts.all(|part| matches!(part, Component::Normal(_))),
                "{folder:?}"
            );
        }
    }

    #[test]
    fn the_uninstaller_leaves_no_helper_behind_unseen() {
        let exe = std::env::current_exe().unwrap();
        let remove_with = |exe: &Path, code, answers: &[bool], rule: bool| {
            let elevator = FakeElevator {
                code,
                runs: Arc::default(),
            };
            let asked = Mutex::new(answers.iter().copied());
            let present = || lock(&asked).next().unwrap();
            let result = remove_helper(&present, &|| rule, &elevator, exe);
            let runs = lock(&elevator.runs).clone();
            (result, runs)
        };
        let remove = |exe: &Path, code, answers: &[bool]| remove_with(exe, code, answers, false);
        let ran = vec!["uninstall".to_owned()];
        // Never set up: no Windows prompt.
        assert_eq!(remove(&exe, Some(0), &[false]), (0, vec![]));
        assert_eq!(remove(&exe, Some(0), &[true, false]), (0, ran.clone()));
        assert_eq!(remove(&exe, None, &[true, true]), (1, ran.clone()));
        // Its files go at the next start of Windows, or have to be tried again.
        assert_eq!(remove(&exe, Some(6), &[true, false]), (0, ran.clone()));
        assert_eq!(remove(&exe, Some(6), &[true, true]), (2, ran.clone()));
        assert_eq!(remove(&exe, Some(0), &[true, true]), (2, ran.clone()));
        let nowhere = Path::new(r"C:\nowhere\vex-setup.exe");
        assert_eq!(remove(nowhere, Some(0), &[true, true]), (2, vec![]));

        // With the firewall service off the rule stays, whatever setup says. It
        // is tried, but it must not keep Vex from being uninstalled.
        for answers in [[true, false], [false, false]] {
            for code in [Some(0), Some(9)] {
                assert_eq!(remove_with(&exe, code, &answers, true), (0, ran.clone()));
            }
        }
        assert_eq!(remove_with(&exe, Some(9), &[true, true], true), (2, ran));
    }

    #[test]
    fn the_setup_program_is_the_one_beside_the_app() {
        let (mut setup, runs) = setup(Some(0));
        setup.exe = PathBuf::from(r"C:\nowhere\vex-setup.exe");
        assert_eq!(
            setup.run(SetupAction::Remove, "S-1-5-21-1", &OFF),
            Err(AppError::new("setupFiles"))
        );
        assert!(lock(&runs).is_empty());
    }
}
