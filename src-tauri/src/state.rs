//! The connection state machine: engines, system proxy, logs and traffic.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;
use vex_core::config::Mode;
use vex_core::engine::redact;
use vex_core::model::{Profile, Protocol};
use vex_core::rules::Rules;
use vex_core::sysproxy::{ProxyError, ProxyRegistry, enable_with, points_at, restore_with};
use vex_core::usage::{Entry, UsageLog};

use crate::error::AppError;

const MAX_LOGS: usize = 1000;

const PROXY_CHECK: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 3 });

/// What a connection is made with, beside the server.
#[derive(Debug, Clone, PartialEq)]
pub struct StartOptions {
    pub mode: Mode,
    pub mixed_port: u16,
    pub rules: Rules,
    pub strict: bool,
}

/// Running engines. Dropping it stops them.
pub trait Session: Send {
    /// Why the connection is over, once it is: an engine exited by itself, or
    /// the VPN service left. Engine text is as printed.
    fn exit(&self) -> Option<AppError>;
    /// The internet is still blocked although the connection is over.
    fn blocked(&self) -> bool;
    /// Lines printed since the last call, as printed.
    fn logs(&mut self) -> Vec<String>;
    /// Bytes per second up and down, one sample each, since the last call.
    fn traffic(&mut self) -> Vec<(u64, u64)>;
    /// New bytes per program since the last call.
    fn usage(&mut self) -> Vec<Entry> {
        Vec::new()
    }
}

pub trait Launcher: Send + Sync {
    /// Whether `start` would refuse `profile`. Starts nothing.
    fn check(&self, profile: &Profile, mode: Mode) -> Result<(), AppError>;
    /// Blocks until the engines accept connections, and gives up soon after
    /// `cancelled` says so.
    fn start(
        &self,
        profile: &Profile,
        options: &StartOptions,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn Session>, AppError>;
    /// Ends what a start that was given up may have left running. Called when no
    /// session holds it.
    fn release(&self) {}
}

/// Where events go: the web side and the tray.
pub trait Sink: Send + Sync {
    fn emit(&self, event: &'static str, payload: Value);
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum State {
    Disconnected {
        error: Option<AppError>,
        /// Set while the system proxy could not be put back: Windows still
        /// may point at our port. Retried by `poll`. "proxyBackup" if instead the
        /// settings from before Vex are lost.
        #[serde(rename = "proxyError")]
        proxy_error: Option<AppError>,
    },
    Connecting {
        id: Uuid,
    },
    Connected {
        id: Uuid,
        since: u64,
        mode: Mode,
        /// "proxyChanged" while Windows does not use our proxy, because the
        /// user or another program changed it. "proxyBackup" if the settings
        /// from before Vex are lost.
        #[serde(rename = "proxyError")]
        proxy_error: Option<AppError>,
    },
    /// The VPN dropped and strict mode still blocks the internet.
    Blocked {
        error: AppError,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LogLine {
    pub seq: u64,
    /// Milliseconds since 1970.
    pub time: u64,
    pub text: String,
}

struct Active {
    /// The request that connected or last confirmed it.
    ticket: u64,
    profile: Profile,
    options: StartOptions,
    /// A newer start was asked of the service while this one was kept.
    superseded: bool,
    session: Box<dyn Session>,
    /// Set if the settings from before Vex are lost.
    lost: Option<AppError>,
    checked: Instant,
    total_up: u64,
    total_down: u64,
}

impl Active {
    fn new(
        ticket: u64,
        profile: Profile,
        options: StartOptions,
        session: Box<dyn Session>,
        superseded: bool,
    ) -> Self {
        Self {
            ticket,
            profile,
            options,
            superseded,
            session,
            lost: None,
            checked: Instant::now(),
            total_up: 0,
            total_down: 0,
        }
    }
}

/// The newest connect or disconnect. An older one still running gives up.
#[derive(Default)]
struct Request {
    ticket: u64,
    /// The server connected or being connected to.
    target: Option<Uuid>,
}

/// A restore of the system proxy that failed.
struct Unrestored {
    error: AppError,
    /// False when there is nothing left to restore from.
    retry: bool,
}

pub struct Connection {
    launcher: Arc<dyn Launcher>,
    registry: Box<dyn ProxyRegistry + Send + Sync>,
    backup: PathBuf,
    sink: Arc<dyn Sink>,
    /// Held for the whole of a connect or disconnect.
    active: Mutex<Option<Active>>,
    request: Mutex<Request>,
    /// The app is quitting or Windows is ending the session.
    closing: AtomicBool,
    /// The proxy port in use, 0 while the system proxy is not ours.
    port: AtomicU32,
    /// The server and options of the live connection.
    live: Mutex<Option<(Uuid, StartOptions)>>,
    /// Held while the system proxy is changed.
    proxy: Mutex<()>,
    unrestored: Mutex<Option<Unrestored>>,
    state: Mutex<State>,
    logs: Mutex<(u64, VecDeque<LogLine>)>,
    /// What each program has sent and received.
    usage: Mutex<UsageLog>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl Connection {
    pub fn new(
        launcher: Arc<dyn Launcher>,
        registry: Box<dyn ProxyRegistry + Send + Sync>,
        backup: PathBuf,
        sink: Arc<dyn Sink>,
    ) -> Self {
        Self {
            launcher,
            registry,
            backup,
            sink,
            active: Mutex::new(None),
            request: Mutex::default(),
            closing: AtomicBool::new(false),
            port: AtomicU32::new(0),
            live: Mutex::new(None),
            proxy: Mutex::new(()),
            unrestored: Mutex::new(None),
            state: Mutex::new(State::Disconnected {
                error: None,
                proxy_error: None,
            }),
            logs: Mutex::new((0, VecDeque::new())),
            usage: Mutex::default(),
        }
    }

    /// Keeps the usage counts in `file` from now on.
    pub fn keep_usage_in(&self, file: PathBuf) {
        *lock(&self.usage) = UsageLog::open(file);
    }

    pub fn usage(&self) -> MutexGuard<'_, UsageLog> {
        lock(&self.usage)
    }

    /// Takes over what the session has counted.
    fn count(&self, active: &mut Active) {
        let entries = active.session.usage();
        lock(&self.usage).add(active.profile.id, entries);
    }

    pub fn state(&self) -> State {
        lock(&self.state).clone()
    }

    pub fn logs(&self) -> Vec<LogLine> {
        lock(&self.logs).1.iter().cloned().collect()
    }

    pub fn clear_logs(&self) {
        lock(&self.logs).1.clear();
    }

    /// What the live connection was made with, also while it is blocked.
    pub fn options(&self) -> Option<StartOptions> {
        lock(&self.live).as_ref().map(|(_, o)| o.clone())
    }

    /// The server connected, being connected to, or whose loss blocks the
    /// internet.
    pub fn current(&self) -> Option<Uuid> {
        match self.state() {
            State::Connecting { id } | State::Connected { id, .. } => Some(id),
            State::Blocked { .. } => lock(&self.live).as_ref().map(|(id, _)| *id),
            State::Disconnected { .. } => None,
        }
    }

    /// The local proxy port while connected in System proxy mode.
    pub fn proxy_port(&self) -> Option<u16> {
        let port = self.port.load(Ordering::SeqCst);
        u16::try_from(port).ok().filter(|p| *p != 0)
    }

    /// Puts back what an earlier run that was cut off left behind. A failure is
    /// shown, and tried again by `poll`.
    pub fn recover(&self) {
        if self.restore(None).is_err() {
            self.disconnected(None);
        }
    }

    /// The server connected or being connected to, also while a switch to it
    /// waits for the old one to stop.
    pub fn in_use(&self) -> Option<Uuid> {
        lock(&self.request).target
    }

    /// Connects to `profile`, and stops what ran before. In System proxy mode
    /// the old one stops first. Within Whole PC mode the service takes over, so
    /// that a strict block holds throughout. Blocks until connected, failed, or
    /// overtaken by a newer request, which is not an error.
    ///
    /// Keeps the current server if `profile` cannot be used at all, or is the
    /// one already connected with the same options.
    pub fn connect(&self, profile: Profile, options: StartOptions) -> Result<(), AppError> {
        let id = profile.id;
        let mode = options.mode;
        if let Err(error) = self.check(&profile, mode) {
            if matches!(self.state(), State::Disconnected { .. }) {
                let ticket = self.request(Some(id));
                return Err(self.fail(error, &profile, ticket));
            }
            let error = self.explain(error, &profile);
            self.sink.emit("refused", json!(error));
            return Err(error);
        }
        let ticket = self.request(Some(id));
        let mut active = lock(&self.active);
        let overtaken =
            || self.closing.load(Ordering::SeqCst) || lock(&self.request).ticket != ticket;
        if overtaken() {
            return Ok(());
        }
        if let Some(running) = active.as_mut().filter(|running| {
            running.profile == profile
                && running.options == options
                && !running.superseded
                && running.session.exit().is_none()
        }) {
            running.ticket = ticket;
            if mode == Mode::WholePc {
                return Ok(());
            }
            return self.retake_proxy(running).inspect_err(|error| {
                // Still connected, so no state says it.
                self.sink.emit("refused", json!(error));
            });
        }
        match active.as_mut() {
            Some(running) if mode == Mode::WholePc && running.options.mode == Mode::WholePc => {
                running.superseded = true;
            }
            _ => {
                if let Err(error) = self.stop(&mut active) {
                    self.release(ticket);
                    self.disconnected(None);
                    return Err(error);
                }
                if mode == Mode::SystemProxy {
                    self.launcher.release();
                }
            }
        }
        self.set_state(State::Connecting { id });
        let started = self.launcher.start(&profile, &options, &overtaken);
        if overtaken() {
            // Whoever overtook this sets the next state. A tunnel is held for
            // them: dropping it here would lift a strict block in between.
            if let Ok(session) = started
                && mode == Mode::WholePc
            {
                self.replace(
                    &mut active,
                    Active::new(ticket, profile, options, session, true),
                );
            }
            return Ok(());
        }
        let ready = started.and_then(|session| match session.exit() {
            // One that blocks is kept: dropping it would lift the block.
            Some(error) if !session.blocked() => Err(error),
            _ => Ok(session),
        });
        let session = match ready {
            Ok(session) => session,
            Err(error) => {
                // Only a kept Whole PC session is left, which has no proxy.
                let _ = self.stop(&mut active);
                return Err(self.fail(error, &profile, ticket));
            }
        };
        let mut lost = None;
        if mode == Mode::SystemProxy {
            let _proxy = lock(&self.proxy);
            // Checked under the lock, so that `restore_now` cannot be undone.
            if overtaken() {
                return Ok(());
            }
            match enable_with(self.registry.as_ref(), options.mixed_port, &self.backup) {
                Ok(damaged) => {
                    self.port
                        .store(u32::from(options.mixed_port), Ordering::SeqCst);
                    lost = damaged.then(|| ProxyError::Corrupt.into());
                }
                Err(error) => {
                    drop(session);
                    return Err(self.fail(error.into(), &profile, ticket));
                }
            }
            // Windows points at a live port again; the backup still has the
            // user's.
            *lock(&self.unrestored) = None;
        }
        if let Some(error) = session.exit().filter(|_| session.blocked()) {
            {
                // Reconnect goes back to the server that worked.
                let mut live = lock(&self.live);
                let worked = live.as_ref().map_or(id, |(id, _)| *id);
                *live = Some((worked, options.clone()));
            }
            let error = self.explain(error, &profile);
            self.replace(
                &mut active,
                Active::new(ticket, profile, options, session, false),
            );
            self.release(ticket);
            self.set_state(State::Blocked {
                error: error.clone(),
            });
            return Err(error);
        }
        *lock(&self.live) = Some((id, options.clone()));
        let mut running = Active::new(ticket, profile, options, session, false);
        running.lost = lost.clone();
        self.replace(&mut active, running);
        self.set_state(State::Connected {
            id,
            since: now_ms(),
            mode,
            proxy_error: lost,
        });
        Ok(())
    }

    /// Whether `profile` can be used in `mode` at all.
    pub fn check(&self, profile: &Profile, mode: Mode) -> Result<(), AppError> {
        // The Windows service takes no engine config of the user's own.
        if cfg!(windows)
            && mode == Mode::WholePc
            && matches!(profile.protocol, Protocol::Custom { .. })
        {
            return Err(AppError::new("vpnCustom"));
        }
        self.launcher.check(profile, mode)
    }

    /// Points Windows at the running server again if something changed that.
    fn retake_proxy(&self, active: &mut Active) -> Result<(), AppError> {
        {
            let _proxy = lock(&self.proxy);
            if self.closing.load(Ordering::SeqCst)
                || points_at(self.registry.as_ref(), active.options.mixed_port) == Ok(true)
            {
                return Ok(());
            }
            if enable_with(
                self.registry.as_ref(),
                active.options.mixed_port,
                &self.backup,
            )? {
                active.lost = Some(ProxyError::Corrupt.into());
            }
        }
        self.show_proxy_error(active.lost.clone());
        Ok(())
    }

    /// Looks whether Windows still uses our proxy. If not, that is only shown:
    /// taking it back unasked would fight the user or the other program.
    fn check_proxy(&self, active: &mut Active) {
        if active.checked.elapsed() < PROXY_CHECK || self.closing.load(Ordering::SeqCst) {
            return;
        }
        active.checked = Instant::now();
        // If Windows cannot say, what was seen last stands.
        if let Ok(ours) = points_at(self.registry.as_ref(), active.options.mixed_port) {
            self.show_proxy_error(if ours {
                active.lost.clone()
            } else {
                Some(AppError::new("proxyChanged"))
            });
        }
    }

    fn show_proxy_error(&self, now: Option<AppError>) {
        if let State::Connected {
            id,
            since,
            mode,
            proxy_error,
        } = self.state()
            && proxy_error != now
        {
            self.set_state(State::Connected {
                id,
                since,
                mode,
                proxy_error: now,
            });
        }
    }

    /// Also cancels a connect in progress.
    pub fn disconnect(&self) {
        let ticket = self.request(None);
        self.end(ticket);
    }

    /// Disconnects if the server in use is one of `ids`.
    pub fn leave(&self, ids: &[Uuid]) {
        let ticket = {
            let mut request = lock(&self.request);
            if !request.target.is_some_and(|id| ids.contains(&id)) {
                return;
            }
            request.ticket += 1;
            request.target = None;
            request.ticket
        };
        self.end(ticket);
    }

    fn end(&self, ticket: u64) {
        let mut active = lock(&self.active);
        // A newer connect got here first: leave it alone.
        if lock(&self.request).ticket != ticket {
            return;
        }
        // A failure is shown as `proxy_error`.
        let _ = self.stop(&mut active);
        self.launcher.release();
        self.disconnected(None);
    }

    /// Called a few times a second: passes on logs and traffic, and notices an
    /// engine that exited.
    pub fn poll(&self) {
        let mut guard = match self.active.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            // A connect or disconnect is under way.
            Err(TryLockError::WouldBlock) => return,
        };
        let Some(active) = guard.as_mut() else {
            self.retry_restore();
            return;
        };
        // Held for a newer request, which says what comes next.
        if active.superseded {
            return;
        }
        let tunnel = active.options.mode == Mode::WholePc;
        if tunnel {
            self.retry_restore();
        }
        // Read first, so that the last lines of a dead engine are not lost.
        let exit = active.session.exit();
        self.count(active);
        self.usage().save_if_due();
        for line in active.session.logs() {
            self.log(&line, &active.profile);
        }
        for (up, down) in active.session.traffic() {
            active.total_up = active.total_up.saturating_add(up);
            active.total_down = active.total_down.saturating_add(down);
            self.sink.emit(
                "traffic",
                json!({
                    "up": up,
                    "down": down,
                    "totalUp": active.total_up,
                    "totalDown": active.total_down,
                }),
            );
        }
        let Some(error) = exit else {
            if !tunnel {
                self.check_proxy(active);
            }
            return;
        };
        let error = redacted(error, &active.profile);
        if active.session.blocked() {
            // Kept, because dropping it would lift the block.
            if !matches!(self.state(), State::Blocked { .. }) {
                self.release(active.ticket);
                self.set_state(State::Blocked { error });
            }
            return;
        }
        self.release(active.ticket);
        // The engine's death is the error to show; a failed restore keeps its
        // backup for the next start.
        let _ = self.stop(&mut guard);
        self.disconnected(Some(error));
    }

    /// For quitting: nothing can connect afterwards.
    pub fn shutdown(&self) {
        self.restore_now();
        self.request(None);
        let mut active = lock(&self.active);
        // A failure is shown as `proxy_error`.
        let _ = self.stop(&mut active);
        self.launcher.release();
        self.disconnected(None);
    }

    /// Puts the proxy back without waiting for a connect in progress. For the
    /// end of the Windows session, when there is no time to wait.
    pub fn restore_now(&self) {
        self.closing.store(true, Ordering::SeqCst);
        // Nothing can be shown now. The counts and the backup stay for the next
        // start.
        let _ = self.usage().save();
        let _ = self.restore(self.proxy_port());
    }

    /// Puts the user's proxy back, remembering a failure. `port` is ours, if
    /// one is in use.
    fn restore(&self, port: Option<u16>) -> Result<(), AppError> {
        let _proxy = lock(&self.proxy);
        let result = restore_with(self.registry.as_ref(), port, &self.backup);
        let mut unrestored = lock(&self.unrestored);
        match result {
            Ok(_) => {
                *unrestored = None;
                Ok(())
            }
            Err(failure) => {
                let retry = !matches!(failure, ProxyError::Corrupt);
                let error = AppError::from(failure);
                *unrestored = Some(Unrestored {
                    error: error.clone(),
                    retry,
                });
                Err(error)
            }
        }
    }

    /// Tries a failed restore again, and says so once it has worked.
    fn retry_restore(&self) {
        if !lock(&self.unrestored).as_ref().is_some_and(|u| u.retry) {
            return;
        }
        // A failure is already on show.
        let _ = self.restore(None);
        let State::Disconnected { error, proxy_error } = self.state() else {
            return;
        };
        if proxy_error != self.proxy_error() {
            self.disconnected(error);
        }
    }

    fn proxy_error(&self) -> Option<AppError> {
        lock(&self.unrestored).as_ref().map(|u| u.error.clone())
    }

    fn disconnected(&self, error: Option<AppError>) {
        let proxy_error = self.proxy_error();
        self.set_state(State::Disconnected { error, proxy_error });
    }

    /// Overtakes whatever is under way.
    fn request(&self, target: Option<Uuid>) -> u64 {
        let mut request = lock(&self.request);
        request.ticket += 1;
        request.target = target;
        request.ticket
    }

    /// The request has ended without a connection.
    fn release(&self, ticket: u64) {
        let mut request = lock(&self.request);
        if request.ticket == ticket {
            request.target = None;
        }
    }

    /// Puts `new` in the place of what runs, whose counts are kept.
    fn replace(&self, active: &mut Option<Active>, new: Active) {
        if let Some(old) = active.as_mut() {
            self.count(old);
        }
        drop(active.replace(new));
    }

    /// Restores the proxy if it is ours, then stops the engines.
    fn stop(&self, active: &mut Option<Active>) -> Result<(), AppError> {
        let Some(mut running) = active.take() else {
            return Ok(());
        };
        *lock(&self.live) = None;
        self.port.store(0, Ordering::SeqCst);
        let restored = match running.options.mode {
            Mode::SystemProxy => self.restore(Some(running.options.mixed_port)),
            Mode::WholePc => Ok(()),
        };
        self.count(&mut running);
        drop(running);
        // Kept in memory if the disk refuses, and tried again.
        let _ = self.usage().save();
        restored
    }

    fn set_state(&self, state: State) {
        *lock(&self.state) = state.clone();
        self.sink.emit("state", json!(state));
    }

    /// Records a failed connect and returns the error, redacted.
    fn fail(&self, error: AppError, profile: &Profile, ticket: u64) -> AppError {
        let error = self.explain(error, profile);
        self.release(ticket);
        self.disconnected(Some(error.clone()));
        error
    }

    /// The error as it can be shown, with its detail in the log.
    fn explain(&self, error: AppError, profile: &Profile) -> AppError {
        let mut error = redacted(error, profile);
        if let Some(detail) = error.detail.as_ref().filter(|_| error.code != "portInUse") {
            for line in detail.lines() {
                self.log(line, profile);
            }
        }
        // A connect from the tray: the screen has to know which server to ask about.
        if error.code == "insecureNotConfirmed" {
            error.detail = Some(profile.id.to_string());
        }
        error
    }

    fn log(&self, text: &str, profile: &Profile) {
        let line = {
            let mut logs = lock(&self.logs);
            logs.0 += 1;
            let line = LogLine {
                seq: logs.0,
                time: now_ms(),
                text: redact(text, profile),
            };
            if logs.1.len() == MAX_LOGS {
                logs.1.pop_front();
            }
            logs.1.push_back(line.clone());
            line
        };
        self.sink.emit("log", json!(line));
    }
}

/// Engine text may name the server or a key.
fn redacted(mut error: AppError, profile: &Profile) -> AppError {
    // A port number is ours and says which one to free.
    if error.code != "portInUse" {
        error.detail = error.detail.map(|detail| {
            let lines: Vec<_> = detail.lines().map(|l| redact(l, profile)).collect();
            lines.join("\n")
        });
    }
    error
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use vex_core::import::parse_many;
    use vex_core::model::EngineKind;
    use vex_core::sysproxy::{DIRECT, PROXY, ProxySettings};

    use super::*;

    type Calls = Arc<Mutex<Vec<String>>>;

    fn user_settings() -> ProxySettings {
        ProxySettings {
            flags: DIRECT,
            server: None,
            bypass: None,
            pac_url: None,
        }
    }

    #[derive(Clone)]
    struct FakeRegistry {
        now: Arc<Mutex<ProxySettings>>,
        calls: Calls,
        broken: Arc<AtomicBool>,
    }

    impl ProxyRegistry for FakeRegistry {
        fn read(&self) -> io::Result<ProxySettings> {
            Ok(lock(&self.now).clone())
        }

        fn write(&self, settings: &ProxySettings) -> io::Result<()> {
            if self.broken.load(Ordering::SeqCst) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let what = if settings.flags & PROXY != 0 {
                "proxy on"
            } else {
                "proxy off"
            };
            lock(&self.calls).push(what.into());
            *lock(&self.now) = settings.clone();
            Ok(())
        }

        fn listens(&self, _: std::net::SocketAddr) -> bool {
            false
        }
    }

    #[derive(Default)]
    struct Script {
        fail: Option<AppError>,
        /// What `check` answers.
        refuse: Option<AppError>,
        /// Blocks in start until cancelled.
        hang: bool,
        /// Whole PC mode was never set up.
        missing: bool,
    }

    #[derive(Default)]
    struct Fake {
        script: Mutex<Script>,
        calls: Calls,
        exit: Arc<Mutex<Option<String>>>,
        lines: Arc<Mutex<Vec<String>>>,
        samples: Arc<Mutex<Vec<(u64, u64)>>>,
        blocked: Arc<AtomicBool>,
        /// The service left: nothing runs or is blocked.
        gone: Arc<AtomicBool>,
    }

    struct FakeSession {
        name: String,
        calls: Calls,
        exit: Arc<Mutex<Option<String>>>,
        lines: Arc<Mutex<Vec<String>>>,
        samples: Arc<Mutex<Vec<(u64, u64)>>>,
        blocked: Arc<AtomicBool>,
        gone: Arc<AtomicBool>,
    }

    impl Session for FakeSession {
        fn exit(&self) -> Option<AppError> {
            if self.gone.load(Ordering::SeqCst) {
                return Some(AppError::new("vpnGone"));
            }
            lock(&self.exit)
                .clone()
                .map(|last| AppError::with("engineExited", last))
        }

        fn blocked(&self) -> bool {
            self.blocked.load(Ordering::SeqCst) && !self.gone.load(Ordering::SeqCst)
        }

        fn logs(&mut self) -> Vec<String> {
            std::mem::take(&mut lock(&self.lines))
        }

        fn traffic(&mut self) -> Vec<(u64, u64)> {
            std::mem::take(&mut lock(&self.samples))
        }
    }

    impl Drop for FakeSession {
        fn drop(&mut self) {
            lock(&self.calls).push(format!("stop {}", self.name));
        }
    }

    impl Launcher for Fake {
        fn check(&self, _: &Profile, mode: Mode) -> Result<(), AppError> {
            let script = lock(&self.script);
            if mode == Mode::WholePc && script.missing {
                return Err(AppError::new("vpnSetup"));
            }
            script.refuse.clone().map_or(Ok(()), Err)
        }

        fn start(
            &self,
            profile: &Profile,
            _: &StartOptions,
            cancelled: &dyn Fn() -> bool,
        ) -> Result<Box<dyn Session>, AppError> {
            lock(&self.calls).push(format!("start {}", profile.name));
            let hang = lock(&self.script).hang;
            if hang {
                while !cancelled() {
                    thread::sleep(Duration::from_millis(5));
                }
                return Err(AppError::new("engineTimeout"));
            }
            if let Some(error) = lock(&self.script).fail.clone() {
                return Err(error);
            }
            Ok(Box::new(FakeSession {
                name: profile.name.clone(),
                calls: self.calls.clone(),
                exit: self.exit.clone(),
                lines: self.lines.clone(),
                samples: self.samples.clone(),
                blocked: self.blocked.clone(),
                gone: self.gone.clone(),
            }))
        }
    }

    #[derive(Default)]
    struct Events(Mutex<Vec<(&'static str, Value)>>);

    impl Sink for Events {
        fn emit(&self, event: &'static str, payload: Value) {
            lock(&self.0).push((event, payload));
        }
    }

    struct Rig {
        connection: Arc<Connection>,
        engine: Arc<Fake>,
        events: Arc<Events>,
        proxy: Arc<Mutex<ProxySettings>>,
        calls: Calls,
        backup: PathBuf,
        /// Set to make every proxy write fail.
        broken: Arc<AtomicBool>,
    }

    impl Rig {
        fn new() -> Self {
            let calls = Calls::default();
            let proxy = Arc::new(Mutex::new(user_settings()));
            let engine = Arc::new(Fake {
                calls: calls.clone(),
                ..Fake::default()
            });
            let events = Arc::new(Events::default());
            let backup = std::env::temp_dir().join(format!("vex-state-{}.json", Uuid::new_v4()));
            let broken = Arc::new(AtomicBool::new(false));
            let registry = FakeRegistry {
                now: proxy.clone(),
                calls: calls.clone(),
                broken: broken.clone(),
            };
            let connection = Arc::new(Connection::new(
                engine.clone(),
                Box::new(registry),
                backup.clone(),
                events.clone(),
            ));
            Self {
                connection,
                engine,
                events,
                proxy,
                calls,
                backup,
                broken,
            }
        }

        fn proxy_error(&self) -> Option<AppError> {
            match self.connection.state() {
                State::Disconnected { proxy_error, .. } => proxy_error,
                _ => panic!("not disconnected"),
            }
        }

        /// What is shown about the Windows proxy while connected.
        fn warning(&self) -> Option<&'static str> {
            match self.connection.state() {
                State::Connected { proxy_error, .. } => proxy_error.map(|e| e.code),
                _ => panic!("not connected"),
            }
        }

        fn set_proxy(&self, server: &str) -> ProxySettings {
            let settings = ProxySettings {
                flags: DIRECT | PROXY,
                server: Some(server.into()),
                ..user_settings()
            };
            *lock(&self.proxy) = settings.clone();
            settings
        }

        fn state_events(&self) -> usize {
            let events = lock(&self.events.0);
            events.iter().filter(|e| e.0 == "state").count()
        }

        fn calls(&self) -> Vec<String> {
            lock(&self.calls).clone()
        }

        fn proxy_is_the_users(&self) -> bool {
            *lock(&self.proxy) == user_settings() && !self.backup.exists()
        }

        /// Returns once the engine start of a connect on another thread runs.
        fn connect_in_background(&self, name: &str) -> mpsc::Receiver<Result<(), AppError>> {
            lock(&self.engine.script).hang = true;
            let (done, result) = mpsc::channel();
            let (connection, p) = (self.connection.clone(), profile(name));
            let before = self.calls().len();
            thread::spawn(move || done.send(connection.connect(p, via(2090))));
            while self.calls().len() == before {
                thread::sleep(Duration::from_millis(5));
            }
            result
        }
    }

    fn via(mixed_port: u16) -> StartOptions {
        StartOptions {
            mode: Mode::SystemProxy,
            mixed_port,
            rules: Rules::default(),
            strict: false,
        }
    }

    fn whole_pc(strict: bool) -> StartOptions {
        StartOptions {
            mode: Mode::WholePc,
            strict,
            ..via(2090)
        }
    }

    /// Connected in Whole PC mode, strict, then the engine died.
    fn blocked() -> Rig {
        let rig = Rig::new();
        rig.connection
            .connect(profile("a"), whole_pc(true))
            .unwrap();
        rig.engine.blocked.store(true, Ordering::SeqCst);
        *lock(&rig.engine.exit) = Some("sing-box exited: example.com".into());
        rig.connection.poll();
        rig
    }

    fn profile(name: &str) -> Profile {
        let link = format!("trojan://hunter2secret@example.com:443?sni=example.com#{name}");
        parse_many(&link).profiles.remove(0)
    }

    fn wait<T>(result: mpsc::Receiver<T>) -> T {
        result.recv_timeout(Duration::from_secs(5)).unwrap()
    }

    #[test]
    fn connect_sets_the_proxy_and_reports_the_states() {
        let rig = Rig::new();
        let p = profile("a");
        let id = p.id;
        rig.connection.connect(p, via(2090)).unwrap();
        assert!(matches!(rig.connection.state(), State::Connected { id: got, .. } if got == id));
        assert_eq!(lock(&rig.proxy).server.as_deref(), Some("127.0.0.1:2090"));
        let states: Vec<_> = lock(&rig.events.0)
            .iter()
            .filter(|e| e.0 == "state")
            .map(|e| e.1["status"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(states, ["connecting", "connected"]);
    }

    #[test]
    fn connect_failure_leaves_proxy_off() {
        let rig = Rig::new();
        lock(&rig.engine.script).fail = Some(AppError::with(
            "engineExited",
            "dial example.com with hunter2secret failed",
        ));
        let error = rig.connection.connect(profile("a"), via(2090)).unwrap_err();
        assert!(rig.proxy_is_the_users());
        assert_eq!(rig.calls(), ["start a"]);
        let detail = error.detail.clone().unwrap();
        assert!(!detail.contains("hunter2secret") && !detail.contains("example.com"));
        assert_eq!(
            rig.connection.state(),
            State::Disconnected {
                error: Some(error),
                proxy_error: None
            }
        );
        assert_eq!(rig.connection.logs()[0].text, detail);
    }

    #[test]
    fn an_insecure_refusal_names_the_server() {
        let rig = Rig::new();
        lock(&rig.engine.script).fail = Some(AppError::new("insecureNotConfirmed"));
        let p = profile("a");
        let id = p.id.to_string();
        let error = rig.connection.connect(p, via(2090)).unwrap_err();
        assert_eq!(error.detail, Some(id));
        assert!(rig.connection.logs().is_empty());
    }

    #[test]
    fn a_failed_restore_is_shown_and_retried_until_it_works() {
        let rig = Rig::new();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        rig.broken.store(true, Ordering::SeqCst);
        *lock(&rig.engine.exit) = Some("sing-box exited".into());
        rig.connection.poll();
        assert_eq!(rig.proxy_error().map(|e| e.code), Some("proxy"));
        let event = lock(&rig.events.0).last().cloned().unwrap().1;
        assert_eq!(event["proxyError"]["code"], "proxy");
        assert_eq!(event["error"]["code"], "engineExited");

        let shown = rig.state_events();
        rig.connection.poll();
        assert_eq!(rig.state_events(), shown);
        assert!(rig.proxy_error().is_some());

        rig.broken.store(false, Ordering::SeqCst);
        rig.connection.poll();
        assert!(rig.proxy_is_the_users());
        assert_eq!(rig.proxy_error(), None);
        let State::Disconnected { error, .. } = rig.connection.state() else {
            panic!("connected");
        };
        assert_eq!(error.map(|e| e.code), Some("engineExited"));
    }

    #[test]
    fn disconnect_reports_a_failed_restore_and_poll_finishes_it() {
        let rig = Rig::new();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        rig.broken.store(true, Ordering::SeqCst);
        rig.connection.disconnect();
        assert!(rig.proxy_error().is_some());
        rig.broken.store(false, Ordering::SeqCst);
        rig.connection.poll();
        assert!(rig.proxy_is_the_users());
        assert_eq!(rig.proxy_error(), None);
    }

    #[test]
    fn a_new_connection_ends_the_retry() {
        let rig = Rig::new();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        rig.broken.store(true, Ordering::SeqCst);
        rig.connection.disconnect();
        rig.broken.store(false, Ordering::SeqCst);
        rig.connection.connect(profile("b"), via(2090)).unwrap();
        rig.connection.poll();
        assert_eq!(lock(&rig.proxy).server.as_deref(), Some("127.0.0.1:2090"));
        // The user's own settings are still what a disconnect goes back to.
        rig.connection.disconnect();
        assert!(rig.proxy_is_the_users());
    }

    #[test]
    fn engine_exit_disconnects_and_restores_proxy() {
        let rig = Rig::new();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        rig.connection.poll();
        assert!(matches!(rig.connection.state(), State::Connected { .. }));
        *lock(&rig.engine.exit) = Some("sing-box exited: example.com refused".into());
        rig.connection.poll();
        assert!(rig.proxy_is_the_users());
        assert_eq!(rig.calls(), ["start a", "proxy on", "proxy off", "stop a"]);
        let State::Disconnected {
            error: Some(error), ..
        } = rig.connection.state()
        else {
            panic!("still connected");
        };
        assert_eq!(error.code, "engineExited");
        assert!(!error.detail.unwrap().contains("example.com"));
    }

    #[test]
    fn switching_server_stops_the_old_one_first() {
        let rig = Rig::new();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        rig.connection.connect(profile("b"), via(2090)).unwrap();
        assert_eq!(
            rig.calls(),
            [
                "start a",
                "proxy on",
                "proxy off",
                "stop a",
                "start b",
                "proxy on"
            ]
        );
    }

    #[test]
    fn disconnect_restores_the_proxy() {
        let rig = Rig::new();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        rig.connection.disconnect();
        assert!(rig.proxy_is_the_users());
        assert_eq!(
            rig.connection.state(),
            State::Disconnected {
                error: None,
                proxy_error: None
            }
        );
    }

    #[test]
    fn disconnect_cancels_a_connect_in_progress() {
        let rig = Rig::new();
        let result = rig.connect_in_background("a");
        assert!(matches!(rig.connection.state(), State::Connecting { .. }));
        rig.connection.disconnect();
        assert_eq!(wait(result), Ok(()));
        assert_eq!(
            rig.connection.state(),
            State::Disconnected {
                error: None,
                proxy_error: None
            }
        );
        assert!(rig.proxy_is_the_users());
    }

    #[test]
    fn quit_restores_proxy() {
        let rig = Rig::new();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        rig.connection.shutdown();
        assert!(rig.proxy_is_the_users());
        assert_eq!(rig.calls(), ["start a", "proxy on", "proxy off", "stop a"]);
        rig.connection.connect(profile("b"), via(2090)).unwrap();
        assert!(rig.proxy_is_the_users());
        assert_eq!(rig.calls().len(), 4);
    }

    #[test]
    fn quit_does_not_wait_out_a_connect() {
        let rig = Rig::new();
        let result = rig.connect_in_background("a");
        rig.connection.shutdown();
        assert_eq!(wait(result), Ok(()));
        assert!(rig.proxy_is_the_users());
    }

    #[test]
    fn session_end_restores_proxy_at_once() {
        let rig = Rig::new();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        rig.connection.restore_now();
        assert!(rig.proxy_is_the_users());
    }

    #[test]
    fn logs_are_redacted_and_traffic_is_totalled() {
        let rig = Rig::new();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        lock(&rig.engine.lines).push("outbound to example.com:443 hunter2secret".into());
        lock(&rig.engine.samples).extend([(10, 100), (5, 50)]);
        rig.connection.poll();
        let text = rig.connection.logs()[0].text.clone();
        assert!(!text.contains("example.com") && !text.contains("hunter2secret"));
        let events = lock(&rig.events.0);
        let last = events.iter().rfind(|e| e.0 == "traffic").unwrap();
        assert_eq!(
            last.1,
            json!({ "up": 5, "down": 50, "totalUp": 15, "totalDown": 150 })
        );
        drop(events);
        rig.connection.clear_logs();
        assert!(rig.connection.logs().is_empty());
    }

    #[test]
    fn a_dead_previous_proxy_is_not_put_back() {
        let rig = Rig::new();
        rig.set_proxy("127.0.0.1:2080");
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        rig.connection.disconnect();
        assert!(rig.proxy_is_the_users());
    }

    #[test]
    fn a_proxy_changed_by_another_program_is_shown_and_left_alone() {
        let rig = Rig::new();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        rig.connection.poll();
        assert_eq!(rig.warning(), None);
        for taken in [user_settings(), rig.set_proxy("127.0.0.1:2080")] {
            *lock(&rig.proxy) = taken.clone();
            rig.connection.poll();
            assert_eq!(rig.warning(), Some("proxyChanged"));
            let shown = rig.state_events();
            rig.connection.poll();
            assert_eq!(rig.state_events(), shown);
            assert_eq!(*lock(&rig.proxy), taken);
        }
        rig.set_proxy("127.0.0.1:2090");
        rig.connection.poll();
        assert_eq!(rig.warning(), None);

        let taken = rig.set_proxy("127.0.0.1:2080");
        rig.connection.disconnect();
        assert_eq!(*lock(&rig.proxy), taken);
        assert_eq!(rig.calls(), ["start a", "proxy on", "stop a"]);
    }

    #[test]
    fn choosing_the_connected_server_again_changes_nothing() {
        let rig = Rig::new();
        let p = profile("a");
        rig.connection.connect(p.clone(), via(2090)).unwrap();
        let before = rig.connection.state();
        rig.connection.connect(p.clone(), via(2090)).unwrap();
        assert_eq!(rig.connection.state(), before);
        assert_eq!(rig.calls(), ["start a", "proxy on"]);
        // It is still the one a delete has to stop.
        rig.connection.leave(&[p.id]);
        assert!(rig.proxy_is_the_users());
    }

    #[test]
    fn choosing_the_connected_server_again_takes_the_windows_proxy_back() {
        let rig = Rig::new();
        let p = profile("a");
        rig.connection.connect(p.clone(), via(2090)).unwrap();
        *lock(&rig.proxy) = user_settings();
        rig.connection.poll();
        rig.connection.connect(p, via(2090)).unwrap();
        assert_eq!(rig.warning(), None);
        assert_eq!(lock(&rig.proxy).server.as_deref(), Some("127.0.0.1:2090"));
        assert_eq!(rig.calls(), ["start a", "proxy on", "proxy on"]);
        rig.connection.disconnect();
        assert!(rig.proxy_is_the_users());
    }

    #[test]
    fn a_failure_to_take_the_proxy_back_is_reported() {
        let rig = Rig::new();
        let p = profile("a");
        rig.connection.connect(p.clone(), via(2090)).unwrap();
        *lock(&rig.proxy) = user_settings();
        rig.connection.poll();
        rig.broken.store(true, Ordering::SeqCst);
        let error = rig.connection.connect(p, via(2090)).unwrap_err();
        assert_eq!(rig.warning(), Some("proxyChanged"));
        let last = lock(&rig.events.0).last().cloned();
        assert_eq!(last, Some(("refused", json!(error))));
    }

    #[test]
    fn a_new_port_or_an_edited_server_does_reconnect() {
        let rig = Rig::new();
        let mut p = profile("a");
        rig.connection.connect(p.clone(), via(2090)).unwrap();
        rig.connection.connect(p.clone(), via(3000)).unwrap();
        p.port = 8443;
        rig.connection.connect(p, via(3000)).unwrap();
        let starts = rig.calls().iter().filter(|c| *c == "start a").count();
        assert_eq!(starts, 3);
    }

    #[test]
    fn a_refused_switch_keeps_the_current_server() {
        let rig = Rig::new();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        let before = rig.connection.state();
        lock(&rig.engine.script).refuse = Some(AppError::new("insecureNotConfirmed"));
        let p = profile("b");
        let id = p.id.to_string();

        let error = rig.connection.connect(p, via(2090)).unwrap_err();

        assert_eq!(error.detail, Some(id));
        assert_eq!(rig.connection.state(), before);
        assert_eq!(rig.calls(), ["start a", "proxy on"]);
        // The screen has no state error to go by.
        let last = lock(&rig.events.0).last().cloned();
        assert_eq!(last, Some(("refused", json!(error))));
    }

    #[test]
    fn a_failed_recovery_at_start_is_shown_and_retried() {
        let rig = Rig::new();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        // The next run finds only the backup file and the settings.
        let connection = Connection::new(
            rig.engine.clone(),
            Box::new(FakeRegistry {
                now: rig.proxy.clone(),
                calls: rig.calls.clone(),
                broken: rig.broken.clone(),
            }),
            rig.backup.clone(),
            rig.events.clone(),
        );
        rig.broken.store(true, Ordering::SeqCst);
        connection.recover();
        let State::Disconnected { proxy_error, .. } = connection.state() else {
            panic!("connected");
        };
        assert_eq!(proxy_error.map(|e| e.code), Some("proxy"));
        rig.broken.store(false, Ordering::SeqCst);
        connection.poll();
        assert!(rig.proxy_is_the_users());
        assert_eq!(
            connection.state(),
            State::Disconnected {
                error: None,
                proxy_error: None
            }
        );
    }

    #[test]
    fn recovery_with_a_damaged_backup_clears_the_dead_proxy_and_says_so() {
        let rig = Rig::new();
        rig.set_proxy("127.0.0.1:2090");
        std::fs::write(&rig.backup, "half").unwrap();
        rig.connection.recover();
        assert!(rig.proxy_is_the_users());
        assert_eq!(rig.proxy_error().map(|e| e.code), Some("proxyBackup"));
    }

    #[test]
    fn a_backup_damaged_while_connected_does_not_leave_our_port_set() {
        let rig = Rig::new();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        std::fs::write(&rig.backup, "half").unwrap();
        rig.connection.disconnect();
        assert!(rig.proxy_is_the_users());
        assert_eq!(rig.proxy_error().map(|e| e.code), Some("proxyBackup"));
    }

    #[test]
    fn a_damaged_backup_found_by_a_connect_is_shown() {
        let rig = Rig::new();
        std::fs::write(&rig.backup, "half").unwrap();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        rig.connection.poll();
        assert_eq!(rig.warning(), Some("proxyBackup"));
    }

    #[test]
    fn leaving_a_server_stops_a_switch_that_has_not_begun() {
        let rig = Rig::new();
        let (a, b) = (profile("a"), profile("b"));
        let (from, to) = (a.id, b.id);
        rig.connection.connect(a, via(2090)).unwrap();
        // The switch waits here, with the state still at the old server.
        let busy = lock(&rig.connection.active);
        let connection = rig.connection.clone();
        let switch = thread::spawn(move || connection.connect(b, via(2090)));
        for _ in 0..400 {
            if rig.connection.in_use() == Some(to) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(rig.connection.in_use(), Some(to));
        let connection = rig.connection.clone();
        let leave = thread::spawn(move || connection.leave(&[to]));
        thread::sleep(Duration::from_millis(50));
        drop(busy);
        assert_eq!(switch.join().unwrap(), Ok(()));
        leave.join().unwrap();
        assert!(!rig.calls().contains(&"start b".to_string()));
        assert!(rig.proxy_is_the_users());
        assert_eq!(rig.connection.in_use(), None);
        rig.connection.leave(&[from]);
    }

    #[test]
    fn nothing_is_in_use_after_a_failure() {
        let rig = Rig::new();
        rig.connection.connect(profile("a"), via(2090)).unwrap();
        *lock(&rig.engine.exit) = Some("gone".into());
        rig.connection.poll();
        assert_eq!(rig.connection.in_use(), None);
        *lock(&rig.engine.exit) = None;
        lock(&rig.engine.script).fail = Some(AppError::new("engineTimeout"));
        assert!(rig.connection.connect(profile("b"), via(2090)).is_err());
        assert_eq!(rig.connection.in_use(), None);
    }

    #[test]
    fn whole_pc_never_touches_system_proxy() {
        let rig = Rig::new();
        let users = rig.set_proxy("127.0.0.1:2080");
        rig.connection
            .connect(profile("a"), whole_pc(false))
            .unwrap();
        assert!(matches!(
            rig.connection.state(),
            State::Connected {
                mode: Mode::WholePc,
                ..
            }
        ));
        assert_eq!(rig.connection.proxy_port(), None);
        rig.connection.poll();
        assert_eq!(rig.warning(), None);
        rig.connection.disconnect();
        assert_eq!(*lock(&rig.proxy), users);
        assert_eq!(rig.calls(), ["start a", "stop a"]);
    }

    #[test]
    fn switching_mode_stops_the_old_session_first() {
        let rig = Rig::new();
        let p = profile("a");
        rig.connection.connect(p.clone(), whole_pc(false)).unwrap();
        rig.connection.connect(p, via(2090)).unwrap();
        assert_eq!(rig.calls(), ["start a", "stop a", "start a", "proxy on"]);
    }

    #[test]
    fn switching_to_whole_pc_restores_proxy_before_start() {
        let rig = Rig::new();
        let p = profile("a");
        rig.connection.connect(p.clone(), via(2090)).unwrap();
        rig.connection.connect(p, whole_pc(false)).unwrap();
        assert!(rig.proxy_is_the_users());
        assert_eq!(
            rig.calls(),
            ["start a", "proxy on", "proxy off", "stop a", "start a"]
        );
    }

    #[test]
    fn a_switch_within_whole_pc_starts_before_it_lets_go() {
        let rig = Rig::new();
        rig.connection
            .connect(profile("a"), whole_pc(true))
            .unwrap();
        rig.connection
            .connect(profile("b"), whole_pc(true))
            .unwrap();
        assert_eq!(rig.calls(), ["start a", "start b", "stop a"]);
        lock(&rig.engine.script).fail = Some(AppError::new("engineTimeout"));
        assert!(
            rig.connection
                .connect(profile("c"), whole_pc(true))
                .is_err()
        );
        assert_eq!(rig.calls()[3..], ["start c", "stop b"]);
    }

    #[test]
    fn new_rules_or_strict_mode_restart_the_same_server() {
        let rig = Rig::new();
        let p = profile("a");
        rig.connection.connect(p.clone(), whole_pc(false)).unwrap();
        rig.connection.connect(p.clone(), whole_pc(false)).unwrap();
        assert_eq!(rig.calls(), ["start a"]);
        assert_eq!(rig.connection.options(), Some(whole_pc(false)));
        rig.connection.connect(p, whole_pc(true)).unwrap();
        assert_eq!(rig.calls(), ["start a", "start a", "stop a"]);
        rig.connection.disconnect();
        assert_eq!(rig.connection.options(), None);
    }

    #[test]
    fn service_gone_disconnects_with_error() {
        let rig = Rig::new();
        rig.connection
            .connect(profile("a"), whole_pc(true))
            .unwrap();
        rig.engine.blocked.store(true, Ordering::SeqCst);
        rig.engine.gone.store(true, Ordering::SeqCst);
        rig.connection.poll();
        let State::Disconnected {
            error: Some(error), ..
        } = rig.connection.state()
        else {
            panic!("{:?}", rig.connection.state());
        };
        assert_eq!(error.code, "vpnGone");
        assert_eq!(rig.calls(), ["start a", "stop a"]);
    }

    #[test]
    fn blocked_session_shows_blocked_until_disconnect() {
        let rig = blocked();
        let State::Blocked { error } = rig.connection.state() else {
            panic!("{:?}", rig.connection.state());
        };
        assert_eq!(error.code, "engineExited");
        assert!(!error.detail.unwrap().contains("example.com"));
        let shown = rig.state_events();
        rig.connection.poll();
        assert_eq!(rig.state_events(), shown);
        assert_eq!(rig.calls(), ["start a"]);
        assert_eq!(rig.connection.in_use(), None);

        rig.connection.disconnect();
        assert!(matches!(
            rig.connection.state(),
            State::Disconnected { error: None, .. }
        ));
        assert_eq!(rig.calls(), ["start a", "stop a"]);
    }

    #[test]
    fn a_block_that_ends_by_itself_is_not_shown_any_longer() {
        let rig = blocked();
        rig.engine.gone.store(true, Ordering::SeqCst);
        rig.connection.poll();
        assert!(matches!(
            rig.connection.state(),
            State::Disconnected { error: Some(_), .. }
        ));
    }

    #[test]
    fn connect_from_blocked_works() {
        let rig = blocked();
        *lock(&rig.engine.exit) = None;
        rig.connection
            .connect(profile("a"), whole_pc(true))
            .unwrap();
        assert!(matches!(rig.connection.state(), State::Connected { .. }));
        assert_eq!(rig.calls(), ["start a", "start a", "stop a"]);
    }

    #[test]
    fn a_failed_strict_switch_shows_blocked_and_keeps_the_block() {
        let rig = Rig::new();
        let (a, b) = (profile("a"), profile("b"));
        rig.connection.connect(a.clone(), whole_pc(true)).unwrap();
        // What the service link gives when the block outlives a failed start.
        rig.engine.blocked.store(true, Ordering::SeqCst);
        *lock(&rig.engine.exit) = Some("sing-box exited: example.com".into());

        let error = rig.connection.connect(b, whole_pc(true)).unwrap_err();

        assert_eq!(error.code, "engineExited");
        assert!(!error.detail.as_ref().unwrap().contains("example.com"));
        assert_eq!(rig.connection.state(), State::Blocked { error });
        // Never shown as connected on the way.
        let shown = lock(&rig.events.0)
            .iter()
            .filter(|(event, state)| *event == "state" && state["status"] == "connected")
            .count();
        assert_eq!(shown, 1);
        assert_eq!(rig.calls(), ["start a", "start b", "stop a"]);
        // Reconnect goes back to the server that worked.
        assert_eq!(rig.connection.current(), Some(a.id));
        assert_eq!(rig.connection.in_use(), None);
        rig.connection.poll();
        assert!(matches!(rig.connection.state(), State::Blocked { .. }));

        rig.connection.disconnect();
        assert!(matches!(
            rig.connection.state(),
            State::Disconnected { error: None, .. }
        ));
        assert_eq!(rig.calls().last().unwrap(), "stop b");
    }

    #[test]
    fn a_refused_server_leaves_the_block_in_place() {
        let rig = blocked();
        lock(&rig.engine.script).refuse = Some(AppError::new("unsupported"));
        assert!(
            rig.connection
                .connect(profile("b"), whole_pc(true))
                .is_err()
        );
        assert!(matches!(rig.connection.state(), State::Blocked { .. }));
        assert_eq!(rig.calls(), ["start a"]);
    }

    #[test]
    fn custom_profile_in_whole_pc_is_refused() {
        let rig = Rig::new();
        let mut p = profile("c");
        p.protocol = Protocol::Custom {
            engine: EngineKind::SingBox,
            json: "{}".into(),
        };
        let error = rig.connection.connect(p, whole_pc(false)).unwrap_err();
        assert_eq!(error.code, "vpnCustom");
        assert!(rig.calls().is_empty());
        assert!(matches!(
            rig.connection.state(),
            State::Disconnected { error: Some(_), .. }
        ));
    }

    #[test]
    fn quit_stops_the_tunnel() {
        let rig = Rig::new();
        rig.connection
            .connect(profile("a"), whole_pc(true))
            .unwrap();
        rig.connection.shutdown();
        assert_eq!(rig.calls(), ["start a", "stop a"]);
    }

    #[test]
    fn missing_service_asks_for_setup_and_starts_nothing() {
        let rig = Rig::new();
        lock(&rig.engine.script).missing = true;
        let error = rig
            .connection
            .connect(profile("a"), whole_pc(false))
            .unwrap_err();
        assert_eq!(error.code, "vpnSetup");
        assert!(rig.calls().is_empty());
        assert!(matches!(
            rig.connection.state(),
            State::Disconnected { error: Some(_), .. }
        ));
        assert_eq!(rig.connection.in_use(), None);
    }
}
