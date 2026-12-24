//! Sharing the connection with a phone at home. It is off until the user turns
//! it on, and goes off by itself when anything it depends on is gone.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::Serialize;
use serde_json::json;
use tokio::sync::watch;
use uuid::Uuid;
use vex_core::config::share::{ShareOptions, Upstream, build_share, new_share_key, share_profile};
use vex_core::config::{Mode, RunOptions};
use vex_core::engine::{EngineError, Runner, Running, free_port, redact};
use vex_core::links::to_link;
use vex_core::rules::Rules;

use crate::error::AppError;
use crate::library::Library;
use crate::network::Network;
use crate::state::{Sink, State};
use crate::vpn::{VpnSetup, service_folder};

pub trait ShareLauncher: Send + Sync {
    /// Blocks until the engine is up, and gives up soon after `cancelled` says
    /// so.
    fn start(
        &self,
        options: &ShareOptions,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn ShareSession>, AppError>;
}

/// A running share engine. Dropping it stops it.
pub trait ShareSession: Send {
    fn ended(&self) -> bool;
}

/// What the card shows. The link and the code only leave while sharing is on.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareView {
    pub on: bool,
    pub link: Option<String>,
    /// Rows of the QR code, '1' for dark, without a margin.
    pub qr: Option<Vec<String>>,
    /// Why it is off, if the user did not turn it off.
    pub error: Option<AppError>,
}

struct Live {
    options: ShareOptions,
    session: Box<dyn ShareSession>,
}

#[derive(Default)]
struct Shown {
    link: Option<String>,
    error: Option<AppError>,
}

/// The connection's state, and its local proxy port if it has one.
type Status = Box<dyn Fn() -> (State, Option<u16>) + Send + Sync>;
type Helper = Box<dyn Fn() -> VpnSetup + Send + Sync>;

pub struct Share {
    library: Arc<Library>,
    sink: Arc<dyn Sink>,
    network: Box<dyn Network>,
    launcher: Box<dyn ShareLauncher>,
    status: Status,
    helper: Helper,
    /// Held for the whole of every change, so that none is lost.
    live: Mutex<Option<Live>>,
    /// Apart from `live`, so that it can be read during a start.
    shown: Mutex<Shown>,
    /// Counts the stops, so that one can cut a start short.
    stops: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// None unless connected.
fn upstream(state: &State, proxy_port: Option<u16>) -> Option<Upstream> {
    match state {
        State::Connected {
            mode: Mode::SystemProxy,
            ..
        } => proxy_port.map(Upstream::Proxy),
        State::Connected {
            mode: Mode::WholePc,
            ..
        } => Some(Upstream::Tunnel),
        _ => None,
    }
}

impl Share {
    pub fn new(
        library: Arc<Library>,
        sink: Arc<dyn Sink>,
        network: Box<dyn Network>,
        launcher: Box<dyn ShareLauncher>,
        status: Status,
        helper: Helper,
    ) -> Self {
        Self {
            library,
            sink,
            network,
            launcher,
            status,
            helper,
            live: Mutex::default(),
            shown: Mutex::default(),
            stops: AtomicU64::new(0),
        }
    }

    pub fn view(&self) -> ShareView {
        let shown = lock(&self.shown);
        ShareView {
            on: shown.link.is_some(),
            link: shown.link.clone(),
            qr: shown.link.as_deref().and_then(qr),
            error: shown.error.clone(),
        }
    }

    pub fn set(&self, on: bool) -> Result<(), AppError> {
        if !on {
            self.stop();
            return Ok(());
        }
        let mut live = lock(&self.live);
        if live.is_some() {
            return Ok(());
        }
        let result = self.turn_on(&mut live);
        self.report(&live, result.clone().err());
        result
    }

    /// Makes a new code, which every phone has to be given again.
    pub fn new_code(&self) -> Result<(), AppError> {
        let mut live = lock(&self.live);
        self.make_key()?;
        if live.take().is_none() {
            return Ok(());
        }
        let result = self.start(&mut live);
        self.report(&live, result.clone().err());
        result
    }

    /// Returns when the engine is gone.
    pub fn stop(&self) {
        self.stops.fetch_add(1, Ordering::SeqCst);
        let mut live = lock(&self.live);
        *live = None;
        self.report(&live, None);
    }

    /// Looks whether sharing can go on. Asks nothing of Windows while it is off.
    pub fn tick(&self) {
        let mut live = lock(&self.live);
        let Some(running) = live.as_ref() else {
            return;
        };
        let (state, port) = (self.status)();
        let error = if matches!(state, State::Disconnected { .. } | State::Blocked { .. }) {
            None
        } else if running.session.ended() {
            Some(AppError::new("shareStopped"))
        } else {
            match self.network.lan() {
                Some(lan) if lan.address != running.options.address => {
                    Some(AppError::new("shareMoved"))
                }
                None => Some(AppError::new("shareMoved")),
                Some(lan) if !lan.private => Some(AppError::new("sharePublic")),
                Some(_) => {
                    let now = upstream(&state, port);
                    // While connecting there is none, and phones have to wait.
                    if now.is_none() || now == Some(running.options.upstream) {
                        return;
                    }
                    *live = None;
                    let result = self.start(&mut live);
                    self.report(&live, result.err());
                    return;
                }
            }
        };
        *live = None;
        self.report(&live, error);
    }

    fn turn_on(&self, live: &mut Option<Live>) -> Result<(), AppError> {
        self.upstream()?;
        match (self.helper)() {
            VpnSetup::Ready => {}
            VpnSetup::NeedsUpdate => return Err(AppError::new("vpnUpdate")),
            VpnSetup::Missing | VpnSetup::Leftover | VpnSetup::Broken => {
                return Err(AppError::new("vpnSetup"));
            }
        }
        self.start(live)
    }

    fn upstream(&self) -> Result<Upstream, AppError> {
        let (state, port) = (self.status)();
        upstream(&state, port).ok_or_else(|| AppError::new("shareNotConnected"))
    }

    fn make_key(&self) -> Result<String, AppError> {
        let key = new_share_key().map_err(|_| AppError::new("internal"))?;
        self.library.set_share_key(key.clone())?;
        Ok(key)
    }

    /// Every start goes through these checks, also one after a change.
    fn start(&self, live: &mut Option<Live>) -> Result<(), AppError> {
        let stops = self.stops.load(Ordering::SeqCst);
        let cancelled = || self.stops.load(Ordering::SeqCst) != stops;
        let upstream = self.upstream()?;
        let lan = self
            .network
            .lan()
            .ok_or_else(|| AppError::new("shareNoNetwork"))?;
        if !lan.private {
            return Err(AppError::new("sharePublic"));
        }
        let key = match self.library.share_key() {
            Some(key) => key,
            None => self.make_key()?,
        };
        let options = ShareOptions {
            address: lan.address,
            key,
            upstream,
            api_port: free_port(&[]).ok_or_else(|| AppError::new("noFreePort"))?,
            api_secret: Uuid::new_v4().to_string(),
        };
        let started = self.launcher.start(&options, &cancelled);
        if cancelled() {
            // Whoever stopped it is waiting, and reports.
            return Ok(());
        }
        let session = started?;
        // The connection may have gone meanwhile. If it only changed, the next
        // tick sees to that.
        if matches!(
            (self.status)().0,
            State::Disconnected { .. } | State::Blocked { .. }
        ) {
            return Err(AppError::new("shareNotConnected"));
        }
        *live = Some(Live { options, session });
        Ok(())
    }

    /// Shows what `live` is now, and tells the web side to read it again. The
    /// event has no code in it.
    fn report(&self, live: &Option<Live>, error: Option<AppError>) {
        let link = live
            .as_ref()
            .and_then(|live| to_link(&share_profile(&live.options)));
        *lock(&self.shown) = Shown {
            link,
            // The setup dialog answers these two.
            error: error.filter(|e| !matches!(e.code, "vpnSetup" | "vpnUpdate")),
        };
        self.sink.emit("share", json!(null));
    }
}

fn qr(link: &str) -> Option<Vec<String>> {
    let code = qrcode::QrCode::new(link).ok()?;
    let colors = code.to_colors();
    let rows = colors.chunks(code.width()).map(|row| {
        row.iter()
            .map(|c| match c {
                qrcode::Color::Dark => '1',
                qrcode::Color::Light => '0',
            })
            .collect()
    });
    Some(rows.collect())
}

/// The engine of the helper's folder, run as the user. The firewall rule is for
/// that program, and only an administrator can replace it.
pub struct HelperEngine;

impl ShareLauncher for HelperEngine {
    fn start(
        &self,
        options: &ShareOptions,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn ShareSession>, AppError> {
        let folder = service_folder().ok_or_else(|| AppError::new("vpnSetup"))?;
        start_in(&folder, options, cancelled)
    }
}

fn start_in(
    folder: &Path,
    options: &ShareOptions,
    cancelled: &dyn Fn() -> bool,
) -> Result<Box<dyn ShareSession>, AppError> {
    let plan = build_share(options)?;
    // Only for the check of the API port. The plan is complete.
    let run = RunOptions {
        mixed_port: 0,
        xray_port: 0,
        api_port: options.api_port,
        api_secret: options.api_secret.clone(),
        rules: Rules::default(),
        rules_dir: None,
        engine_dir: folder.to_path_buf(),
        tun: None,
        phone: false,
    };
    let running = Runner::new()
        .start_cancellable(&plan, folder, &run, cancelled)
        .map_err(|e| explain(e, options))?;
    Ok(Box::new(EngineShare {
        exited: running.exited(),
        _running: running,
    }))
}

/// The error without the code in it.
fn explain(error: EngineError, options: &ShareOptions) -> AppError {
    // The port is taken, or Windows keeps it for something else.
    if matches!(&error, EngineError::Exited { last_log, .. } if last_log.contains("bind:")) {
        return AppError::new("sharePort");
    }
    let mut error = AppError::from(error);
    error.detail = error
        .detail
        .map(|text| redact(&text, &share_profile(options)));
    error
}

struct EngineShare {
    exited: watch::Receiver<Option<String>>,
    _running: Running,
}

impl ShareSession for EngineShare {
    fn ended(&self) -> bool {
        self.exited.borrow().is_some() || self.exited.has_changed().is_err()
    }
}

#[cfg(test)]
mod tests;
