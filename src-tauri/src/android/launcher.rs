//! A connection on the phone: sing-box in the VPN service, and Xray as a child
//! process for the servers only it can use.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio::sync::{broadcast, watch};
use uuid::Uuid;
use vex_core::config::{Mode, RunOptions, RunPlan, TunOptions, build};
use vex_core::engine::{Runner, Running, free_port};
use vex_core::model::{EngineKind, Profile};
use vex_core::rules::{AppMode, Rules};
use vex_core::usage::{self, Accumulator, Entry, Split};

use super::{bridge, lock};
use crate::error::AppError;
use crate::state::{Launcher, Session, StartOptions};

const MAX_LINES: usize = 1000;

/// What the VPN service has told about one session.
#[derive(Default)]
struct Live {
    samples: Vec<(u64, u64)>,
    counter: Accumulator,
    tally: BTreeMap<String, Split>,
    lines: VecDeque<String>,
    stopped: Option<AppError>,
}

/// By session. During a change of server there are two.
static LIVE: Mutex<BTreeMap<i64, Arc<Mutex<Live>>>> = Mutex::new(BTreeMap::new());

static LAST: AtomicI64 = AtomicI64::new(0);

/// Does nothing for a session that is over.
fn with(session: i64, work: impl FnOnce(&mut Live)) {
    let live = lock(&LIVE).get(&session).cloned();
    if let Some(live) = live {
        work(&mut lock(&live));
    }
}

pub fn traffic(session: i64, up: u64, down: u64) {
    with(session, |live| live.samples.push((up, down)));
}

pub fn connections(session: i64, list: &Value) {
    with(session, |live| {
        let entries = live.counter.read(list);
        usage::put(&mut live.tally, entries);
    });
}

pub fn log(session: i64, line: String) {
    with(session, |live| {
        if live.lines.len() == MAX_LINES {
            live.lines.pop_front();
        }
        live.lines.push_back(line);
    });
}

pub fn stopped(session: i64, reason: Option<String>) {
    with(session, |live| {
        let error = match reason {
            Some(reason) => AppError::with("tunnelFailed", reason),
            None => AppError::new("vpnRevoked"),
        };
        live.stopped.get_or_insert(error);
    });
}

pub struct PhoneLauncher {
    pub engines: PathBuf,
    pub rules: PathBuf,
}

impl Launcher for PhoneLauncher {
    fn check(&self, profile: &Profile, _: Mode) -> Result<(), AppError> {
        let options = self.options(Rules::default(), [1, 2]);
        build(profile, &options)?;
        Ok(())
    }

    fn start(
        &self,
        profile: &Profile,
        wanted: &StartOptions,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn Session>, AppError> {
        if !bridge::consent() {
            return Err(AppError::new("vpnPermission"));
        }
        let no_port = || AppError::new("noFreePort");
        let xray_port = free_port(&[]).ok_or_else(no_port)?;
        let egress_port = free_port(&[xray_port]).ok_or_else(no_port)?;
        let options = self.options(wanted.rules.clone(), [xray_port, egress_port]);
        let mut plan = build(profile, &options)?;
        let tunnel = plan
            .processes
            .pop()
            .filter(|config| config.kind == EngineKind::SingBox)
            .ok_or_else(|| AppError::new("internal"))?;

        let id = LAST.fetch_add(1, Ordering::SeqCst) + 1;
        let mut counter = Accumulator::default();
        counter.unknown_direct =
            options.rules.app_mode == AppMode::Only && options.rules.apps.iter().any(|app| app.on);
        let live = Arc::new(Mutex::new(Live {
            counter,
            ..Live::default()
        }));
        lock(&LIVE).insert(id, live.clone());
        // From here on, dropping it cleans up, also after a failure.
        let mut session = PhoneSession {
            id,
            live,
            child: None,
        };
        if !plan.processes.is_empty() {
            let xray = RunPlan {
                ready_port: xray_port,
                ..plan
            };
            let running =
                Runner::new().start_cancellable(&xray, &self.engines, &options, cancelled)?;
            session.child = Some(Child {
                lines: running.logs(),
                exited: running.exited(),
                _running: running,
            });
        }
        if cancelled() {
            return Err(AppError::new("engineTimeout"));
        }
        bridge::start_vpn(id, &tunnel.json.to_string())
            .map_err(|failure| AppError::with("tunnelFailed", failure))?;
        Ok(Box::new(session))
    }
}

impl PhoneLauncher {
    fn options(&self, rules: Rules, ports: [u16; 2]) -> RunOptions {
        let dir = Some(self.rules.clone()).filter(|dir| dir.is_dir());
        options(rules, dir, ports)
    }
}

/// Other apps can reach the loopback ports, so each run has its own and a login
/// for them.
pub(super) fn options(
    rules: Rules,
    rules_dir: Option<PathBuf>,
    [xray_port, egress_port]: [u16; 2],
) -> RunOptions {
    RunOptions {
        xray_port,
        rules,
        rules_dir,
        tun: Some(TunOptions {
            egress_port,
            egress_user: Uuid::new_v4().to_string(),
            egress_pass: Uuid::new_v4().to_string(),
        }),
        phone: true,
        ..RunOptions::default()
    }
}

struct Child {
    lines: broadcast::Receiver<String>,
    exited: watch::Receiver<Option<String>>,
    _running: Running,
}

/// Dropping it closes the VPN, unless a newer session has taken it over.
struct PhoneSession {
    id: i64,
    live: Arc<Mutex<Live>>,
    child: Option<Child>,
}

impl Session for PhoneSession {
    fn exit(&self) -> Option<AppError> {
        if let Some(error) = &lock(&self.live).stopped {
            return Some(error.clone());
        }
        let last = self.child.as_ref()?.exited.borrow().clone();
        last.map(|line| AppError::with("engineExited", line))
    }

    fn blocked(&self) -> bool {
        false
    }

    fn logs(&mut self) -> Vec<String> {
        let mut lines: Vec<_> = lock(&self.live).lines.drain(..).collect();
        while let Some(child) = &mut self.child {
            match child.lines.try_recv() {
                Ok(line) => lines.push(line),
                // Older lines were dropped; the rest are still there.
                Err(broadcast::error::TryRecvError::Lagged(_)) => {}
                Err(_) => break,
            }
        }
        lines
    }

    fn traffic(&mut self) -> Vec<(u64, u64)> {
        std::mem::take(&mut lock(&self.live).samples)
    }

    fn usage(&mut self) -> Vec<Entry> {
        usage::take(&mut lock(&self.live).tally, usize::MAX)
    }
}

impl Drop for PhoneSession {
    fn drop(&mut self) {
        bridge::stop_vpn(self.id);
        lock(&LIVE).remove(&self.id);
    }
}
