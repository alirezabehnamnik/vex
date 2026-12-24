use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};

use tokio::runtime::Runtime;
use tokio::sync::{broadcast, watch};
use uuid::Uuid;
use vex_core::config::{RunOptions, TunOptions, build};
use vex_core::engine::{EngineError, Runner, Running, free_port};
use vex_core::model::Profile;
use vex_core::rules::Rules;
use vex_core::traffic::{Samples, watch_traffic};
use vex_core::usage::{self, Accumulator, Entry, Tally, watch_usage};
use vex_core::vpn::protocol::VpnError;

use crate::session::{Engines, Tunnel};

/// Another program may take a port between our look and the engine's.
const TRIES: usize = 3;

/// Made only in the `main` of the service.
pub struct ServiceEngines {
    /// The protected folder.
    pub dir: PathBuf,
}

impl Engines for ServiceEngines {
    fn start(
        &self,
        p: &Profile,
        r: &Rules,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn Tunnel>, VpnError> {
        let mut result = Err(VpnError::Internal);
        for _ in 0..TRIES {
            let options = options(&self.dir, r).ok_or(VpnError::Internal)?;
            let plan = build(p, &options).map_err(|e| VpnError::Refused(e.to_string()))?;
            let own = OwnSecrets::of(&options);
            match Runner::allow_tun().start_cancellable(&plan, &self.dir, &options, cancelled) {
                Ok(running) => return Ok(Box::new(ServiceTunnel::new(running, options, own)?)),
                Err(e) => {
                    let again = matches!(e, EngineError::PortInUse(_));
                    result = Err(error(e, &own));
                    if !again {
                        break;
                    }
                }
            }
        }
        result
    }
}

fn options(dir: &Path, rules: &Rules) -> Option<RunOptions> {
    let xray_port = free_port(&[])?;
    let api_port = free_port(&[xray_port])?;
    let egress_port = free_port(&[xray_port, api_port])?;
    let rules_dir = dir.join("rules");
    Some(RunOptions {
        xray_port,
        api_port,
        api_secret: Uuid::new_v4().to_string(),
        rules: rules.clone(),
        rules_dir: rules_dir.is_dir().then_some(rules_dir),
        engine_dir: dir.into(),
        tun: Some(TunOptions {
            egress_port,
            egress_user: Uuid::new_v4().to_string(),
            egress_pass: Uuid::new_v4().to_string(),
        }),
        ..Default::default()
    })
}

fn error(e: EngineError, own: &OwnSecrets) -> VpnError {
    match e {
        EngineError::Timeout => VpnError::Timeout,
        EngineError::TunRefused => VpnError::Internal,
        EngineError::PortInUse(_) => VpnError::Engine("a local port was taken".into()),
        e @ (EngineError::Exited { .. } | EngineError::Spawn { .. }) => {
            VpnError::Engine(own.hide(e.to_string()))
        }
    }
}

struct OwnSecrets(Vec<String>);

impl OwnSecrets {
    fn of(o: &RunOptions) -> Self {
        let mut texts = vec![o.api_secret.clone()];
        let mut ports = vec![o.api_port, o.xray_port];
        if let Some(t) = &o.tun {
            texts.extend([t.egress_user.clone(), t.egress_pass.clone()]);
            ports.push(t.egress_port);
        }
        texts.extend(ports.iter().map(|port| format!("127.0.0.1:{port}")));
        Self(texts)
    }

    fn hide(&self, line: String) -> String {
        self.0
            .iter()
            .fold(line, |line, secret| line.replace(secret, "[hidden]"))
    }
}

struct ServiceTunnel {
    logs: broadcast::Receiver<String>,
    exited: watch::Receiver<Option<String>>,
    /// Dropping it stops the engines.
    _running: Running,
    own: OwnSecrets,
    samples: Samples,
    tally: Tally,
    /// Only counts the traffic. Taken when dropped.
    runtime: Option<Runtime>,
}

impl ServiceTunnel {
    fn new(running: Running, o: RunOptions, own: OwnSecrets) -> Result<Self, VpnError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|_| VpnError::Internal)?;
        let samples = Samples::default();
        let tally = Tally::default();
        runtime.spawn(watch_usage(
            o.api_port,
            o.api_secret.clone(),
            Accumulator::new(&o.rules, &o.engine_dir),
            Arc::clone(&tally),
        ));
        runtime.spawn(watch_traffic(
            o.api_port,
            o.api_secret,
            Arc::clone(&samples),
        ));
        Ok(Self {
            logs: running.logs(),
            exited: running.exited(),
            _running: running,
            own,
            samples,
            tally,
            runtime: Some(runtime),
        })
    }
}

impl Tunnel for ServiceTunnel {
    fn exited(&self) -> Option<String> {
        let message = self.exited.borrow().clone();
        message.map(|text| self.own.hide(text))
    }

    fn logs(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            match self.logs.try_recv() {
                Ok(line) => lines.push(self.own.hide(line)),
                // Older lines were dropped; the rest are still there.
                Err(broadcast::error::TryRecvError::Lagged(_)) => {}
                Err(_) => return lines,
            }
        }
    }

    fn traffic(&self) -> Option<(u64, u64)> {
        let mut samples = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
        let newest = samples.last().copied();
        samples.clear();
        newest
    }

    fn usage(&self) -> Vec<Entry> {
        let mut tally = self.tally.lock().unwrap_or_else(PoisonError::into_inner);
        usage::take(&mut tally, usize::MAX)
    }

    fn stop(self: Box<Self>) {}
}

impl Drop for ServiceTunnel {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            // Waiting for it is not allowed where this is dropped.
            runtime.shutdown_background();
        }
    }
}

#[cfg(test)]
mod tests {
    use vex_core::model::EngineKind;

    use super::*;

    #[test]
    fn ports_and_passwords_are_new_for_each_run() {
        let dir = std::env::temp_dir().join(format!("vex-run-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let a = options(&dir, &Rules::default()).unwrap();
        assert_eq!(a.engine_dir, dir);
        assert_eq!(a.rules_dir, None);
        std::fs::create_dir(dir.join("rules")).unwrap();
        let b = options(&dir, &Rules::default()).unwrap();
        assert_eq!(b.rules_dir, Some(dir.join("rules")));
        std::fs::remove_dir_all(&dir).unwrap();

        let (s, t) = (a.tun.unwrap(), b.tun.unwrap());
        let texts = [
            &a.api_secret,
            &b.api_secret,
            &s.egress_user,
            &s.egress_pass,
            &t.egress_user,
            &t.egress_pass,
        ];
        for (i, text) in texts.iter().enumerate() {
            assert!(text.len() >= 32 && !texts[..i].contains(text));
        }
        assert_ne!(a.xray_port, a.api_port);
        assert_ne!(a.api_port, s.egress_port);
        assert_ne!(a.xray_port, s.egress_port);
    }

    #[test]
    fn own_secrets_are_hidden() {
        let o = options(Path::new(r"C:\made-up"), &Rules::default()).unwrap();
        let own = OwnSecrets::of(&o);
        let t = o.tun.as_ref().unwrap();
        let line = format!(
            "{} {} {} 127.0.0.1:{} 127.0.0.1:{} 127.0.0.1:{} end",
            o.api_secret, t.egress_user, t.egress_pass, o.api_port, o.xray_port, t.egress_port
        );
        let expected = format!("{}end", "[hidden] ".repeat(6));
        assert_eq!(own.hide(line.clone()), expected);

        let failed = EngineError::Exited {
            kind: EngineKind::Xray,
            last_log: line,
        };
        let expected = format!("Xray exited: {expected}");
        assert_eq!(error(failed, &own), VpnError::Engine(expected));
        let VpnError::Engine(text) = error(EngineError::PortInUse(o.api_port), &own) else {
            panic!("another error");
        };
        assert!(!text.contains(&o.api_port.to_string()));
        assert_eq!(error(EngineError::Timeout, &own), VpnError::Timeout);
        assert_eq!(error(EngineError::TunRefused, &own), VpnError::Internal);
    }
}
