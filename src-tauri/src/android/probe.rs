//! The latency of a server, through engines of its own next to those of a
//! connection. Works with and without one, and never touches it.

use std::path::Path;

use vex_core::config::{RunPlan, phone_probe};
use vex_core::engine::{EngineError, Runner};
use vex_core::model::{EngineKind, Profile};
use vex_core::probe::{LATENCY_LIMIT, LATENCY_URL, Ports};
use vex_core::rules::Rules;

use super::{bridge, launcher};

/// Milliseconds until the test address answers through `p`. The error may name
/// the server.
pub fn latency(p: &Profile, engines: &Path, cancelled: &dyn Fn() -> bool) -> Result<u32, String> {
    let mut tries = 0;
    loop {
        // Kept from other tests until this one is over.
        let ports = Ports::reserve(2)?;
        let xray_port = ports.0[0];
        let options = launcher::options(Rules::default(), None, [xray_port, ports.0[1]]);
        let mut plan = phone_probe(p, &options).map_err(|e| e.to_string())?;
        let config = plan
            .processes
            .pop()
            .filter(|config| config.kind == EngineKind::SingBox)
            .ok_or("no sing-box in the plan")?;
        let mut xray = None;
        if !plan.processes.is_empty() {
            let plan = RunPlan {
                ready_port: xray_port,
                ..plan
            };
            tries += 1;
            match Runner::new().start_cancellable(&plan, engines, &options, cancelled) {
                Ok(running) => xray = Some(running),
                // Someone else took the port since it was found free.
                Err(EngineError::PortInUse(_)) if tries < 3 => continue,
                Err(error) => return Err(error.to_string()),
            }
        }
        if cancelled() {
            return Err("cancelled".into());
        }
        let result = bridge::latency(&config.json.to_string(), LATENCY_URL, LATENCY_LIMIT);
        // An engine that quit says more than the failed request does.
        return result.map_err(|error| {
            xray.and_then(|running| running.exited().borrow().clone())
                .unwrap_or(error)
        });
    }
}
