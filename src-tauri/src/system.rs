//! The real engines, autostart entry and Windows hooks behind the traits.

use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};

use tauri::async_runtime::JoinHandle;
use tokio::sync::{broadcast, watch};
use uuid::Uuid;
use vex_core::config::{Mode, RunOptions, build};
use vex_core::engine::{Runner, Running, free_port};
use vex_core::model::Profile;
use vex_core::store::Settings;
use vex_core::sysproxy::{self, ProxyError};
use vex_core::traffic::{Samples, watch_traffic};
use vex_core::usage::{self, Accumulator, Entry, Tally, watch_usage};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass, ShellExecuteW};
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_SHOWNORMAL, WM_ENDSESSION};
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};

use crate::error::AppError;
use crate::library::{self, Autostart};
use crate::state::{Connection, Launcher, Session, StartOptions};
use crate::vpn::{self, RunAs, Service, Vpn, WindowsService};

/// Given to the copy Windows starts, so that it stays in the tray.
pub const AUTOSTART_FLAG: &str = "--autostart";

/// Given by the installer before it closes Vex: puts the proxy back and exits.
/// The name is also in `installer.nsh`.
pub const CLEANUP_FLAG: &str = "--restore-proxy";

/// Given by the uninstaller: removes the helper and its firewall rules, and
/// exits. The name and the codes are also in `installer.nsh`.
pub const REMOVE_HELPER_FLAG: &str = "--remove-helper";

pub const PROXY_BACKUP: &str = "proxy-backup.json";

/// The exit code: 0 unless Windows may still point at Vex.
pub fn cleanup() -> i32 {
    // The same folder Tauri uses, which is not there yet to ask.
    let Some(data) = std::env::var_os("APPDATA") else {
        return 1;
    };
    let backup = PathBuf::from(data).join("Vex").join(PROXY_BACKUP);
    // Only matters for a damaged backup. The user's own choice of port is in
    // the store, which a running Vex may be writing to.
    let port = Settings::default().mixed_port;
    cleanup_result(sysproxy::restore(Some(port), &backup))
}

fn cleanup_result(restored: Result<(), ProxyError>) -> i32 {
    match restored {
        // With a damaged backup, Windows was still taken off the dead port.
        Ok(()) | Err(ProxyError::Corrupt) => 0,
        Err(_) => 1,
    }
}

/// The exit code: 0 if the helper is gone, 1 if the user said no to the Windows
/// prompt, 2 if some of it is still there.
pub fn remove_helper() -> i32 {
    let Ok(exe) = std::env::current_exe() else {
        return 2;
    };
    vpn::remove_helper(
        &|| WindowsService.present(),
        &firewall_rule_left,
        &RunAs,
        &exe.with_file_name("vex-setup.exe"),
    )
}

/// Where Windows keeps its firewall rules. Reading them needs no rights.
const FIREWALL_RULES: &str = concat!(
    r"SYSTEM\CurrentControlSet\Services\SharedAccess",
    r"\Parameters\FirewallPolicy\FirewallRules"
);

/// Whether a rule that `vex-setup` added is still there.
fn firewall_rule_left() -> bool {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(FIREWALL_RULES, KEY_READ)
        .is_ok_and(|rules| {
            rules
                .enum_values()
                .flatten()
                .any(|(_, rule)| is_our_rule(&rule.to_string()))
        })
}

/// Windows writes a rule as `v2.33|Action=Allow|...|Name=...|`.
fn is_our_rule(rule: &str) -> bool {
    rule.split('|').any(|part| part == "Name=Vex phone sharing")
}

pub struct EngineLauncher {
    pub engine_dir: PathBuf,
}

/// Starts the engines here in System proxy mode, and through the service in
/// Whole PC mode.
pub struct AppLauncher {
    pub engines: EngineLauncher,
    pub vpn: Arc<Vpn>,
}

impl Launcher for AppLauncher {
    fn check(&self, profile: &Profile, mode: Mode) -> Result<(), AppError> {
        library::check(profile)?;
        match mode {
            Mode::SystemProxy => Ok(()),
            Mode::WholePc => self.vpn.check(),
        }
    }

    fn start(
        &self,
        profile: &Profile,
        options: &StartOptions,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn Session>, AppError> {
        match options.mode {
            Mode::SystemProxy => self.engines.start(profile, options, cancelled),
            Mode::WholePc => self.vpn.start(profile, options, cancelled),
        }
    }

    fn release(&self) {
        self.vpn.release();
    }
}

impl EngineLauncher {
    fn start(
        &self,
        profile: &Profile,
        wanted: &StartOptions,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn Session>, AppError> {
        let mixed_port = wanted.mixed_port;
        let rules_dir = Some(self.engine_dir.join("rules")).filter(|dir| dir.is_dir());
        let no_port = || AppError::new("noFreePort");
        let xray_port = free_port(&[mixed_port]).ok_or_else(no_port)?;
        let api_port = free_port(&[mixed_port, xray_port]).ok_or_else(no_port)?;
        let options = RunOptions {
            mixed_port,
            xray_port,
            api_port,
            api_secret: Uuid::new_v4().to_string(),
            rules: crate::apps::engine_rules(&wanted.rules),
            rules_dir,
            engine_dir: self.engine_dir.clone(),
            tun: None,
            phone: false,
        };
        let plan = build(profile, &options)?;
        let running =
            Runner::new().start_cancellable(&plan, &self.engine_dir, &options, cancelled)?;
        let samples = Arc::default();
        let tally = Tally::default();
        let usage = tauri::async_runtime::spawn(watch_usage(
            api_port,
            options.api_secret.clone(),
            Accumulator::new(&options.rules, &options.engine_dir),
            Arc::clone(&tally),
        ));
        let traffic = tauri::async_runtime::spawn(watch_traffic(
            api_port,
            options.api_secret,
            Arc::clone(&samples),
        ));
        Ok(Box::new(EngineSession {
            logs: running.logs(),
            exited: running.exited(),
            _running: running,
            samples,
            traffic,
            tally,
            usage,
        }))
    }
}

struct EngineSession {
    logs: broadcast::Receiver<String>,
    exited: watch::Receiver<Option<String>>,
    _running: Running,
    samples: Samples,
    traffic: JoinHandle<()>,
    tally: Tally,
    usage: JoinHandle<()>,
}

impl Session for EngineSession {
    fn exit(&self) -> Option<AppError> {
        let last = self.exited.borrow().clone();
        last.map(|line| AppError::with("engineExited", line))
    }

    fn blocked(&self) -> bool {
        false
    }

    fn logs(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            match self.logs.try_recv() {
                Ok(line) => lines.push(line),
                // Older lines were dropped; the rest are still there.
                Err(broadcast::error::TryRecvError::Lagged(_)) => {}
                Err(_) => return lines,
            }
        }
    }

    fn usage(&mut self) -> Vec<Entry> {
        let mut tally = self.tally.lock().unwrap_or_else(PoisonError::into_inner);
        usage::take(&mut tally, usize::MAX)
    }

    fn traffic(&mut self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.samples.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Drop for EngineSession {
    fn drop(&mut self) {
        self.traffic.abort();
        self.usage.abort();
    }
}

/// The `Run` value of the current user.
pub struct RunKey;

impl Autostart for RunKey {
    fn set(&self, on: bool) -> Result<(), String> {
        let text = |e: std::io::Error| e.kind().to_string();
        let (key, _) = RegKey::predef(HKEY_CURRENT_USER)
            .create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run")
            .map_err(text)?;
        if on {
            let exe = std::env::current_exe().map_err(text)?;
            let command = format!("\"{}\" {AUTOSTART_FLAG}", exe.display());
            key.set_value("Vex", &command).map_err(text)
        } else {
            match key.delete_value("Vex") {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(text(e)),
                _ => Ok(()),
            }
        }
    }
}

pub fn open_page(url: &str) -> bool {
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (verb, url) = (wide("open"), wide(url));
    // SAFETY: both strings end in zero and outlive the call; the rest may be null.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    // Above 32 is success.
    result as usize > 32
}

/// True if the taskbar is dark, which is the Windows default.
pub fn taskbar_is_dark() -> bool {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        .and_then(|key| key.get_value::<u32, _>("SystemUsesLightTheme"))
        .map_or(true, |light| light == 0)
}

/// Restores the proxy when Windows signs out or shuts down with Vex running.
/// Call on the thread that owns `window`.
pub fn restore_on_session_end(window: *mut c_void, connection: Arc<Connection>) -> bool {
    // Lives as long as the window, which lives as long as the process.
    let data = Box::into_raw(Box::new(connection));
    // SAFETY: `window` is our own live window, and `data` is never freed.
    unsafe { SetWindowSubclass(window, Some(window_proc), 1, data as usize) != 0 }
}

/// # Safety
/// Called by Windows for a window subclassed by `restore_on_session_end`.
unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _id: usize,
    data: usize,
) -> LRESULT {
    if message == WM_ENDSESSION && wparam != 0 {
        // SAFETY: `data` is the pointer given to `SetWindowSubclass`.
        unsafe { &*(data as *const Arc<Connection>) }.restore_now();
    }
    // SAFETY: passes the message on unchanged.
    unsafe { DefSubclassProc(window, message, wparam, lparam) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_fails_only_if_windows_may_still_point_at_vex() {
        let kind = std::io::ErrorKind::PermissionDenied;
        assert_eq!(cleanup_result(Ok(())), 0);
        assert_eq!(cleanup_result(Err(ProxyError::Corrupt)), 0);
        assert_eq!(cleanup_result(Err(ProxyError::Settings(kind))), 1);
        assert_eq!(cleanup_result(Err(ProxyError::Backup(kind))), 1);
    }

    #[test]
    fn the_installer_uses_the_same_flag() {
        let hooks = include_str!("../installer.nsh");
        for flag in [CLEANUP_FLAG, REMOVE_HELPER_FLAG] {
            assert!(hooks.contains(&format!(" {flag}'")), "{flag}");
        }
    }

    /// A Vex that is kept after all must still have its proxy.
    #[test]
    fn the_uninstaller_restores_the_proxy_after_the_last_cancel() {
        let hooks = include_str!("../installer.nsh").replace("\r\n", "\n");
        let (_, hook) = hooks.split_once("!macro NSIS_HOOK_PREUNINSTALL\n").unwrap();
        let (hook, _) = hook.split_once("!macroend").unwrap();
        let steps: Vec<_> = hook
            .lines()
            .filter_map(|line| line.trim().strip_prefix("!insertmacro "))
            .filter_map(|step| step.split(' ').next())
            .collect();
        assert_eq!(
            steps,
            [
                "VEX_REMOVE_HELPER",
                "CheckIfAppIsRunning",
                "VEX_RESTORE_PROXY"
            ]
        );
    }

    #[test]
    fn only_our_own_firewall_rules_are_looked_for() {
        let rule = |name: &str| format!("v2.33|Action=Allow|Active=TRUE|Dir=In|Name={name}|");
        assert!(is_our_rule(&rule("Vex phone sharing")));
        assert!(!is_our_rule(&rule("Vex phone sharing 2")));
        assert!(!is_our_rule(&rule("Other")));
        // The name has to be the one setup gives them.
        assert!(
            include_str!("../../crates/service/src/setup/firewall.rs")
                .contains("\"name=Vex phone sharing\"")
        );
    }
}
