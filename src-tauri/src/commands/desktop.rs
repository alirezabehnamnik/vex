//! What only the PC has: the system proxy, the VPN helper, sharing with a
//! phone, file dialogs, and the tests that need the engine programs.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tauri::{AppHandle, Manager, State as Managed};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_updater::UpdaterExt;
use uuid::Uuid;
use vex_core::config::Mode;
use vex_core::import::{ImportError, decode_qr};
use vex_core::probe::{Bypass, CONCURRENCY, ProbeOptions, latency_all_with, speed_with};
use vex_core::vpn::pipe::current_user;

use super::{Ctx, blocking};
use crate::apps::{self, App};
use crate::capture;
use crate::error::AppError;
use crate::language::text;
use crate::library::{ImportSummary, probe_error};
use crate::network;
use crate::share::ShareView;
use crate::state::State;
use crate::vpn::{SetupAction, VpnSetup, service_folder};

const MAX_IMAGE_FILE: u64 = 32 * 1024 * 1024;

/// The `vpnSetup` event.
#[derive(Serialize)]
pub struct SetupEvent {
    pub state: VpnSetup,
    pub open: bool,
}

impl Ctx {
    pub fn set_mode(&self, mode: Mode) -> Result<(), AppError> {
        if self.library.settings().mode == mode {
            return Ok(());
        }
        if mode == Mode::WholePc {
            self.vpn.check()?;
        }
        let current = self.connection.current();
        // Before it is saved, or the window would show a mode that is not in use.
        // A server deleted since has nothing to check.
        if let Some(profile) = current.and_then(|id| self.library.profile(id).ok())
            && let Err(error) = self.connection.check(&profile, mode)
        {
            // The tray has no other way to show it.
            self.sink.emit("refused", json!(error));
            return Err(error);
        }
        self.library.set_mode(mode)?;
        self.changed();
        match current {
            Some(id) => self.connect(id),
            None => Ok(()),
        }
    }

    pub fn ask_for_setup(&self) {
        self.emit_setup(true);
    }

    fn emit_setup(&self, open: bool) {
        let event = SetupEvent {
            state: self.vpn.setup_state(),
            open,
        };
        self.sink.emit("vpnSetup", json!(event));
    }

    /// Installs, updates or removes the service. False if the user said no to
    /// the Windows prompt.
    pub fn run_setup(&self, action: SetupAction) -> Result<bool, AppError> {
        // Setup replaces the folder that the share engine runs from.
        self.share.stop();
        let user = current_user().map_err(|e| AppError::with("setupFailed", e.kind()))?;
        let state = self.connection.state();
        // The service is about to be stopped. A Whole PC connection keeps it.
        if matches!(
            state,
            State::Disconnected { .. }
                | State::Connected {
                    mode: Mode::SystemProxy,
                    ..
                }
        ) {
            self.vpn.release();
        }
        let done = self.setup.run(action, &user, &state);
        // Also after a failure, which may have left another version.
        self.vpn.forget();
        if done == Ok(true) && action == SetupAction::Remove {
            self.library.set_mode(Mode::SystemProxy)?;
            self.changed();
        }
        self.emit_setup(false);
        done
    }

    /// How to test past a Whole PC connection, if one is up.
    fn probe_options(&self) -> Result<ProbeOptions, AppError> {
        let live = self.connection.options();
        if live.is_none_or(|live| live.mode != Mode::WholePc) {
            return Ok(ProbeOptions::default());
        }
        past_tunnel(network::card_dns(), service_folder())
    }
}

/// The tunnel and the strict filters let the engine of the helper's folder
/// out, and only that one, so the probe runs it.
fn past_tunnel(dns: Option<Ipv4Addr>, folder: Option<PathBuf>) -> Result<ProbeOptions, AppError> {
    let engines = folder.ok_or_else(|| AppError::new("vpnSetup"))?;
    let dns = dns.map(|ip| SocketAddr::from((ip, 53)));
    Ok(ProbeOptions {
        bypass: Some(Bypass { dns, engines }),
    })
}

/// Downloads the new version and runs its installer, which starts Vex again.
/// Only returns if that fails.
#[tauri::command]
pub async fn install_update(app: AppHandle, ctx: Managed<'_, Ctx>) -> Result<(), AppError> {
    let failed =
        |error: tauri_plugin_updater::Error| AppError::with("updateInstall", error.to_string());
    let (release, file) = ctx.download_update().await?;
    let update = app
        .updater_builder()
        // It would start the new Vex with the arguments of this one, and so
        // hidden after a start with Windows. `/R` alone starts it with none.
        .restart_after_install(false)
        .installer_arg("/R")
        .build()
        .and_then(|updater| updater.restore_update(release.list))
        .map_err(failed)?
        .ok_or_else(|| AppError::new("updateInstall"))?;
    blocking(ctx, move |ctx| {
        ctx.share.stop();
        // This also puts the system proxy back.
        ctx.connection.disconnect();
        update.install(file).map_err(failed)
    })
    .await
}

#[tauri::command]
pub async fn vpn_setup(ctx: Managed<'_, Ctx>) -> Result<VpnSetup, AppError> {
    blocking(ctx, |ctx| Ok(ctx.vpn.setup_state())).await
}

#[tauri::command]
pub async fn set_up_vpn(ctx: Managed<'_, Ctx>) -> Result<bool, AppError> {
    blocking(ctx, |ctx| ctx.run_setup(SetupAction::Install)).await
}

#[tauri::command]
pub async fn remove_vpn(ctx: Managed<'_, Ctx>) -> Result<bool, AppError> {
    blocking(ctx, |ctx| ctx.run_setup(SetupAction::Remove)).await
}

#[tauri::command]
pub async fn set_mode(ctx: Managed<'_, Ctx>, mode: Mode) -> Result<(), AppError> {
    blocking(ctx, move |ctx| ctx.set_mode(mode)).await
}

/// `null` when the user closes the file dialog.
#[tauri::command]
pub async fn pick_app(app: AppHandle, ctx: Managed<'_, Ctx>) -> Result<Option<App>, AppError> {
    blocking(ctx, move |_| {
        let picked = app
            .dialog()
            .file()
            .set_title(text("dialog", "pickApp"))
            .add_filter(text("dialog", "programs"), &["exe"])
            .blocking_pick_file();
        let Some(path) = picked.and_then(|p| p.into_path().ok()) else {
            return Ok(None);
        };
        apps::at(&path).map(Some)
    })
    .await
}

/// With the link and the QR code while sharing is on.
#[tauri::command]
pub fn get_share(ctx: Managed<'_, Ctx>) -> ShareView {
    ctx.share.view()
}

#[tauri::command]
pub async fn set_share(ctx: Managed<'_, Ctx>, on: bool) -> Result<(), AppError> {
    blocking(ctx, move |ctx| ctx.share.set(on)).await
}

/// Every phone added before stops working.
#[tauri::command]
pub async fn new_share_code(ctx: Managed<'_, Ctx>) -> Result<(), AppError> {
    blocking(ctx, |ctx| ctx.share.new_code()).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum QrSource {
    File,
    Screen,
}

fn from_image_file(app: &AppHandle) -> Result<Option<Vec<String>>, AppError> {
    let picked = app
        .dialog()
        .file()
        .set_title(text("dialog", "pickImage"))
        .add_filter(text("dialog", "images"), &["png", "jpg", "jpeg"])
        .blocking_pick_file();
    let Some(path) = picked.and_then(|p| p.into_path().ok()) else {
        return Ok(None);
    };
    let bad = |_| AppError::from(ImportError::BadImage);
    if std::fs::metadata(&path).map_err(bad)?.len() > MAX_IMAGE_FILE {
        return Err(ImportError::TooLarge.into());
    }
    let image = std::fs::read(&path).map_err(bad)?;
    Ok(Some(vec![decode_qr(&image)?]))
}

/// Vex gets out of the way, as the code is likely behind it.
fn from_screens(app: &AppHandle) -> Result<Option<Vec<String>>, AppError> {
    let window = app.get_webview_window("main");
    let shown = window.as_ref().filter(|w| w.is_visible().unwrap_or(false));
    if let Some(window) = shown {
        let _ = window.hide();
        std::thread::sleep(Duration::from_millis(350));
    }
    let pictures = capture::screens();
    if let Some(window) = shown {
        let _ = window.show();
        let _ = window.set_focus();
    }
    let texts = capture::qr_texts(&pictures);
    if texts.is_empty() {
        return Err(ImportError::NoQrCode.into());
    }
    Ok(Some(texts))
}

/// `null` when the user closes the file dialog.
#[tauri::command]
pub async fn import_qr(
    app: AppHandle,
    ctx: Managed<'_, Ctx>,
    source: QrSource,
) -> Result<Option<ImportSummary>, AppError> {
    let owned = ctx.inner().clone();
    let texts = blocking(ctx, move |_| match source {
        QrSource::File => from_image_file(&app),
        QrSource::Screen => from_screens(&app),
    })
    .await?;
    let Some(texts) = texts else { return Ok(None) };
    owned.add_text(&texts.join("\n")).await.map(Some)
}

/// `null` when the user closes the folder dialog.
#[tauri::command]
pub async fn import_nekoray(
    app: AppHandle,
    ctx: Managed<'_, Ctx>,
) -> Result<Option<ImportSummary>, AppError> {
    blocking(ctx, move |ctx| {
        let picked = app
            .dialog()
            .file()
            .set_title(text("dialog", "pickNekoray"))
            .blocking_pick_folder();
        let Some(path) = picked.and_then(|p| p.into_path().ok()) else {
            return Ok(None);
        };
        let summary = ctx.library.import_nekoray(&path)?;
        ctx.changed();
        Ok(Some(summary))
    })
    .await
}

/// Resolves when every server is tested; each result is also a `probe` event.
#[tauri::command]
pub async fn test_latency(ctx: Managed<'_, Ctx>, ids: Vec<Uuid>) -> Result<(), AppError> {
    blocking(ctx, move |ctx| {
        let profiles = ctx.library.profiles(&ids);
        let how = ctx.probe_options()?;
        let probes = profiles.iter().map(|p| (p.clone(), how.clone())).collect();
        let results = latency_all_with(probes, &ctx.engine_dir, CONCURRENCY);
        ctx.take_latencies(&profiles, results);
        Ok(())
    })
    .await
}

/// Mbit/s; also a `probe` event.
#[tauri::command]
pub async fn test_speed(ctx: Managed<'_, Ctx>, id: Uuid) -> Result<f64, AppError> {
    blocking(ctx, move |ctx| {
        let p = ctx.library.profile(id)?;
        let how = ctx.probe_options()?;
        let result = speed_with(&p, &ctx.engine_dir, &how).map_err(|e| probe_error(&e, &p));
        ctx.sink.emit(
            "probe",
            json!({
                "id": id,
                "kind": "speed",
                "latencyMs": null,
                "speedMbps": result.as_ref().ok(),
                "error": result.as_ref().err(),
            }),
        );
        ctx.library.record_speed(id, result.clone());
        ctx.changed();
        result
    })
    .await
}

/// Writes the log, already redacted, where the user says. False if cancelled.
#[tauri::command]
pub async fn save_logs(app: AppHandle, ctx: Managed<'_, Ctx>) -> Result<bool, AppError> {
    blocking(ctx, move |ctx| {
        let picked = app
            .dialog()
            .file()
            .set_title(text("dialog", "saveLogs"))
            .set_file_name("vex-log.txt")
            .blocking_save_file();
        let Some(path) = picked.and_then(|p| p.into_path().ok()) else {
            return Ok(false);
        };
        let lines: Vec<_> = ctx.connection.logs().into_iter().map(|l| l.text).collect();
        std::fs::write(path, lines.join("\r\n"))
            .map_err(|e| AppError::with("saveFailed", e.kind()))?;
        Ok(true)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_test_past_the_tunnel_uses_the_helpers_engine_and_the_cards_dns() {
        let folder = PathBuf::from("helper");
        let how = past_tunnel(Some(Ipv4Addr::new(192, 168, 1, 1)), Some(folder.clone())).unwrap();
        let direct = how.bypass.unwrap();
        assert_eq!(direct.engines, folder);
        assert_eq!(direct.dns, Some("192.168.1.1:53".parse().unwrap()));
        assert!(past_tunnel(None, None).is_err());
    }
}
