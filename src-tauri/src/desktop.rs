//! Vex on Windows: the window, the tray and what runs beside them.

use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde_json::Value;
use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};
use vex_core::store::{DpapiProtector, Store};
use vex_core::sysproxy::WindowsProxyRegistry;

use crate::commands::{self, Ctx};
use crate::error::AppError;
use crate::library::Library;
use crate::share::Share;
use crate::state::{Connection, Sink};
use crate::vpn::{RunAs, Setup, Vpn, WindowsService};
use crate::{clipboard, language, network, share, system, tray, update_subscriptions};

pub(crate) fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

struct Events(AppHandle);

impl Sink for Events {
    fn emit(&self, event: &'static str, payload: Value) {
        let _ = self.0.emit(event, payload);
        if event == "state" || event == "data" {
            tray::refresh(&self.0);
        }
    }
}

/// The bundled engines, or the fetched ones when run from the source tree.
fn engine_dir(app: &AppHandle) -> PathBuf {
    let bundled = app.path().resource_dir().map(|dir| dir.join("engines"));
    match bundled {
        Ok(dir) if !cfg!(debug_assertions) || dir.join("sing-box.exe").is_file() => dir,
        _ => source_engines(),
    }
}

/// The folder in the source tree, for builds that have none beside them.
pub(crate) fn source_engines() -> PathBuf {
    // A release build must not carry the folder it was built in.
    #[cfg(debug_assertions)]
    return PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../engines");
    #[cfg(not(debug_assertions))]
    return PathBuf::from("engines");
}

fn setup(app: &AppHandle) -> Result<(), Box<dyn std::error::Error>> {
    // %APPDATA%\Vex
    let dir = app.path().data_dir()?.join("Vex");
    let sink: Arc<dyn Sink> = Arc::new(Events(app.clone()));
    let engine_dir = engine_dir(app);
    let vpn = Arc::new(Vpn::new(Box::new(WindowsService)));
    let launcher = system::AppLauncher {
        engines: system::EngineLauncher {
            engine_dir: engine_dir.clone(),
        },
        vpn: vpn.clone(),
    };
    let connection = Arc::new(Connection::new(
        Arc::new(launcher),
        Box::new(WindowsProxyRegistry),
        dir.join(system::PROXY_BACKUP),
        sink.clone(),
    ));
    connection.keep_usage_in(dir.join("usage.json"));
    // Only the single instance gets here, so no live Vex owns the proxy. Before
    // anything that can fail, as the user may be offline until this is done.
    connection.recover();
    let store = Store::open(&dir, Box::new(DpapiProtector))?;
    let library = Arc::new(Library::new(store, Arc::new(system::RunKey)));
    library.sync_autostart();
    if let Some(language) = language::installer_language()
        && let Err(error) = library.suggest_language(language)
    {
        library.notice(error);
    }
    language::set(library.settings().language.unwrap_or_default());
    let setup = Setup {
        elevator: Box::new(RunAs),
        exe: std::env::current_exe()?.with_file_name("vex-setup.exe"),
        engines: engine_dir.clone(),
    };
    let share = Arc::new(Share::new(
        library.clone(),
        sink.clone(),
        Box::new(network::WindowsNetwork),
        Box::new(share::HelperEngine),
        {
            let connection = connection.clone();
            Box::new(move || (connection.state(), connection.proxy_port()))
        },
        {
            let vpn = vpn.clone();
            Box::new(move || vpn.setup_state())
        },
    ));
    let ctx = Ctx {
        connection: connection.clone(),
        library: library.clone(),
        sink,
        engine_dir,
        clipboard: Arc::new(clipboard::WindowsClipboard),
        offered: Default::default(),
        vpn,
        setup: Arc::new(setup),
        share: share.clone(),
    };
    app.manage(ctx.clone());
    tray::build(app)?;

    let window = app.get_webview_window("main").ok_or("no window")?;
    if !system::restore_on_session_end(window.hwnd()?.0, connection.clone()) {
        library.notice(AppError::new("sessionEndHook"));
    }
    if !std::env::args().any(|a| a == system::AUTOSTART_FLAG) {
        show_window(app);
    }

    thread::spawn(move || {
        loop {
            connection.poll();
            thread::sleep(Duration::from_millis(250));
        }
    });
    thread::spawn(move || {
        loop {
            share.tick();
            thread::sleep(Duration::from_secs(2));
        }
    });
    let settings = library.settings();
    if let Some(id) = settings.last_profile.filter(|_| settings.auto_connect) {
        let ctx = ctx.clone();
        // A failure shows as the disconnected state's error.
        thread::spawn(move || ctx.connect(id));
    }
    thread::spawn(move || update_subscriptions(&ctx));
    Ok(())
}

pub fn run() {
    // Before the single instance check: Vex may well be running.
    if std::env::args().any(|a| a == system::CLEANUP_FLAG) {
        std::process::exit(system::cleanup());
    }
    if std::env::args().any(|a| a == system::REMOVE_HELPER_FLAG) {
        std::process::exit(system::remove_helper());
    }
    tauri::Builder::default()
        // First, so that a second copy leaves before it touches anything.
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            show_window(app);
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .invoke_handler(tauri::generate_handler![
            commands::check_update,
            commands::desktop::install_update,
            commands::open_release_page,
            commands::open_project_page,
            commands::get_state,
            commands::list_data,
            commands::connect,
            commands::select_server,
            commands::disconnect,
            commands::add_text,
            commands::read_clipboard,
            commands::add_clipboard,
            commands::desktop::import_qr,
            commands::desktop::import_nekoray,
            commands::save_group,
            commands::delete_group,
            commands::update_group,
            commands::move_group,
            commands::open_announce_link,
            commands::delete_profiles,
            commands::confirm_insecure,
            commands::desktop::test_latency,
            commands::desktop::test_speed,
            commands::save_settings,
            commands::get_logs,
            commands::clear_logs,
            commands::desktop::save_logs,
            commands::desktop::vpn_setup,
            commands::desktop::set_up_vpn,
            commands::desktop::remove_vpn,
            commands::desktop::set_mode,
            commands::save_rules,
            commands::running_apps,
            commands::desktop::pick_app,
            commands::app_info,
            commands::get_usage,
            commands::reset_usage,
            commands::desktop::get_share,
            commands::desktop::set_share,
            commands::desktop::new_share_code,
        ])
        .setup(|app| setup(app.handle()))
        // Closing the window leaves Vex in the tray; Quit is there.
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| {
            if let RunEvent::Exit = event
                && let Some(ctx) = app.try_state::<Ctx>()
            {
                ctx.share.stop();
                ctx.connection.restore_now();
            }
        });
}
