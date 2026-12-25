//! One process holds the screen and the VPN service, and either may exist without the other, so data and connection belong to the process, not to Tauri.

mod bridge;
mod launcher;
mod probe;

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::Duration;

use serde_json::Value;
use tauri::webview::WebviewWindowBuilder;
use tauri::{AppHandle, Emitter, RunEvent};
use vex_core::config::Mode;
use vex_core::store::Store;
use vex_core::sysproxy::{ProxyRegistry, ProxySettings};

use crate::commands::{self, Ctx};
use crate::error::AppError;
use crate::language::{self, text};
use crate::library::{Autostart, Library};
use crate::state::{Connection, Sink, State};
use crate::update_subscriptions;

pub use bridge::{add_tile, app_info, installed_apps, may_install, open_page};
pub use probe::latency;

static CORE: Mutex<Option<Ctx>> = Mutex::new(None);

/// Set while Tauri runs, which is from the first time the screen opens.
static UI: Mutex<Option<AppHandle>> = Mutex::new(None);

/// The new version, while Android's installer reads it. `file_paths.xml` names
/// its folder.
static UPDATE: OnceLock<PathBuf> = OnceLock::new();

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn core() -> Option<Ctx> {
    lock(&CORE).clone()
}

/// Folders only Kotlin knows.
struct Folders {
    files: PathBuf,
    /// The only place Android lets an app run programs from.
    engines: PathBuf,
    rules: PathBuf,
}

fn start(folders: Folders) -> Result<(), AppError> {
    let mut core = lock(&CORE);
    if core.is_some() {
        return Ok(());
    }
    // From an update that is done by now, or was given up.
    let update = UPDATE.get_or_init(|| folders.files.join("update").join("Vex.apk"));
    let _ = fs::remove_file(update);
    let store = Store::open(&folders.files, Box::new(bridge::Keystore))?;
    let library = Arc::new(Library::new(store, Arc::new(Nothing)));
    if library.settings().mode != Mode::WholePc {
        library.set_mode(Mode::WholePc)?;
    }
    language::set(library.settings().language.unwrap_or_default());
    let sink: Arc<dyn Sink> = Arc::new(Events(library.clone()));
    let connection = Arc::new(Connection::new(
        Arc::new(launcher::PhoneLauncher {
            engines: folders.engines.clone(),
            rules: folders.rules,
        }),
        Box::new(Nothing),
        folders.files.join("proxy-backup.json"),
        sink.clone(),
    ));
    connection.keep_usage_in(folders.files.join("usage.json"));
    let ctx = Ctx {
        connection: connection.clone(),
        library,
        sink,
        engine_dir: folders.engines,
        clipboard: Arc::new(bridge::PhoneClipboard),
        offered: Default::default(),
    };
    *core = Some(ctx.clone());
    drop(core);
    thread::spawn(move || {
        loop {
            connection.poll();
            thread::sleep(Duration::from_secs(1));
        }
    });
    thread::spawn(move || update_subscriptions(&ctx));
    Ok(())
}

/// Hands a new version to Android's installer. `file` must have been checked.
pub fn install(file: &[u8]) -> Result<(), String> {
    let path = UPDATE.get().ok_or("not started")?;
    path.parent()
        .map_or(Ok(()), fs::create_dir_all)
        .and_then(|()| fs::write(path, file))
        .map_err(|error| error.to_string())?;
    bridge::install(&path.to_string_lossy())
        .then_some(())
        .ok_or_else(|| "no installer".into())
}

/// What a phone does not have: a system proxy, and starting with Windows.
struct Nothing;

impl ProxyRegistry for Nothing {
    fn read(&self) -> io::Result<ProxySettings> {
        Ok(ProxySettings::default())
    }

    fn write(&self, _: &ProxySettings) -> io::Result<()> {
        Ok(())
    }

    fn listens(&self, _: SocketAddr) -> bool {
        false
    }
}

impl Autostart for Nothing {
    fn set(&self, _: bool) -> Result<(), String> {
        Ok(())
    }
}

/// Events go to the screen, if there is one, and to the notification.
struct Events(Arc<Library>);

impl Sink for Events {
    fn emit(&self, event: &'static str, payload: Value) {
        if event == "state" {
            // As the connection sends it, not asked for: it is locked now.
            self.notify(&payload);
        }
        let app = lock(&UI).clone();
        if let Some(app) = app {
            let _ = app.emit(event, payload);
        }
    }
}

impl Events {
    fn notify(&self, state: &Value) {
        let status = state["status"].as_str().unwrap_or_default();
        let (title, action) = match status {
            "connected" => ("tooltipOn", "disconnect"),
            "connecting" => ("tooltipConnecting", "cancel"),
            _ => ("tooltipOff", "disconnect"),
        };
        let server = state["id"]
            .as_str()
            .and_then(|id| id.parse().ok())
            .and_then(|id| self.0.profile(id).ok())
            .map(|profile| profile.name)
            .unwrap_or_default();
        bridge::state_changed(status, &text("tray", title), &server, &text("tray", action));
    }
}

/// Connects to the server used last, for a start without the screen.
fn connect_last() {
    let Some(ctx) = core() else { return };
    if !matches!(ctx.connection.state(), State::Disconnected { .. }) {
        return;
    }
    if let Some(id) = ctx.library.settings().last_profile {
        let _ = ctx.connect(id);
    }
}

fn has_last() -> bool {
    core().is_some_and(|ctx| ctx.library.settings().last_profile.is_some())
}

#[tauri::mobile_entry_point]
pub fn run() {
    let ctx = core().expect("the activity loads the data first");
    tauri::Builder::default()
        // Before the window, whose first page asks for the data.
        .manage(ctx)
        .invoke_handler(tauri::generate_handler![
            commands::check_update,
            commands::phone::install_update,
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
            commands::save_group,
            commands::delete_group,
            commands::update_group,
            commands::move_group,
            commands::open_announce_link,
            commands::delete_profiles,
            commands::confirm_insecure,
            commands::save_settings,
            commands::get_logs,
            commands::clear_logs,
            commands::save_rules,
            commands::running_apps,
            commands::app_info,
            commands::get_usage,
            commands::reset_usage,
            commands::phone::test_latency,
            commands::phone::add_tile,
        ])
        .setup(|app| {
            *lock(&UI) = Some(app.handle().clone());
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| match event {
            // The last window went with its activity. Leaving here would end the
            // process, and the VPN with it.
            RunEvent::ExitRequested { api, .. } => api.prevent_exit(),
            // Opened again in a process that lived on. Tauri opens its window
            // only once by itself.
            RunEvent::ActivityRequested { activity_id, .. } => {
                let window = &app.config().app.windows[0];
                let opened = WebviewWindowBuilder::from_config(app, window)
                    .and_then(|builder| builder.activity_id(activity_id).build());
                if let Err(error) = opened {
                    eprintln!("the window did not open: {error}");
                }
            }
            _ => {}
        });
}
