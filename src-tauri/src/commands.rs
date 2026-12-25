//! What the web side can ask for, and the same actions for the tray and timer.

#[cfg(windows)]
pub mod desktop;
#[cfg(target_os = "android")]
pub mod phone;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use tauri::State as Managed;
use tokio::sync::mpsc::UnboundedReceiver;
use uuid::Uuid;
use vex_core::config::Mode;
use vex_core::import::fetch_subscription;
use vex_core::model::Profile;
use vex_core::rules::Rules;
use vex_core::update::{self, PROJECT_PAGE, RELEASE_PAGE, Release, UpdateError, newer_release};
use vex_core::usage::View;

use crate::apps::{self, App};
use crate::error::AppError;
use crate::language;
use crate::library::{
    AppData, GroupInput, ImportSummary, Library, Offer, SettingsInput, is_address, offer,
    probe_error,
};
#[cfg(windows)]
use crate::share::Share;
use crate::state::{Connection, LogLine, Sink, StartOptions, State};
#[cfg(windows)]
use crate::vpn::{Setup, Vpn};

pub trait Clipboard: Send + Sync {
    fn text(&self) -> Option<String>;
}

#[derive(Clone)]
pub struct Ctx {
    pub connection: Arc<Connection>,
    pub library: Arc<Library>,
    pub sink: Arc<dyn Sink>,
    pub engine_dir: PathBuf,
    pub clipboard: Arc<dyn Clipboard>,
    /// The clipboard text last offered to the user. It is kept on this side so
    /// that the web side never sees it.
    pub offered: Arc<Mutex<Option<String>>>,
    #[cfg(windows)]
    pub vpn: Arc<Vpn>,
    #[cfg(windows)]
    pub setup: Arc<Setup>,
    #[cfg(windows)]
    pub share: Arc<Share>,
}

impl Ctx {
    /// Passes on the result of each test as it comes, and keeps it. Blocks
    /// until the last one.
    fn take_latencies(
        &self,
        profiles: &[Profile],
        mut results: UnboundedReceiver<(Uuid, Result<u32, String>)>,
    ) {
        while let Some((id, result)) = results.blocking_recv() {
            let Some(p) = profiles.iter().find(|p| p.id == id) else {
                continue;
            };
            let result = result.map_err(|e| probe_error(&e, p));
            self.sink.emit(
                "probe",
                json!({
                    "id": id,
                    "kind": "latency",
                    "latencyMs": result.as_ref().ok(),
                    "speedMbps": null,
                    "error": result.as_ref().err(),
                }),
            );
            self.library.record_latency(id, result);
        }
        self.changed();
    }

    pub fn changed(&self) {
        self.sink.emit("data", json!(null));
    }

    pub fn connect(&self, id: Uuid) -> Result<(), AppError> {
        let profile = self.library.profile(id)?;
        let settings = self.library.settings();
        self.connection.connect(
            profile,
            StartOptions {
                mode: settings.mode,
                mixed_port: settings.mixed_port,
                rules: settings.rules,
                strict: settings.strict,
            },
        )?;
        if matches!(self.connection.state(), State::Connected { id: now, .. } if now == id) {
            // Deleted after it was read above, when it was not yet in use.
            if self.library.profile(id).is_err() {
                self.connection.leave(&[id]);
                return Ok(());
            }
            if let Err(error) = self.library.set_last_profile(id) {
                self.library.notice(error);
            }
            self.changed();
        }
        Ok(())
    }

    pub fn data(&self) -> AppData {
        let mut data = self.library.view();
        data.reconnect = self.connection.options().is_some_and(|live| {
            let saved = &data.settings;
            live.rules != saved.rules
                || live.mode != saved.mode
                || (live.mode == Mode::WholePc && live.strict != saved.strict)
        });
        data
    }

    pub async fn update_group(&self, id: Uuid) -> Result<ImportSummary, AppError> {
        let url = self.library.subscription_url(id)?;
        let via = self.connection.proxy_port();
        let fetched = fetch_subscription(&url, via).await.map_err(AppError::from);
        let in_use = self.connection.in_use();
        let applied = self.library.apply_update(id, fetched, in_use, now());
        self.changed();
        applied
    }

    pub async fn add_text(&self, text: &str) -> Result<ImportSummary, AppError> {
        let text = text.trim();
        if !is_address(text) {
            let summary = self.library.import_text(text)?;
            self.changed();
            return Ok(summary);
        }
        let id = self.library.add_subscription(text)?;
        self.changed();
        // The group stays when the fetch fails, so it can be tried again.
        let mut summary = self
            .update_group(id)
            .await
            .unwrap_or_else(|error| ImportSummary {
                error: Some(error),
                ..ImportSummary::default()
            });
        // For an address added again, only what is new counts.
        summary.added -= summary.existing;
        summary.group = Some(id);
        Ok(summary)
    }

    /// The newer release and its file, checked but not yet used. Each percent
    /// of the way is an `update` event.
    pub async fn download_update(&self) -> Result<(Release, Vec<u8>), AppError> {
        let failed = |error| {
            AppError::new(match error {
                UpdateError::Network => "updateDownload",
                UpdateError::NotGenuine => "updateNotGenuine",
            })
        };
        let release = newer_release(self.connection.proxy_port())
            .await
            .map_err(failed)?
            .ok_or_else(|| AppError::new("updateDownload"))?;
        let via = self.connection.proxy_port();
        let tell = |percent| self.sink.emit("update", json!(percent));
        let file = update::download(&release, via, tell)
            .await
            .map_err(failed)?;
        Ok((release, file))
    }

    pub fn offer_clipboard(&self) -> Offer {
        let mut text = self.clipboard.text().unwrap_or_default();
        // Copied for a phone, not to be added here.
        if self.library.is_own_share(&text) {
            text.clear();
        }
        let found = offer(&text);
        *self.offered.lock().unwrap_or_else(PoisonError::into_inner) =
            (found.kind != "none").then_some(text);
        found
    }

    /// Adds the text of the last offer, once.
    pub async fn add_clipboard(&self) -> Result<ImportSummary, AppError> {
        let offered = self
            .offered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        match offered {
            Some(text) => self.add_text(&text).await,
            None => Err(AppError::new("nothingFound")),
        }
    }
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

async fn blocking<T: Send + 'static>(
    ctx: Managed<'_, Ctx>,
    work: impl FnOnce(Ctx) -> Result<T, AppError> + Send + 'static,
) -> Result<T, AppError> {
    let ctx = ctx.inner().clone();
    tauri::async_runtime::spawn_blocking(move || work(ctx))
        .await
        .map_err(|_| AppError::new("internal"))?
}

/// The newer version, if there is one. Goes through the proxy while connected.
#[tauri::command]
pub async fn check_update(ctx: Managed<'_, Ctx>) -> Result<Option<String>, AppError> {
    let via = ctx.connection.proxy_port();
    newer_release(via)
        .await
        .map(|release| release.map(|release| release.version))
        .map_err(|_| AppError::new("network"))
}

/// Takes no address: only Vex's own release page is ever opened.
#[tauri::command]
pub async fn open_release_page() -> Result<(), AppError> {
    open_own_page(RELEASE_PAGE)
}

/// Takes no address: only Vex's own project page is ever opened.
#[tauri::command]
pub async fn open_project_page() -> Result<(), AppError> {
    open_own_page(PROJECT_PAGE)
}

fn open_own_page(url: &'static str) -> Result<(), AppError> {
    open_web_page(url)
}

fn open_web_page(url: &str) -> Result<(), AppError> {
    #[cfg(windows)]
    let opened = crate::system::open_page(url);
    #[cfg(target_os = "android")]
    let opened = crate::android::open_page(url);
    opened
        .then_some(())
        .ok_or_else(|| AppError::new("openPage"))
}

#[tauri::command]
pub fn get_state(ctx: Managed<'_, Ctx>) -> State {
    ctx.connection.state()
}

#[tauri::command]
pub fn list_data(ctx: Managed<'_, Ctx>) -> AppData {
    ctx.data()
}

#[tauri::command]
pub async fn save_rules(ctx: Managed<'_, Ctx>, rules: Rules) -> Result<(), AppError> {
    blocking(ctx, move |ctx| {
        ctx.library.save_rules(rules)?;
        ctx.changed();
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn running_apps(ctx: Managed<'_, Ctx>) -> Result<Vec<App>, AppError> {
    blocking(ctx, |_| Ok(apps::running())).await
}

/// The names and icons of programs that rules and usage counts keep by path.
#[tauri::command]
pub async fn app_info(ctx: Managed<'_, Ctx>, paths: Vec<String>) -> Result<Vec<App>, AppError> {
    blocking(ctx, move |_| {
        Ok(paths.into_iter().map(apps::describe).collect())
    })
    .await
}

/// The kept counts of one server, or of all.
#[tauri::command]
pub async fn get_usage(ctx: Managed<'_, Ctx>, server: Option<Uuid>) -> Result<View, AppError> {
    blocking(ctx, move |ctx| Ok(ctx.connection.usage().view(server))).await
}

#[tauri::command]
pub async fn reset_usage(ctx: Managed<'_, Ctx>, server: Option<Uuid>) -> Result<(), AppError> {
    blocking(ctx, move |ctx| {
        let reset = ctx.connection.usage().reset(server);
        reset.map_err(|_| AppError::new("usageSave"))
    })
    .await
}

#[tauri::command]
pub async fn connect(ctx: Managed<'_, Ctx>, id: Uuid) -> Result<(), AppError> {
    blocking(ctx, move |ctx| ctx.connect(id)).await
}

/// Makes `id` the server the connect button and the tray use. Connects nothing.
#[tauri::command]
pub async fn select_server(ctx: Managed<'_, Ctx>, id: Uuid) -> Result<(), AppError> {
    blocking(ctx, move |ctx| {
        ctx.library.profile(id)?;
        ctx.library.set_last_profile(id)?;
        ctx.changed();
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn disconnect(ctx: Managed<'_, Ctx>) -> Result<(), AppError> {
    blocking(ctx, |ctx| {
        ctx.connection.disconnect();
        // Sharing ends with it, now and not at the next look.
        #[cfg(windows)]
        ctx.share.tick();
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn read_clipboard(ctx: Managed<'_, Ctx>) -> Result<Offer, AppError> {
    blocking(ctx, |ctx| Ok(ctx.offer_clipboard())).await
}

#[tauri::command]
pub async fn add_clipboard(ctx: Managed<'_, Ctx>) -> Result<ImportSummary, AppError> {
    ctx.add_clipboard().await
}

#[tauri::command]
pub async fn add_text(ctx: Managed<'_, Ctx>, text: String) -> Result<ImportSummary, AppError> {
    ctx.add_text(&text).await
}

#[tauri::command]
pub async fn save_group(ctx: Managed<'_, Ctx>, group: GroupInput) -> Result<Uuid, AppError> {
    blocking(ctx, move |ctx| {
        let id = ctx.library.save_group(group)?;
        ctx.changed();
        Ok(id)
    })
    .await
}

#[tauri::command]
pub async fn delete_group(ctx: Managed<'_, Ctx>, id: Uuid) -> Result<(), AppError> {
    blocking(ctx, move |ctx| {
        let ids = ctx.library.group_profiles(id);
        ctx.library.delete_group(id)?;
        ctx.connection.leave(&ids);
        ctx.changed();
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn move_group(ctx: Managed<'_, Ctx>, id: Uuid, up: bool) -> Result<(), AppError> {
    blocking(ctx, move |ctx| {
        ctx.library.move_group(id, up)?;
        ctx.changed();
        Ok(())
    })
    .await
}

/// Takes a group, not an address: only the stored web link of its notice is
/// ever opened.
#[tauri::command]
pub async fn open_announce_link(ctx: Managed<'_, Ctx>, id: Uuid) -> Result<(), AppError> {
    let url = ctx.library.announce_url(id);
    open_web_page(&url.ok_or_else(|| AppError::new("openPage"))?)
}

#[tauri::command]
pub async fn update_group(ctx: Managed<'_, Ctx>, id: Uuid) -> Result<ImportSummary, AppError> {
    ctx.update_group(id).await
}

#[tauri::command]
pub async fn delete_profiles(ctx: Managed<'_, Ctx>, ids: Vec<Uuid>) -> Result<(), AppError> {
    blocking(ctx, move |ctx| {
        ctx.library.delete_profiles(&ids)?;
        ctx.connection.leave(&ids);
        ctx.changed();
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn confirm_insecure(ctx: Managed<'_, Ctx>, id: Uuid) -> Result<(), AppError> {
    blocking(ctx, move |ctx| {
        ctx.library.confirm_insecure(id)?;
        ctx.changed();
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn save_settings(ctx: Managed<'_, Ctx>, settings: SettingsInput) -> Result<(), AppError> {
    blocking(ctx, move |ctx| {
        ctx.library.save_settings(settings)?;
        language::set(ctx.library.settings().language.unwrap_or_default());
        ctx.changed();
        Ok(())
    })
    .await
}

#[tauri::command]
pub fn get_logs(ctx: Managed<'_, Ctx>) -> Vec<LogLine> {
    ctx.connection.logs()
}

#[tauri::command]
pub fn clear_logs(ctx: Managed<'_, Ctx>) {
    ctx.connection.clear_logs();
}

#[cfg(all(test, windows))]
mod tests {
    use std::io::{self, Read, Write};
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};
    use std::sync::Mutex;

    use vex_core::config::share::ShareOptions;
    use vex_core::model::Profile;
    use vex_core::rules::{Action, Match, Rule};
    use vex_core::store::{Protector, Store, StoreError};
    use vex_core::sysproxy::{ProxyRegistry, ProxySettings};

    use super::*;
    use crate::library::Autostart;
    use crate::network::{Lan, Network};
    use crate::share::{ShareLauncher, ShareSession};
    use crate::state::{Launcher, Session};
    use crate::vpn::{Elevator, Pipe, Service, SetupAction, VpnSetup};

    struct Fake;

    /// A service that is not installed.
    impl Service for Fake {
        fn installed(&self) -> bool {
            false
        }

        fn open(&self) -> Result<Box<dyn Pipe>, AppError> {
            Err(AppError::new("vpnSetup"))
        }
    }

    impl Elevator for Fake {
        fn run(&self, _: &std::path::Path, _: &str) -> io::Result<Option<u32>> {
            Ok(None)
        }
    }

    fn vpn() -> Arc<Vpn> {
        Arc::new(Vpn::new(Box::new(Fake)))
    }

    fn setup() -> Arc<Setup> {
        Arc::new(Setup {
            elevator: Box::new(Fake),
            exe: PathBuf::new(),
            engines: PathBuf::new(),
        })
    }

    impl Network for Fake {
        fn lan(&self) -> Option<Lan> {
            Some(Lan {
                address: Ipv4Addr::new(192, 168, 1, 20),
                private: true,
            })
        }
    }

    impl ShareLauncher for Fake {
        fn start(
            &self,
            _: &ShareOptions,
            _: &dyn Fn() -> bool,
        ) -> Result<Box<dyn ShareSession>, AppError> {
            Ok(Box::new(Fake))
        }
    }

    impl ShareSession for Fake {
        fn ended(&self) -> bool {
            false
        }
    }

    /// Can be turned on at any time.
    fn share(library: &Arc<Library>) -> Arc<Share> {
        let connected = State::Connected {
            id: Uuid::new_v4(),
            since: 0,
            mode: Mode::SystemProxy,
            proxy_error: None,
        };
        Arc::new(Share::new(
            library.clone(),
            Arc::new(Fake),
            Box::new(Fake),
            Box::new(Fake),
            Box::new(move || (connected.clone(), Some(2090))),
            Box::new(|| VpnSetup::Ready),
        ))
    }

    impl Protector for Fake {
        fn protect(&self, plain: &[u8]) -> Result<Vec<u8>, StoreError> {
            Ok(plain.to_vec())
        }

        fn unprotect(&self, sealed: &[u8]) -> Result<Vec<u8>, StoreError> {
            Ok(sealed.to_vec())
        }
    }

    impl Autostart for Fake {
        fn set(&self, _: bool) -> Result<(), String> {
            Ok(())
        }
    }

    impl ProxyRegistry for Fake {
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

    impl Sink for Fake {
        fn emit(&self, _: &'static str, _: serde_json::Value) {}
    }

    impl Session for Fake {
        fn exit(&self) -> Option<AppError> {
            None
        }

        fn blocked(&self) -> bool {
            false
        }

        fn logs(&mut self) -> Vec<String> {
            Vec::new()
        }

        fn traffic(&mut self) -> Vec<(u64, u64)> {
            Vec::new()
        }
    }

    struct DeletedMeanwhile(Arc<Library>);

    impl Launcher for DeletedMeanwhile {
        fn check(&self, _: &Profile, _: Mode) -> Result<(), AppError> {
            Ok(())
        }

        fn start(
            &self,
            profile: &Profile,
            _: &StartOptions,
            _: &dyn Fn() -> bool,
        ) -> Result<Box<dyn Session>, AppError> {
            self.0.delete_profiles(&[profile.id])?;
            Ok(Box::new(Fake))
        }
    }

    struct FakeClipboard(Mutex<Option<String>>);

    impl Clipboard for FakeClipboard {
        fn text(&self) -> Option<String> {
            self.0.lock().unwrap().clone()
        }
    }

    fn ctx(clipboard: Arc<FakeClipboard>) -> Ctx {
        let dir = std::env::temp_dir().join(format!("vex-add-{}", Uuid::new_v4()));
        let store = Store::open(&dir, Box::new(Fake)).unwrap();
        let library = Arc::new(Library::new(store, Arc::new(Fake)));
        let sink: Arc<dyn Sink> = Arc::new(Fake);
        Ctx {
            connection: Arc::new(Connection::new(
                Arc::new(DeletedMeanwhile(library.clone())),
                Box::new(Fake),
                dir.join("proxy-backup.json"),
                sink.clone(),
            )),
            share: share(&library),
            library,
            sink,
            engine_dir: PathBuf::new(),
            clipboard,
            offered: Default::default(),
            vpn: vpn(),
            setup: setup(),
        }
    }

    struct Plain(Arc<Vpn>);

    impl Launcher for Plain {
        fn check(&self, _: &Profile, mode: Mode) -> Result<(), AppError> {
            match mode {
                Mode::SystemProxy => Ok(()),
                Mode::WholePc => self.0.check(),
            }
        }

        fn start(
            &self,
            _: &Profile,
            _: &StartOptions,
            _: &dyn Fn() -> bool,
        ) -> Result<Box<dyn Session>, AppError> {
            Ok(Box::new(Fake))
        }
    }

    fn with_a_server() -> (Ctx, Uuid) {
        let mut ctx = ctx(Arc::new(FakeClipboard(Mutex::new(None))));
        let dir = std::env::temp_dir().join(format!("vex-plain-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        ctx.connection = Arc::new(Connection::new(
            Arc::new(Plain(ctx.vpn.clone())),
            Box::new(Fake),
            dir.join("proxy-backup.json"),
            ctx.sink.clone(),
        ));
        ctx.library.import_text(LINK).unwrap();
        let id = ctx.library.view().profiles[0].id;
        (ctx, id)
    }

    #[test]
    fn auto_connect_without_setup_shows_a_notice() {
        let (ctx, id) = with_a_server();
        ctx.library.set_mode(Mode::WholePc).unwrap();

        assert!(ctx.connect(id).is_err());

        let State::Disconnected { error, .. } = ctx.connection.state() else {
            panic!("{:?}", ctx.connection.state());
        };
        assert_eq!(error, Some(AppError::new("vpnSetup")));
    }

    #[test]
    fn whole_pc_mode_is_not_saved_without_setup() {
        let (ctx, _) = with_a_server();
        assert_eq!(ctx.set_mode(Mode::WholePc), Err(AppError::new("vpnSetup")));
        assert_eq!(ctx.library.settings().mode, Mode::SystemProxy);
    }

    /// Installed, and answers nothing.
    struct Installed;

    impl Service for Installed {
        fn installed(&self) -> bool {
            true
        }

        fn open(&self) -> Result<Box<dyn Pipe>, AppError> {
            Err(AppError::new("vpnStopped"))
        }
    }

    #[test]
    fn whole_pc_mode_is_not_saved_for_a_custom_server_in_use() {
        let (mut ctx, _) = with_a_server();
        ctx.vpn = Arc::new(Vpn::new(Box::new(Installed)));
        let refused = Arc::new(Refused::default());
        ctx.sink = refused.clone();
        let dir = std::env::temp_dir().join(format!("vex-custom-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        ctx.connection = Arc::new(Connection::new(
            Arc::new(Plain(ctx.vpn.clone())),
            Box::new(Fake),
            dir.join("proxy-backup.json"),
            ctx.sink.clone(),
        ));
        ctx.library.import_text(CUSTOM).unwrap();
        let custom = ctx
            .library
            .view()
            .profiles
            .iter()
            .find(|p| p.protocol == "Custom")
            .unwrap()
            .id;
        ctx.library.confirm_insecure(custom).unwrap();
        ctx.connect(custom).unwrap();

        assert_eq!(ctx.set_mode(Mode::WholePc), Err(AppError::new("vpnCustom")));

        assert_eq!(ctx.library.settings().mode, Mode::SystemProxy);
        assert!(!ctx.data().reconnect);
        assert!(matches!(
            ctx.connection.state(),
            State::Connected { id, mode: Mode::SystemProxy, .. } if id == custom
        ));
        // The tray has only this to show it with.
        assert_eq!(*refused.0.lock().unwrap(), 1);
    }

    #[derive(Default)]
    struct Refused(Mutex<u32>);

    impl Sink for Refused {
        fn emit(&self, event: &'static str, _: serde_json::Value) {
            *self.0.lock().unwrap() += u32::from(event == "refused");
        }
    }

    #[test]
    fn rule_change_while_connected_asks_for_reconnect() {
        let (ctx, id) = with_a_server();
        let mut rules = ctx.library.settings().rules;
        rules.custom.push(Rule {
            id: Uuid::new_v4(),
            target: Match::Domain("example.org".into()),
            action: Action::Direct,
            enabled: true,
        });
        ctx.connect(id).unwrap();
        assert!(!ctx.data().reconnect);

        ctx.library.save_rules(rules).unwrap();
        assert!(ctx.data().reconnect);

        ctx.connect(id).unwrap();
        assert!(!ctx.data().reconnect);
        ctx.connection.disconnect();
        assert!(!ctx.data().reconnect);
    }

    fn run<T>(work: impl Future<Output = T>) -> T {
        tauri::async_runtime::block_on(work)
    }

    const CUSTOM: &str = r#"{"inbounds":[{"port":1080,"protocol":"socks","listen":"127.0.0.1"}],"outbounds":[{"protocol":"freedom"}]}"#;

    const LINK: &str = "trojan://pw@example.com:443?sni=example.com#a";

    #[test]
    fn what_was_offered_is_what_is_added() {
        let clipboard = Arc::new(FakeClipboard(Mutex::new(Some(LINK.into()))));
        let ctx = ctx(clipboard.clone());
        assert_eq!(ctx.offer_clipboard().kind, "links");
        *clipboard.0.lock().unwrap() = Some("changed since".into());

        let summary = run(ctx.add_clipboard()).unwrap();

        assert_eq!((summary.added, summary.group), (1, None));
        assert_eq!(ctx.library.view().profiles.len(), 1);
        // Used once, then forgotten.
        assert_eq!(run(ctx.add_clipboard()).unwrap_err().code, "nothingFound");
    }

    #[test]
    fn own_share_link_is_not_offered() {
        let clipboard = Arc::new(FakeClipboard(Mutex::new(None)));
        let ctx = ctx(clipboard.clone());
        ctx.share.set(true).unwrap();
        let link = ctx.share.view().link.unwrap();
        *clipboard.0.lock().unwrap() = Some(link.clone());
        assert_eq!(ctx.offer_clipboard().kind, "none");
        assert_eq!(run(ctx.add_clipboard()).unwrap_err().code, "nothingFound");

        // One from another PC is a server like any other.
        ctx.library.set_share_key("made-up".into()).unwrap();
        assert_eq!(ctx.offer_clipboard().kind, "links");
        *clipboard.0.lock().unwrap() = Some(LINK.into());
        assert_eq!(ctx.offer_clipboard().kind, "links");
    }

    /// Notes whether sharing was on when setup ran. Runs nothing.
    struct Noted(Arc<Share>, Arc<Mutex<Vec<bool>>>);

    impl Elevator for Noted {
        fn run(&self, _: &std::path::Path, _: &str) -> io::Result<Option<u32>> {
            self.1.lock().unwrap().push(self.0.view().on);
            Ok(None)
        }
    }

    #[test]
    fn setup_stops_the_share_first() {
        let mut ctx = ctx(Arc::new(FakeClipboard(Mutex::new(None))));
        let seen = Arc::new(Mutex::default());
        ctx.setup = Arc::new(Setup {
            elevator: Box::new(Noted(ctx.share.clone(), seen.clone())),
            // Any file that is there. It is not run.
            exe: std::env::current_exe().unwrap(),
            engines: std::env::temp_dir(),
        });
        for action in [SetupAction::Install, SetupAction::Remove] {
            ctx.share.set(true).unwrap();
            assert_eq!(ctx.run_setup(action), Ok(false));
        }
        assert_eq!(*seen.lock().unwrap(), [false, false]);
        assert!(!ctx.share.view().on);
    }

    #[test]
    fn an_unreadable_clipboard_offers_nothing() {
        let ctx = ctx(Arc::new(FakeClipboard(Mutex::new(None))));
        assert_eq!(ctx.offer_clipboard().kind, "none");
    }

    /// Answers one request with a made-up subscription on this machine.
    fn serve() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/made-up", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let _ = stream.read(&mut [0; 4096]).unwrap();
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nprofile-title: Plan\r\nsubscription-userinfo: total=9\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{LINK}",
                    LINK.len()
                );
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });
        url
    }

    #[test]
    fn an_added_address_becomes_a_fetched_group() {
        let ctx = ctx(Arc::new(FakeClipboard(Mutex::new(None))));

        let summary = run(ctx.add_text(&serve())).unwrap();

        let view = ctx.library.view();
        assert_eq!(summary.added, 1);
        assert_eq!(summary.group, Some(view.groups[0].id));
        assert_eq!(summary.error, None);
        assert_eq!(view.groups[0].name, "Plan");
        assert_eq!(view.groups[0].usage.unwrap().total, Some(9));
    }

    #[test]
    fn an_address_added_again_reports_nothing_new() {
        let ctx = ctx(Arc::new(FakeClipboard(Mutex::new(None))));
        let url = serve();
        let first = run(ctx.add_text(&url)).unwrap();

        let again = run(ctx.add_text(&format!("{url}/#again"))).unwrap();

        assert_eq!((again.added, again.existing), (0, 1));
        assert_eq!(again.group, first.group);
        assert_eq!(ctx.library.view().groups.len(), 1);
    }

    #[test]
    fn a_group_that_cannot_be_fetched_stays_with_its_error() {
        let ctx = ctx(Arc::new(FakeClipboard(Mutex::new(None))));

        let summary = run(ctx.add_text("http://127.0.0.1:1/made-up")).unwrap();

        let view = ctx.library.view();
        assert_eq!(summary.group, Some(view.groups[0].id));
        assert_eq!(summary.error.unwrap().code, "network");
        assert!(view.groups[0].update_error.is_some());
    }

    #[test]
    fn a_server_deleted_before_its_connect_does_not_stay_connected() {
        let dir = std::env::temp_dir().join(format!("vex-commands-{}", Uuid::new_v4()));
        let store = Store::open(&dir, Box::new(Fake)).unwrap();
        let library = Arc::new(Library::new(store, Arc::new(Fake)));
        library
            .import_text("trojan://pw@example.com:443?sni=example.com#a")
            .unwrap();
        let sink: Arc<dyn Sink> = Arc::new(Fake);
        let ctx = Ctx {
            connection: Arc::new(Connection::new(
                Arc::new(DeletedMeanwhile(library.clone())),
                Box::new(Fake),
                dir.join("proxy-backup.json"),
                sink.clone(),
            )),
            share: share(&library),
            library: library.clone(),
            sink,
            engine_dir: PathBuf::new(),
            clipboard: Arc::new(FakeClipboard(Mutex::new(None))),
            offered: Default::default(),
            vpn: vpn(),
            setup: setup(),
        };
        ctx.connect(library.view().profiles[0].id).unwrap();
        assert!(matches!(ctx.connection.state(), State::Disconnected { .. }));
        assert_eq!(library.settings().last_profile, None);
    }
}
