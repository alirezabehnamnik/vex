use std::net::{Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use image::{GrayImage, ImageFormat, Luma};
use serde_json::Value;
use vex_core::config::share::SHARE_PORT;
use vex_core::import::decode_qr;
use vex_core::links::parse_link;
use vex_core::model::{EngineKind, Protocol};
use vex_core::store::{Protector, Store, StoreError};

use super::*;
use crate::library::Autostart;
use crate::network::Lan;

struct Plain;

impl Protector for Plain {
    fn protect(&self, plain: &[u8]) -> Result<Vec<u8>, StoreError> {
        Ok(plain.to_vec())
    }

    fn unprotect(&self, sealed: &[u8]) -> Result<Vec<u8>, StoreError> {
        Ok(sealed.to_vec())
    }
}

impl Autostart for Plain {
    fn set(&self, _: bool) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Default)]
struct Events(Mutex<Vec<(&'static str, Value)>>);

impl Sink for Events {
    fn emit(&self, event: &'static str, payload: Value) {
        lock(&self.0).push((event, payload));
    }
}

struct World {
    lan: Mutex<Option<Lan>>,
    status: Mutex<(State, Option<u16>)>,
    helper: Mutex<VpnSetup>,
    starts: Mutex<Vec<ShareOptions>>,
    running: AtomicU64,
    ended: AtomicBool,
    fail: Mutex<Option<AppError>>,
    /// Starts wait until they are cut short.
    slow: AtomicBool,
    /// The connection ends during a start.
    drops: AtomicBool,
}

struct Fake(Arc<World>);

impl Network for Fake {
    fn lan(&self) -> Option<Lan> {
        *lock(&self.0.lan)
    }
}

impl ShareLauncher for Fake {
    fn start(
        &self,
        options: &ShareOptions,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn ShareSession>, AppError> {
        // One at a time, or the port would be taken.
        assert_eq!(self.0.running.load(Ordering::SeqCst), 0);
        lock(&self.0.starts).push(options.clone());
        if self.0.drops.load(Ordering::SeqCst) {
            *lock(&self.0.status) = (disconnected(), None);
        }
        while self.0.slow.load(Ordering::SeqCst) {
            if cancelled() {
                return Err(AppError::new("engineTimeout"));
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        if let Some(error) = lock(&self.0.fail).clone() {
            return Err(error);
        }
        self.0.running.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(FakeSession(self.0.clone())))
    }
}

struct FakeSession(Arc<World>);

impl ShareSession for FakeSession {
    fn ended(&self) -> bool {
        self.0.ended.load(Ordering::SeqCst)
    }
}

impl Drop for FakeSession {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Ordering::SeqCst);
    }
}

fn connected(mode: Mode) -> State {
    State::Connected {
        id: Uuid::new_v4(),
        since: 0,
        mode,
        proxy_error: None,
    }
}

fn disconnected() -> State {
    State::Disconnected {
        error: None,
        proxy_error: None,
    }
}

const HOME: Lan = Lan {
    address: Ipv4Addr::new(192, 168, 1, 20),
    private: true,
};

struct Rig {
    world: Arc<World>,
    library: Arc<Library>,
    events: Arc<Events>,
    share: Arc<Share>,
    dir: PathBuf,
}

impl Rig {
    /// Connected in System proxy mode, at home, with the helper.
    fn new() -> Self {
        Self::at(std::env::temp_dir().join(format!("vex-share-{}", Uuid::new_v4())))
    }

    fn at(dir: PathBuf) -> Self {
        let world = Arc::new(World {
            lan: Mutex::new(Some(HOME)),
            status: Mutex::new((connected(Mode::SystemProxy), Some(2090))),
            helper: Mutex::new(VpnSetup::Ready),
            starts: Mutex::default(),
            running: AtomicU64::new(0),
            ended: AtomicBool::new(false),
            fail: Mutex::default(),
            slow: AtomicBool::new(false),
            drops: AtomicBool::new(false),
        });
        let store = Store::open(&dir, Box::new(Plain)).unwrap();
        let library = Arc::new(Library::new(store, Arc::new(Plain)));
        let events = Arc::new(Events::default());
        let (status, helper) = (world.clone(), world.clone());
        let share = Share::new(
            library.clone(),
            events.clone(),
            Box::new(Fake(world.clone())),
            Box::new(Fake(world.clone())),
            Box::new(move || lock(&status.status).clone()),
            Box::new(move || *lock(&helper.helper)),
        );
        Self {
            world,
            library,
            events,
            share: Arc::new(share),
            dir,
        }
    }

    fn on() -> Self {
        let rig = Self::new();
        rig.share.set(true).unwrap();
        assert!(rig.is_on());
        rig
    }

    /// What is shown and what runs have to agree.
    fn is_on(&self) -> bool {
        let view = self.share.view();
        let running = self.world.running.load(Ordering::SeqCst) == 1;
        assert_eq!(view.on, running);
        assert_eq!((view.link.is_some(), view.qr.is_some()), (view.on, view.on));
        running
    }

    fn state(&self, state: State, port: Option<u16>) {
        *lock(&self.world.status) = (state, port);
    }

    fn starts(&self) -> usize {
        lock(&self.world.starts).len()
    }

    fn upstream(&self) -> Upstream {
        lock(&self.world.starts).last().unwrap().upstream
    }

    fn refused(&self, code: &str) {
        assert_eq!(self.share.set(true).unwrap_err().code, code);
        assert_eq!(self.starts(), 0);
        assert!(!self.is_on());
        // A code is made only for a start.
        assert_eq!(self.library.share_key(), None);
    }

    fn off_with(&self, code: Option<&str>) {
        self.share.tick();
        assert!(!self.is_on());
        assert_eq!(self.share.view().error.map(|e| e.code), code);
    }
}

#[test]
fn needs_a_connection() {
    let rig = Rig::new();
    for state in [
        disconnected(),
        State::Connecting { id: Uuid::new_v4() },
        State::Blocked {
            error: AppError::new("vpnGone"),
        },
    ] {
        rig.state(state, None);
        rig.refused("shareNotConnected");
    }
}

#[test]
fn needs_the_helper() {
    let rig = Rig::new();
    for helper in [VpnSetup::Missing, VpnSetup::Leftover, VpnSetup::Broken] {
        *lock(&rig.world.helper) = helper;
        rig.refused("vpnSetup");
        // The setup dialog says it.
        assert_eq!(rig.share.view().error, None);
    }
}

#[test]
fn needs_an_update() {
    let rig = Rig::new();
    *lock(&rig.world.helper) = VpnSetup::NeedsUpdate;
    rig.refused("vpnUpdate");
}

#[test]
fn needs_a_network() {
    let rig = Rig::new();
    *lock(&rig.world.lan) = None;
    rig.refused("shareNoNetwork");
}

#[test]
fn public_network_is_refused_and_nothing_starts() {
    let rig = Rig::new();
    *lock(&rig.world.lan) = Some(Lan {
        private: false,
        ..HOME
    });
    rig.refused("sharePublic");
    assert_eq!(rig.share.view().error, Some(AppError::new("sharePublic")));
}

#[test]
fn proxy_mode_uses_the_live_port_and_whole_pc_the_tunnel() {
    let rig = Rig::new();
    rig.state(connected(Mode::SystemProxy), Some(2095));
    rig.share.set(true).unwrap();
    assert_eq!(rig.upstream(), Upstream::Proxy(2095));
    assert_eq!(lock(&rig.world.starts)[0].address, HOME.address);
    rig.share.set(false).unwrap();
    assert!(!rig.is_on());

    rig.state(connected(Mode::WholePc), None);
    rig.share.set(true).unwrap();
    assert_eq!(rig.upstream(), Upstream::Tunnel);
}

#[test]
fn turning_it_on_twice_starts_it_once() {
    let rig = Rig::on();
    rig.share.set(true).unwrap();
    assert_eq!(rig.starts(), 1);
}

#[test]
fn server_change_keeps_the_share() {
    let rig = Rig::on();
    rig.state(State::Connecting { id: Uuid::new_v4() }, None);
    rig.share.tick();
    assert!(rig.is_on());
    rig.state(connected(Mode::SystemProxy), Some(2090));
    rig.share.tick();
    assert!(rig.is_on());
    assert_eq!(rig.starts(), 1);
}

#[test]
fn mode_change_restarts_it() {
    let rig = Rig::on();
    let link = rig.share.view().link;
    rig.state(connected(Mode::WholePc), None);
    rig.share.tick();
    assert!(rig.is_on());
    assert_eq!((rig.starts(), rig.upstream()), (2, Upstream::Tunnel));
    // The phone's entry stays good.
    assert_eq!(rig.share.view().link, link);

    rig.state(connected(Mode::SystemProxy), Some(2099));
    rig.share.tick();
    assert_eq!((rig.starts(), rig.upstream()), (3, Upstream::Proxy(2099)));
}

#[test]
fn a_restart_that_fails_says_why() {
    let rig = Rig::on();
    *lock(&rig.world.fail) = Some(AppError::new("sharePort"));
    rig.state(connected(Mode::WholePc), None);
    rig.off_with(Some("sharePort"));
}

#[test]
fn disconnect_stops_it() {
    let rig = Rig::on();
    rig.state(disconnected(), None);
    rig.off_with(None);
}

#[test]
fn blocked_stops_it() {
    let rig = Rig::on();
    rig.state(
        State::Blocked {
            error: AppError::new("vpnGone"),
        },
        None,
    );
    rig.off_with(None);
}

#[test]
fn moving_network_stops_it() {
    let moved = Lan {
        address: Ipv4Addr::new(192, 168, 7, 3),
        private: true,
    };
    let public = Lan {
        private: false,
        ..HOME
    };
    for (lan, code) in [
        (Some(moved), "shareMoved"),
        (None, "shareMoved"),
        (Some(public), "sharePublic"),
    ] {
        let rig = Rig::on();
        *lock(&rig.world.lan) = lan;
        rig.off_with(Some(code));
        // It does not come back by itself.
        *lock(&rig.world.lan) = Some(HOME);
        rig.share.tick();
        assert_eq!((rig.is_on(), rig.starts()), (false, 1));
    }
}

#[test]
fn engine_end_stops_it() {
    let rig = Rig::on();
    rig.world.ended.store(true, Ordering::SeqCst);
    rig.off_with(Some("shareStopped"));
}

#[test]
fn a_connection_that_ends_during_the_start_ends_it() {
    let rig = Rig::new();
    rig.world.drops.store(true, Ordering::SeqCst);
    assert_eq!(rig.share.set(true).unwrap_err().code, "shareNotConnected");
    assert!(!rig.is_on());
}

#[test]
fn stop_during_start_wins() {
    let rig = Rig::new();
    rig.world.slow.store(true, Ordering::SeqCst);
    let share = rig.share.clone();
    let start = std::thread::spawn(move || share.set(true));
    let limit = Instant::now() + Duration::from_secs(10);
    while rig.starts() == 0 {
        assert!(Instant::now() < limit);
        std::thread::sleep(Duration::from_millis(2));
    }
    // Can be read meanwhile.
    assert!(!rig.share.view().on);

    rig.share.stop();

    assert_eq!(start.join().unwrap(), Ok(()));
    assert!(!rig.is_on());
    assert_eq!(rig.share.view().error, None);
}

#[test]
fn new_code_changes_the_link_and_restarts() {
    let rig = Rig::on();
    let before = rig.share.view().link.unwrap();

    rig.share.new_code().unwrap();

    assert!(rig.is_on());
    assert_ne!(rig.share.view().link.unwrap(), before);
    let starts = lock(&rig.world.starts);
    assert_eq!(starts.len(), 2);
    assert_ne!(starts[0].key, starts[1].key);
    assert_eq!(rig.library.share_key().as_ref(), Some(&starts[1].key));
}

#[test]
fn new_code_does_not_turn_it_on() {
    let rig = Rig::new();
    rig.share.new_code().unwrap();
    assert_eq!((rig.is_on(), rig.starts()), (false, 0));
}

#[test]
fn code_survives_a_restart_but_sharing_does_not() {
    let rig = Rig::on();
    let link = rig.share.view().link;
    let dir = rig.dir.clone();
    drop(rig);

    let rig = Rig::at(dir);
    assert!(!rig.is_on());
    rig.share.tick();
    assert_eq!(rig.starts(), 0);
    rig.share.set(true).unwrap();
    assert_eq!(rig.share.view().link, link);
}

#[test]
fn list_data_has_no_code() {
    let rig = Rig::on();
    let key = rig.library.share_key().unwrap();
    let link = rig.share.view().link.unwrap();
    let data = serde_json::to_string(&rig.library.view()).unwrap();
    assert!(!data.contains(&key) && !data.contains(&link));
    // The event only says that something changed.
    let events = lock(&rig.events.0);
    assert!(!events.is_empty());
    assert!(events.iter().all(|e| *e == ("share", Value::Null)));
}

fn options(key: &str) -> ShareOptions {
    ShareOptions {
        address: Ipv4Addr::LOCALHOST,
        key: key.into(),
        upstream: Upstream::Proxy(1),
        api_port: free_port(&[]).unwrap(),
        api_secret: "made-up".into(),
    }
}

const KEY: &str = "bWFkZS11cC1jb2RlISE+/w==";

#[test]
fn errors_have_no_code() {
    let options = options(KEY);
    let exited = |last_log: String| EngineError::Exited {
        kind: EngineKind::SingBox,
        last_log,
    };
    let error = explain(
        exited(format!("decode config: bad password {KEY}")),
        &options,
    );
    assert_eq!(error.code, "engineExited");
    let detail = error.detail.unwrap();
    assert!(detail.contains("decode config") && !detail.contains(KEY));

    let taken = "FATAL start service: listen tcp 192.168.1.20:2091: bind: Only one usage";
    assert_eq!(
        explain(exited(taken.into()), &options),
        AppError::new("sharePort")
    );
}

#[test]
fn qr_reads_back_as_the_link() {
    let rig = Rig::on();
    let view = rig.share.view();
    let (link, rows) = (view.link.unwrap(), view.qr.unwrap());
    let side = rows.len() as u32;
    assert!(rows.iter().all(|row| row.len() == rows.len()));

    // Drawn as the card does: a margin of 4 modules.
    let picture = GrayImage::from_fn((side + 8) * 4, (side + 8) * 4, |x, y| {
        let cell = |at: u32| (at / 4).checked_sub(4).filter(|at| *at < side);
        let dark = matches!((cell(x), cell(y)), (Some(x), Some(y))
            if rows[y as usize].as_bytes()[x as usize] == b'1');
        Luma([if dark { 0 } else { 255 }])
    });
    let mut png = std::io::Cursor::new(Vec::new());
    picture.write_to(&mut png, ImageFormat::Png).unwrap();
    assert_eq!(decode_qr(png.get_ref()).unwrap(), link);

    let profile = parse_link(&link).unwrap();
    assert_eq!(profile.server, "192.168.1.20");
    assert_eq!(profile.port, SHARE_PORT);
    let Protocol::Shadowsocks { method, password } = profile.protocol else {
        panic!("{:?}", profile.protocol);
    };
    assert_eq!(method, "chacha20-ietf-poly1305");
    assert_eq!(Some(password), rig.library.share_key());
}

/// The real engine, on this machine only.
#[test]
fn the_engine_starts_says_when_the_port_is_taken_and_stops() {
    let folder = crate::desktop::source_engines();
    let run = || start_in(&folder, &options(KEY), &|| false);

    let taken = TcpListener::bind((Ipv4Addr::LOCALHOST, SHARE_PORT)).unwrap();
    match run() {
        Err(error) => assert_eq!(error, AppError::new("sharePort")),
        // The API port may answer just before the engine gives up.
        Ok(session) => panic!("started, ended: {}", session.ended()),
    }
    drop(taken);

    let session = run().unwrap();
    assert!(!session.ended());
    assert!(std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, SHARE_PORT)).is_ok());
    drop(session);
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, SHARE_PORT)).is_ok());
}
