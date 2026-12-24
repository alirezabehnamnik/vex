use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Mutex, MutexGuard};

use serde_json::json;
use uuid::Uuid;
use vex_core::links::parse_link;
use vex_core::vpn::client::{Client, ServerIdentity, connect};
use vex_core::vpn::pipe::{PipeSecurity, Stopper, current_user, listen};

use super::*;

/// Generous for a busy PC; a passing test does not wait it out.
const LONG: Duration = Duration::from_secs(20);
const IDLE: Duration = Duration::from_millis(400);

#[derive(Default, Clone, Copy, PartialEq)]
enum Start {
    #[default]
    Works,
    /// Only gives up when cancelled.
    Hangs,
    Fails,
    /// Is ready just when it is cancelled.
    WorksWhenCancelled,
}

/// What happened, in order, and what is going to.
#[derive(Default)]
struct World {
    events: Mutex<Vec<&'static str>>,
    start: Mutex<Start>,
    no_strict: Mutex<bool>,
    exit: Mutex<Option<String>>,
    lines: Mutex<Vec<String>>,
    /// A log flood: this many lines on every look.
    flood: bool,
}

fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap()
}

impl World {
    fn add(&self, event: &'static str) {
        lock(&self.events).push(event);
    }

    fn events(&self) -> Vec<&'static str> {
        lock(&self.events).clone()
    }

    fn wait_for(&self, event: &str) {
        let end = std::time::Instant::now() + LONG;
        while !self.events().contains(&event) {
            assert!(std::time::Instant::now() < end, "no {event}");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

struct Fake(Arc<World>);

impl Engines for Fake {
    fn start(
        &self,
        _: &Profile,
        _: &Rules,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn Tunnel>, VpnError> {
        self.0.add("start");
        let how = *lock(&self.0.start);
        if matches!(how, Start::Hangs | Start::WorksWhenCancelled) {
            while !cancelled() {
                thread::sleep(Duration::from_millis(5));
            }
            self.0.add("cancelled");
        }
        match how {
            Start::Works | Start::WorksWhenCancelled => {
                Ok(Box::new(FakeTunnel(Arc::clone(&self.0))))
            }
            Start::Hangs => Err(VpnError::Timeout),
            Start::Fails => Err(VpnError::Engine("no way to secret.example.com".into())),
        }
    }
}

struct FakeTunnel(Arc<World>);

impl Tunnel for FakeTunnel {
    fn exited(&self) -> Option<String> {
        lock(&self.0.exit).take()
    }

    fn logs(&mut self) -> Vec<String> {
        if self.0.flood {
            return vec!["x".repeat(MAX_TEXT); 1000];
        }
        std::mem::take(&mut lock(&self.0.lines))
    }

    fn traffic(&self) -> Option<(u64, u64)> {
        Some((1, 2))
    }

    fn stop(self: Box<Self>) {
        self.0.add("stop");
    }
}

impl StrictMode for Fake {
    fn block(&self) -> Result<Box<dyn Send>, VpnError> {
        if *lock(&self.0.no_strict) {
            return Err(VpnError::Strict);
        }
        struct Guard(Arc<World>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.add("unblock");
            }
        }
        self.0.add("block");
        Ok(Box::new(Guard(Arc::clone(&self.0))))
    }
}

struct ThisProcess;

impl ServerIdentity for ThisProcess {
    fn service_pid(&self) -> Option<u32> {
        Some(std::process::id())
    }
}

/// Runs the service with fakes until it ends by itself, and gives what happened.
fn run(world: World, talk: impl FnOnce(Client, &Arc<World>, &Stopper)) -> Vec<&'static str> {
    let world = Arc::new(world);
    let name = format!(r"\\.\pipe\vex-test-{}", Uuid::new_v4());
    let security = PipeSecurity {
        owner_sid: current_user().unwrap(),
    };
    let pipe = listen(&name, &security).unwrap();
    let stopper = pipe.stopper();
    let fake = Fake(Arc::clone(&world));
    let service = thread::spawn(move || serve(pipe, &fake, &fake, IDLE));
    talk(connect(&name, &ThisProcess).unwrap(), &world, &stopper);
    service.join().unwrap().unwrap();
    world.events()
}

/// The next reply that is not about traffic.
fn next(client: &Client) -> Reply {
    loop {
        match client.receive(LONG).unwrap() {
            Reply::Traffic { .. } => {}
            reply => return reply,
        }
    }
}

fn left(client: &Client) -> bool {
    loop {
        match client.receive(LONG) {
            Ok(_) => {}
            Err(e) => return e == RecvTimeoutError::Disconnected,
        }
    }
}

fn hello(client: &Client) {
    client.send(&Request::Hello { protocol: PROTOCOL }).unwrap();
    let Reply::Hello { protocol, version } = next(client) else {
        panic!("no hello");
    };
    assert_eq!(protocol, PROTOCOL);
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
}

fn request(id: u32, strict: bool) -> Request {
    let link = "trojan://secret-password@secret.example.com:443?sni=secret.example.org";
    Request::Start {
        id,
        profile: parse_link(link).unwrap(),
        rules: Rules::default(),
        strict,
    }
}

fn start(client: &Client, id: u32, strict: bool) {
    client.send(&request(id, strict)).unwrap();
    assert_eq!(next(client), Reply::Started { id });
}

fn failed(id: u32, error: VpnError, blocked: bool) -> Reply {
    Reply::Failed { id, error, blocked }
}

fn starts(start: Start) -> World {
    World {
        start: Mutex::new(start),
        ..Default::default()
    }
}

#[test]
fn client_gone_stops_engines_and_unblocks() {
    let events = run(World::default(), |client, _, _| {
        hello(&client);
        start(&client, 1, true);
    });
    assert_eq!(events, ["block", "start", "stop", "unblock"]);
}

#[test]
fn stop_is_answered_and_the_next_start_works() {
    let events = run(World::default(), |client, _, _| {
        hello(&client);
        start(&client, 1, false);
        client.send(&Request::Stop).unwrap();
        assert_eq!(next(&client), Reply::Stopped);
        start(&client, 2, false);
    });
    assert_eq!(events, ["start", "stop", "start", "stop"]);
}

#[test]
fn client_gone_while_starting_cancels() {
    for (how, expected) in [
        (Start::Hangs, vec!["block", "start", "cancelled", "unblock"]),
        (
            Start::WorksWhenCancelled,
            vec!["block", "start", "cancelled", "stop", "unblock"],
        ),
    ] {
        let events = run(starts(how), |client, world, _| {
            hello(&client);
            client.send(&request(1, true)).unwrap();
            world.wait_for("start");
        });
        assert_eq!(events, expected);
    }
}

#[test]
fn stop_while_starting_cancels() {
    let events = run(starts(Start::Hangs), |client, world, _| {
        hello(&client);
        client.send(&request(1, false)).unwrap();
        world.wait_for("start");
        client.send(&Request::Stop).unwrap();
        // Nothing about the start that was called off.
        assert_eq!(next(&client), Reply::Stopped);
    });
    assert_eq!(events, ["start", "cancelled"]);
}

#[test]
fn second_start_stops_the_first() {
    let events = run(World::default(), |client, _, _| {
        hello(&client);
        start(&client, 1, true);
        start(&client, 2, true);
        start(&client, 3, false);
    });
    // Never unblocked between two strict sessions.
    let expected = [
        "block", "start", "block", "stop", "unblock", "start", "stop", "unblock", "start", "stop",
    ];
    assert_eq!(events, expected);

    let events = run(starts(Start::Hangs), |client, world, _| {
        hello(&client);
        client.send(&request(1, false)).unwrap();
        world.wait_for("start");
        *lock(&world.start) = Start::Works;
        start(&client, 2, false);
    });
    assert_eq!(events, ["start", "cancelled", "start", "stop"]);
}

#[test]
fn start_before_hello_is_refused() {
    let events = run(World::default(), |client, _, _| {
        client.send(&request(5, true)).unwrap();
        assert_eq!(next(&client), failed(5, VpnError::BadRequest, false));
        assert!(left(&client));
    });
    assert!(events.is_empty());
}

#[test]
fn wrong_protocol_is_refused() {
    let events = run(World::default(), |client, _, _| {
        client.send(&Request::Hello { protocol: 99 }).unwrap();
        // Told our version, so that the app can offer the update.
        assert!(matches!(
            next(&client),
            Reply::Hello {
                protocol: PROTOCOL,
                ..
            }
        ));
        let error = VpnError::Version;
        let blocked = false;
        assert_eq!(next(&client), Reply::Ended { error, blocked });
        let _ = client.send(&request(1, false));
        assert!(left(&client));
    });
    assert!(events.is_empty());
}

#[test]
fn a_bad_request_starts_nothing_and_ends_what_runs() {
    let events = run(World::default(), |client, world, _| {
        hello(&client);
        start(&client, 1, true);
        let Request::Start { mut profile, .. } = request(2, true) else {
            unreachable!()
        };
        profile.protocol = vex_core::model::Protocol::Custom {
            engine: vex_core::model::EngineKind::SingBox,
            json: json!({}),
        };
        let custom = Request::Start {
            id: 2,
            profile,
            rules: Rules::default(),
            strict: true,
        };
        client.send(&custom).unwrap();
        let reply = next(&client);
        assert!(
            matches!(
                reply,
                Reply::Failed {
                    id: 2,
                    error: VpnError::Refused(_),
                    blocked: true,
                }
            ),
            "{reply:?}"
        );
        // The block that was there stays.
        assert_eq!(world.events(), ["block", "start", "stop"]);
    });
    assert_eq!(events, ["block", "start", "stop", "unblock"]);

    let events = run(World::default(), |client, _, _| {
        hello(&client);
        start(&client, 1, true);
        // A second hello makes no sense.
        client.send(&Request::Hello { protocol: PROTOCOL }).unwrap();
        let error = VpnError::BadRequest;
        let blocked = false;
        assert_eq!(next(&client), Reply::Ended { error, blocked });
        assert!(left(&client));
    });
    assert_eq!(events, ["block", "start", "stop", "unblock"]);
}

#[test]
fn engine_exit_ends_session() {
    let events = run(World::default(), |client, world, _| {
        hello(&client);
        start(&client, 1, false);
        *lock(&world.exit) = Some("sing-box exited: gone".into());
        let error = VpnError::Engine("sing-box exited: gone".into());
        let blocked = false;
        assert_eq!(next(&client), Reply::Ended { error, blocked });
        world.wait_for("stop");
        // The connection is still good.
        start(&client, 2, false);
    });
    assert_eq!(events, ["start", "stop", "start", "stop"]);
}

#[test]
fn engine_exit_with_strict_stays_blocked_until_stop() {
    let events = run(World::default(), |client, world, _| {
        hello(&client);
        start(&client, 1, true);
        *lock(&world.exit) = Some("gone".into());
        let error = VpnError::Engine("gone".into());
        let blocked = true;
        assert_eq!(next(&client), Reply::Ended { error, blocked });
        thread::sleep(TICK * 2);
        assert_eq!(world.events(), ["block", "start", "stop"]);
        client.send(&Request::Stop).unwrap();
        assert_eq!(next(&client), Reply::Stopped);
        assert_eq!(world.events(), ["block", "start", "stop", "unblock"]);
    });
    assert_eq!(events.len(), 4);
}

#[test]
fn strict_is_set_before_engines_start() {
    let events = run(World::default(), |client, _, _| {
        hello(&client);
        start(&client, 1, true);
    });
    assert_eq!(events[..2], ["block", "start"]);
}

#[test]
fn strict_failure_starts_nothing() {
    let world = World {
        no_strict: Mutex::new(true),
        ..Default::default()
    };
    let events = run(world, |client, _, _| {
        hello(&client);
        client.send(&request(1, true)).unwrap();
        assert_eq!(next(&client), failed(1, VpnError::Strict, false));
    });
    assert!(events.is_empty());
}

#[test]
fn failed_first_start_unblocks() {
    let error = VpnError::Engine("no way to [hidden]".into());
    let events = run(starts(Start::Fails), |client, world, _| {
        hello(&client);
        client.send(&request(1, true)).unwrap();
        assert_eq!(next(&client), failed(1, error.clone(), false));
        assert_eq!(world.events(), ["block", "start", "unblock"]);
    });
    assert_eq!(events.len(), 3);

    // Nor does one that replaces a first start which never worked stay blocked.
    let events = run(starts(Start::Hangs), |client, world, _| {
        hello(&client);
        client.send(&request(1, true)).unwrap();
        world.wait_for("start");
        *lock(&world.start) = Start::Fails;
        client.send(&request(2, true)).unwrap();
        assert_eq!(next(&client), failed(2, error.clone(), false));
    });
    assert_eq!(events.last(), Some(&"unblock"));
}

#[test]
fn failed_strict_switch_stays_blocked_until_stop() {
    let error = VpnError::Engine("no way to [hidden]".into());
    let events = run(World::default(), |client, world, _| {
        hello(&client);
        start(&client, 1, true);
        *lock(&world.start) = Start::Fails;
        // Also when tried again while blocked. Each new block is there before
        // the one it replaces goes.
        for id in [2, 3] {
            client.send(&request(id, true)).unwrap();
            assert_eq!(next(&client), failed(id, error.clone(), true));
        }
        let held = [
            "block", "start", "block", "stop", "unblock", "start", "block", "unblock", "start",
        ];
        assert_eq!(world.events(), held);
        *lock(&world.start) = Start::Works;
        start(&client, 4, true);
        client.send(&Request::Stop).unwrap();
        assert_eq!(next(&client), Reply::Stopped);
        assert_eq!(world.events().last(), Some(&"unblock"));
        *lock(&world.start) = Start::Fails;
        client.send(&request(5, true)).unwrap();
        assert_eq!(next(&client), failed(5, error.clone(), false));
    });
    let count = |what| events.iter().filter(|e| **e == what).count();
    assert_eq!(count("block"), count("unblock"));
}

#[test]
fn reconnect_after_an_engine_exit_that_fails_stays_blocked() {
    run(World::default(), |client, world, _| {
        hello(&client);
        start(&client, 1, true);
        *lock(&world.exit) = Some("gone".into());
        assert!(matches!(next(&client), Reply::Ended { blocked: true, .. }));
        *lock(&world.start) = Start::Fails;
        client.send(&request(2, true)).unwrap();
        assert!(matches!(next(&client), Reply::Failed { blocked: true, .. }));
    });
}

#[test]
fn a_block_that_cannot_be_renewed_is_kept() {
    let events = run(World::default(), |client, world, _| {
        hello(&client);
        start(&client, 1, true);
        *lock(&world.no_strict) = true;
        client.send(&request(2, true)).unwrap();
        assert_eq!(next(&client), failed(2, VpnError::Strict, true));
        assert_eq!(world.events(), ["block", "start", "stop"]);
    });
    assert_eq!(events, ["block", "start", "stop", "unblock"]);
}

#[test]
fn failed_switch_without_strict_unblocks() {
    let events = run(World::default(), |client, world, _| {
        hello(&client);
        start(&client, 1, true);
        *lock(&world.start) = Start::Fails;
        client.send(&request(2, false)).unwrap();
        assert!(matches!(
            next(&client),
            Reply::Failed { blocked: false, .. }
        ));
        assert_eq!(world.events().last(), Some(&"start"));
    });
    assert_eq!(events, ["block", "start", "stop", "unblock", "start"]);
}

#[test]
fn idle_service_exits() {
    let security = PipeSecurity {
        owner_sid: current_user().unwrap(),
    };
    let name = format!(r"\\.\pipe\vex-test-{}", Uuid::new_v4());
    let pipe = listen(&name, &security).unwrap();
    let begun = Instant::now();
    let fake = Fake(Arc::default());
    serve(pipe, &fake, &fake, IDLE).unwrap();
    assert!(begun.elapsed() >= IDLE);
    run(World::default(), |client, _, _| {
        hello(&client);
        thread::sleep(IDLE * 2);
        start(&client, 1, false);
    });
}

#[test]
fn windows_shutdown_stops_engines() {
    let events = run(World::default(), |client, _, stopper| {
        hello(&client);
        start(&client, 1, true);
        stopper.stop();
        assert!(left(&client));
    });
    assert_eq!(events, ["block", "start", "stop", "unblock"]);
    let events = run(starts(Start::Hangs), |client, world, stopper| {
        hello(&client);
        client.send(&request(1, false)).unwrap();
        world.wait_for("start");
        stopper.stop();
        assert!(left(&client));
    });
    assert_eq!(events, ["start", "cancelled"]);
}

#[test]
fn logs_are_redacted() {
    run(World::default(), |client, world, _| {
        hello(&client);
        start(&client, 1, false);
        *lock(&world.lines) = vec![
            "dial secret.example.com with secret-password".into(),
            "y".repeat(3 * MAX_TEXT),
        ];
        let line = "dial [hidden] with [hidden]";
        assert_eq!(next(&client), Reply::Log(line.into()));
        assert_eq!(next(&client), Reply::Log("y".repeat(MAX_TEXT)));
    });
}

#[test]
fn secrets_never_in_replies() {
    let mut seen = Vec::new();
    run(starts(Start::Fails), |client, world, _| {
        hello(&client);
        client.send(&request(1, false)).unwrap();
        seen.push(next(&client));
        *lock(&world.start) = Start::Works;
        start(&client, 2, false);
        *lock(&world.lines) = vec!["to secret.example.org: secret-password".into()];
        seen.push(next(&client));
        *lock(&world.exit) = Some("secret.example.com refused secret-password".into());
        seen.push(next(&client));
        client.send(&request(3, false)).unwrap();
        seen.push(next(&client));
    });
    assert_eq!(seen.len(), 4);
    for reply in seen {
        let text = serde_json::to_string(&reply).unwrap();
        assert!(!text.contains("secret"), "{text}");
    }
}

#[test]
fn slow_client_does_not_block_engine_stop() {
    let world = World {
        flood: true,
        ..Default::default()
    };
    let events = run(world, |client, world, stopper| {
        hello(&client);
        client.send(&request(1, true)).unwrap();
        world.wait_for("start");
        thread::sleep(TICK * 3);
        stopper.stop();
        world.wait_for("unblock");
        drop(client);
    });
    assert_eq!(events, ["block", "start", "stop", "unblock"]);

    // Nor does what was not read yet grow.
    let mut out = Outbox::default();
    for i in 0..10_000 {
        out.push(&Reply::Log(i.to_string()));
        out.push(&Reply::Traffic { up: i, down: 0 });
    }
    assert_eq!(out.logs.len(), MAX_LOGS);
    assert!(out.logs.back().unwrap().ends_with(b"{\"Log\":\"9999\"}"));
}

/// It asks and asks, and reads none of the answers.
#[test]
fn a_client_that_never_reads_is_dropped() {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;

    let world = Arc::new(World::default());
    let name = format!(r"\\.\pipe\vex-test-{}", Uuid::new_v4());
    let security = PipeSecurity {
        owner_sid: current_user().unwrap(),
    };
    let pipe = listen(&name, &security).unwrap();
    let fake = Fake(Arc::clone(&world));
    let service = thread::spawn(move || serve(pipe, &fake, &fake, IDLE));
    let mut raw = std::fs::OpenOptions::new()
        .access_mode(0x0012_0183)
        .open(&name)
        .unwrap();
    raw.write_all(&encode(&Request::Hello { protocol: PROTOCOL }).unwrap())
        .unwrap();
    raw.write_all(&encode(&request(1, false)).unwrap()).unwrap();
    let stop = encode(&Request::Stop).unwrap();
    // Far more answers than the pipe has room for.
    let end = std::time::Instant::now() + LONG;
    while raw.write_all(&stop).is_ok() {
        assert!(std::time::Instant::now() < end);
    }
    service.join().unwrap().unwrap();
    let events = world.events();
    assert_eq!(events.last(), Some(&"stop"), "{events:?}");
}
