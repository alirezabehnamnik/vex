//! One client at a time. Whatever ends the connection (client leaving, bad message, shutdown) also ends the engines and strict mode.

use std::collections::{BTreeMap, VecDeque};
use std::future::pending;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, Scope};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, sleep, timeout, timeout_at};
use vex_core::engine::redact;
use vex_core::model::Profile;
use vex_core::rules::Rules;
use vex_core::usage::{self, Entry, Split};
use vex_core::vpn::pipe::PipeServer;
use vex_core::vpn::protocol::MAX_USAGE;
use vex_core::vpn::protocol::{
    FrameError, Frames, MESSAGE_LIMIT, PROTOCOL, Reply, Request, VpnError, decode, encode, validate,
};

/// Runs what a checked request asks for.
pub trait Engines: Sync {
    fn start(
        &self,
        p: &Profile,
        r: &Rules,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn Tunnel>, VpnError>;
}

pub trait Tunnel: Send {
    fn exited(&self) -> Option<String>;
    fn logs(&mut self) -> Vec<String>;
    /// Bytes per second, up and down, if counted since the last call.
    fn traffic(&self) -> Option<(u64, u64)>;
    /// New bytes per program since the last call.
    fn usage(&self) -> Vec<Entry> {
        Vec::new()
    }
    fn stop(self: Box<Self>);
}

pub trait StrictMode {
    /// Blocks the internet outside the tunnel until the result is dropped.
    fn block(&self) -> Result<Box<dyn Send>, VpnError>;
}

const TICK: Duration = Duration::from_millis(250);
/// How long a client that is told off has to read why.
const GOODBYE: Duration = Duration::from_millis(500);
/// Unsent log lines kept. Older ones are dropped.
const MAX_LOGS: usize = 200;
/// Unsent answers a client may cause without reading any.
const MAX_ANSWERS: usize = 64;
/// Bytes of an engine's text that are sent.
const MAX_TEXT: usize = 4096;

/// Serves clients until none came for `idle`, or the pipe's `Stopper` is used.
pub fn serve(
    pipe: PipeServer,
    engines: &dyn Engines,
    strict: &dyn StrictMode,
    idle: Duration,
) -> io::Result<()> {
    let (runtime, mut pipe, mut stop) = pipe.into_parts();
    thread::scope(|scope| {
        runtime.block_on(async {
            let mut idle_until = Instant::now() + idle;
            loop {
                let connected = tokio::select! {
                    () = stopped(&mut stop) => return Ok(()),
                    connected = timeout_at(idle_until, pipe.connect()) => connected,
                };
                match connected {
                    Err(_) => return Ok(()),
                    // It was gone before we looked.
                    Ok(Err(e)) => {
                        if Instant::now() >= idle_until {
                            return Err(e);
                        }
                        let _ = pipe.disconnect();
                        sleep(Duration::from_millis(50)).await;
                    }
                    Ok(Ok(())) => {
                        let session = Session::new(scope, engines, strict);
                        client(&mut pipe, session, &mut stop).await;
                        // Fails only if it has left already.
                        let _ = pipe.disconnect();
                        idle_until = Instant::now() + idle;
                    }
                }
            }
        })
    })
}

async fn stopped(stop: &mut watch::Receiver<bool>) {
    if stop.wait_for(|stop| *stop).await.is_err() {
        // Nobody can ask any more.
        pending().await
    }
}

async fn client(
    pipe: &mut NamedPipeServer,
    mut session: Session<'_, '_>,
    stop: &mut watch::Receiver<bool>,
) {
    let (mut from, mut to) = tokio::io::split(pipe);
    let mut frames = Frames::default();
    let mut out = Outbox::default();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut greeted = false;
    let hello_until = Instant::now() + MESSAGE_LIMIT;

    // Why the client is sent away, if it did not just leave.
    let reason = loop {
        tokio::select! {
            () = stopped(stop) => break None,
            frame = frames.next(&mut from) => {
                let request = match frame {
                    Ok(body) => decode::<Request>(&body),
                    Err(FrameError::Closed) => break None,
                    Err(FrameError::Size) => Err(VpnError::BadRequest),
                    Err(FrameError::Timeout) => Err(VpnError::Timeout),
                };
                match request {
                    Err(e) => break Some(e),
                    Ok(Request::Hello { protocol }) if !greeted => {
                        out.push(&Reply::Hello {
                            protocol: PROTOCOL,
                            version: env!("CARGO_PKG_VERSION").into(),
                        });
                        if protocol != PROTOCOL {
                            break Some(VpnError::Version);
                        }
                        greeted = true;
                    }
                    Ok(Request::Start { id, .. }) if !greeted => {
                        out.push(&Reply::Failed { id, error: VpnError::BadRequest, blocked: false });
                        break Some(VpnError::BadRequest);
                    }
                    Ok(request @ Request::Start { .. }) => session.start(request, &mut out).await,
                    Ok(Request::Stop) if greeted => {
                        session.end().await;
                        out.push(&Reply::Stopped);
                    }
                    Ok(_) => break Some(VpnError::BadRequest),
                }
                if out.answers.len() > MAX_ANSWERS {
                    break None;
                }
            }
            sent = out.send(&mut to) => if sent.is_err() { break None },
            result = session.started() => session.on_started(result, &mut out),
            _ = tick.tick() => {
                if !greeted && Instant::now() >= hello_until {
                    break Some(VpnError::Timeout);
                }
                session.tick(&mut out);
            }
        }
    };

    // First of all: a client that does not read must not keep anything running.
    session.end().await;
    let Some(error) = reason else { return };
    out.push(&Reply::Ended {
        error,
        blocked: false,
    });
    // Letting go of the pipe throws away what was not read yet, so wait until
    // the client has left.
    let goodbye = async {
        while !out.is_empty() {
            out.send(&mut to).await?;
        }
        let mut ignored = [0; 1024];
        while from.read(&mut ignored).await? > 0 {}
        io::Result::Ok(())
    };
    let _ = timeout(GOODBYE, goodbye).await;
}

type Started = Result<Box<dyn Tunnel>, VpnError>;

enum State {
    Nothing,
    Starting {
        id: u32,
        cancel: Arc<AtomicBool>,
        result: oneshot::Receiver<Started>,
    },
    Running(Box<dyn Tunnel>),
}

struct Session<'scope, 'env> {
    scope: &'scope Scope<'scope, 'env>,
    engines: &'scope dyn Engines,
    strict: &'scope dyn StrictMode,
    state: State,
    /// Blocks the internet outside the tunnel while it is there.
    guard: Option<Box<dyn Send>>,
    /// A strict session has worked since the guard was first set, so only the
    /// user lifts the block.
    protected: bool,
    /// Whose details are kept out of the texts.
    profile: Option<Arc<Profile>>,
}

impl<'scope, 'env> Session<'scope, 'env> {
    fn new(
        scope: &'scope Scope<'scope, 'env>,
        engines: &'scope dyn Engines,
        strict: &'scope dyn StrictMode,
    ) -> Self {
        Self {
            scope,
            engines,
            strict,
            state: State::Nothing,
            guard: None,
            protected: false,
            profile: None,
        }
    }

    /// If that fails nothing runs. Stays blocked if a strict session was replacing one that had worked.
    async fn start(&mut self, request: Request, out: &mut Outbox) {
        let Request::Start { id, strict, .. } = request else {
            return;
        };
        self.protected &= strict;
        if let Err(error) = self.try_start(request).await {
            self.stop_engines().await;
            let blocked = self.failed();
            out.push(&Reply::Failed { id, error, blocked });
        }
    }

    /// Lifts the block after a failed start, unless it protected the user
    /// before. Says whether it is still there.
    fn failed(&mut self) -> bool {
        if !self.protected {
            self.guard = None;
        }
        self.guard.is_some()
    }

    async fn try_start(&mut self, request: Request) -> Result<(), VpnError> {
        let Request::Start {
            id,
            profile,
            rules,
            strict,
        } = validate(request)?
        else {
            return Err(VpnError::Internal);
        };
        // From one strict session to the next without a gap.
        let guard = strict.then(|| self.strict.block()).transpose()?;
        self.stop_engines().await;
        self.guard = guard;

        let profile = Arc::new(profile);
        self.profile = Some(Arc::clone(&profile));
        let cancel = Arc::new(AtomicBool::new(false));
        let (done, result) = oneshot::channel();
        let (engines, cancelled) = (self.engines, Arc::clone(&cancel));
        thread::Builder::new()
            .name("vex-start".into())
            .spawn_scoped(self.scope, move || {
                let started =
                    engines.start(&profile, &rules, &|| cancelled.load(Ordering::Relaxed));
                // If nobody waits any more, the engines stop here.
                let _ = done.send(started);
            })
            .map_err(|_| VpnError::Internal)?;
        self.state = State::Starting { id, cancel, result };
        Ok(())
    }

    /// The outcome of a start under way. Waits forever if there is none.
    async fn started(&mut self) -> Started {
        match &mut self.state {
            State::Starting { result, .. } => result.await.unwrap_or(Err(VpnError::Internal)),
            _ => pending().await,
        }
    }

    fn on_started(&mut self, result: Started, out: &mut Outbox) {
        let State::Starting { id, .. } = std::mem::replace(&mut self.state, State::Nothing) else {
            return;
        };
        match result {
            Ok(tunnel) => {
                self.state = State::Running(tunnel);
                self.protected = self.guard.is_some();
                out.push(&Reply::Started { id });
            }
            Err(error) => {
                let error = match error {
                    VpnError::Engine(text) => VpnError::Engine(self.clean(&text)),
                    VpnError::Refused(text) => VpnError::Refused(self.clean(&text)),
                    other => other,
                };
                let blocked = self.failed();
                out.push(&Reply::Failed { id, error, blocked });
            }
        }
    }

    fn tick(&mut self, out: &mut Outbox) {
        let State::Running(tunnel) = &mut self.state else {
            return;
        };
        let exited = tunnel.exited();
        let lines = tunnel.logs();
        if let Some((up, down)) = tunnel.traffic() {
            out.push(&Reply::Traffic { up, down });
        }
        usage::put(&mut out.usage, tunnel.usage());
        for line in lines {
            out.push(&Reply::Log(self.clean(&line)));
        }
        if let Some(message) = exited {
            if let State::Running(tunnel) = std::mem::replace(&mut self.state, State::Nothing) {
                tunnel.stop();
            }
            // Strict mode stays on until the user decides.
            out.push(&Reply::Ended {
                error: VpnError::Engine(self.clean(&message)),
                blocked: self.guard.is_some(),
            });
        }
    }

    /// An engine's text without the server's details, and not too long.
    fn clean(&self, text: &str) -> String {
        let Some(profile) = &self.profile else {
            return String::new();
        };
        let mut text = redact(text, profile);
        text.truncate(text.floor_char_boundary(MAX_TEXT));
        text
    }

    async fn stop_engines(&mut self) {
        match std::mem::replace(&mut self.state, State::Nothing) {
            State::Nothing => {}
            State::Running(tunnel) => tunnel.stop(),
            State::Starting { cancel, result, .. } => {
                cancel.store(true, Ordering::Relaxed);
                // It may have been ready already.
                if let Ok(Ok(tunnel)) = result.await {
                    tunnel.stop();
                }
            }
        }
    }

    /// Back to normal: no engines, then nothing blocked.
    async fn end(&mut self) {
        self.stop_engines().await;
        self.guard = None;
        self.protected = false;
        self.profile = None;
    }
}

/// What is still to be sent. A client that does not read cannot make it grow.
#[derive(Default)]
struct Outbox {
    answers: VecDeque<Vec<u8>>,
    logs: VecDeque<Vec<u8>>,
    /// Only the newest counts.
    traffic: Option<Vec<u8>>,
    /// Not sent yet, summed by program.
    usage: BTreeMap<String, Split>,
    current: Vec<u8>,
    sent: usize,
}

impl Outbox {
    fn push(&mut self, reply: &Reply) {
        // They belong to the connection that is over.
        if matches!(
            reply,
            Reply::Started { .. } | Reply::Failed { .. } | Reply::Stopped
        ) {
            self.usage.clear();
        }
        // Every text is far below the limit.
        let Ok(frame) = encode(reply) else { return };
        match reply {
            Reply::Log(_) => {
                if self.logs.len() == MAX_LOGS {
                    self.logs.pop_front();
                }
                self.logs.push_back(frame);
            }
            Reply::Traffic { .. } => self.traffic = Some(frame),
            _ => self.answers.push_back(frame),
        }
    }

    fn is_empty(&self) -> bool {
        self.sent == self.current.len()
            && self.answers.is_empty()
            && self.logs.is_empty()
            && self.traffic.is_none()
            && self.usage.is_empty()
    }

    /// Sends a part. Waits forever if there is nothing. May be dropped and
    /// called again.
    async fn send(&mut self, to: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        if self.sent == self.current.len() {
            let next = self.answers.pop_front();
            let next = next.or_else(|| self.traffic.take());
            let next = next.or_else(|| {
                let entries = usage::take(&mut self.usage, MAX_USAGE);
                (!entries.is_empty())
                    .then(|| encode(&Reply::Usage(entries)).ok())
                    .flatten()
            });
            let Some(next) = next.or_else(|| self.logs.pop_front()) else {
                return pending().await;
            };
            (self.current, self.sent) = (next, 0);
        }
        match to.write(&self.current[self.sent..]).await? {
            0 => Err(io::ErrorKind::WriteZero.into()),
            n => {
                self.sent += n;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests;
