//! The messages: JSON behind a four byte length, checked before use.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::Instant;

use crate::config::{RunOptions, TunOptions, build};
use crate::model::{Profile, Protocol, Transport};
use crate::rules::{Rules, normalize, normalize_apps};
use crate::usage::Entry;

/// Raised with every change to the messages, so that an older service asks for
/// an update.
pub const PROTOCOL: u32 = 4;
pub const MAX_MESSAGE: usize = 256 * 1024;
pub const MAX_RULES: usize = 500;
/// Two more than the user can list: Vex may add itself and its share engine.
pub const MAX_APPS: usize = 102;
/// The most programs in one usage message. With the longest paths it still
/// fits in one.
pub const MAX_USAGE: usize = 50;
/// How long the rest of a message may take once its first byte is there.
pub const MESSAGE_LIMIT: Duration = Duration::from_secs(10);

/// No field is a path to open, a config, a command, a local port or a URL to fetch.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::large_enum_variant)] // One is alive at a time.
pub enum Request {
    /// Always first.
    Hello {
        protocol: u32,
    },
    /// Ends whatever runs, then starts. `id` comes back in the answer.
    Start {
        id: u32,
        profile: Profile,
        rules: Rules,
        strict: bool,
    },
    Stop,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello { protocol } => write!(f, "Hello({protocol})"),
            Self::Start { id, .. } => write!(f, "Start({id})"),
            Self::Stop => f.write_str("Stop"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    /// Sent even if the app speaks another protocol, so that it can tell.
    Hello {
        protocol: u32,
        version: String,
    },
    Started {
        id: u32,
    },
    /// Nothing runs now. `blocked` is as in `Ended`: a strict session that worked
    /// before this start left its block in place.
    Failed {
        id: u32,
        error: VpnError,
        blocked: bool,
    },
    Stopped,
    /// An engine quit, or the service ends the connection. `blocked`: strict
    /// mode still holds, until `Stop` or the next `Start`.
    Ended {
        error: VpnError,
        blocked: bool,
    },
    Log(String),
    /// Bytes per second.
    Traffic {
        up: u64,
        down: u64,
    },
    /// At most `MAX_USAGE` entries.
    Usage(Vec<Entry>),
}

/// The texts never name the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VpnError {
    /// The other side speaks another protocol.
    Version,
    BadRequest,
    /// The profile or a rule cannot be used, and why.
    Refused(String),
    /// What the engine last said, redacted.
    Engine(String),
    Timeout,
    /// The strict mode block could not be set.
    Strict,
    Internal,
}

/// The message with its length in front.
pub fn encode(message: &impl Serialize) -> Result<Vec<u8>, VpnError> {
    let body = serde_json::to_vec(message).map_err(|_| VpnError::Internal)?;
    if body.len() > MAX_MESSAGE {
        return Err(VpnError::BadRequest);
    }
    let mut frame = (body.len() as u32).to_le_bytes().to_vec();
    frame.extend(body);
    Ok(frame)
}

/// A message without its length. A name it should not have, at any depth, makes
/// it unusable.
pub fn decode<T: Serialize + DeserializeOwned>(body: &[u8]) -> Result<T, VpnError> {
    let bad = |_| VpnError::BadRequest;
    let sent: Value = serde_json::from_slice(body).map_err(bad)?;
    let message = T::deserialize(&sent).map_err(bad)?;
    // The stored types skip names they do not know, so look for what is gone.
    let kept = serde_json::to_value(&message).map_err(bad)?;
    if !is_kept(&sent, &kept) {
        return Err(VpnError::BadRequest);
    }
    Ok(message)
}

fn is_kept(sent: &Value, kept: &Value) -> bool {
    match (sent, kept) {
        (Value::Object(sent), Value::Object(kept)) => sent
            .iter()
            .all(|(key, value)| kept.get(key).is_some_and(|k| is_kept(value, k))),
        (Value::Array(sent), Value::Array(kept)) => {
            sent.len() == kept.len() && sent.iter().zip(kept).all(|(s, k)| is_kept(s, k))
        }
        (Value::Object(_) | Value::Array(_), _) | (_, Value::Object(_) | Value::Array(_)) => false,
        _ => true,
    }
}

fn refused(what: impl fmt::Display) -> VpnError {
    VpnError::Refused(what.to_string())
}

/// Rules come back normalized.
pub fn validate(r: Request) -> Result<Request, VpnError> {
    let Request::Start {
        id,
        profile,
        mut rules,
        strict,
    } = r
    else {
        return Ok(r);
    };
    if matches!(profile.protocol, Protocol::Custom { .. }) {
        return Err(refused("custom profiles in Whole PC mode"));
    }
    if rules.custom.len() > MAX_RULES {
        return Err(refused("too many rules"));
    }
    for rule in &mut rules.custom {
        rule.target = normalize(rule.target.clone()).map_err(refused)?;
    }
    if rules.apps.len() > MAX_APPS {
        return Err(refused("too many apps"));
    }
    rules.apps = normalize_apps(rules.apps).map_err(refused)?;
    if let Transport::Xhttp {
        extra: Some(extra), ..
    } = &profile.transport
        && !known(extra, Part::Xhttp)
    {
        return Err(refused("XHTTP extra"));
    }
    // Reuse the config checks with dummy options, so bad requests are refused before anything starts or is blocked.
    let options = RunOptions {
        xray_port: 1,
        api_port: 2,
        api_secret: "check".into(),
        rules: rules.clone(),
        engine_dir: PathBuf::from("C:\\check"),
        tun: Some(TunOptions {
            egress_port: 3,
            egress_user: "check".into(),
            egress_pass: "check".into(),
        }),
        ..Default::default()
    };
    build(&profile, &options).map_err(refused)?;
    Ok(Request::Start {
        id,
        profile,
        rules,
        strict,
    })
}

/// The objects inside XHTTP `extra` that are not free text.
#[derive(Clone, Copy)]
enum Part {
    Xhttp,
    Xmux,
    Download,
    Tls,
    Reality,
}

impl Part {
    /// Settings known harmless in Xray 26.12.22. Deliberately missing: `sockopt`, `finalmask`, ECH (it fetches from an address) and anything naming a file.
    fn plain(self) -> &'static str {
        match self {
            Self::Xhttp => {
                "host path mode xPaddingBytes xPaddingObfsMode xPaddingKey xPaddingHeader \
                 xPaddingPlacement xPaddingMethod uplinkHTTPMethod sessionIDPlacement \
                 sessionIDKey sessionIDTable sessionIDLength seqPlacement seqKey \
                 uplinkDataPlacement uplinkDataKey uplinkChunkSize noGRPCHeader noSSEHeader \
                 scMaxEachPostBytes scMinPostsIntervalMs scMaxBufferedPosts \
                 scStreamUpServerSecs serverMaxHeaderBytes"
            }
            Self::Xmux => {
                "maxConcurrency maxConnections cMaxReuseTimes hMaxRequestTimes \
                 hMaxReusableSecs hKeepAlivePeriod"
            }
            Self::Download => "address port network security",
            // The config refuses `allowInsecure` unless it is false.
            Self::Tls => {
                "serverName alpn fingerprint allowInsecure pinnedPeerCertSha256 \
                 verifyPeerCertByName minVersion maxVersion cipherSuites curvePreferences \
                 enableSessionResumption disableSystemRoot"
            }
            Self::Reality => {
                "show serverName fingerprint publicKey password shortId spiderX mldsa65Verify"
            }
        }
    }
}

fn known(value: &Value, part: Part) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    map.iter().all(|(key, value)| {
        // Xray reads names without case.
        let mut plain = part.plain().split(' ');
        if plain.any(|name| name.eq_ignore_ascii_case(key)) {
            return is_plain(value);
        }
        match (part, key.to_ascii_lowercase().as_str()) {
            (Part::Xhttp, "headers") => value
                .as_object()
                .is_some_and(|h| h.values().all(Value::is_string)),
            (Part::Xhttp, "xmux") => known(value, Part::Xmux),
            (Part::Xhttp, "extra") => known(value, Part::Xhttp),
            (Part::Xhttp, "downloadsettings") => known(value, Part::Download),
            (Part::Download, "xhttpsettings" | "splithttpsettings") => known(value, Part::Xhttp),
            (Part::Download, "tlssettings") => known(value, Part::Tls),
            (Part::Download, "realitysettings") => known(value, Part::Reality),
            _ => false,
        }
    })
}

fn is_plain(value: &Value) -> bool {
    match value {
        Value::Object(_) => false,
        Value::Array(items) => items.iter().all(|v| !v.is_array() && !v.is_object()),
        _ => true,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The other side left.
    Closed,
    /// Longer than allowed, or empty.
    Size,
    /// Started but not finished in time.
    Timeout,
}

const HEADER: usize = 4;

/// Collects messages from a stream.
#[derive(Default)]
pub struct Frames {
    buffer: Vec<u8>,
    /// When the first byte of the message came.
    since: Option<Instant>,
}

impl Frames {
    /// The next message without its length. May be dropped and called again:
    /// nothing that has arrived is lost.
    pub async fn next(
        &mut self,
        from: &mut (impl AsyncRead + Unpin),
    ) -> Result<Vec<u8>, FrameError> {
        let mut chunk = [0; 8192];
        loop {
            let mut size = HEADER;
            if let Some(&header) = self.buffer.first_chunk::<HEADER>() {
                let length = u32::from_le_bytes(header) as usize;
                if !(1..=MAX_MESSAGE).contains(&length) {
                    return Err(FrameError::Size);
                }
                size += length;
            }
            if size > HEADER && self.buffer.len() == size {
                self.since = None;
                return Ok(std::mem::take(&mut self.buffer).split_off(HEADER));
            }
            // Never more than this message, and only what has arrived takes
            // memory.
            let want = (size - self.buffer.len()).min(chunk.len());
            let read = from.read(&mut chunk[..want]);
            let read = match self.since {
                Some(since) => tokio::time::timeout_at(since + MESSAGE_LIMIT, read)
                    .await
                    .map_err(|_| FrameError::Timeout)?,
                None => read.await,
            };
            let n = read.map_err(|_| FrameError::Closed)?;
            if n == 0 {
                return Err(FrameError::Closed);
            }
            self.since.get_or_insert_with(Instant::now);
            self.buffer.extend_from_slice(&chunk[..n]);
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tokio::io::AsyncWriteExt;
    use uuid::Uuid;

    use super::*;
    use crate::links::parse_link;
    use crate::model::EngineKind;
    use crate::rules::{Action, App, AppMode, Match, Rule};

    const XHTTP: &str = "vless://11111111-1111-1111-1111-111111111111@secret.example.com:443?type=xhttp&security=tls&sni=secret.example.com&path=%2Fx";

    fn start(profile: Profile) -> Request {
        Request::Start {
            id: 7,
            profile,
            rules: Rules::default(),
            strict: false,
        }
    }

    fn xhttp(extra: Value) -> Request {
        let mut profile = parse_link(XHTTP).unwrap();
        if let Transport::Xhttp { extra: e, .. } = &mut profile.transport {
            *e = Some(extra);
        }
        // `parse_link` picks a new id each time.
        profile.id = Uuid::nil();
        start(profile)
    }

    fn with_rules(custom: Vec<Rule>) -> Request {
        Request::Start {
            id: 7,
            profile: parse_link(XHTTP).unwrap(),
            rules: Rules {
                custom,
                ..Default::default()
            },
            strict: true,
        }
    }

    fn rule(target: Match) -> Rule {
        Rule {
            id: Uuid::new_v4(),
            target,
            action: Action::Direct,
            enabled: true,
        }
    }

    fn refused(r: Request) -> bool {
        matches!(validate(r), Err(VpnError::Refused(_)))
    }

    /// As it arrives: through JSON.
    fn read(value: &Value) -> Result<Request, VpnError> {
        decode(&serde_json::to_vec(value).unwrap())
    }

    /// Time stands still unless everything waits.
    fn block_on<T>(f: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn messages_round_trip() {
        block_on(async {
            let (mut a, mut b) = tokio::io::duplex(100);
            let sent = [
                Request::Hello { protocol: 1 },
                xhttp(json!({})),
                Request::Stop,
            ];
            let write = async {
                for r in &sent {
                    a.write_all(&encode(r).unwrap()).await.unwrap();
                }
            };
            let read = async {
                let mut frames = Frames::default();
                for r in &sent {
                    let body = frames.next(&mut b).await.unwrap();
                    assert!(validate(decode(&body).unwrap()).unwrap() == *r);
                }
            };
            tokio::join!(write, read);
            drop(a);
            assert_eq!(
                Frames::default().next(&mut b).await,
                Err(FrameError::Closed)
            );
        });
    }

    #[test]
    fn a_dropped_wait_loses_nothing() {
        block_on(async {
            let (mut a, mut b) = tokio::io::duplex(1000);
            let mut frames = Frames::default();
            let frame = encode(&Request::Stop).unwrap();
            for byte in &frame[..frame.len() - 1] {
                a.write_all(&[*byte]).await.unwrap();
                let wait = tokio::time::timeout(Duration::from_millis(1), frames.next(&mut b));
                assert!(wait.await.is_err());
            }
            a.write_all(&frame[frame.len() - 1..]).await.unwrap();
            let body = frames.next(&mut b).await.unwrap();
            assert!(decode::<Request>(&body).unwrap() == Request::Stop);
        });
    }

    #[test]
    fn a_full_usage_message_fits() {
        // Backslashes are written twice, the worst a path can do.
        let entry = Entry {
            path: "\\".repeat(crate::usage::MAX_PATH),
            bytes: Default::default(),
        };
        let reply = Reply::Usage(vec![entry; MAX_USAGE]);
        let frame = encode(&reply).unwrap();
        assert_eq!(decode::<Reply>(&frame[HEADER..]), Ok(reply));
    }

    #[test]
    fn oversized_length_is_refused_before_allocating() {
        block_on(async {
            for length in [0, MAX_MESSAGE as u32 + 1, u32::MAX] {
                let (mut a, mut b) = tokio::io::duplex(100);
                a.write_all(&length.to_le_bytes()).await.unwrap();
                let mut frames = Frames::default();
                let wait = tokio::time::timeout(Duration::from_secs(1), frames.next(&mut b));
                assert_eq!(wait.await, Ok(Err(FrameError::Size)), "{length}");
                assert!(frames.buffer.capacity() < 100);
            }
            // An allowed length is not taken on trust either.
            let (mut a, mut b) = tokio::io::duplex(100);
            a.write_all(&(MAX_MESSAGE as u32).to_le_bytes())
                .await
                .unwrap();
            let mut frames = Frames::default();
            let wait = tokio::time::timeout(Duration::from_secs(1), frames.next(&mut b));
            assert!(wait.await.is_err());
            assert!(frames.buffer.capacity() < 100);
        });
        let long = Reply::Log("x".repeat(MAX_MESSAGE));
        assert_eq!(encode(&long), Err(VpnError::BadRequest));
    }

    #[test]
    fn truncated_message_times_out() {
        block_on(async {
            let (mut a, mut b) = tokio::io::duplex(100);
            let mut frames = Frames::default();
            // Waiting for a message to begin has no limit.
            let idle = tokio::time::timeout(Duration::from_secs(3600), frames.next(&mut b));
            assert!(idle.await.is_err());

            let begun = Instant::now();
            a.write_all(&encode(&Request::Stop).unwrap()[..6])
                .await
                .unwrap();
            // Calling again does not start the clock again.
            let first = tokio::time::timeout(Duration::from_secs(6), frames.next(&mut b));
            assert!(first.await.is_err());
            let second = tokio::time::timeout(Duration::from_secs(60), frames.next(&mut b));
            assert_eq!(second.await, Ok(Err(FrameError::Timeout)));
            assert!(begun.elapsed() < MESSAGE_LIMIT + Duration::from_secs(1));
        });
    }

    #[test]
    fn unknown_field_is_refused() {
        assert_eq!(
            read(&json!({"Hello": {"protocol": 1, "config": "x"}})),
            Err(VpnError::BadRequest)
        );
        let good = serde_json::to_value(xhttp(json!({"noSSEHeader": true}))).unwrap();
        assert!(read(&good).is_ok());
        for at in [
            "/Start",
            "/Start/profile",
            "/Start/profile/protocol/Vless",
            "/Start/profile/transport/Xhttp",
            "/Start/profile/security/Tls",
            "/Start/rules",
        ] {
            let mut bad = good.clone();
            bad.pointer_mut(at).unwrap()["engine_dir"] = "x".into();
            assert_eq!(read(&bad), Err(VpnError::BadRequest), "{at}");
        }
        // Structs may not come as lists, which have no names to check.
        assert_eq!(read(&json!({"Hello": [1]})), Err(VpnError::BadRequest));
    }

    #[test]
    fn unknown_request_is_refused() {
        for bad in [
            json!("Reboot"),
            json!({"Run": {"command": "x"}}),
            json!({"Stop": {"id": 1}}),
            json!({"Hello": {"protocol": 1}, "Stop": null}),
            json!(null),
            json!([]),
        ] {
            assert_eq!(read(&bad), Err(VpnError::BadRequest), "{bad}");
        }
        assert_eq!(decode::<Request>(b""), Err(VpnError::BadRequest));
        assert_eq!(
            decode::<Request>(b"\"Stop\" \"Stop\""),
            Err(VpnError::BadRequest)
        );
    }

    #[test]
    fn too_many_rules_are_refused() {
        let one = rule(Match::Domain("example.com".into()));
        assert!(validate(with_rules(vec![one.clone(); MAX_RULES])).is_ok());
        assert!(refused(with_rules(vec![one; MAX_RULES + 1])));
    }

    #[test]
    fn apps_are_checked_again() {
        let app = |path: &str| App {
            path: path.into(),
            on: true,
        };
        let with = |apps| {
            let mut sent = with_rules(Vec::new());
            let Request::Start { rules, .. } = &mut sent else {
                unreachable!()
            };
            rules.app_mode = AppMode::Only;
            rules.apps = apps;
            sent
        };
        let Ok(Request::Start { rules, .. }) = validate(with(vec![
            app("C:/Apps/Game.exe"),
            app("c:\\apps\\game.exe"),
        ])) else {
            panic!("refused");
        };
        assert_eq!(rules.apps, [app("C:\\Apps\\Game.exe")]);
        assert_eq!(rules.app_mode, AppMode::Only);
        for bad in [
            "game.exe",
            "C:\\a\"\\b.exe",
            "C:\\a\nb.exe",
            "C:\\readme.txt",
            "",
        ] {
            assert!(refused(with(vec![app(bad)])), "{bad}");
            // Also when it is off, so nothing unchecked is ever kept.
            let off = App {
                on: false,
                ..app(bad)
            };
            assert!(refused(with(vec![off])), "{bad}");
        }
        let many = |n: usize| (0..n).map(|i| app(&format!("C:\\{i}.exe"))).collect();
        assert!(validate(with(many(MAX_APPS))).is_ok());
        assert!(refused(with(many(MAX_APPS + 1))));
    }

    #[test]
    fn rules_are_normalized_again() {
        let mut off = rule(Match::Ip("8.8.8.8/8".into()));
        off.enabled = false;
        let sent = with_rules(vec![rule(Match::Domain("*.Example.COM.".into())), off]);
        let Ok(Request::Start { rules, .. }) = validate(sent) else {
            panic!("refused");
        };
        assert_eq!(rules.custom[0].target, Match::Domain("example.com".into()));
        assert_eq!(rules.custom[1].target, Match::Ip("8.0.0.0/8".into()));
        for bad in [
            Match::App("notepad.exe".into()),
            Match::App("C:\\a\"\\b.exe".into()),
            Match::Domain("a b".into()),
            Match::Ip("192.168.0.0/16".into()),
        ] {
            let mut bad = rule(bad);
            assert!(refused(with_rules(vec![bad.clone()])));
            // Also when it is off, so nothing unchecked is ever kept.
            bad.enabled = false;
            assert!(refused(with_rules(vec![bad])));
        }
    }

    #[test]
    fn custom_profile_is_refused() {
        let mut profile = parse_link(XHTTP).unwrap();
        profile.protocol = Protocol::Custom {
            engine: EngineKind::SingBox,
            json: json!({"outbounds": [{"type": "socks", "server": "127.0.0.1", "server_port": 1}]}),
        };
        assert!(refused(start(profile)));
    }

    #[test]
    fn config_checks_run_again() {
        for change in [
            (|p| p.server = "env:PATH".into()) as fn(&mut Profile),
            |p| p.server = "/run/socket".into(),
            |p| p.server = String::new(),
            |p| p.port = 0,
            |p| p.security = crate::model::Security::None,
        ] {
            let mut profile = parse_link(XHTTP).unwrap();
            change(&mut profile);
            assert!(refused(start(profile)));
        }
    }

    #[test]
    fn known_xhttp_extra_is_allowed() {
        let extra = json!({
            "xPaddingBytes": "100-1000", "noGRPCHeader": false, "headers": {"X-Any-Name": "v"},
            "XMUX": {"maxConcurrency": "16-32", "hKeepAlivePeriod": 0},
            "downloadSettings": {
                "address": "b.example.com", "port": 443, "network": "xhttp", "security": "reality",
                "realitySettings": {"show": false, "serverName": "a.com", "publicKey": "k", "shortId": "01"},
                "xhttpSettings": {"path": "/x", "extra": {"scMaxEachPostBytes": 1000}},
            },
        });
        assert!(validate(xhttp(extra.clone())).unwrap() == xhttp(extra));
    }

    #[test]
    fn xhttp_extra_unknown_key_is_refused() {
        let download = |extra: Value| {
            let mut d = json!({"address": "b.example.com", "port": 443, "network": "xhttp",
                               "security": "tls", "tlsSettings": {"serverName": "a.com"},
                               "xhttpSettings": {"path": "/x"}});
            d.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            json!({ "downloadSettings": d })
        };
        assert!(!refused(xhttp(download(json!({})))));
        for bad in [
            json!({"madeUp": 1}),
            json!({"xmux": {"madeUp": 1}}),
            download(json!({"madeUp": 1})),
            download(json!({"finalmask": {"udp": []}})),
            download(
                json!({"tlsSettings": {"serverName": "a.com", "echConfigList": "https://a.com/x"}}),
            ),
            download(json!({"xhttpSettings": {"extra": {"madeUp": 1}}})),
            // A known name with something else inside.
            json!({"xPaddingBytes": {"madeUp": 1}}),
            json!({"noSSEHeader": [{"madeUp": 1}]}),
            json!({"headers": {"X": {"madeUp": 1}}}),
            json!({"headers": "x"}),
            json!({"xmux": "x"}),
            json!([]),
            json!("x"),
        ] {
            assert!(refused(xhttp(bad.clone())), "{bad}");
        }
    }

    /// `leaf` at each place an XHTTP `extra` has settings.
    fn at_any_depth(leaf: &Value) -> [Value; 6] {
        [
            leaf.clone(),
            json!({ "xmux": leaf }),
            json!({ "downloadSettings": leaf }),
            json!({ "downloadSettings": { "security": "tls", "tlsSettings": leaf } }),
            json!({ "downloadSettings": { "security": "reality", "realitySettings": leaf } }),
            json!({ "downloadSettings": { "security": "tls", "xhttpSettings": { "extra": {
                "downloadSettings": { "security": "tls", "tlsSettings": leaf }
            }}}}),
        ]
    }

    #[test]
    fn file_and_keylog_keys_are_refused_at_any_depth() {
        for leaf in [
            json!({"masterKeyLog": "C:\\x.log"}),
            json!({"MASTERKEYLOG": ""}),
            json!({"certificates": [{"certificateFile": "C:\\x.pem"}]}),
            json!({"certificateFile": "C:\\x.pem"}),
            json!({"keyFile": "C:\\x.pem"}),
            json!({"log": {"access": "C:\\x.log"}}),
        ] {
            for extra in at_any_depth(&leaf) {
                assert!(refused(xhttp(extra.clone())), "{extra}");
            }
        }
    }

    #[test]
    fn caller_sockopt_is_refused() {
        for leaf in [
            json!({"sockopt": {"dialerProxy": "vex-direct"}}),
            json!({"SockOpt": {"interface": "x"}}),
            json!({"sockopt": {}}),
        ] {
            for extra in at_any_depth(&leaf) {
                assert!(refused(xhttp(extra.clone())), "{extra}");
            }
        }
    }

    #[test]
    fn error_text_has_no_server_details() {
        let mut bad = vec![
            xhttp(json!({"secret-value": "secret-value"})),
            xhttp(json!({"downloadSettings": {"address": "env:secret-value", "security": "tls"}})),
            with_rules(vec![rule(Match::App("secret-value".into()))]),
        ];
        let mut profile = parse_link(XHTTP).unwrap();
        profile.server = "env:secret-value".into();
        bad.push(start(profile));
        for request in bad {
            assert_eq!(format!("{request:?}"), "Start(7)");
            let error = format!("{:?}", validate(request).unwrap_err());
            assert!(!error.contains("secret"), "{error}");
        }
        let error = read(&json!({"Start": {"id": "secret-value"}})).unwrap_err();
        assert_eq!(error, VpnError::BadRequest);
    }

    /// xorshift64*: the same numbers on every run.
    struct Random(u64);

    impl Random {
        fn below(&mut self, limit: usize) -> usize {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % limit
        }
    }

    #[test]
    fn random_messages_never_panic() {
        const PIECES: [&[u8]; 8] = [
            b"{",
            b"}",
            b"\"",
            b"[",
            b"null",
            b"-1",
            b"99999999999999999999",
            b"\xff",
        ];
        let mut random = Random(0x5EED);
        let extra = json!({"xmux": {"maxConcurrency": "1"}, "downloadSettings": {
            "address": "b.example.com", "port": 443, "security": "tls",
            "tlsSettings": {"serverName": "a.com"}}});
        let seeds = [
            encode(&Request::Hello { protocol: 1 }).unwrap(),
            encode(&xhttp(extra)).unwrap(),
            encode(&with_rules(vec![
                rule(Match::App("C:\\a\\b.exe".into())),
                rule(Match::Domain("example.com".into())),
                rule(Match::Ip("8.8.0.0/16".into())),
            ]))
            .unwrap(),
        ];
        let (mut decoded, mut valid) = (0, 0);
        for i in 0..10_000 {
            let mut frame: Vec<u8>;
            if i % 4 == 0 {
                let length = random.below(300);
                frame = (0..length).map(|_| random.below(256) as u8).collect();
            } else {
                frame = seeds[random.below(seeds.len())].clone();
                for _ in 0..=random.below(3) {
                    let at = random.below(frame.len());
                    match random.below(4) {
                        0 => frame[at] = random.below(256) as u8,
                        1 => frame[at] = b"0123456789abc:/.%"[random.below(17)],
                        2 if random.below(4) == 0 => frame.truncate(at.max(1)),
                        2 => frame.swap(at, 4),
                        _ => {
                            let piece = PIECES[random.below(PIECES.len())];
                            frame.splice(at..at, piece.iter().copied());
                        }
                    }
                    if frame.len() < 5 {
                        break;
                    }
                }
            }
            block_on(async {
                let _ = Frames::default().next(&mut frame.as_slice()).await;
            });
            if let Ok(request) = decode::<Request>(frame.get(4..).unwrap_or_default()) {
                decoded += 1;
                valid += usize::from(validate(request).is_ok());
            }
        }
        // They do reach the checks.
        assert!(decoded > 300 && valid > 200, "{decoded} {valid}");
    }
}
