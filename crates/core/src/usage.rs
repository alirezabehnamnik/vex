//! How much each program sent and received: read from the engine's list of
//! connections, and kept per server across restarts.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::rules::{AppMode, Rules, is_package};

/// The longest path that gets a row of its own, in bytes.
pub const MAX_PATH: usize = 1024;
/// The most programs counted apart. The rest go under "other".
const MAX_APPS: usize = 2000;
const POLL: Duration = Duration::from_secs(1);
const SAVE_EVERY: Duration = Duration::from_secs(30);
const DIRECT: &str = "vex-direct";
const XRAY_INBOUND: &str = "/vex-egress";

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Counts {
    pub up: u64,
    pub down: u64,
}

impl Counts {
    fn add(&mut self, other: Counts) {
        self.up = self.up.saturating_add(other.up);
        self.down = self.down.saturating_add(other.down);
    }

    fn total(&self) -> u64 {
        self.up.saturating_add(self.down)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Split {
    pub vpn: Counts,
    pub direct: Counts,
}

impl Split {
    fn add(&mut self, other: Split) {
        self.vpn.add(other.vpn);
        self.direct.add(other.direct);
    }

    fn total(&self) -> u64 {
        self.vpn.total().saturating_add(self.direct.total())
    }
}

/// One program's bytes. An empty path is what no program could be named for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub path: String,
    pub bytes: Split,
}

pub type Tally = Arc<Mutex<BTreeMap<String, Split>>>;

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn take(tally: &mut BTreeMap<String, Split>, limit: usize) -> Vec<Entry> {
    std::iter::from_fn(|| tally.pop_first())
        .take(limit)
        .map(|(path, bytes)| Entry { path, bytes })
        .collect()
}

pub fn put(tally: &mut BTreeMap<String, Split>, entries: Vec<Entry>) {
    for entry in entries {
        let room = tally.len() < MAX_APPS || tally.contains_key(&entry.path);
        let path = if room && entry.path.len() <= MAX_PATH {
            entry.path
        } else {
            String::new()
        };
        tally.entry(path).or_default().add(entry.bytes);
    }
}

#[derive(Default)]
pub struct Accumulator {
    seen: HashMap<String, Counts>,
    total: Counts,
    accounted: Counts,
    /// Where bytes of unknown route belong: true if only listed programs use
    /// the VPN.
    pub unknown_direct: bool,
    /// The second engine's file. Its own connections repeat bytes that the
    /// programs' connections carry already.
    pub engine: Option<String>,
}

impl Accumulator {
    pub fn new(rules: &Rules, engine_dir: &Path) -> Self {
        Self {
            unknown_direct: rules.app_mode == AppMode::Only && rules.apps.iter().any(|app| app.on),
            engine: engine_dir.join("xray.exe").to_str().map(str::to_owned),
            ..Self::default()
        }
    }

    pub fn read(&mut self, answer: &Value) -> Vec<Entry> {
        let number = |value: &Value, key: &str| value[key].as_u64().unwrap_or(0);
        let mut found = BTreeMap::new();
        let mut open = HashMap::new();
        for connection in answer["connections"].as_array().into_iter().flatten() {
            let Some(id) = connection["id"].as_str() else {
                continue;
            };
            let now = Counts {
                up: number(connection, "upload"),
                down: number(connection, "download"),
            };
            let before = self.seen.get(id).copied().unwrap_or_default();
            open.insert(id.to_owned(), now);
            let new = Counts {
                up: now.up.saturating_sub(before.up),
                down: now.down.saturating_sub(before.down),
            };
            self.accounted.add(new);
            let metadata = &connection["metadata"];
            let path = program(metadata["processPath"].as_str().unwrap_or(""));
            let repeated = metadata["type"]
                .as_str()
                .is_some_and(|kind| kind.ends_with(XRAY_INBOUND))
                || self
                    .engine
                    .as_deref()
                    .is_some_and(|engine| engine.eq_ignore_ascii_case(path));
            if repeated || new.total() == 0 {
                continue;
            }
            let direct = connection["chains"]
                .as_array()
                .is_some_and(|chains| chains.iter().any(|c| c.as_str() == Some(DIRECT)));
            put(&mut found, vec![entry(path, new, direct)]);
        }
        self.seen = open;
        self.total = Counts {
            up: number(answer, "uploadTotal").max(self.total.up),
            down: number(answer, "downloadTotal").max(self.total.down),
        };
        // The list and totals are not read at one instant, so a surplus is only taken once it is real.
        let other = Counts {
            up: self.total.up.saturating_sub(self.accounted.up),
            down: self.total.down.saturating_sub(self.accounted.down),
        };
        if other.total() > 0 {
            self.accounted.add(other);
            put(&mut found, vec![entry("", other, self.unknown_direct)]);
        }
        take(&mut found, usize::MAX)
    }
}

fn entry(path: &str, bytes: Counts, direct: bool) -> Entry {
    let mut split = Split::default();
    if direct {
        split.direct = bytes;
    } else {
        split.vpn = bytes;
    }
    Entry {
        path: path.to_owned(),
        bytes: split,
    }
}

/// The path or package without the user that the engine may put after it.
fn program(path: &str) -> &str {
    match path.rsplit_once(" (") {
        Some((path, rest))
            if rest.ends_with(')')
                && (path.to_ascii_lowercase().ends_with(".exe") || is_package(path)) =>
        {
            path
        }
        _ => path,
    }
}

pub async fn watch_usage(port: u16, secret: String, mut accumulator: Accumulator, tally: Tally) {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
    else {
        return;
    };
    let url = format!("http://127.0.0.1:{port}/connections");
    loop {
        tokio::time::sleep(POLL).await;
        let request = client.get(&url).bearer_auth(&secret).send();
        let Ok(response) = request.await.and_then(|r| r.error_for_status()) else {
            continue;
        };
        let Ok(body) = response.bytes().await else {
            continue;
        };
        if let Ok(answer) = serde_json::from_slice(&body) {
            put(&mut lock(&tally), accumulator.read(&answer));
        }
    }
}

/// One server's counts.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Server {
    since: i64,
    apps: BTreeMap<String, Split>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Book {
    since: i64,
    servers: BTreeMap<Uuid, Server>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct View {
    /// In seconds since 1970.
    pub since: i64,
    pub total: Split,
    /// Largest first.
    pub apps: Vec<Entry>,
}

pub struct UsageLog {
    book: Book,
    path: Option<PathBuf>,
    changed: bool,
    saved: Instant,
}

impl Default for UsageLog {
    fn default() -> Self {
        Self {
            book: Book {
                since: now(),
                ..Book::default()
            },
            path: None,
            changed: false,
            saved: Instant::now(),
        }
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

impl UsageLog {
    /// Reads `path`. A file that cannot be read as counts is set aside.
    pub fn open(path: PathBuf) -> Self {
        let mut log = Self::default();
        match fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(book) => log.book = book,
                Err(_) => {
                    let _ = fs::rename(&path, path.with_extension("json.bad"));
                    log.changed = true;
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => log.changed = true,
            // Not known what it holds, so it is not written over.
            Err(_) => return log,
        }
        log.path = Some(path);
        log
    }

    pub fn add(&mut self, server: Uuid, entries: Vec<Entry>) {
        if entries.is_empty() {
            return;
        }
        let server = self.book.servers.entry(server).or_insert_with(|| Server {
            since: self.book.since,
            apps: BTreeMap::new(),
        });
        put(&mut server.apps, entries);
        self.changed = true;
    }

    pub fn reset(&mut self, server: Option<Uuid>) -> io::Result<()> {
        match server {
            Some(id) => {
                let server = self.book.servers.entry(id).or_default();
                server.apps.clear();
                server.since = now();
            }
            None => {
                self.book = Book {
                    since: now(),
                    ..Book::default()
                }
            }
        }
        self.changed = true;
        self.save()
    }

    pub fn view(&self, server: Option<Uuid>) -> View {
        let mut apps = BTreeMap::new();
        let mut since = self.book.since;
        for (id, kept) in &self.book.servers {
            if server.is_some_and(|wanted| wanted != *id) {
                continue;
            }
            if server.is_some() {
                since = kept.since;
            }
            for (path, bytes) in &kept.apps {
                apps.entry(path.clone())
                    .or_insert_with(Split::default)
                    .add(*bytes);
            }
        }
        let mut total = Split::default();
        apps.values().for_each(|bytes| total.add(*bytes));
        let mut apps = take(&mut apps, usize::MAX);
        apps.sort_by_key(|app| std::cmp::Reverse(app.bytes.total()));
        View { since, total, apps }
    }

    pub fn save_if_due(&mut self) {
        if self.saved.elapsed() >= SAVE_EVERY {
            // Tried again later.
            let _ = self.save();
        }
    }

    pub fn save(&mut self) -> io::Result<()> {
        self.saved = Instant::now();
        let Some(path) = self.path.as_ref().filter(|_| self.changed) else {
            return Ok(());
        };
        let bytes = serde_json::to_vec(&self.book)?;
        if let Some(folder) = path.parent() {
            fs::create_dir_all(folder)?;
        }
        let temp = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
        let written = fs::File::create_new(&temp)
            .and_then(|mut file| {
                file.write_all(&bytes)?;
                file.sync_all()
            })
            .and_then(|()| fs::rename(&temp, path));
        if written.is_err() {
            let _ = fs::remove_file(&temp);
        } else {
            self.changed = false;
        }
        written
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn connection(id: &str, path: &str, chain: &str, up: u64, down: u64) -> Value {
        json!({
            "id": id, "upload": up, "download": down, "chains": [chain],
            "metadata": {"processPath": path, "type": "mixed/mixed-in"},
        })
    }

    fn answer(up: u64, down: u64, connections: Vec<Value>) -> Value {
        json!({"uploadTotal": up, "downloadTotal": down, "connections": connections})
    }

    fn split(vpn: (u64, u64), direct: (u64, u64)) -> Split {
        Split {
            vpn: Counts {
                up: vpn.0,
                down: vpn.1,
            },
            direct: Counts {
                up: direct.0,
                down: direct.1,
            },
        }
    }

    fn row(path: &str, bytes: Split) -> Entry {
        Entry {
            path: path.into(),
            bytes,
        }
    }

    #[test]
    fn the_user_after_a_program_or_package_is_dropped() {
        for (given, name) in [
            ("com.example.app", "com.example.app"),
            ("com.example.app (user)", "com.example.app"),
            ("com.example.app (10234)", "com.example.app"),
            (r"C:\Apps\a (x86)\b.exe (user)", r"C:\Apps\a (x86)\b.exe"),
            // Not a user: part of a name.
            (r"C:\Apps\tool (old)", r"C:\Apps\tool (old)"),
            ("com.example.app (user", "com.example.app (user"),
            ("", ""),
        ] {
            assert_eq!(program(given), name);
        }
    }

    #[test]
    fn packages_are_counted_without_their_user() {
        let mut accumulator = Accumulator::default();
        let mut xray = connection("x", "ir.reyden.vex", DIRECT, 9, 90);
        xray["metadata"]["type"] = "socks/vex-egress".into();
        let mut list = answer(
            0,
            0,
            vec![
                connection("a", "com.example.app (10234)", "proxy", 1, 10),
                connection("b", "com.example.app (user)", DIRECT, 2, 20),
                connection("c", "", "proxy", 3, 30),
                xray,
            ],
        );
        assert_eq!(
            accumulator.read(&list),
            [
                row("", split((3, 30), (0, 0))),
                row("com.example.app", split((1, 10), (2, 20))),
            ]
        );
        list["connections"][0]["upload"] = 5.into();
        assert_eq!(
            accumulator.read(&list),
            [row("com.example.app", split((4, 0), (0, 0)))]
        );
    }

    #[test]
    fn only_new_bytes_are_counted_and_the_rest_is_other() {
        let mut accumulator = Accumulator::default();
        let first = accumulator.read(&answer(
            15,
            150,
            vec![
                connection("a", r"C:\a.exe (me)", "proxy", 10, 100),
                connection("b", r"C:\b.exe", DIRECT, 5, 50),
            ],
        ));
        assert_eq!(
            first,
            [
                row(r"C:\a.exe", split((10, 100), (0, 0))),
                row(r"C:\b.exe", split((0, 0), (5, 50))),
            ]
        );
        // "b" closed; 7 and 70 bytes were never seen on a connection.
        let second = accumulator.read(&answer(
            25,
            250,
            vec![connection("a", r"C:\a.exe", "proxy", 13, 130)],
        ));
        assert_eq!(
            second,
            [
                row("", split((7, 70), (0, 0))),
                row(r"C:\a.exe", split((3, 30), (0, 0))),
            ]
        );
        // Totals that lag behind the list give nothing to "other", now or later.
        let third = accumulator.read(&answer(
            25,
            250,
            vec![connection("a", r"C:\a.exe", "proxy", 14, 140)],
        ));
        assert_eq!(third, [row(r"C:\a.exe", split((1, 10), (0, 0)))]);
        assert_eq!(accumulator.read(&answer(26, 260, vec![])), []);
    }

    #[test]
    fn the_second_engine_is_not_counted_twice() {
        let mut accumulator = Accumulator {
            engine: Some(r"C:\vex\xray.exe".into()),
            ..Accumulator::default()
        };
        let mut egress = connection("e", r"C:\x.exe", DIRECT, 1, 2);
        egress["metadata"]["type"] = "socks/vex-egress".into();
        let own = connection("x", r"C:\Vex\xray.exe", DIRECT, 3, 4);
        assert_eq!(accumulator.read(&answer(4, 6, vec![egress, own])), []);
    }

    #[test]
    fn counts_survive_a_restart_and_are_reset_by_server() {
        let folder = std::env::temp_dir().join(format!("vex-usage-{}", Uuid::new_v4()));
        let path = folder.join("usage.json");
        let (one, two) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut log = UsageLog::open(path.clone());
        log.add(one, vec![row("a", split((1, 2), (0, 0)))]);
        log.add(two, vec![row("b", split((10, 20), (0, 0)))]);
        log.add(two, vec![row("a", split((0, 0), (3, 4)))]);
        log.save().unwrap();

        let mut log = UsageLog::open(path.clone());
        let all = log.view(None);
        assert_eq!(all.total, split((11, 22), (3, 4)));
        let order: Vec<_> = all.apps.iter().map(|a| a.path.as_str()).collect();
        assert_eq!(order, ["b", "a"]);
        assert_eq!(log.view(Some(one)).total, split((1, 2), (0, 0)));

        log.reset(Some(two)).unwrap();
        assert_eq!(log.view(Some(two)).apps, []);
        assert_eq!(
            UsageLog::open(path.clone()).view(None).total,
            split((1, 2), (0, 0))
        );
        log.reset(None).unwrap();
        assert_eq!(UsageLog::open(path.clone()).view(None).apps, []);

        fs::write(&path, "broken").unwrap();
        assert_eq!(UsageLog::open(path.clone()).view(None).apps, []);
        assert!(path.with_extension("json.bad").exists());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_long_path_or_too_many_go_to_other() {
        let mut tally = BTreeMap::new();
        put(
            &mut tally,
            vec![row(&"x".repeat(MAX_PATH + 1), split((1, 1), (0, 0)))],
        );
        for i in 0..MAX_APPS + 5 {
            put(&mut tally, vec![row(&i.to_string(), split((1, 0), (0, 0)))]);
        }
        assert_eq!(tally.len(), MAX_APPS);
        assert!(tally[""].vpn.up > 5);
    }
}
