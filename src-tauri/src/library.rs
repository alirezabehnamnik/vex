//! Views never carry a password, user id, key or subscription address.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vex_core::config::{BuildError, Mode, RunOptions, build, required_engine};
use vex_core::engine::redact;
use vex_core::import::{
    ImportResult, connection_key, import_nekoray, merge_group, parse_many, web_link,
};
use vex_core::model::{EngineKind, Group, Profile, Protocol, Security, Transport, Usage};
use vex_core::rules::{Match, RuleError, Rules, normalize, normalize_apps};
use vex_core::store::{Data, Language, Settings, Store, StoreError};
use vex_core::vpn::protocol::{MAX_APPS, MAX_RULES};

use crate::error::AppError;

pub trait Autostart: Send + Sync {
    fn set(&self, on: bool) -> Result<(), String>;
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileView {
    pub id: Uuid,
    /// `null` for servers added by hand.
    pub group_id: Option<Uuid>,
    pub name: String,
    pub server: String,
    pub port: u16,
    pub protocol: &'static str,
    pub transport: &'static str,
    pub security: &'static str,
    pub engine: &'static str,
    /// Why connecting needs the user's yes first: "certificate" or
    /// "unencrypted". `null` when it does not, or the yes was given.
    pub warning: Option<&'static str>,
    pub latency_ms: Option<u32>,
    pub speed_mbps: Option<f64>,
    pub test_error: Option<AppError>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupView {
    pub id: Uuid,
    pub name: String,
    pub has_subscription: bool,
    /// The host of the subscription address. The rest of it is a secret.
    pub subscription_host: Option<String>,
    pub update_hours: Option<u32>,
    /// Seconds since 1970.
    pub last_update: Option<i64>,
    pub update_error: Option<AppError>,
    pub usage: Option<Usage>,
    pub announce: Option<String>,
    pub announce_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsView {
    pub mixed_port: u16,
    pub start_with_windows: bool,
    pub auto_connect: bool,
    pub last_profile: Option<Uuid>,
    pub mode: Mode,
    pub strict: bool,
    pub rules: Rules,
    pub language: Language,
}

#[derive(Debug, Serialize)]
pub struct AppData {
    pub groups: Vec<GroupView>,
    pub profiles: Vec<ProfileView>,
    pub settings: SettingsView,
    /// Problems found at start, such as a damaged data file.
    pub notices: Vec<AppError>,
    /// The connection was made with other rules than those saved now.
    pub reconnect: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupInput {
    pub id: Option<Uuid>,
    pub name: String,
    /// Absent or `null` keeps the address, "" removes it.
    pub subscription_url: Option<String>,
    /// `null` or 0 turns timed updates off.
    pub update_hours: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsInput {
    pub mixed_port: u16,
    pub start_with_windows: bool,
    pub auto_connect: bool,
    /// Absent keeps it.
    pub strict: Option<bool>,
    /// Absent keeps it.
    pub language: Option<Language>,
}

#[derive(Debug, Default, PartialEq, Serialize)]
pub struct ImportSummary {
    pub added: usize,
    /// Servers that were already there.
    pub existing: usize,
    pub failures: Vec<Failure>,
    /// The subscription group that was added.
    pub group: Option<Uuid>,
    /// Why its list could not be had. The group is kept.
    pub error: Option<AppError>,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Failure {
    /// Line number, or the Nekoray profile file number.
    pub line: usize,
    pub reason: String,
}

fn summary(added: usize, failures: Vec<(usize, String)>) -> ImportSummary {
    let failures = failures
        .into_iter()
        .map(|(line, reason)| Failure { line, reason })
        .collect();
    ImportSummary {
        added,
        failures,
        ..ImportSummary::default()
    }
}

/// What a pasted or copied text would add. Only the host of an address leaves
/// the Rust side.
#[derive(Debug, Serialize)]
pub struct Offer {
    /// "subscription", "links" or "none".
    pub kind: &'static str,
    pub host: Option<String>,
    pub count: usize,
}

/// A text that is one web address, so a subscription.
pub fn is_address(text: &str) -> bool {
    !text.contains(char::is_whitespace) && web_host(text).is_some()
}

pub fn offer(text: &str) -> Offer {
    let text = text.trim();
    if is_address(text) {
        return Offer {
            kind: "subscription",
            host: web_host(text).map(String::from),
            count: 0,
        };
    }
    let count = parse_many(text).profiles.len();
    let kind = if count > 0 { "links" } else { "none" };
    Offer {
        kind,
        host: None,
        count,
    }
}

/// The last test of a server, kept until the app closes.
#[derive(Default, Clone)]
struct Tested {
    latency_ms: Option<u32>,
    speed_mbps: Option<f64>,
    error: Option<AppError>,
}

pub struct Library {
    store: Store,
    autostart: Arc<dyn Autostart>,
    data: Mutex<Data>,
    notices: Mutex<Vec<AppError>>,
    tested: Mutex<HashMap<Uuid, Tested>>,
    update_errors: Mutex<HashMap<Uuid, AppError>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Library {
    /// A store that cannot be loaded becomes a notice. The store itself then
    /// keeps the file from being lost.
    pub fn new(store: Store, autostart: Arc<dyn Autostart>) -> Self {
        let (data, notices) = match store.load() {
            Ok(data) => (data, Vec::new()),
            Err(error) => {
                let code = match error {
                    StoreError::Corrupt => "storeCorrupt",
                    StoreError::NewerVersion => "storeNewer",
                    _ => "store",
                };
                (Data::default(), vec![AppError::with(code, error)])
            }
        };
        Self {
            store,
            autostart,
            data: Mutex::new(data),
            notices: Mutex::new(notices),
            tested: Mutex::default(),
            update_errors: Mutex::default(),
        }
    }

    pub fn notice(&self, error: AppError) {
        lock(&self.notices).push(error);
    }

    pub fn view(&self) -> AppData {
        let data = lock(&self.data);
        let tested = lock(&self.tested);
        let errors = lock(&self.update_errors);
        let groups = data.groups.iter().map(|g| group_view(g, &errors)).collect();
        let profiles = data
            .profiles
            .iter()
            .map(|p| profile_view(p, tested.get(&p.id)))
            .collect();
        AppData {
            groups,
            profiles,
            settings: settings_view(&data.settings),
            notices: lock(&self.notices).clone(),
            reconnect: false,
        }
    }

    pub fn settings(&self) -> Settings {
        lock(&self.data).settings.clone()
    }

    pub fn profile(&self, id: Uuid) -> Result<Profile, AppError> {
        let data = lock(&self.data);
        data.profiles
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .ok_or_else(|| AppError::new("notFound"))
    }

    pub fn profiles(&self, ids: &[Uuid]) -> Vec<Profile> {
        let data = lock(&self.data);
        data.profiles
            .iter()
            .filter(|p| ids.contains(&p.id))
            .cloned()
            .collect()
    }

    pub fn share_key(&self) -> Option<String> {
        lock(&self.data).share.key.clone()
    }

    pub fn set_share_key(&self, key: String) -> Result<(), AppError> {
        self.change(|data| {
            data.share.key = Some(key);
            Ok(())
        })
    }

    /// Whether `text` holds nothing but the link this PC gives to phones.
    pub fn is_own_share(&self, text: &str) -> bool {
        let Some(key) = self.share_key() else {
            return false;
        };
        let found = parse_many(text).profiles;
        !found.is_empty()
            && found.iter().all(|p| {
                matches!(&p.protocol, Protocol::Shadowsocks { password, .. } if *password == key)
            })
    }

    /// Changes the data only if the change could be saved.
    fn change<T>(
        &self,
        edit: impl FnOnce(&mut Data) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let mut data = lock(&self.data);
        let mut next = data.clone();
        let out = edit(&mut next)?;
        self.store.save(&next)?;
        *data = next;
        Ok(out)
    }

    /// Adds what is not already there. New servers of a subscription address
    /// that is join its group. A group whose servers all are there comes to
    /// nothing and is left out.
    fn add(&self, groups: Vec<Group>, result: ImportResult) -> Result<ImportSummary, AppError> {
        let ImportResult {
            profiles, failures, ..
        } = result;
        if profiles.is_empty() && groups.is_empty() {
            return Ok(summary(0, failures));
        }
        let (added, existing) = self.change(|data| {
            let total = profiles.len();
            let had: HashSet<Uuid> = profiles.iter().map(|p| p.group_id).collect();
            let mut known: HashSet<String> = data.profiles.iter().map(connection_key).collect();
            let mut fresh: Vec<_> = profiles
                .into_iter()
                .filter(|p| known.insert(connection_key(p)))
                .collect();
            let mut addresses: HashMap<String, Uuid> = data
                .groups
                .iter()
                .filter_map(|g| Some((same_address(g.subscription_url.as_deref()?), g.id)))
                .collect();
            for group in groups {
                let Some(url) = &group.subscription_url else {
                    let used = fresh.iter().any(|p| p.group_id == group.id);
                    if used || !had.contains(&group.id) {
                        data.groups.push(group);
                    }
                    continue;
                };
                match addresses.entry(same_address(url)) {
                    Entry::Occupied(there) => {
                        for p in fresh.iter_mut().filter(|p| p.group_id == group.id) {
                            p.group_id = *there.get();
                        }
                    }
                    Entry::Vacant(free) => {
                        free.insert(group.id);
                        data.groups.push(group);
                    }
                }
            }
            let added = fresh.len();
            data.profiles.extend(fresh);
            Ok((added, total - added))
        })?;
        Ok(ImportSummary {
            existing,
            ..summary(added, failures)
        })
    }

    pub fn import_text(&self, text: &str) -> Result<ImportSummary, AppError> {
        self.add(Vec::new(), parse_many(text))
    }

    pub fn import_nekoray(&self, dir: &std::path::Path) -> Result<ImportSummary, AppError> {
        let (groups, result) = import_nekoray(dir)?;
        self.add(groups, result)
    }

    /// The group of a subscription address, made if there is none. It is named
    /// after the host until the provider sends a title.
    pub fn add_subscription(&self, url: &str) -> Result<Uuid, AppError> {
        let url = url.trim();
        let host = web_host(url).ok_or_else(|| AppError::new("invalidUrl"))?;
        self.change(|data| {
            let address = same_address(url);
            let same = |g: &&Group| {
                let url = g.subscription_url.as_deref();
                url.is_some_and(|url| same_address(url) == address)
            };
            if let Some(group) = data.groups.iter().find(same) {
                return Ok(group.id);
            }
            let id = Uuid::new_v4();
            data.groups.push(Group {
                id,
                name: host.to_string(),
                subscription_url: Some(url.to_string()),
                update_hours: Some(12),
                last_update: None,
                auto_name: true,
                usage: None,
                announce: None,
                announce_url: None,
            });
            Ok(id)
        })
    }

    /// Creates a group, or edits the one with `input.id`.
    pub fn save_group(&self, input: GroupInput) -> Result<Uuid, AppError> {
        let name = input.name.trim().to_string();
        if name.is_empty() {
            return Err(AppError::new("emptyName"));
        }
        let url = input.subscription_url.map(|u| u.trim().to_string());
        if let Some(url) = url.as_deref().filter(|u| !u.is_empty())
            && web_host(url).is_none()
        {
            return Err(AppError::new("invalidUrl"));
        }
        let hours = input.update_hours.filter(|h| *h > 0);
        let id = self.change(|data| {
            let group = match input.id {
                Some(id) => data
                    .groups
                    .iter_mut()
                    .find(|g| g.id == id)
                    .ok_or_else(|| AppError::new("notFound"))?,
                None => {
                    data.groups.push(Group {
                        id: Uuid::new_v4(),
                        name: String::new(),
                        subscription_url: None,
                        update_hours: None,
                        last_update: None,
                        auto_name: false,
                        usage: None,
                        announce: None,
                        announce_url: None,
                    });
                    data.groups.last_mut().expect("just pushed")
                }
            };
            // A name of the user's own stays.
            group.auto_name &= group.name == name;
            group.name = name;
            group.update_hours = hours;
            if let Some(url) = url {
                // A notice belongs to the address that sent it.
                if group.subscription_url.as_deref() != Some(url.as_str()) {
                    group.announce = None;
                    group.announce_url = None;
                }
                group.subscription_url = Some(url).filter(|u| !u.is_empty());
            }
            Ok(group.id)
        })?;
        lock(&self.update_errors).remove(&id);
        Ok(id)
    }

    /// Moves a group one place up or down. At either end nothing changes.
    pub fn move_group(&self, id: Uuid, up: bool) -> Result<(), AppError> {
        self.change(|data| {
            let from = data
                .groups
                .iter()
                .position(|g| g.id == id)
                .ok_or_else(|| AppError::new("notFound"))?;
            let to = if up {
                from.saturating_sub(1)
            } else {
                (from + 1).min(data.groups.len() - 1)
            };
            data.groups.swap(from, to);
            Ok(())
        })
    }

    /// The link of a group's notice.
    pub fn announce_url(&self, group: Uuid) -> Option<String> {
        let data = lock(&self.data);
        let group = data.groups.iter().find(|g| g.id == group)?;
        web_link(group.announce_url.as_deref()?)
    }

    pub fn delete_group(&self, id: Uuid) -> Result<(), AppError> {
        self.change(|data| {
            data.groups.retain(|g| g.id != id);
            data.profiles.retain(|p| p.group_id != id);
            forget_gone(data);
            Ok(())
        })
    }

    pub fn group_profiles(&self, id: Uuid) -> Vec<Uuid> {
        let data = lock(&self.data);
        let in_group = data.profiles.iter().filter(|p| p.group_id == id);
        in_group.map(|p| p.id).collect()
    }

    pub fn delete_profiles(&self, ids: &[Uuid]) -> Result<(), AppError> {
        self.change(|data| {
            data.profiles.retain(|p| !ids.contains(&p.id));
            forget_gone(data);
            Ok(())
        })
    }

    pub fn confirm_insecure(&self, id: Uuid) -> Result<(), AppError> {
        self.change(|data| {
            let profile = data
                .profiles
                .iter_mut()
                .find(|p| p.id == id)
                .ok_or_else(|| AppError::new("notFound"))?;
            profile.insecure_confirmed = true;
            Ok(())
        })
    }

    pub fn subscription_url(&self, group: Uuid) -> Result<String, AppError> {
        let data = lock(&self.data);
        data.groups
            .iter()
            .find(|g| g.id == group)
            .ok_or_else(|| AppError::new("notFound"))?
            .subscription_url
            .clone()
            .ok_or_else(|| AppError::new("invalidUrl"))
    }

    /// Takes a downloaded server list into its group, or records why it could
    /// not be had. The old servers stay on any failure, and the one in use stays
    /// until an update finds it unused.
    pub fn apply_update(
        &self,
        group: Uuid,
        fetched: Result<ImportResult, AppError>,
        in_use: Option<Uuid>,
        now: i64,
    ) -> Result<ImportSummary, AppError> {
        let applied = fetched.and_then(|result| {
            let failures = result.failures.clone();
            let usage = result.usage;
            let title = result.title.clone();
            let notice = (result.announce.clone(), result.announce_url.clone());
            // A spent or expired plan often answers with an empty list.
            if result.profiles.is_empty() && usage.is_some() {
                let title = title.clone();
                let notice = notice.clone();
                self.change(|data| {
                    if let Some(target) = data.groups.iter_mut().find(|g| g.id == group) {
                        asked(target, now, usage, title, notice);
                    }
                    Ok(())
                })?;
            }
            self.change(|data| {
                let (old, mut kept): (Vec<_>, Vec<_>) = std::mem::take(&mut data.profiles)
                    .into_iter()
                    .partition(|p| p.group_id == group);
                let target = data
                    .groups
                    .iter_mut()
                    .find(|g| g.id == group)
                    .ok_or_else(|| AppError::new("notFound"))?;
                asked(target, now, usage, title, notice);
                let mut merged = merge_group(&old, result)?;
                merged.iter_mut().for_each(|p| p.group_id = group);
                let added = merged.len();
                let kept_ids = merged.iter().filter(|p| old.iter().any(|o| o.id == p.id));
                let existing = kept_ids.count();
                let used = old.iter().find(|p| Some(p.id) == in_use);
                if let Some(used) = used.filter(|used| merged.iter().all(|p| p.id != used.id)) {
                    merged.push(used.clone());
                }
                kept.append(&mut merged);
                data.profiles = kept;
                forget_gone(data);
                Ok(ImportSummary {
                    existing,
                    ..summary(added, failures)
                })
            })
        });
        let mut errors = lock(&self.update_errors);
        match &applied {
            Ok(_) => errors.remove(&group),
            Err(error) => errors.insert(group, error.clone()),
        };
        applied
    }

    /// Groups whose timed update is due at `now`, in seconds since 1970.
    pub fn due_groups(&self, now: i64) -> Vec<Uuid> {
        let data = lock(&self.data);
        data.groups
            .iter()
            .filter(|g| g.subscription_url.is_some())
            .filter(|g| {
                g.update_hours.is_some_and(|hours| {
                    g.last_update
                        .is_none_or(|last| now - last >= i64::from(hours) * 3600)
                })
            })
            .map(|g| g.id)
            .collect()
    }

    pub fn save_settings(&self, input: SettingsInput) -> Result<(), AppError> {
        if input.mixed_port == 0 {
            return Err(AppError::new("invalidPort"));
        }
        let was = self.settings().start_with_windows;
        let wanted = input.start_with_windows;
        // Set even when unchanged, so that a lost entry comes back.
        if wanted || was {
            self.autostart
                .set(wanted)
                .map_err(|e| AppError::with("autostart", e))?;
        }
        let saved = self.change(|data| {
            data.settings.mixed_port = input.mixed_port;
            data.settings.start_with_windows = wanted;
            data.settings.auto_connect = input.auto_connect;
            if let Some(strict) = input.strict {
                data.settings.strict = strict;
            }
            if input.language.is_some() {
                data.settings.language = input.language;
            }
            Ok(())
        });
        if saved.is_err() && wanted != was {
            // Best effort: the failed save is the error to report.
            let _ = self.autostart.set(was);
        }
        saved
    }

    /// The language picked in the installer, until another is chosen in Vex.
    pub fn suggest_language(&self, language: Language) -> Result<(), AppError> {
        if self.settings().language.is_some() {
            return Ok(());
        }
        self.change(|data| {
            data.settings.language = Some(language);
            Ok(())
        })
    }

    /// Makes the autostart entry match the settings. They differ after a
    /// damaged store was replaced, or when something else removed the entry.
    pub fn sync_autostart(&self) {
        if let Err(error) = self.autostart.set(self.settings().start_with_windows) {
            self.notice(AppError::with("autostart", error));
        }
    }

    pub fn set_mode(&self, mode: Mode) -> Result<(), AppError> {
        self.change(|data| {
            data.settings.mode = mode;
            Ok(())
        })
    }

    /// Saves the rules in the form they are matched in. All or none: the error
    /// carries the id of the first rule that cannot be used.
    pub fn save_rules(&self, mut rules: Rules) -> Result<(), AppError> {
        if rules.custom.len() > MAX_RULES {
            return Err(AppError::new("tooManyRules"));
        }
        for rule in &mut rules.custom {
            let target = std::mem::replace(&mut rule.target, Match::Ip(String::new()));
            rule.target = normalize(target).map_err(|error| {
                let code = match error {
                    RuleError::BadApp => "ruleApp",
                    RuleError::BadDomain => "ruleDomain",
                    RuleError::BadIp => "ruleIp",
                    RuleError::PrivateIp => "rulePrivateIp",
                };
                AppError::with(code, rule.id)
            })?;
        }
        rules.apps = normalize_apps(rules.apps).map_err(|_| AppError::new("ruleApp"))?;
        // The service takes two more, for Vex itself and its share engine.
        if rules.apps.len() > MAX_APPS - 2 {
            return Err(AppError::new("tooManyApps"));
        }
        self.change(|data| {
            data.settings.rules = rules;
            Ok(())
        })
    }

    pub fn set_last_profile(&self, id: Uuid) -> Result<(), AppError> {
        if self.settings().last_profile == Some(id) {
            return Ok(());
        }
        self.change(|data| {
            data.settings.last_profile = Some(id);
            Ok(())
        })
    }

    pub fn record_latency(&self, id: Uuid, result: Result<u32, AppError>) {
        let mut tested = lock(&self.tested);
        let entry = tested.entry(id).or_default();
        entry.latency_ms = result.as_ref().ok().copied();
        entry.error = result.err();
    }

    pub fn record_speed(&self, id: Uuid, result: Result<f64, AppError>) {
        let mut tested = lock(&self.tested);
        let entry = tested.entry(id).or_default();
        entry.speed_mbps = result.as_ref().ok().copied();
        entry.error = result.err();
    }
}

/// A test failure, without the server or secrets of `p`.
pub fn probe_error(message: &str, p: &Profile) -> AppError {
    let lines: Vec<_> = message.lines().map(|line| redact(line, p)).collect();
    AppError::with("test", lines.join("\n"))
}

fn forget_gone(data: &mut Data) {
    let last = data.settings.last_profile;
    if !data.profiles.iter().any(|p| Some(p.id) == last) {
        data.settings.last_profile = None;
    }
}

/// What the provider's answer says about its group.
fn asked(
    group: &mut Group,
    now: i64,
    usage: Option<Usage>,
    title: Option<String>,
    notice: (Option<String>, Option<String>),
) {
    group.last_update = Some(now);
    group.usage = usage;
    (group.announce, group.announce_url) = notice;
    if let Some(title) = title.filter(|_| group.auto_name) {
        group.name = title;
    }
}

/// Equal for two addresses of one subscription: the fragment, a trailing slash
/// and the case of the host make no difference.
fn same_address(url: &str) -> String {
    let url = url.split('#').next().unwrap_or_default();
    let (url, query) = url.split_at(url.find('?').unwrap_or(url.len()));
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (user, host) = authority.split_at(authority.rfind('@').map_or(0, |i| i + 1));
    format!(
        "{}://{user}{}{}{query}",
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        path.trim_end_matches('/')
    )
}

/// The host of an `http` or `https` address.
fn web_host(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    // Anything before `@` is a user name or password.
    let host = authority.rsplit('@').next()?;
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None => host.split(':').next()?,
    };
    Some(host).filter(|h| !h.is_empty() && !h.contains(char::is_whitespace))
}

fn group_view(g: &Group, errors: &HashMap<Uuid, AppError>) -> GroupView {
    GroupView {
        id: g.id,
        name: g.name.clone(),
        has_subscription: g.subscription_url.is_some(),
        subscription_host: g
            .subscription_url
            .as_deref()
            .and_then(web_host)
            .map(String::from),
        update_hours: g.update_hours,
        last_update: g.last_update,
        update_error: errors.get(&g.id).cloned(),
        usage: g.usage,
        announce: g.announce.clone(),
        announce_url: g.announce_url.clone(),
    }
}

fn settings_view(s: &Settings) -> SettingsView {
    SettingsView {
        mixed_port: s.mixed_port,
        start_with_windows: s.start_with_windows,
        auto_connect: s.auto_connect,
        last_profile: s.last_profile,
        mode: s.mode,
        strict: s.strict,
        rules: s.rules.clone(),
        language: s.language.unwrap_or_default(),
    }
}

/// Whether Vex can make a config for `p`. Only builds it in memory.
pub fn check(p: &Profile) -> Result<(), BuildError> {
    let options = RunOptions {
        mixed_port: 1,
        xray_port: 2,
        api_port: 3,
        api_secret: "check".into(),
        ..Default::default()
    };
    build(p, &options).map(|_| ())
}

/// What connecting would be refused for until the user says yes.
fn warning(p: &Profile) -> Option<&'static str> {
    match check(p) {
        Err(BuildError::InsecureNotConfirmed) => Some(match p.security {
            Security::Tls { insecure: true, .. } => "certificate",
            _ => "unencrypted",
        }),
        _ => None,
    }
}

fn profile_view(p: &Profile, tested: Option<&Tested>) -> ProfileView {
    let protocol = match &p.protocol {
        Protocol::Vless { .. } => "VLESS",
        Protocol::Vmess { .. } => "VMess",
        Protocol::Trojan { .. } => "Trojan",
        Protocol::Shadowsocks { method, .. } if method.starts_with("2022-") => "Shadowsocks 2022",
        Protocol::Shadowsocks { .. } => "Shadowsocks",
        Protocol::Hysteria2 { .. } => "Hysteria2",
        Protocol::Tuic { .. } => "TUIC",
        Protocol::AnyTls { .. } => "AnyTLS",
        Protocol::WireGuard { .. } => "WireGuard",
        Protocol::Custom { .. } => "Custom",
    };
    let transport = match &p.transport {
        Transport::Tcp { .. } => "TCP",
        Transport::Ws { .. } => "WebSocket",
        Transport::Grpc { .. } => "gRPC",
        Transport::HttpUpgrade { .. } => "HTTPUpgrade",
        Transport::Xhttp { .. } => "XHTTP",
    };
    let security = match &p.security {
        Security::None => "none",
        Security::Tls { .. } => "tls",
        Security::Reality { .. } => "reality",
    };
    let tested = tested.cloned().unwrap_or_default();
    ProfileView {
        id: p.id,
        group_id: Some(p.group_id).filter(|id| !id.is_nil()),
        name: p.name.clone(),
        server: p.server.clone(),
        port: p.port,
        protocol,
        transport,
        security,
        engine: match required_engine(p) {
            EngineKind::SingBox => "sing-box",
            EngineKind::Xray => "Xray",
        },
        warning: warning(p).filter(|_| !p.insecure_confirmed),
        latency_ms: tested.latency_ms,
        speed_mbps: tested.speed_mbps,
        test_error: tested.error,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use vex_core::rules::{Action, App, AppMode, Preset, Rule};
    use vex_core::store::Protector;

    use super::*;

    struct Clear;

    impl Protector for Clear {
        fn protect(&self, plain: &[u8]) -> Result<Vec<u8>, StoreError> {
            Ok(plain.to_vec())
        }

        fn unprotect(&self, sealed: &[u8]) -> Result<Vec<u8>, StoreError> {
            Ok(sealed.to_vec())
        }
    }

    #[derive(Default)]
    struct FakeAutostart(Mutex<Vec<bool>>);

    impl Autostart for FakeAutostart {
        fn set(&self, on: bool) -> Result<(), String> {
            lock(&self.0).push(on);
            Ok(())
        }
    }

    fn dir() -> PathBuf {
        std::env::temp_dir().join(format!("vex-library-{}", Uuid::new_v4()))
    }

    fn open(dir: &PathBuf, autostart: Arc<FakeAutostart>) -> Library {
        Library::new(Store::open(dir, Box::new(Clear)).unwrap(), autostart)
    }

    fn library() -> Library {
        open(&dir(), Arc::default())
    }

    const LINK: &str = "trojan://hunter2secret@example.com:443?sni=example.com#one";

    fn group(library: &Library, url: Option<&str>, hours: Option<u32>) -> Uuid {
        library
            .save_group(GroupInput {
                id: None,
                name: "g".into(),
                subscription_url: url.map(String::from),
                update_hours: hours,
            })
            .unwrap()
    }

    #[test]
    fn import_reports_bad_lines_by_number_and_is_saved() {
        let dir = dir();
        let library = open(&dir, Arc::default());
        let summary = library.import_text(&format!("{LINK}\nnot a link")).unwrap();
        assert_eq!(summary.added, 1);
        assert_eq!(summary.failures[0].line, 2);
        let again = open(&dir, Arc::default()).view();
        assert_eq!(again.profiles.len(), 1);
        assert_eq!(again.profiles[0].group_id, None);
    }

    #[test]
    fn views_hold_no_secrets() {
        let library = library();
        library.import_text(LINK).unwrap();
        group(
            &library,
            Some("https://me:pw@sub.example.org/token123"),
            Some(12),
        );
        let view = library.view();
        assert_eq!(
            view.groups[0].subscription_host.as_deref(),
            Some("sub.example.org")
        );
        let json = serde_json::to_string(&view).unwrap();
        for secret in ["hunter2secret", "token123", "me:pw"] {
            assert!(!json.contains(secret), "{secret}");
        }
    }

    #[test]
    fn plaintext_servers_carry_a_warning_until_confirmed() {
        let library = library();
        library
            .import_text("trojan://pw@example.com:443?security=none#p")
            .unwrap();
        let p = &library.view().profiles[0];
        assert_eq!(p.warning, Some("unencrypted"));
        library.confirm_insecure(p.id).unwrap();
        assert_eq!(library.view().profiles[0].warning, None);
    }

    #[test]
    fn a_group_edit_keeps_the_address_unless_told() {
        let library = library();
        let id = group(&library, Some("https://example.org/a"), None);
        let edit = |url: Option<&str>| {
            library.save_group(GroupInput {
                id: Some(id),
                name: "h".into(),
                subscription_url: url.map(String::from),
                update_hours: None,
            })
        };
        edit(None).unwrap();
        assert!(library.view().groups[0].has_subscription);
        assert_eq!(edit(Some("ftp://x")).unwrap_err().code, "invalidUrl");
        edit(Some("")).unwrap();
        assert!(!library.view().groups[0].has_subscription);
    }

    #[test]
    fn a_failed_update_keeps_the_old_servers_and_a_good_one_replaces_them() {
        let library = library();
        let id = group(&library, Some("https://example.org/a"), Some(1));
        assert_eq!(library.due_groups(10_000), [id]);
        library
            .apply_update(id, Ok(parse_many(LINK)), None, 10_000)
            .unwrap();
        let kept = library.view().profiles[0].id;
        assert!(library.due_groups(13_599).is_empty());
        assert_eq!(library.due_groups(13_600), [id]);

        let empty = library.apply_update(id, Ok(parse_many("<html>")), None, 20_000);
        assert_eq!(empty.unwrap_err().code, "nothingFound");
        let view = library.view();
        assert_eq!(view.profiles[0].id, kept);
        assert_eq!(view.groups[0].last_update, Some(10_000));
        assert!(view.groups[0].update_error.is_some());

        library
            .apply_update(id, Ok(parse_many(LINK)), None, 30_000)
            .unwrap();
        let view = library.view();
        assert_eq!(view.profiles.len(), 1);
        assert_eq!(view.profiles[0].id, kept);
        assert_eq!(view.groups[0].update_error, None);
    }

    #[test]
    fn deleting_the_last_used_server_forgets_it() {
        let library = library();
        library.import_text(LINK).unwrap();
        let id = library.view().profiles[0].id;
        library.set_last_profile(id).unwrap();
        library.delete_profiles(&[id]).unwrap();
        assert_eq!(library.settings().last_profile, None);
    }

    #[test]
    fn settings_are_saved_and_drive_autostart() {
        let autostart = Arc::new(FakeAutostart::default());
        let dir = dir();
        let library = open(&dir, autostart.clone());
        let mut input = SettingsInput {
            mixed_port: 2095,
            start_with_windows: false,
            auto_connect: true,
            strict: None,
            language: None,
        };
        library.save_settings(input.clone()).unwrap();
        assert!(lock(&autostart.0).is_empty());
        input.start_with_windows = true;
        library.save_settings(input.clone()).unwrap();
        input.start_with_windows = false;
        library.save_settings(input.clone()).unwrap();
        assert_eq!(*lock(&autostart.0), [true, false]);
        assert_eq!(open(&dir, autostart).settings().mixed_port, 2095);
        input.mixed_port = 0;
        assert_eq!(
            library.save_settings(input).unwrap_err().code,
            "invalidPort"
        );
    }

    #[test]
    fn save_rules_normalizes_and_reports_the_bad_row() {
        let library = library();
        let rule = |target| Rule {
            id: Uuid::new_v4(),
            target,
            action: Action::Direct,
            enabled: true,
        };
        let good = rule(Match::Domain(" *.Example.ORG. ".into()));
        let rules = |custom| Rules {
            preset: Preset::IranDirect,
            custom,
            ..Default::default()
        };
        library.save_rules(rules(vec![good.clone()])).unwrap();
        let saved = library.settings().rules;
        assert_eq!(saved.preset, Preset::IranDirect);
        assert_eq!(saved.custom[0].target, Match::Domain("example.org".into()));

        for (target, code) in [
            (Match::App("game.exe".into()), "ruleApp"),
            (Match::Domain("not a domain".into()), "ruleDomain"),
            (Match::Ip("300.1.1.1".into()), "ruleIp"),
            (Match::Ip("192.168.1.1".into()), "rulePrivateIp"),
        ] {
            let bad = rule(target);
            let id = bad.id.to_string();
            let error = library
                .save_rules(rules(vec![good.clone(), bad]))
                .unwrap_err();
            assert_eq!(error, AppError::with(code, id));
        }
        assert_eq!(library.settings().rules, saved);
        let many = vec![good; MAX_RULES + 1];
        assert_eq!(
            library.save_rules(rules(many)).unwrap_err().code,
            "tooManyRules"
        );
    }

    #[test]
    fn save_rules_checks_the_apps() {
        let library = library();
        let app = |path: &str| App {
            path: path.into(),
            on: true,
        };
        let rules = |apps| Rules {
            app_mode: AppMode::Only,
            apps,
            ..Default::default()
        };
        library
            .save_rules(rules(vec![
                app("C:/Apps/Game.exe"),
                app("c:\\apps\\game.exe"),
            ]))
            .unwrap();
        let saved = library.settings().rules;
        assert_eq!(saved.app_mode, AppMode::Only);
        assert_eq!(saved.apps, [app("C:\\Apps\\Game.exe")]);

        let bad = library.save_rules(rules(vec![app("game.exe")]));
        assert_eq!(bad.unwrap_err().code, "ruleApp");
        let many = |n| (0..n).map(|i| app(&format!("C:\\{i}.exe"))).collect();
        let error = library.save_rules(rules(many(MAX_APPS - 1))).unwrap_err();
        assert_eq!(error.code, "tooManyApps");
        assert_eq!(library.settings().rules, saved);
        library.save_rules(rules(many(MAX_APPS - 2))).unwrap();
    }

    #[test]
    fn a_damaged_store_is_reported_and_kept() {
        let dir = dir();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("data.bin"), "junk").unwrap();
        let library = open(&dir, Arc::default());
        assert_eq!(library.view().notices[0].code, "storeCorrupt");
        assert!(dir.join("data.bin.bad").exists());
    }

    #[test]
    fn test_errors_are_redacted() {
        let p = parse_many(LINK).profiles.remove(0);
        let error = probe_error("dial example.com\nhunter2secret", &p);
        let detail = error.detail.unwrap();
        assert!(!detail.contains("example.com") && !detail.contains("hunter2secret"));
    }

    #[test]
    fn an_update_keeps_the_server_in_use_until_it_is_left() {
        let library = library();
        let id = group(&library, Some("https://example.org/a"), Some(1));
        library
            .apply_update(id, Ok(parse_many(LINK)), None, 1)
            .unwrap();
        let used = library.view().profiles[0].id;
        let other = "trojan://pw@example.net:443?sni=example.net#two";

        let summary = library
            .apply_update(id, Ok(parse_many(other)), Some(used), 2)
            .unwrap();
        assert_eq!(summary.added, 1);
        assert_eq!(library.view().profiles.len(), 2);
        assert!(library.profile(used).is_ok());

        // Still offered: there is only one of it.
        library
            .apply_update(id, Ok(parse_many(LINK)), Some(used), 3)
            .unwrap();
        assert_eq!(library.view().profiles.len(), 1);

        library
            .apply_update(id, Ok(parse_many(other)), None, 4)
            .unwrap();
        assert!(library.profile(used).is_err());
    }

    const URL: &str = "https://sub.example.org/s/made-up-token";

    fn fetched(title: Option<&str>, total: Option<u64>, body: &str) -> ImportResult {
        ImportResult {
            title: title.map(String::from),
            announce: None,
            announce_url: None,
            usage: total.map(|total| Usage {
                total: Some(total),
                ..Usage::default()
            }),
            ..parse_many(body)
        }
    }

    #[test]
    fn the_same_link_gives_one_group() {
        let library = library();
        let id = library.add_subscription(URL).unwrap();
        assert_eq!(library.add_subscription(&format!(" {URL}\n")).unwrap(), id);
        let view = library.view();
        assert_eq!(view.groups.len(), 1);
        assert_eq!(view.groups[0].name, "sub.example.org");
        assert_eq!(library.subscription_url(id).unwrap(), URL);
    }

    #[test]
    fn the_title_names_only_a_group_the_user_did_not() {
        let library = library();
        let auto = library.add_subscription(URL).unwrap();
        let named = group(&library, Some("https://example.org/a"), None);
        for id in [auto, named] {
            library
                .apply_update(id, Ok(fetched(Some("Plan"), Some(10), LINK)), None, 1)
                .unwrap();
        }
        let view = library.view();
        assert_eq!(view.groups[0].name, "Plan");
        assert_eq!(view.groups[1].name, "g");
        assert_eq!(view.groups[0].usage.unwrap().total, Some(10));
        let json = serde_json::to_value(&view.groups[0]).unwrap();
        assert_eq!(json["usage"]["total"], 10);

        let save = |name: &str| {
            library
                .save_group(GroupInput {
                    id: Some(auto),
                    name: name.into(),
                    subscription_url: None,
                    update_hours: Some(3),
                })
                .unwrap();
        };
        let update = |title: &str| {
            library
                .apply_update(auto, Ok(fetched(Some(title), None, LINK)), None, 2)
                .unwrap();
            library.view().groups[0].name.clone()
        };
        // Saved with the name unchanged, it still follows the provider.
        save("Plan");
        assert_eq!(update("Plan B"), "Plan B");
        // What the provider no longer sends is not shown.
        assert_eq!(library.view().groups[0].usage, None);
        save("Mine");
        assert_eq!(update("Plan C"), "Mine");
    }

    #[test]
    fn a_name_of_the_users_own_outlives_later_titles() {
        let library = library();
        let id = library.add_subscription(URL).unwrap();
        library
            .apply_update(id, Ok(fetched(Some("Provider"), None, LINK)), None, 1)
            .unwrap();
        library
            .save_group(GroupInput {
                id: Some(id),
                name: "Mine".into(),
                subscription_url: None,
                update_hours: Some(12),
            })
            .unwrap();
        let mut again = fetched(Some("Provider"), None, LINK);
        again.announce = Some("News".into());
        library.apply_update(id, Ok(again), None, 2).unwrap();
        let group = &library.view().groups[0];
        assert_eq!(group.name, "Mine");
        assert_eq!(group.announce.as_deref(), Some("News"));
    }

    #[test]
    fn groups_move_and_stay_within_the_list() {
        let library = library();
        let a = library.add_subscription(URL).unwrap();
        let b = library.add_subscription("https://example.net/b").unwrap();
        let order = || {
            let view = library.view();
            view.groups.iter().map(|g| g.id).collect::<Vec<_>>()
        };
        library.move_group(b, true).unwrap();
        assert_eq!(order(), [b, a]);
        library.move_group(b, true).unwrap();
        library.move_group(a, false).unwrap();
        assert_eq!(order(), [b, a]);
        library.move_group(b, false).unwrap();
        assert_eq!(order(), [a, b]);
        assert!(library.move_group(Uuid::new_v4(), true).is_err());
    }

    #[test]
    fn usage_is_taken_even_when_the_list_is_empty() {
        let library = library();
        let id = library.add_subscription(URL).unwrap();
        let empty = library.apply_update(id, Ok(fetched(None, Some(5), "")), None, 1);
        assert_eq!(empty.unwrap_err().code, "nothingFound");
        assert_eq!(library.view().groups[0].usage.unwrap().total, Some(5));
        // An error page without the header keeps what was known.
        let junk = library.apply_update(id, Ok(fetched(None, None, "<html>")), None, 2);
        assert!(junk.is_err());
        assert_eq!(library.view().groups[0].usage.unwrap().total, Some(5));
    }

    #[test]
    fn a_server_already_there_is_not_added_again() {
        let library = library();
        let twice = library.import_text(&format!("{LINK}\n{LINK}")).unwrap();
        assert_eq!((twice.added, twice.existing), (1, 1));
        let again = library.import_text(&LINK.replace("#one", "#two")).unwrap();
        assert_eq!((again.added, again.existing), (0, 1));
        assert_eq!(library.view().profiles.len(), 1);
    }

    #[test]
    fn a_second_nekoray_import_adds_nothing() {
        let library = library();
        let dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../crates/core/tests/fixtures/nekoray");
        let first = library.import_nekoray(&dir).unwrap();
        let view = library.view();
        let second = library.import_nekoray(&dir).unwrap();
        assert_eq!(second.added, 0);
        assert_eq!(second.existing, first.added + first.existing);
        assert_eq!(library.view().groups.len(), view.groups.len());
        assert_eq!(library.view().profiles.len(), view.profiles.len());
    }

    #[test]
    fn new_servers_of_a_known_address_join_its_group() {
        let library = library();
        let id = library.add_subscription(URL).unwrap();
        library
            .apply_update(id, Ok(parse_many(LINK)), None, 1)
            .unwrap();
        // As a Nekoray import brings it: a group of its own, one server new.
        let group = Group {
            id: Uuid::new_v4(),
            name: "Imported".into(),
            subscription_url: Some(format!("{URL}/#nekoray")),
            update_hours: None,
            last_update: None,
            auto_name: false,
            usage: None,
            announce: None,
            announce_url: None,
        };
        let other = LINK.replace("example.com:443", "example.net:443");
        let mut result = parse_many(&format!("{LINK}\n{other}"));
        result
            .profiles
            .iter_mut()
            .for_each(|p| p.group_id = group.id);

        let summary = library.add(vec![group], result).unwrap();

        assert_eq!((summary.added, summary.existing), (1, 1));
        let view = library.view();
        assert_eq!(view.groups.len(), 1);
        assert_eq!(view.profiles.len(), 2);
        assert!(view.profiles.iter().all(|p| p.group_id == Some(id)));
    }

    #[test]
    fn addresses_that_differ_only_in_form_are_one_subscription() {
        let library = library();
        let id = library.add_subscription(URL).unwrap();
        for same in [
            format!("{URL}#My%20plan"),
            format!("{URL}/"),
            URL.replace("https://sub.example.org", "HTTPS://Sub.Example.ORG"),
        ] {
            assert_eq!(library.add_subscription(&same).unwrap(), id, "{same}");
        }
        assert_ne!(library.add_subscription(&URL.to_uppercase()).unwrap(), id);
        let query = library
            .add_subscription("https://a.example.org/s?t=1")
            .unwrap();
        assert_eq!(
            library
                .add_subscription("https://a.example.org/s/?t=1#x")
                .unwrap(),
            query
        );
        assert_ne!(
            library
                .add_subscription("https://a.example.org/s?t=2")
                .unwrap(),
            query
        );
    }

    #[test]
    fn a_new_subscription_updates_every_twelve_hours() {
        let library = library();
        library.add_subscription(URL).unwrap();
        assert_eq!(library.view().groups[0].update_hours, Some(12));
    }

    #[test]
    fn an_empty_list_with_usage_still_counts_as_asked() {
        let library = library();
        let id = library.add_subscription(URL).unwrap();
        let empty = library.apply_update(id, Ok(fetched(Some("Plan"), Some(5), "")), None, 7);
        assert_eq!(empty.unwrap_err().code, "nothingFound");
        let group = library.view().groups.remove(0);
        assert_eq!((group.name.as_str(), group.last_update), ("Plan", Some(7)));
        assert!(group.update_error.is_some());
    }

    #[test]
    fn an_offer_names_the_host_and_never_the_rest() {
        let offer = offer(&format!("  {URL}\r\n"));
        assert_eq!(offer.kind, "subscription");
        assert_eq!(offer.host.as_deref(), Some("sub.example.org"));
        assert!(!serde_json::to_string(&offer).unwrap().contains("token"));

        let links = super::offer(&format!("{LINK}\nnot a link\n{LINK}"));
        assert_eq!((links.kind, links.count, links.host), ("links", 2, None));
        for text in [
            "",
            "hello",
            "ftp://example.org/a",
            "https://a.example.org x",
        ] {
            assert_eq!(super::offer(text).kind, "none", "{text}");
        }
    }

    #[test]
    fn the_installer_language_counts_until_one_is_chosen() {
        let dir = dir();
        let library = open(&dir, Arc::default());
        assert_eq!(library.view().settings.language, Language::En);
        library.suggest_language(Language::Fa).unwrap();
        assert_eq!(library.view().settings.language, Language::Fa);
        let input = SettingsInput {
            mixed_port: 2090,
            start_with_windows: false,
            auto_connect: false,
            strict: None,
            language: Some(Language::En),
        };
        library.save_settings(input.clone()).unwrap();
        library.suggest_language(Language::Fa).unwrap();
        // Absent keeps it.
        let input = SettingsInput {
            language: None,
            ..input
        };
        library.save_settings(input).unwrap();
        let library = open(&dir, Arc::default());
        assert_eq!(library.settings().language, Some(Language::En));
    }

    #[test]
    fn the_autostart_entry_follows_the_settings_at_start() {
        let autostart = Arc::new(FakeAutostart::default());
        let dir = dir();
        let library = open(&dir, autostart.clone());
        library
            .save_settings(SettingsInput {
                mixed_port: 2090,
                start_with_windows: true,
                auto_connect: false,
                strict: None,
                language: None,
            })
            .unwrap();
        // An uninstall before an upgrade removes the entry but not the setting.
        lock(&autostart.0).clear();
        open(&dir, autostart.clone()).sync_autostart();
        assert_eq!(*lock(&autostart.0), [true]);
        // A damaged store shows the setting as off, so the entry has to go.
        std::fs::write(dir.join("data.bin"), "junk").unwrap();
        open(&dir, autostart.clone()).sync_autostart();
        assert_eq!(*lock(&autostart.0), [true, false]);
    }
}
