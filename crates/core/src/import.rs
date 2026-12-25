//! All input is untrusted and holds secrets: sizes are limited, and errors carry only fixed messages, never input.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::links::{MAX_JSON_DEPTH, parse_link, too_deep};
use crate::model::{EngineKind, Group, Profile, Protocol, Security, Transport, Usage};

/// Largest subscription body or pasted text.
const MAX_BYTES: usize = 5 * 1024 * 1024;
const MAX_FAILURES: usize = 200;
/// Largest QR image side in pixels, enough for an 8K screen capture.
const MAX_SIDE: u32 = 8192;
const MAX_IMAGE_BYTES: usize = 32 * 1024 * 1024;
const MAX_IMAGE_ALLOC: u64 = 256 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_FILES: usize = 10_000;
const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_REDIRECTS: usize = 10;
/// Longest header value read from a subscription answer.
const MAX_HEADER: usize = 4096;
const MAX_TITLE: usize = 64;
const MAX_ANNOUNCE: usize = 400;
const MAX_LINK: usize = 500;
/// Largest figure taken as real: what the screen's numbers hold exactly.
const MAX_BYTE_COUNT: u64 = 1 << 53;
/// The last second of year 9999.
const MAX_EXPIRE: u64 = 253_402_300_799;

#[derive(Debug, Default)]
pub struct ImportResult {
    pub profiles: Vec<Profile>,
    pub failures: Vec<(usize, String)>,
    /// From a subscription answer's headers.
    pub usage: Option<Usage>,
    /// The provider's name for the subscription, cleaned.
    pub title: Option<String>,
    pub announce: Option<String>,
    pub announce_url: Option<String>,
}

impl ImportResult {
    fn fail(&mut self, number: usize, reason: impl Into<String>) {
        match self.failures.len() {
            n if n < MAX_FAILURES => self.failures.push((number, reason.into())),
            MAX_FAILURES => self
                .failures
                .push((number, "more entries failed, not listed".into())),
            _ => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportError {
    NothingFound,
    InvalidUrl,
    Network,
    Status(u16),
    TooLarge,
    BadImage,
    NoQrCode,
    Folder,
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NothingFound => f.write_str("no servers found"),
            Self::InvalidUrl => f.write_str("the subscription address is not a web address"),
            Self::Network => f.write_str("could not download the subscription"),
            Self::Status(code) => write!(f, "the subscription server answered {code}"),
            Self::TooLarge => f.write_str("the data is too large"),
            Self::BadImage => f.write_str("could not read the image"),
            Self::NoQrCode => f.write_str("no QR code found in the image"),
            Self::Folder => f.write_str("could not read the Nekoray config folder"),
        }
    }
}

impl std::error::Error for ImportError {}

pub fn parse_many(text: &str) -> ImportResult {
    let mut result = ImportResult::default();
    if text.len() > MAX_BYTES {
        result.fail(0, "input is too large");
        return result;
    }
    let trim = |c: char| c.is_whitespace() || c == '\u{feff}';
    let text = text.trim_matches(trim);
    let decoded = decode_body(text);
    let text = decoded.as_deref().map_or(text, |d| d.trim_matches(trim));
    // Some panels answer with a list of whole configs, one per server.
    if text.starts_with('[') {
        match serde_json::from_str::<Vec<Value>>(text) {
            Ok(configs) => {
                for (index, config) in configs.iter().enumerate() {
                    match custom_profile(&config.to_string()) {
                        Ok(profile) => result.profiles.push(profile),
                        Err(reason) => result.fail(index + 1, reason),
                    }
                }
            }
            Err(_) => result.fail(1, "invalid JSON"),
        }
        return result;
    }
    if text.starts_with('{') {
        match custom_profile(text) {
            Ok(profile) => result.profiles.push(profile),
            Err(reason) => result.fail(1, reason),
        }
        return result;
    }
    for (index, line) in text.lines().enumerate() {
        let line = line.trim_matches(trim);
        if line.is_empty() {
            continue;
        }
        match parse_link(line) {
            Ok(profile) => result.profiles.push(profile),
            Err(error) => result.fail(index + 1, error.to_string()),
        }
    }
    result
}

fn decode_body(text: &str) -> Option<String> {
    let compact: String = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    let bytes = STANDARD_NO_PAD.decode(compact.trim_end_matches('=')).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    (decoded.contains("://") || decoded.trim_start().starts_with('{')).then_some(decoded)
}

fn plain_tcp() -> Transport {
    Transport::Tcp {
        http_host: None,
        http_path: None,
    }
}

fn custom_profile(text: &str) -> Result<Profile, &'static str> {
    let json: Value = serde_json::from_str(text).map_err(|_| "invalid JSON")?;
    if too_deep(&json, MAX_JSON_DEPTH) {
        return Err("JSON is nested too deeply");
    }
    let outbounds = json
        .get("outbounds")
        .and_then(Value::as_array)
        .ok_or("unsupported JSON: no outbounds")?;
    let has = |key: &str| outbounds.iter().any(|o| o.get(key).is_some());
    let (engine, label) = match (has("type"), has("protocol")) {
        (true, false) => (EngineKind::SingBox, "Custom (sing-box)"),
        (false, true) => (EngineKind::Xray, "Custom (Xray)"),
        _ => return Err("unsupported JSON: cannot tell sing-box from Xray"),
    };
    // Mark it here so that skipping certificate checks still needs the user's consent.
    let security = if skips_certificates(&json) {
        Security::Tls {
            sni: None,
            alpn: Vec::new(),
            fingerprint: None,
            insecure: true,
        }
    } else {
        Security::None
    };
    let name = json
        .get("remarks")
        .and_then(Value::as_str)
        .filter(|n| !n.trim().is_empty())
        .unwrap_or(label)
        .to_string();
    Ok(Profile {
        id: Uuid::new_v4(),
        group_id: Uuid::nil(),
        name,
        server: String::new(),
        port: 0,
        protocol: Protocol::Custom { engine, json },
        transport: plain_tcp(),
        security,
        insecure_confirmed: false,
    })
}

/// The caller bounds the nesting, so the recursion is bounded.
pub(crate) fn skips_certificates(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, v)| {
            // Xray matches keys without case.
            let flag =
                key.eq_ignore_ascii_case("insecure") || key.eq_ignore_ascii_case("allowInsecure");
            (flag && !matches!(v, Value::Bool(false) | Value::Null)) || skips_certificates(v)
        }),
        Value::Array(items) => items.iter().any(skips_certificates),
        _ => false,
    }
}

fn is_downgrade(previous: &[reqwest::Url], next: &reqwest::Url) -> bool {
    next.scheme() != "https" && previous.iter().any(|u| u.scheme() == "https")
}

/// Reads `upload=1; download=2; total=3; expire=4`. Anything unusable counts
/// as not sent; `None` if nothing is left.
fn parse_usage(header: &str) -> Option<Usage> {
    if header.len() > MAX_HEADER {
        return None;
    }
    let mut usage = Usage::default();
    for part in header.split(';') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let value = value.trim();
        // Some panels send `1.5e9`.
        let number = value.parse::<u64>().ok().or_else(|| {
            let float = value.parse::<f64>().ok()?;
            (float >= 0.0 && float <= MAX_BYTE_COUNT as f64).then_some(float as u64)
        });
        let bytes = number.filter(|n| *n <= MAX_BYTE_COUNT);
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => usage.upload = bytes,
            "download" => usage.download = bytes,
            "total" => usage.total = bytes,
            "expire" => usage.expire = number.filter(|n| *n <= MAX_EXPIRE).map(|n| n as i64),
            _ => {}
        }
    }
    Some(usage).filter(|u| *u != Usage::default())
}

/// A header holding text, plain or `base64:`, cleaned and cut to `max`
/// characters.
fn parse_text(header: &[u8], max: usize) -> Option<String> {
    if header.len() > MAX_HEADER {
        return None;
    }
    let text = String::from_utf8_lossy(header);
    let text = match text.trim().strip_prefix("base64:") {
        Some(encoded) => {
            let bytes = STANDARD_NO_PAD
                .decode(encoded.trim().trim_end_matches('='))
                .ok()?;
            String::from_utf8_lossy(&bytes).into_owned()
        }
        None => text.into_owned(),
    };
    // Also the invisible marks that reorder the text around them.
    let shown = |c: &char| {
        !c.is_control()
            && !matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    let clean: String = text.chars().filter(shown).collect();
    let text: String = clean.trim().chars().take(max).collect();
    Some(text.trim_end().to_string()).filter(|t| !t.is_empty())
}

/// The address if it is a web one, and nothing else.
pub fn web_link(text: &str) -> Option<String> {
    if text.len() > MAX_LINK {
        return None;
    }
    let url = reqwest::Url::parse(text.trim()).ok()?;
    matches!(url.scheme(), "http" | "https").then(|| url.to_string())
}

/// System proxy settings are never used.
pub async fn fetch_subscription(
    url: &str,
    via_proxy: Option<u16>,
) -> Result<ImportResult, ImportError> {
    let url = reqwest::Url::parse(url.trim()).map_err(|_| ImportError::InvalidUrl)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ImportError::InvalidUrl);
    }
    let redirects = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() > MAX_REDIRECTS
            || is_downgrade(attempt.previous(), attempt.url())
        {
            attempt.error("redirect refused")
        } else {
            attempt.follow()
        }
    });
    // reqwest errors can name the URL, so they are dropped, not wrapped.
    let network = |_: reqwest::Error| ImportError::Network;
    let mut client = crate::http::client()
        .timeout(TIMEOUT)
        .redirect(redirects)
        // A referer would hand the token to the redirect target.
        .referer(false)
        // Panels pick the format by this name. `NekoBox` gets share links, which work in every mode; an unknown name can get whole configs.
        .user_agent(concat!("NekoBox/1.0 Vex/", env!("CARGO_PKG_VERSION")))
        .no_proxy();
    if let Some(port) = via_proxy {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).map_err(network)?;
        client = client.proxy(proxy);
    }
    let client = client.build().map_err(network)?;
    let mut response = client.get(url).send().await.map_err(network)?;
    if !response.status().is_success() {
        return Err(ImportError::Status(response.status().as_u16()));
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_BYTES as u64)
    {
        return Err(ImportError::TooLarge);
    }
    let header = |name: &str| response.headers().get(name).map(|v| v.as_bytes());
    let usage =
        header("subscription-userinfo").and_then(|v| parse_usage(&String::from_utf8_lossy(v)));
    let title = header("profile-title").and_then(|v| parse_text(v, MAX_TITLE));
    let announce = header("announce").and_then(|v| parse_text(v, MAX_ANNOUNCE));
    let announce_url = header("announce-url")
        .and_then(|v| parse_text(v, MAX_LINK + 1))
        .and_then(|v| web_link(&v));
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network)? {
        if body.len() + chunk.len() > MAX_BYTES {
            return Err(ImportError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    // Lossy decoding can grow the text past the limit; such a body is junk.
    Ok(ImportResult {
        usage,
        title,
        announce,
        announce_url,
        ..parse_many(&String::from_utf8_lossy(&body))
    })
}

/// Everything that makes a server the same server: all but ids, name and the
/// user's answer.
pub fn connection_key(p: &Profile) -> String {
    serde_json::json!([p.server, p.port, p.protocol, p.transport, p.security]).to_string()
}

/// The group's new server list. Unchanged servers keep their id and the
/// insecure answer. An empty update is an error, so the old list stays.
///
/// With an empty `old` there is no group to copy: `group_id` stays nil and the
/// caller must set it.
pub fn merge_group(old: &[Profile], new: ImportResult) -> Result<Vec<Profile>, ImportError> {
    if new.profiles.is_empty() {
        return Err(ImportError::NothingFound);
    }
    let mut unused: HashMap<String, VecDeque<&Profile>> = HashMap::new();
    for profile in old {
        unused
            .entry(connection_key(profile))
            .or_default()
            .push_back(profile);
    }
    let group_id = old.first().map(|p| p.group_id);
    let mut merged = new.profiles;
    for profile in &mut merged {
        if let Some(group_id) = group_id {
            profile.group_id = group_id;
        }
        let Some(same) = unused.get_mut(&connection_key(profile)) else {
            continue;
        };
        let index = same.iter().position(|p| p.name == profile.name);
        if let Some(previous) = same.remove(index.unwrap_or(0)) {
            profile.id = previous.id;
            profile.insecure_confirmed = previous.insecure_confirmed;
        }
    }
    Ok(merged)
}

/// The text of the first readable QR code in a PNG or JPEG image.
pub fn decode_qr(image: &[u8]) -> Result<String, ImportError> {
    if image.len() > MAX_IMAGE_BYTES {
        return Err(ImportError::TooLarge);
    }
    let reader = || {
        let mut reader = image::ImageReader::new(Cursor::new(image))
            .with_guessed_format()
            .map_err(|_| ImportError::BadImage)?;
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(MAX_SIDE);
        limits.max_image_height = Some(MAX_SIDE);
        limits.max_alloc = Some(MAX_IMAGE_ALLOC);
        reader.limits(limits);
        Ok::<_, ImportError>(reader)
    };
    // Read the size from the header before any pixel is decoded.
    let (width, height) = reader()?.into_dimensions().map_err(|error| match error {
        image::ImageError::Limits(_) => ImportError::TooLarge,
        _ => ImportError::BadImage,
    })?;
    if width > MAX_SIDE || height > MAX_SIDE {
        return Err(ImportError::TooLarge);
    }
    let pixels = reader()?
        .decode()
        .map_err(|_| ImportError::BadImage)?
        .into_luma_alpha8();
    // Transparent pixels count as white paper.
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(width as usize, height as usize, |x, y| {
            let [luma, alpha] = pixels.get_pixel(x as u32, y as u32).0;
            let (luma, alpha) = (u32::from(luma), u32::from(alpha));
            ((luma * alpha + 255 * (255 - alpha)) / 255) as u8
        });
    prepared
        .detect_grids()
        .iter()
        .find_map(|grid| grid.decode().ok())
        .map(|(_, text)| text)
        .ok_or(ImportError::NoQrCode)
}

pub fn import_nekoray(config_dir: &Path) -> Result<(Vec<Group>, ImportResult), ImportError> {
    let mut result = ImportResult::default();
    let mut groups = Vec::new();
    // Nekoray group number to our group id and profile order.
    let mut by_number: HashMap<u64, (usize, HashMap<u64, usize>)> = HashMap::new();
    let group_dir = config_dir.join("groups");
    for number in numbered_files(&group_dir)? {
        match read_group(&group_dir, number) {
            Ok((id, group, order)) => {
                by_number.insert(id, (groups.len(), order));
                groups.push(group);
            }
            Err(reason) => result.fail(number as usize, format!("group: {reason}")),
        }
    }

    let profile_dir = config_dir.join("profiles");
    let mut found = Vec::new();
    let mut fallback = None;
    for number in numbered_files(&profile_dir)? {
        match read_profile(&profile_dir, number) {
            Ok((gid, mut profile)) => {
                let (group, place) = match by_number.get(&gid) {
                    Some((group, order)) => {
                        (*group, order.get(&number).copied().unwrap_or(usize::MAX))
                    }
                    None => {
                        let group = *fallback.get_or_insert_with(|| {
                            groups.push(new_group("Imported".into(), None));
                            groups.len() - 1
                        });
                        (group, usize::MAX)
                    }
                };
                profile.group_id = groups[group].id;
                found.push(((group, place, number), profile));
            }
            Err(reason) => result.fail(number as usize, reason),
        }
    }
    if found.is_empty() && result.failures.is_empty() {
        return Err(ImportError::NothingFound);
    }
    found.sort_by_key(|(key, _)| *key);
    result.profiles = found.into_iter().map(|(_, profile)| profile).collect();
    Ok((groups, result))
}

/// The numbers of the `<n>.json` files in a folder, in order.
fn numbered_files(dir: &Path) -> Result<Vec<u64>, ImportError> {
    let mut numbers = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|_| ImportError::Folder)? {
        let name = entry.map_err(|_| ImportError::Folder)?.file_name();
        let number = name
            .to_str()
            .and_then(|n| n.strip_suffix(".json"))
            .and_then(|n| n.parse::<u64>().ok().filter(|v| v.to_string() == n));
        if let Some(number) = number {
            if numbers.len() == MAX_FILES {
                return Err(ImportError::TooLarge);
            }
            numbers.push(number);
        }
    }
    numbers.sort_unstable();
    Ok(numbers)
}

fn read_object(dir: &Path, number: u64) -> Result<Map<String, Value>, &'static str> {
    let file = File::open(dir.join(format!("{number}.json"))).map_err(|_| "unreadable file")?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "unreadable file")?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err("file is too large");
    }
    serde_json::from_slice(&bytes).map_err(|_| "invalid JSON")
}

fn new_group(name: String, subscription_url: Option<String>) -> Group {
    Group {
        id: Uuid::new_v4(),
        name,
        subscription_url,
        update_hours: None,
        last_update: None,
        auto_name: false,
        usage: None,
        announce: None,
        announce_url: None,
    }
}

type GroupFile = (u64, Group, HashMap<u64, usize>);

fn read_group(dir: &Path, number: u64) -> Result<GroupFile, &'static str> {
    let json = read_object(dir, number)?;
    let id = json.get("id").and_then(Value::as_u64).unwrap_or(number);
    let name = json
        .get("name")
        .and_then(Value::as_str)
        .filter(|n| !n.trim().is_empty())
        .map_or_else(|| format!("Group {id}"), String::from);
    let url = json
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(String::from);
    let order = json
        .get("order")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .enumerate()
        .map(|(place, profile)| (profile, place))
        .collect();
    Ok((id, new_group(name, url), order))
}

/// Nekoray settings Vex reads or knows to be harmless. Any other setting
/// that is switched on makes the profile fail.
const BEAN_KEYS: &[&str] = &[
    "_v", "addr", "port", "name", "pass", "id", "aid", "sec", "method", "flow", "stream", "plugin",
    "uot", "mux_s", "c_cfg", "c_out",
];
const STREAM_KEYS: &[&str] = &[
    "net", "sec", "sni", "host", "path", "h_type", "insecure", "ed_len", "ed_name", "alpn", "utls",
    "pbk", "sid", "spx", "pac_enc", "cert",
];

fn is_unset(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(on) => !on,
        Value::Number(n) => n.as_u64() == Some(0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

fn text<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a str, &'static str> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(""),
        Some(Value::String(s)) => Ok(s),
        Some(_) => Err("invalid text value"),
    }
}

fn number(map: &Map<String, Value>, key: &str) -> Result<u64, &'static str> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(v) => v.as_u64().ok_or("invalid number"),
    }
}

fn flag(map: &Map<String, Value>, key: &str) -> Result<bool, &'static str> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(v) => v.as_bool().ok_or("invalid yes/no value"),
    }
}

/// Checks a Nekoray profile, then writes it as a share link for `parse_link`,
/// so that both imports accept and reject the same connections.
fn read_profile(dir: &Path, file: u64) -> Result<(u64, Profile), String> {
    let json = read_object(dir, file)?;
    let kind = text(&json, "type")?;
    if !matches!(kind, "vless" | "vmess" | "trojan" | "shadowsocks") {
        return Err("unsupported profile type".into());
    }
    let gid = number(&json, "gid")?;
    let bean = json
        .get("bean")
        .and_then(Value::as_object)
        .ok_or("missing server data")?;
    let empty = Map::new();
    let stream = match bean.get("stream") {
        None | Some(Value::Null) => &empty,
        Some(v) => v.as_object().ok_or("invalid stream settings")?,
    };
    let unknown = |map: &Map<String, Value>, known: &[&str]| {
        map.iter()
            .any(|(k, v)| !known.contains(&k.as_str()) && !is_unset(v))
    };
    if unknown(bean, BEAN_KEYS) || unknown(stream, STREAM_KEYS) {
        return Err("unsupported setting".into());
    }
    if !text(bean, "c_cfg")?.is_empty() || !text(bean, "c_out")?.is_empty() {
        return Err("unsupported custom settings".into());
    }
    // 0 follows the global setting, 2 is off.
    if !matches!(number(bean, "mux_s")?, 0 | 2) {
        return Err("unsupported multiplex".into());
    }
    if !text(bean, "plugin")?.is_empty() {
        return Err("unsupported plugin".into());
    }
    if number(bean, "uot")? != 0 {
        return Err("unsupported UDP over TCP".into());
    }
    if !matches!(text(stream, "pac_enc")?, "" | "xudp") {
        return Err("unsupported packet encoding".into());
    }
    if !text(stream, "cert")?.is_empty() {
        return Err("unsupported certificate pin".into());
    }
    let flow = text(bean, "flow")?;
    if !flow.is_empty() && kind != "vless" {
        return Err("unsupported flow".into());
    }

    let port = u16::try_from(number(bean, "port")?)
        .ok()
        .filter(|p| *p != 0)
        .ok_or("missing or invalid port")?;
    let server = text(bean, "addr")?;
    let server = server
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(server);
    // Unchanged servers keep their id and the insecure answer. An empty update is an error, so the old list stays.
    // With an empty `old`, `group_id` stays nil and the caller must set it.
    if server.is_empty()
        || server.contains(|c: char| "@/\\?#%[]".contains(c) || c.is_whitespace() || c.is_control())
    {
        return Err("missing or invalid server".into());
    }
    let name = text(bean, "name")?;

    let network = text(stream, "net")?;
    let network = if network.is_empty() { "tcp" } else { network };
    let header = if network == "tcp" {
        text(stream, "h_type")?
    } else {
        ""
    };
    let http = header == "http";
    let takes_host = http || matches!(network, "ws" | "httpupgrade" | "xhttp");
    let host = if takes_host {
        text(stream, "host")?
    } else {
        ""
    };
    let path = text(stream, "path")?;
    let early_data = if network == "ws" {
        number(stream, "ed_len")?
    } else {
        0
    };
    if early_data > u64::from(u32::MAX) {
        return Err("invalid number".into());
    }
    if early_data > 0 && text(stream, "ed_name")? != "Sec-WebSocket-Protocol" {
        return Err("unsupported early data header".into());
    }
    let early_data = match early_data {
        0 => String::new(),
        n => n.to_string(),
    };

    let public_key = text(stream, "pbk")?;
    // A public key means Reality, also when `sec` is left unset. It must never
    // end up without TLS.
    let security = match (text(stream, "sec")?, public_key.is_empty()) {
        ("" | "none", true) => "none",
        ("tls", true) => "tls",
        ("reality", _) | ("" | "tls", false) => "reality",
        _ => return Err("unsupported security".into()),
    };
    let tls = |key: &str| {
        if security == "none" {
            Ok("")
        } else {
            text(stream, key)
        }
    };
    let (sni, alpn, fingerprint) = (tls("sni")?, tls("alpn")?, tls("utls")?);
    let insecure = if security == "tls" && flag(stream, "insecure")? {
        "1"
    } else {
        ""
    };
    let (short_id, spider_x) = (tls("sid")?, tls("spx")?);
    if short_id.contains(',') {
        return Err("unsupported short id list".into());
    }

    let encode = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
    let address = if server.contains(':') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    };
    let query = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| format!("{k}={}", encode(v)))
            .collect::<Vec<_>>()
            .join("&")
    };
    let link = match kind {
        "shadowsocks" => {
            if network != "tcp" || http || security != "none" {
                return Err("unsupported Shadowsocks transport".into());
            }
            format!(
                "ss://{}:{}@{address}#{}",
                encode(text(bean, "method")?),
                encode(text(bean, "pass")?),
                encode(name)
            )
        }
        "vmess" => {
            let mut vmess = serde_json::json!({
                "add": server, "port": port, "ps": name,
                "id": text(bean, "id")?, "aid": number(bean, "aid")?, "scy": text(bean, "sec")?,
                "net": network, "type": header, "host": host, "path": path,
                "tls": security, "sni": sni, "alpn": alpn, "fp": fingerprint,
                "allowInsecure": insecure, "pbk": public_key, "sid": short_id, "spx": spider_x,
            });
            // `ed_len` wins over `ed=` in the path, as in Nekoray.
            if !early_data.is_empty() {
                let joint = if path.contains('?') { '&' } else { '?' };
                vmess["path"] = format!("{path}{joint}ed={early_data}").into();
            }
            format!("vmess://{}", STANDARD.encode(vmess.to_string()))
        }
        _ => {
            let query = query(&[
                ("type", network),
                ("headerType", header),
                ("host", host),
                ("path", path),
                ("serviceName", if network == "grpc" { path } else { "" }),
                ("ed", &early_data),
                ("security", security),
                ("sni", sni),
                ("alpn", alpn),
                ("fp", fingerprint),
                ("allowInsecure", insecure),
                ("pbk", public_key),
                ("sid", short_id),
                ("spx", spider_x),
                ("flow", flow),
            ]);
            format!(
                "{kind}://{}@{address}?{query}#{}",
                encode(text(bean, "pass")?),
                encode(name)
            )
        }
    };
    let profile = parse_link(&link).map_err(|e| e.to_string())?;
    Ok((gid, profile))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;
    use uuid::Uuid;

    use super::*;
    use crate::model::{EngineKind, Protocol, Security, Transport};

    const A: &str = "trojan://pw@a.example.com:443#a";
    const B: &str = "vless://11111111-1111-1111-1111-111111111111@b.example.com:443?security=tls#b";

    fn names(r: &ImportResult) -> Vec<&str> {
        r.profiles.iter().map(|p| p.name.as_str()).collect()
    }

    #[test]
    fn base64_body_and_plain_lines_match() {
        let plain = format!("\u{feff}{A}\r\n\r\n  {B}  \r\n");
        let plain = parse_many(&plain);
        assert_eq!(names(&plain), ["a", "b"]);
        let body = format!("{A}\n{B}\n");
        let mut wrapped = STANDARD.encode(&body);
        wrapped.insert(20, '\n');
        for encoded in [wrapped, URL_SAFE_NO_PAD.encode(&body)] {
            let r = parse_many(&encoded);
            assert_eq!(names(&r), ["a", "b"]);
            assert!(r.failures.is_empty());
        }
    }

    #[test]
    fn bad_line_is_reported_with_number_and_others_import() {
        let r = parse_many(&format!(
            "{A}\nnot a link secret-token\n\ntrojan://secret-token@h.com\n{B}"
        ));
        assert_eq!(names(&r), ["a", "b"]);
        let numbers: Vec<usize> = r.failures.iter().map(|f| f.0).collect();
        assert_eq!(numbers, [2, 4]);
        assert!(r.failures.iter().all(|f| !f.1.contains("secret-token")));
    }

    #[test]
    fn failures_and_input_are_bounded() {
        let r = parse_many(&"x\n".repeat(100_000));
        assert!(r.profiles.is_empty() && r.failures.len() <= 201);
        let r = parse_many(&"x".repeat(MAX_BYTES + 1));
        assert!(r.profiles.is_empty() && r.failures.len() == 1);
    }

    #[test]
    fn json_body_becomes_custom() {
        for (key, engine) in [
            ("type", EngineKind::SingBox),
            ("protocol", EngineKind::Xray),
        ] {
            let config = json!({ "outbounds": [{ key: "direct" }] });
            for body in [config.to_string(), STANDARD.encode(config.to_string())] {
                let r = parse_many(&body);
                assert_eq!(r.profiles.len(), 1);
                let p = &r.profiles[0];
                assert_eq!(
                    p.protocol,
                    Protocol::Custom {
                        engine,
                        json: config.clone()
                    }
                );
                assert_eq!((p.server.as_str(), p.port), ("", 0));
                assert_eq!(p.security, Security::None);
            }
        }
        for bad in [
            r#"{"a":1}"#,
            r#"{"outbounds":[]}"#,
            r#"{"outbounds":[{"type":"a"},{"protocol":"b"}]}"#,
            r#"{"outbounds":"#,
            r#"[{"outbounds":[]}]"#,
        ] {
            let r = parse_many(bad);
            assert!(r.profiles.is_empty(), "{bad}");
            assert_eq!(r.failures.len(), 1, "{bad}");
        }
    }

    #[test]
    fn a_list_of_configs_gives_one_profile_each() {
        let config = |name: &str| json!({"remarks": name, "outbounds": [{"protocol": "vmess"}]});
        let r = parse_many(&json!([config("a"), {"outbounds": []}, config("b")]).to_string());
        let names: Vec<_> = r.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        assert_eq!(r.failures.len(), 1);
        assert_eq!(r.failures[0].0, 2);
    }

    #[test]
    fn insecure_custom_config_is_marked_unconfirmed() {
        let r = parse_many(
            r#"{"outbounds":[{"protocol":"trojan","streamSettings":{"tlsSettings":{"allowInsecure":true}}}]}"#,
        );
        let p = &r.profiles[0];
        assert!(matches!(p.security, Security::Tls { insecure: true, .. }));
        assert!(!p.insecure_confirmed);
    }

    #[test]
    fn deeply_nested_custom_config_is_a_failure() {
        // `levels` containers in total, the top object included.
        let config = |levels: usize| {
            format!(
                r#"{{"outbounds":[{{"type":"direct"}}],"x":{}{}}}"#,
                "[".repeat(levels - 1),
                "]".repeat(levels - 1)
            )
        };
        assert_eq!(parse_many(&config(MAX_JSON_DEPTH)).profiles.len(), 1);
        for levels in [MAX_JSON_DEPTH + 1, 126, 5000] {
            let r = parse_many(&config(levels));
            assert!(r.profiles.is_empty(), "{levels}");
            assert_eq!(r.failures.len(), 1, "{levels}");
        }
    }

    #[test]
    fn merge_keeps_old_when_new_is_empty() {
        let old = parse_many(A).profiles;
        for body in ["<!DOCTYPE html>\n<html><body>Error 502</body></html>", ""] {
            assert_eq!(
                merge_group(&old, parse_many(body)),
                Err(ImportError::NothingFound)
            );
        }
    }

    #[test]
    fn merge_keeps_ids_of_unchanged_servers() {
        let group = Uuid::new_v4();
        let mut old = parse_many(&format!(
            "{A}\n{B}\ntrojan://pw@i.example.com:443?allowInsecure=1#i"
        ))
        .profiles;
        for p in &mut old {
            p.group_id = group;
        }
        old[2].insecure_confirmed = true;
        let new = parse_many(
            "trojan://pw@i.example.com:443?allowInsecure=1#i\n\
             trojan://pw@a.example.com:443#renamed\n\
             trojan://other@a.example.com:443#a",
        );
        let merged = merge_group(&old, new).unwrap();
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].id, old[2].id);
        assert!(merged[0].insecure_confirmed);
        assert_eq!(merged[1].id, old[0].id);
        assert_eq!(merged[1].name, "renamed");
        assert!(old.iter().all(|p| p.id != merged[2].id));
        assert!(!merged[2].insecure_confirmed);
        assert!(merged.iter().all(|p| p.group_id == group));
    }

    fn fixture() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nekoray")
    }

    #[test]
    fn nekoray_fixture_imports() {
        let (groups, r) = import_nekoray(&fixture()).unwrap();
        assert_eq!(r.failures, []);
        assert_eq!(r.profiles.len(), 5);
        let group_names: Vec<&str> = groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(group_names, ["Manual", "Made Up Sub"]);
        assert_eq!(groups[0].subscription_url, None);
        assert_eq!(
            groups[1].subscription_url.as_deref(),
            Some("https://sub.example.com/made-up-token")
        );
        assert_eq!(
            names(&r),
            ["تروجان 🚀", "vless ws", "vless xhttp", "vmess http", "ss"]
        );
        let p = &r.profiles;
        assert!(p[..2].iter().all(|p| p.group_id == groups[0].id));
        assert!(p[2..].iter().all(|p| p.group_id == groups[1].id));
        assert_eq!(
            p[0].protocol,
            Protocol::Trojan {
                password: "made@up:pass/word?#".into()
            }
        );
        assert_eq!(
            p[1].transport,
            Transport::Ws {
                path: "/ws".into(),
                host: Some("host.example.com".into()),
                early_data: 2048
            }
        );
        assert!(matches!(
            p[1].security,
            Security::Tls { ref sni, insecure: false, .. } if sni.as_deref() == Some("sni.example.com")
        ));
        assert!(matches!(p[2].transport, Transport::Xhttp { ref path, .. } if path == "/x"));
        assert_eq!(
            p[3].transport,
            Transport::Tcp {
                http_host: Some("cdn.example.com".into()),
                http_path: Some("/h".into())
            }
        );
        assert_eq!(p[3].security, Security::None);
        assert_eq!((p[4].server.as_str(), p[4].port), ("2001:db8::1", 8388));
    }

    struct Folder(PathBuf);

    impl Folder {
        fn new(profiles: &[String]) -> Self {
            let dir = std::env::temp_dir().join(format!("vex-test-{}", Uuid::new_v4()));
            std::fs::create_dir_all(dir.join("groups")).unwrap();
            std::fs::create_dir_all(dir.join("profiles")).unwrap();
            std::fs::write(dir.join("groups/0.json"), r#"{"id":0,"name":"g"}"#).unwrap();
            for (i, text) in profiles.iter().enumerate() {
                std::fs::write(dir.join(format!("profiles/{i}.json")), text).unwrap();
            }
            Folder(dir)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn entry(kind: &str, bean: serde_json::Value, stream: serde_json::Value) -> String {
        let mut base = json!({"addr":"h.example.com","port":443,"pass":"secret-token",
            "id":"secret-token","method":"aes-256-gcm"});
        base.as_object_mut()
            .unwrap()
            .extend(bean.as_object().unwrap().clone());
        base["stream"] = stream;
        json!({"type":kind,"gid":0,"bean":base}).to_string()
    }

    #[test]
    fn nekoray_insecure_stays_unconfirmed() {
        let dir = Folder::new(&[entry(
            "trojan",
            json!({}),
            json!({"net":"tcp","sec":"tls","insecure":true}),
        )]);
        let (_, r) = import_nekoray(&dir.0).unwrap();
        let p = &r.profiles[0];
        assert!(matches!(p.security, Security::Tls { insecure: true, .. }));
        assert!(!p.insecure_confirmed);
    }

    #[test]
    fn nekoray_what_cannot_be_honoured_fails() {
        let none = || json!({});
        let tls = |extra: serde_json::Value| {
            let mut s = json!({"net":"tcp","sec":"tls"});
            s.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            s
        };
        let cases = vec![
            entry(
                "custom",
                json!({"core":"internal","config_simple":"{}"}),
                none(),
            ),
            entry("hysteria2", none(), none()),
            entry("chain", none(), none()),
            entry("trojan", none(), tls(json!({"net":"kcp"}))),
            entry("trojan", none(), tls(json!({"net":"http"}))),
            entry("trojan", none(), tls(json!({"sec":"xtls"}))),
            entry("trojan", none(), tls(json!({"cert":"PEM"}))),
            entry("trojan", none(), tls(json!({"unknown_setting":"x"}))),
            entry("trojan", json!({"c_out":"{}"}), tls(none())),
            entry("trojan", json!({"c_cfg":"{}"}), tls(none())),
            entry("trojan", json!({"mux_s":1}), tls(none())),
            entry("trojan", json!({"flow":"xtls-rprx-vision"}), tls(none())),
            entry("trojan", json!({"addr":"h.com:1@evil.com"}), tls(none())),
            entry("trojan", json!({"port":"443"}), tls(none())),
            entry("trojan", json!({"port":70000}), tls(none())),
            entry("trojan", json!({"pass":""}), tls(none())),
            entry("vless", none(), tls(json!({"net":"ws","ed_len":2048}))),
            entry("vless", none(), tls(json!({"pac_enc":"packetaddr"}))),
            entry("vless", none(), tls(json!({"pbk":"K","sid":"ab,cd"}))),
            entry("shadowsocks", json!({"plugin":"obfs-local"}), none()),
            entry("shadowsocks", json!({"uot":2}), none()),
            entry("shadowsocks", none(), tls(none())),
            "secret-token".to_string(),
            "[]".to_string(),
        ];
        let dir = Folder::new(&cases);
        let (_, r) = import_nekoray(&dir.0).unwrap();
        let imported: Vec<&str> = names(&r);
        assert!(imported.is_empty(), "{:?}", r.profiles);
        assert_eq!(r.failures.len(), cases.len());
        assert!(r.failures.iter().all(|f| !f.1.contains("secret-token")));
    }

    #[test]
    fn nekoray_reality_maps() {
        let dir = Folder::new(&[entry(
            "vless",
            json!({"flow":"xtls-rprx-vision","mux_s":2}),
            json!({"net":"tcp","sec":"tls","sni":"a.com","pbk":"PUB","sid":"ab","spx":"/","utls":"firefox"}),
        )]);
        let (_, r) = import_nekoray(&dir.0).unwrap();
        assert_eq!(r.failures, []);
        assert_eq!(
            r.profiles[0].security,
            Security::Reality {
                sni: "a.com".into(),
                public_key: "PUB".into(),
                short_id: "ab".into(),
                fingerprint: "firefox".into(),
                spider_x: "/".into(),
                mldsa65_verify: None
            }
        );
    }

    #[test]
    fn nekoray_missing_folder_errors() {
        let missing = std::env::temp_dir().join(format!("vex-none-{}", Uuid::new_v4()));
        assert_eq!(import_nekoray(&missing).err(), Some(ImportError::Folder));
    }

    #[test]
    fn nekoray_public_key_never_imports_without_reality() {
        let creds = json!({"pass":"secret-token","id":"11111111-1111-1111-1111-111111111111"});
        let cases = vec![
            entry(
                "vless",
                creds.clone(),
                json!({"net":"tcp","pbk":"PUB","sni":"a.com","sid":"ab","spx":"/s","utls":"firefox"}),
            ),
            entry(
                "trojan",
                creds.clone(),
                json!({"net":"tcp","sec":"","pbk":"PUB","sni":"a.com","sid":"ab","spx":"/s","utls":"firefox"}),
            ),
            entry(
                "vmess",
                creds.clone(),
                json!({"net":"tcp","pbk":"PUB","sni":"a.com","sid":"ab","spx":"/s","utls":"firefox"}),
            ),
        ];
        let dir = Folder::new(&cases);
        let (_, r) = import_nekoray(&dir.0).unwrap();
        assert_eq!(r.failures, []);
        assert_eq!(r.profiles.len(), 3);
        for p in &r.profiles {
            assert_eq!(
                p.security,
                Security::Reality {
                    sni: "a.com".into(),
                    public_key: "PUB".into(),
                    short_id: "ab".into(),
                    fingerprint: "firefox".into(),
                    spider_x: "/s".into(),
                    mldsa65_verify: None
                }
            );
        }

        let mut cases: Vec<String> = ["vless", "trojan", "vmess"]
            .map(|kind| {
                entry(
                    kind,
                    creds.clone(),
                    json!({"net":"tcp","sec":"none","pbk":"PUB"}),
                )
            })
            .to_vec();
        for sec in ["", "none", "tls", "reality"] {
            cases.push(entry(
                "shadowsocks",
                json!({}),
                json!({"net":"tcp","sec":sec,"pbk":"PUB"}),
            ));
        }
        let dir = Folder::new(&cases);
        let (_, r) = import_nekoray(&dir.0).unwrap();
        assert!(r.profiles.is_empty(), "{:?}", r.profiles);
        assert_eq!(r.failures.len(), cases.len());
    }

    #[test]
    fn nekoray_h_type_none_and_alpn() {
        let creds = json!({"pass":"pw","id":"11111111-1111-1111-1111-111111111111"});
        let stream = json!({"net":"tcp","h_type":"none","host":"x.com","path":"/x","sec":"tls","alpn":"h2,http/1.1"});
        let cases = ["vless", "trojan", "vmess"].map(|k| entry(k, creds.clone(), stream.clone()));
        let dir = Folder::new(&cases);
        let (_, r) = import_nekoray(&dir.0).unwrap();
        assert_eq!(r.failures, []);
        assert_eq!(r.profiles.len(), 3);
        for p in &r.profiles {
            assert_eq!(p.transport, plain_tcp());
            assert!(matches!(
                p.security,
                Security::Tls { ref alpn, .. } if alpn == &["h2", "http/1.1"]
            ));
        }
    }

    fn png(image: image::GrayImage) -> Vec<u8> {
        let mut out = std::io::Cursor::new(Vec::new());
        image.write_to(&mut out, image::ImageFormat::Png).unwrap();
        out.into_inner()
    }

    #[test]
    fn usage_header_keeps_what_was_sent() {
        let usage = parse_usage("upload=1; download=20;total=300; expire=1800000000").unwrap();
        assert_eq!(
            usage,
            Usage {
                upload: Some(1),
                download: Some(20),
                total: Some(300),
                expire: Some(1_800_000_000),
            }
        );
        // Zero means unlimited, so it is kept apart from a missing field.
        let usage = parse_usage("total=0; expire=").unwrap();
        assert_eq!(
            (usage.total, usage.expire, usage.upload),
            (Some(0), None, None)
        );
        assert_eq!(
            parse_usage("Download = 1.5e3").unwrap().download,
            Some(1500)
        );
    }

    #[test]
    fn hostile_usage_header_values_are_dropped() {
        for header in [
            "",
            "garbage",
            ";;;===",
            "upload=-1; total=NaN; expire=inf",
            "upload=1e40; download=99999999999999999999999; expire=999999999999999",
        ] {
            assert_eq!(parse_usage(header), None, "{header}");
        }
        assert_eq!(parse_usage(&"total=1;".repeat(1000)), None);
        let usage = parse_usage("upload=x; total=5").unwrap();
        assert_eq!((usage.upload, usage.total), (None, Some(5)));
    }

    #[test]
    fn profile_title_is_decoded_cleaned_and_capped() {
        assert_eq!(
            parse_text(b"My plan", MAX_TITLE).as_deref(),
            Some("My plan")
        );
        let encoded = format!(
            "base64:{}",
            STANDARD.encode("Plan \u{1F680}\r\n\u{7}x\u{202e}")
        );
        assert_eq!(
            parse_text(encoded.as_bytes(), MAX_TITLE).as_deref(),
            Some("Plan \u{1F680}x")
        );
        assert_eq!(
            parse_text("é".repeat(500).as_bytes(), MAX_TITLE)
                .unwrap()
                .chars()
                .count(),
            64
        );
        for junk in [&b""[..], b"   ", b"base64:!!!", b"base64:"] {
            assert_eq!(parse_text(junk, MAX_TITLE), None);
        }
        assert_eq!(parse_text(&[b'a'; 5000], MAX_TITLE), None);
    }

    #[tokio::test]
    async fn subscription_headers_come_with_the_servers() {
        let headers = "subscription-userinfo: upload=1; download=2; total=3; expire=4\r\nprofile-title: base64:UGxhbg==";
        let response = format!(
            "HTTP/1.1 200 OK\r\n{headers}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{A}",
            A.len()
        );
        let r = fetch(response.into_bytes()).await.unwrap();
        assert_eq!(names(&r), ["a"]);
        assert_eq!(r.title.as_deref(), Some("Plan"));
        assert_eq!(r.usage.unwrap().total, Some(3));

        let r = fetch(ok(A)).await.unwrap();
        assert_eq!((r.title, r.usage), (None, None));
        assert_eq!((r.announce, r.announce_url), (None, None));
    }

    #[tokio::test]
    async fn the_announcement_is_cleaned_and_its_link_must_be_web() {
        let answer = |headers: &str| {
            format!(
                "HTTP/1.1 200 OK\r\n{headers}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{A}",
                A.len()
            )
            .into_bytes()
        };
        let r = fetch(answer(
            "announce: base64:SGVsbG8=\r\nannounce-url: https://example.com/news",
        ))
        .await
        .unwrap();
        assert_eq!(r.announce.as_deref(), Some("Hello"));
        assert_eq!(r.announce_url.as_deref(), Some("https://example.com/news"));

        let long = format!("announce: {}", "a".repeat(2000));
        let r = fetch(answer(&long)).await.unwrap();
        assert_eq!(r.announce.unwrap().chars().count(), MAX_ANNOUNCE);

        for link in [
            "javascript:alert(1)",
            "file:///c:/x.exe",
            "tg://join",
            "news",
        ] {
            let r = fetch(answer(&format!("announce-url: {link}")))
                .await
                .unwrap();
            assert_eq!(r.announce_url, None, "{link}");
        }
        assert_eq!(web_link(&format!("https://a.io/{}", "x".repeat(600))), None);
    }

    #[test]
    fn qr_png_decodes() {
        let code = qrcode::QrCode::new(A).unwrap();
        let width = code.width() as u32;
        let dark = code.to_colors();
        let scale = 6;
        let side = (width + 8) * scale;
        let image = image::GrayImage::from_fn(side, side, |x, y| {
            let (mx, my) = ((x / scale).wrapping_sub(4), (y / scale).wrapping_sub(4));
            let is_dark =
                mx < width && my < width && dark[(my * width + mx) as usize] == qrcode::Color::Dark;
            image::Luma([if is_dark { 0 } else { 255 }])
        });
        assert_eq!(decode_qr(&png(image)).as_deref(), Ok(A));
    }

    #[test]
    fn qr_bad_input_errors() {
        assert_eq!(decode_qr(b"not an image"), Err(ImportError::BadImage));
        assert_eq!(decode_qr(b""), Err(ImportError::BadImage));
        let blank = png(image::GrayImage::from_pixel(50, 50, image::Luma([255])));
        assert_eq!(decode_qr(&blank), Err(ImportError::NoQrCode));
        let wide = png(image::GrayImage::new(MAX_SIDE + 1, 1));
        assert_eq!(decode_qr(&wide), Err(ImportError::TooLarge));
        let huge = vec![0; MAX_IMAGE_BYTES + 1];
        assert_eq!(decode_qr(&huge), Err(ImportError::TooLarge));
    }

    /// Nekoray settings we read or know to be harmless. Any other enabled setting fails the profile.
    fn serve(response: Vec<u8>) -> (u16, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 4096];
            let n = stream.read(&mut request).unwrap();
            // Goes through `parse_link`, so both imports accept and reject the same connections.
            let _ = stream.write_all(&response);
            String::from_utf8_lossy(&request[..n]).into_owned()
        });
        (port, handle)
    }

    fn ok(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    async fn fetch(response: Vec<u8>) -> Result<ImportResult, ImportError> {
        let (port, _server) = serve(response);
        fetch_subscription(&format!("http://127.0.0.1:{port}/secret-token"), None).await
    }

    #[tokio::test]
    async fn subscription_is_fetched_directly_and_through_the_local_proxy() {
        let r = fetch(ok(&STANDARD.encode(A))).await.unwrap();
        assert_eq!(names(&r), ["a"]);

        let (port, server) = serve(ok(A));
        let r = fetch_subscription("http://sub.invalid/secret-token", Some(port))
            .await
            .unwrap();
        assert_eq!(names(&r), ["a"]);
        let request = server.join().unwrap();
        assert!(request.starts_with("GET http://sub.invalid/secret-token "));
    }

    #[tokio::test]
    async fn subscription_body_is_limited_while_reading() {
        let declared = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_BYTES + 1
        );
        assert_eq!(
            fetch(declared.into_bytes()).await.err(),
            Some(ImportError::TooLarge)
        );
        // No length header: only counting while reading can stop this.
        let mut endless = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        endless.resize(endless.len() + MAX_BYTES + 1, b'x');
        assert_eq!(fetch(endless).await.err(), Some(ImportError::TooLarge));
    }

    /// A cut-off download must not pass as a shorter server list.
    #[tokio::test]
    async fn subscription_cut_off_body_errors() {
        let length = format!("HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{A}\n");
        let chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{A}\n\r\n",
            A.len() + 1
        );
        for response in [length, chunked] {
            assert_eq!(
                fetch(response.into_bytes()).await.err(),
                Some(ImportError::Network)
            );
        }
    }

    #[tokio::test]
    async fn subscription_errors_do_not_carry_the_url() {
        let not_found = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
        let error = fetch(not_found).await.err().unwrap();
        assert_eq!(error, ImportError::Status(404));
        for url in [
            "file:///secret-token",
            "secret-token",
            "http://127.0.0.1:1/secret-token",
        ] {
            let error = fetch_subscription(url, None).await.err().unwrap();
            let shown = format!("{error} {error:?}");
            assert!(!shown.contains("secret-token"), "{shown}");
        }
    }

    #[test]
    fn https_never_redirects_to_http() {
        let url = |s: &str| reqwest::Url::parse(s).unwrap();
        let https = [url("https://a.com")];
        assert!(is_downgrade(&https, &url("http://a.com")));
        assert!(is_downgrade(
            &[url("http://a.com"), url("https://b.com")],
            &url("http://c.com")
        ));
        assert!(!is_downgrade(&https, &url("https://b.com")));
        assert!(!is_downgrade(&[url("http://a.com")], &url("https://a.com")));
        assert!(!is_downgrade(&[url("http://a.com")], &url("http://b.com")));
    }
}
