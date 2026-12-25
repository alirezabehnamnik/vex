//! Looks for a newer release on GitHub, downloads it, and checks that it was
//! signed with Vex's own key. Installing is up to the program.

use std::time::Duration;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use minisign_verify::{PublicKey, Signature};
use reqwest::redirect::Policy;
use serde::Deserialize;
use serde_json::Value;
use url::Url;

/// Where Vex is released, as `owner/name`.
macro_rules! repo {
    () => {
        "alirezabehnamnik/vex"
    };
}

pub const PROJECT_PAGE: &str = concat!("https://github.com/", repo!());
/// The page to open. It is never taken from GitHub's answer.
pub const RELEASE_PAGE: &str = concat!("https://github.com/", repo!(), "/releases/latest");
/// What the latest release has for each system.
pub const LATEST: &str = concat!(
    "https://github.com/",
    repo!(),
    "/releases/latest/download/latest.json"
);
/// The files of all releases are below this.
const FILES: &str = concat!("https://github.com/", repo!(), "/releases/download/");
/// The public half of the key that releases are signed with.
pub const KEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDQxNUE3RjFERTVCRUE4NEEKUldSS3FMN2xIWDlhUVNQR3F1R0VhUUFpaEt1L0FSTU00Q01GQUUyTEhCbDlqNnh1cS9kU2lTZlcK";

const SYSTEM: &str = if cfg!(target_os = "android") {
    "android-aarch64"
} else {
    "windows-x86_64"
};

/// To connect, and between two pieces of an answer. A download as a whole may
/// take as long as it needs.
const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_LIST: usize = 1024 * 1024;
const MAX_FILE: usize = 300 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum UpdateError {
    /// No release, no answer, or one that cannot be read.
    Network,
    /// A file from elsewhere, or one that Vex's key did not sign.
    NotGenuine,
}

/// A release above this version, with a file for this system.
#[derive(Debug, PartialEq)]
pub struct Release {
    pub version: String,
    /// The whole answer, for Tauri's updater.
    pub list: Value,
    url: String,
    signature: String,
}

#[derive(Deserialize)]
struct File {
    url: String,
    signature: String,
}

/// The latest release if it is newer than this one. Asks through the local
/// proxy on `127.0.0.1:via_proxy` first, if there is one, and then directly.
pub async fn newer_release(via_proxy: Option<u16>) -> Result<Option<Release>, UpdateError> {
    let list = get(LATEST, via_proxy, MAX_LIST, |_| ()).await?;
    read(&list, env!("CARGO_PKG_VERSION"))
}

/// The file of `release`, checked. `progress` is called with each full percent.
pub async fn download(
    release: &Release,
    via_proxy: Option<u16>,
    progress: impl FnMut(u8),
) -> Result<Vec<u8>, UpdateError> {
    if !is_file_of(&release.url, &release.version) {
        return Err(UpdateError::NotGenuine);
    }
    let file = get(&release.url, via_proxy, MAX_FILE, progress).await?;
    if !is_signed(&file, &release.signature, KEY, &release.version) {
        return Err(UpdateError::NotGenuine);
    }
    Ok(file)
}

fn read(list: &[u8], current: &str) -> Result<Option<Release>, UpdateError> {
    let bad = |_| UpdateError::Network;
    let list: Value = serde_json::from_slice(list).map_err(bad)?;
    let version = list["version"].as_str().unwrap_or_default();
    let Some(version) = newer(version, current).ok_or(UpdateError::Network)? else {
        return Ok(None);
    };
    // A release may be for the other system only.
    let Some(file) = list["platforms"].get(SYSTEM) else {
        return Ok(None);
    };
    let File { url, signature } = File::deserialize(file).map_err(bad)?;
    Ok(Some(Release {
        version,
        list,
        url,
        signature,
    }))
}

/// Whether `url` is a file of Vex's own release `version`.
fn is_file_of(url: &str, version: &str) -> bool {
    url.strip_prefix(FILES)
        .and_then(|rest| {
            rest.strip_prefix('v')?
                .strip_prefix(version)?
                .strip_prefix('/')
        })
        .is_some_and(|name| {
            name.starts_with("Vex_")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}

/// GitHub keeps the files themselves on other hosts of its own.
fn is_github(url: &Url) -> bool {
    url.scheme() == "https"
        && url.port().is_none()
        && url
            .host_str()
            .is_some_and(|host| host == "github.com" || host.ends_with(".githubusercontent.com"))
}

/// Whether `key` signed `file` as this version of Vex. The version is part of
/// what is signed, so an old release cannot be passed off as a new one.
fn is_signed(file: &[u8], signature: &str, key: &str, version: &str) -> bool {
    let text = |encoded: &str| {
        let bytes = BASE64_STANDARD.decode(encoded.trim()).ok()?;
        String::from_utf8(bytes).ok()
    };
    let check = || {
        let key = PublicKey::decode(&text(key)?).ok()?;
        let signature = Signature::decode(&text(signature)?).ok()?;
        key.verify(file, &signature, false).ok()?;
        signature
            .trusted_comment()
            .split('\t')
            .find_map(|field| field.strip_prefix("version:"))
            .map(|signed| signed == version)
    };
    check().unwrap_or(false)
}

async fn get(
    url: &str,
    via_proxy: Option<u16>,
    limit: usize,
    mut progress: impl FnMut(u8),
) -> Result<Vec<u8>, UpdateError> {
    if via_proxy.is_some()
        && let Ok(body) = ask(url, via_proxy, limit, &mut progress).await
    {
        return Ok(body);
    }
    ask(url, None, limit, &mut progress).await
}

async fn ask(
    url: &str,
    via_proxy: Option<u16>,
    limit: usize,
    progress: &mut impl FnMut(u8),
) -> Result<Vec<u8>, UpdateError> {
    let failed = |_: reqwest::Error| UpdateError::Network;
    let mut client = crate::http::client()
        .connect_timeout(TIMEOUT)
        .read_timeout(TIMEOUT)
        .redirect(Policy::custom(|to| {
            if to.previous().len() <= MAX_REDIRECTS && is_github(to.url()) {
                to.follow()
            } else {
                to.stop()
            }
        }))
        .user_agent(concat!("Vex/", env!("CARGO_PKG_VERSION")))
        .no_proxy();
    if let Some(port) = via_proxy {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).map_err(failed)?;
        client = client.proxy(proxy);
    }
    let client = client.build().map_err(failed)?;
    let mut response = client.get(url).send().await.map_err(failed)?;
    if !response.status().is_success() {
        return Err(UpdateError::Network);
    }
    let size = response.content_length().filter(|size| *size > 0);
    let mut body = Vec::new();
    let mut shown = None;
    while let Some(chunk) = response.chunk().await.map_err(failed)? {
        if body.len() + chunk.len() > limit {
            return Err(UpdateError::Network);
        }
        body.extend_from_slice(&chunk);
        let percent = size.map(|size| (body.len() as u64 * 100 / size).min(100) as u8);
        if percent != shown {
            shown = percent;
            percent.into_iter().for_each(&mut *progress);
        }
    }
    Ok(body)
}

/// `major.minor.patch`, with or without a `v` before it. What follows `-` or `+`
/// is left out: GitHub's latest release is never a pre-release.
fn numbers(version: &str) -> Option<[u64; 3]> {
    let version = version.strip_prefix('v').unwrap_or(version);
    let mut parts = version.split(['-', '+']).next()?.split('.');
    let mut out = [0; 3];
    for (i, slot) in out.iter_mut().enumerate() {
        match parts.next() {
            Some(part) => *slot = part.parse().ok()?,
            None if i > 0 => break,
            None => return None,
        }
    }
    parts.next().is_none().then_some(out)
}

/// The release's version, without the `v`, if it is above `current`. The outer
/// `None` is a text that is not a version.
fn newer(version: &str, current: &str) -> Option<Option<String>> {
    let [a, b, c] = numbers(version)?;
    Some(([a, b, c] > numbers(current)?).then(|| format!("{a}.{b}.{c}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Made for these tests: `a new Vex`, signed as version 0.3.0.
    const TEST_KEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDA4OTg1QzMzMjdENTYzREEKUldUYVk5VW5NMXlZQ1BsYTJKRHQ4d1dZNzJkODZFUi90ZVQyWGdvSk5kZ0xmNk5qNXc0Z3FWVWsK";
    const SIGNATURE: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkKUlVUYVk5VW5NMXlZQ0tpMG5SZDJxVEczMmV6cTEvRXRhdXpTSytrK2htaUFZU2pZTngwZ3hRSlNXQVFEVXlPRVZ4U3Vub0dwYUJkN3puaFFhMGx2ZmljNnZtYmhaaUJuVHdBPQp0cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxNzk4MTg2MDQ1CWZpbGU6dXBkYXRlLmJpbgl2ZXJzaW9uOjAuMy4wCmdRWDVzcW82S2liQWRZdnk3Ky9Cb0g5MlJzK1J6elZzSk9paTg3U1Q0MWJ2SzB3TTFZeVVBLzMvMEhVaEM1Q3kzc3QzbFQweU9PSVZzZkxONTdZVEJnPT0K";

    #[test]
    fn the_pages_are_the_ones_of_this_project() {
        assert_eq!(PROJECT_PAGE, "https://github.com/alirezabehnamnik/vex");
        assert_eq!(RELEASE_PAGE, format!("{PROJECT_PAGE}/releases/latest"));
        assert_eq!(LATEST, format!("{RELEASE_PAGE}/download/latest.json"));
    }

    #[test]
    fn only_a_higher_version_is_newer() {
        let found = |tag| newer(tag, "0.2.0").unwrap();
        assert_eq!(found("v0.3.0").as_deref(), Some("0.3.0"));
        assert_eq!(found("0.2.1").as_deref(), Some("0.2.1"));
        assert_eq!(found("v1").as_deref(), Some("1.0.0"));
        // By number, not by letter.
        assert_eq!(found("0.10.0").as_deref(), Some("0.10.0"));
        for same_or_older in ["v0.2.0", "0.2", "0.1.9", "0.2.0+7", "v0.2.0-rc1"] {
            assert_eq!(found(same_or_older), None, "{same_or_older}");
        }
    }

    #[test]
    fn a_text_that_is_not_a_version_is_an_error() {
        for tag in ["", "v", "latest", "1.x", "1.2.3.4", "1..2", "<b>9.9.9"] {
            assert_eq!(newer(tag, "0.2.0"), None, "{tag}");
        }
    }

    fn list(version: &str, system: &str) -> Vec<u8> {
        let file = json!({ "url": "https://x", "signature": "s" });
        json!({ "version": version, "platforms": { system: file } })
            .to_string()
            .into_bytes()
    }

    #[test]
    fn reads_the_file_of_this_system() {
        let found = read(&list("0.3.0", SYSTEM), "0.2.0").unwrap().unwrap();
        assert_eq!(found.version, "0.3.0");
        assert_eq!((&*found.url, &*found.signature), ("https://x", "s"));
        assert_eq!(found.list["version"], "0.3.0");
        for (version, system) in [
            ("0.2.0", SYSTEM),
            ("0.1.9", SYSTEM),
            ("0.3.0", "linux-x86_64"),
        ] {
            let found = read(&list(version, system), "0.2.0");
            assert_eq!(found, Ok(None), "{version} {system}");
        }
        for bad in ["<html>", "{}", "[]", r#"{"version":3}"#] {
            assert_eq!(
                read(bad.as_bytes(), "0.2.0"),
                Err(UpdateError::Network),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_file_is_taken_from_its_own_release_only() {
        let own = "https://github.com/alirezabehnamnik/vex/releases/download/v0.3.0/";
        for name in ["Vex_0.3.0_x64-setup.exe", "Vex_0.3.0_android-arm64.apk"] {
            assert!(is_file_of(&format!("{own}{name}"), "0.3.0"), "{name}");
        }
        for url in [
            "http://github.com/alirezabehnamnik/vex/releases/download/v0.3.0/Vex_a.exe",
            "https://github.com/someone/vex/releases/download/v0.3.0/Vex_a.exe",
            "https://github.com/alirezabehnamnik/vex2/releases/download/v0.3.0/Vex_a.exe",
            "https://github.com.example.com/alirezabehnamnik/vex/releases/download/v0.3.0/Vex_a.exe",
            "https://github.com@example.com/alirezabehnamnik/vex/releases/download/v0.3.0/Vex_a.exe",
            "https://github.com/alirezabehnamnik/vex/releases/download/v0.2.0/Vex_a.exe",
            "https://github.com/alirezabehnamnik/vex/releases/download/v0.3.0/Other.exe",
            "https://github.com/alirezabehnamnik/vex/releases/download/v0.3.0/Vex_/../../a.exe",
            "https://github.com/alirezabehnamnik/vex/releases/download/v0.3.0/Vex_a.exe?x=1",
            "https://github.com/alirezabehnamnik/vex/releases/download/v0.3.0/Vex_%2e%2e",
        ] {
            assert!(!is_file_of(url, "0.3.0"), "{url}");
        }
    }

    #[tokio::test]
    async fn nothing_is_asked_of_another_address() {
        let (url, asked) = serve("200 OK", "", "a new Vex").await;
        let release = Release {
            version: "0.3.0".into(),
            list: json!(null),
            url,
            signature: SIGNATURE.into(),
        };
        let got = download(&release, None, |_| ()).await;
        assert_eq!(got, Err(UpdateError::NotGenuine));
        assert!(!asked.is_finished());
    }

    #[test]
    fn redirects_stay_on_github() {
        let ours = |url: &str| is_github(&url.parse().unwrap());
        assert!(ours("https://github.com/a"));
        assert!(ours("https://release-assets.githubusercontent.com/a?b=c"));
        for url in [
            "http://github.com/a",
            "https://github.com:444/a",
            "https://githubusercontent.com.example.com/a",
            "https://notgithubusercontent.com/a",
            "https://127.0.0.1/a",
        ] {
            assert!(!ours(url), "{url}");
        }
    }

    #[test]
    fn only_the_signed_file_passes() {
        let file = b"a new Vex";
        assert!(is_signed(file, SIGNATURE, TEST_KEY, "0.3.0"));
        // Changed, cut short, and with something added.
        for other in [&b"a bad Vex"[..], b"a new Ve", b"a new Vex.", b""] {
            assert!(!is_signed(other, SIGNATURE, TEST_KEY, "0.3.0"));
        }
        // An old release under a new number.
        assert!(!is_signed(file, SIGNATURE, TEST_KEY, "0.4.0"));
        // Signed by somebody else.
        assert!(!is_signed(file, SIGNATURE, KEY, "0.3.0"));
        for bad in ["", "x", TEST_KEY] {
            assert!(!is_signed(file, bad, TEST_KEY, "0.3.0"), "{bad}");
        }
    }

    #[test]
    fn a_changed_signature_does_not_pass() {
        let text = String::from_utf8(BASE64_STANDARD.decode(SIGNATURE).unwrap()).unwrap();
        // The version alone, which the second signature covers.
        let other = BASE64_STANDARD.encode(text.replace("version:0.3.0", "version:0.4.0"));
        assert!(!is_signed(b"a new Vex", &other, TEST_KEY, "0.4.0"));
        let without = BASE64_STANDARD.encode(text.replace("\tversion:0.3.0", ""));
        assert!(!is_signed(b"a new Vex", &without, TEST_KEY, "0.3.0"));
    }

    /// The key Vex carries can be read, or no update would ever pass.
    #[test]
    fn the_key_is_a_key() {
        let text = String::from_utf8(BASE64_STANDARD.decode(KEY).unwrap()).unwrap();
        assert!(PublicKey::decode(&text).is_ok());
    }

    /// Answers one request with `status`, `headers` and `body`.
    async fn serve(
        status: &'static str,
        headers: &'static str,
        body: &'static str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let asked = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.read(&mut [0; 4096]).await;
            let answer = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
        });
        (format!("http://{address}/"), asked)
    }

    #[tokio::test]
    async fn gets_a_file_and_tells_how_far_it_is() {
        let (url, _) = serve("200 OK", "", "a new Vex").await;
        let mut told = Vec::new();
        let got = get(&url, None, 100, |percent| told.push(percent)).await;
        assert_eq!(got, Ok(b"a new Vex".to_vec()));
        assert_eq!(told.last(), Some(&100));
    }

    #[tokio::test]
    async fn goes_directly_when_the_proxy_does_not_answer() {
        let (url, _) = serve("200 OK", "", "a new Vex").await;
        // Bound and dropped, so nothing listens there.
        let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let got = get(&url, Some(port), 100, |_| ()).await;
        assert_eq!(got, Ok(b"a new Vex".to_vec()));
    }

    #[tokio::test]
    async fn refuses_an_error_a_long_answer_and_another_address() {
        for (status, headers, body) in [
            ("404 Not Found", "", "{}"),
            ("200 OK", "", "more than ten bytes"),
            ("302 Found", "Location: http://127.0.0.1:1/\r\n", ""),
        ] {
            let (url, _) = serve(status, headers, body).await;
            let got = get(&url, None, 10, |_| ()).await;
            assert_eq!(got, Err(UpdateError::Network), "{status}");
        }
    }
}
