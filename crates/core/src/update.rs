//! Whether GitHub has a newer release. Nothing is downloaded or installed.

use std::time::Duration;

use serde::Deserialize;

/// Where Vex is released, as `owner/name`.
macro_rules! repo {
    () => {
        "alirezabehnamnik/vex"
    };
}

pub const PROJECT_PAGE: &str = concat!("https://github.com/", repo!());
/// The page to open. It is never taken from GitHub's answer.
pub const RELEASE_PAGE: &str = concat!("https://github.com/", repo!(), "/releases/latest");
const LATEST: &str = concat!("https://api.github.com/repos/", repo!(), "/releases/latest");
const TIMEOUT: Duration = Duration::from_secs(15);
const MAX_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
struct Release {
    tag_name: String,
}

/// The version of the latest release if it is newer than this one, directly or
/// through the local proxy on `127.0.0.1:via_proxy`.
pub async fn newer_release(via_proxy: Option<u16>) -> Result<Option<String>, CheckFailed> {
    ask(LATEST, env!("CARGO_PKG_VERSION"), via_proxy).await
}

/// No release, no answer, or one that cannot be read.
#[derive(Debug, PartialEq)]
pub struct CheckFailed;

async fn ask(
    url: &str,
    current: &str,
    via_proxy: Option<u16>,
) -> Result<Option<String>, CheckFailed> {
    let failed = |_: reqwest::Error| CheckFailed;
    let mut client = crate::http::client()
        .timeout(TIMEOUT)
        // GitHub refuses a request without one.
        .user_agent(concat!("Vex/", env!("CARGO_PKG_VERSION")))
        .no_proxy();
    if let Some(port) = via_proxy {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).map_err(failed)?;
        client = client.proxy(proxy);
    }
    let client = client.build().map_err(failed)?;
    let mut response = client.get(url).send().await.map_err(failed)?;
    if !response.status().is_success() {
        return Err(CheckFailed);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(failed)? {
        if body.len() + chunk.len() > MAX_BYTES {
            return Err(CheckFailed);
        }
        body.extend_from_slice(&chunk);
    }
    let release: Release = serde_json::from_slice(&body).map_err(|_| CheckFailed)?;
    newer(&release.tag_name, current).ok_or(CheckFailed)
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
/// `None` is a tag that is not a version.
fn newer(tag: &str, current: &str) -> Option<Option<String>> {
    let [a, b, c] = numbers(tag)?;
    Some(([a, b, c] > numbers(current)?).then(|| format!("{a}.{b}.{c}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn the_pages_are_the_ones_of_this_project() {
        assert_eq!(PROJECT_PAGE, "https://github.com/alirezabehnamnik/vex");
        assert_eq!(RELEASE_PAGE, format!("{PROJECT_PAGE}/releases/latest"));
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
    fn a_tag_that_is_not_a_version_is_an_error() {
        for tag in ["", "v", "latest", "1.x", "1.2.3.4", "1..2", "<b>9.9.9"] {
            assert_eq!(newer(tag, "0.2.0"), None, "{tag}");
        }
    }

    /// Answers one request with `status` and `body`.
    async fn serve(status: &'static str, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.read(&mut [0; 4096]).await;
            let answer = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
        });
        format!("http://{address}/")
    }

    #[tokio::test]
    async fn reads_the_tag_of_the_answer() {
        let url = serve("200 OK", r#"{"tag_name":"v0.3.0","html_url":"x"}"#).await;
        assert_eq!(ask(&url, "0.2.0", None).await, Ok(Some("0.3.0".into())));
    }

    #[tokio::test]
    async fn no_release_and_a_bad_answer_fail() {
        for (status, body) in [("404 Not Found", "{}"), ("200 OK", "<html>")] {
            let url = serve(status, body).await;
            assert_eq!(ask(&url, "0.2.0", None).await, Err(CheckFailed), "{status}");
        }
    }
}
