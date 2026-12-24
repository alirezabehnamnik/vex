//! Share link parsing and export.
//!
//! Links and profiles hold secrets: errors carry only fixed messages, never input.

use std::collections::HashMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde_json::{Map, Value};
use url::Url;
use uuid::Uuid;

use crate::model::{Profile, Protocol, Security, Transport};

/// Characters left as they are in exported links (RFC 3986 unreserved).
const ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

const DEFAULT_WG_MTU: u32 = 1420;
/// Deepest nesting accepted in JSON from links and imports. The store cannot
/// load anything past serde_json's own limit of 128, wrapper levels included.
pub(crate) const MAX_JSON_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    UnknownScheme,
    /// The named part is missing or unreadable.
    Invalid(&'static str),
    /// The link asks for something Vex cannot run.
    Unsupported(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownScheme => f.write_str("unknown link type"),
            Self::Invalid(what) => write!(f, "missing or invalid {what}"),
            Self::Unsupported(what) => write!(f, "unsupported {what}"),
        }
    }
}

impl std::error::Error for ParseError {}

use ParseError::{Invalid, Unsupported};

pub fn parse_link(link: &str) -> Result<Profile, ParseError> {
    let link = link.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let (scheme, rest) = link.split_once("://").ok_or(ParseError::UnknownScheme)?;
    match scheme.to_ascii_lowercase().as_str() {
        "vless" => parse_vless(link),
        "vmess" => parse_vmess(rest),
        "trojan" => parse_trojan(link),
        "ss" => parse_ss(rest),
        "hysteria2" | "hy2" => parse_hysteria2(link),
        "tuic" => parse_tuic(link),
        "anytls" => parse_anytls(link),
        "wireguard" => parse_wireguard(link),
        _ => Err(ParseError::UnknownScheme),
    }
}

struct Parts {
    /// Userinfo, `user` or `user:password`.
    auth: String,
    server: String,
    port: Option<u16>,
    params: Params,
    name: String,
}

struct Params(HashMap<String, String>);

/// A parameter name without case, `-` or `_`, so every spelling matches.
fn loose(key: &str) -> String {
    key.chars()
        .filter(|c| !matches!(c, '-' | '_'))
        .flat_map(char::to_lowercase)
        .collect()
}

/// Rejects certificate pins, other-name checks, ECH and SNI removal. Vex
/// cannot do these, and dropping one would connect with weaker checks.
fn check_tls_extras(key: &str, value: &str) -> Result<(), ParseError> {
    let refused = match loose(key).as_str() {
        "pinsha256"
        | "pcs"
        | "pinnedpeercertsha256"
        | "pinnedpeercertificatechainsha256"
        | "certificatepublickeysha256"
        | "certpin"
        | "certificatepin" => (!value.is_empty()).then_some("certificate pin"),
        "vcn" | "verifypeercertbyname" | "verifyname" => {
            (!value.is_empty()).then_some("certificate name check")
        }
        "ech" | "echconfiglist" => (!value.is_empty()).then_some("ECH"),
        "disablesni" => is_true(value).then_some("disabled SNI"),
        _ => None,
    };
    refused.map_or(Ok(()), |what| Err(Unsupported(what)))
}

/// gRPC sends the TLS name, or else the server, as its authority. A link that
/// asks for another one cannot be honoured.
fn check_authority(
    transport: &Transport,
    security: &Security,
    server: &str,
    asked: [Option<String>; 2],
) -> Result<(), ParseError> {
    if !matches!(transport, Transport::Grpc { .. }) {
        return Ok(());
    }
    let sent = match security {
        Security::Tls { sni: Some(sni), .. } | Security::Reality { sni, .. } => sni,
        _ => server,
    };
    if asked.iter().flatten().all(|a| a.eq_ignore_ascii_case(sent)) {
        Ok(())
    } else {
        Err(Unsupported("gRPC authority"))
    }
}

impl Params {
    fn get(&self, key: &str) -> Option<String> {
        self.0.get(key).filter(|v| !v.is_empty()).cloned()
    }

    /// Links and profiles hold secrets: errors carry only fixed messages, never input.
    fn has(&self, name: &str) -> bool {
        self.0
            .iter()
            .any(|(k, v)| !v.is_empty() && loose(k) == name)
    }

    fn flag(&self, keys: &[&str]) -> bool {
        keys.iter()
            .any(|k| self.get(k).is_some_and(|v| is_true(&v)))
    }
}

fn is_true(v: &str) -> bool {
    v == "1" || v.eq_ignore_ascii_case("true")
}

fn decode(s: &str) -> Result<String, ParseError> {
    percent_decode_str(s)
        .decode_utf8()
        .map(|v| v.into_owned())
        .map_err(|_| Invalid("text encoding"))
}

fn split_url(link: &str) -> Result<Parts, ParseError> {
    let url = Url::parse(link).map_err(|_| Invalid("address"))?;
    let mut auth = decode(url.username())?;
    if let Some(password) = url.password() {
        auth.push(':');
        auth.push_str(&decode(password)?);
    }
    let server = decode(url.host_str().unwrap_or_default())?;
    let server = server.trim_start_matches('[').trim_end_matches(']');
    if server.is_empty() {
        return Err(Invalid("server"));
    }
    // Not `query_pairs`: that reads `+` as a space, which corrupts keys and paths.
    let mut params = HashMap::new();
    for pair in url.query().unwrap_or_default().split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let (key, value) = (decode(key)?, decode(value)?);
        check_tls_extras(&key, &value)?;
        params.insert(key, value);
    }
    let name = percent_decode_str(url.fragment().unwrap_or_default())
        .decode_utf8_lossy()
        .into_owned();
    Ok(Parts {
        auth,
        server: server.to_string(),
        port: url.port(),
        params: Params(params),
        name,
    })
}

fn profile(
    name: String,
    server: String,
    port: Option<u16>,
    protocol: Protocol,
    transport: Transport,
    security: Security,
) -> Result<Profile, ParseError> {
    let port = port.filter(|p| *p != 0).ok_or(Invalid("port"))?;
    if server.is_empty()
        || server.contains(|c: char| matches!(c, '#' | '/' | '?') || c.is_whitespace())
    {
        return Err(Invalid("server"));
    }
    let name = if name.trim().is_empty() {
        host_port(&server, port)
    } else {
        name
    };
    Ok(Profile {
        id: Uuid::new_v4(),
        group_id: Uuid::nil(),
        name,
        server,
        port,
        protocol,
        transport,
        security,
        insecure_confirmed: false,
    })
}

fn host_port(server: &str, port: u16) -> String {
    if server.contains(':') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    }
}

fn required(value: String, what: &'static str) -> Result<String, ParseError> {
    if value.is_empty() {
        Err(Invalid(what))
    } else {
        Ok(value)
    }
}

fn list(value: Option<String>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(String::from)
        .collect()
}

fn plain_tcp() -> Transport {
    Transport::Tcp {
        http_host: None,
        http_path: None,
    }
}

/// Deepest JSON nesting accepted. serde_json cannot load past 128, wrapper levels included.
fn split_early_data(path: String) -> (String, u32) {
    let Some((base, query)) = path.split_once('?') else {
        return (path, 0);
    };
    let mut early_data = 0;
    let kept: Vec<&str> = query
        .split('&')
        .filter(
            |pair| match pair.strip_prefix("ed=").and_then(|v| v.parse().ok()) {
                Some(n) => {
                    early_data = n;
                    false
                }
                None => true,
            },
        )
        .collect();
    let path = if kept.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", kept.join("&"))
    };
    (path, early_data)
}

fn join_early_data(path: &str, early_data: u32) -> String {
    match early_data {
        0 => path.to_string(),
        n if path.contains('?') => format!("{path}&ed={n}"),
        n => format!("{path}?ed={n}"),
    }
}

/// Transport fields as both link styles name them.
#[derive(Default)]
struct StreamFields {
    network: String,
    header_type: Option<String>,
    host: Option<String>,
    path: Option<String>,
    service_name: Option<String>,
    mode: Option<String>,
    extra: Option<Value>,
    early_data: Option<u32>,
}

fn transport(f: StreamFields) -> Result<Transport, ParseError> {
    let path = || f.path.clone().unwrap_or_else(|| "/".into());
    let host = f.host.clone();
    Ok(match f.network.to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => match f.header_type.as_deref() {
            Some("http") => Transport::Tcp {
                http_path: f
                    .path
                    .clone()
                    .or_else(|| host.is_none().then(|| "/".into())),
                http_host: host,
            },
            None | Some("none") => plain_tcp(),
            Some(_) => return Err(Unsupported("header type")),
        },
        "ws" => {
            let (path, early_data) = split_early_data(path());
            Transport::Ws {
                path,
                host,
                early_data: f.early_data.unwrap_or(early_data),
            }
        }
        "grpc" => Transport::Grpc {
            service_name: f.service_name.unwrap_or_default(),
        },
        "httpupgrade" => Transport::HttpUpgrade { path: path(), host },
        "xhttp" | "splithttp" => Transport::Xhttp {
            path: path(),
            host,
            mode: f.mode.unwrap_or_else(|| "auto".into()),
            extra: match f.extra {
                Some(extra) if too_deep(&extra, MAX_JSON_DEPTH) => return Err(Invalid("extra")),
                extra => extra,
            },
        },
        _ => return Err(Unsupported("transport")),
    })
}

/// True if arrays and objects nest more than `levels` deep.
pub(crate) fn too_deep(value: &Value, levels: usize) -> bool {
    let deeper = |v: &Value| levels == 0 || too_deep(v, levels - 1);
    match value {
        Value::Array(items) => levels == 0 || items.iter().any(deeper),
        Value::Object(map) => levels == 0 || map.values().any(deeper),
        _ => false,
    }
}

fn url_transport(q: &Params) -> Result<Transport, ParseError> {
    let extra = match q.get("extra") {
        Some(text) => Some(serde_json::from_str(&text).map_err(|_| Invalid("extra"))?),
        None => None,
    };
    transport(StreamFields {
        network: q.get("type").unwrap_or_default(),
        header_type: q.get("headerType"),
        host: q.get("host"),
        path: q.get("path"),
        service_name: q.get("serviceName"),
        mode: q.get("mode"),
        extra,
        early_data: q.get("ed").and_then(|v| v.parse().ok()),
    })
}

fn tls(q: &Params) -> Security {
    Security::Tls {
        sni: q.get("sni").or_else(|| q.get("peer")),
        alpn: list(q.get("alpn")),
        fingerprint: q.get("fp"),
        insecure: q.flag(&["allowInsecure", "insecure", "allow_insecure"]),
    }
}

fn security(q: &Params, server: &str, default: &str) -> Result<Security, ParseError> {
    let kind = q.get("security").unwrap_or_else(|| default.into());
    Ok(match kind.to_ascii_lowercase().as_str() {
        // Without TLS a Reality key would be dropped and secrets sent in clear.
        "none" if q.get("pbk").is_some() => return Err(Unsupported("public key without TLS")),
        "none" => Security::None,
        "tls" => tls(q),
        "reality" => Security::Reality {
            sni: q.get("sni").unwrap_or_else(|| server.into()),
            public_key: q.get("pbk").ok_or(Invalid("public key"))?,
            short_id: q.get("sid").unwrap_or_default(),
            fingerprint: q.get("fp").unwrap_or_else(|| "chrome".into()),
            spider_x: q.get("spx").unwrap_or_default(),
            mldsa65_verify: q.get("pqv"),
        },
        _ => return Err(Unsupported("security")),
    })
}

fn parse_vless(link: &str) -> Result<Profile, ParseError> {
    let p = split_url(link)?;
    let protocol = Protocol::Vless {
        uuid: required(p.auth, "user id")?,
        flow: p.params.get("flow"),
        encryption: p.params.get("encryption").unwrap_or_else(|| "none".into()),
    };
    let transport = url_transport(&p.params)?;
    let security = security(&p.params, &p.server, "none")?;
    let asked = [p.params.get("authority"), p.params.get("host")];
    check_authority(&transport, &security, &p.server, asked)?;
    profile(p.name, p.server, p.port, protocol, transport, security)
}

fn parse_trojan(link: &str) -> Result<Profile, ParseError> {
    let p = split_url(link)?;
    let protocol = Protocol::Trojan {
        password: required(p.auth, "password")?,
    };
    let transport = url_transport(&p.params)?;
    let security = security(&p.params, &p.server, "tls")?;
    let asked = [p.params.get("authority"), p.params.get("host")];
    check_authority(&transport, &security, &p.server, asked)?;
    profile(p.name, p.server, p.port, protocol, transport, security)
}

fn parse_hysteria2(link: &str) -> Result<Profile, ParseError> {
    let p = split_url(link)?;
    if p.params.has("mport") {
        return Err(Unsupported("port hopping"));
    }
    let obfs_password = match p.params.get("obfs").as_deref() {
        None | Some("none") => None,
        Some("salamander") => Some(
            p.params
                .get("obfs-password")
                .ok_or(Invalid("obfs password"))?,
        ),
        Some(_) => return Err(Unsupported("obfs type")),
    };
    let protocol = Protocol::Hysteria2 {
        password: required(p.auth, "password")?,
        obfs_password,
    };
    let security = tls(&p.params);
    let port = p.port.or(Some(443));
    profile(p.name, p.server, port, protocol, plain_tcp(), security)
}

fn parse_tuic(link: &str) -> Result<Profile, ParseError> {
    let p = split_url(link)?;
    if p.params
        .get("udp_relay_mode")
        .is_some_and(|m| m.eq_ignore_ascii_case("quic"))
    {
        return Err(Unsupported("UDP relay mode"));
    }
    let (uuid, password) = p.auth.split_once(':').ok_or(Invalid("password"))?;
    let protocol = Protocol::Tuic {
        uuid: required(uuid.into(), "user id")?,
        password: required(password.into(), "password")?,
        congestion: p
            .params
            .get("congestion_control")
            .unwrap_or_else(|| "cubic".into()),
    };
    let security = tls(&p.params);
    profile(p.name, p.server, p.port, protocol, plain_tcp(), security)
}

fn parse_anytls(link: &str) -> Result<Profile, ParseError> {
    let p = split_url(link)?;
    let protocol = Protocol::AnyTls {
        password: required(p.auth, "password")?,
    };
    let security = tls(&p.params);
    let port = p.port.or(Some(443));
    profile(p.name, p.server, port, protocol, plain_tcp(), security)
}

fn parse_wireguard(link: &str) -> Result<Profile, ParseError> {
    let p = split_url(link)?;
    if p.params.has("presharedkey") {
        return Err(Unsupported("pre-shared key"));
    }
    let addresses = list(p.params.get("address"));
    if addresses.is_empty() {
        return Err(Invalid("address list"));
    }
    let reserved = match p.params.get("reserved") {
        Some(text) => {
            let bytes: Vec<u8> = text
                .split(',')
                .map(|v| v.trim().parse())
                .collect::<Result<_, _>>()
                .map_err(|_| Invalid("reserved"))?;
            Some(<[u8; 3]>::try_from(bytes).map_err(|_| Invalid("reserved"))?)
        }
        None => None,
    };
    let mtu = match p.params.get("mtu") {
        Some(text) => text.parse().map_err(|_| Invalid("mtu"))?,
        None => DEFAULT_WG_MTU,
    };
    let protocol = Protocol::WireGuard {
        private_key: required(p.auth, "private key")?,
        peer_public_key: p.params.get("publickey").ok_or(Invalid("public key"))?,
        addresses,
        reserved,
        mtu,
    };
    profile(
        p.name,
        p.server,
        p.port,
        protocol,
        plain_tcp(),
        Security::None,
    )
}

fn base64_text(text: &str) -> Result<String, ParseError> {
    let text = text
        .trim_end_matches('/')
        .trim_end_matches('=')
        .replace('-', "+")
        .replace('_', "/");
    let bytes = STANDARD_NO_PAD
        .decode(text)
        .map_err(|_| Invalid("base64"))?;
    String::from_utf8(bytes).map_err(|_| Invalid("text encoding"))
}

fn parse_vmess(rest: &str) -> Result<Profile, ParseError> {
    let (body, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let json: Map<String, Value> =
        serde_json::from_str(&base64_text(body)?).map_err(|_| Invalid("vmess data"))?;
    // Numbers and booleans appear both bare and quoted.
    let get = |key: &str| match json.get(key) {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(v @ (Value::Number(_) | Value::Bool(_))) => Some(v.to_string()),
        _ => None,
    };

    for (key, value) in &json {
        let value = match value {
            Value::String(s) => s.clone(),
            Value::Null => String::new(),
            other => other.to_string(),
        };
        check_tls_extras(key, &value)?;
    }

    let protocol = Protocol::Vmess {
        uuid: get("id").ok_or(Invalid("user id"))?,
        alter_id: match get("aid") {
            Some(v) => v.parse().map_err(|_| Invalid("alter id"))?,
            None => 0,
        },
        cipher: get("scy").unwrap_or_else(|| "auto".into()),
    };

    let network = get("net").unwrap_or_default();
    let kind = get("type").filter(|t| t != "none");
    let extra = match json.get("extra") {
        Some(Value::String(s)) if !s.is_empty() => {
            Some(serde_json::from_str(s).map_err(|_| Invalid("extra"))?)
        }
        Some(v @ Value::Object(_)) => Some(v.clone()),
        _ => None,
    };
    let transport = transport(StreamFields {
        header_type: kind.clone(),
        host: get("host"),
        path: get("path"),
        service_name: get("path"),
        mode: get("mode").or(kind),
        extra,
        early_data: None,
        network,
    })?;

    let server = get("add").ok_or(Invalid("server"))?;
    let security = match get("tls").unwrap_or_default().as_str() {
        "" | "none" if get("pbk").is_some() => {
            return Err(Unsupported("public key without TLS"));
        }
        "" | "none" => Security::None,
        "tls" => Security::Tls {
            sni: get("sni"),
            alpn: list(get("alpn")),
            fingerprint: get("fp"),
            insecure: ["allowInsecure", "insecure"]
                .iter()
                .any(|k| get(k).is_some_and(|v| is_true(&v))),
        },
        "reality" => Security::Reality {
            sni: get("sni").unwrap_or_else(|| server.clone()),
            public_key: get("pbk").ok_or(Invalid("public key"))?,
            short_id: get("sid").unwrap_or_default(),
            fingerprint: get("fp").unwrap_or_else(|| "chrome".into()),
            spider_x: get("spx").unwrap_or_default(),
            mldsa65_verify: get("pqv"),
        },
        _ => return Err(Unsupported("security")),
    };

    let asked = [get("authority"), get("host")];
    check_authority(&transport, &security, &server, asked)?;

    let name = get("ps").unwrap_or_else(|| {
        percent_decode_str(fragment)
            .decode_utf8_lossy()
            .into_owned()
    });
    let port = get("port").and_then(|v| v.parse().ok());
    profile(name, server, port, protocol, transport, security)
}

/// Reads SIP002 (`userinfo@host:port`, userinfo in base64 or plain) and the
/// legacy form where everything before `#` is base64.
fn parse_ss(rest: &str) -> Result<Profile, ParseError> {
    let (body, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let (main, query) = body.split_once('?').unwrap_or((body, ""));
    let decoded;
    let (userinfo, address) = match main.rsplit_once('@') {
        Some((userinfo, address)) => {
            let userinfo = match userinfo.split_once(':') {
                Some((method, password)) => (decode(method)?, decode(password)?),
                None => split_method(&base64_text(&decode(userinfo)?)?)?,
            };
            (userinfo, address)
        }
        None => {
            decoded = base64_text(main)?;
            let (userinfo, address) = decoded.rsplit_once('@').ok_or(Invalid("server"))?;
            (split_method(userinfo)?, address)
        }
    };
    let (method, password) = userinfo;
    let joint = match query {
        "" => "",
        _ if address.contains('?') => "&",
        _ => "?",
    };
    let address = split_url(&format!("ss://{address}{joint}{query}"))?;
    check_ss_params(&address.params)?;
    let name = percent_decode_str(fragment)
        .decode_utf8_lossy()
        .into_owned();
    let protocol = Protocol::Shadowsocks {
        method: required(method, "method")?,
        password: required(password, "password")?,
    };
    profile(
        name,
        address.server,
        address.port,
        protocol,
        plain_tcp(),
        Security::None,
    )
}

/// gRPC sends the TLS name, or else the server, as authority; a link asking for another cannot be honoured.
fn check_ss_params(q: &Params) -> Result<(), ParseError> {
    let only = |key: &str, allowed: &[&str]| {
        q.get(key)
            .is_none_or(|v| allowed.iter().any(|a| v.eq_ignore_ascii_case(a)))
    };
    if q.has("plugin") {
        Err(Unsupported("plugin"))
    } else if !only("type", &["tcp", "raw"]) {
        Err(Unsupported("transport"))
    } else if !only("headerType", &["none"]) {
        Err(Unsupported("header type"))
    } else if !only("security", &["none"]) || q.get("pbk").is_some() {
        Err(Unsupported("security"))
    } else {
        Ok(())
    }
}

fn split_method(userinfo: &str) -> Result<(String, String), ParseError> {
    let (method, password) = userinfo.split_once(':').ok_or(Invalid("password"))?;
    Ok((method.into(), password.into()))
}

fn encode(text: &str) -> String {
    utf8_percent_encode(text, ESCAPE).to_string()
}

#[derive(Default)]
struct Query(Vec<(&'static str, String)>);

impl Query {
    fn add(&mut self, key: &'static str, value: &str) {
        if !value.is_empty() {
            self.0.push((key, value.into()));
        }
    }

    fn opt(&mut self, key: &'static str, value: &Option<String>) {
        if let Some(value) = value {
            self.add(key, value);
        }
    }

    fn transport(&mut self, transport: &Transport) {
        match transport {
            Transport::Tcp {
                http_host,
                http_path,
            } => {
                self.add("type", "tcp");
                if http_host.is_some() || http_path.is_some() {
                    self.add("headerType", "http");
                    self.opt("host", http_host);
                    self.opt("path", http_path);
                }
            }
            Transport::Ws {
                path,
                host,
                early_data,
            } => {
                self.add("type", "ws");
                self.add("path", &join_early_data(path, *early_data));
                self.opt("host", host);
            }
            Transport::Grpc { service_name } => {
                self.add("type", "grpc");
                self.add("serviceName", service_name);
            }
            Transport::HttpUpgrade { path, host } => {
                self.add("type", "httpupgrade");
                self.add("path", path);
                self.opt("host", host);
            }
            Transport::Xhttp {
                path,
                host,
                mode,
                extra,
            } => {
                self.add("type", "xhttp");
                self.add("path", path);
                self.opt("host", host);
                self.add("mode", mode);
                if let Some(extra) = extra {
                    self.add("extra", &extra.to_string());
                }
            }
        }
    }

    fn security(&mut self, security: &Security) {
        match security {
            Security::None => self.add("security", "none"),
            Security::Tls {
                sni,
                alpn,
                fingerprint,
                insecure,
            } => {
                self.add("security", "tls");
                self.opt("sni", sni);
                self.add("alpn", &alpn.join(","));
                self.opt("fp", fingerprint);
                if *insecure {
                    self.add("allowInsecure", "1");
                }
            }
            Security::Reality {
                sni,
                public_key,
                short_id,
                fingerprint,
                spider_x,
                mldsa65_verify,
            } => {
                self.add("security", "reality");
                self.add("sni", sni);
                self.add("pbk", public_key);
                self.add("sid", short_id);
                self.add("fp", fingerprint);
                self.add("spx", spider_x);
                self.opt("pqv", mldsa65_verify);
            }
        }
    }

    /// TLS settings for protocols that always use TLS over their own transport.
    /// `None` if the profile holds something their links cannot say.
    fn built_in_tls(&mut self, p: &Profile, insecure_key: &'static str) -> Option<()> {
        if p.transport != plain_tcp() || !matches!(p.security, Security::Tls { .. }) {
            return None;
        }
        self.security(&p.security);
        self.0.retain(|(key, _)| *key != "security");
        for (key, _) in &mut self.0 {
            if *key == "allowInsecure" {
                *key = insecure_key;
            }
        }
        Some(())
    }
}

fn url_link(scheme: &str, userinfo: &str, p: &Profile, query: Query) -> String {
    let query: Vec<String> = query
        .0
        .iter()
        .map(|(key, value)| format!("{key}={}", encode(value)))
        .collect();
    let query = if query.is_empty() {
        String::new()
    } else {
        format!("?{}", query.join("&"))
    };
    format!(
        "{scheme}://{userinfo}@{}{query}#{}",
        host_port(&p.server, p.port),
        encode(&p.name)
    )
}

pub fn to_link(p: &Profile) -> Option<String> {
    if p.server.is_empty() || p.port == 0 {
        return None;
    }
    let mut q = Query::default();
    Some(match &p.protocol {
        Protocol::Vless {
            uuid,
            flow,
            encryption,
        } => {
            q.add("encryption", encryption);
            q.opt("flow", flow);
            q.transport(&p.transport);
            q.security(&p.security);
            url_link("vless", &encode(uuid), p, q)
        }
        Protocol::Trojan { password } => {
            q.transport(&p.transport);
            q.security(&p.security);
            url_link("trojan", &encode(password), p, q)
        }
        Protocol::Vmess {
            uuid,
            alter_id,
            cipher,
        } => vmess_link(p, uuid, *alter_id, cipher),
        Protocol::Shadowsocks { method, password } => {
            if p.transport != plain_tcp() || p.security != Security::None {
                return None;
            }
            // SIP022 (2022 ciphers) forbids base64 userinfo.
            let userinfo = if method.starts_with("2022-") {
                format!("{}:{}", encode(method), encode(password))
            } else {
                URL_SAFE_NO_PAD.encode(format!("{method}:{password}"))
            };
            url_link("ss", &userinfo, p, q)
        }
        Protocol::Hysteria2 {
            password,
            obfs_password,
        } => {
            q.built_in_tls(p, "insecure")?;
            if let Some(obfs) = obfs_password {
                q.add("obfs", "salamander");
                q.add("obfs-password", obfs);
            }
            url_link("hysteria2", &encode(password), p, q)
        }
        Protocol::Tuic {
            uuid,
            password,
            congestion,
        } => {
            q.built_in_tls(p, "allow_insecure")?;
            q.add("congestion_control", congestion);
            let userinfo = format!("{}:{}", encode(uuid), encode(password));
            url_link("tuic", &userinfo, p, q)
        }
        Protocol::AnyTls { password } => {
            q.built_in_tls(p, "insecure")?;
            url_link("anytls", &encode(password), p, q)
        }
        Protocol::WireGuard {
            private_key,
            peer_public_key,
            addresses,
            reserved,
            mtu,
        } => {
            if p.transport != plain_tcp() || p.security != Security::None {
                return None;
            }
            q.add("publickey", peer_public_key);
            q.add("address", &addresses.join(","));
            if let Some([a, b, c]) = reserved {
                q.add("reserved", &format!("{a},{b},{c}"));
            }
            q.add("mtu", &mtu.to_string());
            url_link("wireguard", &encode(private_key), p, q)
        }
        Protocol::Custom { .. } => return None,
    })
}

fn vmess_link(p: &Profile, uuid: &str, alter_id: u16, cipher: &str) -> String {
    let mut json = Map::new();
    let mut set = |key: &str, value: &str| {
        if !value.is_empty() {
            json.insert(key.into(), value.into());
        }
    };
    let opt = |v: &Option<String>| v.clone().unwrap_or_default();
    set("v", "2");
    set("ps", &p.name);
    set("add", &p.server);
    set("port", &p.port.to_string());
    set("id", uuid);
    set("aid", &alter_id.to_string());
    set("scy", cipher);
    match &p.transport {
        Transport::Tcp {
            http_host,
            http_path,
        } => {
            set("net", "tcp");
            if http_host.is_some() || http_path.is_some() {
                set("type", "http");
                set("host", &opt(http_host));
                set("path", &opt(http_path));
            }
        }
        Transport::Ws {
            path,
            host,
            early_data,
        } => {
            set("net", "ws");
            set("path", &join_early_data(path, *early_data));
            set("host", &opt(host));
        }
        Transport::Grpc { service_name } => {
            set("net", "grpc");
            set("path", service_name);
        }
        Transport::HttpUpgrade { path, host } => {
            set("net", "httpupgrade");
            set("path", path);
            set("host", &opt(host));
        }
        Transport::Xhttp {
            path,
            host,
            mode,
            extra,
        } => {
            set("net", "xhttp");
            set("path", path);
            set("host", &opt(host));
            set("type", mode);
            if let Some(extra) = extra {
                set("extra", &extra.to_string());
            }
        }
    }
    match &p.security {
        Security::None => {}
        Security::Tls {
            sni,
            alpn,
            fingerprint,
            insecure,
        } => {
            set("tls", "tls");
            set("sni", &opt(sni));
            set("alpn", &alpn.join(","));
            set("fp", &opt(fingerprint));
            if *insecure {
                set("allowInsecure", "1");
            }
        }
        Security::Reality {
            sni,
            public_key,
            short_id,
            fingerprint,
            spider_x,
            mldsa65_verify,
        } => {
            set("tls", "reality");
            set("sni", sni);
            set("pbk", public_key);
            set("sid", short_id);
            set("fp", fingerprint);
            set("spx", spider_x);
            set("pqv", &opt(mldsa65_verify));
        }
    }
    format!(
        "vmess://{}",
        STANDARD.encode(Value::Object(json).to_string())
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EngineKind, Protocol, Security, Transport};

    const ID: &str = "11111111-1111-1111-1111-111111111111";

    fn vmess(json: serde_json::Value) -> String {
        format!("vmess://{}", STANDARD.encode(json.to_string()))
    }

    #[test]
    fn vless_reality_xhttp() {
        let p = parse_link("vless://11111111-1111-1111-1111-111111111111@example.com:443?type=xhttp&security=reality&pbk=PUB&sid=ab&sni=a.com&fp=chrome&path=%2Fx&mode=auto#%D8%AA%D8%B3%D8%AA%20%F0%9F%9A%80").unwrap();
        assert_eq!(
            (p.server.as_str(), p.port, p.name.as_str()),
            ("example.com", 443, "تست 🚀")
        );
        assert!(matches!(p.transport, Transport::Xhttp { ref path, .. } if path == "/x"));
        assert!(
            matches!(p.security, Security::Reality { ref public_key, .. } if public_key == "PUB")
        );
    }

    #[test]
    fn trims_bom_and_spaces() {
        assert!(parse_link("\u{feff}  trojan://pw@h.com:443#a \r\n").is_ok());
    }

    #[test]
    fn ss_both_forms() {
        let sip002 = format!(
            "ss://{}@h.com:8388#a",
            URL_SAFE_NO_PAD.encode("aes-256-gcm:pw")
        );
        let legacy = format!("ss://{}#a", STANDARD.encode("aes-256-gcm:pw@h.com:8388"));
        let plain = "ss://aes-256-gcm:pw@h.com:8388#a".to_string();
        let want = Protocol::Shadowsocks {
            method: "aes-256-gcm".into(),
            password: "pw".into(),
        };
        for link in [sip002, legacy, plain] {
            let p = parse_link(&link).unwrap();
            assert_eq!(p.protocol, want);
            assert_eq!((p.server.as_str(), p.port), ("h.com", 8388));
        }
    }

    #[test]
    fn insecure_flag_is_read() {
        let links = [
            "trojan://pw@h.com:443?allowInsecure=1".to_string(),
            format!("vless://{ID}@h.com:443?security=tls&insecure=1"),
            "hysteria2://pw@h.com:443?insecure=1".to_string(),
            "tuic://u:pw@h.com:443?allow_insecure=1".to_string(),
            vmess(
                serde_json::json!({"add":"h.com","port":443,"id":ID,"tls":"tls","allowInsecure":true}),
            ),
        ];
        for link in links {
            let p = parse_link(&link).unwrap();
            assert!(matches!(p.security, Security::Tls { insecure: true, .. }));
            assert!(!p.insecure_confirmed);
        }
    }

    #[test]
    fn unknown_scheme_errors() {
        assert!(parse_link("http://x").is_err());
    }

    #[test]
    fn plus_is_not_a_space_and_early_data_is_split_from_path() {
        let p = parse_link(&format!(
            "vless://{ID}@[2001:db8::1]:443?type=ws&path=%2Fa+b%3Fed%3D2048"
        ))
        .unwrap();
        assert_eq!(p.server, "2001:db8::1");
        assert_eq!(p.name, "[2001:db8::1]:443");
        assert_eq!(
            p.transport,
            Transport::Ws {
                path: "/a+b".into(),
                host: None,
                early_data: 2048
            }
        );
    }

    fn nested(levels: usize) -> String {
        format!("{}1{}", r#"{"a":"#.repeat(levels), "}".repeat(levels))
    }

    #[test]
    fn deeply_nested_extra_is_rejected() {
        let links = |levels| {
            let text = nested(levels);
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            let base = |extra| {
                serde_json::json!({
                    "add": "h.com", "port": 443, "id": ID, "net": "xhttp", "extra": extra
                })
            };
            [
                format!("vless://{ID}@h.com:443?type=xhttp&extra={}", encode(&text)),
                vmess(base(serde_json::Value::String(text.clone()))),
                vmess(base(value)),
            ]
        };

        for link in links(MAX_JSON_DEPTH) {
            assert!(parse_link(&link).is_ok(), "{link}");
        }
        for levels in [MAX_JSON_DEPTH + 1, 124] {
            for link in links(levels) {
                assert_eq!(parse_link(&link), Err(Invalid("extra")), "{levels}");
            }
        }
        let hostile = format!(
            "vless://{ID}@h.com:443?type=xhttp&extra={}",
            encode(&nested(5000))
        );
        assert_eq!(parse_link(&hostile), Err(Invalid("extra")));
    }

    #[test]
    fn malformed_input_errors_without_panic() {
        let mut links: Vec<String> = [
            "",
            "   ",
            "vless",
            "vless://",
            "vless://@h.com:443",
            "trojan://pw@h.com",
            "trojan://pw@h.com:0",
            "trojan://pw@h.com:99999",
            "trojan://@h.com:443",
            "trojan://pa/ss@h.com:443",
            "vmess://!!!",
            "vmess://é🚀",
            "ss://é🚀",
            "ss://é@h:1",
            "ss://YWVzLTI1Ni1nY206cHc@h.com:8388?plugin=obfs-local",
            "vléss://a@b:1",
            "é🚀://x",
            "wireguard://k@h.com:1?publickey=p",
            "wireguard://k@h.com:1?publickey=p&address=a&reserved=1,2",
            "vless://u@h.com:443?type=kcp",
            "vless://u@h.com:443?security=xtls",
            "vless://u@h.com:443?security=reality",
            "vless://u@h.com:443?type=xhttp&extra=%7B",
            "hysteria2://pw@h.com:443?obfs=other",
            "tuic://u@h.com:443",
        ]
        .map(String::from)
        .to_vec();
        links.push(vmess(serde_json::json!([1, 2])));
        links.push(vmess(serde_json::json!({"add":"h.com","port":"é","id":ID})));
        links.push(vmess(serde_json::json!({"add":"h.com","port":443})));
        for link in &links {
            assert!(parse_link(link).is_err(), "case {link:?} was accepted");
        }
    }

    #[test]
    fn truncated_links_never_panic() {
        let full = [
            format!("vless://{ID}@hé.com:443?path=%F0%9F&x=é🚀#تست🚀%F0"),
            format!("ss://{}#تست", STANDARD.encode("aes-256-gcm:pé@h.com:8388")),
            vmess(serde_json::json!({"add":"h.com","port":443,"id":ID,"ps":"تست🚀"})),
        ];
        for link in full {
            for (i, _) in link.char_indices() {
                let _ = parse_link(&link[..i]);
                let _ = parse_link(&format!("{}é{}", &link[..i], &link[i..]));
            }
        }
    }

    #[test]
    fn round_trip() {
        let name = "%D8%AA%D8%B3%D8%AA%20%F0%9F%9A%80%20%23%2B";
        let links = [
            format!("vless://{ID}@example.com:443?type=xhttp&security=reality&pbk=PUB&sid=ab&sni=a.com&fp=chrome&spx=%2F&pqv=Q&path=%2Fx&host=c.com&mode=packet-up&extra=%7B%22a%22%3A1%7D&flow=xtls-rprx-vision&encryption=enc#{name}"),
            format!("vless://{ID}@[2001:db8::1]:443?type=ws&security=tls&sni=a.com&alpn=h2%2Chttp%2F1.1&path=%2Fw%3Fk%3D1%26ed%3D2048&host=c.com#{name}"),
            format!("trojan://p%40ss%3A%2F%3F%23@h.com:443?type=grpc&serviceName=svc#{name}"),
            "trojan://pw@h.com:80?security=none&type=tcp&headerType=http&host=c.com".to_string(),
            "trojan://pw@h.com:443?type=httpupgrade&path=%2Fu".to_string(),
            vmess(serde_json::json!({"v":"2","ps":"تست 🚀","add":"h.com","port":"443","id":ID,"aid":"0","scy":"auto","net":"ws","host":"c.com","path":"/w?ed=16","tls":"tls","sni":"a.com","alpn":"h2","fp":"chrome"})),
            vmess(serde_json::json!({"add":"h.com","port":80,"id":ID,"aid":4,"net":"tcp","type":"http","path":"/p"})),
            vmess(serde_json::json!({"add":"h.com","port":443,"id":ID,"net":"grpc","path":"svc","tls":"reality","sni":"a.com","pbk":"PUB","sid":"ab"})),
            vmess(serde_json::json!({"add":"h.com","port":443,"id":ID,"net":"xhttp","type":"stream-one","path":"/x","extra":{"a":1}})),
            format!("ss://{}@h.com:8388#{name}", URL_SAFE_NO_PAD.encode("aes-256-gcm:p@:w")),
            "ss://2022-blake3-aes-128-gcm:a%2Bb%2F%3D%3Ac%3D@h.com:8388".to_string(),
            format!("hysteria2://user%3Apw@h.com:443?sni=a.com&obfs=salamander&obfs-password=o%2Bp&insecure=1#{name}"),
            "hy2://pw@h.com".to_string(),
            format!("tuic://{ID}:p%40w@h.com:443?congestion_control=bbr&alpn=h3&sni=a.com#{name}"),
            "anytls://pw@h.com:8443?sni=a.com&fp=chrome&insecure=1".to_string(),
            "wireguard://a%2Bb%2Fc%3D@h.com:51820?publickey=d%2Be%2Ff%3D&address=10.0.0.2%2F32%2Cfd00%3A%3A2%2F128&reserved=1%2C2%2C3&mtu=1280".to_string(),
        ];
        for (i, link) in links.iter().enumerate() {
            let a = parse_link(link).unwrap_or_else(|e| panic!("case {i}: {e:?}"));
            let out = to_link(&a).unwrap_or_else(|| panic!("case {i}: no link"));
            let mut b = parse_link(&out).unwrap_or_else(|e| panic!("case {i} reparse: {e:?}"));
            b.id = a.id;
            assert_eq!(a, b, "case {i}");
        }
    }

    #[test]
    fn custom_and_unrepresentable_profiles_have_no_link() {
        let mut p = parse_link("ss://aes-256-gcm:pw@h.com:8388").unwrap();
        p.transport = Transport::Grpc {
            service_name: "s".into(),
        };
        assert_eq!(to_link(&p), None);
        p.protocol = Protocol::Custom {
            engine: EngineKind::Xray,
            json: serde_json::json!({}),
        };
        p.server = String::new();
        p.port = 0;
        assert_eq!(to_link(&p), None);
    }

    #[test]
    fn links_that_cannot_be_honoured_are_rejected() {
        let ss = URL_SAFE_NO_PAD.encode("aes-256-gcm:pw");
        let legacy = STANDARD.encode("aes-256-gcm:pw@h.com:8388?type=ws");
        let wg = "wireguard://k@h.com:1?publickey=p&address=a";
        let vless = format!("vless://{ID}@h.com:443?security=tls&sni=a.com");
        let tuic = "tuic://u:pw@h.com:443";
        let mut links = vec![
            format!("ss://{ss}@h.com:8388?type=ws&security=tls"),
            format!("ss://{ss}@h.com:8388?type=grpc"),
            format!("ss://{ss}@h.com:8388/?security=tls"),
            format!("ss://{ss}@h.com:8388?headerType=http"),
            format!("ss://{legacy}"),
            "hy2://pw@h.com:443?insecure=1&pinSHA256=AB".into(),
            "hy2://pw@h.com:443?mport=5000-6000".into(),
            format!("{wg}&presharedkey=k"),
            format!("{wg}&pre_shared_key=k"),
            format!("{vless}&type=grpc&authority=other.com"),
            format!("{vless}&type=grpc&host=other.com"),
            "trojan://pw@h.com:443?type=grpc&authority=other.com".into(),
            format!("{tuic}?udp_relay_mode=quic"),
            format!("{tuic}?disable_sni=1"),
            "anytls://pw@h.com?ech=abc".into(),
            format!("{vless}&pcs=AB"),
            format!("{vless}&vcn=b.com"),
            "trojan://pw@h.com:443?pinnedPeerCertSha256=AB".into(),
            "trojan://pw@h.com:443?verifyPeerCertByName=b.com".into(),
        ];
        for host in ["a%23b", "a%2Fb", "a%3Fb", "a%20b", "a%09b"] {
            links.push(format!("trojan://pw@{host}:443"));
        }
        for extra in [
            serde_json::json!({"net":"grpc","host":"other.com"}),
            serde_json::json!({"net":"grpc","tls":"tls","sni":"a.com","authority":"other.com"}),
            serde_json::json!({"tls":"tls","pcs":"AB"}),
            serde_json::json!({"add":"a b"}),
        ] {
            let mut json = serde_json::json!({"add":"h.com","port":443,"id":ID});
            json.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            links.push(vmess(json));
        }
        for link in &links {
            assert!(parse_link(link).is_err(), "case {link:?} was accepted");
        }
    }

    #[test]
    fn public_key_without_tls_is_rejected() {
        let ss = URL_SAFE_NO_PAD.encode("aes-256-gcm:pw");
        let mut links = vec![
            format!("vless://{ID}@h.com:443?security=none&pbk=PUB"),
            format!("vless://{ID}@h.com:443?pbk=PUB"),
            "trojan://pw@h.com:443?security=none&pbk=PUB".into(),
            format!("ss://{ss}@h.com:8388?pbk=PUB"),
        ];
        for tls in ["none", ""] {
            links.push(vmess(
                serde_json::json!({"add":"h.com","port":443,"id":ID,"tls":tls,"pbk":"PUB"}),
            ));
        }
        for link in &links {
            assert!(parse_link(link).is_err(), "case {link:?} was accepted");
        }
        assert!(parse_link("trojan://pw@h.com:443?security=none&pbk=").is_ok());
    }

    #[test]
    fn harmless_values_are_accepted() {
        let ss = URL_SAFE_NO_PAD.encode("aes-256-gcm:pw");
        let links = [
            format!("ss://{ss}@h.com:8388/?type=tcp&security=none&headerType=none&plugin="),
            "hy2://pw@h.com:443?pinSHA256=&mport=".to_string(),
            "wireguard://k@h.com:1?publickey=p&address=a&presharedkey=".to_string(),
            "tuic://u:pw@h.com:443?udp_relay_mode=native&disable_sni=0".to_string(),
            format!("vless://{ID}@h.com:443?type=grpc&security=tls&sni=a.com&authority=A.com"),
            format!("vless://{ID}@h.com:443?type=grpc&authority=h.com"),
            vmess(
                serde_json::json!({"add":"h.com","port":443,"id":ID,"net":"grpc","host":"h.com","ech":""}),
            ),
        ];
        for (i, link) in links.iter().enumerate() {
            assert!(parse_link(link).is_ok(), "case {i}");
        }
    }

    #[test]
    fn insecure_export_uses_the_name_other_clients_read() {
        for (link, want, not) in [
            (
                "hy2://pw@h.com:443?insecure=1",
                "insecure=1",
                "allowInsecure",
            ),
            (
                "anytls://pw@h.com:443?allowInsecure=1",
                "insecure=1",
                "allowInsecure",
            ),
            (
                "tuic://u:pw@h.com:443?insecure=1",
                "allow_insecure=1",
                "allowInsecure",
            ),
        ] {
            let out = to_link(&parse_link(link).unwrap()).unwrap();
            assert!(out.contains(want) && !out.contains(not), "{want}");
        }
    }
}
