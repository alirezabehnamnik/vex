//! Checks for the parts of a profile passed to an engine as the user wrote them: custom outbounds, endpoints and XHTTP `extra`.
//! Outbound types are an allow list; anything that reads files, runs programs, opens ports or points at something we do not supply is refused.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value, json};

use super::{BuildError, is_encrypted, is_private, unsupported, xray};
use crate::model::EngineKind;

/// Reserved tag prefix.
const RESERVED: &str = "vex-";

pub(super) struct Selected {
    pub outbounds: Vec<Value>,
    pub endpoints: Vec<Value>,
    pub proxy: String,
}

impl Selected {
    pub fn into_value(self) -> Value {
        json!([self.outbounds, self.endpoints])
    }
}

/// A server address that names a socket or an environment variable.
pub(super) fn is_local_reference(address: &str) -> bool {
    address.starts_with(['/', '@', '\\']) || address.to_ascii_lowercase().starts_with("env:")
}

/// A member by name in any case, as Xray reads it.
pub(super) fn member<'a>(map: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn text<'a>(map: &'a Map<String, Value>, name: &str) -> &'a str {
    member(map, name)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn is_blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_u64() == Some(0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

/// Refuses settings that reach outside the connection, and collects the tags
/// that are referred to. The nesting was bounded on import.
pub(super) fn check_written(value: &Value, refs: &mut Vec<String>) -> Result<(), BuildError> {
    let map = match value {
        Value::Array(items) => return items.iter().try_for_each(|v| check_written(v, refs)),
        Value::Object(map) => map,
        _ => return Ok(()),
    };
    let mut seen = HashSet::new();
    for (key, value) in map {
        // Engines match keys without case, so two such keys are ambiguous.
        if !key.is_ascii() || !seen.insert(key.to_ascii_lowercase()) {
            return Err(unsupported("ambiguous setting name"));
        }
        let name = key.to_ascii_lowercase().replace('_', "");
        // HTTP header names are free text, not settings.
        if name == "headers" || is_blank(value) {
            continue;
        }
        let names_file = (name.ends_with("path") && name != "path")
            || name.ends_with("file")
            || name.ends_with("directory")
            || matches!(name.as_str(), "masterkeylog" | "torrc");
        if names_file {
            return Err(unsupported("a setting that names a file"));
        }
        if name.starts_with("listen") || name == "system" {
            return Err(unsupported("a setting that opens a port or an interface"));
        }
        if name == "reverse" {
            return Err(unsupported("reverse proxy"));
        }
        if name == "pluginopts" && value.as_str().is_none_or(|v| v.contains("cert")) {
            return Err(unsupported("plugin certificate"));
        }
        match (name.as_str(), value) {
            ("address" | "server" | "dest" | "serveraddress", Value::String(s))
                if is_local_reference(s) =>
            {
                return Err(unsupported("a local socket or variable as address"));
            }
            ("detour" | "dialerproxy", Value::String(tag)) => refs.push(tag.clone()),
            ("proxysettings", Value::Object(proxy)) => refs.push(text(proxy, "tag").into()),
            // Their DNS servers are not kept.
            ("domainresolver", _) => return Err(unsupported("a missing DNS server tag")),
            _ => {}
        }
        check_written(value, refs)?;
    }
    Ok(())
}

#[derive(PartialEq)]
enum Kind {
    Proxy,
    Plain,
}

fn kind(engine: EngineKind, outbound: &Map<String, Value>) -> Result<Kind, BuildError> {
    let kind = match engine {
        EngineKind::SingBox => match text(outbound, "type") {
            "socks" | "http" | "shadowsocks" | "vmess" | "vless" | "trojan" | "hysteria"
            | "hysteria2" | "tuic" | "anytls" | "shadowtls" | "selector" | "urltest" => Kind::Proxy,
            // Without a host key any server would be trusted.
            "ssh" if member(outbound, "host_key").is_some_and(|k| !is_blank(k)) => Kind::Proxy,
            "direct" | "block" => Kind::Plain,
            _ => return Err(unsupported("custom outbound type")),
        },
        EngineKind::Xray => match text(outbound, "protocol").to_ascii_lowercase().as_str() {
            "socks" | "http" | "shadowsocks" | "vmess" | "vless" | "trojan" | "wireguard"
            | "hysteria" => Kind::Proxy,
            "freedom" | "direct" | "blackhole" | "block" | "dns" => Kind::Plain,
            _ => return Err(unsupported("custom outbound protocol")),
        },
    };
    Ok(kind)
}

#[derive(PartialEq)]
pub(super) enum Exposure {
    Safe,
    /// Allowed once the user has confirmed the profile as insecure.
    Confirmable,
    Refused,
}

fn entries(list: &Value) -> Option<Vec<&Map<String, Value>>> {
    let list = list.as_array().filter(|list| !list.is_empty())?;
    list.iter().map(Value::as_object).collect()
}

/// The servers of an Xray VLESS, VMess or Trojan `settings`: flat, or listed
/// under `vnext` or `servers`. `None` for any mix of the two or an empty list,
/// as Xray's precedence between them is not modelled here.
fn xray_servers<'a>(
    protocol: &str,
    settings: &'a Map<String, Value>,
) -> Option<Vec<&'a Map<String, Value>>> {
    let Some(list) = member(settings, "vnext").or_else(|| member(settings, "servers")) else {
        return member(settings, "users").is_none().then(|| vec![settings]);
    };
    if settings.len() != 1 {
        return None;
    }
    let servers = entries(list)?;
    for server in &servers {
        match member(server, "users") {
            None if protocol == "trojan" => {}
            Some(users) if protocol != "trojan" => {
                entries(users)?;
                if member(server, "security").is_some() || member(server, "encryption").is_some() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(servers)
}

/// VLESS, Trojan and unciphered VMess have no encryption of their own, so to a
/// public server they need TLS or REALITY.
pub(super) fn exposure(engine: EngineKind, outbound: &Map<String, Value>) -> Exposure {
    let object = |map, name| member(map, name).and_then(Value::as_object);
    let whole = Value::Object(outbound.clone());
    // Flat, or listed under `vnext` or `servers`. `None` for a mix or an empty list: Xray's precedence between them is not modelled.
    if engine == EngineKind::Xray && xray::has_unprotected_download(&whole) {
        return Exposure::Refused;
    }
    let (protocol, protected) = match engine {
        EngineKind::SingBox => {
            let tls = object(outbound, "tls").and_then(|tls| member(tls, "enabled"));
            (
                text(outbound, "type").to_string(),
                tls.and_then(Value::as_bool) == Some(true),
            )
        }
        EngineKind::Xray => {
            let security = object(outbound, "streamSettings").map_or("", |s| text(s, "security"));
            (
                text(outbound, "protocol").to_ascii_lowercase(),
                matches!(security.to_ascii_lowercase().as_str(), "tls" | "reality"),
            )
        }
    };
    if protected || !matches!(protocol.as_str(), "vless" | "trojan" | "vmess") {
        return Exposure::Safe;
    }
    let servers = match engine {
        EngineKind::SingBox => Some(vec![outbound]),
        EngineKind::Xray => object(outbound, "settings").and_then(|s| xray_servers(&protocol, s)),
    };
    let Some(servers) = servers else {
        return Exposure::Refused;
    };
    // Through another outbound a private address is not on our network, and the
    // hop to it may be readable or redirected.
    let mut refs = Vec::new();
    let chained = check_written(&whole, &mut refs).is_err() || !refs.is_empty();
    let address = match engine {
        EngineKind::SingBox => "server",
        EngineKind::Xray => "address",
    };
    let readable = servers.iter().any(|server| {
        if !chained && is_private(text(server, address)) {
            return false;
        }
        let users = member(server, "users")
            .and_then(entries)
            .unwrap_or_else(|| vec![server]);
        match protocol.as_str() {
            // Only Xray has VLESS Encryption.
            "vless" => {
                engine == EngineKind::SingBox
                    || users.iter().any(|u| !is_encrypted(text(u, "encryption")))
            }
            "vmess" => users.iter().any(|u| {
                let cipher = text(u, "security");
                cipher.eq_ignore_ascii_case("none") || cipher.eq_ignore_ascii_case("zero")
            }),
            _ => true,
        }
    });
    match (readable, protocol.as_str(), engine) {
        (false, ..) => Exposure::Safe,
        // Xray will not start with such a VLESS or Trojan outbound.
        (true, "vless" | "trojan", EngineKind::SingBox) => Exposure::Confirmable,
        _ => Exposure::Refused,
    }
}

/// Traffic must always end at a server, never at direct or block, through selectors and urltests.
struct Groups<'a> {
    by_tag: HashMap<&'a str, &'a Map<String, Value>>,
    path: HashSet<&'a str>,
    done: HashSet<(&'a str, bool)>,
}

impl<'a> Groups<'a> {
    /// A selector uses its `default`, else its first member. A urltest may use any member, so all must be good.
    fn check(&mut self, outbound: &'a Map<String, Value>, every: bool) -> Result<(), BuildError> {
        let group = text(outbound, "type");
        if !matches!(group, "selector" | "urltest") {
            return match kind(EngineKind::SingBox, outbound)? {
                Kind::Proxy => Ok(()),
                Kind::Plain => Err(unsupported("the first outbound is not a proxy")),
            };
        }
        let every = every || group == "urltest";
        let tag = text(outbound, "tag");
        if self.done.contains(&(tag, every)) {
            return Ok(());
        }
        if !tag.is_empty() && !self.path.insert(tag) {
            return Err(unsupported("outbound groups that loop"));
        }
        let members: Vec<&str> = member(outbound, "outbounds")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|v| v.as_str().unwrap_or_default())
            .collect();
        let default = text(outbound, "default");
        let used = if every {
            members
        } else if default.is_empty() {
            members.into_iter().take(1).collect()
        } else {
            vec![default]
        };
        if used.is_empty() {
            return Err(unsupported("an empty outbound group"));
        }
        for name in used {
            let next = *self
                .by_tag
                .get(name)
                .ok_or_else(|| unsupported("a missing outbound tag"))?;
            self.check(next, every)?;
        }
        self.path.remove(tag);
        if !tag.is_empty() {
            self.done.insert((tag, every));
        }
        Ok(())
    }
}

fn objects(value: Option<&Value>) -> Result<Vec<&Map<String, Value>>, BuildError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    value
        .as_array()
        .and_then(|list| list.iter().map(Value::as_object).collect())
        .ok_or_else(|| unsupported("custom outbound list"))
}

/// Takes the outbounds from a custom config, the first being the proxy. A
/// sing-box WireGuard endpoint is the proxy when no outbound comes before it
/// but direct or block ones. Nothing else is kept.
pub(super) fn select(engine: EngineKind, config: &Value) -> Result<Selected, BuildError> {
    let outbounds = objects(config.get("outbounds"))?;
    let first = outbounds
        .first()
        .ok_or_else(|| unsupported("no outbound"))?;
    let mut endpoints = Vec::new();
    let mut proxy_tag = text(first, "tag").to_string();
    let mut untagged = false;
    if kind(engine, first)? == Kind::Proxy {
        if engine == EngineKind::SingBox {
            let mut groups = Groups {
                by_tag: outbounds.iter().map(|o| (text(o, "tag"), *o)).collect(),
                path: HashSet::new(),
                done: HashSet::new(),
            };
            groups.by_tag.remove("");
            groups.check(first, false)?;
        }
        untagged = proxy_tag.is_empty();
    } else {
        let all = match engine {
            EngineKind::SingBox => objects(config.get("endpoints"))?,
            EngineKind::Xray => Vec::new(),
        };
        match all.as_slice() {
            [only] if text(only, "type") == "wireguard" && !text(only, "tag").is_empty() => {
                proxy_tag = text(only, "tag").into();
                endpoints.push(*only);
            }
            _ => return Err(unsupported("the first outbound is not a proxy")),
        }
    }

    let mut tags = HashSet::new();
    let mut refs = Vec::new();
    for item in outbounds.iter().chain(&endpoints) {
        let tag = text(item, "tag");
        if tag.to_ascii_lowercase().starts_with(RESERVED) {
            return Err(unsupported("reserved tag"));
        }
        if !tag.is_empty() && !tags.insert(tag) {
            return Err(unsupported("repeated tag"));
        }
    }
    for outbound in &outbounds {
        kind(engine, outbound)?;
        if matches!(text(outbound, "type"), "selector" | "urltest") {
            let members = member(outbound, "outbounds").and_then(Value::as_array);
            refs.extend(
                members
                    .into_iter()
                    .flatten()
                    .map(|v| v.as_str().unwrap_or_default().to_string()),
            );
            let default = text(outbound, "default");
            if !default.is_empty() {
                refs.push(default.into());
            }
        }
    }
    for item in outbounds.iter().chain(&endpoints) {
        check_written(&Value::Object((*item).clone()), &mut refs)?;
    }
    if refs.iter().any(|tag| !tags.contains(tag.as_str())) {
        return Err(unsupported("a missing outbound tag"));
    }

    let clone = |list: &[&Map<String, Value>]| -> Vec<Value> {
        list.iter().map(|m| Value::Object((*m).clone())).collect()
    };
    let mut selected = Selected {
        outbounds: clone(&outbounds),
        endpoints: clone(&endpoints),
        proxy: proxy_tag,
    };
    if untagged {
        selected.proxy = format!("{RESERVED}proxy");
        selected.outbounds[0]["tag"] = selected.proxy.clone().into();
    }
    Ok(selected)
}
