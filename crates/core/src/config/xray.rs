use serde_json::{Map, Value, json};

use super::{
    BuildError, RunOptions, custom, is_encrypted, is_private, needs_http1, tun, unsupported,
};
use crate::model::{EngineKind, Profile, Protocol, Security, Transport};

pub(super) fn config(p: &Profile, o: &RunOptions) -> Result<Value, BuildError> {
    let outbounds = match &p.protocol {
        Protocol::Custom { json, .. } => custom::select(EngineKind::Xray, json)?.outbounds,
        _ => vec![outbound(p)?],
    };
    let mut config = json!({
        "log": { "loglevel": "warning", "access": "none" },
        "inbounds": [{
            "tag": "vex-in", "protocol": "socks",
            "listen": "127.0.0.1", "port": o.xray_port,
            "settings": { "auth": "noauth", "udp": true, "ip": "127.0.0.1" },
        }],
        "outbounds": outbounds,
    });
    if let Some(t) = &o.tun {
        // In Whole PC mode no port on loopback is open to every program.
        let settings = &mut config["inbounds"][0]["settings"];
        settings["auth"] = "password".into();
        settings["accounts"] = json!([{ "user": t.egress_user, "pass": t.egress_pass }]);
        tun::dial_through_egress(&mut config, t);
    }
    Ok(config)
}

fn outbound(p: &Profile) -> Result<Value, BuildError> {
    let (protocol, mut settings, encrypts_itself) = match &p.protocol {
        Protocol::Vless {
            uuid,
            flow,
            encryption,
        } => {
            let encryption = if is_encrypted(encryption) {
                encryption
            } else {
                "none"
            };
            let mut settings = json!({ "id": uuid, "encryption": encryption });
            if let Some(flow) = flow.as_deref().filter(|f| !f.is_empty()) {
                settings["flow"] = flow.into();
            }
            ("vless", settings, encryption != "none")
        }
        Protocol::Vmess {
            uuid,
            alter_id,
            cipher,
        } => {
            if *alter_id != 0 {
                return Err(unsupported("VMess alter id"));
            }
            ("vmess", json!({ "id": uuid, "security": cipher }), true)
        }
        Protocol::Trojan { password } => ("trojan", json!({ "password": password }), false),
        _ => return Err(unsupported("protocol in Xray")),
    };
    // Xray refuses to start such a config.
    if !encrypts_itself && p.security == Security::None && !is_private(&p.server) {
        return Err(unsupported("no encryption to a public server"));
    }
    settings["address"] = p.server.clone().into();
    settings["port"] = p.port.into();
    Ok(json!({
        "tag": "proxy", "protocol": protocol, "settings": settings,
        "streamSettings": stream(p)?,
    }))
}

fn set(object: &mut Value, key: &str, value: Option<&str>) {
    if let Some(value) = value.filter(|v| !v.is_empty()) {
        object[key] = value.into();
    }
}

fn list(text: &str) -> Vec<&str> {
    text.split(',').map(str::trim).collect()
}

fn stream(p: &Profile) -> Result<Value, BuildError> {
    let mut stream = match &p.transport {
        Transport::Tcp {
            http_host: None,
            http_path: None,
        } => json!({ "network": "raw" }),
        Transport::Tcp {
            http_host,
            http_path,
        } => {
            // Without a Host of its own Xray would make one up.
            let host = http_host.as_deref().unwrap_or(&p.server);
            let path = http_path.as_deref().unwrap_or("/");
            json!({ "network": "raw", "rawSettings": { "header": {
                "type": "http",
                "request": { "version": "1.1", "method": "GET", "path": list(path),
                             "headers": { "Host": list(host) } },
            }}})
        }
        Transport::Ws {
            path,
            host,
            early_data,
        } => {
            // Xray takes the early data size from the path.
            let path = match early_data {
                0 => path.clone(),
                n if path.contains('?') => format!("{path}&ed={n}"),
                n => format!("{path}?ed={n}"),
            };
            let mut ws = json!({ "path": path });
            set(&mut ws, "host", host.as_deref());
            json!({ "network": "ws", "wsSettings": ws })
        }
        Transport::Grpc { service_name } => {
            json!({ "network": "grpc", "grpcSettings": { "serviceName": service_name } })
        }
        Transport::HttpUpgrade { path, host } => {
            let mut upgrade = json!({ "path": path });
            set(&mut upgrade, "host", host.as_deref());
            json!({ "network": "httpupgrade", "httpupgradeSettings": upgrade })
        }
        Transport::Xhttp {
            path,
            host,
            mode,
            extra,
        } => {
            let mode = if mode.is_empty() { "auto" } else { mode };
            let mut xhttp = json!({ "path": path, "mode": mode });
            set(&mut xhttp, "host", host.as_deref());
            if let Some(extra) = extra {
                xhttp["extra"] = checked_extra(extra, &p.security)?;
            }
            json!({ "network": "xhttp", "xhttpSettings": xhttp })
        }
    };
    match &p.security {
        Security::None => stream["security"] = "none".into(),
        Security::Tls {
            sni,
            alpn,
            fingerprint,
            insecure: _,
        } => {
            let mut tls = Value::Object(Map::new());
            set(&mut tls, "serverName", sni.as_deref());
            set(&mut tls, "fingerprint", fingerprint.as_deref());
            if needs_http1(&p.transport) {
                tls["alpn"] = json!(["http/1.1"]);
            } else if !alpn.is_empty() {
                tls["alpn"] = json!(alpn);
            }
            stream["security"] = "tls".into();
            stream["tlsSettings"] = tls;
        }
        Security::Reality {
            sni,
            public_key,
            short_id,
            fingerprint,
            spider_x,
            mldsa65_verify,
        } => {
            let mut reality =
                json!({ "serverName": sni, "password": public_key, "shortId": short_id });
            set(&mut reality, "fingerprint", Some(fingerprint));
            set(&mut reality, "spiderX", Some(spider_x));
            set(&mut reality, "mldsa65Verify", mldsa65_verify.as_deref());
            if !matches!(
                p.transport,
                Transport::Tcp { .. } | Transport::Xhttp { .. } | Transport::Grpc { .. }
            ) {
                return Err(unsupported("REALITY with this transport in Xray"));
            }
            stream["security"] = "reality".into();
            stream["realitySettings"] = reality;
        }
    }
    Ok(stream)
}

/// XHTTP `extra` comes from the link and may hold a second set of stream
/// settings for downloads.
fn checked_extra(extra: &Value, security: &Security) -> Result<Value, BuildError> {
    if !extra.is_object() {
        return Err(unsupported("XHTTP extra"));
    }
    let mut refs = Vec::new();
    custom::check_written(extra, &mut refs)?;
    if !refs.is_empty() {
        return Err(unsupported("a missing outbound tag"));
    }
    if *security != Security::None && has_unprotected_download(extra) {
        return Err(unsupported("XHTTP download without TLS"));
    }
    Ok(extra.clone())
}

/// A `downloadSettings` without TLS or REALITY, at any depth.
pub(super) fn has_unprotected_download(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(has_unprotected_download),
        Value::Object(map) => map.iter().any(|(key, value)| {
            let unprotected = key.eq_ignore_ascii_case("downloadSettings")
                && !value.is_null()
                && !value
                    .as_object()
                    .and_then(|d| custom::member(d, "security"))
                    .and_then(Value::as_str)
                    .is_some_and(|s| {
                        s.eq_ignore_ascii_case("tls") || s.eq_ignore_ascii_case("reality")
                    });
            unprotected || has_unprotected_download(value)
        }),
        _ => false,
    }
}
