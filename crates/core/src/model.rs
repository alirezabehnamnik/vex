use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// One server. Custom profiles use an empty `server` and port 0 unless known.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub id: Uuid,
    pub group_id: Uuid,
    pub name: String,
    pub server: String,
    pub port: u16,
    pub protocol: Protocol,
    pub transport: Transport,
    pub security: Security,
    /// The user said yes to skipping certificate verification for this profile.
    pub insecure_confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Protocol {
    Vless {
        uuid: String,
        flow: Option<String>,
        /// "none" when unset.
        encryption: String,
    },
    Vmess {
        uuid: String,
        alter_id: u16,
        cipher: String,
    },
    Trojan {
        password: String,
    },
    Shadowsocks {
        method: String,
        password: String,
    },
    Hysteria2 {
        password: String,
        obfs_password: Option<String>,
    },
    Tuic {
        uuid: String,
        password: String,
        congestion: String,
    },
    AnyTls {
        password: String,
    },
    WireGuard {
        private_key: String,
        peer_public_key: String,
        addresses: Vec<String>,
        reserved: Option<[u8; 3]>,
        mtu: u32,
    },
    Custom {
        engine: EngineKind,
        json: serde_json::Value,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Transport {
    Tcp {
        http_host: Option<String>,
        http_path: Option<String>,
    },
    Ws {
        path: String,
        host: Option<String>,
        early_data: u32,
    },
    Grpc {
        service_name: String,
    },
    HttpUpgrade {
        path: String,
        host: Option<String>,
    },
    Xhttp {
        path: String,
        host: Option<String>,
        mode: String,
        extra: Option<serde_json::Value>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Security {
    None,
    Tls {
        sni: Option<String>,
        alpn: Vec<String>,
        fingerprint: Option<String>,
        insecure: bool,
    },
    Reality {
        sni: String,
        public_key: String,
        short_id: String,
        fingerprint: String,
        spider_x: String,
        mldsa65_verify: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EngineKind {
    SingBox,
    Xray,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub id: Uuid,
    pub name: String,
    pub subscription_url: Option<String>,
    pub update_hours: Option<u32>,
    pub last_update: Option<i64>,
    /// The user gave no name, so the provider's title may replace it.
    #[serde(default)]
    pub auto_name: bool,
    /// What the provider last said about the subscription.
    #[serde(default)]
    pub usage: Option<Usage>,
    /// The provider's notice to its users, cleaned and capped.
    #[serde(default)]
    pub announce: Option<String>,
    /// Where the notice points. Only ever `http` or `https`.
    #[serde(default)]
    pub announce_url: Option<String>,
}

/// The `subscription-userinfo` header. Bytes and seconds since 1970. A field
/// the provider did not send is `None`; 0 in `total` or `expire` is unlimited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_json_round_trip() {
        let profile = Profile {
            id: Uuid::new_v4(),
            group_id: Uuid::new_v4(),
            name: "Test \u{1F680}".into(),
            server: "example.com".into(),
            port: 443,
            protocol: Protocol::Vless {
                uuid: "00000000-0000-0000-0000-000000000001".into(),
                flow: None,
                encryption: "none".into(),
            },
            transport: Transport::Xhttp {
                path: "/x".into(),
                host: Some("example.com".into()),
                mode: "auto".into(),
                extra: Some(serde_json::json!({ "xPaddingBytes": "100-1000" })),
            },
            security: Security::Reality {
                sni: "example.org".into(),
                public_key: "made-up-public-key".into(),
                short_id: "0123abcd".into(),
                fingerprint: "chrome".into(),
                spider_x: "/".into(),
                mldsa65_verify: None,
            },
            insecure_confirmed: false,
        };

        let json = serde_json::to_string(&profile).unwrap();
        let back: Profile = serde_json::from_str(&json).unwrap();

        assert_eq!(back, profile);
    }
}
