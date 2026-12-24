//! Order: the user's rules (list order), then the apps, then the preset; the rest uses the VPN.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Host;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Preset {
    #[default]
    Everything,
    IranDirect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Vpn,
    Direct,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Match {
    App(String),
    Domain(String),
    /// One address, or a range written as `address/prefix`.
    Ip(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: Uuid,
    pub target: Match,
    pub action: Action,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppMode {
    /// Every app uses the VPN except the listed ones.
    #[default]
    Except,
    /// With none of them on, every app uses the VPN: an empty list must not turn it off unnoticed.
    Only,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct App {
    /// The full path of a program, or an app's package name on a phone. It is
    /// only compared, never opened.
    pub path: String,
    pub on: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rules {
    pub preset: Preset,
    pub app_mode: AppMode,
    pub apps: Vec<App>,
    pub custom: Vec<Rule>,
}

impl Rules {
    /// Vex adds itself so its own requests keep using the VPN.
    pub fn with_own_app(mut self, path: &str) -> Self {
        if self.app_mode == AppMode::Only && self.apps.iter().any(|a| a.on) {
            self.apps.push(App {
                path: path.into(),
                on: true,
            });
        }
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleError {
    BadApp,
    BadDomain,
    BadIp,
    /// Local addresses always go direct, so a rule for them would do nothing.
    PrivateIp,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadApp => "not the full path of a program or the name of an app package",
            Self::BadDomain => "not a domain name",
            Self::BadIp => "not an IP address or range",
            Self::PrivateIp => "local addresses always go direct",
        })
    }
}

impl std::error::Error for RuleError {}

const PHONE: bool = cfg!(target_os = "android");

pub fn normalize(target: Match) -> Result<Match, RuleError> {
    normalize_on(target, PHONE)
}

pub(crate) fn normalize_on(target: Match, phone: bool) -> Result<Match, RuleError> {
    match target {
        Match::App(name) => app(&name, phone).map(Match::App),
        Match::Domain(name) => domain(&name).map(Match::Domain),
        Match::Ip(text) => ip(&text).map(Match::Ip),
    }
}

pub fn normalize_apps(apps: Vec<App>) -> Result<Vec<App>, RuleError> {
    normalize_apps_on(apps, PHONE)
}

pub(crate) fn normalize_apps_on(apps: Vec<App>, phone: bool) -> Result<Vec<App>, RuleError> {
    // Windows ignores case in paths; two packages may differ in nothing else.
    let key = |path: &str| {
        if phone {
            path.to_owned()
        } else {
            path.to_lowercase()
        }
    };
    let mut list: Vec<App> = Vec::with_capacity(apps.len());
    for App { path, on } in apps {
        let path = app(&path, phone)?;
        let name = key(&path);
        match list.iter_mut().find(|a| key(&a.path) == name) {
            Some(same) => same.on |= on,
            None => list.push(App { path, on }),
        }
    }
    Ok(list)
}

/// An Android package name: `com.example.app`.
pub(crate) fn is_package(name: &str) -> bool {
    let part = |part: &str| {
        part.starts_with(|c: char| c.is_ascii_alphabetic())
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    name.len() <= 255 && name.contains('.') && name.split('.').all(part)
}

fn app(path: &str, phone: bool) -> Result<String, RuleError> {
    if phone {
        let name = path.trim();
        return if is_package(name) {
            Ok(name.into())
        } else {
            Err(RuleError::BadApp)
        };
    }
    let path = path.trim().replace('/', "\\");
    let mut chars = path.chars();
    let drive = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.next() == Some(':')
        && chars.next() == Some('\\');
    if !(drive || path.starts_with("\\\\"))
        || path.len() > 1024
        || path.chars().any(|c| c.is_control() || c == '"')
        || !path.to_ascii_lowercase().ends_with(".exe")
    {
        return Err(RuleError::BadApp);
    }
    Ok(path)
}

fn domain(name: &str) -> Result<String, RuleError> {
    let name = name.trim();
    let name = name.strip_prefix("*.").unwrap_or(name);
    let name = name.strip_prefix('.').unwrap_or(name);
    let name = name.strip_suffix('.').unwrap_or(name);
    // The parser would decode it.
    if name.contains('%') {
        return Err(RuleError::BadDomain);
    }
    let Ok(Host::Domain(name)) = Host::parse(name) else {
        return Err(RuleError::BadDomain);
    };
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if name.len() > 253 || !name.split('.').all(label) {
        return Err(RuleError::BadDomain);
    }
    Ok(name)
}

/// The address as bits from the top, and how many there are.
fn bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(ip) => (u128::from(u32::from(ip)) << 96, 32),
        IpAddr::V6(ip) => (u128::from(ip), 128),
    }
}

fn mask(prefix: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0)
}

const LOCAL_V4: [(&str, u8); 8] = [
    ("0.0.0.0", 8),
    ("10.0.0.0", 8),
    ("127.0.0.0", 8),
    ("169.254.0.0", 16),
    ("172.16.0.0", 12),
    ("192.168.0.0", 16),
    ("224.0.0.0", 4),
    ("255.255.255.255", 32),
];
const LOCAL_V6: [(&str, u8); 5] = [
    ("::", 128),
    ("::1", 128),
    ("fc00::", 7),
    ("fe80::", 10),
    ("ff00::", 8),
];

fn ip(text: &str) -> Result<String, RuleError> {
    let text = text.trim();
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    let mut address: IpAddr = address.parse().map_err(|_| RuleError::BadIp)?;
    let mut prefix = match prefix {
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            p.parse::<u8>().map_err(|_| RuleError::BadIp)?
        }
        Some(_) => return Err(RuleError::BadIp),
        None => bits(address).1,
    };
    if prefix > bits(address).1 {
        return Err(RuleError::BadIp);
    }
    // An IPv4 address written as IPv6 is matched as IPv4.
    if address.is_ipv6() && prefix >= 96 && address.to_canonical().is_ipv4() {
        address = address.to_canonical();
        prefix -= 96;
    }
    let (value, width) = bits(address);
    let value = value & mask(prefix);
    let local: &[(&str, u8)] = if width == 32 { &LOCAL_V4 } else { &LOCAL_V6 };
    let is_local = local.iter().any(|(net, length)| {
        net.parse::<IpAddr>()
            .is_ok_and(|net| prefix >= *length && value & mask(*length) == bits(net).0)
    });
    if is_local {
        return Err(RuleError::PrivateIp);
    }
    let network = if width == 32 {
        IpAddr::from(((value >> 96) as u32).to_be_bytes())
    } else {
        IpAddr::V6(Ipv6Addr::from(value))
    };
    Ok(if prefix == width {
        network.to_string()
    } else {
        format!("{network}/{prefix}")
    })
}

/// `app-1.2.3`, the folder Discord-style updaters put each version in.
fn is_version_folder(name: &str) -> bool {
    name.get(..4)
        .is_some_and(|start| start.eq_ignore_ascii_case("app-"))
        && name[4..].starts_with(|c: char| c.is_ascii_digit())
        && name[4..].chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// `Some.App_1.2.3.0_x64__publisher`, the folder a Store app version is in, as
/// what is before and after the version.
fn store_version(name: &str) -> Option<(&str, &str)> {
    let (app, rest) = name.split_once('_')?;
    let (version, rest) = rest.split_once('_')?;
    let numbers = version.starts_with(|c: char| c.is_ascii_digit())
        && version.chars().all(|c| c.is_ascii_digit() || c == '.');
    numbers.then_some((app, rest))
}

fn escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if "\\.+*?()|[]{}^$".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// sing-box compares `process_path` exactly, so the path becomes an anchored
/// expression that ignores case.
pub(crate) fn path_pattern(path: &str) -> String {
    let parts: Vec<&str> = path.split('\\').collect();
    let last = parts.len() - 1;
    let parts: Vec<String> = parts
        .iter()
        .enumerate()
        .map(|(i, part)| {
            if i < last && is_version_folder(part) {
                return "app-[0-9.]+".to_string();
            }
            if i < last
                && i > 0
                && parts[i - 1].eq_ignore_ascii_case("WindowsApps")
                && let Some((app, rest)) = store_version(part)
            {
                return format!("{}_[0-9.]+_{}", escape(app), escape(rest));
            }
            escape(part)
        })
        .collect();
    format!("(?i)^{}$", parts.join("\\\\"))
}

/// The sing-box fields that match a normalized target.
pub(crate) fn matcher(target: &Match) -> Value {
    match target {
        // A path always has a backslash in it, a package never.
        Match::App(name) if is_package(name) => json!({ "package_name": [name] }),
        Match::App(path) => json!({ "process_path_regex": [path_pattern(path)] }),
        Match::Domain(name) => json!({ "domain": [name], "domain_suffix": [format!(".{name}")] }),
        Match::Ip(range) => json!({ "ip_cidr": [range] }),
    }
}

/// Which apps a phone sends into the VPN. Both lists are never filled at once.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Tunnelled {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

/// `own` (Vex) always stays outside. An app with its own enabled rule that needs the engine is let in, since rules come before the list.
pub(crate) fn tunnelled(rules: &Rules, own: &str) -> Result<Tunnelled, RuleError> {
    let mut ruled = Vec::new();
    for rule in rules.custom.iter().filter(|r| r.enabled) {
        if let Match::App(name) = &rule.target
            && rule.action != Action::Direct
        {
            ruled.push(app(name, true)?);
        }
    }
    let listed: Vec<String> = normalize_apps_on(rules.apps.clone(), true)?
        .into_iter()
        .filter(|a| a.on && a.path != own)
        .map(|a| a.path)
        .collect();
    if rules.app_mode == AppMode::Only && !listed.is_empty() {
        let mut include = listed;
        for name in ruled {
            if name != own && !include.contains(&name) {
                include.push(name);
            }
        }
        return Ok(Tunnelled {
            include,
            exclude: Vec::new(),
        });
    }
    let mut exclude = vec![own.to_owned()];
    if rules.app_mode == AppMode::Except {
        exclude.extend(listed.into_iter().filter(|name| !ruled.contains(name)));
    }
    Ok(Tunnelled {
        include: Vec::new(),
        exclude,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RunOptions, build};
    use crate::links::parse_link;

    fn on(path: &str) -> App {
        App {
            path: path.into(),
            on: true,
        }
    }

    #[test]
    fn a_phone_names_apps_by_package() {
        let phone = |name: &str| normalize_on(Match::App(name.into()), true);
        assert_eq!(
            phone(" com.Example.app_2 "),
            Ok(Match::App("com.Example.app_2".into()))
        );
        let long = format!("com.{}", "a".repeat(252));
        for bad in [
            "",
            "android",
            "com..app",
            "com.example.",
            ".com.example",
            "com.2example",
            "com.example-app",
            "com.example app",
            "com.example\"",
            "com.exämple",
            r"C:\Apps\Game.exe",
            &long,
        ] {
            assert_eq!(phone(bad), Err(RuleError::BadApp), "{bad}");
        }
        // Each platform takes only its own form.
        assert_eq!(
            normalize_on(Match::App("com.example.app".into()), false),
            Err(RuleError::BadApp)
        );
    }

    #[test]
    fn packages_are_kept_once_and_differ_by_case() {
        let off = App {
            path: "com.a.one".into(),
            on: false,
        };
        assert_eq!(
            normalize_apps_on(vec![off, on("com.a.One"), on(" com.a.one")], true),
            Ok(vec![on("com.a.one"), on("com.a.One")])
        );
    }

    #[test]
    fn a_package_rule_is_matched_by_name() {
        assert_eq!(
            matcher(&Match::App("com.example.app".into())),
            json!({ "package_name": ["com.example.app"] })
        );
    }

    #[test]
    fn a_phone_sends_the_right_apps_into_the_vpn() {
        let own = "ir.reyden.vex";
        let sort = |app_mode, apps: Vec<App>, custom: Vec<Rule>| {
            let rules = Rules {
                app_mode,
                apps,
                custom,
                ..Rules::default()
            };
            let list = tunnelled(&rules, own).unwrap();
            (list.include, list.exclude)
        };
        let app = |name: &str| Match::App(name.into());
        let names = |list: &[&str]| -> Vec<String> { list.iter().map(|n| n.to_string()).collect() };

        // Nothing chosen: everything but Vex, in both modes.
        for mode in [AppMode::Except, AppMode::Only] {
            assert_eq!(sort(mode, vec![], vec![]), (vec![], names(&[own])));
        }
        let off = App {
            path: "com.a.off".into(),
            on: false,
        };
        assert_eq!(
            sort(AppMode::Only, vec![off, on(own)], vec![]),
            (vec![], names(&[own]))
        );
        assert_eq!(
            sort(AppMode::Except, vec![on("com.a.one"), on(own)], vec![]),
            (vec![], names(&[own, "com.a.one"]))
        );
        assert_eq!(
            sort(AppMode::Only, vec![on("com.a.one"), on(own)], vec![]),
            (names(&["com.a.one"]), vec![])
        );

        // A rule for one app comes before the list.
        let mut disabled = rule(app("com.a.two"), Action::Vpn);
        disabled.enabled = false;
        let custom = vec![
            rule(app("com.a.one"), Action::Vpn),
            rule(app("com.a.blocked"), Action::Block),
            rule(app("com.a.direct"), Action::Direct),
            disabled,
        ];
        assert_eq!(
            sort(
                AppMode::Except,
                vec![on("com.a.one"), on("com.a.two")],
                custom.clone()
            ),
            (vec![], names(&[own, "com.a.two"]))
        );
        assert_eq!(
            sort(AppMode::Only, vec![on("com.a.three")], custom),
            (
                names(&["com.a.three", "com.a.one", "com.a.blocked"]),
                vec![]
            )
        );
    }

    #[test]
    fn apps_are_kept_once_in_the_form_they_are_matched_in() {
        let app = |path: &str, on| App {
            path: path.into(),
            on,
        };
        assert_eq!(
            normalize_apps(vec![
                app(" C:/Apps/Game.exe ", false),
                app(r"C:\Apps\chat.exe", false),
                app(r"c:\apps\GAME.exe", true),
            ]),
            Ok(vec![
                app(r"C:\Apps\Game.exe", true),
                app(r"C:\Apps\chat.exe", false),
            ])
        );
        assert_eq!(
            normalize_apps(vec![app("game.exe", false)]),
            Err(RuleError::BadApp)
        );
    }

    #[test]
    fn rules_saved_before_there_were_apps_still_load() {
        let old: Rules = serde_json::from_str(r#"{"preset":"IranDirect","custom":[]}"#).unwrap();
        assert_eq!(old.preset, Preset::IranDirect);
        assert_eq!(old.app_mode, AppMode::Except);
        assert!(old.apps.is_empty());
    }

    fn name(text: &str) -> Result<Match, RuleError> {
        normalize(Match::Domain(text.into()))
    }

    fn address(text: &str) -> Result<Match, RuleError> {
        normalize(Match::Ip(text.into()))
    }

    fn rule(target: Match, action: Action) -> Rule {
        Rule {
            id: Uuid::new_v4(),
            target,
            action,
            enabled: true,
        }
    }

    fn route(custom: Vec<Rule>) -> Vec<Value> {
        let o = RunOptions {
            mixed_port: 2090,
            xray_port: 2091,
            api_port: 2092,
            api_secret: "made-up-secret".into(),
            rules: Rules {
                preset: Preset::Everything,
                custom,
                ..Default::default()
            },
            ..Default::default()
        };
        let p = parse_link("trojan://pw@example.com:443").unwrap();
        let plan = build(&p, &o).unwrap();
        plan.processes[0].json["route"]["rules"]
            .as_array()
            .unwrap()
            .clone()
    }

    #[test]
    fn domain_is_lowercased_and_punycoded() {
        for (from, to) in [
            (" Example.COM. ", "example.com"),
            ("*.Example.com", "example.com"),
            (".ir", "ir"),
            ("B\u{fc}cher.example", "xn--bcher-kva.example"),
        ] {
            assert_eq!(name(from), Ok(Match::Domain(to.into())), "{from}");
        }
        for bad in [
            "",
            "https://example.com",
            "example.com/x",
            "a b.com",
            "a..com",
            "1.2.3.4",
            "[::1]",
            "a%41.com",
            "a.com:443",
            "*",
        ] {
            assert_eq!(name(bad), Err(RuleError::BadDomain), "{bad}");
        }
    }

    #[test]
    fn domain_rule_covers_subdomains() {
        assert_eq!(
            matcher(&Match::Domain("example.com".into())),
            json!({ "domain": ["example.com"], "domain_suffix": [".example.com"] })
        );
    }

    #[test]
    fn ip_accepts_single_and_range() {
        for (from, to) in [
            (" 203.0.113.9 ", "203.0.113.9"),
            ("203.0.113.9/32", "203.0.113.9"),
            ("203.0.113.9/24", "203.0.113.0/24"),
            ("2001:DB8::1", "2001:db8::1"),
            ("2001:db8::1/32", "2001:db8::/32"),
            ("::ffff:203.0.113.9", "203.0.113.9"),
            ("0.0.0.0/0", "0.0.0.0/0"),
        ] {
            assert_eq!(address(from), Ok(Match::Ip(to.into())), "{from}");
        }
        for bad in [
            "",
            "example.com",
            "1.2.3",
            "1.2.3.4/33",
            "1.2.3.4/",
            "1.2.3.4/+8",
            "::/129",
        ] {
            assert_eq!(address(bad), Err(RuleError::BadIp), "{bad}");
        }
    }

    #[test]
    fn private_ip_rule_is_refused() {
        for text in [
            "10.1.2.3",
            "172.20.0.0/16",
            "192.168.1.0/24",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.251",
            "255.255.255.255",
            "::1",
            "fd00::1",
            "fe80::1",
            "ff02::fb",
            "::ffff:10.0.0.1",
        ] {
            assert_eq!(address(text), Err(RuleError::PrivateIp), "{text}");
        }
    }

    #[test]
    fn app_path_is_escaped_and_ignores_case() {
        let path = "C:/Program Files (x86)/C++ \u{628}\u{631}\u{646}\u{627}\u{645}\u{647}/a.b.exe";
        let Ok(Match::App(stored)) = normalize(Match::App(path.into())) else {
            panic!("refused");
        };
        assert_eq!(
            path_pattern(&stored),
            "(?i)^C:\\\\Program Files \\(x86\\)\\\\C\\+\\+ \u{628}\u{631}\u{646}\u{627}\u{645}\u{647}\\\\a\\.b\\.exe$"
        );
        for bad in [
            "a.exe",
            "C:a.exe",
            "C:\\dir",
            "C:\\a\n.exe",
            "\"C:\\a.exe\"",
            "",
        ] {
            assert_eq!(
                normalize(Match::App(bad.into())),
                Err(RuleError::BadApp),
                "{bad}"
            );
        }
    }

    #[test]
    fn versioned_app_folder_matches_next_version() {
        assert_eq!(
            path_pattern("C:\\D\\app-1.2.3\\D.exe"),
            "(?i)^C:\\\\D\\\\app-[0-9.]+\\\\D\\.exe$"
        );
        // Other folders, and the file itself, stay as written.
        assert_eq!(
            path_pattern("C:\\app-data\\app-2.exe"),
            "(?i)^C:\\\\app-data\\\\app-2\\.exe$"
        );
    }

    #[test]
    fn store_app_folder_matches_next_version() {
        let store = |folder: &str| format!("C:\\Program Files\\WindowsApps\\{folder}\\a.exe");
        assert_eq!(
            path_pattern(&store("Some.App_1.2.3.0_x64__8wekyb3d8bbwe")),
            "(?i)^C:\\\\Program Files\\\\WindowsApps\\\\Some\\.App_[0-9.]+_x64__8wekyb3d8bbwe\\\\a\\.exe$"
        );
        // Only there, and only a version.
        let other = "C:\\Games\\Some_1.2_x64__a\\a.exe";
        assert!(!path_pattern(other).contains("[0-9.]+"));
        assert!(!path_pattern(&store("Some_App_x64")).contains("[0-9.]+"));
    }

    #[test]
    fn first_match_wins_order() {
        let rules = route(vec![
            rule(Match::Domain("a.example.com".into()), Action::Vpn),
            rule(Match::Domain("Example.com".into()), Action::Block),
            rule(Match::Ip("203.0.113.0/24".into()), Action::Direct),
        ]);
        assert_eq!(rules.len(), 5, "{rules:?}");
        assert_eq!(rules[0], json!({ "action": "sniff" }));
        assert_eq!(rules[1]["ip_is_private"], true);
        assert_eq!(rules[2]["domain"], json!(["a.example.com"]));
        assert_eq!(rules[2]["outbound"], "proxy");
        assert_eq!(rules[3]["domain"], json!(["example.com"]));
        assert_eq!(rules[3]["action"], "reject");
        assert_eq!(rules[4]["ip_cidr"], json!(["203.0.113.0/24"]));
        assert_eq!(rules[4]["outbound"], "vex-direct");
    }

    #[test]
    fn disabled_rule_is_left_out() {
        let mut off = rule(Match::Domain("example.com".into()), Action::Block);
        off.enabled = false;
        // Not even checked.
        let mut broken = rule(Match::Ip("nonsense".into()), Action::Block);
        broken.enabled = false;
        assert_eq!(route(vec![off, broken]), route(Vec::new()));
        assert_eq!(route(Vec::new()).len(), 1);
    }
}
