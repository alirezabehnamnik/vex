//! The texts the system shows for Vex: the tray, the file dialogs and the
//! phone's notification and tile. They come from the same files as the web side's.

use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::Value;
use vex_core::store::Language;
#[cfg(windows)]
use winreg::RegKey;
#[cfg(windows)]
use winreg::enums::HKEY_CURRENT_USER;

/// Where the installer leaves the language that was picked in it:
/// `Software\<publisher>\<product name>` from `tauri.conf.json`.
#[cfg(windows)]
const INSTALLER_KEY: &str = r"Software\The Vex author\Vex";

static PERSIAN: AtomicBool = AtomicBool::new(false);

pub fn set(language: Language) {
    PERSIAN.store(language == Language::Fa, Ordering::Relaxed);
}

pub fn text(section: &str, key: &str) -> String {
    let language = if PERSIAN.load(Ordering::Relaxed) {
        Language::Fa
    } else {
        Language::En
    };
    text_in(language, section, key)
}

fn text_in(language: Language, section: &str, key: &str) -> String {
    static EN: LazyLock<Value> = LazyLock::new(|| {
        serde_json::from_str(include_str!("../../src/i18n/en.json")).unwrap_or_default()
    });
    static FA: LazyLock<Value> = LazyLock::new(|| {
        serde_json::from_str(include_str!("../../src/i18n/fa.json")).unwrap_or_default()
    });
    let texts = match language {
        Language::En => &EN,
        Language::Fa => &FA,
    };
    texts[section][key].as_str().unwrap_or(key).into()
}

/// The language picked in the installer. `None` if Vex was not installed by it.
#[cfg(windows)]
pub fn installer_language() -> Option<Language> {
    let id = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(INSTALLER_KEY)
        .and_then(|key| key.get_value::<String, _>("Installer Language"))
        .ok()?;
    from_id(&id)
}

/// Windows' number for a language, as the installer writes it.
#[cfg(windows)]
fn from_id(id: &str) -> Option<Language> {
    match id {
        "1033" => Some(Language::En),
        "1065" => Some(Language::Fa),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_native_label_is_in_both_language_files() {
        for (section, keys) in [
            (
                "tray",
                &[
                    "open",
                    "connect",
                    "disconnect",
                    "cancel",
                    "servers",
                    "quit",
                    "tooltipOn",
                    "tooltipBypassed",
                    "tooltipConnecting",
                    "tooltipOff",
                    "tooltipBlocked",
                    "unblock",
                    "mode",
                    "modeProxy",
                    "modeVpn",
                ][..],
            ),
            (
                "dialog",
                &[
                    "pickImage",
                    "images",
                    "pickNekoray",
                    "saveLogs",
                    "pickApp",
                    "programs",
                ],
            ),
            ("tile", &["off", "connecting"]),
        ] {
            for key in keys {
                for language in [Language::En, Language::Fa] {
                    // A missing one comes back as its key.
                    assert_ne!(text_in(language, section, key), *key, "{language:?} {key}");
                }
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn the_installer_key_is_the_one_the_installer_writes() {
        let config: Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let publisher = config["bundle"]["publisher"].as_str().unwrap();
        let product = config["productName"].as_str().unwrap();
        assert_eq!(INSTALLER_KEY, format!(r"Software\{publisher}\{product}"));
        assert_eq!(from_id("1065"), Some(Language::Fa));
        assert_eq!(from_id("1033"), Some(Language::En));
        assert_eq!(from_id("1036"), None);
    }

    /// The service and the installer compare versions, so they have to agree.
    #[test]
    fn the_version_is_the_same_everywhere() {
        for file in [
            include_str!("../tauri.conf.json"),
            include_str!("../../package.json"),
        ] {
            let file: Value = serde_json::from_str(file).unwrap();
            assert_eq!(file["version"], env!("CARGO_PKG_VERSION"));
        }
    }

    /// Tauri's updater checks a new version again before it installs it.
    #[test]
    fn the_updater_trusts_the_same_key_and_address() {
        let config: Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let updater = &config["plugins"]["updater"];
        assert_eq!(updater["pubkey"], vex_core::update::KEY);
        assert_eq!(
            updater["endpoints"],
            serde_json::json!([vex_core::update::LATEST])
        );
        assert_eq!(updater["requireSignedVersion"], true);
    }
}
