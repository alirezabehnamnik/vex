//! Encrypted storage in `data.bin`, protected as one blob so no plaintext reaches the disk. A file that cannot be understood is never overwritten, and errors never carry data.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::Mode;
use crate::model::{Group, Profile};
use crate::rules::Rules;

const FILE_NAME: &str = "data.bin";
const BAD_NAME: &str = "data.bin.bad";

/// Bump when a stored field is added or changed, so an older app refuses the file instead of dropping the field. New fields need `#[serde(default)]`.
const FORMAT_VERSION: u32 = 3;

pub type Result<T> = std::result::Result<T, StoreError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    Io(io::ErrorKind),
    Protect,
    /// The data file was damaged or not ours. It was renamed to `data.bin.bad`
    /// (with a number if that name was taken).
    Corrupt,
    /// The data file was written by a newer version. It was left in place.
    NewerVersion,
    /// The data would not load again, so it was not written.
    Unloadable,
    /// A failed `load` blocks saving, which could replace data never loaded.
    NotLoaded,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "could not access the data file ({kind})"),
            Self::Protect => f.write_str("the data could not be encrypted or decrypted"),
            Self::Corrupt => {
                f.write_str("the data file could not be read and was kept as data.bin.bad")
            }
            Self::NewerVersion => f.write_str("the data file was made by a newer version of Vex"),
            Self::Unloadable => {
                f.write_str("not saving because the data could not be loaded again")
            }
            Self::NotLoaded => f.write_str("not saving because the data file was not loaded"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

pub trait Protector: Send + Sync {
    fn protect(&self, data: &[u8]) -> Result<Vec<u8>>;
    /// `StoreError::Io` says that the key cannot be reached right now, so the
    /// data is left alone. Any other error says that the data is damaged.
    fn unprotect(&self, data: &[u8]) -> Result<Vec<u8>>;
}

/// Windows DPAPI, user scope: only the same Windows user can decrypt.
#[cfg(windows)]
pub struct DpapiProtector;

#[cfg(windows)]
impl Protector for DpapiProtector {
    fn protect(&self, data: &[u8]) -> Result<Vec<u8>> {
        dpapi(data, true)
    }

    fn unprotect(&self, data: &[u8]) -> Result<Vec<u8>> {
        dpapi(data, false)
    }
}

#[cfg(windows)]
fn dpapi(data: &[u8], protect: bool) -> Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len()).map_err(|_| StoreError::Protect)?,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    // SAFETY: `input` points at `data`, which outlives the call and is only
    // read. All optional arguments are null. `output` is filled by Windows.
    let ok = unsafe {
        if protect {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(StoreError::Protect);
    }

    // SAFETY: on success Windows allocated `cbData` bytes at `pbData`, which we
    // copy and then free exactly once.
    unsafe {
        let result = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData.cast());
        Ok(result)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Data {
    pub groups: Vec<Group>,
    pub profiles: Vec<Profile>,
    pub settings: Settings,
    pub share: ShareSettings,
}

/// Sharing with a phone. Apart from `Settings`, which the interface reads
/// whole. Whether sharing is on is never stored.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShareSettings {
    /// The code in the phone's link, made when sharing is first turned on.
    pub key: Option<String>,
}

impl fmt::Debug for ShareSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ShareSettings(key: {})", self.key.is_some())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    En,
    Fa,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub mixed_port: u16,
    pub start_with_windows: bool,
    pub auto_connect: bool,
    pub last_profile: Option<Uuid>,
    pub mode: Mode,
    /// Block everything outside the VPN while connected in Whole PC mode.
    pub strict: bool,
    pub rules: Rules,
    /// `None` until one was chosen, here or in the installer.
    pub language: Option<Language>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mixed_port: 2090,
            start_with_windows: false,
            auto_connect: false,
            last_profile: None,
            mode: Mode::SystemProxy,
            strict: false,
            rules: Rules::default(),
            language: None,
        }
    }
}

/// Read before the rest, which a newer version may have shaped differently.
#[derive(Deserialize)]
struct Header {
    version: u32,
}

#[derive(Serialize)]
struct Versioned<'a> {
    version: u32,
    #[serde(flatten)]
    data: &'a Data,
}

pub struct Store {
    dir: PathBuf,
    protector: Box<dyn Protector>,
    /// True once the current content is known to the caller: after a `load` or
    /// `save` that succeeded. Also serialises `load` and `save`.
    loaded: Mutex<bool>,
}

impl Store {
    /// `dir` is created if missing. The app passes `%APPDATA%\Vex`.
    pub fn open(dir: impl Into<PathBuf>, protector: Box<dyn Protector>) -> Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            protector,
            loaded: Mutex::new(false),
        })
    }

    /// A missing file is default data. A damaged one is an error and is renamed
    /// so that it survives.
    pub fn load(&self) -> Result<Data> {
        let mut loaded = self.lock();
        let result = self.read();
        *loaded = result.is_ok();
        Ok(result?.unwrap_or_default())
    }

    /// Atomic. Refuses if the current file was not loaded or cannot be understood, or if `data` would not load again.
    pub fn save(&self, data: &Data) -> Result<()> {
        let mut loaded = self.lock();
        let path = self.dir.join(FILE_NAME);
        if !*loaded && path.try_exists()? {
            return Err(StoreError::NotLoaded);
        }
        // Never replace a file that may hold something we cannot read.
        self.read()?;

        let plain = serde_json::to_vec(&Versioned {
            version: FORMAT_VERSION,
            data,
        })
        .map_err(|_| StoreError::Unloadable)?;
        if serde_json::from_slice::<Data>(&plain).is_err() {
            return Err(StoreError::Unloadable);
        }
        let sealed = self.protector.protect(&plain)?;

        // Unique, so that two stores on one folder never share a temp file.
        let temp = self.dir.join(format!("{FILE_NAME}.{}.tmp", Uuid::new_v4()));
        let written = write_synced(&temp, &sealed).and_then(|()| fs::rename(&temp, &path));
        if let Err(error) = written {
            // Best effort: a leftover holds only ciphertext, and the write
            // error is the one worth reporting.
            let _ = fs::remove_file(&temp);
            return Err(error.into());
        }
        *loaded = true;
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, bool> {
        self.loaded.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `None` when there is no file.
    fn read(&self) -> Result<Option<Data>> {
        let path = self.dir.join(FILE_NAME);
        let sealed = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let plain = match self.protector.unprotect(&sealed) {
            Ok(plain) => plain,
            Err(error @ StoreError::Io(_)) => return Err(error),
            Err(_) => return Err(self.set_aside(&path)),
        };
        // Parser errors are dropped: they can quote the data.
        let Ok(header) = serde_json::from_slice::<Header>(&plain) else {
            return Err(self.set_aside(&path));
        };
        if header.version > FORMAT_VERSION {
            return Err(StoreError::NewerVersion);
        }
        match serde_json::from_slice(&plain) {
            Ok(data) => Ok(Some(data)),
            Err(_) => Err(self.set_aside(&path)),
        }
    }

    fn set_aside(&self, path: &Path) -> StoreError {
        let moved = (0u32..).find_map(|n| {
            let target = match n {
                0 => self.dir.join(BAD_NAME),
                n => self.dir.join(format!("{BAD_NAME}.{n}")),
            };
            match target.try_exists() {
                Ok(true) => None,
                Ok(false) => Some(fs::rename(path, target)),
                Err(error) => Some(Err(error)),
            }
        });
        match moved {
            Some(Err(error)) => error.into(),
            _ => StoreError::Corrupt,
        }
    }
}

fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Protocol, Security, Transport};

    const PASSWORD: &str = "made-up-password-7f3a9c";
    const SUBSCRIPTION: &str = "https://example.com/sub/made-up-token";
    const SHARE_KEY: &str = "made-up-share-code-51be02";

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("vex-store-{}", Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        fn store(&self) -> Store {
            Store::open(&self.0, Box::new(DpapiProtector)).unwrap()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct NoKey;

    impl Protector for NoKey {
        fn protect(&self, _: &[u8]) -> Result<Vec<u8>> {
            Err(StoreError::Io(io::ErrorKind::Other))
        }
        fn unprotect(&self, _: &[u8]) -> Result<Vec<u8>> {
            Err(StoreError::Io(io::ErrorKind::Other))
        }
    }

    #[test]
    fn a_key_out_of_reach_leaves_the_data_alone() {
        let dir = TempDir::new();
        dir.store().save(&sample()).unwrap();
        let before = fs::read(dir.file("data.bin")).unwrap();
        let blocked = Store::open(&dir.0, Box::new(NoKey)).unwrap();
        assert!(matches!(blocked.load(), Err(StoreError::Io(_))));
        assert_eq!(fs::read(dir.file("data.bin")).unwrap(), before);
        assert!(!dir.file("data.bin.bad").exists());
    }

    fn sample() -> Data {
        let group_id = Uuid::new_v4();
        let profile = Profile {
            id: Uuid::new_v4(),
            group_id,
            name: "Test \u{1F680}".into(),
            server: "example.com".into(),
            port: 443,
            protocol: Protocol::Trojan {
                password: PASSWORD.into(),
            },
            transport: Transport::Tcp {
                http_host: None,
                http_path: None,
            },
            security: Security::None,
            insecure_confirmed: false,
        };
        Data {
            groups: vec![Group {
                id: group_id,
                name: "Group".into(),
                subscription_url: Some(SUBSCRIPTION.into()),
                update_hours: Some(12),
                last_update: Some(1),
                auto_name: true,
                usage: Some(crate::model::Usage {
                    upload: Some(1),
                    download: None,
                    total: Some(0),
                    expire: Some(2),
                }),
                announce: Some("News".into()),
                announce_url: Some("https://example.com/".into()),
            }],
            settings: Settings {
                language: Some(Language::Fa),
                mixed_port: 3000,
                start_with_windows: true,
                auto_connect: true,
                last_profile: Some(profile.id),
                mode: Mode::WholePc,
                strict: true,
                rules: Rules {
                    preset: crate::rules::Preset::IranDirect,
                    app_mode: crate::rules::AppMode::Only,
                    apps: vec![crate::rules::App {
                        path: r"C:\Apps\game.exe".into(),
                        on: false,
                    }],
                    custom: vec![crate::rules::Rule {
                        id: Uuid::new_v4(),
                        target: crate::rules::Match::Domain("example.org".into()),
                        action: crate::rules::Action::Block,
                        enabled: true,
                    }],
                },
            },
            profiles: vec![profile],
            share: ShareSettings {
                key: Some(SHARE_KEY.into()),
            },
        }
    }

    fn contains(haystack: &[u8], needle: &str) -> bool {
        haystack
            .windows(needle.len())
            .any(|w| w == needle.as_bytes())
    }

    fn write_sealed(dir: &TempDir, json: &str) -> Vec<u8> {
        let sealed = DpapiProtector.protect(json.as_bytes()).unwrap();
        fs::write(dir.file(FILE_NAME), &sealed).unwrap();
        sealed
    }

    #[test]
    fn save_then_load_equal() {
        let dir = TempDir::new();
        let data = sample();

        dir.store().save(&data).unwrap();

        assert_eq!(dir.store().load().unwrap(), data);
    }

    #[test]
    fn missing_file_loads_defaults() {
        let data = TempDir::new().store().load().unwrap();

        assert!(data.groups.is_empty() && data.profiles.is_empty());
        assert_eq!(data.settings.mixed_port, 2090);
        assert!(!data.settings.start_with_windows && !data.settings.auto_connect);
        assert_eq!(data.settings.last_profile, None);
    }

    #[test]
    fn file_does_not_contain_password() {
        let dir = TempDir::new();
        let store = dir.store();
        store.save(&sample()).unwrap();
        store.save(&sample()).unwrap();

        for entry in fs::read_dir(&dir.0).unwrap() {
            let bytes = fs::read(entry.unwrap().path()).unwrap();
            assert!(!contains(&bytes, PASSWORD));
            assert!(!contains(&bytes, SUBSCRIPTION));
            assert!(!contains(&bytes, "example.com"));
        }
    }

    #[test]
    fn corrupt_file_errors_and_is_not_overwritten() {
        let dir = TempDir::new();
        let store = dir.store();
        fs::write(dir.file(FILE_NAME), b"first damaged file").unwrap();

        assert_eq!(store.load(), Err(StoreError::Corrupt));
        assert!(!dir.file(FILE_NAME).exists());
        store.save(&sample()).unwrap();

        fs::write(dir.file(FILE_NAME), b"second damaged file").unwrap();
        assert_eq!(store.load(), Err(StoreError::Corrupt));
        store.save(&sample()).unwrap();

        assert_eq!(fs::read(dir.file(BAD_NAME)).unwrap(), b"first damaged file");
        assert_eq!(
            fs::read(dir.file("data.bin.bad.1")).unwrap(),
            b"second damaged file"
        );
    }

    #[test]
    fn save_without_load_keeps_a_corrupt_file() {
        let dir = TempDir::new();
        fs::write(dir.file(FILE_NAME), b"damaged").unwrap();

        assert_eq!(dir.store().save(&sample()), Err(StoreError::NotLoaded));
        assert_eq!(fs::read(dir.file(FILE_NAME)).unwrap(), b"damaged");
    }

    #[test]
    fn existing_file_is_not_replaced_before_a_load() {
        let dir = TempDir::new();
        let old = sample();
        dir.store().save(&old).unwrap();
        let store = dir.store();

        assert_eq!(store.save(&Data::default()), Err(StoreError::NotLoaded));
        assert_eq!(dir.store().load().unwrap(), old);

        store.load().unwrap();
        store.save(&Data::default()).unwrap();
    }

    #[test]
    fn data_that_would_not_load_again_is_not_saved() {
        let mut deep = serde_json::json!(1);
        for _ in 0..124 {
            deep = serde_json::json!([deep]);
        }
        let mut custom = sample();
        custom.profiles[0].protocol = Protocol::Custom {
            engine: crate::model::EngineKind::Xray,
            json: deep.clone(),
        };
        let mut xhttp = sample();
        xhttp.profiles[0].transport = Transport::Xhttp {
            path: "/".into(),
            host: None,
            mode: "auto".into(),
            extra: Some(deep),
        };

        for bad in [custom, xhttp] {
            let dir = TempDir::new();
            let store = dir.store();
            assert_eq!(store.save(&bad), Err(StoreError::Unloadable));
            assert!(!dir.file(FILE_NAME).exists());

            let old = sample();
            store.save(&old).unwrap();
            assert_eq!(store.save(&bad), Err(StoreError::Unloadable));
            assert_eq!(store.load().unwrap(), old);
        }
    }

    #[test]
    fn unparsable_content_is_kept_as_bad() {
        for json in [
            "not json",
            r#"{"groups":[]}"#,
            r#"{"version":1,"profiles":5}"#,
        ] {
            let dir = TempDir::new();
            let sealed = write_sealed(&dir, json);

            assert_eq!(dir.store().load(), Err(StoreError::Corrupt), "{json}");
            assert_eq!(fs::read(dir.file(BAD_NAME)).unwrap(), sealed);
        }
    }

    #[test]
    fn older_file_with_missing_fields_gets_defaults() {
        let dir = TempDir::new();
        write_sealed(&dir, r#"{"version":1,"settings":{"auto_connect":true}}"#);

        let data = dir.store().load().unwrap();

        assert!(data.settings.auto_connect);
        assert_eq!(data.settings.mixed_port, 2090);
        assert!(data.profiles.is_empty());
    }

    #[test]
    fn groups_saved_before_usage_info_still_load() {
        let dir = TempDir::new();
        write_sealed(
            &dir,
            r#"{"version":1,"groups":[{"id":"00000000-0000-0000-0000-000000000001","name":"Old","subscription_url":"https://example.com/s","update_hours":12,"last_update":5}]}"#,
        );

        let store = dir.store();
        let data = store.load().unwrap();

        let group = &data.groups[0];
        assert_eq!((group.name.as_str(), group.last_update), ("Old", Some(5)));
        assert_eq!((group.auto_name, group.usage), (false, None));
        store.save(&data).unwrap();
        assert_eq!(dir.store().load().unwrap(), data);
    }

    #[test]
    fn data_without_share_still_loads() {
        let dir = TempDir::new();
        write_sealed(&dir, r#"{"version":3,"settings":{"mixed_port":2100}}"#);

        let data = dir.store().load().unwrap();

        assert_eq!(data.settings.mixed_port, 2100);
        assert_eq!(data.share, ShareSettings::default());
    }

    #[test]
    fn share_key_is_not_readable_in_the_file() {
        let dir = TempDir::new();
        let store = dir.store();
        store.save(&sample()).unwrap();

        let content = fs::read(dir.file(FILE_NAME)).unwrap();

        assert!(!contains(&content, SHARE_KEY));
        assert!(!format!("{:?}", sample()).contains(SHARE_KEY));
        assert_eq!(store.load().unwrap().share.key.as_deref(), Some(SHARE_KEY));
    }

    #[test]
    fn v2_file_opens_with_default_mode_and_rules() {
        let dir = TempDir::new();
        write_sealed(&dir, r#"{"version":2,"settings":{"mixed_port":2100}}"#);

        let settings = dir.store().load().unwrap().settings;

        assert_eq!(settings.mixed_port, 2100);
        assert_eq!(settings.mode, Mode::SystemProxy);
        assert!(!settings.strict);
        assert_eq!(settings.rules, Rules::default());
    }

    /// An app with format 2 refuses any higher number.
    #[test]
    fn older_app_refuses_v3() {
        let dir = TempDir::new();
        dir.store().save(&sample()).unwrap();

        let sealed = fs::read(dir.file(FILE_NAME)).unwrap();
        let plain = DpapiProtector.unprotect(&sealed).unwrap();
        let header: Header = serde_json::from_slice(&plain).unwrap();

        assert_eq!(header.version, 3);
    }

    #[test]
    fn newer_version_is_left_alone() {
        let dir = TempDir::new();
        let sealed = write_sealed(&dir, r#"{"version":4,"profiles":"new shape"}"#);
        let store = dir.store();

        assert_eq!(dir.store().save(&sample()), Err(StoreError::NotLoaded));
        assert_eq!(store.load(), Err(StoreError::NewerVersion));
        assert_eq!(store.save(&sample()), Err(StoreError::NotLoaded));
        assert_eq!(fs::read(dir.file(FILE_NAME)).unwrap(), sealed);
        assert!(!dir.file(BAD_NAME).exists());
    }

    #[test]
    fn newer_file_appearing_after_load_is_left_alone() {
        let dir = TempDir::new();
        let store = dir.store();
        store.save(&sample()).unwrap();
        let sealed = write_sealed(&dir, r#"{"version":4}"#);

        assert_eq!(store.save(&sample()), Err(StoreError::NewerVersion));
        assert_eq!(fs::read(dir.file(FILE_NAME)).unwrap(), sealed);
    }

    #[test]
    fn locked_file_errors_and_is_never_replaced_by_unloaded_data() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = TempDir::new();
        let store = dir.store();
        store.save(&sample()).unwrap();
        let before = fs::read(dir.file(FILE_NAME)).unwrap();

        let lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(dir.file(FILE_NAME))
            .unwrap();
        assert!(matches!(store.load(), Err(StoreError::Io(_))));
        drop(lock);

        assert_eq!(store.save(&Data::default()), Err(StoreError::NotLoaded));
        assert_eq!(fs::read(dir.file(FILE_NAME)).unwrap(), before);
        assert!(!dir.file(BAD_NAME).exists());

        let data = store.load().unwrap();
        store.save(&data).unwrap();
    }

    fn temp_files(dir: &TempDir) -> Vec<String> {
        fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".tmp"))
            .collect()
    }

    #[test]
    fn save_does_not_share_a_temp_name() {
        let dir = TempDir::new();
        fs::write(dir.file("data.bin.tmp"), b"half").unwrap();
        let store = dir.store();

        store.save(&sample()).unwrap();
        store.save(&Data::default()).unwrap();

        assert_eq!(fs::read(dir.file("data.bin.tmp")).unwrap(), b"half");
        assert_eq!(temp_files(&dir), ["data.bin.tmp"]);
        assert_eq!(store.load().unwrap(), Data::default());
    }

    #[test]
    fn save_is_atomic() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = TempDir::new();
        let store = dir.store();
        let old = sample();
        store.save(&old).unwrap();
        let before = fs::read(dir.file(FILE_NAME)).unwrap();

        // Others may read and write but not replace: writing in place would
        // change the file, a rename over it fails.
        let hold = fs::OpenOptions::new()
            .read(true)
            .share_mode(1 | 2)
            .open(dir.file(FILE_NAME))
            .unwrap();
        assert!(matches!(
            store.save(&Data::default()),
            Err(StoreError::Io(_))
        ));
        drop(hold);

        assert_eq!(fs::read(dir.file(FILE_NAME)).unwrap(), before);
        assert!(temp_files(&dir).is_empty());
        assert_eq!(store.load().unwrap(), old);
    }
}
