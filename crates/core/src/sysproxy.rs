//! Settings are backed up before any change. `restore` writes them back only while the proxy server is still ours, so another app's later choice is left alone.
//! Only the default (LAN) connection is changed.

use std::collections::HashMap;
#[cfg(windows)]
use std::ffi::c_void;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
#[cfg(windows)]
use std::net::TcpStream;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
#[cfg(windows)]
use std::time::Duration;

use serde::{Deserialize, Serialize};
#[cfg(windows)]
use windows_sys::Win32::Foundation::GlobalFree;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinInet::{
    INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
    INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_AUTOCONFIG_URL, INTERNET_PER_CONN_FLAGS,
    INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_OPTIONW,
    INTERNET_PER_CONN_OPTIONW_0, INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_PROXY_SERVER,
    InternetQueryOptionW, InternetSetOptionW,
};

pub const DIRECT: u32 = 1;
pub const PROXY: u32 = 2;
pub const PAC: u32 = 4;
pub const AUTO_DETECT: u32 = 8;

/// Local and private addresses go direct.
const BYPASS: &str = "localhost;127.*;[::1];10.*;172.16.*;172.17.*;172.18.*;172.19.*;\
172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;\
172.29.*;172.30.*;172.31.*;192.168.*;169.254.*;<local>";

const BACKUP_VERSION: u32 = 1;

/// A local listener answers at once. Windows takes seconds to say there is none.
#[cfg(windows)]
const LISTEN_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySettings {
    /// Which of manual proxy, PAC script and auto-detect are on.
    pub flags: u32,
    pub server: Option<String>,
    pub bypass: Option<String>,
    pub pac_url: Option<String>,
}

pub trait ProxyRegistry {
    fn read(&self) -> io::Result<ProxySettings>;
    /// Writes all four values and tells running programs. May fail after
    /// changing some of them.
    fn write(&self, settings: &ProxySettings) -> io::Result<()>;
    fn listens(&self, address: SocketAddr) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyError {
    Settings(io::ErrorKind),
    Backup(io::ErrorKind),
    /// The backup file was damaged, so the previous settings are lost. It was
    /// renamed to end in `.bad`.
    Corrupt,
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Settings(kind) => {
                write!(f, "could not change the Windows proxy settings ({kind})")
            }
            Self::Backup(kind) => write!(f, "could not access the proxy backup file ({kind})"),
            Self::Corrupt => f.write_str(
                "the proxy backup file was damaged, check the Windows proxy settings by hand",
            ),
        }
    }
}

impl std::error::Error for ProxyError {}

pub type Result<T> = std::result::Result<T, ProxyError>;

#[derive(Clone, Serialize, Deserialize)]
struct Backup {
    version: u32,
    previous: ProxySettings,
    servers: Vec<String>,
}

/// Points the system proxy at `127.0.0.1:port`. True if a damaged backup was
/// found and set aside, so what the user had before it is not known.
#[cfg(windows)]
pub fn enable(port: u16, backup: &Path) -> Result<bool> {
    enable_with(&WindowsProxyRegistry, port, backup)
}

/// Puts back the settings `enable` found. Does nothing without a backup.
/// `port` is the one Vex uses, if known: see `restore_with`.
#[cfg(windows)]
pub fn restore(port: Option<u16>, backup: &Path) -> Result<()> {
    restore_with(&WindowsProxyRegistry, port, backup).map(|_| ())
}

/// A PAC script takes precedence. So does auto-detect, but only on networks that have it, so it is ignored here.
pub fn points_at(registry: &dyn ProxyRegistry, port: u16) -> Result<bool> {
    let current = registry.read().map_err(settings_error)?;
    Ok(is_ours(&current, &[address(port)]) && current.flags & PAC == 0)
}

pub fn enable_with(registry: &dyn ProxyRegistry, port: u16, backup: &Path) -> Result<bool> {
    let _guard = lock();
    let (old, damaged) = match read_backup(backup) {
        Ok(old) => (old, false),
        // Kept, and this run starts a new one.
        Err(ProxyError::Corrupt) => {
            set_aside(backup).map_err(backup_error)?;
            (None, true)
        }
        Err(error) => return Err(error),
    };
    let current = registry.read().map_err(settings_error)?;
    let server = address(port);

    // While our server is still set, what the backup remembers stays the
    // original. Otherwise what is there now is the user's latest choice.
    let still_ours = old.clone().filter(|b| is_ours(&current, &b.servers));
    let next = match still_ours {
        Some(mut kept) => {
            if !kept.servers.contains(&server) {
                kept.servers.push(server.clone());
            }
            kept
        }
        None => {
            let mut previous = current.clone();
            // Ours with no usable backup: going back to it would point the
            // user at a proxy that is no longer running.
            if previous.server.as_ref() == Some(&server) {
                previous = without_server(&previous);
            } else if damaged {
                // It may be ours from before a change of port.
                previous = without_dead(registry, &previous, None);
            }
            Backup {
                version: BACKUP_VERSION,
                previous,
                servers: vec![server.clone()],
            }
        }
    };
    write_backup(backup, &next)?;

    let wanted = ProxySettings {
        // PAC and auto-detect would take precedence over our server.
        flags: DIRECT | PROXY,
        server: Some(server),
        bypass: Some(BYPASS.into()),
        pac_url: None,
    };
    if let Err(error) = registry.write(&wanted) {
        // If this fails too, the backup stays for `restore` to use.
        if registry.write(&current).is_ok() {
            match &old {
                Some(old) => write_backup(backup, old)?,
                None => remove_backup(backup)?,
            }
        }
        return Err(settings_error(error));
    }
    Ok(damaged)
}

/// A dead local proxy is not restored, as that would cut the user off. With a damaged backup Windows is still taken off `port` before the error is returned.
pub fn restore_with(
    registry: &dyn ProxyRegistry,
    port: Option<u16>,
    backup: &Path,
) -> Result<bool> {
    let _guard = lock();
    let saved = match read_backup(backup) {
        Ok(Some(saved)) => saved,
        Ok(None) => return Ok(false),
        Err(ProxyError::Corrupt) => {
            let current = registry.read().map_err(settings_error)?;
            let wanted = without_dead(registry, &current, port);
            if wanted != current {
                change(registry, &current, &wanted)?;
            }
            // Last, so that a failure above is tried again.
            set_aside(backup).map_err(backup_error)?;
            return Err(ProxyError::Corrupt);
        }
        Err(error) => return Err(error),
    };
    let current = registry.read().map_err(settings_error)?;
    let ours = is_ours(&current, &saved.servers);
    if ours {
        let mut wanted = without_dead(registry, &saved.previous, None);
        // We never set a PAC script, so one found now is another app's.
        if current.pac_url.is_some() {
            wanted.flags = (wanted.flags & !PAC) | (current.flags & PAC);
            wanted.pac_url.clone_from(&current.pac_url);
        }
        change(registry, &current, &wanted)?;
    }
    remove_backup(backup)?;
    Ok(ours)
}

fn change(
    registry: &dyn ProxyRegistry,
    current: &ProxySettings,
    wanted: &ProxySettings,
) -> Result<()> {
    registry.write(wanted).map_err(|error| {
        // If only the notify step failed, keep the new settings; otherwise revert so a later try still sees our server.
        if !registry.read().is_ok_and(|now| now == *wanted) {
            let _ = registry.write(current);
        }
        settings_error(error)
    })
}

fn address(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

fn without_server(settings: &ProxySettings) -> ProxySettings {
    ProxySettings {
        flags: (settings.flags & !PROXY) | DIRECT,
        server: None,
        bypass: None,
        pac_url: settings.pac_url.clone(),
    }
}

/// `settings` without the local proxies nobody listens on, and without
/// `127.0.0.1:port`, which is about to stop.
fn without_dead(
    registry: &dyn ProxyRegistry,
    settings: &ProxySettings,
    port: Option<u16>,
) -> ProxySettings {
    let Some(server) = settings
        .server
        .as_deref()
        .filter(|_| settings.flags & PROXY != 0)
    else {
        return settings.clone();
    };
    let ending = port.map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    // The same address is often listed once for each protocol.
    let mut known = HashMap::new();
    let mut lives = |address: SocketAddr| {
        Some(address) != ending
            && *known
                .entry(address)
                .or_insert_with(|| registry.listens(address))
    };
    // One server for everything, or a list such as `http=a:1;https=b:2`.
    let entries: Vec<_> = server
        .split([';', ' '])
        .filter(|entry| !entry.is_empty())
        .collect();
    let kept: Vec<_> = entries
        .iter()
        .copied()
        .filter(|entry| {
            let local = local_addresses(entry);
            local.is_empty() || local.into_iter().any(&mut lives)
        })
        .collect();
    if kept.len() == entries.len() {
        settings.clone()
    } else if kept.is_empty() {
        without_server(settings)
    } else {
        ProxySettings {
            server: Some(kept.join(";")),
            ..settings.clone()
        }
    }
}

/// Where on this PC a proxy entry points. Empty if it is elsewhere.
fn local_addresses(entry: &str) -> Vec<SocketAddr> {
    let entry = entry.split_once('=').map_or(entry, |(_, address)| address);
    let entry = entry.split_once("://").map_or(entry, |(_, rest)| rest);
    let entry = entry.trim_end_matches('/');
    let (host, port) = match entry.strip_prefix('[').and_then(|v6| v6.split_once(']')) {
        Some((host, port)) => (host, port.strip_prefix(':')),
        None => entry
            .split_once(':')
            .map_or((entry, None), |(host, port)| (host, Some(port))),
    };
    let ips: Vec<IpAddr> = if host.eq_ignore_ascii_case("localhost") {
        vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()]
    } else {
        host.parse().into_iter().collect()
    };
    let Ok(port) = port.unwrap_or("80").parse::<u16>() else {
        return Vec::new();
    };
    ips.into_iter()
        .filter(IpAddr::is_loopback)
        .map(|ip| SocketAddr::new(ip, port))
        .collect()
}

/// A proxy the user turned off is theirs again, though Windows keeps the server text.
fn is_ours(current: &ProxySettings, servers: &[String]) -> bool {
    current.flags & PROXY != 0 && current.server.as_ref().is_some_and(|s| servers.contains(s))
}

fn lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

fn settings_error(error: io::Error) -> ProxyError {
    ProxyError::Settings(error.kind())
}

fn backup_error(error: io::Error) -> ProxyError {
    ProxyError::Backup(error.kind())
}

/// `None` when there is no file. A damaged one is an error and is left in place.
fn read_backup(path: &Path) -> Result<Option<Backup>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(backup_error(error)),
    };
    match serde_json::from_slice::<Backup>(&bytes) {
        Ok(backup) if backup.version == BACKUP_VERSION => Ok(Some(backup)),
        _ => Err(ProxyError::Corrupt),
    }
}

fn set_aside(path: &Path) -> io::Result<()> {
    let mut number = 0u32;
    loop {
        let mut name = path.as_os_str().to_owned();
        name.push(".bad");
        if number > 0 {
            name.push(format!(".{number}"));
        }
        let target = PathBuf::from(name);
        if !target.try_exists()? {
            return fs::rename(path, target);
        }
        number += 1;
    }
}

/// Replaces the file atomically: it is either the old content or the new.
fn write_backup(path: &Path, backup: &Backup) -> Result<()> {
    let bytes =
        serde_json::to_vec(backup).map_err(|_| ProxyError::Backup(io::ErrorKind::InvalidData))?;
    let mut temp = path.as_os_str().to_owned();
    temp.push(format!(".{}.tmp", uuid::Uuid::new_v4()));
    let temp = PathBuf::from(temp);

    let written = File::create_new(&temp)
        .and_then(|mut file| {
            file.write_all(&bytes)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temp, path));
    written.map_err(|error| {
        // Best effort: the write error is the one worth reporting.
        let _ = fs::remove_file(&temp);
        backup_error(error)
    })
}

fn remove_backup(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(backup_error(error)),
        _ => Ok(()),
    }
}

/// Per-connection options are the only way that reliably includes the PAC and auto-detect switches.
#[cfg(windows)]
pub struct WindowsProxyRegistry;

#[cfg(windows)]
impl ProxyRegistry for WindowsProxyRegistry {
    fn read(&self) -> io::Result<ProxySettings> {
        // The UI flags report auto-detect as the user set it; old systems only
        // know the plain ones.
        query(INTERNET_PER_CONN_FLAGS_UI).or_else(|_| query(INTERNET_PER_CONN_FLAGS))
    }

    fn write(&self, settings: &ProxySettings) -> io::Result<()> {
        let wide = |value: &Option<String>| -> Vec<u16> {
            value
                .as_deref()
                .unwrap_or_default()
                .encode_utf16()
                .chain([0])
                .collect()
        };
        let mut server = wide(&settings.server);
        let mut bypass = wide(&settings.bypass);
        let mut pac_url = wide(&settings.pac_url);
        let text = |option, value: &mut Vec<u16>| INTERNET_PER_CONN_OPTIONW {
            dwOption: option,
            Value: INTERNET_PER_CONN_OPTIONW_0 {
                pszValue: value.as_mut_ptr(),
            },
        };
        let mut options = [
            INTERNET_PER_CONN_OPTIONW {
                dwOption: INTERNET_PER_CONN_FLAGS,
                Value: INTERNET_PER_CONN_OPTIONW_0 {
                    dwValue: settings.flags,
                },
            },
            text(INTERNET_PER_CONN_PROXY_SERVER, &mut server),
            text(INTERNET_PER_CONN_PROXY_BYPASS, &mut bypass),
            text(INTERNET_PER_CONN_AUTOCONFIG_URL, &mut pac_url),
        ];
        // Mutable: Windows may write `dwOptionError`.
        let mut list = option_list(&mut options);
        set_option(
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&raw mut list).cast(),
            list.dwSize,
        )?;
        set_option(INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null(), 0)?;
        set_option(INTERNET_OPTION_REFRESH, std::ptr::null(), 0)
    }

    fn listens(&self, address: SocketAddr) -> bool {
        TcpStream::connect_timeout(&address, LISTEN_TIMEOUT).is_ok()
    }
}

/// A list for the default connection. It borrows `options` by pointer.
#[cfg(windows)]
fn option_list(options: &mut [INTERNET_PER_CONN_OPTIONW]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: std::ptr::null_mut(),
        dwOptionCount: options.len() as u32,
        dwOptionError: 0,
        pOptions: options.as_mut_ptr(),
    }
}

#[cfg(windows)]
fn set_option(option: u32, buffer: *const c_void, length: u32) -> io::Result<()> {
    // SAFETY: the callers pass a null buffer or a list that outlives the call,
    // with its size.
    if unsafe { InternetSetOptionW(std::ptr::null(), option, buffer, length) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn query(flags_option: u32) -> io::Result<ProxySettings> {
    let mut options = [
        flags_option,
        INTERNET_PER_CONN_PROXY_SERVER,
        INTERNET_PER_CONN_PROXY_BYPASS,
        INTERNET_PER_CONN_AUTOCONFIG_URL,
    ]
    .map(|option| INTERNET_PER_CONN_OPTIONW {
        dwOption: option,
        ..Default::default()
    });
    let mut list = option_list(&mut options);
    let mut length = list.dwSize;
    // SAFETY: `list` and the options it points at outlive the call.
    let ok = unsafe {
        InternetQueryOptionW(
            std::ptr::null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&raw mut list).cast(),
            &mut length,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success the first value is the number; the others are null or strings Windows allocated, each taken once.
    unsafe {
        Ok(ProxySettings {
            flags: options[0].Value.dwValue,
            server: take_string(options[1].Value.pszValue),
            bypass: take_string(options[2].Value.pszValue),
            pac_url: take_string(options[3].Value.pszValue),
        })
    }
}

/// Copies and frees a string from WinINET. Empty counts as not set.
///
/// # Safety
/// `text` must be null or a NUL-terminated string from `GlobalAlloc` that
/// nothing else frees.
#[cfg(windows)]
unsafe fn take_string(text: *mut u16) -> Option<String> {
    if text.is_null() {
        return None;
    }
    // SAFETY: as required of the caller.
    unsafe {
        let mut length = 0;
        while *text.add(length) != 0 {
            length += 1;
        }
        let value = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        GlobalFree(text.cast());
        Some(value).filter(|v| !v.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    const OURS: &str = "127.0.0.1:2090";

    /// Settings held in memory. The real ones are never used in tests.
    #[derive(Default)]
    struct MemoryRegistry {
        settings: RefCell<ProxySettings>,
        writes: Cell<usize>,
        /// This many coming writes change the flags and server, then fail.
        failing: Cell<usize>,
        refresh_fails: Cell<bool>,
        seen: RefCell<Option<Vec<u8>>>,
        dead: RefCell<Vec<u16>>,
        watch: Option<PathBuf>,
    }

    impl MemoryRegistry {
        fn with(settings: ProxySettings) -> Self {
            Self {
                settings: RefCell::new(settings),
                ..Self::default()
            }
        }

        fn now(&self) -> ProxySettings {
            self.settings.borrow().clone()
        }

        fn set(&self, settings: ProxySettings) {
            *self.settings.borrow_mut() = settings;
        }
    }

    impl ProxyRegistry for MemoryRegistry {
        fn read(&self) -> io::Result<ProxySettings> {
            Ok(self.now())
        }

        fn write(&self, settings: &ProxySettings) -> io::Result<()> {
            if let Some(path) = &self.watch
                && self.writes.get() == 0
            {
                *self.seen.borrow_mut() = fs::read(path).ok();
            }
            self.writes.set(self.writes.get() + 1);
            if self.failing.get() > 0 {
                self.failing.set(self.failing.get() - 1);
                let mut half = self.settings.borrow_mut();
                half.flags = settings.flags;
                half.server.clone_from(&settings.server);
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.set(settings.clone());
            if self.refresh_fails.get() {
                return Err(io::ErrorKind::Other.into());
            }
            Ok(())
        }

        fn listens(&self, address: SocketAddr) -> bool {
            assert!(address.ip().is_loopback());
            !self.dead.borrow().contains(&address.port())
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("vex-proxy-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn backup(&self) -> PathBuf {
            self.0.join("proxy-backup.json")
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A user with a company proxy, a PAC script and auto-detect.
    fn original() -> ProxySettings {
        ProxySettings {
            flags: DIRECT | PAC | AUTO_DETECT,
            server: Some("proxy.example.com:8080".into()),
            bypass: Some("*.example.com".into()),
            pac_url: Some("http://example.com/proxy.pac".into()),
        }
    }

    fn other_app() -> ProxySettings {
        ProxySettings {
            flags: DIRECT | PROXY,
            server: Some("127.0.0.1:2080".into()),
            bypass: None,
            pac_url: None,
        }
    }

    #[test]
    fn enable_sets_only_the_manual_proxy() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());

        enable_with(&registry, 2090, &dir.backup()).unwrap();

        let now = registry.now();
        assert_eq!(now.flags, DIRECT | PROXY);
        assert_eq!(now.server.as_deref(), Some(OURS));
        assert_eq!(now.pac_url, None);
        let bypass = now.bypass.unwrap();
        for part in [
            "localhost",
            "127.*",
            "10.*",
            "172.31.*",
            "192.168.*",
            "<local>",
        ] {
            assert!(bypass.split(';').any(|p| p == part), "{part}");
        }
    }

    #[test]
    fn restore_returns_previous_values() {
        for before in [
            original(),
            ProxySettings {
                flags: DIRECT,
                ..ProxySettings::default()
            },
        ] {
            let dir = TempDir::new();
            let registry = MemoryRegistry::with(before.clone());
            enable_with(&registry, 2090, &dir.backup()).unwrap();

            assert_eq!(restore_with(&registry, None, &dir.backup()), Ok(true));

            assert_eq!(registry.now(), before);
            assert!(dir.names().is_empty());
        }
    }

    #[test]
    fn restore_without_a_backup_does_nothing() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());

        assert_eq!(restore_with(&registry, None, &dir.backup()), Ok(false));
        assert_eq!(registry.writes.get(), 0);
    }

    #[test]
    fn backup_written_before_change() {
        let dir = TempDir::new();
        let registry = MemoryRegistry {
            watch: Some(dir.backup()),
            ..MemoryRegistry::with(original())
        };

        enable_with(&registry, 2090, &dir.backup()).unwrap();

        let seen = registry.seen.borrow().clone().expect("no backup yet");
        let backup: Backup = serde_json::from_slice(&seen).unwrap();
        assert_eq!(backup.previous, original());
        assert_eq!(dir.names(), ["proxy-backup.json"]);
    }

    #[test]
    fn no_change_when_the_backup_cannot_be_written() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        let backup = dir.0.join("missing").join("proxy-backup.json");

        assert!(matches!(
            enable_with(&registry, 2090, &backup),
            Err(ProxyError::Backup(_))
        ));
        assert_eq!(registry.writes.get(), 0);
    }

    #[test]
    fn second_enable_keeps_original_backup() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());

        enable_with(&registry, 2090, &dir.backup()).unwrap();
        enable_with(&registry, 2090, &dir.backup()).unwrap();
        enable_with(&registry, 3000, &dir.backup()).unwrap();
        restore_with(&registry, None, &dir.backup()).unwrap();

        assert_eq!(registry.now(), original());
    }

    #[test]
    fn a_crash_between_backup_and_change_keeps_both_ports_ours() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        enable_with(&registry, 2090, &dir.backup()).unwrap();
        let on_old_port = registry.now();
        enable_with(&registry, 3000, &dir.backup()).unwrap();
        // As if the app died before the second change reached Windows.
        registry.set(on_old_port);

        assert_eq!(restore_with(&registry, None, &dir.backup()), Ok(true));
        assert_eq!(registry.now(), original());
    }

    #[test]
    fn enable_after_another_app_took_over_remembers_its_settings() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        enable_with(&registry, 2090, &dir.backup()).unwrap();
        registry.set(other_app());

        enable_with(&registry, 2090, &dir.backup()).unwrap();
        restore_with(&registry, None, &dir.backup()).unwrap();

        assert_eq!(registry.now(), other_app());
    }

    #[test]
    fn recover_restores_leftover_backup() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        enable_with(&registry, 2090, &dir.backup()).unwrap();

        // The next run has only the file and the settings.
        let next = MemoryRegistry::with(registry.now());

        assert_eq!(restore_with(&next, None, &dir.backup()), Ok(true));
        assert_eq!(next.now(), original());
        assert_eq!(restore_with(&next, None, &dir.backup()), Ok(false));
    }

    #[test]
    fn restore_leaves_settings_changed_by_another_app() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        enable_with(&registry, 2090, &dir.backup()).unwrap();
        registry.set(other_app());

        assert_eq!(restore_with(&registry, None, &dir.backup()), Ok(false));

        assert_eq!(registry.now(), other_app());
        assert!(dir.names().is_empty());
    }

    /// The user switches our proxy off in Windows: the server text stays.
    fn switched_off(enabled: ProxySettings) -> ProxySettings {
        ProxySettings {
            flags: DIRECT | AUTO_DETECT,
            ..enabled
        }
    }

    #[test]
    fn restore_leaves_a_proxy_the_user_switched_off() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        enable_with(&registry, 2090, &dir.backup()).unwrap();
        let chosen = switched_off(registry.now());
        registry.set(chosen.clone());

        assert_eq!(restore_with(&registry, None, &dir.backup()), Ok(false));

        assert_eq!(registry.now(), chosen);
        assert!(dir.names().is_empty());
    }

    #[test]
    fn enable_after_the_user_switched_the_proxy_off_remembers_that() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        enable_with(&registry, 2090, &dir.backup()).unwrap();
        registry.set(switched_off(registry.now()));

        enable_with(&registry, 2090, &dir.backup()).unwrap();
        restore_with(&registry, None, &dir.backup()).unwrap();

        assert_eq!(registry.now().flags, DIRECT | AUTO_DETECT);
        assert_eq!(registry.now().server, None);
    }

    #[test]
    fn a_failed_refresh_does_not_point_back_at_vex_on_restore() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        enable_with(&registry, 2090, &dir.backup()).unwrap();
        registry.refresh_fails.set(true);

        assert!(matches!(
            restore_with(&registry, None, &dir.backup()),
            Err(ProxyError::Settings(_))
        ));

        assert_eq!(registry.now(), original());
    }

    #[test]
    fn restore_keeps_a_pac_script_set_by_another_app() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        enable_with(&registry, 2090, &dir.backup()).unwrap();
        let mut changed = registry.now();
        changed.flags |= PAC;
        changed.pac_url = Some("http://127.0.0.1:9000/other.pac".into());
        registry.set(changed);

        restore_with(&registry, None, &dir.backup()).unwrap();

        let now = registry.now();
        assert_eq!(
            now.pac_url.as_deref(),
            Some("http://127.0.0.1:9000/other.pac")
        );
        assert_eq!(now.flags, original().flags);
        assert_eq!(now.server, original().server);
    }

    #[test]
    fn failed_enable_restores_the_previous_settings() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        registry.failing.set(1);

        assert!(matches!(
            enable_with(&registry, 2090, &dir.backup()),
            Err(ProxyError::Settings(_))
        ));

        assert_eq!(registry.now(), original());
        assert!(dir.names().is_empty());
    }

    #[test]
    fn failed_second_enable_keeps_the_first_backup() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        enable_with(&registry, 2090, &dir.backup()).unwrap();
        let first = fs::read(dir.backup()).unwrap();
        let enabled = registry.now();
        registry.failing.set(1);

        assert!(enable_with(&registry, 3000, &dir.backup()).is_err());

        assert_eq!(registry.now(), enabled);
        assert_eq!(fs::read(dir.backup()).unwrap(), first);
    }

    #[test]
    fn backup_stays_when_the_rollback_fails_too() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        registry.failing.set(2);

        assert!(enable_with(&registry, 2090, &dir.backup()).is_err());
        assert_eq!(dir.names(), ["proxy-backup.json"]);
    }

    #[test]
    fn failed_restore_keeps_the_backup_for_next_time() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        enable_with(&registry, 2090, &dir.backup()).unwrap();
        let enabled = registry.now();
        registry.failing.set(1);

        assert!(restore_with(&registry, None, &dir.backup()).is_err());
        assert_eq!(registry.now(), enabled);
        assert_eq!(dir.names(), ["proxy-backup.json"]);
        assert_eq!(restore_with(&registry, None, &dir.backup()), Ok(true));
        assert_eq!(registry.now(), original());
    }

    #[test]
    fn damaged_backup_changes_nothing_and_is_kept() {
        for damaged in [
            &b""[..],
            br#"{"version":1,"previous":{"flags":1,"#,
            br#"{"version":9,"previous":{"flags":1},"servers":[]}"#,
        ] {
            let dir = TempDir::new();
            fs::write(dir.backup(), damaged).unwrap();
            let registry = MemoryRegistry::with(original());

            assert_eq!(
                restore_with(&registry, None, &dir.backup()),
                Err(ProxyError::Corrupt)
            );

            assert_eq!(registry.writes.get(), 0);
            assert_eq!(dir.names(), ["proxy-backup.json.bad"]);
            assert_eq!(
                fs::read(dir.0.join("proxy-backup.json.bad")).unwrap(),
                damaged
            );
        }
    }

    #[test]
    fn enable_over_a_damaged_backup_keeps_it_and_the_current_settings() {
        let dir = TempDir::new();
        fs::write(dir.backup(), b"half").unwrap();
        fs::write(dir.0.join("proxy-backup.json.bad"), b"older").unwrap();
        let registry = MemoryRegistry::with(original());

        enable_with(&registry, 2090, &dir.backup()).unwrap();

        assert_eq!(
            fs::read(dir.0.join("proxy-backup.json.bad")).unwrap(),
            b"older"
        );
        assert_eq!(
            fs::read(dir.0.join("proxy-backup.json.bad.1")).unwrap(),
            b"half"
        );
        restore_with(&registry, None, &dir.backup()).unwrap();
        assert_eq!(registry.now(), original());
    }

    #[test]
    fn leftover_own_proxy_without_a_backup_is_not_restored_to() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        enable_with(&registry, 2090, &dir.backup()).unwrap();
        fs::remove_file(dir.backup()).unwrap();

        enable_with(&registry, 2090, &dir.backup()).unwrap();
        restore_with(&registry, None, &dir.backup()).unwrap();

        assert_eq!(registry.now().flags & PROXY, 0);
    }

    fn manual(server: &str) -> ProxySettings {
        ProxySettings {
            flags: DIRECT | PROXY,
            server: Some(server.into()),
            bypass: Some("<local>".into()),
            pac_url: None,
        }
    }

    /// Connects over `before`, lets port 2080 die and disconnects.
    fn restored_with_2080_dead(before: ProxySettings) -> ProxySettings {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(before);
        enable_with(&registry, 2090, &dir.backup()).unwrap();
        registry.dead.borrow_mut().push(2080);
        assert_eq!(restore_with(&registry, None, &dir.backup()), Ok(true));
        assert!(dir.names().is_empty());
        registry.now()
    }

    #[test]
    fn restore_goes_direct_when_nobody_listens_on_the_previous_local_proxy() {
        for server in [
            "127.0.0.1:2080",
            "localhost:2080",
            "[::1]:2080",
            "http://127.0.0.1:2080/",
            "http=127.0.0.1:2080;https=127.0.0.1:2080;socks=127.0.0.1:2080",
        ] {
            let now = restored_with_2080_dead(manual(server));
            assert_eq!(now.flags, DIRECT, "{server}");
            assert_eq!((now.server, now.bypass), (None, None), "{server}");
        }
    }

    #[test]
    fn restore_keeps_proxies_that_are_not_dead() {
        for server in ["127.0.0.1:2081", "proxy.example.com:2080", "192.0.2.1:2080"] {
            assert_eq!(restored_with_2080_dead(manual(server)), manual(server));
        }
        let off = ProxySettings {
            flags: DIRECT,
            ..other_app()
        };
        assert_eq!(restored_with_2080_dead(off.clone()), off);
    }

    #[test]
    fn restore_drops_only_the_dead_part_of_a_proxy_list() {
        let list = "http=127.0.0.1:2080;socks=proxy.example.com:1080";
        assert_eq!(
            restored_with_2080_dead(manual(list)),
            manual("socks=proxy.example.com:1080")
        );
    }

    #[test]
    fn restore_keeps_auto_detect_when_it_drops_a_dead_proxy() {
        let mut before = manual("127.0.0.1:2080");
        before.flags |= AUTO_DETECT;
        assert_eq!(restored_with_2080_dead(before).flags, DIRECT | AUTO_DETECT);
    }

    #[test]
    fn a_damaged_backup_does_not_leave_windows_on_a_dead_port() {
        for (port, dead) in [(Some(2090), vec![]), (None, vec![2090])] {
            let dir = TempDir::new();
            fs::write(dir.backup(), b"half").unwrap();
            let registry = MemoryRegistry::with(manual(OURS));
            *registry.dead.borrow_mut() = dead;

            assert_eq!(
                restore_with(&registry, port, &dir.backup()),
                Err(ProxyError::Corrupt)
            );

            assert_eq!(registry.now().flags, DIRECT);
            assert_eq!(registry.now().server, None);
            assert_eq!(dir.names(), ["proxy-backup.json.bad"]);
        }
    }

    #[test]
    fn a_damaged_backup_stays_until_the_dead_proxy_is_gone() {
        let dir = TempDir::new();
        fs::write(dir.backup(), b"half").unwrap();
        let registry = MemoryRegistry::with(manual(OURS));
        registry.dead.borrow_mut().push(2090);
        registry.failing.set(1);

        assert!(matches!(
            restore_with(&registry, None, &dir.backup()),
            Err(ProxyError::Settings(_))
        ));
        assert_eq!(registry.now(), manual(OURS));
        assert_eq!(dir.names(), ["proxy-backup.json"]);

        assert_eq!(
            restore_with(&registry, None, &dir.backup()),
            Err(ProxyError::Corrupt)
        );
        assert_eq!(registry.now().server, None);
    }

    #[test]
    fn enable_reports_a_damaged_backup_and_does_not_remember_our_dead_port() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(manual(OURS));
        assert_eq!(enable_with(&registry, 3000, &dir.backup()), Ok(false));
        registry.set(manual(OURS));
        fs::write(dir.backup(), b"half").unwrap();
        registry.dead.borrow_mut().push(2090);

        assert_eq!(enable_with(&registry, 3000, &dir.backup()), Ok(true));
        // Another program may have the port by the time of the restore.
        registry.dead.borrow_mut().clear();
        restore_with(&registry, None, &dir.backup()).unwrap();

        assert_eq!(registry.now().flags, DIRECT);
        assert_eq!(registry.now().server, None);
    }

    #[test]
    fn points_at_sees_other_programs_changes() {
        let dir = TempDir::new();
        let registry = MemoryRegistry::with(original());
        enable_with(&registry, 2090, &dir.backup()).unwrap();
        let enabled = registry.now();
        assert_eq!(points_at(&registry, 2090), Ok(true));
        assert_eq!(points_at(&registry, 3000), Ok(false));

        let mut script = enabled.clone();
        script.flags |= PAC;
        script.pac_url = Some("http://example.com/proxy.pac".into());
        for changed in [other_app(), switched_off(enabled), script, original()] {
            registry.set(changed);
            assert_eq!(points_at(&registry, 2090), Ok(false));
        }
    }
}
