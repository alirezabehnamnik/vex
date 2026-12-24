//! The programs a rule can name.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;

use serde::Serialize;
use vex_core::rules::{Match, Rules};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

mod face;

use crate::error::AppError;
use crate::vpn::service_folder;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct App {
    pub name: String,
    pub path: String,
    /// A `data:` URL of the program's icon, if it has one.
    pub icon: Option<String>,
}

/// The program at `path`: its own name and icon, or the file's name if the file
/// says nothing or is gone.
pub fn describe(path: String) -> App {
    let stem = Path::new(&path)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or(&path)
        .to_owned();
    let (name, icon) = face::of(&path).unwrap_or_default();
    App {
        name: name.unwrap_or(stem),
        path,
        icon,
    }
}

/// What runs now, one row per program, without Windows' own and Vex's.
pub fn running() -> Vec<App> {
    let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let mut hidden = own_folders();
    hidden.push(windows);
    rows(process_paths(), &hidden)
}

/// Where Vex and its helper are. The helper's engine carries the phones, which must not skip the VPN, so no rule may name what is there.
fn own_folders() -> Vec<String> {
    let own = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.to_owned()));
    let mut folders = Vec::new();
    for dir in [own, service_folder()].into_iter().flatten() {
        // Also as `at` reports it, should there be a link on the way.
        let real = std::fs::canonicalize(&dir).ok();
        folders.extend(
            [Some(dir), real]
                .iter()
                .flatten()
                .filter_map(|dir| dir.to_str())
                .map(plain),
        );
    }
    folders
}

/// Whether `path` lies in one of `folders`, at any depth.
fn is_in(path: &str, folders: &[String]) -> bool {
    let path = path.to_lowercase();
    folders
        .iter()
        .any(|dir| path.starts_with(&format!(r"{}\", dir.trim_end_matches('\\')).to_lowercase()))
}

/// One row per path, sorted by name, without what lies in `hidden`.
fn rows(paths: Vec<String>, hidden: &[String]) -> Vec<App> {
    let mut rows = BTreeMap::new();
    for path in paths {
        if is_in(&path, hidden) {
            continue;
        }
        let key = path.to_lowercase();
        if let Some(app) = named(path) {
            rows.insert((app.name.to_lowercase(), key), app);
        }
    }
    rows.into_values().collect()
}

fn named(path: String) -> Option<App> {
    path.to_lowercase()
        .ends_with(".exe")
        .then(|| describe(path))
}

/// The program at `path` under its real long name, as Windows reports it for
/// its processes. Not one of Vex's own.
pub fn at(path: &Path) -> Result<App, AppError> {
    let app = std::fs::canonicalize(path)
        .ok()
        .and_then(|real| named(plain(real.to_str()?)))
        .ok_or_else(|| AppError::new("notAProgram"))?;
    if is_in(&app.path, &own_folders()) {
        return Err(AppError::new("ownProgram"));
    }
    Ok(app)
}

/// Vex and the share engine are added here, not saved: unlisted, they would send phones around the VPN. Saved rules naming Vex are dropped for the same reason.
pub fn engine_rules(rules: &Rules) -> Rules {
    let folders = own_folders();
    let mut rules = rules.clone();
    rules.apps.retain(|app| !is_in(&app.path, &folders));
    rules
        .custom
        .retain(|rule| !matches!(&rule.target, Match::App(path) if is_in(path, &folders)));
    let own = std::env::current_exe().ok();
    let share = service_folder().map(|dir| dir.join("sing-box.exe"));
    [own, share]
        .iter()
        .flatten()
        .filter_map(|path| path.to_str())
        .fold(rules, |rules, path| rules.with_own_app(&plain(path)))
}

/// Without the prefix `canonicalize` puts in front.
pub fn plain(path: &str) -> String {
    if let Some(share) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{share}")
    } else {
        path.strip_prefix(r"\\?\").unwrap_or(path).to_owned()
    }
}

/// Of every process that lets itself be asked.
fn process_paths() -> Vec<String> {
    let mut paths = Vec::new();
    // SAFETY: takes no pointers.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return paths;
    }
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: the snapshot is open and the entry has its size set.
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) };
    while more != 0 {
        paths.extend(path_of(entry.th32ProcessID));
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot, &mut entry) };
    }
    // SAFETY: ours, and closed once.
    unsafe { CloseHandle(snapshot) };
    paths
}

fn path_of(id: u32) -> Option<String> {
    // SAFETY: takes no pointers.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id) };
    if process.is_null() {
        return None;
    }
    let mut buffer = [0; 1024];
    let mut length = buffer.len() as u32;
    // SAFETY: the buffer is `length` long, and the handle is closed once.
    let ok = unsafe {
        let ok = QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut length);
        CloseHandle(process);
        ok
    };
    if ok == 0 {
        return None;
    }
    OsString::from_wide(&buffer[..length as usize])
        .into_string()
        .ok()
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use vex_core::rules::{Action, App as Listed, AppMode, Rule};

    use super::*;

    #[test]
    fn vex_is_listed_too_only_where_the_list_uses_the_vpn() {
        let game = Listed {
            path: r"C:\Apps\game.exe".into(),
            on: true,
        };
        let mut rules = Rules {
            apps: vec![game.clone()],
            ..Default::default()
        };
        assert_eq!(engine_rules(&rules), rules);

        rules.app_mode = AppMode::Only;
        let own = std::env::current_exe().unwrap();
        let sent = engine_rules(&rules).apps;
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0], game);
        assert_eq!(sent[1].path, own.to_str().unwrap());
        // Without this a phone would be sent around the VPN.
        let helper = service_folder().unwrap().join("sing-box.exe");
        assert_eq!(sent[2].path, helper.to_str().unwrap());
        assert!(sent[1].on && sent[2].on);

        // Nothing chosen: every app uses the VPN, so there is no list to be on.
        rules.apps[0].on = false;
        assert_eq!(engine_rules(&rules), rules);
    }

    #[test]
    fn no_rule_can_name_vex_itself() {
        let own = std::env::current_exe().unwrap();
        assert_eq!(at(&own), Err(AppError::new("ownProgram")));
        let nowhere = Path::new(r"C:\nowhere\a.exe");
        assert_eq!(at(nowhere), Err(AppError::new("notAProgram")));

        // Saved by an earlier version, in any case. A name that only starts the
        // same is another folder.
        let helper = service_folder().unwrap();
        let helper = helper.to_str().unwrap();
        let engine = format!(r"{helper}\sing-box.exe").to_uppercase();
        let other = format!(r"{helper} 2\sing-box.exe");
        let listed = |path: &str| Listed {
            path: path.into(),
            on: true,
        };
        let rule = |target| Rule {
            id: Uuid::nil(),
            target,
            action: Action::Direct,
            enabled: true,
        };
        let kept = Rules {
            apps: vec![listed(&other)],
            custom: vec![
                rule(Match::App(other.clone())),
                rule(Match::Domain("example.com".into())),
            ],
            ..Default::default()
        };
        let mut rules = kept.clone();
        rules.apps.push(listed(&engine));
        rules.apps.push(listed(own.to_str().unwrap()));
        rules.custom.insert(0, rule(Match::App(engine)));
        assert_eq!(engine_rules(&rules), kept);
    }

    #[test]
    fn one_row_per_program_without_those_of_windows() {
        let paths = [
            r"C:\Games\zed.exe",
            r"C:\games\ZED.exe",
            r"C:\Windows\System32\svchost.exe",
            r"C:\Apps\Alpha.exe",
            r"C:\Apps\MemCompression",
        ];
        let rows = rows(paths.map(String::from).to_vec(), &[r"c:\windows".into()]);
        let names: Vec<_> = rows.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["Alpha", "ZED"]);
    }

    #[test]
    fn a_picked_program_has_its_plain_long_path() {
        let windows = std::env::var("SystemRoot").unwrap();
        let app = at(&Path::new(&windows).join(r"System32\cmd.exe")).unwrap();
        assert!(!app.path.starts_with(r"\\?\"));
        assert!(app.path.ends_with(".exe"));
        assert_eq!(plain(r"\\?\UNC\host\share\a.exe"), r"\\host\share\a.exe");
        // This process is among those running.
        assert!(process_paths().iter().any(|p| p.ends_with(".exe")));
    }
}
