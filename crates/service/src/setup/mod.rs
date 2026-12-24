//! Runs as administrator from a user-writable folder, so files are never copied: what is written are the bytes that were checked.

pub mod files;
pub mod firewall;
pub mod scm;

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use vex_core::vpn::pipe::is_account_sid;
use windows_sys::Win32::Foundation::ERROR_SERVICE_MARKED_FOR_DELETE;

use files::{FileProblem, Folders};
use firewall::Firewall;

/// The service this was built with, if `VEX_SERVICE_EXE` named one.
#[cfg(service_inside)]
const SERVICE: Option<&[u8]> = Some(include_bytes!(env!("VEX_SERVICE_EXE")));
#[cfg(not(service_inside))]
const SERVICE: Option<&[u8]> = None;

pub const SERVICE_FILE: &str = "vex-service.exe";
/// Runs for sharing too, started by the app, and is let through the firewall.
const SHARE_ENGINE: &str = "sing-box.exe";

/// Administrators and SYSTEM change it, users read and run it, and nothing is
/// taken over from Program Files.
const FOLDER_SDDL: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

/// How long a running service has to stop.
const STOP_LIMIT: Duration = Duration::from_secs(30);
const FILE_LIMIT: Duration = Duration::from_secs(15);

/// The id of one account, not of a group Windows made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sid(String);

impl Sid {
    pub fn parse(text: &str) -> Option<Self> {
        is_account_sid(text).then(|| Self(text.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SvcState {
    Missing,
    Stopped,
    /// Or on the way there or back.
    Running,
}

pub trait ServiceManager {
    fn state(&self) -> SvcState;
    fn install(&self, exe: &Path, owner: &Sid) -> io::Result<()>;
    fn start(&self) -> io::Result<()>;
    /// While it is off, nobody can start it. `install` turns it on.
    fn set_enabled(&self, on: bool) -> io::Result<()>;
    fn stop_and_wait(&self, limit: Duration) -> io::Result<()>;
    fn delete(&self) -> io::Result<()>;
}

pub trait Accounts {
    fn is_real_user(&self, sid: &Sid) -> bool;
}

#[derive(Debug)]
pub enum SetupError {
    Arguments(&'static str),
    /// Names the file, and never says what is in it.
    File(FileProblem),
    Service(io::Error),
    /// The update failed, and the old version is back.
    RolledBack(io::Error),
    /// What is left goes when Windows starts again.
    Restart,
    /// Neither the new version nor the old one is in place. Another install
    /// puts that right.
    Broken(io::Error),
    /// Something still uses the files, and they are all still there.
    InUse,
    /// The firewall rule for sharing could not be written or removed.
    Firewall(io::Error),
}

impl SetupError {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Arguments(_) => 2,
            Self::File(_) => 3,
            Self::Service(_) => 4,
            Self::RolledBack(_) => 5,
            Self::Restart => 6,
            Self::Broken(_) => 7,
            Self::InUse => 8,
            Self::Firewall(_) => 9,
        }
    }
}

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Arguments(what) => f.write_str(what),
            Self::File(problem) => problem.fmt(f),
            Self::Service(e) => write!(f, "the service failed: {e}"),
            Self::RolledBack(e) => write!(f, "the old version is back: {e}"),
            Self::Restart => f.write_str("restart Windows to finish"),
            Self::Broken(e) => write!(f, "run the setup again: {e}"),
            Self::InUse => {
                f.write_str("the files are still in use: restart Windows, then do this again")
            }
            Self::Firewall(e) => write!(f, "the firewall failed: {e}"),
        }
    }
}

impl std::error::Error for SetupError {}

impl From<FileProblem> for SetupError {
    fn from(problem: FileProblem) -> Self {
        Self::File(problem)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Install { owner: Sid, engines: PathBuf },
    Uninstall,
}

impl Action {
    /// From the arguments after the program's name.
    pub fn parse(args: &[String]) -> Result<Self, SetupError> {
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        match args[..] {
            ["install", "--user", owner, "--engines", engines] => Ok(Self::Install {
                owner: Sid::parse(owner).ok_or(SetupError::Arguments("not a user"))?,
                engines: engines.into(),
            }),
            ["uninstall"] => Ok(Self::Uninstall),
            _ => Err(SetupError::Arguments(
                "use: install --user <SID> --engines <folder>, or uninstall",
            )),
        }
    }
}

/// What is installed and how. Tests bring their own.
struct Package<'a> {
    service: &'a [u8],
    /// Each engine file and the SHA-256 it must have.
    engines: &'a [(&'a str, &'a str)],
    folder_sddl: &'a str,
    file_limit: Duration,
    /// Has a file or an empty folder deleted when Windows starts again.
    later: &'a dyn Fn(&Path) -> io::Result<()>,
}

const NOT_INCLUDED: FileProblem = FileProblem {
    file: SERVICE_FILE,
    what: "not included in this build",
};

pub fn install(
    target: &Path,
    engines: &Path,
    owner: &Sid,
    s: &dyn ServiceManager,
    a: &dyn Accounts,
    f: &dyn Firewall,
) -> Result<(), SetupError> {
    let package = Package {
        service: SERVICE.ok_or(NOT_INCLUDED)?,
        engines: &files::ENGINES,
        folder_sddl: FOLDER_SDDL,
        file_limit: FILE_LIMIT,
        later: &files::delete_at_restart,
    };
    install_with(&package, target, engines, owner, s, a, f)
}

pub fn uninstall(
    target: &Path,
    s: &dyn ServiceManager,
    f: &dyn Firewall,
) -> Result<(), SetupError> {
    uninstall_with(FILE_LIMIT, &files::delete_at_restart, target, s, f)
}

fn install_with(
    package: &Package,
    target: &Path,
    engines: &Path,
    owner: &Sid,
    s: &dyn ServiceManager,
    a: &dyn Accounts,
    f: &dyn Firewall,
) -> Result<(), SetupError> {
    if !a.is_real_user(owner) {
        return Err(SetupError::Arguments("not a user"));
    }
    if !files::is_local(engines) {
        return Err(SetupError::Arguments(
            "the engines must be in a folder on this PC",
        ));
    }
    let mut contents = files::read_checked(engines, package.engines)?;
    contents.push((SERVICE_FILE, package.service.to_vec()));
    let names: Vec<_> = contents.iter().map(|(name, _)| *name).collect();
    files::refuse_links(target, &names)?;

    // First, so that the helper is never there without its rule.
    let first = !target.exists();
    let result = f
        .allow(&target.join(SHARE_ENGINE))
        .map_err(SetupError::Firewall)
        .and_then(|()| write_and_replace(package, target, owner, s, &contents));
    if result.is_err() && first {
        // Best effort: a rule for a file that is not there opens nothing.
        let _ = f.remove();
    }
    result
}

fn write_and_replace(
    package: &Package,
    target: &Path,
    owner: &Sid,
    s: &dyn ServiceManager,
    contents: &[(&str, Vec<u8>)],
) -> Result<(), SetupError> {
    // Nothing that is in use was touched up to here, nor is it by this.
    let folders = Folders::beside(target);
    let written = files::write_new(&folders.new, package.folder_sddl, contents);
    let result = match written {
        Ok(()) => replace(package, target, &folders, owner, s),
        Err(problem) => Err(problem.into()),
    };
    // After success nothing is left here.
    if folders.new.exists() {
        let _ = files::remove(&folders.new, package.later);
    }
    result
}

/// Turns the service off, so that its owner cannot start it again, and stops it.
/// False if there is none.
fn turn_off(s: &dyn ServiceManager, limit: Duration) -> Result<bool, SetupError> {
    let until = Instant::now() + limit;
    while s.state() != SvcState::Missing {
        match s.set_enabled(false) {
            Ok(()) => {
                return match s.stop_and_wait(STOP_LIMIT) {
                    Ok(()) => Ok(true),
                    Err(e) => Err(turn_on(s, SetupError::Service(e))),
                };
            }
            // Deleted, but there as long as a program has it open.
            Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) => {
                if Instant::now() >= until {
                    return Err(SetupError::Restart);
                }
                thread::sleep(files::POLL);
            }
            Err(e) => return Err(SetupError::Service(e)),
        }
    }
    Ok(false)
}

/// For when `error` ends it all and the service is to work as before.
fn turn_on(s: &dyn ServiceManager, error: SetupError) -> SetupError {
    match s.set_enabled(true) {
        Ok(()) => error,
        Err(e) => SetupError::Broken(e),
    }
}

/// Swaps the folders and starts the service from the new one. If that fails,
/// all is as it was, unless the error is `Broken`.
fn replace(
    package: &Package,
    target: &Path,
    folders: &Folders,
    owner: &Sid,
    s: &dyn ServiceManager,
) -> Result<(), SetupError> {
    let registered = turn_off(s, package.file_limit)?;
    let updating = target.exists();
    if updating {
        // Works once the engines have let go of their files.
        let moved = files::rename_within(package.file_limit, target, &folders.old);
        if moved.is_err() {
            return Err(if registered {
                turn_on(s, SetupError::InUse)
            } else {
                SetupError::InUse
            });
        }
    }

    let exe = target.join(SERVICE_FILE);
    // Both ways, something may be looking at the files just now.
    let result = files::rename_within(package.file_limit, &folders.new, target)
        .and_then(|()| s.install(&exe, owner))
        .and_then(|()| s.start());
    let Err(error) = result else {
        // The old version, and what a setup that was cut short left.
        files::remove_leftovers(target, package.later);
        return Ok(());
    };

    if s.state() != SvcState::Missing {
        // What matters is whether the files can be moved.
        let _ = s.set_enabled(false);
        let _ = s.stop_and_wait(STOP_LIMIT);
    }
    if target.exists() {
        files::rename_within(package.file_limit, target, &folders.new)
            .map_err(SetupError::Broken)?;
    }
    if !updating {
        if s.state() != SvcState::Missing {
            s.delete().map_err(SetupError::Broken)?;
        }
        return Err(SetupError::Service(error));
    }
    files::rename_within(package.file_limit, &folders.old, target).map_err(SetupError::Broken)?;
    if registered {
        s.install(&exe, owner).map_err(SetupError::Broken)?;
    } else if s.state() != SvcState::Missing {
        s.delete().map_err(SetupError::Broken)?;
    }
    Err(SetupError::RolledBack(error))
}

fn uninstall_with(
    file_limit: Duration,
    later: &dyn Fn(&Path) -> io::Result<()>,
    target: &Path,
    s: &dyn ServiceManager,
    f: &dyn Firewall,
) -> Result<(), SetupError> {
    let result = remove_service(file_limit, later, target, s);
    // Last: a helper that is still in place keeps its rule.
    if target.symlink_metadata().is_ok() {
        return result;
    }
    let removed = f.remove().map_err(SetupError::Firewall);
    result.and(removed)
}

fn remove_service(
    file_limit: Duration,
    later: &dyn Fn(&Path) -> io::Result<()>,
    target: &Path,
    s: &dyn ServiceManager,
) -> Result<(), SetupError> {
    if turn_off(s, file_limit)? {
        s.delete().map_err(|e| turn_on(s, SetupError::Service(e)))?;
    }
    // Also finds a link that leads nowhere.
    if target.symlink_metadata().is_err() {
        files::remove_leftovers(target, later);
        return Ok(());
    }
    // Under another name first, or not at all: what is left for the next start
    // of Windows must not take away a new installation.
    let old = Folders::beside(target).old;
    files::rename_within(file_limit, target, &old).map_err(|_| SetupError::InUse)?;
    match files::remove(&old, later) {
        Ok(true) => {
            files::remove_leftovers(target, later);
            Ok(())
        }
        Ok(false) => Err(SetupError::Restart),
        Err(_) => Err(SetupError::File(FileProblem {
            file: "the Vex Service folder",
            what: "cannot be deleted",
        })),
    }
}

#[cfg(test)]
mod tests;
