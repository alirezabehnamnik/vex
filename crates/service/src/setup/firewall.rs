//! The firewall rule that lets a phone in the home network reach the share
//! engine. The program, the port and who may connect are fixed here: nothing of
//! it comes from the app.

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use vex_core::config::share::SHARE_PORT;
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const RULE: &str = "name=Vex phone sharing";

pub trait Firewall {
    fn allow(&self, exe: &Path) -> io::Result<()>;
    /// Fine if there are none.
    fn remove(&self) -> io::Result<()>;
}

pub struct NetshFirewall;

impl Firewall for NetshFirewall {
    fn allow(&self, exe: &Path) -> io::Result<()> {
        self.remove()?;
        for protocol in ["TCP", "UDP"] {
            if !netsh(&add_arguments(exe, protocol))? {
                return Err(io::Error::other("the firewall rule was not added"));
            }
        }
        Ok(())
    }

    fn remove(&self) -> io::Result<()> {
        if !netsh(&rule_arguments("show"))? || netsh(&rule_arguments("delete"))? {
            return Ok(());
        }
        Err(io::Error::other("the firewall rule was not removed"))
    }
}

fn rule_arguments(verb: &str) -> Vec<OsString> {
    ["advfirewall", "firewall", verb, "rule", RULE]
        .map(OsString::from)
        .to_vec()
}

/// The arguments for one protocol, separate so that tests can read them.
fn add_arguments(exe: &Path, protocol: &str) -> Vec<OsString> {
    let mut program = OsString::from("program=");
    program.push(exe);
    let mut arguments = rule_arguments("add");
    arguments.extend(["dir=in", "action=allow", "enable=yes", "profile=private"].map(Into::into));
    arguments.push(program);
    arguments.extend([
        format!("protocol={protocol}").into(),
        format!("localport={SHARE_PORT}").into(),
        "remoteip=localsubnet".into(),
        "edge=no".into(),
    ]);
    arguments
}

/// Whether Windows' own `netsh` was content. It gets nothing from the
/// environment, which the user can set.
fn netsh(arguments: &[OsString]) -> io::Result<bool> {
    let system = system_folder()?;
    let status = Command::new(system.join("netsh.exe"))
        .args(arguments)
        .current_dir(&system)
        .env_clear()
        .env("SystemRoot", system.parent().unwrap_or(&system))
        .env("PATH", &system)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    Ok(status.success())
}

fn system_folder() -> io::Result<PathBuf> {
    let mut buffer = [0u16; 260];
    // SAFETY: the buffer is as long as stated.
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    match buffer.get(..length as usize) {
        Some(path) if !path.is_empty() => Ok(OsString::from_wide(path).into()),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_is_for_the_installed_engine_private_network_and_one_port() {
        for protocol in ["TCP", "UDP"] {
            let exe = Path::new(r"C:\Program Files\Vex Service\sing-box.exe");
            assert_eq!(
                add_arguments(exe, protocol),
                [
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    "name=Vex phone sharing",
                    "dir=in",
                    "action=allow",
                    "enable=yes",
                    "profile=private",
                    r"program=C:\Program Files\Vex Service\sing-box.exe",
                    &format!("protocol={protocol}"),
                    "localport=2091",
                    "remoteip=localsubnet",
                    "edge=no",
                ]
            );
        }
    }

    #[test]
    fn only_our_rules_are_removed() {
        assert_eq!(
            rule_arguments("delete"),
            [
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                "name=Vex phone sharing"
            ]
        );
    }

    /// Only asks, which needs no rights and changes nothing.
    #[test]
    fn netsh_says_whether_a_rule_is_there() {
        let show = |name: &str| {
            let mut arguments = rule_arguments("show");
            *arguments.last_mut().unwrap() = format!("name={name}").into();
            netsh(&arguments).unwrap()
        };
        assert!(!show("Vex made-up rule that is not there"));
        assert!(show("all"));
    }

    /// Nothing else may change the firewall of the PC, tests least of all.
    #[test]
    fn only_vex_setup_builds_the_real_firewall() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut folders = vec![root.join("crates"), root.join("src-tauri/src")];
        let mut users = Vec::new();
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else if path.extension().is_some_and(|e| e == "rs")
                    && std::fs::read_to_string(&path)
                        .unwrap()
                        .contains("NetshFirewall")
                {
                    users.push(path.file_name().unwrap().to_owned());
                }
            }
        }
        users.sort();
        assert_eq!(users, ["firewall.rs", "vex-setup.rs"]);
    }
}
