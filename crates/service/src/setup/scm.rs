use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use vex_core::vpn::pipe::Descriptor;
use windows_sys::Win32::Foundation::{
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
    ERROR_SERVICE_NOT_ACTIVE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetTokenInformation, LookupAccountSidW,
    PROTECTED_DACL_SECURITY_INFORMATION, SidTypeUser, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegOpenKeyExW, RegSetValueExW,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS, SERVICE_CHANGE_CONFIG,
    SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_DISABLED, SERVICE_ERROR_NORMAL,
    SERVICE_NO_CHANGE, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED,
    SERVICE_WIN32_OWN_PROCESS, SetServiceObjectSecurity, StartServiceW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};

use super::{Accounts, ServiceManager, Sid, SvcState};
use crate::winsvc::{OWNER_VALUE, SERVICE_NAME, wide};

const DISPLAY_NAME: &str = "Vex Whole PC mode";
/// Runs without a password and may do what the adapter and filters need.
const ACCOUNT: &str = "LocalSystem";
const START_LIMIT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(100);

/// The program in quotes: without them Windows would first try `C:\Program`.
fn command_line(exe: &Path) -> String {
    format!("\"{}\"", exe.display())
}

/// The owner may start the service and ask whether it runs, and nothing else.
fn service_sddl(owner: &Sid) -> String {
    format!(
        "D:P(A;;0xF01FF;;;SY)(A;;0xF01FF;;;BA)(A;;0x14;;;{})",
        owner.as_str()
    )
}

struct Handle(SC_HANDLE);

impl Handle {
    fn new(handle: SC_HANDLE) -> io::Result<Self> {
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn done(ok: i32) -> io::Result<()> {
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn is(e: &io::Error, code: u32) -> bool {
    e.raw_os_error() == Some(code as i32)
}

fn manager(access: u32) -> io::Result<Handle> {
    // SAFETY: no names means this PC.
    Handle::new(unsafe { OpenSCManagerW(ptr::null(), ptr::null(), access) })
}

fn service(access: u32) -> io::Result<Handle> {
    let manager = manager(SC_MANAGER_CONNECT)?;
    // SAFETY: the handle is open and the name ends in a zero.
    Handle::new(unsafe { OpenServiceW(manager.0, wide(SERVICE_NAME).as_ptr(), access) })
}

fn status(service: &Handle) -> io::Result<SERVICE_STATUS_PROCESS> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    // SAFETY: the handle is open; the pointer and size describe `status`.
    done(unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            size_of_val(&status) as u32,
            &mut needed,
        )
    })?;
    Ok(status)
}

/// The real thing. Made only in the `main` of setup.
pub struct WindowsServices;

impl ServiceManager for WindowsServices {
    fn state(&self) -> SvcState {
        match service(SERVICE_QUERY_STATUS).and_then(|s| status(&s)) {
            Err(e) if is(&e, ERROR_SERVICE_DOES_NOT_EXIST) => SvcState::Missing,
            Ok(status) if status.dwCurrentState == SERVICE_STOPPED => SvcState::Stopped,
            // If it cannot be asked, stopping it says why.
            _ => SvcState::Running,
        }
    }

    fn install(&self, exe: &Path, owner: &Sid) -> io::Result<()> {
        let manager = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
        let name = wide(SERVICE_NAME);
        let title = wide(DISPLAY_NAME);
        let account = wide(ACCOUNT);
        let command = wide(&command_line(exe));
        // SAFETY: the handle is open and the texts end in a zero.
        let created = Handle::new(unsafe {
            CreateServiceW(
                manager.0,
                name.as_ptr(),
                title.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                command.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                account.as_ptr(),
                ptr::null(),
            )
        });
        let service = match created {
            Err(e) if is(&e, ERROR_SERVICE_EXISTS) => {
                let service = service(SERVICE_ALL_ACCESS)?;
                done(unsafe {
                    ChangeServiceConfigW(
                        service.0,
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_DEMAND_START,
                        SERVICE_ERROR_NORMAL,
                        command.as_ptr(),
                        ptr::null(),
                        ptr::null_mut(),
                        ptr::null(),
                        account.as_ptr(),
                        ptr::null(),
                        title.as_ptr(),
                    )
                })?;
                service
            }
            other => other?,
        };
        write_owner(owner)?;
        // Last, so that the owner can only start it once it is complete.
        let descriptor = Descriptor::parse(&service_sddl(owner))?;
        // SAFETY: the handle is open and the descriptor is alive.
        done(unsafe {
            SetServiceObjectSecurity(
                service.0,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor.as_ptr(),
            )
        })
    }

    fn start(&self) -> io::Result<()> {
        let service = service(SERVICE_START | SERVICE_QUERY_STATUS)?;
        // SAFETY: the handle is open and there are no arguments.
        match done(unsafe { StartServiceW(service.0, 0, ptr::null()) }) {
            Err(e) if is(&e, ERROR_SERVICE_ALREADY_RUNNING) => {}
            other => other?,
        }
        let until = Instant::now() + START_LIMIT;
        loop {
            let status = status(&service)?;
            match status.dwCurrentState {
                SERVICE_RUNNING => return Ok(()),
                SERVICE_START_PENDING if Instant::now() < until => thread::sleep(POLL),
                SERVICE_START_PENDING => return Err(io::ErrorKind::TimedOut.into()),
                _ if status.dwWin32ExitCode != 0 => {
                    return Err(io::Error::from_raw_os_error(status.dwWin32ExitCode as i32));
                }
                _ => return Err(io::Error::other("it stopped at once")),
            }
        }
    }

    fn set_enabled(&self, on: bool) -> io::Result<()> {
        let service = service(SERVICE_CHANGE_CONFIG)?;
        let start = if on {
            SERVICE_DEMAND_START
        } else {
            SERVICE_DISABLED
        };
        // SAFETY: the handle is open, and null leaves a text as it is.
        done(unsafe {
            ChangeServiceConfigW(
                service.0,
                SERVICE_NO_CHANGE,
                start,
                SERVICE_NO_CHANGE,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            )
        })
    }

    fn stop_and_wait(&self, limit: Duration) -> io::Result<()> {
        let until = Instant::now() + limit;
        let service = service(SERVICE_STOP | SERVICE_QUERY_STATUS)?;
        // Asked for first: once the service has stopped, Windows no longer
        // says which process it was.
        let id = status(&service)?.dwProcessId;
        // SAFETY: no pointers. Null if there is no process, or it is gone.
        let process = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, id) };
        // SAFETY: just opened, and owned by nobody else.
        let process =
            (!process.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(process) });
        let mut asked = false;
        loop {
            let now = status(&service)?;
            if now.dwCurrentState == SERVICE_STOPPED {
                break;
            }
            if Instant::now() >= until {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // While it starts, it cannot be asked yet.
            if !asked {
                let mut ignored = SERVICE_STATUS::default();
                // SAFETY: the handle is open and the result pointer is valid.
                match done(unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut ignored) })
                {
                    Ok(()) => asked = true,
                    Err(e) if is(&e, ERROR_SERVICE_NOT_ACTIVE) => break,
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
                    Err(_) => {}
                }
            }
            thread::sleep(POLL);
        }
        if let Some(process) = process {
            let left = until.saturating_duration_since(Instant::now());
            // SAFETY: the handle is open.
            if unsafe { WaitForSingleObject(process.as_raw_handle(), left.as_millis() as u32) } != 0
            {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        Ok(())
    }

    fn delete(&self) -> io::Result<()> {
        // The right to delete is part of all rights.
        let service = service(SERVICE_ALL_ACCESS)?;
        // SAFETY: the handle is open.
        done(unsafe { DeleteService(service.0) })
    }
}

fn write_owner(owner: &Sid) -> io::Result<()> {
    let path = wide(&format!(
        r"SYSTEM\CurrentControlSet\Services\{SERVICE_NAME}"
    ));
    let name = wide(OWNER_VALUE);
    let value = wide(owner.as_str());
    let mut key = ptr::null_mut();
    // SAFETY: the path ends in a zero and the result pointer is valid.
    let mut code = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut key,
        )
    };
    if code == 0 {
        // SAFETY: the key is open until closed here; the pointer and size
        // describe `value`.
        unsafe {
            let size = size_of_val(&value[..]) as u32;
            code = RegSetValueExW(key, name.as_ptr(), 0, REG_SZ, value.as_ptr().cast(), size);
            RegCloseKey(key);
        }
    }
    match code {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

pub struct WindowsAccounts;

impl Accounts for WindowsAccounts {
    fn is_real_user(&self, sid: &Sid) -> bool {
        let mut binary = ptr::null_mut();
        let mut kind = 0;
        let mut name = [0u16; 256];
        let mut domain = [0u16; 256];
        let (mut name_size, mut domain_size) = (256, 256);
        // SAFETY: the text ends in a zero. The id is used only if Windows made
        // one, and freed once. The sizes describe the buffers.
        unsafe {
            if ConvertStringSidToSidW(wide(sid.as_str()).as_ptr(), &mut binary) == 0 {
                return false;
            }
            let found = LookupAccountSidW(
                ptr::null(),
                binary,
                name.as_mut_ptr(),
                &mut name_size,
                domain.as_mut_ptr(),
                &mut domain_size,
                &mut kind,
            );
            LocalFree(binary);
            found != 0 && kind == SidTypeUser
        }
    }
}

pub fn is_elevated() -> io::Result<bool> {
    let mut token = ptr::null_mut();
    // SAFETY: the result pointer is valid.
    done(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    // SAFETY: just opened, and owned by nobody else.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut elevation = TOKEN_ELEVATION::default();
    let mut size = 0;
    // SAFETY: the pointer and size describe `elevation`.
    done(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of_val(&elevation) as u32,
            &mut size,
        )
    })?;
    Ok(elevation.TokenIsElevated != 0)
}

/// `Vex Service` in Program Files, which Windows is asked for: a variable could
/// say anything.
pub fn target() -> io::Result<PathBuf> {
    let mut text = ptr::null_mut();
    // SAFETY: the result pointer is valid. The text ends in a zero, and is
    // freed whether or not it worked.
    let path = unsafe {
        let code = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, ptr::null_mut(), &mut text);
        let path = (code == 0).then(|| {
            let length = (0..).take_while(|&i| *text.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
        });
        CoTaskMemFree(text.cast());
        path
    };
    let path = path.ok_or(io::ErrorKind::NotFound)?;
    Ok(PathBuf::from(path).join("Vex Service"))
}

#[cfg(test)]
mod tests {
    use vex_core::vpn::pipe::current_user;

    use super::*;

    #[test]
    fn service_path_is_quoted() {
        let exe = Path::new(r"C:\Program Files\Vex Service\vex-service.exe");
        let expected = r#""C:\Program Files\Vex Service\vex-service.exe""#;
        assert_eq!(command_line(exe), expected);
    }

    #[test]
    fn service_acl_gives_owner_start_and_query_only() {
        let sid = "S-1-5-21-1-2-3-1001";
        let sddl = service_sddl(&Sid::parse(sid).unwrap());
        assert_eq!(SERVICE_START | SERVICE_QUERY_STATUS, 0x14);
        assert_eq!(SERVICE_ALL_ACCESS, 0xF01FF);
        // Protected, and three entries: SYSTEM, administrators, the owner.
        let expected = format!("D:P(A;;0xF01FF;;;SY)(A;;0xF01FF;;;BA)(A;;0x14;;;{sid})");
        assert_eq!(sddl, expected);
        Descriptor::parse(&sddl).unwrap();
    }

    #[test]
    fn only_people_are_real_users() {
        let me = Sid::parse(&current_user().unwrap()).unwrap();
        assert!(WindowsAccounts.is_real_user(&me));
        // Nobody has this one.
        let made_up = Sid::parse("S-1-5-21-1-2-3-1001").unwrap();
        assert!(!WindowsAccounts.is_real_user(&made_up));
        // `Sid::parse` would not let these through; Windows knows them too.
        for group in ["S-1-1-0", "S-1-5-18", "S-1-5-32-545", "S-1-5-11", "junk"] {
            assert!(!WindowsAccounts.is_real_user(&Sid(group.into())), "{group}");
        }
    }

    #[test]
    fn the_target_is_in_program_files() {
        assert!(target().unwrap().ends_with(r"Program Files\Vex Service"));
    }
}
