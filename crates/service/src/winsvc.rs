use std::ffi::c_void;
use std::io;
use std::path::Path;
use std::ptr;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use vex_core::vpn::pipe::{PIPE_NAME, PipeSecurity, Stopper, is_account_sid, listen};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_CALL_NOT_IMPLEMENTED, ERROR_GEN_FAILURE, NO_ERROR,
};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows_sys::core::PWSTR;

use crate::acl;
use crate::session::{Engines, StrictMode, serve};

pub const SERVICE_NAME: &str = "VexService";
/// Under the service's own key, which only administrators can write.
pub const OWNER_VALUE: &str = "OwnerSid";

/// How long the service stays without a client.
const IDLE: Duration = Duration::from_secs(30);
/// How long Windows waits before it takes us for hung, in milliseconds.
const WAIT_HINT: u32 = 15_000;

/// Makes the real parts from the folder of the program.
pub type Build = fn(&Path) -> (Box<dyn Engines>, Box<dyn StrictMode>);

static BUILD: OnceLock<Build> = OnceLock::new();
static CONTROL: Mutex<Control> = Mutex::new(Control {
    handle: ptr::null_mut(),
    state: SERVICE_STOPPED,
    stopper: None,
});

struct Control {
    handle: SERVICE_STATUS_HANDLE,
    state: SERVICE_STATUS_CURRENT_STATE,
    stopper: Option<Stopper>,
}

// SAFETY: the status handle may be used from any thread.
unsafe impl Send for Control {}

fn control() -> MutexGuard<'static, Control> {
    CONTROL.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Control {
    fn report(&mut self, state: SERVICE_STATUS_CURRENT_STATE, exit_code: u32) {
        self.state = state;
        let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            dwWin32ExitCode: exit_code,
            dwWaitHint: if pending { WAIT_HINT } else { 0 },
            ..Default::default()
        };
        // SAFETY: the handle came from Windows and stays valid. If it fails,
        // Windows notices the end of the process instead.
        unsafe { SetServiceStatus(self.handle, &status) };
    }
}

pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Runs the service until it stops. Fails at once if Windows did not start
/// this program as a service, before `build` is used.
pub fn run(build: Build) -> io::Result<()> {
    if BUILD.set(build).is_err() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table ends in an empty entry and outlives the call.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// # Safety
/// Called by Windows. Whatever the user who starts the service passes along is
/// not looked at.
unsafe extern "system" fn service_main(_: u32, _: *mut PWSTR) {
    let name = wide(SERVICE_NAME);
    // SAFETY: the name ends in a zero and the handler never goes away.
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), ptr::null()) };
    if handle.is_null() {
        return;
    }
    control().handle = handle;
    control().report(SERVICE_START_PENDING, NO_ERROR);
    let code = match work() {
        Ok(()) => NO_ERROR,
        Err(e) => match (e.raw_os_error(), e.kind()) {
            (Some(code), _) => code as u32,
            (None, io::ErrorKind::PermissionDenied) => ERROR_ACCESS_DENIED,
            _ => ERROR_GEN_FAILURE,
        },
    };
    control().report(SERVICE_STOPPED, code);
}

fn work() -> io::Result<()> {
    let build = BUILD.get().ok_or(io::ErrorKind::NotFound)?;
    let program = std::env::current_exe()?;
    let folder = program.parent().ok_or(io::ErrorKind::NotFound)?;
    acl::check_folder(folder)?;
    let security = PipeSecurity {
        owner_sid: owner_sid()?,
    };
    let pipe = listen(PIPE_NAME, &security)?;
    let (engines, strict) = build(folder);
    {
        let mut control = control();
        control.stopper = Some(pipe.stopper());
        control.report(SERVICE_RUNNING, NO_ERROR);
    }
    serve(pipe, engines.as_ref(), strict.as_ref(), IDLE)
}

/// The account setup was run for.
fn owner_sid() -> io::Result<String> {
    let key = wide(&format!(
        r"SYSTEM\CurrentControlSet\Services\{SERVICE_NAME}"
    ));
    let value = wide(OWNER_VALUE);
    let mut buffer = [0u16; 200];
    let mut size = size_of_val(&buffer) as u32;
    // SAFETY: the texts end in a zero; the pointer and size describe `buffer`.
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if code != NO_ERROR {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let text = String::from_utf16_lossy(&buffer);
    let sid = text.split('\0').next().unwrap_or_default();
    if !is_account_sid(sid) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(sid.into())
}

/// # Safety
/// Called by Windows.
unsafe extern "system" fn handler(
    control_code: u32,
    _: u32,
    _: *mut c_void,
    _: *mut c_void,
) -> u32 {
    match control_code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            let mut control = control();
            // It may just have stopped by itself, which must stay the last word.
            if control.state == SERVICE_RUNNING {
                control.report(SERVICE_STOP_PENDING, NO_ERROR);
            }
            if let Some(stopper) = &control.stopper {
                stopper.stop();
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Foundation::ERROR_FAILED_SERVICE_CONTROLLER_CONNECT;

    use super::*;

    #[test]
    fn run_outside_service_manager_exits_with_error() {
        // Only connects to the service manager, which does not know us.
        let error = run(|_| panic!("built without being a service")).unwrap_err();
        let expected = ERROR_FAILED_SERVICE_CONTROLLER_CONNECT as i32;
        assert_eq!(error.raw_os_error(), Some(expected));
    }
}
