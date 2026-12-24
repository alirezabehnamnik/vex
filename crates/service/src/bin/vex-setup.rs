//! Installs, updates and removes the service. The app runs it elevated and reads the exit code.

use std::process::ExitCode;

use vex_service_lib::only_system_dlls;
use vex_service_lib::setup::firewall::NetshFirewall;
use vex_service_lib::setup::scm::{WindowsAccounts, WindowsServices, is_elevated, target};
use vex_service_lib::setup::{Action, SetupError, install, uninstall};

fn run() -> Result<(), SetupError> {
    // Before anything that may load a DLL.
    only_system_dlls().map_err(SetupError::Service)?;
    let args: Option<Vec<_>> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().ok())
        .collect();
    let action = Action::parse(&args.unwrap_or_default())?;
    if !is_elevated().map_err(SetupError::Service)? {
        return Err(SetupError::Arguments("run this as administrator"));
    }
    let target = target().map_err(SetupError::Service)?;
    match action {
        Action::Install { owner, engines } => install(
            &target,
            &engines,
            &owner,
            &WindowsServices,
            &WindowsAccounts,
            &NetshFirewall,
        ),
        Action::Uninstall => uninstall(&target, &WindowsServices, &NetshFirewall),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(e.exit_code())
        }
    }
}
