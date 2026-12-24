use std::path::Path;
use std::process::ExitCode;

use vex_service_lib::engines::ServiceEngines;
use vex_service_lib::session::{Engines, StrictMode};
use vex_service_lib::strict::WindowsFilters;
use vex_service_lib::{only_system_dlls, winsvc};

fn build(folder: &Path) -> (Box<dyn Engines>, Box<dyn StrictMode>) {
    let sing_box = folder.join("sing-box.exe");
    let dir = folder.into();
    (
        Box::new(ServiceEngines { dir }),
        Box::new(WindowsFilters { sing_box }),
    )
}

fn main() -> ExitCode {
    // Before anything that may load a DLL.
    match only_system_dlls().and_then(|()| winsvc::run(build)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("This program is started by Windows: {e}");
            ExitCode::FAILURE
        }
    }
}
