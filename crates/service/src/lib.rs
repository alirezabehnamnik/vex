//! It runs as SYSTEM and takes requests from a normal user, so it trusts none.

mod acl;
pub mod engines;
pub mod session;
pub mod setup;
pub mod strict;
pub mod winsvc;

use std::io;

use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};

/// Keeps Windows from looking for DLLs next to the program or anywhere else a
/// user might write. To be called first of all.
pub fn only_system_dlls() -> io::Result<()> {
    // SAFETY: only changes where this process looks from now on.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
