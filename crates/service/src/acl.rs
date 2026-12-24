//! Who can change the programs that run as SYSTEM.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;

use vex_core::vpn::pipe::sid_text;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, INHERIT_ONLY_ACE,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, READ_CONTROL,
};

/// SYSTEM, Administrators and Windows' own installer.
const TRUSTED: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

/// Read and execute, in both ways of writing them. Whatever else an entry
/// gives may be a way to write.
const HARMLESS: u32 = 0x0012_00A9 | 0x8000_0000 | 0x2000_0000;

const ALLOW: u8 = 0;
const DENY: u8 = 1;

#[derive(Clone, Copy, PartialEq)]
enum Part {
    /// The folder ours is in. What it passes on does not matter: ours is
    /// looked at itself.
    Parent,
    Ours,
}

/// Fails unless only administrators can change `folder`, anything in it, or
/// what it is.
pub fn check_folder(folder: &Path) -> io::Result<()> {
    let parent = folder.parent().ok_or_else(|| refused("no parent"))?;
    check_one(parent, Part::Parent)?;
    check_tree(folder)
}

fn check_tree(path: &Path) -> io::Result<()> {
    if check_one(path, Part::Ours)? {
        for entry in std::fs::read_dir(path)? {
            check_tree(&entry?.path())?;
        }
    }
    Ok(())
}

/// Whether it is a folder.
fn check_one(path: &Path, part: Part) -> io::Result<bool> {
    let file = open_itself(path, READ_CONTROL | FILE_READ_ATTRIBUTES)?;
    let data = file.metadata()?;
    if data.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(refused("a link"));
    }
    let mut descriptor = ptr::null_mut();
    // SAFETY: the handle is open and the result pointer is valid.
    let code = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let result = unsafe { check_descriptor(descriptor, part) };
    // SAFETY: Windows allocated it for us and it is freed once.
    unsafe { LocalFree(descriptor) };
    result.map(|()| data.is_dir())
}

/// Opens what is at `path`, never what a link there points at.
fn open_itself(path: &Path, access: u32) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(access)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

/// # Safety
/// `descriptor` must be a valid security descriptor.
unsafe fn check_descriptor(descriptor: PSECURITY_DESCRIPTOR, part: Part) -> io::Result<()> {
    let mut owner = ptr::null_mut();
    let mut list: *mut ACL = ptr::null_mut();
    let (mut present, mut ignored) = (0, 0);
    // SAFETY: the caller promises the descriptor, and the results are valid.
    // What they point at is part of the descriptor.
    unsafe {
        if GetSecurityDescriptorOwner(descriptor, &mut owner, &mut ignored) == 0
            || GetSecurityDescriptorDacl(descriptor, &mut present, &mut list, &mut ignored) == 0
        {
            return Err(io::Error::last_os_error());
        }
        // An owner may always change the permissions.
        if owner.is_null() || !is_trusted(owner)? {
            return Err(refused("the owner"));
        }
        // Without a list, everyone may do everything.
        if present == 0 || list.is_null() {
            return Err(refused("no permissions"));
        }
        for index in 0..u32::from((*list).AceCount) {
            let mut entry = ptr::null_mut();
            if GetAce(list, index, &mut entry) == 0 {
                return Err(io::Error::last_os_error());
            }
            let header = *entry.cast::<ACE_HEADER>();
            let passed_on_only = u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0;
            if header.AceType == DENY || (passed_on_only && part == Part::Parent) {
                continue;
            }
            if header.AceType != ALLOW {
                return Err(refused("an unknown permission"));
            }
            let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
            let sid: PSID = (&raw mut (*entry).SidStart).cast();
            if (*entry).Mask & !HARMLESS != 0 && !is_trusted(sid)? {
                return Err(refused("others can write"));
            }
        }
    }
    Ok(())
}

/// # Safety
/// `sid` must be a valid account id.
unsafe fn is_trusted(sid: PSID) -> io::Result<bool> {
    // SAFETY: the caller promises it.
    let text = unsafe { sid_text(sid) }?;
    Ok(TRUSTED.contains(&text.as_str()))
}

/// Whether a folder of ours with these permissions would pass.
#[cfg(test)]
pub(crate) fn is_safe(sddl: &str) -> bool {
    tests::safe(sddl, Part::Ours)
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use vex_core::vpn::pipe::Descriptor;

    use super::*;

    pub(super) fn safe(sddl: &str, part: Part) -> bool {
        let descriptor = Descriptor::parse(sddl).unwrap();
        unsafe { check_descriptor(descriptor.as_ptr(), part) }.is_ok()
    }

    #[test]
    fn only_administrators_may_write() {
        let good = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
        assert!(safe(good, Part::Ours));
        assert!(safe("O:SYD:(A;;FA;;;SY)", Part::Ours));
        assert!(safe("O:BAD:(A;;GRGX;;;WD)(D;;FA;;;WD)", Part::Ours));

        // Each right that is, or leads to, changing something.
        for right in [
            0x2,
            0x4,
            0x10,
            0x40,
            0x100,
            0x1_0000,
            0x4_0000,
            0x8_0000,
            0x100_0000,
            0x200_0000,
            0x1000_0000,
            0x4000_0000u32,
        ] {
            let sddl = format!("O:BAD:(A;;FA;;;BA)(A;;{right:#x};;;BU)");
            assert!(!safe(&sddl, Part::Ours), "{right:#x}");
            assert!(!safe(&sddl, Part::Parent), "{right:#x}");
        }
        for sddl in [
            // Everyone, signed-in users, and one user.
            "O:BAD:(A;;FA;;;WD)",
            "O:BAD:(A;;FA;;;AU)",
            "O:BAD:(A;;FA;;;S-1-5-21-1-2-3-1001)",
            // A user owns it.
            "O:S-1-5-21-1-2-3-1001D:(A;;FA;;;SY)",
            "O:BUD:(A;;FA;;;SY)",
            "D:(A;;FA;;;SY)",
            "O:BA",
            "O:BAD:NO_ACCESS_CONTROL",
            // Kinds of entry we do not read.
            "O:BAD:(XA;;FA;;;WD;(Member_of {SID(BA)}))",
            "O:BAD:(XA;;GR;;;WD;(Member_of {SID(BA)}))",
        ] {
            assert!(!safe(sddl, Part::Ours), "{sddl}");
            assert!(!safe(sddl, Part::Parent), "{sddl}");
        }

        // Program Files passes this on to what others create in it.
        let passed_on = "O:BAD:(A;;FA;;;SY)(A;OICIIO;GA;;;CO)";
        assert!(safe(passed_on, Part::Parent));
        assert!(!safe(passed_on, Part::Ours));
    }

    #[test]
    fn refuses_folder_users_can_write() {
        // The temp folder belongs to the user.
        let folder = std::env::temp_dir().join(format!("vex-acl-{}", Uuid::new_v4()));
        std::fs::create_dir(&folder).unwrap();
        let error = check_folder(&folder).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        std::fs::remove_dir(&folder).unwrap();
        assert!(check_folder(&folder).is_err());
    }

    #[test]
    fn a_folder_of_windows_is_fine_as_a_parent() {
        let programs = Path::new(r"C:\Program Files");
        assert!(check_one(programs, Part::Parent).unwrap());
    }

    #[test]
    fn links_are_refused() {
        // Windows keeps this one for old programs.
        let link = Path::new(r"C:\Documents and Settings");
        let error = check_one(link, Part::Parent).unwrap_err();
        assert_eq!(error.to_string(), "a link");
    }
}
