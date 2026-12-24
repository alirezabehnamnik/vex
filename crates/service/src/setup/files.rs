use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::FromRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use uuid::Uuid;
use vex_core::vpn::pipe::Descriptor;
use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW,
    MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW,
};
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

/// The engines Vex ships, with the SHA-256 of each file. Change them together
/// with `fetch-engines.ps1`.
pub(super) const ENGINES: [(&str, &str); 7] = [
    (
        "sing-box.exe",
        "60b7336156e510111d69ebe58a82d3cef4f96450ee1c4aa65927bd2c4bf4f663",
    ),
    (
        "libcronet.dll",
        "605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2",
    ),
    (
        "xray.exe",
        "ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb",
    ),
    (
        "LICENSE-sing-box.txt",
        "bb3805862b583aee73ad6f7805ec634747a37257a637a3069857843f05ea589c",
    ),
    (
        "LICENSE-xray.txt",
        "1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5",
    ),
    (
        r"rules\geoip-ir.srs",
        "af643c7985f21f13fb2e2ea3876e915af3564fcad5ddd62688f1b55b50fb11b8",
    ),
    (
        r"rules\geosite-category-ir.srs",
        "1466772407db3baad2ad3ecfcb9d020ff428c91cc4a57f27d1c207c4594dfb19",
    ),
];

/// Far above any engine.
const MAX_FILE: u64 = 256 * 1024 * 1024;
pub(super) const POLL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileProblem {
    pub file: &'static str,
    pub what: &'static str,
}

impl fmt::Display for FileProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.file, self.what)
    }
}

/// `file` of a problem has to be one of our own names, never a path that
/// somebody gave us.
fn known(name: &str) -> &'static str {
    let names = ENGINES.iter().map(|(name, _)| *name);
    let mut names = names.chain([super::SERVICE_FILE]);
    names.find(|known| *known == name).unwrap_or("a file")
}

fn problem(name: &str, what: &'static str) -> FileProblem {
    FileProblem {
        file: known(name),
        what,
    }
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

/// Whether the path is complete and on a fixed drive of this PC. Looking at any
/// other could sign the administrator in to somebody's server.
pub(super) fn is_local(path: &Path) -> bool {
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return false;
    };
    let Prefix::Disk(letter) = prefix.kind() else {
        return false;
    };
    if parts.next() != Some(Component::RootDir)
        || !parts.all(|part| matches!(part, Component::Normal(_)))
    {
        return false;
    }
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: the text ends in a zero.
    unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_FIXED }
}

/// Opens what is there, never what a link points at, and keeps it from being
/// renamed or deleted until dropped. `share` says what else others may do.
fn hold(path: &Path, share: u32) -> io::Result<File> {
    let file = OpenOptions::new()
        // Windows only minds `share` for someone who can read or write.
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
        .share_mode(share)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other("a link"));
    }
    Ok(file)
}

/// Holds every folder down to `folder`, so that none can become a link.
pub(super) fn hold_all(folder: &Path) -> io::Result<Vec<File>> {
    let mut above: Vec<_> = folder.ancestors().skip(1).collect();
    above.reverse();
    let mut held = Vec::new();
    for path in above {
        held.push(hold(path, FILE_SHARE_READ | FILE_SHARE_WRITE)?);
    }
    // Only an empty folder can be turned into a link. Those above are not.
    held.push(hold(folder, FILE_SHARE_READ)?);
    Ok(held)
}

/// Reads each file once and gives the bytes that had the right hash.
pub(super) fn read_checked<'a>(
    folder: &Path,
    wanted: &[(&'a str, &str)],
) -> Result<Vec<(&'a str, Vec<u8>)>, FileProblem> {
    let mut contents = Vec::new();
    for (name, hash) in wanted {
        let path = folder.join(name);
        let parent = path.parent().unwrap_or(folder);
        let _held = hold_all(parent).map_err(|_| problem(name, "its folder cannot be used"))?;
        let file = hold(&path, FILE_SHARE_READ).map_err(|_| problem(name, "cannot be read"))?;
        let mut bytes = Vec::new();
        file.take(MAX_FILE)
            .read_to_end(&mut bytes)
            .map_err(|_| problem(name, "cannot be read"))?;
        let found = Sha256::digest(&bytes);
        let found: String = found.iter().map(|byte| format!("{byte:02x}")).collect();
        if found != *hash {
            return Err(problem(name, "not the file this version of Vex came with"));
        }
        contents.push((*name, bytes));
    }
    Ok(contents)
}

pub(super) fn refuse_links(target: &Path, names: &[&str]) -> Result<(), FileProblem> {
    let is_link = |path: &Path| {
        path.symlink_metadata()
            .is_ok_and(|data| data.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    };
    for name in names {
        let path = target.join(name);
        if path
            .ancestors()
            .take_while(|path| path.starts_with(target))
            .any(is_link)
        {
            return Err(problem(name, "a link"));
        }
    }
    Ok(())
}

/// Where the new files wait and the old ones go. Next to the target, which
/// only administrators can write too, and never used before.
pub(super) struct Folders {
    pub new: PathBuf,
    pub old: PathBuf,
}

impl Folders {
    pub fn beside(target: &Path) -> Self {
        let id = Uuid::new_v4();
        let beside = |what: &str| {
            let mut name = target.file_name().unwrap_or_default().to_os_string();
            name.push(format!(".{what}-{id}"));
            target.with_file_name(name)
        };
        Self {
            new: beside("new"),
            old: beside("old"),
        }
    }
}

/// Deletes what `Folders::beside` named, now or on an earlier run. Only when
/// nothing in there can be needed any more: it may be the only old version.
pub(super) fn remove_leftovers(target: &Path, later: &dyn Fn(&Path) -> io::Result<()>) {
    let name = target.file_name().unwrap_or_default().to_string_lossy();
    let is_ours = |found: &str| {
        let rest = found.strip_prefix(&*name);
        let id = rest.and_then(|r| r.strip_prefix(".new-").or(r.strip_prefix(".old-")));
        // Written exactly as we write it.
        id.is_some_and(|id| Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id))
    };
    let entries = target.parent().and_then(|parent| parent.read_dir().ok());
    for entry in entries.into_iter().flatten().flatten() {
        if entry.file_name().to_str().is_some_and(is_ours) {
            // Setup has done its work. What stays is tried again next time.
            let _ = remove(&entry.path(), later);
        }
    }
}

pub(super) fn write_new(
    folder: &Path,
    sddl: &str,
    contents: &[(&str, Vec<u8>)],
) -> Result<(), FileProblem> {
    let cannot = |_| FileProblem {
        file: "the Vex Service folder",
        what: "cannot be made",
    };
    create_folder(folder, sddl).map_err(cannot)?;
    // Only the owner: the permissions come from the folder.
    let owner = sddl.split("D:").next().unwrap_or_default();
    for (name, bytes) in contents {
        let path = folder.join(name);
        if let Some(parent) = path.parent()
            && !parent.exists()
        {
            create_folder(parent, owner).map_err(cannot)?;
        }
        write_file(&path, owner, bytes).map_err(|_| problem(name, "cannot be written"))?;
    }
    Ok(())
}

fn create_folder(path: &Path, sddl: &str) -> io::Result<()> {
    let descriptor = Descriptor::parse(sddl)?;
    // SAFETY: the path ends in a zero and the descriptor is alive.
    if unsafe { CreateDirectoryW(wide(path).as_ptr(), &descriptor.attributes()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_file(path: &Path, sddl: &str, bytes: &[u8]) -> io::Result<()> {
    let descriptor = Descriptor::parse(sddl)?;
    // SAFETY: the path ends in a zero and the descriptor is alive.
    let handle = unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            GENERIC_WRITE,
            0,
            &descriptor.attributes(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened, and owned by nobody else.
    let mut file = unsafe { File::from_raw_handle(handle) };
    file.write_all(bytes)?;
    file.sync_all()
}

/// Renames a folder, waiting up to `limit` until nothing in it is in use.
pub(super) fn rename_within(limit: Duration, from: &Path, to: &Path) -> io::Result<()> {
    let until = Instant::now() + limit;
    loop {
        match std::fs::rename(from, to) {
            Err(_) if Instant::now() < until => thread::sleep(POLL),
            result => return result,
        }
    }
}

/// Deletes a folder without following links in it. What is in use is given to
/// `later`, and then the answer is false.
pub(super) fn remove(path: &Path, later: &dyn Fn(&Path) -> io::Result<()>) -> io::Result<bool> {
    let mut all = true;
    // Asked this way, a link to a folder is not a folder.
    if path.symlink_metadata()?.is_dir() {
        for entry in std::fs::read_dir(path)? {
            all &= remove(&entry?.path(), later)?;
        }
    }
    // A link to a folder is deleted like a folder, and leaves the other alone.
    let deleted = std::fs::remove_file(path).or_else(|_| std::fs::remove_dir(path));
    if deleted.is_err() {
        later(path)?;
        all = false;
    }
    Ok(all)
}

pub(super) fn delete_at_restart(path: &Path) -> io::Result<()> {
    // SAFETY: the path ends in a zero; no new name means delete.
    let ok = unsafe {
        MoveFileExW(
            wide(path).as_ptr(),
            ptr::null(),
            MOVEFILE_DELAY_UNTIL_REBOOT,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
