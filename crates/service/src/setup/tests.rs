use std::cell::{Cell, RefCell};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::process::Command;
use std::ptr;
use std::rc::Rc;
use std::thread;

use sha2::{Digest, Sha256};
use uuid::Uuid;
use vex_core::vpn::pipe::current_user;
use windows_sys::Win32::Foundation::{ERROR_SERVICE_MARKED_FOR_DELETE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

use super::*;

const SHORT: Duration = Duration::from_millis(300);
const OLD: &[u8] = b"the old service";
const NEW: &[u8] = b"the new service";

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("vex-setup-{}", Uuid::new_v4()));
        fs::create_dir_all(path.join(r"engines\rules")).unwrap();
        fs::write(path.join(r"engines\one.exe"), b"engine one").unwrap();
        fs::write(path.join(r"engines\rules\two.srs"), b"rules two").unwrap();
        Self(path)
    }

    fn engines(&self) -> PathBuf {
        self.0.join("engines")
    }

    fn target(&self) -> PathBuf {
        self.0.join("Vex Service")
    }

    fn names(&self) -> Vec<String> {
        let entries = fs::read_dir(&self.0).unwrap();
        let name = |e: io::Result<fs::DirEntry>| e.unwrap().file_name().into_string().unwrap();
        let mut names: Vec<_> = entries.map(name).collect();
        names.sort();
        names
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.target().join(name)).unwrap()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hash(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn me() -> Sid {
    Sid::parse(&current_user().unwrap()).unwrap()
}

fn other() -> Sid {
    Sid::parse("S-1-5-21-1-2-3-1001").unwrap()
}

#[derive(Default)]
struct FakeServices {
    registered: RefCell<Option<(PathBuf, String)>>,
    running: Cell<bool>,
    disabled: Cell<bool>,
    /// Deleted, but there until this was asked for so many more times.
    marked: Cell<Option<u32>>,
    calls: RefCell<Vec<&'static str>>,
    no_start: Cell<bool>,
    no_install: Cell<bool>,
    no_stop: Cell<bool>,
    no_delete: Cell<bool>,
    on_stop: RefCell<Option<Box<dyn FnOnce()>>>,
    on_start: RefCell<Option<Box<dyn FnOnce()>>>,
}

impl ServiceManager for FakeServices {
    fn state(&self) -> SvcState {
        match (&*self.registered.borrow(), self.running.get()) {
            (None, _) => SvcState::Missing,
            (_, true) => SvcState::Running,
            (_, false) => SvcState::Stopped,
        }
    }

    fn install(&self, exe: &Path, owner: &Sid) -> io::Result<()> {
        self.calls.borrow_mut().push("install");
        assert!(exe.is_file());
        if self.no_install.get() {
            return Err(io::Error::other("no"));
        }
        *self.registered.borrow_mut() = Some((exe.into(), owner.as_str().into()));
        self.disabled.set(false);
        Ok(())
    }

    fn start(&self) -> io::Result<()> {
        self.calls.borrow_mut().push("start");
        if let Some(action) = self.on_start.take() {
            action();
        }
        if self.no_start.get() || self.disabled.get() {
            return Err(io::Error::other("no"));
        }
        self.running.set(true);
        Ok(())
    }

    fn set_enabled(&self, on: bool) -> io::Result<()> {
        assert!(self.registered.borrow().is_some());
        if let Some(left) = self.marked.get() {
            self.marked.set(left.checked_sub(1));
            if left == 0 {
                *self.registered.borrow_mut() = None;
            }
            let code = ERROR_SERVICE_MARKED_FOR_DELETE as i32;
            return Err(io::Error::from_raw_os_error(code));
        }
        self.calls
            .borrow_mut()
            .push(if on { "enable" } else { "disable" });
        self.disabled.set(!on);
        Ok(())
    }

    fn stop_and_wait(&self, _: Duration) -> io::Result<()> {
        self.calls.borrow_mut().push("stop");
        if self.no_stop.get() {
            return Err(io::Error::other("no"));
        }
        self.running.set(false);
        if let Some(action) = self.on_stop.take() {
            action();
        }
        Ok(())
    }

    fn delete(&self) -> io::Result<()> {
        self.calls.borrow_mut().push("delete");
        assert!(!self.running.get());
        if self.no_delete.get() {
            return Err(io::Error::other("no"));
        }
        *self.registered.borrow_mut() = None;
        Ok(())
    }
}

struct FakeAccounts(bool);

/// Notes what it is asked for, and whether the helper is in place then.
#[derive(Default)]
struct FakeFirewall {
    calls: RefCell<Vec<String>>,
    target: PathBuf,
    no_allow: Cell<bool>,
    no_remove: Cell<bool>,
}

impl FakeFirewall {
    fn new(temp: &Temp) -> Self {
        Self {
            target: temp.target(),
            ..Self::default()
        }
    }

    fn note(&self, what: &str, refuse: &Cell<bool>) -> io::Result<()> {
        let there = if self.target.exists() {
            "with"
        } else {
            "without"
        };
        self.calls
            .borrow_mut()
            .push(format!("{what} {there} helper"));
        if refuse.get() {
            return Err(io::Error::other("no"));
        }
        Ok(())
    }

    fn take(&self) -> Vec<String> {
        self.calls.take()
    }
}

impl Firewall for FakeFirewall {
    fn allow(&self, exe: &Path) -> io::Result<()> {
        assert_eq!(exe, self.target.join("sing-box.exe"));
        self.note("allow", &self.no_allow)
    }

    fn remove(&self) -> io::Result<()> {
        self.note("remove", &self.no_remove)
    }
}

impl Accounts for FakeAccounts {
    fn is_real_user(&self, _: &Sid) -> bool {
        self.0
    }
}

fn never(_: &Path) -> io::Result<()> {
    panic!("nothing should wait for a restart");
}

fn with(temp: &Temp, service: &[u8], s: &FakeServices, owner: &Sid) -> Result<(), SetupError> {
    with_later(temp, service, s, owner, &never)
}

fn with_later(
    temp: &Temp,
    service: &[u8],
    s: &FakeServices,
    owner: &Sid,
    later: &dyn Fn(&Path) -> io::Result<()>,
) -> Result<(), SetupError> {
    with_firewall(temp, service, s, owner, later, &FakeFirewall::new(temp))
}

fn with_firewall(
    temp: &Temp,
    service: &[u8],
    s: &FakeServices,
    owner: &Sid,
    later: &dyn Fn(&Path) -> io::Result<()>,
    f: &FakeFirewall,
) -> Result<(), SetupError> {
    let sddl = test_sddl();
    let (one, two) = (hash(b"engine one"), hash(b"rules two"));
    let package = Package {
        service,
        engines: &[("one.exe", &one), (r"rules\two.srs", &two)],
        folder_sddl: &sddl,
        file_limit: SHORT,
        later,
    };
    let accounts = FakeAccounts(true);
    install_with(
        &package,
        &temp.target(),
        &temp.engines(),
        owner,
        s,
        &accounts,
        f,
    )
}

/// The real one, but owned and changed by us, so that tests can clean up.
fn test_sddl() -> String {
    let me = current_user().unwrap();
    format!("O:{me}D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})(A;OICI;0x1200a9;;;BU)")
}

fn permissions(path: &Path) -> String {
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut descriptor = ptr::null_mut();
    let mut text = ptr::null_mut();
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    // SAFETY: the name ends in a zero, the results are valid and freed once.
    unsafe {
        let code = GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            what,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        );
        assert_eq!(code, 0);
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            what,
            &mut text,
            ptr::null_mut(),
        );
        assert_ne!(ok, 0);
        let length = (0..).take_while(|&i| *text.add(i) != 0).count();
        let copy = String::from_utf16(std::slice::from_raw_parts(text, length)).unwrap();
        LocalFree(text.cast());
        LocalFree(descriptor);
        copy
    }
}

/// A link from one folder to another that needs no special rights.
fn junction(link: &Path, to: &Path) {
    let output = Command::new(r"C:\Windows\System32\cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .args([link, to])
        .output()
        .unwrap();
    assert!(output.status.success());
}

/// Open the way Windows keeps a running program open.
fn in_use(path: &Path) -> fs::File {
    fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(path)
        .unwrap()
}

/// Looks at a file for a moment, as a virus scanner does.
fn scan(path: &Path) {
    let file = in_use(path);
    thread::spawn(move || {
        thread::sleep(SHORT / 3);
        drop(file);
    });
}

/// The folder next to the target that has this in its name.
fn aside(folder: &Path, what: &str) -> PathBuf {
    let paths = fs::read_dir(folder).unwrap().map(|e| e.unwrap().path());
    let mut found = paths.filter(|path| path.to_string_lossy().contains(what));
    found.next().unwrap()
}

#[test]
fn a_first_install_writes_all_and_starts() {
    let temp = Temp::new();
    let s = FakeServices::default();
    with(&temp, NEW, &s, &me()).unwrap();
    assert_eq!(temp.read(SERVICE_FILE), NEW);
    assert_eq!(temp.read("one.exe"), b"engine one");
    assert_eq!(temp.read(r"rules\two.srs"), b"rules two");
    assert_eq!(temp.names(), ["Vex Service", "engines"]);
    assert_eq!(*s.calls.borrow(), ["install", "start"]);
    let registered = (temp.target().join(SERVICE_FILE), me().0);
    assert_eq!(*s.registered.borrow(), Some(registered));
}

#[test]
fn wrong_hash_writes_nothing() {
    for name in ["one.exe", r"rules\two.srs"] {
        let temp = Temp::new();
        fs::write(temp.engines().join(name), b"private text").unwrap();
        let s = FakeServices::default();
        let error = with(&temp, NEW, &s, &me()).unwrap_err();
        assert_eq!(error.exit_code(), 3);
        assert!(!error.to_string().contains("private"));
        assert_eq!(temp.names(), ["engines"]);
        assert!(s.calls.borrow().is_empty());

        fs::remove_file(temp.engines().join(name)).unwrap();
        assert_eq!(with(&temp, NEW, &s, &me()).unwrap_err().exit_code(), 3);
        assert_eq!(temp.names(), ["engines"]);
    }
}

#[test]
fn written_bytes_are_the_checked_bytes() {
    let temp = Temp::new();
    let s = FakeServices::default();
    with(&temp, OLD, &s, &me()).unwrap();
    let engine = temp.engines().join("one.exe");
    let staged = temp.0.clone();
    *s.on_stop.borrow_mut() = Some(Box::new(move || {
        fs::write(&engine, b"swapped").unwrap();
        // The new files are already staged.
        assert_eq!(fs::read_dir(&staged).unwrap().count(), 3);
    }));
    with(&temp, NEW, &s, &me()).unwrap();
    assert_eq!(
        fs::read(temp.engines().join("one.exe")).unwrap(),
        b"swapped"
    );
    assert_eq!(temp.read("one.exe"), b"engine one");
}

#[test]
fn source_cannot_be_swapped_while_it_is_read() {
    let temp = Temp::new();
    let file = temp.engines().join("one.exe");
    let held = files::hold_all(&temp.engines()).unwrap();
    assert!(fs::rename(temp.engines(), temp.0.join("moved")).is_err());
    assert!(fs::rename(&temp.0, temp.0.with_extension("moved")).is_err());
    drop(held);
    fs::rename(temp.engines(), temp.0.join("moved")).unwrap();
    fs::rename(temp.0.join("moved"), temp.engines()).unwrap();

    // Behind a link, wherever it is on the way.
    let real = hash(b"engine one");
    let link = temp.0.join("link");
    junction(&link, &temp.0);
    for folder in [link.join("engines"), link.clone()] {
        let result = files::read_checked(&folder, &[("one.exe", &real)]);
        assert!(result.is_err());
    }
    assert!(files::read_checked(&temp.engines(), &[("one.exe", &real)]).is_ok());
    assert!(file.is_file());
    fs::remove_dir(&link).unwrap();
}

#[test]
fn group_or_everyone_sid_is_refused() {
    for sid in [
        "S-1-1-0",
        "S-1-5-11",
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-21-1-2-3-513",
        "S-1-5-21-1-2-3-1001)(A;;FA;;;WD",
        "",
    ] {
        let args = ["install", "--user", sid, "--engines", r"C:\made-up"];
        let error = Action::parse(&args.map(String::from)).unwrap_err();
        assert_eq!(error.exit_code(), 2, "{sid}");
    }
    // Looks like a user, but Windows says it is not one.
    let temp = Temp::new();
    let s = FakeServices::default();
    let sddl = test_sddl();
    let package = Package {
        service: NEW,
        engines: &[],
        folder_sddl: &sddl,
        file_limit: SHORT,
        later: &never,
    };
    let (target, engines) = (temp.target(), temp.engines());
    let accounts = FakeAccounts(false);
    let error = install_with(
        &package,
        &target,
        &engines,
        &other(),
        &s,
        &accounts,
        &FakeFirewall::new(&temp),
    )
    .unwrap_err();
    assert_eq!(error.exit_code(), 2);
    assert_eq!(temp.names(), ["engines"]);
    assert!(s.calls.borrow().is_empty());
}

#[test]
fn network_or_relative_engine_path_is_refused() {
    let temp = Temp::new();
    for path in [
        r"\\server.invalid\share\engines",
        r"\\?\UNC\server.invalid\share",
        r"\\?\C:\engines",
        r"\\.\C:\engines",
        "//server.invalid/share",
        "engines",
        r".\engines",
        r"\engines",
        r"C:engines",
        r"C:\made-up\..\engines",
        "",
    ] {
        assert!(!files::is_local(Path::new(path)), "{path}");
        let s = FakeServices::default();
        let sddl = test_sddl();
        let package = Package {
            service: NEW,
            engines: &[],
            folder_sddl: &sddl,
            file_limit: SHORT,
            later: &never,
        };
        let accounts = FakeAccounts(true);
        let (target, path) = (temp.target(), Path::new(path));
        let error = install_with(
            &package,
            &target,
            path,
            &me(),
            &s,
            &accounts,
            &FakeFirewall::new(&temp),
        )
        .unwrap_err();
        assert_eq!(error.exit_code(), 2);
        assert_eq!(temp.names(), ["engines"]);
    }
    assert!(files::is_local(&temp.engines()));
    // A complete path, but not on a fixed drive.
    let mut roots = (b'D'..=b'Z').rev().map(|c| format!(r"{}:\", c as char));
    let unused = roots.find(|root| !Path::new(root).exists()).unwrap();
    assert!(!files::is_local(&Path::new(&unused).join("engines")));
}

#[test]
fn link_in_target_is_refused() {
    let temp = Temp::new();
    let elsewhere = temp.0.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    fs::write(elsewhere.join("keep.txt"), b"keep").unwrap();
    let s = FakeServices::default();

    // The folder itself.
    junction(&temp.target(), &elsewhere);
    let error = with(&temp, NEW, &s, &me()).unwrap_err();
    assert_eq!(error.exit_code(), 3);
    fs::remove_dir(temp.target()).unwrap();

    fs::create_dir(temp.target()).unwrap();
    junction(&temp.target().join("rules"), &elsewhere);
    let error = with(&temp, NEW, &s, &me()).unwrap_err();
    assert_eq!(error.exit_code(), 3);

    assert!(s.calls.borrow().is_empty());
    assert_eq!(temp.names(), ["Vex Service", "elsewhere", "engines"]);
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 1);
}

#[test]
fn target_acl_is_protected() {
    let temp = Temp::new();
    with(&temp, NEW, &FakeServices::default(), &me()).unwrap();
    let me = current_user().unwrap();
    let folder = permissions(&temp.target());
    // Nothing comes from the folder above, which the user can write.
    let expected = format!(
        "O:{me}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})(A;OICI;0x1200a9;;;BU)"
    );
    assert_eq!(folder, expected);
    // What is in it takes over exactly that.
    for (name, flags) in [
        (SERVICE_FILE, "ID"),
        ("one.exe", "ID"),
        ("rules", "OICIID"),
        (r"rules\two.srs", "ID"),
    ] {
        let expected = format!(
            "O:{me}D:(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)(A;{flags};FA;;;{me})(A;{flags};0x1200a9;;;BU)"
        );
        assert_eq!(permissions(&temp.target().join(name)), expected, "{name}");
    }

    // The real one gives nothing to anyone but SYSTEM and administrators.
    assert!(FOLDER_SDDL.starts_with("O:BAD:P"));
    assert!(crate::acl::is_safe(FOLDER_SDDL));
    assert!(!crate::acl::is_safe(&test_sddl()));
}

#[test]
fn failed_update_puts_old_files_back() {
    let temp = Temp::new();
    let s = FakeServices::default();
    with(&temp, OLD, &s, &me()).unwrap();
    fs::write(temp.target().join("extra.txt"), b"was here").unwrap();

    s.no_start.set(true);
    let error = with(&temp, NEW, &s, &me()).unwrap_err();
    assert_eq!(error.exit_code(), 5);
    assert_eq!(temp.read(SERVICE_FILE), OLD);
    assert_eq!(temp.read("extra.txt"), b"was here");
    assert_eq!(temp.names(), ["Vex Service", "engines"]);
    // Still registered, and with the file that is there.
    let registered = (temp.target().join(SERVICE_FILE), me().0);
    assert_eq!(*s.registered.borrow(), Some(registered));

    // The first install leaves nothing behind.
    let temp = Temp::new();
    for (no_start, no_install) in [(true, false), (false, true)] {
        let s = FakeServices::default();
        s.no_start.set(no_start);
        s.no_install.set(no_install);
        let error = with(&temp, NEW, &s, &me()).unwrap_err();
        assert_eq!(error.exit_code(), 4);
        assert_eq!(s.state(), SvcState::Missing);
        assert_eq!(temp.names(), ["engines"]);
    }
}

#[test]
fn update_waits_for_engines_to_exit() {
    let temp = Temp::new();
    let s = FakeServices::default();
    with(&temp, OLD, &s, &me()).unwrap();
    let engine = in_use(&temp.target().join("one.exe"));
    *s.on_stop.borrow_mut() = Some(Box::new(move || {
        // It takes a moment to go away.
        thread::spawn(move || {
            thread::sleep(SHORT / 3);
            drop(engine);
        });
    }));
    with(&temp, NEW, &s, &me()).unwrap();
    assert_eq!(temp.read(SERVICE_FILE), NEW);
    assert_eq!(
        s.calls.borrow()[2..],
        ["disable", "stop", "install", "start"]
    );
    assert_eq!(temp.names(), ["Vex Service", "engines"]);
}

#[test]
fn install_waits_for_a_scan_of_the_new_files() {
    for updating in [false, true] {
        let temp = Temp::new();
        let s = FakeServices::default();
        with(&temp, OLD, &s, &me()).unwrap();
        if !updating {
            fs::remove_dir_all(temp.target()).unwrap();
        }
        let folder = temp.0.clone();
        *s.on_stop.borrow_mut() = Some(Box::new(move || {
            scan(&aside(&folder, ".new-").join("one.exe"));
        }));
        with(&temp, NEW, &s, &me()).unwrap();
        assert_eq!(temp.read(SERVICE_FILE), NEW);
        assert_eq!(temp.names(), ["Vex Service", "engines"]);
    }
}

#[test]
fn rollback_waits_for_a_scan_of_the_old_files() {
    let temp = Temp::new();
    let s = FakeServices::default();
    with(&temp, OLD, &s, &me()).unwrap();
    s.no_start.set(true);
    let (folder, target) = (temp.0.clone(), temp.target());
    *s.on_start.borrow_mut() = Some(Box::new(move || {
        let file = in_use(&aside(&folder, ".old-").join("one.exe"));
        thread::spawn(move || {
            // Until the old files are about to come back, and a moment more.
            while target.exists() {
                thread::sleep(Duration::from_millis(1));
            }
            thread::sleep(SHORT / 3);
            drop(file);
        });
    }));
    let error = with(&temp, NEW, &s, &me()).unwrap_err();
    assert_eq!(error.exit_code(), 5);
    assert_eq!(temp.read(SERVICE_FILE), OLD);
    assert_eq!(temp.names(), ["Vex Service", "engines"]);
}

#[test]
fn second_install_changes_owner() {
    let temp = Temp::new();
    let s = FakeServices::default();
    with(&temp, OLD, &s, &me()).unwrap();
    with(&temp, NEW, &s, &other()).unwrap();
    let registered = (temp.target().join(SERVICE_FILE), other().0);
    assert_eq!(*s.registered.borrow(), Some(registered));
}

#[test]
fn uninstall_twice_is_fine() {
    let temp = Temp::new();
    let s = FakeServices::default();
    with(&temp, NEW, &s, &me()).unwrap();
    uninstall_with(SHORT, &never, &temp.target(), &s, &FakeFirewall::new(&temp)).unwrap();
    assert_eq!(s.calls.borrow()[2..], ["disable", "stop", "delete"]);
    assert_eq!(temp.names(), ["engines"]);
    uninstall_with(SHORT, &never, &temp.target(), &s, &FakeFirewall::new(&temp)).unwrap();
    assert_eq!(s.calls.borrow().len(), 5);

    // Files without a service, as a broken setup may leave them.
    fs::create_dir(temp.target()).unwrap();
    uninstall_with(SHORT, &never, &temp.target(), &s, &FakeFirewall::new(&temp)).unwrap();
    assert_eq!(temp.names(), ["engines"]);
}

#[test]
fn update_leaves_files_in_use_alone() {
    let temp = Temp::new();
    let s = FakeServices::default();
    with(&temp, OLD, &s, &me()).unwrap();
    let _locked = in_use(&temp.target().join("one.exe"));
    let error = with(&temp, NEW, &s, &me()).unwrap_err();
    assert_eq!(error.exit_code(), 8);
    assert_eq!(temp.read(SERVICE_FILE), OLD);
    assert_eq!(temp.names(), ["Vex Service", "engines"]);
    assert_eq!(s.calls.borrow()[2..], ["disable", "stop", "enable"]);
}

#[test]
fn service_that_does_not_go_away_can_still_be_started() {
    let temp = Temp::new();
    let s = FakeServices::default();
    with(&temp, OLD, &s, &me()).unwrap();
    s.no_stop.set(true);
    assert_eq!(with(&temp, NEW, &s, &me()).unwrap_err().exit_code(), 4);
    assert_eq!(s.calls.borrow()[2..], ["disable", "stop", "enable"]);
    let error =
        uninstall_with(SHORT, &never, &temp.target(), &s, &FakeFirewall::new(&temp)).unwrap_err();
    assert_eq!(error.exit_code(), 4);
    assert_eq!(s.calls.borrow()[5..], ["disable", "stop", "enable"]);

    s.no_stop.set(false);
    s.no_delete.set(true);
    let error =
        uninstall_with(SHORT, &never, &temp.target(), &s, &FakeFirewall::new(&temp)).unwrap_err();
    assert_eq!(error.exit_code(), 4);
    assert_eq!(
        s.calls.borrow()[8..],
        ["disable", "stop", "delete", "enable"]
    );
    assert_eq!(temp.read(SERVICE_FILE), OLD);
}

#[test]
fn install_waits_for_a_deleted_service_to_go() {
    let temp = Temp::new();
    let s = FakeServices::default();
    with(&temp, OLD, &s, &me()).unwrap();
    s.running.set(false);
    // Longer than setup waits: nothing is touched.
    s.marked.set(Some(u32::MAX));
    let error = with(&temp, NEW, &s, &me()).unwrap_err();
    assert_eq!(error.exit_code(), 6);
    assert_eq!(temp.read(SERVICE_FILE), OLD);
    assert_eq!(temp.names(), ["Vex Service", "engines"]);
    assert_eq!(s.calls.borrow().len(), 2);

    s.marked.set(Some(1));
    with(&temp, NEW, &s, &me()).unwrap();
    assert_eq!(temp.read(SERVICE_FILE), NEW);
    assert_eq!(s.calls.borrow()[2..], ["install", "start"]);
}

#[test]
fn failed_rollback_has_its_own_code() {
    for what in ["Vex Service", ".old-"] {
        let temp = Temp::new();
        let s = FakeServices::default();
        with(&temp, OLD, &s, &me()).unwrap();
        s.no_start.set(true);
        let locked = Rc::new(RefCell::new(None));
        let (folder, file) = (temp.0.clone(), locked.clone());
        *s.on_start.borrow_mut() = Some(Box::new(move || {
            let path = match what {
                ".old-" => aside(&folder, what),
                name => folder.join(name),
            };
            *file.borrow_mut() = Some(in_use(&path.join("one.exe")));
        }));
        let error = with(&temp, NEW, &s, &me()).unwrap_err();
        assert_eq!(error.exit_code(), 7, "{what}");

        // As the code says, the next install puts it right.
        locked.take();
        s.no_start.set(false);
        with(&temp, NEW, &s, &me()).unwrap();
        assert_eq!(temp.read(SERVICE_FILE), NEW);
        assert_eq!(temp.names(), ["Vex Service", "engines"]);
    }
}

#[test]
fn leftovers_go_after_success_only() {
    let temp = Temp::new();
    let s = FakeServices::default();
    let id = Uuid::new_v4();
    let ours = [
        format!("Vex Service.new-{id}"),
        format!("Vex Service.old-{id}"),
    ];
    let others = [
        format!("Vex Service.bak-{id}"),
        "Vex Service.old-1".into(),
        format!("Vex Service.old-{id}x"),
        format!("Vex Service.old-{}", id.simple()),
        format!("Vex.old-{id}"),
    ];
    let plant = || {
        for name in ours.iter().chain(&others) {
            fs::create_dir_all(temp.0.join(name)).unwrap();
            fs::write(temp.0.join(name).join("file.txt"), b"left").unwrap();
        }
    };
    let there = |names: &[String]| names.iter().filter(|n| temp.0.join(n).exists()).count();

    plant();
    s.no_start.set(true);
    with(&temp, NEW, &s, &me()).unwrap_err();
    assert_eq!((there(&ours), there(&others)), (2, 5));

    s.no_start.set(false);
    with(&temp, NEW, &s, &me()).unwrap();
    assert_eq!((there(&ours), there(&others)), (0, 5));

    // Also if there is nothing else to remove.
    for _ in 0..2 {
        plant();
        uninstall_with(SHORT, &never, &temp.target(), &s, &FakeFirewall::new(&temp)).unwrap();
        assert_eq!((there(&ours), there(&others)), (0, 5));
    }
}

#[test]
fn uninstall_leaves_files_in_use_alone() {
    let temp = Temp::new();
    let s = FakeServices::default();
    with(&temp, OLD, &s, &me()).unwrap();
    let locked = in_use(&temp.target().join("one.exe"));

    // Nothing with its real name may wait for a restart: by then it could be
    // part of a new installation.
    let error =
        uninstall_with(SHORT, &never, &temp.target(), &s, &FakeFirewall::new(&temp)).unwrap_err();
    assert_eq!(error.exit_code(), 8);
    assert_eq!(s.state(), SvcState::Missing);
    assert_eq!(temp.read(SERVICE_FILE), OLD);

    // Works once nothing uses them.
    drop(locked);
    uninstall_with(SHORT, &never, &temp.target(), &s, &FakeFirewall::new(&temp)).unwrap();
    assert_eq!(temp.names(), ["engines"]);
}

#[test]
fn what_cannot_be_deleted_waits_for_a_restart() {
    let temp = Temp::new();
    let folder = temp.0.join("folder");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("free.txt"), b"free").unwrap();
    fs::write(folder.join("locked.txt"), b"locked").unwrap();
    let locked = in_use(&folder.join("locked.txt"));
    let waiting = RefCell::new(Vec::new());
    let later = |path: &Path| {
        waiting.borrow_mut().push(path.to_path_buf());
        Ok(())
    };
    assert!(!files::remove(&folder, &later).unwrap());
    // The file before its folder, or Windows could not delete the folder.
    assert_eq!(
        *waiting.borrow(),
        [folder.join("locked.txt"), folder.clone()]
    );
    assert!(!folder.join("free.txt").exists());
    drop(locked);
}

#[test]
fn unknown_files_in_target_are_not_followed() {
    let temp = Temp::new();
    let elsewhere = temp.0.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    fs::write(elsewhere.join("keep.txt"), b"keep").unwrap();
    let s = FakeServices::default();
    let plant = || {
        junction(&temp.target().join("unknown"), &elsewhere);
        fs::write(temp.target().join("unknown.txt"), b"unknown").unwrap();
    };

    with(&temp, OLD, &s, &me()).unwrap();
    plant();
    with(&temp, NEW, &s, &me()).unwrap();
    assert!(!temp.target().join("unknown").exists());
    assert!(!temp.target().join("unknown.txt").exists());
    assert_eq!(fs::read(elsewhere.join("keep.txt")).unwrap(), b"keep");

    plant();
    uninstall_with(SHORT, &never, &temp.target(), &s, &FakeFirewall::new(&temp)).unwrap();
    assert_eq!(temp.names(), ["elsewhere", "engines"]);
    assert_eq!(fs::read(elsewhere.join("keep.txt")).unwrap(), b"keep");
}

#[test]
fn arguments_are_exact() {
    let parse = |args: &[&str]| {
        let args: Vec<_> = args.iter().map(|a| a.to_string()).collect();
        Action::parse(&args)
    };
    let sid = other().0;
    let action = parse(&["install", "--user", &sid, "--engines", r"C:\made-up"]).unwrap();
    let engines = PathBuf::from(r"C:\made-up");
    let owner = other();
    assert_eq!(action, Action::Install { owner, engines });
    assert_eq!(parse(&["uninstall"]).unwrap(), Action::Uninstall);
    for args in [
        &[][..],
        &["install"],
        &["install", "--user", &sid],
        &["install", "--engines", r"C:\made-up", "--user", &sid],
        &["uninstall", "--force"],
        &["install", "--user", &sid, "--engines", r"C:\made-up", "x"],
    ] {
        assert_eq!(parse(args).unwrap_err().exit_code(), 2, "{args:?}");
    }
}

/// Needs `scripts/fetch-engines.ps1` to have run, like the engine tests.
#[test]
fn the_shipped_engines_have_the_known_hashes() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let folder = folder.ancestors().nth(2).unwrap().join("engines");
    let contents = files::read_checked(&folder, &files::ENGINES).unwrap();
    assert_eq!(contents.len(), files::ENGINES.len());
}

#[cfg(not(service_inside))]
#[test]
fn a_build_without_the_service_says_so() {
    let temp = Temp::new();
    let s = FakeServices::default();
    let accounts = FakeAccounts(true);
    let error = install(
        &temp.target(),
        &temp.engines(),
        &me(),
        &s,
        &accounts,
        &FakeFirewall::new(&temp),
    )
    .unwrap_err();
    assert_eq!(error.exit_code(), 3);
    assert!(error.to_string().contains("not included"));
    assert_eq!(temp.names(), ["engines"]);
}

#[test]
fn firewall_failure_changes_nothing() {
    let temp = Temp::new();
    let (s, f) = (FakeServices::default(), FakeFirewall::new(&temp));
    f.no_allow.set(true);
    let error = with_firewall(&temp, OLD, &s, &me(), &never, &f).unwrap_err();
    assert_eq!(error.exit_code(), 9);
    assert_eq!(temp.names(), ["engines"]);
    assert!(s.calls.borrow().is_empty());
    // Half of the rules may be there.
    assert_eq!(f.take(), ["allow without helper", "remove without helper"]);

    with(&temp, OLD, &s, &me()).unwrap();
    s.calls.take();
    let error = with_firewall(&temp, NEW, &s, &me(), &never, &f).unwrap_err();
    assert_eq!(error.exit_code(), 9);
    assert_eq!(temp.read(SERVICE_FILE), OLD);
    assert!(s.calls.borrow().is_empty());
}

#[test]
fn bad_arguments_or_files_leave_the_firewall_alone() {
    let temp = Temp::new();
    let (s, f) = (FakeServices::default(), FakeFirewall::new(&temp));
    fs::write(temp.engines().join("one.exe"), b"changed").unwrap();
    let error = with_firewall(&temp, NEW, &s, &me(), &never, &f).unwrap_err();
    assert_eq!(error.exit_code(), 3);
    assert!(f.take().is_empty());
}

#[test]
fn update_replaces_the_rule() {
    let temp = Temp::new();
    let (s, f) = (FakeServices::default(), FakeFirewall::new(&temp));
    with_firewall(&temp, OLD, &s, &me(), &never, &f).unwrap();
    assert_eq!(f.take(), ["allow without helper"]);
    with_firewall(&temp, NEW, &s, &me(), &never, &f).unwrap();
    assert_eq!(f.take(), ["allow with helper"]);
}

#[test]
fn failed_first_install_removes_the_rule() {
    let temp = Temp::new();
    let (s, f) = (FakeServices::default(), FakeFirewall::new(&temp));
    s.no_start.set(true);
    let error = with_firewall(&temp, NEW, &s, &me(), &never, &f).unwrap_err();
    assert_eq!(error.exit_code(), 4);
    assert_eq!(f.take(), ["allow without helper", "remove without helper"]);
}

#[test]
fn failed_update_keeps_it() {
    let temp = Temp::new();
    let (s, f) = (FakeServices::default(), FakeFirewall::new(&temp));
    with(&temp, OLD, &s, &me()).unwrap();
    s.no_install.set(true);
    with_firewall(&temp, NEW, &s, &me(), &never, &f).unwrap_err();
    assert_eq!(f.take(), ["allow with helper"]);
}

#[test]
fn uninstall_removes_the_rule_last() {
    let temp = Temp::new();
    let (s, f) = (FakeServices::default(), FakeFirewall::new(&temp));
    with(&temp, NEW, &s, &me()).unwrap();
    uninstall_with(SHORT, &never, &temp.target(), &s, &f).unwrap();
    assert_eq!(f.take(), ["remove without helper"]);
    assert_eq!(s.state(), SvcState::Missing);
    assert_eq!(temp.names(), ["engines"]);
}

#[test]
fn uninstall_in_use_keeps_the_rule() {
    let temp = Temp::new();
    let (s, f) = (FakeServices::default(), FakeFirewall::new(&temp));
    with(&temp, NEW, &s, &me()).unwrap();
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(temp.target().join("one.exe"))
        .unwrap();
    let error = uninstall_with(SHORT, &never, &temp.target(), &s, &f).unwrap_err();
    assert_eq!(error.exit_code(), 8);
    assert!(f.take().is_empty());
    drop(held);
}

#[test]
fn firewall_has_its_own_exit_code() {
    let temp = Temp::new();
    let (s, f) = (FakeServices::default(), FakeFirewall::new(&temp));
    with(&temp, NEW, &s, &me()).unwrap();
    f.no_remove.set(true);
    let error = uninstall_with(SHORT, &never, &temp.target(), &s, &f).unwrap_err();
    assert_eq!(error.exit_code(), 9);
    assert_eq!(temp.names(), ["engines"]);
}
