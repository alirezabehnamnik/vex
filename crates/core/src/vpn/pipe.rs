//! The service's end of the pipe, and who may open it.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::runtime::Runtime;
use tokio::sync::watch;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub const PIPE_NAME: &str = r"\\.\pipe\ir.reyden.vex.service";

/// Listed one by one: the usual "write" right also allows adding a pipe of the same name.
pub(super) const OWNER_RIGHTS: u32 = 0x0012_0183;

pub struct PipeSecurity {
    pub owner_sid: String,
}

/// Whether the text is the id of an account, not of a built-in group such as
/// Everyone. Setup asks Windows whether it is really a user.
pub fn is_account_sid(sid: &str) -> bool {
    let numbers = |rest: &str, count| {
        let parts: Vec<_> = rest.split('-').map(str::parse::<u32>).collect();
        let plain = rest.bytes().all(|b| b.is_ascii_digit() || b == b'-');
        let last = parts.last().and_then(|p| p.as_ref().ok()).copied()?;
        (plain && parts.len() == count && parts.iter().all(Result::is_ok)).then_some(last)
    };
    if let Some(rest) = sid.strip_prefix("S-1-5-21-") {
        return numbers(rest, 4).is_some_and(|id| id == 500 || id >= 1000);
    }
    sid.strip_prefix("S-1-12-1-")
        .is_some_and(|rest| numbers(rest, 4).is_some())
}

/// Copies a text Windows allocated, and frees it.
///
/// # Safety
/// `text` must end in a zero, come from `LocalAlloc` and not be used again.
unsafe fn take_text(text: *mut u16) -> String {
    // SAFETY: the caller promises it.
    unsafe {
        let length = (0..).take_while(|&i| *text.add(i) != 0).count();
        let copy = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        copy
    }
}

/// An account's id as text.
///
/// # Safety
/// `sid` must point at a valid id.
pub unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text = ptr::null_mut();
    // SAFETY: the caller promises the id, and the result pointer is valid.
    // Windows allocated the text for us if it worked.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(take_text(text))
    }
}

pub fn current_user() -> io::Result<String> {
    let mut token = ptr::null_mut();
    // SAFETY: the result pointer is valid.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened, and owned by nobody else.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    // Aligned, and larger than a TOKEN_USER with the longest id.
    let mut buffer = [0u64; 32];
    let mut size = 0;
    unsafe {
        let ok = GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut size,
        );
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        sid_text((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

pub struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub fn parse(sddl: &str) -> io::Result<Self> {
        let text: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = ptr::null_mut();
        // SAFETY: `text` ends in a zero and the result pointer is valid.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    pub fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    /// For creating something with it. Not inherited by child processes. Valid
    /// while `self` lives.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: Windows allocated it for us and it is freed once.
        unsafe { LocalFree(self.0) };
    }
}

pub struct PipeServer {
    pipe: NamedPipeServer,
    runtime: Runtime,
    stop: watch::Sender<bool>,
}

/// Ends the session loop from another thread, as when Windows shuts down.
#[derive(Clone)]
pub struct Stopper(watch::Sender<bool>);

impl Stopper {
    pub fn stop(&self) {
        self.0.send_replace(true);
    }
}

impl PipeServer {
    pub fn stopper(&self) -> Stopper {
        Stopper(self.stop.clone())
    }

    /// The pipe must be used inside the runtime, and dropped before it.
    pub fn into_parts(self) -> (Runtime, NamedPipeServer, watch::Receiver<bool>) {
        let stop = self.stop.subscribe();
        (self.runtime, self.pipe, stop)
    }
}

pub(super) fn runtime() -> io::Result<Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

/// Makes the pipe. Fails if anyone else has one of that name.
pub fn listen(name: &str, s: &PipeSecurity) -> io::Result<PipeServer> {
    if !is_account_sid(&s.owner_sid) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a user's account id",
        ));
    }
    let runtime = runtime()?;
    let pipe = {
        let _inside = runtime.enter();
        create(name, s, 1)?
    };
    Ok(PipeServer {
        pipe,
        runtime,
        stop: watch::Sender::new(false),
    })
}

fn create(name: &str, s: &PipeSecurity, instances: usize) -> io::Result<NamedPipeServer> {
    // Medium integrity: a sandboxed program can neither read nor write.
    let descriptor = Descriptor::parse(&format!(
        "D:P(A;;FA;;;SY)(A;;{OWNER_RIGHTS:#x};;;{})S:(ML;;NWNR;;;ME)",
        s.owner_sid
    ))?;
    let mut attributes = descriptor.attributes();
    // SAFETY: the attributes and the descriptor outlive the call.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .max_instances(instances)
            .create_with_security_attributes_raw(name, (&raw mut attributes).cast::<c_void>())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION};
    use windows_sys::Win32::System::Pipes::{GetNamedPipeInfo, PIPE_REJECT_REMOTE_CLIENTS};

    use super::super::client::{ServerIdentity, connect};
    use super::super::protocol::{Request, encode};
    use super::*;

    pub fn random_name() -> String {
        format!(r"\\.\pipe\vex-test-{}", uuid::Uuid::new_v4())
    }

    fn take(text: *mut u16) -> String {
        // SAFETY: the text ends in a zero, and Windows allocated it for us.
        unsafe { take_text(text) }
    }

    /// The account the tests run as.
    pub fn me() -> PipeSecurity {
        PipeSecurity {
            owner_sid: current_user().unwrap(),
        }
    }

    pub struct Pid(pub Option<u32>);

    impl ServerIdentity for Pid {
        fn service_pid(&self) -> Option<u32> {
            self.0
        }
    }

    pub fn this_process() -> Pid {
        Pid(Some(std::process::id()))
    }

    fn security(server: &PipeServer, what: u32) -> String {
        let mut descriptor = ptr::null_mut();
        let mut text = ptr::null_mut();
        // SAFETY: the handle is open and the results are freed once.
        unsafe {
            let none = ptr::null_mut();
            let code = GetSecurityInfo(
                server.pipe.as_raw_handle(),
                SE_KERNEL_OBJECT,
                what,
                none,
                none,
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
            LocalFree(descriptor);
            assert!(ok != 0);
        }
        take(text)
    }

    #[test]
    fn dacl_is_exactly_system_and_owner() {
        let server = listen(&random_name(), &me()).unwrap();
        assert_eq!(
            security(&server, DACL_SECURITY_INFORMATION),
            format!("D:P(A;;FA;;;SY)(A;;0x120183;;;{})", me().owner_sid)
        );
    }

    #[test]
    fn low_integrity_label_is_set() {
        let server = listen(&random_name(), &me()).unwrap();
        assert_eq!(
            security(&server, LABEL_SECURITY_INFORMATION),
            "S:AI(ML;;NWNR;;;ME)"
        );
    }

    #[test]
    fn only_an_account_can_be_owner() {
        for bad in [
            "",
            "WD",
            "S-1-1-0",
            "S-1-5-11",
            "S-1-5-32-545",
            "S-1-5-18",
            "S-1-5-21-1-2-3-501",
            "S-1-5-21-1-2-3-513",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-4-5000",
            "S-1-5-21-1-2-3-+1001",
            "S-1-5-21-1-2-3-1001)(A;;FA;;;WD",
        ] {
            let security = PipeSecurity {
                owner_sid: bad.into(),
            };
            let error = listen(&random_name(), &security).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{bad}");
        }
        for good in [
            "S-1-5-21-1-2-3-500",
            "S-1-5-21-1-2-3-1001",
            "S-1-12-1-1-2-3-4",
        ] {
            assert!(is_account_sid(good), "{good}");
        }
    }

    #[test]
    fn owner_cannot_create_an_instance() {
        let runtime = runtime().unwrap();
        let _inside = runtime.enter();
        let name = random_name();
        // With room for more, so that only the permissions are in the way.
        let _server = create(&name, &me(), 5).unwrap();
        let error = ServerOptions::new()
            .max_instances(5)
            .create(&name)
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32));
    }

    #[test]
    fn second_server_with_same_name_fails() {
        let name = random_name();
        let first = listen(&name, &me()).unwrap();
        assert!(listen(&name, &me()).is_err());
        drop(first);
        // Nor is a name taken that another program made first.
        let runtime = runtime().unwrap();
        let _inside = runtime.enter();
        let _other = ServerOptions::new().create(&name).unwrap();
        assert!(listen(&name, &me()).is_err());
    }

    #[test]
    fn remote_clients_flag_is_set() {
        let flags = |pipe: &NamedPipeServer| {
            let mut flags = 0;
            // SAFETY: the handle is open; the unused results may be null.
            let ok = unsafe {
                let none = ptr::null_mut();
                GetNamedPipeInfo(pipe.as_raw_handle(), &mut flags, none, none, none)
            };
            assert!(ok != 0);
            flags & PIPE_REJECT_REMOTE_CLIENTS
        };
        let server = listen(&random_name(), &me()).unwrap();
        assert_eq!(flags(&server.pipe), PIPE_REJECT_REMOTE_CLIENTS);
        // The question does tell them apart.
        let _inside = server.runtime.enter();
        let open = ServerOptions::new()
            .reject_remote_clients(false)
            .create(random_name())
            .unwrap();
        assert_eq!(flags(&open), 0);
    }

    #[test]
    fn same_handle_serves_the_next_client() {
        let name = random_name();
        let (runtime, mut pipe, _) = listen(&name, &me()).unwrap().into_parts();
        let clients = std::thread::spawn(move || {
            for request in [Request::Stop, Request::Hello { protocol: 1 }] {
                let client = connect(&name, &this_process()).unwrap();
                client.send(&request).unwrap();
                // Until the server has let go.
                assert!(client.receive(Duration::from_secs(10)).is_err());
            }
        });
        runtime.block_on(async {
            pipe.connect().await.unwrap();
            // The first one leaves a half read message behind.
            let mut some = [0; 3];
            pipe.read_exact(&mut some).await.unwrap();
            pipe.disconnect().unwrap();

            pipe.connect().await.unwrap();
            let expected = encode(&Request::Hello { protocol: 1 }).unwrap();
            let mut all = vec![0; expected.len()];
            pipe.read_exact(&mut all).await.unwrap();
            assert_eq!(all, expected);
            pipe.flush().await.unwrap();
            pipe.disconnect().unwrap();
        });
        clients.join().unwrap();
    }
}
