use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
use std::ptr;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::net::windows::named_pipe::NamedPipeClient;
use tokio::sync::mpsc as queue;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

use super::pipe::{OWNER_RIGHTS, runtime};
use super::protocol::{Frames, Reply, Request, VpnError, decode, encode};

/// The service makes its pipe right after it starts, and frees it right after
/// the last client left.
const CONNECT_LIMIT: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_millis(50);

/// What Windows says about the Vex service.
pub trait ServerIdentity {
    /// `None` if it does not run.
    fn service_pid(&self) -> Option<u32>;

    fn installed(&self) -> bool {
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectError {
    NotInstalled,
    Stopped,
    /// Another program made a pipe of that name. Nothing was sent to it.
    WrongServer,
    /// Another client is connected.
    Busy,
    Io(io::ErrorKind),
}

impl From<io::Error> for ConnectError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.kind())
    }
}

pub struct Client {
    requests: queue::UnboundedSender<Vec<u8>>,
    replies: mpsc::Receiver<Reply>,
}

impl Client {
    /// Fails if the request is too large or the connection is gone.
    pub fn send(&self, request: &Request) -> Result<(), VpnError> {
        let frame = encode(request)?;
        self.requests.send(frame).map_err(|_| VpnError::Internal)
    }

    /// Waits for the next reply. `Disconnected` once the service has left and
    /// every reply was read.
    pub fn receive(&self, limit: Duration) -> Result<Reply, RecvTimeoutError> {
        self.replies.recv_timeout(limit)
    }
}

/// Connects to the service, and to nothing else that has its pipe name. Waits up
/// to 5 seconds while it is busy or just starting.
pub fn connect(name: &str, who: &dyn ServerIdentity) -> Result<Client, ConnectError> {
    let until = Instant::now() + CONNECT_LIMIT;
    let pipe = loop {
        if !who.installed() {
            return Err(ConnectError::NotInstalled);
        }
        let Some(pid) = who.service_pid() else {
            return Err(ConnectError::Stopped);
        };
        let error = match open(name) {
            Ok(pipe) if server_pid(&pipe)? == pid => break pipe,
            Ok(_) => return Err(ConnectError::WrongServer),
            Err(e) => e,
        };
        let error = match error.raw_os_error().map(|code| code as u32) {
            Some(ERROR_PIPE_BUSY) => ConnectError::Busy,
            Some(ERROR_FILE_NOT_FOUND) => ConnectError::Stopped,
            _ => return Err(error.into()),
        };
        if Instant::now() >= until {
            return Err(error);
        }
        thread::sleep(RETRY);
    };

    let runtime = runtime()?;
    let (requests, outgoing) = queue::unbounded_channel();
    let (incoming, replies) = mpsc::channel();
    let pipe = {
        let _inside = runtime.enter();
        // SAFETY: an open pipe for overlapped use, given away here.
        unsafe { NamedPipeClient::from_raw_handle(pipe.into_raw_handle())? }
    };
    // Its own thread, so that it works whatever the caller runs on.
    thread::Builder::new()
        .name("vex-pipe".into())
        .spawn(move || runtime.block_on(run(pipe, outgoing, incoming)))?;
    Ok(Client { requests, replies })
}

fn open(name: &str) -> io::Result<OwnedHandle> {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // The server may learn who we are, but not act as us.
    let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
    // SAFETY: `name` ends in a zero and the other pointers may be null.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            OWNER_RIGHTS,
            0,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened, and owned by nobody else.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn server_pid(pipe: &OwnedHandle) -> io::Result<u32> {
    let mut pid = 0;
    // SAFETY: the handle is open and the result pointer is valid.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// Until either side leaves.
async fn run(
    pipe: NamedPipeClient,
    mut outgoing: queue::UnboundedReceiver<Vec<u8>>,
    incoming: mpsc::Sender<Reply>,
) {
    let (mut from, mut to) = tokio::io::split(pipe);
    let read = async {
        let mut frames = Frames::default();
        while let Ok(body) = frames.next(&mut from).await {
            let Ok(reply) = decode(&body) else { return };
            if incoming.send(reply).is_err() {
                return;
            }
        }
    };
    let write = async {
        while let Some(frame) = outgoing.recv().await {
            if to.write_all(&frame).await.is_err() {
                // What the service said before it left is still to be read.
                return std::future::pending().await;
            }
        }
    };
    tokio::select! {
        () = read => {}
        () = write => {}
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::super::pipe::listen;
    use super::super::pipe::tests::{Pid, me, random_name, this_process};
    use super::*;

    fn failure(name: &str, who: &dyn ServerIdentity) -> ConnectError {
        connect(name, who).err().unwrap()
    }

    #[test]
    fn requests_and_replies_get_through() {
        let name = random_name();
        let (runtime, mut pipe, _) = listen(&name, &me()).unwrap().into_parts();
        let client = connect(&name, &this_process()).unwrap();
        client.send(&Request::Hello { protocol: 1 }).unwrap();
        let hello = Reply::Hello {
            protocol: 1,
            version: "1.2.3".into(),
        };
        runtime.block_on(async {
            pipe.connect().await.unwrap();
            let body = Frames::default().next(&mut pipe).await.unwrap();
            assert!(decode::<Request>(&body).unwrap() == Request::Hello { protocol: 1 });
            for reply in [&hello, &Reply::Stopped] {
                pipe.write_all(&encode(reply).unwrap()).await.unwrap();
            }
        });
        let limit = Duration::from_secs(10);
        assert_eq!(client.receive(limit), Ok(hello));
        assert_eq!(client.receive(limit), Ok(Reply::Stopped));
        assert_eq!(
            client.receive(Duration::from_millis(1)),
            Err(RecvTimeoutError::Timeout)
        );
        // What was sent last still arrives after the client has gone.
        client.send(&Request::Stop).unwrap();
        drop(client);
        runtime.block_on(async {
            let mut frames = Frames::default();
            let body = frames.next(&mut pipe).await.unwrap();
            assert!(decode::<Request>(&body).unwrap() == Request::Stop);
            assert!(frames.next(&mut pipe).await.is_err());
        });
    }

    #[test]
    fn client_rejects_wrong_server_pid() {
        let name = random_name();
        let (runtime, mut pipe, _) = listen(&name, &me()).unwrap().into_parts();
        assert_eq!(failure(&name, &Pid(Some(4))), ConnectError::WrongServer);
        // It left without a word.
        let mut some = [0; 1];
        let read = runtime.block_on(async {
            pipe.connect().await?;
            pipe.read(&mut some).await
        });
        assert!(matches!(read, Ok(0) | Err(_)));
    }

    #[test]
    fn missing_or_stopped_service_is_told_apart() {
        struct Missing;
        impl ServerIdentity for Missing {
            fn service_pid(&self) -> Option<u32> {
                None
            }
            fn installed(&self) -> bool {
                false
            }
        }
        let name = random_name();
        assert_eq!(failure(&name, &Missing), ConnectError::NotInstalled);
        assert_eq!(failure(&name, &Pid(None)), ConnectError::Stopped);
    }

    #[test]
    fn second_client_waits_then_gets_busy() {
        let name = random_name();
        let _server = listen(&name, &me()).unwrap();
        let _first = connect(&name, &this_process()).unwrap();
        let begun = Instant::now();
        assert_eq!(failure(&name, &this_process()), ConnectError::Busy);
        assert!(begun.elapsed() >= CONNECT_LIMIT);
    }

    #[test]
    fn a_starting_service_is_waited_for() {
        let name = random_name();
        let late = name.clone();
        let server = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            listen(&late, &me()).unwrap()
        });
        assert!(connect(&name, &this_process()).is_ok());
        server.join().unwrap();
    }
}
