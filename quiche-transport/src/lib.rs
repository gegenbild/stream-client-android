//! Single-owner quiche worker for the Artemis JNI bridge.
mod worker;

use std::ffi::{CStr, c_char, c_void};
use std::net::SocketAddr;
use std::os::unix::net::UnixDatagram;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use zeroize::Zeroizing;

const OPEN: u64 = u64::MAX;
const MAX_CONTROL: usize = 128 * 1024;
const MAX_SESSION: usize = 64 * 1024;
const MAX_DATAGRAM: usize = 65535;
const DATAGRAM: u64 = u64::MAX;
type Bytes = Zeroizing<Vec<u8>>;

// Discriminants and flag bits are the stable C ABI declared in
// include/artemis_quiche_transport.h.
#[repr(u32)]
#[derive(Clone, Copy)]
enum Event {
    Certificate = 1,
    Connected,
    Ticket,
    Control,
    Datagram,
    DatagramLimit,
    SendComplete,
    StreamClosed,
    Closed,
}
const CANCELED: u32 = 4;
const PEER_CLOSED: u32 = 8;
const TRANSPORT_FAILED: u32 = 16;
type Callback = unsafe extern "C" fn(*mut c_void, u32, u64, u64, u32, *const u8, usize) -> bool;

#[derive(Clone, Copy)]
struct Events {
    context: usize,
    callback: Callback,
}

impl Events {
    fn emit(self, event: Event, stream: u64, arg: u64, flags: u32, bytes: &[u8]) -> bool {
        unsafe {
            (self.callback)(
                self.context as _,
                event as u32,
                stream,
                arg,
                flags,
                bytes.as_ptr(),
                bytes.len(),
            )
        }
    }
}

struct Send {
    stream: u64,
    bytes: Bytes,
    fin: bool,
    token: usize,
    offset: usize,
    events: Events,
}

impl Drop for Send {
    fn drop(&mut self) {
        self.complete(true);
    }
}

impl Send {
    fn complete(&mut self, canceled: bool) {
        let token = std::mem::take(&mut self.token);
        if token != 0 {
            self.events.emit(
                Event::SendComplete,
                self.stream,
                token as u64,
                if canceled { CANCELED } else { 0 },
                &[],
            );
        }
    }
}

enum Command {
    Send(Send),
    FollowRoute,
}
struct Shared {
    close_code: AtomicU64,
    // The JNI producer and worker each check this gate before accepting/retiring
    // queued C++ send ownership, including on a failed handshake.
    tx: Mutex<Option<mpsc::SyncSender<Command>>>,
    route: Mutex<Option<(SocketAddr, SocketAddr)>>,
}

pub struct AqClient {
    events: Events,
    shared: Arc<Shared>,
    wake: UnixDatagram,
    startup: Mutex<Option<(mpsc::Receiver<Command>, UnixDatagram)>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

struct Start {
    host: String,
    port: u16,
    streaming: bool,
    session: Bytes,
    early: Bytes,
}

/// The caller provides a readable input slice and 32 writable output bytes.
#[unsafe(no_mangle)]
unsafe extern "C" fn aq_sha256(input: *const u8, len: usize, output: *mut u8) -> bool {
    if output.is_null() || (input.is_null() && len != 0) || len > isize::MAX as usize {
        return false;
    }
    let bytes = if len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(input, len) }
    };
    let digest = boring::sha::sha256(bytes);
    unsafe { ptr::copy_nonoverlapping(digest.as_ptr(), output, digest.len()) };
    true
}

unsafe fn copied(p: *const u8, n: usize, limit: usize) -> Option<Bytes> {
    if n > limit || (n != 0 && p.is_null()) {
        return None;
    }
    let data = if n == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(p, n) }.to_vec()
    };
    Some(Zeroizing::new(data))
}

#[unsafe(no_mangle)]
pub extern "C" fn aq_new(context: *mut c_void, callback: Option<Callback>) -> *mut AqClient {
    let Some(callback) = callback else {
        return ptr::null_mut();
    };
    let Ok((producer, consumer)) = UnixDatagram::pair() else {
        return ptr::null_mut();
    };
    if producer.set_nonblocking(true).is_err() || consumer.set_nonblocking(true).is_err() {
        return ptr::null_mut();
    }
    let (tx, rx) = mpsc::sync_channel(256);
    Box::into_raw(Box::new(AqClient {
        events: Events {
            context: context as usize,
            callback,
        },
        shared: Arc::new(Shared {
            close_code: AtomicU64::new(OPEN),
            tx: Mutex::new(Some(tx)),
            route: Mutex::new(None),
        }),
        wake: producer,
        startup: Mutex::new(Some((rx, consumer))),
        worker: Mutex::new(None),
    }))
}

/// # Safety
/// The client must remain live throughout the call. Host is NUL-terminated. Both input byte spans are readable for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aq_start(
    p: *mut AqClient,
    host: *const c_char,
    port: u16,
    streaming: bool,
    session: *const u8,
    session_len: usize,
    early: *const u8,
    early_len: usize,
) -> bool {
    let Some(client) = (unsafe { p.as_ref() }) else {
        return false;
    };
    if host.is_null()
        || port == 0
        || (session_len == 0) != (early_len == 0)
        || (!streaming && session_len != 0)
    {
        return false;
    }
    let Ok(host) = unsafe { CStr::from_ptr(host) }.to_str() else {
        return false;
    };
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    let Some(session) = (unsafe { copied(session, session_len, MAX_SESSION) }) else {
        return false;
    };
    let Some(early) = (unsafe { copied(early, early_len, MAX_CONTROL) }) else {
        return false;
    };
    if !early.is_empty() && stream_wire::hello::decode_early_hello(&early).is_err() {
        return false;
    }
    let start = Start {
        host: host.to_owned(),
        port,
        streaming,
        session,
        early,
    };
    let Some((rx, wake)) = client.startup.lock().unwrap().take() else {
        return false;
    };
    let shared = client.shared.clone();
    let events = client.events;
    let Ok(handle) = thread::Builder::new()
        .name("Artemis-quiche".into())
        .spawn(move || {
            let result = worker::drive(start, &rx, wake, &shared, events);
            // Stop ingress before draining its final tokens. The JNI owner keeps
            // the callback context alive until this thread has returned.
            shared.tx.lock().unwrap().take();
            for cmd in rx.try_iter() {
                drop(cmd);
            }
            let (code, flags) = result.unwrap_or((0, TRANSPORT_FAILED));
            events.emit(Event::Closed, 0, code, flags, &[]);
        })
    else {
        return false;
    };
    *client.worker.lock().unwrap() = Some(handle);
    true
}

impl AqClient {
    fn send(&self, stream: u64, data: Bytes, fin: bool, token: usize) -> bool {
        if self.shared.close_code.load(Ordering::Acquire) != OPEN {
            return false;
        }
        let tx = self.shared.tx.lock().unwrap();
        let Some(tx) = tx.as_ref() else { return false };
        let send = Send {
            stream,
            bytes: data,
            fin,
            token,
            offset: 0,
            events: self.events,
        };
        if let Err(e) = tx.try_send(Command::Send(send)) {
            let mut cmd = match e {
                mpsc::TrySendError::Full(c) | mpsc::TrySendError::Disconnected(c) => c,
            };
            // Rejection leaves the token with the caller.
            if let Command::Send(s) = &mut cmd {
                s.token = 0;
            }
            return false;
        }
        let _ = self.wake.send(&[1]);
        true
    }
}

/// # Safety
/// The client must remain live throughout the call. The byte span is readable. A nonzero accepted token remains owned by the worker until a completion callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aq_send(
    p: *mut AqClient,
    stream: u64,
    data: *const u8,
    n: usize,
    fin: bool,
    token: usize,
) -> bool {
    let Some(client) = (unsafe { p.as_ref() }) else {
        return false;
    };
    if (stream != 0 && stream % 4 != 2) || (n == 0 && !fin) {
        return false;
    }
    unsafe { copied(data, n, MAX_CONTROL) }
        .is_some_and(|bytes| client.send(stream, bytes, fin, token))
}

/// # Safety
/// The client must remain live throughout the call. The byte span is readable. An accepted token has the same ownership as in aq_send.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aq_datagram(
    p: *mut AqClient,
    data: *const u8,
    n: usize,
    token: usize,
) -> bool {
    let Some(client) = (unsafe { p.as_ref() }) else {
        return false;
    };
    n > 0
        && unsafe { copied(data, n, MAX_DATAGRAM) }
            .is_some_and(|bytes| client.send(DATAGRAM, bytes, false, token))
}

/// # Safety
/// The client must remain live throughout the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aq_follow_route(p: *mut AqClient) -> bool {
    let Some(c) = (unsafe { p.as_ref() }) else {
        return false;
    };
    let Some((local, peer)) = *c.shared.route.lock().unwrap() else {
        return false;
    };
    if !worker::routed_socket(peer)
        .and_then(|s| s.local_addr())
        .is_ok_and(|a| a.ip() != local.ip())
    {
        return false;
    }
    let accepted = c
        .shared
        .tx
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|tx| tx.try_send(Command::FollowRoute).is_ok());
    if accepted {
        let _ = c.wake.send(&[1]);
    }
    accepted
}

/// # Safety
/// The client must remain live throughout the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aq_close(p: *mut AqClient, code: u64) {
    if let Some(c) = unsafe { p.as_ref() } {
        let _ = c.shared.close_code.compare_exchange(
            OPEN,
            code.min((1 << 62) - 1),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        let _ = c.wake.send(&[1]);
    }
}

/// # Safety
/// The caller exclusively owns this handle, has drained external operations, and is not running on its callback thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aq_free(p: *mut AqClient) {
    if p.is_null() {
        return;
    }
    unsafe { aq_close(p, 0) };
    let c = unsafe { Box::from_raw(p) };
    if let Some(h) = c.worker.lock().unwrap().take() {
        let _ = h.join();
    }
}
