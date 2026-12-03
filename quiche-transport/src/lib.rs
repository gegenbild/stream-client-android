//! Single-owner quiche worker for the Artemis JNI bridge.
mod budget;
mod worker;

use budget::{Budget, Reservation};

use std::ffi::{CStr, c_char, c_void};
use std::net::SocketAddr;
use std::os::unix::net::UnixDatagram;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use stream_wire::{
    input::{MAX_MOTION_DATAGRAM, MOTION_CHANNEL},
    media::{MAX_MICROPHONE_DATAGRAM, MICROPHONE_CHANNEL},
};
use zeroize::Zeroizing;

const OPEN: u64 = u64::MAX;
const MAX_CONTROL: usize = 128 * 1024;
const MAX_SESSION: usize = 64 * 1024;
const MAX_STREAM_CHUNK: usize = 64 * 1024 + stream_wire::reliable::Envelope::SIZE;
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
    CursorShape,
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

#[derive(Clone, Copy)]
enum SendTarget {
    EarlyHello,
    Control { fin: bool, tag: Option<i64> },
    ReliableInput { stream: u64, fin: bool },
    InputDatagram,
    MicrophoneDatagram,
}

impl SendTarget {
    fn stream(self) -> Option<(u64, bool)> {
        match self {
            Self::EarlyHello => Some((0, false)),
            Self::Control { fin, .. } => Some((0, fin)),
            Self::ReliableInput { stream, fin } => Some((stream, fin)),
            Self::InputDatagram | Self::MicrophoneDatagram => None,
        }
    }

    fn take_tag(&mut self) -> Option<i64> {
        match self {
            Self::Control { tag, .. } => tag.take(),
            _ => None,
        }
    }
}

struct Send {
    target: SendTarget,
    bytes: Bytes,
    reservation: Option<Reservation>,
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
        self.reservation.take();
        if let Some(tag) = self.target.take_tag() {
            self.events.emit(
                Event::SendComplete,
                0,
                tag as u64,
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
    // Closing ingress fences the final drain of queued sends and their callbacks.
    tx: Mutex<Option<mpsc::SyncSender<Command>>>,
    route: Mutex<Option<(SocketAddr, SocketAddr)>>,
}

pub struct AqClient {
    events: Events,
    shared: Arc<Shared>,
    wake: UnixDatagram,
    stream_budget: Arc<Budget>,
    input_budget: Arc<Budget>,
    mic_budget: Arc<Budget>,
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
        stream_budget: Budget::new(64, 1024 * 1024),
        input_budget: Budget::new(8, 8 * MAX_MOTION_DATAGRAM),
        mic_budget: Budget::new(32, 32 * MAX_MICROPHONE_DATAGRAM),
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
            // Stop ingress before canceling the final queued control sends. The JNI owner keeps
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
    fn send(&self, target: SendTarget, data: Bytes) -> bool {
        if self.shared.close_code.load(Ordering::Acquire) != OPEN {
            return false;
        }
        let tx = self.shared.tx.lock().unwrap();
        let Some(tx) = tx.as_ref() else { return false };
        let budget = match target {
            SendTarget::Control { .. } => Some(&self.stream_budget),
            // The retiring input lane has one internal empty FIN independent of the data budget.
            SendTarget::ReliableInput { .. } if !data.is_empty() => Some(&self.stream_budget),
            SendTarget::InputDatagram => Some(&self.input_budget),
            SendTarget::MicrophoneDatagram => Some(&self.mic_budget),
            SendTarget::EarlyHello | SendTarget::ReliableInput { .. } => None,
        };
        let reservation = match budget {
            Some(budget) => match budget.reserve(data.len()) {
                Some(slot) => Some(slot),
                None => return false,
            },
            None => None,
        };
        let send = Send {
            target,
            bytes: data,
            reservation,
            offset: 0,
            events: self.events,
        };
        if let Err(e) = tx.try_send(Command::Send(send)) {
            let mut cmd = match e {
                mpsc::TrySendError::Full(c) | mpsc::TrySendError::Disconnected(c) => c,
            };
            // The caller receives a synchronous rejection and expects no callback.
            if let Command::Send(s) = &mut cmd {
                let _ = s.target.take_tag();
            }
            return false;
        }
        let _ = self.wake.send(&[1]);
        true
    }
}

/// # Safety
/// The client must remain live throughout the call. The byte span is readable. Stream 0 echoes the signed caller tag exactly once for each accepted send.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aq_send(
    p: *mut AqClient,
    stream: u64,
    data: *const u8,
    n: usize,
    fin: bool,
    tag: i64,
) -> bool {
    let Some(client) = (unsafe { p.as_ref() }) else {
        return false;
    };
    if (stream != 0 && stream % 4 != 2) || (n == 0 && !fin) {
        return false;
    }
    let target = if stream == 0 {
        SendTarget::Control {
            fin,
            tag: Some(tag),
        }
    } else {
        SendTarget::ReliableInput { stream, fin }
    };
    unsafe { copied(data, n, MAX_STREAM_CHUNK) }.is_some_and(|bytes| client.send(target, bytes))
}

/// # Safety
/// The client must remain live throughout the call. The byte span is readable. Input and microphone datagrams have independent capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aq_datagram(p: *mut AqClient, data: *const u8, n: usize) -> bool {
    let Some(client) = (unsafe { p.as_ref() }) else {
        return false;
    };
    let Some(bytes) = (unsafe { copied(data, n, MAX_MICROPHONE_DATAGRAM) }) else {
        return false;
    };
    let target = match bytes.first() {
        Some(&MOTION_CHANNEL) if n <= MAX_MOTION_DATAGRAM => SendTarget::InputDatagram,
        Some(&MICROPHONE_CHANNEL) => SendTarget::MicrophoneDatagram,
        _ => return false,
    };
    client.send(target, bytes)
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

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn completion(
        ctx: *mut c_void,
        event: u32,
        stream: u64,
        tag: u64,
        flags: u32,
        _: *const u8,
        _: usize,
    ) -> bool {
        assert_eq!(event, Event::SendComplete as u32);
        assert_eq!(stream, 0);
        unsafe { &*ctx.cast::<Mutex<Vec<(i64, u32)>>>() }
            .lock()
            .unwrap()
            .push((tag as i64, flags));
        true
    }

    #[test]
    fn accepted_controls_complete_once_with_the_java_tag_even_on_cancel() {
        let observed = Mutex::new(Vec::<(i64, u32)>::new());
        let client = aq_new((&raw const observed).cast_mut().cast(), Some(completion));
        let client_ref = unsafe { &*client };
        let (rx, _) = client_ref.startup.lock().unwrap().take().unwrap();
        for tag in [0, i64::MIN] {
            assert!(unsafe { aq_send(client, 0, ptr::null(), 0, true, tag) });
        }
        let Command::Send(mut first) = rx.recv().unwrap() else {
            unreachable!()
        };
        first.complete(false);
        drop(first);
        drop(rx);
        assert!(!unsafe { aq_send(client, 0, ptr::null(), 0, true, 42) });
        unsafe { aq_free(client) };
        assert_eq!(*observed.lock().unwrap(), [(0, 0), (i64::MIN, CANCELED)]);
    }

    #[test]
    fn input_and_microphone_use_independent_bounded_queues() {
        let observed = Mutex::new(Vec::<(i64, u32)>::new());
        let client = aq_new((&raw const observed).cast_mut().cast(), Some(completion));
        let client_ref = unsafe { &*client };
        let (rx, _) = client_ref.startup.lock().unwrap().take().unwrap();
        let send = |bytes: &[u8]| unsafe { aq_datagram(client, bytes.as_ptr(), bytes.len()) };
        let input = [MOTION_CHANNEL; MAX_MOTION_DATAGRAM];
        let mic = [MICROPHONE_CHANNEL; MAX_MICROPHONE_DATAGRAM];
        assert!(!send(&[MOTION_CHANNEL; MAX_MOTION_DATAGRAM + 1]));
        assert!(!send(&[MICROPHONE_CHANNEL; MAX_MICROPHONE_DATAGRAM + 1]));
        assert!(!send(&[0]));
        for _ in 0..8 {
            assert!(send(&input));
        }
        assert!(!send(&input));
        for _ in 0..32 {
            assert!(send(&mic));
        }
        assert!(!send(&mic));
        drop(rx.recv().unwrap());
        assert!(send(&input));
        assert!(!send(&mic));
        drop(rx);
        unsafe { aq_free(client) };
        assert!(observed.lock().unwrap().is_empty());
    }
}
