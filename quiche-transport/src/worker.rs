use super::{
    Bytes, Command, Event, Events, OPEN, PEER_CLOSED, Send, SendTarget, Shared, Start,
    TRANSPORT_FAILED,
};
use boring::rand::rand_bytes;
use boring::ssl::{SslAlert, SslContextBuilder, SslMethod, SslVerifyError, SslVerifyMode};
use quiche::{Connection, ConnectionId};
use rustix::event::{PollFd, PollFlags, poll};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::unix::net::UnixDatagram;
use std::sync::{atomic::Ordering, mpsc::Receiver};
use std::time::{Duration, Instant};
use stream_wire::{DatagramHeader, cursor, reliable::Envelope};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const KEEP_ALIVE: Duration = Duration::from_secs(5);
const UDP_SIZE: usize = 1350;

pub(super) fn routed_socket(peer: SocketAddr) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    socket.connect(peer)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

// A connected datagram socket may report a delayed ICMP error while Android
// changes its default network. QUIC can retransmit over the replacement path.
fn temporary_path_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::ConnectionRefused
            | ErrorKind::AddrNotAvailable
            | ErrorKind::NetworkDown
    )
}

fn config(streaming: bool, alpn: &[u8], events: Events) -> Result<quiche::Config> {
    let mut tls = SslContextBuilder::new(SslMethod::tls())?;
    tls.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
        let accepted = ssl
            .peer_cert_chain()
            .and_then(|chain| chain.get(0))
            .and_then(|cert| cert.to_der().ok())
            .is_some_and(|der| events.emit(Event::Certificate, 0, 0, 0, &der));
        if accepted {
            Ok(())
        } else {
            Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))
        }
    });
    let mut c = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls)?;
    c.set_application_protos(&[alpn])?;
    c.set_max_idle_timeout(30_000);
    c.set_max_send_udp_payload_size(UDP_SIZE);
    c.set_max_recv_udp_payload_size(UDP_SIZE);
    c.set_initial_max_data(1024 * 1024);
    c.set_initial_max_stream_data_bidi_local(256 * 1024);
    c.set_initial_max_streams_bidi(0);
    c.set_active_connection_id_limit(4);
    if streaming {
        // A single persistent host-initiated stream carries cursor shapes.
        c.set_initial_max_streams_uni(1);
        c.set_initial_max_stream_data_uni(64 * 1024);
        c.enable_dgram(true, 256, 64);
        c.enable_early_data();
    }
    Ok(c)
}

#[derive(Default)]
struct CursorShapes {
    record: Vec<u8>,
    length: Option<usize>,
}

impl CursorShapes {
    fn receive(
        &mut self,
        mut bytes: &[u8],
        fin: bool,
        mut publish: impl FnMut(&[u8]) -> bool,
    ) -> Result<()> {
        while !bytes.is_empty() {
            let target = self.length.unwrap_or(Envelope::SIZE);
            let (part, rest) = bytes.split_at(bytes.len().min(target - self.record.len()));
            self.record.extend_from_slice(part);
            bytes = rest;
            if self.record.len() < target {
                continue;
            }
            if self.length.is_none() {
                let length =
                    cursor::shape_record_len(&self.record).ok_or("invalid cursor header")?;
                self.record.reserve_exact(length - Envelope::SIZE);
                self.length = Some(length);
            } else {
                if !cursor::valid_shape(&self.record) {
                    return Err("invalid cursor shape".into());
                }
                if !publish(&self.record) {
                    return Err("cursor shape callback failed".into());
                }
                self.record.clear();
                self.length = None;
            }
        }
        if fin && !self.record.is_empty() {
            return Err("truncated cursor shape".into());
        }
        Ok(())
    }
}

// A replacement can have one active and one successor wire. Only positions are
// supersedable; deliver every media datagram to its reassembler in arrival order.
fn deliver_datagrams(
    packets: impl Iterator<Item = Vec<u8>>,
    mut emit: impl FnMut(&[u8]) -> bool,
) -> Result<()> {
    let mut positions: VecDeque<(DatagramHeader, Vec<u8>)> = VecDeque::new();
    for packet in packets {
        if packet.first() != Some(&cursor::POSITION_CHANNEL) {
            if !emit(&packet) {
                return Err("DATAGRAM callback failed".into());
            }
            continue;
        }
        let Some(header) = cursor::position_header(&packet) else {
            continue; // Malformed unreliable positions do not invalidate other traffic.
        };
        if let Some(index) = positions
            .iter()
            .position(|(old, _)| old.session_wire_id == header.session_wire_id)
        {
            if header.sequence.wrapping_sub(positions[index].0.sequence) as i32 <= 0 {
                continue;
            }
            positions.remove(index);
        } else if positions.len() == 2 {
            positions.pop_front();
        }
        positions.push_back((header, packet));
    }
    for (_, position) in positions {
        if !emit(&position) {
            return Err("cursor position callback failed".into());
        }
    }
    Ok(())
}

struct App {
    events: Events,
    connected: bool,
    limit: usize,
    offset: u64,
    shapes: CursorShapes,
    ticket: Bytes,
    writes: VecDeque<Send>,
    closing_streams: BTreeSet<u64>,
}

impl App {
    fn receive(&mut self, c: &mut Connection, alpn: &[u8], streaming: bool) -> Result<()> {
        if !self.connected {
            if !c.is_established() {
                return Ok(());
            }
            if c.application_proto() != alpn {
                return Err("unexpected ALPN".into());
            }
            let mut key = Zeroizing::new([0; 32]);
            c.as_mut().export_keying_material(
                &mut key[..],
                "EXPORTER-Sunshine-Client-Auth-v1",
                None,
            )?;
            if !self
                .events
                .emit(Event::Connected, 0, c.is_resumed() as u64, 0, &key[..])
            {
                return Err("handshake callback failed".into());
            }
            self.connected = true;
        }
        if streaming {
            if let Some(ticket) = c.session()
                && ticket != &self.ticket[..]
            {
                if !self.events.emit(Event::Ticket, 0, 0, 0, ticket) {
                    return Err("ticket callback failed".into());
                }
                self.ticket = Zeroizing::new(ticket.to_vec());
            }
            let limit = c.dgram_max_writable_len().unwrap_or(0);
            if limit != self.limit {
                self.limit = limit;
                self.events
                    .emit(Event::DatagramLimit, 0, limit as u64, 0, &[]);
            }
        }
        if c.stream_readable(0) {
            self.receive_stream(c, 0)?;
        }
        deliver_datagrams(std::iter::from_fn(|| c.dgram_recv_buf().ok()), |packet| {
            self.events.emit(Event::Datagram, 0, 0, 0, packet)
        })?;
        for stream in c.readable() {
            if !streaming || stream != cursor::SHAPE_STREAM {
                return Err("unrequested peer stream".into());
            }
            self.receive_stream(c, stream)?;
        }
        self.closing_streams.retain(|&stream| {
            if c.stream_closed(stream) {
                self.events.emit(Event::StreamClosed, stream, 0, 0, &[]);
                false
            } else {
                true
            }
        });
        Ok(())
    }

    fn receive_stream(&mut self, c: &mut Connection, stream: u64) -> Result<()> {
        let mut buf = [0; 16384];
        loop {
            let r = match c.stream_recv_with_info(stream, &mut buf) {
                Ok(v) => v,
                Err(quiche::Error::Done) => break,
                Err(e) => return Err(e.into()),
            };
            // TLS servers cannot send early application data.
            if r.data == Some(quiche::StreamProtection::ZeroRtt)
                || r.fin == Some(quiche::StreamProtection::ZeroRtt)
            {
                return Err("unexpected early stream response".into());
            }
            if stream == cursor::SHAPE_STREAM {
                self.shapes
                    .receive(&buf[..r.len], r.fin.is_some(), |record| {
                        self.events.emit(Event::CursorShape, stream, 0, 0, record)
                    })?;
            } else {
                if !self.events.emit(
                    Event::Control,
                    0,
                    self.offset,
                    u32::from(r.fin.is_some()),
                    &buf[..r.len],
                ) {
                    return Err("stream callback failed".into());
                }
                self.offset += r.len as u64;
            }
            if r.fin.is_some() {
                break;
            }
        }
        Ok(())
    }

    fn send(&mut self, c: &mut Connection) -> Result<()> {
        // Preserve ordering per reliable lane. A flow-controlled lane must not
        // prevent FIN/control or real-time input from another lane.
        let mut blocked = BTreeSet::new();
        for _ in 0..self.writes.len() {
            let mut w = self.writes.pop_front().unwrap();
            if let Some((stream, fin)) = w.target.stream() {
                if !blocked.contains(&stream) {
                    match c.stream_send(stream, &w.bytes[w.offset..], fin) {
                        Ok(n) => {
                            w.offset += n;
                            if stream != 0 {
                                c.stream_priority(stream, 0, false)?;
                            }
                            if w.offset == w.bytes.len() {
                                if fin {
                                    self.closing_streams.insert(stream);
                                }
                                w.complete(false);
                                continue;
                            }
                        }
                        Err(quiche::Error::Done) => (),
                        Err(e) => return Err(e.into()),
                    }
                    blocked.insert(stream);
                }
                self.writes.push_back(w);
            } else {
                match c.dgram_send(&w.bytes) {
                    Ok(()) => w.complete(false),
                    Err(quiche::Error::Done | quiche::Error::BufferTooShort) => w.complete(true),
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(())
    }
}

pub(super) fn drive(
    start: Start,
    rx: &Receiver<Command>,
    wake: UnixDatagram,
    shared: &Shared,
    events: Events,
) -> Result<(u64, u32)> {
    let alpn: &[u8] = if start.streaming {
        b"sunshine-stream/1"
    } else {
        b"sunshine-pair/1"
    };
    let mut cfg = config(start.streaming, alpn, events)?;
    let (remote, udp) = (start.host.as_str(), start.port)
        .to_socket_addrs()?
        .find_map(|peer| routed_socket(peer).ok().map(|s| (peer, s)))
        .ok_or("no UDP route")?;
    let mut local = udp.local_addr()?;
    let mut sockets = BTreeMap::from([(local, udp)]);
    *shared.route.lock().unwrap() = Some((local, remote));
    let mut cid = [0u8; 16];
    rand_bytes(&mut cid)?;
    let server_name = start
        .host
        .parse::<IpAddr>()
        .is_err()
        .then_some(start.host.as_str());
    let mut c = quiche::connect(
        server_name,
        &ConnectionId::from_ref(&cid),
        local,
        remote,
        &mut cfg,
    )?;
    if !start.session.is_empty() {
        c.set_session(&start.session)?;
    }
    let mut app = App {
        events,
        connected: false,
        limit: 0,
        offset: 0,
        shapes: CursorShapes::default(),
        ticket: Zeroizing::new(Vec::new()),
        writes: VecDeque::new(),
        closing_streams: BTreeSet::new(),
    };
    if !start.early.is_empty() {
        app.writes.push_back(Send {
            target: SendTarget::EarlyHello,
            bytes: start.early,
            reservation: None,
            offset: 0,
            events,
        });
    }
    let started = Instant::now();
    let mut last_send = started;
    let mut buf = [0u8; 65535];
    let mut outgoing: Option<(usize, quiche::SendInfo)> = None;
    let mut wire = [0u8; UDP_SIZE];
    loop {
        if !app.connected && started.elapsed() > Duration::from_secs(10) {
            return Err("handshake timed out".into());
        }
        let close = shared.close_code.load(Ordering::Acquire);
        if close != OPEN && c.local_error().is_none() {
            let _ = c.close(true, close, b"");
        }
        let mut ping = [0; 128];
        while wake.recv(&mut ping).is_ok() {}
        for cmd in rx.try_iter() {
            match cmd {
                Command::Send(send) => app.writes.push_back(send),
                Command::FollowRoute if c.is_established() => {
                    if let Ok(sock) = routed_socket(remote) {
                        let next = sock.local_addr()?;
                        if next.ip() != local.ip() && c.migrate_source(next).is_ok() {
                            // Retain both source sockets during validation.
                            sockets.retain(|addr, _| *addr == local);
                            sockets.insert(next, sock);
                            local = next;
                            *shared.route.lock().unwrap() = Some((local, remote));
                        }
                    }
                }
                Command::FollowRoute => (),
            }
        }
        for (&addr, sock) in &sockets {
            for _ in 0..128 {
                match sock.recv(&mut buf) {
                    Ok(n) => {
                        let _ = c.recv(
                            &mut buf[..n],
                            quiche::RecvInfo {
                                from: remote,
                                to: addr,
                            },
                        );
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) if temporary_path_error(&e) => break,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        if !c.is_closed() && !c.is_draining() && close == OPEN {
            app.receive(&mut c, alpn, start.streaming)?;
            if app.connected || c.is_in_early_data() {
                app.send(&mut c)?;
            }
            while c.scids_left() > 0 && app.connected {
                let mut id = [0; 16];
                let mut token = [0; 16];
                rand_bytes(&mut id)?;
                rand_bytes(&mut token)?;
                c.new_scid(
                    &ConnectionId::from_ref(&id),
                    u128::from_be_bytes(token),
                    false,
                )?;
            }
            if last_send.elapsed() >= KEEP_ALIVE {
                let _ = c.send_ack_eliciting();
                last_send = Instant::now();
            }
        }
        let mut blocked_write = None;
        for _ in 0..128 {
            if outgoing.is_none() {
                match c.send(&mut wire) {
                    Ok(sent) => {
                        outgoing = Some(sent);
                        // The first send drives TLS and installs the 0-RTT key.
                        // Submit the pre-staged Hello before waiting for the peer's
                        // ServerHello, even when it answers over loopback.
                        if !app.connected && c.is_in_early_data() && !app.writes.is_empty() {
                            app.send(&mut c)?;
                        }
                    }
                    Err(quiche::Error::Done) => break,
                    Err(e) => return Err(e.into()),
                }
            }
            let (len, info) = outgoing.as_ref().unwrap();
            if info.at > Instant::now() {
                break;
            }
            let sock = sockets
                .get(&info.from)
                .ok_or("unknown QUIC source address")?;
            match sock.send(&wire[..*len]) {
                Ok(n) if n == *len => {
                    outgoing = None;
                    last_send = Instant::now();
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    blocked_write = Some(info.from);
                    break;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if temporary_path_error(&e) => {
                    outgoing = None;
                }
                Err(e) => return Err(e.into()),
                Ok(_) => return Err("incomplete UDP datagram".into()),
            }
        }
        if let Some(e) = c.peer_error() {
            return Ok(if e.is_app {
                (e.error_code, PEER_CLOSED)
            } else {
                (0, TRANSPORT_FAILED)
            });
        }
        if c.is_closed() || c.is_draining() {
            return Ok(if close != OPEN {
                (close, 0)
            } else {
                (0, TRANSPORT_FAILED)
            });
        }
        if close != OPEN && outgoing.is_none() {
            return Ok((close, 0));
        }
        let now = Instant::now();
        let mut wait = c
            .timeout()
            .unwrap_or(KEEP_ALIVE)
            .min(KEEP_ALIVE.saturating_sub(last_send.elapsed()));
        if let Some((_, info)) = &outgoing
            && blocked_write.is_none()
        {
            wait = wait.min(info.at.saturating_duration_since(now));
        }
        if !app.connected {
            wait = wait.min(Duration::from_secs(10).saturating_sub(started.elapsed()));
        }
        let mut fds = Vec::with_capacity(sockets.len() + 1);
        for (addr, sock) in &sockets {
            fds.push(PollFd::new(
                sock,
                if Some(*addr) == blocked_write {
                    PollFlags::IN | PollFlags::OUT
                } else {
                    PollFlags::IN
                },
            ));
        }
        fds.push(PollFd::new(&wake, PollFlags::IN));
        match poll(&mut fds, Some(&wait.try_into()?)) {
            Ok(_) => (),
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
        if c.timeout().is_some_and(|t| t.is_zero()) {
            c.on_timeout();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn position(wire: u32, sequence: u32) -> Vec<u8> {
        let mut coordinates = [0; 16];
        coordinates[..4].copy_from_slice(&1920u32.to_be_bytes());
        coordinates[4..8].copy_from_slice(&1080u32.to_be_bytes());
        cursor::encode_position(wire, sequence, coordinates).to_vec()
    }

    #[test]
    fn media_precedes_the_latest_valid_position_on_each_wire() {
        let packets = [
            position(10, u32::MAX),
            vec![1],
            position(11, 9),
            vec![cursor::POSITION_CHANNEL],
            position(10, 1),
            position(10, u32::MAX - 1),
            position(11, 11),
            vec![3],
            position(10, 0),
            position(11, 11),
        ];
        let mut delivered = Vec::new();
        deliver_datagrams(packets.into_iter(), |packet| {
            delivered.push(packet.to_vec());
            true
        })
        .unwrap();
        assert_eq!(
            delivered,
            [vec![1], vec![3], position(10, 1), position(11, 11)]
        );
    }

    #[test]
    fn one_receive_batch_retains_at_most_two_different_cursor_wires() {
        let mut delivered = Vec::new();
        deliver_datagrams((1..=100).map(|wire| position(wire, 1)), |packet| {
            delivered.push(packet.to_vec());
            true
        })
        .unwrap();
        assert_eq!(delivered, [position(99, 1), position(100, 1)]);
    }

    fn shape_record() -> Vec<u8> {
        let mut position = [0; 16];
        position[..4].copy_from_slice(&1920u32.to_be_bytes());
        position[4..8].copy_from_slice(&1080u32.to_be_bytes());
        let mut shape = [0; 20];
        shape[..4].copy_from_slice(&[0, 1, 0, 1]);
        shape[12..16].copy_from_slice(&[0, 1, 0, 1]);
        cursor::encode_shape(7, 1, position, &shape)
    }

    #[test]
    fn cursor_records_can_be_split_or_coalesced() {
        let record = shape_record();
        let pair = record.repeat(2);
        for chunk in [1, 19, Envelope::SIZE, record.len() + 8, pair.len()] {
            let mut shapes = CursorShapes::default();
            let mut count = 0;
            for bytes in pair.chunks(chunk) {
                shapes
                    .receive(bytes, false, |received| {
                        assert_eq!(received, record);
                        count += 1;
                        true
                    })
                    .unwrap();
            }
            shapes.receive(&[], true, |_| unreachable!()).unwrap();
            assert_eq!(count, 2);
        }
    }

    #[test]
    fn rejects_truncated_invalid_and_oversized_cursor_records() {
        let record = shape_record();
        for size in [1, Envelope::SIZE, record.len() - 1] {
            let error = CursorShapes::default().receive(&record[..size], true, |_| unreachable!());
            assert!(error.is_err());
        }
        let mut invalid = record;
        invalid[25] = 255; // Unknown field in place of the wire ID.
        assert!(
            CursorShapes::default()
                .receive(&invalid, false, |_| unreachable!())
                .is_err()
        );
        invalid[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(
            CursorShapes::default()
                .receive(&invalid[..Envelope::SIZE], false, |_| unreachable!())
                .is_err()
        );
    }
}
