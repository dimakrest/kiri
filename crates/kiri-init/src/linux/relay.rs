//! Port forwarding, guest side: the host opens a vsock stream per client
//! connection, sends `ip[4] port[2]`, and the agent relays bytes between it
//! and a TCP connection to that address. Non-blocking, from the agent's poll
//! loop, with bounded buffers in each direction.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::sys;

/// vsock port the agent accepts forwarded connections on.
pub const PORT: u32 = 1025;
/// vsock port of the host's relay for UDP to `host.docker.internal`: one
/// connection per client address, the header of `HOST_VSOCK_PORT`'s
/// connections, then datagrams framed as `UDP_PORT`'s.
pub const HOST_UDP_VSOCK_PORT: u32 = kiri_proto::HOST_UDP_PORT;
/// Forwarded UDP: the same header, then datagrams framed as `u16 len | bytes`
/// both ways on one stream per client address.
pub const UDP_PORT: u32 = 1029;
/// Forwarded TCP as on `PORT`, but what the container sends comes back
/// framed as `u32 len | bytes`, and an empty frame is its end. The Mac
/// side learns the end from that frame, not from the stream's half-close:
/// Virtualization.framework drops a guest's vsock half-close that follows
/// data too closely (a few in a thousand under concurrent connections), and
/// the client then waits for an end that never comes.
pub const FRAMED_PORT: u32 = 1030;
/// Largest UDP payload.
const MAX_DATAGRAM: usize = 65_507;
const BUF: usize = 64 * 1024;

pub fn listen() -> io::Result<OwnedFd> {
    listen_vsock(PORT)
}

/// A non-blocking listener on `port` (vsock, or a unix socket on a Linux host).
pub fn listen_vsock(port: u32) -> io::Result<OwnedFd> {
    super::transport::listen(port)
}

/// How long a half-closed TCP relay may stay idle before it is retired. A
/// peer that only ACKs our FIN (FIN_WAIT2) is not obliged to send its own FIN,
/// so without this bound one client holds two descriptors forever until the
/// worker's RLIMIT_NOFILE starves every other connection (#1412).
pub const HALF_CLOSED_IDLE: Duration = Duration::from_secs(60);

/// Cap on concurrent relay sessions: two descriptors each, with room to
/// spare under the worker's raised descriptor limit. A single client that
/// opens connections faster than they close cannot take the whole worker.
const MAX_RELAYS: usize = 1024;

/// Throttle the "out of descriptors" warning so a busy loop cannot flood
/// the guest console.
static LAST_FD_WARN: AtomicU64 = AtomicU64::new(0);

/// Report descriptor exhaustion once every 30s: silently closing an accepted
/// client sends it an RST, and without this the guest console gives no clue.
fn note_fd_error(what: &str, e: &io::Error) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let last = LAST_FD_WARN.load(Ordering::Relaxed);
    if now.saturating_sub(last) < 30
        || LAST_FD_WARN.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_err()
    {
        return;
    }
    eprintln!("kiri-relay: {what}: {e} (descriptor limit; check RLIMIT_NOFILE and half-closed sessions)");
}

/// One direction of a relay.
struct Pipe {
    buf: Vec<u8>,
    /// The reading side reached EOF; once `buf` drains, shut the writer.
    eof: bool,
    shut: bool,
    /// Last time bytes moved in this direction, or EOF was read. The
    /// half-close deadline runs from the newer of the two directions.
    last_io: Instant,
}

impl Pipe {
    fn new() -> Pipe {
        Pipe { buf: Vec::with_capacity(BUF), eof: false, shut: false, last_io: Instant::now() }
    }
}

/// Maximum concurrent guest-to-host GPU bridge relays accepted by the VM agent
/// so a `--gpus` container cannot exhaust PID 1 descriptors or starve other relays.
pub const MAX_GPU_RELAYS: usize = 64;

/// Deadline for a non-blocking host vsock connect on a GPU bridge relay.
const HOST_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Relay {
    host: OwnedFd,
    target: Option<OwnedFd>,
    connected: bool,
    /// True while a non-blocking vsock `connect(2)` on `host` is still in flight.
    host_connecting: bool,
    /// True for GPU bridge relays (tracked against [`MAX_GPU_RELAYS`]).
    gpu_bridge: bool,
    header: Vec<u8>,
    /// host → container, container → host.
    up: Pipe,
    down: Pipe,
    pub dead: bool,
    udp: bool,
    /// The container's bytes go to the host in frames (`FRAMED_PORT`).
    framed: bool,
    /// A host-bound UDP session's `(client, bound_dst, loopback_port)` key so
    /// one client talking to multiple destination ports gets distinct sessions
    /// and direct packets to the relay port never reuse an existing session.
    udp_peer: Option<(std::net::SocketAddrV4, std::net::SocketAddrV4, u16)>,
}

pub fn listen_udp() -> io::Result<OwnedFd> {
    listen_vsock(UDP_PORT)
}

/// A forwarded UDP client: datagrams to and from `ip:port` in a container.
pub fn accept_udp(listener: &OwnedFd) -> Option<Relay> {
    accept(listener).map(|r| Relay { udp: true, ..r })
}

pub fn listen_framed() -> io::Result<OwnedFd> {
    listen_vsock(FRAMED_PORT)
}

/// A forwarded TCP client whose replies go back framed.
pub fn accept_framed(listener: &OwnedFd) -> Option<Relay> {
    accept(listener).map(|r| Relay { framed: true, ..r })
}

pub fn accept(listener: &OwnedFd) -> Option<Relay> {
    // SAFETY: accept4 on a listening socket we own; the fd is owned immediately.
    let fd = unsafe { libc::accept4(listener.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if !would_block(&e) {
            note_fd_error("accept forwarded client", &e);
        }
        return None;
    }
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    let host = unsafe { OwnedFd::from_raw_fd(fd) };
    Some(Relay { host, target: None, connected: false, host_connecting: false, gpu_bridge: false, header: Vec::with_capacity(6), up: Pipe::new(), down: Pipe::new(), dead: false, udp: false, framed: false, udp_peer: None })
}

fn read_into(fd: RawFd, buf: &mut Vec<u8>, max: usize) -> io::Result<usize> {
    let start = buf.len();
    let room = max - start;
    if room == 0 {
        return Ok(1); // not EOF; just full
    }
    buf.resize(start + room, 0);
    // SAFETY: reading into the spare part of a buffer we own.
    let n = unsafe { libc::read(fd, buf[start..].as_mut_ptr().cast(), room) };
    if n < 0 {
        buf.truncate(start);
        return Err(io::Error::last_os_error());
    }
    buf.truncate(start + n as usize);
    Ok(n as usize)
}

/// `read_into` as one frame for the host: `u32 len | bytes`. EOF adds the
/// empty frame that ends the stream.
fn read_frame_into(fd: RawFd, buf: &mut Vec<u8>, max: usize) -> io::Result<usize> {
    let start = buf.len();
    if max <= start + 4 {
        return Ok(1); // not EOF; just full
    }
    buf.resize(max, 0);
    // SAFETY: reading into the spare part of a buffer we own, after the frame's length.
    let n = unsafe { libc::read(fd, buf[start + 4..].as_mut_ptr().cast(), max - start - 4) };
    if n < 0 {
        buf.truncate(start);
        return Err(io::Error::last_os_error());
    }
    buf[start..start + 4].copy_from_slice(&(n as u32).to_be_bytes());
    buf.truncate(start + 4 + n as usize);
    Ok(n as usize)
}

fn write_from(fd: RawFd, buf: &mut Vec<u8>) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    // SAFETY: writing from a buffer we own.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.drain(..n as usize);
    Ok(())
}

fn would_block(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EAGAIN) | Some(libc::EINPROGRESS))
}

/// True when `fd`'s peer has closed its read side (full `close()` or
/// `SHUT_RDWR`, not merely `SHUT_WR`): on Linux `AF_UNIX` and `AF_VSOCK`,
/// `POLLHUP` fires only on full shutdown and a zero-byte `send` returns
/// `EPIPE` / `ECONNRESET` (#1412).
fn peer_closed(fd: RawFd) -> bool {
    let mut pfd = libc::pollfd { fd, events: 0, revents: 0 };
    // SAFETY: zero-timeout poll on a descriptor owned by the relay.
    if unsafe { libc::poll(&mut pfd, 1, 0) } > 0 && pfd.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
        return true;
    }
    // SAFETY: zero-length send with MSG_NOSIGNAL on a non-blocking socket we own.
    let n = unsafe { libc::send(fd, std::ptr::null(), 0, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT) };
    if n >= 0 {
        return false;
    }
    matches!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::EPIPE | libc::ECONNRESET | libc::ENOTCONN)
    )
}

/// Poll timeout cap (ms) when at least one relay is half-closed so a delayed
/// full close from the already-EOF peer is detected without polling a
/// zero-event descriptor (#1412).
pub const HALF_CLOSED_POLL_MS: libc::c_int = 250;

impl Relay {
    pub fn is_gpu_bridge(&self) -> bool {
        self.gpu_bridge
    }

    pub fn is_host_connecting(&self) -> bool {
        !self.dead && self.host_connecting
    }

    /// True while exactly one direction of a TCP/vsock relay has reached EOF
    /// and flushed, so the other peer's delayed full close needs bounded
    /// re-checking without registering a zero-event pollfd (#1412).
    pub fn is_half_closed(&self) -> bool {
        !self.dead && !self.udp && !self.host_connecting && self.target.is_some() && (self.up.shut != self.down.shut)
    }

    /// How long this relay has carried no bytes in either direction.
    pub fn idle(&self) -> Duration {
        self.up.last_io.max(self.down.last_io).elapsed()
    }

    /// Re-checks whether the already-EOF side of a half-closed relay has now
    /// closed its read half completely (e.g. delayed full close while the
    /// opposite side is silent), and retires the relay if so (#1412). A peer
    /// that never sends its own FIN must not keep both descriptors forever:
    /// once the half-closed relay has been idle long enough, close it too.
    pub fn poll_peer_close(&mut self) {
        if self.is_host_connecting() {
            if self.idle() >= HOST_CONNECT_TIMEOUT {
                self.dead = true;
            }
            return;
        }
        if !self.is_half_closed() {
            return;
        }
        if self.up.shut && peer_closed(self.host.as_raw_fd()) {
            self.dead = true;
        } else if self.down.shut
            && self.target.as_ref().is_some_and(|t| peer_closed(t.as_raw_fd()))
        {
            self.dead = true;
        } else if self.idle() >= HALF_CLOSED_IDLE {
            self.dead = true;
        }
    }

    /// (fd, events) pairs to poll for this relay.
    pub fn interest(&self, out: &mut Vec<libc::pollfd>) {
        if self.host_connecting {
            out.push(libc::pollfd { fd: self.host.as_raw_fd(), events: libc::POLLOUT, revents: 0 });
            return;
        }
        // Suppress host POLLIN while a non-blocking TCP connect is still in
        // flight: `try_step` returns early on `ENOTCONN` without draining
        // queued host bytes, so polling host POLLIN then would busy-spin (#1412).
        let host_ev = if self.udp && self.target.is_some() && !self.connected {
            libc::POLLOUT
        } else {
            (if self.target.is_none() || (self.connected && !self.up.eof && self.up.buf.len() < BUF) {
                libc::POLLIN
            } else {
                0
            }) | if self.down.buf.is_empty() { 0 } else { libc::POLLOUT }
        };
        // Never register a descriptor with `events == 0`: Linux `poll()` always
        // reports `POLLHUP` regardless of `events`, which busy-spins the loop
        // at 100% CPU on half-closed streams (#1412).
        if host_ev != 0 {
            out.push(libc::pollfd { fd: self.host.as_raw_fd(), events: host_ev, revents: 0 });
        }
        if let (Some(t), true) = (&self.target, self.udp) {
            if self.down.buf.len() + 2 + MAX_DATAGRAM <= BUF * 2 {
                out.push(libc::pollfd { fd: t.as_raw_fd(), events: libc::POLLIN, revents: 0 });
            }
            return;
        }
        if let Some(t) = &self.target {
            let down_cap = if self.framed { BUF.saturating_sub(4) } else { BUF };
            let ev = if !self.connected {
                libc::POLLOUT
            } else {
                (if !self.down.eof && self.down.buf.len() < down_cap { libc::POLLIN } else { 0 })
                    | if self.up.buf.is_empty() { 0 } else { libc::POLLOUT }
            };
            if ev != 0 {
                out.push(libc::pollfd { fd: t.as_raw_fd(), events: ev, revents: 0 });
            }
        }
    }

    pub fn owns(&self, fd: RawFd) -> bool {
        self.host.as_raw_fd() == fd || self.target.as_ref().is_some_and(|t| t.as_raw_fd() == fd)
    }

    /// The `(client, bound_dst, loopback_port)` key of a host-bound UDP session.
    pub fn udp_peer(&self) -> Option<(std::net::SocketAddrV4, std::net::SocketAddrV4, u16)> {
        self.udp_peer.filter(|_| self.udp)
    }

    /// A datagram of a UDP session's client that reached the listener, sent
    /// before the session's own socket existed: framed for the host, as if
    /// it had come through the socket. Dropped when the host is too far
    /// behind, as UDP may.
    pub fn feed_datagram(&mut self, datagram: &[u8]) {
        if 2 + datagram.len() <= BUF * 2 - self.down.buf.len() {
            self.down.buf.extend_from_slice(&(datagram.len() as u16).to_be_bytes());
            self.down.buf.extend_from_slice(datagram);
            self.down.last_io = Instant::now();
        }
    }

    /// Makes progress after poll; marks the relay dead when it is finished.
    pub fn step(&mut self) {
        if let Err(e) = self.try_step() {
            if !would_block(&e) {
                self.dead = true;
            }
        }
        if self.up.shut && self.down.shut {
            self.dead = true;
        }
    }

    fn try_step(&mut self) -> io::Result<()> {
        if self.host_connecting {
            if self.idle() >= HOST_CONNECT_TIMEOUT {
                self.dead = true;
                return Ok(());
            }
            let mut pfd = libc::pollfd { fd: self.host.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
            // SAFETY: polling an owned descriptor.
            if unsafe { libc::poll(&mut pfd, 1, 0) } <= 0 || pfd.revents & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) == 0 {
                return Ok(());
            }
            let mut err: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: SO_ERROR reads a c_int on an owned socket.
            if unsafe { libc::getsockopt(self.host.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ERROR, (&mut err as *mut libc::c_int).cast(), &mut len) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if err != 0 {
                return Err(io::Error::from_raw_os_error(err));
            }
            self.host_connecting = false;
            self.up.last_io = Instant::now();
            self.down.last_io = Instant::now();
        }
        if self.target.is_none() {
            // The header: where to connect.
            let need = 6 - self.header.len();
            let mut b = [0u8; 6];
            // SAFETY: reading into a local buffer.
            let n = unsafe { libc::read(self.host.as_raw_fd(), b.as_mut_ptr().cast(), need) };
            if n == 0 {
                self.dead = true;
                return Ok(());
            }
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            self.header.extend_from_slice(&b[..n as usize]);
            self.up.last_io = Instant::now();
            if self.header.len() < 6 {
                return Ok(());
            }
            let ip: [u8; 4] = self.header[..4].try_into().expect("4");
            let port = u16::from_be_bytes([self.header[4], self.header[5]]);
            if self.udp {
                self.target = Some(connect_udp(ip, port)?);
                self.connected = true;
            } else {
                self.target = Some(connect(ip, port)?);
            }
            self.down.last_io = Instant::now();
            return Ok(());
        }
        if self.udp {
            let target = self.target.as_ref().expect("checked").as_raw_fd();
            if !self.connected {
                drain_udp_target(target, &mut self.down);
                let mut pfd = libc::pollfd { fd: self.host.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
                // SAFETY: polling an owned descriptor.
                if unsafe { libc::poll(&mut pfd, 1, 0) } <= 0 || pfd.revents & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) == 0 {
                    return Ok(());
                }
                let mut err: libc::c_int = 0;
                let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY: SO_ERROR reads a c_int on an owned socket.
                if unsafe { libc::getsockopt(self.host.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ERROR, (&mut err as *mut libc::c_int).cast(), &mut len) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                if err != 0 {
                    return Err(io::Error::from_raw_os_error(err));
                }
                self.connected = true;
            }
            return udp_step(self.host.as_raw_fd(), target, &mut self.up, &mut self.down);
        }
        let target = self.target.as_ref().expect("checked").as_raw_fd();
        if !self.connected {
            let mut err: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as u32;
            // SAFETY: reading SO_ERROR into a local int.
            unsafe { libc::getsockopt(target, libc::SOL_SOCKET, libc::SO_ERROR, (&mut err as *mut libc::c_int).cast(), &mut len) };
            if err == libc::EINPROGRESS || err == libc::EALREADY {
                return Ok(());
            }
            if err != 0 {
                self.dead = true; // refused: the client sees its connection close
                return Ok(());
            }
            // Writable without error means connected; one quick probe tells
            // a still-pending connect apart.
            // SAFETY: plain getpeername into a local buffer.
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut sl = std::mem::size_of::<libc::sockaddr_in>() as u32;
            if unsafe { libc::getpeername(target, (&mut sa as *mut libc::sockaddr_in).cast(), &mut sl) } != 0 {
                return Ok(());
            }
            self.connected = true;
            self.down.last_io = Instant::now();
        }
        let host = self.host.as_raw_fd();
        pump(host, target, &mut self.up, false)?;
        pump(target, host, &mut self.down, self.framed)?;
        // When either peer has fully closed its socket (e.g. macOS host closing
        // `VZVirtioSocketConnection` after target EOF, or a container resetting
        // its connection) and all bytes from that side have drained, nothing
        // sent back can ever be delivered: retire the relay cleanly instead of
        // holding both descriptors open (#1412).
        if (self.up.shut && peer_closed(host)) || (self.down.shut && peer_closed(target)) {
            self.dead = true;
        }
        Ok(())
    }
}

/// Moves bytes from `from` to `to` through `pipe`, passing EOF on as a
/// half-close once everything read has been written.
fn pump(from: RawFd, to: RawFd, pipe: &mut Pipe, framed: bool) -> io::Result<()> {
    let cap = if framed { BUF.saturating_sub(4) } else { BUF };
    if !pipe.eof && pipe.buf.len() < cap {
        let read = if framed { read_frame_into(from, &mut pipe.buf, BUF) } else { read_into(from, &mut pipe.buf, BUF) };
        let mut moved = false;
        match read {
            Ok(0) => { pipe.eof = true; moved = true; }
            Ok(_) => moved = true,
            Err(e) if would_block(&e) => {}
            Err(e) => return Err(e),
        }
        if moved {
            pipe.last_io = Instant::now();
        }
    }
    let before = pipe.buf.len();
    match write_from(to, &mut pipe.buf) {
        Ok(()) => {}
        Err(e) if would_block(&e) => {}
        Err(e) => return Err(e),
    }
    if pipe.buf.len() != before {
        pipe.last_io = Instant::now();
    }
    if pipe.eof && pipe.buf.is_empty() && !pipe.shut {
        // SAFETY: half-closing a socket we own.
        unsafe { libc::shutdown(to, libc::SHUT_WR) };
        pipe.shut = true;
    }
    Ok(())
}

/// Frames from the host become datagrams; datagrams become frames. A full
/// socket buffer drops datagrams, as UDP may.
fn drain_udp_target(target: RawFd, down: &mut Pipe) {
    let mut d = [0u8; MAX_DATAGRAM];
    while down.buf.len() + 2 + MAX_DATAGRAM <= BUF * 2 {
        // SAFETY: receiving into a local buffer.
        let n = unsafe { libc::recv(target, d.as_mut_ptr().cast(), d.len(), libc::MSG_DONTWAIT) };
        if n < 0 {
            break; // EAGAIN, or ECONNREFUSED from an ICMP: nothing to pass on
        }
        down.buf.extend_from_slice(&(n as u16).to_be_bytes());
        down.buf.extend_from_slice(&d[..n as usize]);
        down.last_io = Instant::now();
    }
}

fn udp_step(host: RawFd, target: RawFd, up: &mut Pipe, down: &mut Pipe) -> io::Result<()> {
    if !up.eof && up.buf.len() < BUF {
        match read_into(host, &mut up.buf, BUF) {
            Ok(0) => { up.eof = true; up.last_io = Instant::now(); }
            Ok(_) => up.last_io = Instant::now(),
            Err(e) if would_block(&e) => {}
            Err(e) => return Err(e),
        }
    }
    while up.buf.len() >= 2 {
        let len = u16::from_be_bytes([up.buf[0], up.buf[1]]) as usize;
        // A frame that can never fit the buffer would stop the relay for
        // good: it ends the session instead.
        if 2 + len > BUF {
            up.shut = true;
            down.shut = true;
            return Err(io::Error::new(io::ErrorKind::InvalidData, "a datagram frame longer than the relay's buffer"));
        }
        if up.buf.len() < 2 + len {
            break;
        }
        // SAFETY: sending from a buffer we own on a connected socket.
        unsafe { libc::send(target, up.buf[2..].as_ptr().cast(), len, libc::MSG_DONTWAIT) };
        up.buf.drain(..2 + len);
        up.last_io = Instant::now();
    }
    if up.eof {
        // The host ended the session (idle, or the client went away).
        up.shut = true;
        down.shut = true;
        return Ok(());
    }
    drain_udp_target(target, down);
    let before = down.buf.len();
    let out = match write_from(host, &mut down.buf) {
        Ok(()) => Ok(()),
        Err(e) if would_block(&e) => Ok(()),
        Err(e) => Err(e),
    };
    if down.buf.len() != before {
        down.last_io = Instant::now();
    }
    out
}

fn connect_udp(ip: [u8; 4], port: u16) -> io::Result<OwnedFd> {
    // SAFETY: plain socket setup; the fd is owned immediately.
    unsafe {
        let fd = sys::check(libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) as _, "socket")?;
        let sock = OwnedFd::from_raw_fd(fd as RawFd);
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        a.sin_port = port.to_be();
        a.sin_addr.s_addr = u32::from_ne_bytes(ip);
        sys::check(libc::connect(sock.as_raw_fd(), (&a as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32) as _, "connect")?;
        Ok(sock)
    }
}

fn connect(ip: [u8; 4], port: u16) -> io::Result<OwnedFd> {
    // SAFETY: plain non-blocking connect; the fd is owned immediately.
    unsafe {
        let fd = sys::check(libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) as _, "socket")?;
        let sock = OwnedFd::from_raw_fd(fd as RawFd);
        let one: libc::c_int = 1;
        libc::setsockopt(sock.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_NODELAY, (&one as *const libc::c_int).cast(), 4);
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        a.sin_port = port.to_be();
        a.sin_addr.s_addr = u32::from_ne_bytes(ip);
        let r = libc::connect(sock.as_raw_fd(), (&a as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32);
        if r != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(e);
            }
        }
        Ok(sock)
    }
}

/// The reverse direction, for `host.docker.internal` and loopback-published
/// ports: TCP connections a container makes to the reserved host address or
/// (from the VM itself) to a port published on the Mac's loopback (`127.0.0.1`
/// or `::1`) are redirected here. Dual-stack (`[::]` with `IPV6_V6ONLY = 0`),
/// falling back to `AF_INET` only if the kernel has no IPv6.
pub fn listen_host_bound(port: u16) -> io::Result<OwnedFd> {
    // SAFETY: plain socket setup; the fd is owned immediately.
    unsafe {
        let fd = libc::socket(libc::AF_INET6, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0);
        if fd >= 0 {
            let sock = OwnedFd::from_raw_fd(fd as RawFd);
            let zero: libc::c_int = 0;
            sys::check(libc::setsockopt(sock.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, (&zero as *const libc::c_int).cast(), 4) as _, "v6only")?;
            let one: libc::c_int = 1;
            libc::setsockopt(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, (&one as *const libc::c_int).cast(), 4);
            let mut a: libc::sockaddr_in6 = std::mem::zeroed();
            a.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            a.sin6_port = port.to_be();
            sys::check(libc::bind(sock.as_raw_fd(), (&a as *const libc::sockaddr_in6).cast(), std::mem::size_of::<libc::sockaddr_in6>() as u32) as _, "bind")?;
            sys::check(libc::listen(sock.as_raw_fd(), 128) as _, "listen")?;
            return Ok(sock);
        }
        let fd = sys::check(libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) as _, "socket")?;
        let sock = OwnedFd::from_raw_fd(fd as RawFd);
        let one: libc::c_int = 1;
        libc::setsockopt(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, (&one as *const libc::c_int).cast(), 4);
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        a.sin_port = port.to_be();
        sys::check(libc::bind(sock.as_raw_fd(), (&a as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32) as _, "bind")?;
        sys::check(libc::listen(sock.as_raw_fd(), 128) as _, "listen")?;
        Ok(sock)
    }
}

/// The host side listens on this vsock port for host-bound connections.
pub const HOST_VSOCK_PORT: u32 = 1026;
/// The host side listens on this vsock port for outbound TCP connections
/// redirected from containers (split-tunnel VPN routes, network extensions).
pub const EGRESS_VSOCK_PORT: u32 = kiri_proto::EGRESS_TCP_PORT;

/// Whether a redirected container connection's original destination may be
/// sent to the host egress dialer: never loopback, unspecified, link-local,
/// multicast/reserved, port 0, or `host.docker.internal` (which has its own
/// listener).
pub fn egress_dst_allowed(ip: [u8; 4], port: u16, host_addr: [u8; 4]) -> bool {
    port != 0
        && ip[0] != 0
        && ip[0] != 127
        && !(ip[0] == 169 && ip[1] == 254)
        && ip[0] < 224
        && ip != host_addr
}

/// Accepts one connection redirected by an egress route rule, reads the
/// original IPv4 destination and port via `SO_ORIGINAL_DST`, dials the host on
/// `EGRESS_VSOCK_PORT` with `ip[4] port[2]`, and returns a relay between the
/// two. Direct connections not redirected by netfilter are dropped by
/// `host_relay_guard` in the input chain and rejected here if their
/// destination is local or forbidden.
pub fn accept_egress_with(
    listener: &OwnedFd,
    host_addr: [u8; 4],
    dial: impl FnOnce() -> io::Result<OwnedFd>,
) -> Option<Relay> {
    // SAFETY: accept4 on a listening socket we own; the fd is owned immediately.
    let fd = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if !would_block(&e) {
            note_fd_error("accept egress client", &e);
        }
        return None;
    }
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    let client = unsafe { OwnedFd::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    // SAFETY: setting TCP_NODELAY on a stream socket we own.
    unsafe {
        libc::setsockopt(
            client.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&one as *const libc::c_int).cast(),
            4,
        );
    }
    // SAFETY: SO_ORIGINAL_DST fills a sockaddr_in with the pre-redirect destination.
    let (ip, port) = unsafe {
        let mut dst: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as u32;
        const SO_ORIGINAL_DST: libc::c_int = 80;
        if libc::getsockopt(
            client.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&mut dst as *mut libc::sockaddr_in).cast(),
            &mut len,
        ) != 0
        {
            return Some(Relay::dead_one(client));
        }
        let mut local: libc::sockaddr_in = std::mem::zeroed();
        let mut local_len = std::mem::size_of::<libc::sockaddr_in>() as u32;
        if libc::getsockname(
            listener.as_raw_fd(),
            (&mut local as *mut libc::sockaddr_in).cast(),
            &mut local_len,
        ) == 0
            && dst.sin_port == local.sin_port
            && (dst.sin_addr.s_addr == local.sin_addr.s_addr || local.sin_addr.s_addr == 0)
        {
            // A direct non-redirected connection to the listener's own port has
            // SO_ORIGINAL_DST equal to the socket's local endpoint; reject it
            // if the port matches and the IP is one of this machine's own.
            let mut own: libc::sockaddr_in = std::mem::zeroed();
            let mut own_len = std::mem::size_of::<libc::sockaddr_in>() as u32;
            if libc::getsockname(
                client.as_raw_fd(),
                (&mut own as *mut libc::sockaddr_in).cast(),
                &mut own_len,
            ) == 0
                && dst.sin_addr.s_addr == own.sin_addr.s_addr
            {
                return Some(Relay::dead_one(client));
            }
        }
        (dst.sin_addr.s_addr.to_ne_bytes(), u16::from_be(dst.sin_port))
    };
    if !egress_dst_allowed(ip, port, host_addr) {
        return Some(Relay::dead_one(client));
    }
    let host = match dial() {
        Ok(host) => host,
        Err(e) => {
            note_fd_error("egress dial", &e);
            return Some(Relay::dead_one(client));
        }
    };
    let mut header = [ip[0], ip[1], ip[2], ip[3], 0, 0];
    header[4..].copy_from_slice(&port.to_be_bytes());
    // SAFETY: a 6-byte write to a just-connected stream; the socket buffer is empty.
    if unsafe { libc::write(host.as_raw_fd(), header.as_ptr().cast(), 6) } != 6 {
        return Some(Relay::dead_one(client));
    }
    if sys::set_nonblocking(host.as_raw_fd()).is_err() {
        return Some(Relay::dead_one(client));
    }
    Some(Relay {
        host,
        target: Some(client),
        connected: true,
        host_connecting: false,
        gpu_bridge: false,
        header: Vec::new(),
        up: Pipe::new(),
        down: Pipe::new(),
        dead: false,
        udp: false,
        framed: false,
        udp_peer: None,
    })
}

/// Accepts one redirected connection, finds the port the container meant,
/// dials the Mac and returns a relay between the two. Only connections that
/// were redirected from `host_addr`, or from 127.0.0.1 / ::1 on another port
/// (a port published on the Mac's loopback, which only the VM's own output
/// chain redirects), are relayed: one made to the listener directly (from
/// the LAN, or from a `--network host` container dialling `127.0.0.1:relay_port`
/// or `[::1]:relay_port`) would reach the host's loopback.
pub fn accept_host_bound_with(
    listener: &OwnedFd,
    host_addr: [u8; 4],
    relay_port: u16,
    dial: impl FnOnce() -> io::Result<OwnedFd>,
) -> Option<Relay> {
    // SAFETY: accept4 on a listening socket we own; the fd is owned immediately.
    let fd = unsafe { libc::accept4(listener.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if !would_block(&e) {
            note_fd_error("accept host-bound client", &e);
        }
        return None;
    }
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    let client = unsafe { OwnedFd::from_raw_fd(fd) };
    let Some(port) = original_dst_port(client.as_raw_fd(), host_addr, relay_port) else {
        return Some(Relay::dead_one(client));
    };
    let host = match dial() {
        Ok(host) => host,
        Err(e) => {
            note_fd_error("host-bound dial", &e);
            return Some(Relay::dead_one(client));
        }
    };
    // The Mac connects to its own loopback: services bound to 127.0.0.1 work.
    let mut header = [127, 0, 0, 1, 0, 0];
    header[4..].copy_from_slice(&port.to_be_bytes());
    // SAFETY: a 6-byte write to a just-connected stream; the socket buffer is empty.
    if unsafe { libc::write(host.as_raw_fd(), header.as_ptr().cast(), 6) } != 6 {
        return Some(Relay::dead_one(client));
    }
    if sys::set_nonblocking(host.as_raw_fd()).is_err() {
        return Some(Relay::dead_one(client));
    }
    Some(Relay {
        host,
        target: Some(client),
        connected: true,
        host_connecting: false,
        gpu_bridge: false,
        header: Vec::new(),
        up: Pipe::new(),
        down: Pipe::new(),
        dead: false,
        udp: false,
        framed: false,
        udp_peer: None,
    })
}

/// Pre-redirect destination port of an accepted `host_bound` connection, if
/// it came from one of Kiri's IPv4 (`SOL_IP` / `SO_ORIGINAL_DST`) or IPv6
/// (`SOL_IPV6` / `IP6T_SO_ORIGINAL_DST`) redirect rules.
fn original_dst_port(fd: RawFd, host_addr: [u8; 4], relay_port: u16) -> Option<u16> {
    const SO_ORIGINAL_DST: libc::c_int = 80; // also IP6T_SO_ORIGINAL_DST on SOL_IPV6
    // SAFETY: SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST fill sockaddr_in / sockaddr_in6.
    unsafe {
        let mut dst: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as u32;
        if libc::getsockopt(fd, libc::SOL_IP, SO_ORIGINAL_DST, (&mut dst as *mut libc::sockaddr_in).cast(), &mut len) == 0 {
            let dst_port = u16::from_be(dst.sin_port);
            return redirected_from(dst.sin_addr.s_addr.to_ne_bytes(), dst_port, host_addr, relay_port).then_some(dst_port);
        }
        let mut dst6: libc::sockaddr_in6 = std::mem::zeroed();
        let mut len6 = std::mem::size_of::<libc::sockaddr_in6>() as u32;
        if libc::getsockopt(fd, libc::SOL_IPV6, SO_ORIGINAL_DST, (&mut dst6 as *mut libc::sockaddr_in6).cast(), &mut len6) == 0 {
            let dst_port = u16::from_be(dst6.sin6_port);
            return redirected_from6(dst6.sin6_addr.s6_addr, dst_port, relay_port).then_some(dst_port);
        }
        None
    }
}

/// Whether a host-bound connection's original destination is one the
/// redirect rules send to the relay: the host's reserved address, or the
/// VM's loopback on another port (published ports only, see
/// `loopback_published_rule`; `relay_port` itself on 127.0.0.1 is
/// indistinguishable from a direct, non-redirected connection).
fn redirected_from(dst: [u8; 4], dst_port: u16, host_addr: [u8; 4], relay_port: u16) -> bool {
    dst == host_addr || (dst == super::netlink::LOOPBACK && dst_port != relay_port)
}

/// The IPv6 counterpart of `redirected_from`: the VM's `::1` loopback on a
/// published port (`loopback_published_rule6`), never `relay_port` itself or
/// any other IPv6 address.
fn redirected_from6(dst: [u8; 16], dst_port: u16, relay_port: u16) -> bool {
    dst == super::netlink::LOOPBACK6 && dst_port != relay_port
}

fn dial_host(port: u32) -> io::Result<OwnedFd> {
    super::transport::dial(port)
}

impl Relay {
    /// A client relayed to the host's vsock `port`, after a first `header`
    /// the host reads before the client's bytes.
    pub fn to_host(client: OwnedFd, port: u32, header: &[u8]) -> Relay {
        let Ok(host) = dial_host(port) else { return Relay::dead_one(client) };
        // SAFETY: a short write to a just-connected stream; its buffer is empty.
        if unsafe { libc::write(host.as_raw_fd(), header.as_ptr().cast(), header.len()) } != header.len() as isize {
            return Relay::dead_one(client);
        }
        if sys::set_nonblocking(host.as_raw_fd()).is_err() {
            return Relay::dead_one(client);
        }
        Relay { host, target: Some(client), connected: true, host_connecting: false, gpu_bridge: false, header: Vec::new(), up: Pipe::new(), down: Pipe::new(), dead: false, udp: false, framed: false, udp_peer: None }
    }

    /// A relay that only exists to close `fd` on the next sweep.
    pub fn dead_one(fd: OwnedFd) -> Relay {
        Relay { host: fd, target: None, connected: false, host_connecting: false, gpu_bridge: false, header: Vec::new(), up: Pipe::new(), down: Pipe::new(), dead: true, udp: false, framed: false, udp_peer: None }
    }
}

/// SSH agent forwarding: containers that mount this socket reach the Mac's
/// SSH agent. Each connection is relayed over vsock; keys never leave the Mac.
pub const SSH_AGENT_SOCK: &str = "/run/host-services/ssh-auth.sock";
/// The same socket on a Linux host: under Kiri's own runtime directory, not
/// the host's /run/host-services, which Docker Desktop for Linux also uses
/// for its docker.proxy.sock. Creating that directory root 0700 stopped
/// Docker Desktop from starting (#420), so on a host process the agent
/// never creates or chmods it.
pub const HOST_SSH_AGENT_SOCK: &str = "/run/kiri/host-services/ssh-auth.sock";
pub const SSH_VSOCK_PORT: u32 = 1027;

/// Where the agent listens for SSH agent connections: the VM's
/// /run/host-services, or Kiri's own directory on a Linux host.
fn ssh_agent_sock() -> &'static str {
    ssh_agent_sock_for(super::transport::is_host_process())
}

fn ssh_agent_sock_for(host_process: bool) -> &'static str {
    if host_process { HOST_SSH_AGENT_SOCK } else { SSH_AGENT_SOCK }
}

pub fn listen_ssh_agent() -> io::Result<OwnedFd> {
    listen_ssh_agent_at(ssh_agent_sock())
}

fn listen_ssh_agent_at(sock_path: &str) -> io::Result<OwnedFd> {
    listen_host_relay_sock(sock_path, 0o777)
}

/// GPU socket relay on macOS Apple Silicon (#356): lives in a root-only `0700`
/// directory inside the VM and is bind-mounted ONLY into containers created
/// with `--gpus`.
pub const GPU_BRIDGE_SOCK: &str = kiri_proto::GPU_BRIDGE_GUEST_SOCK;
pub const GPU_VSOCK_PORT: u32 = kiri_proto::GPU_BRIDGE_PORT;

pub fn listen_gpu_bridge() -> io::Result<OwnedFd> {
    listen_host_relay_sock(GPU_BRIDGE_SOCK, 0o666)
}

fn listen_host_relay_sock(sock_path: &str, mode: libc::mode_t) -> io::Result<OwnedFd> {
    use std::os::unix::fs::DirBuilderExt;
    let (dir, sock_name) = match sock_path.rsplit_once('/') {
        Some((d, name)) if !name.is_empty() => (if d.is_empty() { "/" } else { d }, name),
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid socket path: {sock_path}"))),
    };
    if let Some((parent, _)) = dir.rsplit_once('/')
        && !parent.is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    // SAFETY: plain unix socket setup against a directory fd opened with O_NOFOLLOW; fds are owned immediately.
    unsafe {
        // The socket below is 0777 for any user in a container. This
        // directory is the agent's own (the VM's /run/host-services, or
        // Kiri's /run/kiri/host-services on a Linux host), so only root,
        // which bind-mounts the socket into containers, may reach it by path.
        // Opened with O_DIRECTORY | O_NOFOLLOW before unlinking or binding so
        // a symlink there is refused without touching its target.
        let dir_c = std::ffi::CString::new(dir).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in directory path"))?;
        let sock_c = std::ffi::CString::new(sock_name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in socket name"))?;
        let dfd = sys::check(
            libc::open(dir_c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) as _,
            &format!("open {dir}"),
        )?;
        let dfd = OwnedFd::from_raw_fd(dfd as RawFd);
        if libc::geteuid() == 0 {
            sys::check(libc::fchown(dfd.as_raw_fd(), 0, 0) as _, &format!("chown {dir}"))?;
        }
        sys::check(libc::fchmod(dfd.as_raw_fd(), 0o700) as _, &format!("chmod {dir}"))?;
        if libc::unlinkat(dfd.as_raw_fd(), sock_c.as_ptr(), 0) != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ENOENT) {
                return Err(e);
            }
        }
        let mut a: libc::sockaddr_un = std::mem::zeroed();
        a.sun_family = libc::AF_UNIX as libc::sa_family_t;
        if sock_path.len() >= a.sun_path.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("socket path too long: {sock_path}")));
        }
        let proc_dir = format!("/proc/self/fd/{}", dfd.as_raw_fd());
        let proc_sock = format!("{proc_dir}/{sock_name}");
        let bind_path = if proc_sock.len() < a.sun_path.len() && std::path::Path::new(&proc_dir).exists() {
            proc_sock.as_str()
        } else {
            sock_path
        };
        for (d, s) in a.sun_path.iter_mut().zip(bind_path.bytes()) {
            *d = s as libc::c_char;
        }
        let fd = sys::check(libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) as _, "socket")?;
        let sock = OwnedFd::from_raw_fd(fd as RawFd);
        sys::check(libc::bind(sock.as_raw_fd(), (&a as *const libc::sockaddr_un).cast(), std::mem::size_of::<libc::sockaddr_un>() as u32) as _, "bind")?;
        // Any user in a container that was given this bind mount may connect.
        sys::check(libc::fchmodat(dfd.as_raw_fd(), sock_c.as_ptr(), mode, 0) as _, &format!("chmod {sock_path}"))?;
        sys::check(libc::listen(sock.as_raw_fd(), 64) as _, "listen")?;
        Ok(sock)
    }
}

pub fn accept_ssh_agent(listener: &OwnedFd) -> Option<Relay> {
    accept_unix_vsock(listener, SSH_VSOCK_PORT, false)
}

pub fn accept_gpu_bridge(listener: &OwnedFd) -> Option<Relay> {
    accept_unix_vsock(listener, GPU_VSOCK_PORT, true)
}

fn accept_unix_vsock(listener: &OwnedFd, vsock_port: u32, gpu_bridge: bool) -> Option<Relay> {
    // SAFETY: accept4 on a listening socket we own; the fd is owned immediately.
    let fd = unsafe { libc::accept4(listener.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if !would_block(&e) {
            note_fd_error(if gpu_bridge { "accept gpu bridge" } else { "accept ssh agent" }, &e);
        }
        return None;
    }
    // SAFETY: fresh descriptor.
    let client = unsafe { OwnedFd::from_raw_fd(fd) };
    let (host, host_connecting) = if gpu_bridge {
        match super::transport::dial_nonblock(vsock_port) {
            Ok(pair) => pair,
            Err(e) => {
                note_fd_error("gpu bridge dial", &e);
                return Some(Relay::dead_one(client));
            }
        }
    } else {
        let Ok(host) = dial_host(vsock_port) else { return Some(Relay::dead_one(client)) };
        if sys::set_nonblocking(host.as_raw_fd()).is_err() {
            return Some(Relay::dead_one(client));
        }
        (host, false)
    };
    Some(Relay {
        host,
        target: Some(client),
        connected: true,
        host_connecting,
        gpu_bridge,
        header: Vec::new(),
        up: Pipe::new(),
        down: Pipe::new(),
        dead: false,
        udp: false,
        framed: false,
        udp_peer: None,
    })
}

/// The engine's own API, for containers that mount the docker socket
/// (Testcontainers' Ryuk, CI runners): crates/kiri/src/daemon/binds.rs
/// mounts this socket for `/var/run/docker.sock`, and each connection is
/// relayed over vsock to the daemon on the Mac. In the VM only: on a Linux
/// host containers mount the daemon's socket itself.
pub const ENGINE_SOCK: &str = "/run/host-services/docker.sock";
pub const ENGINE_VSOCK_PORT: u32 = 1036;

pub fn listen_engine() -> io::Result<OwnedFd> {
    listen_unix(ENGINE_SOCK)
}

/// A listening unix socket at `path` (in /run/host-services) for containers
/// that are given it: 0660, root in a container that mounts it.
pub fn listen_unix(path: &str) -> io::Result<OwnedFd> {
    std::fs::create_dir_all("/run/host-services")?;
    let _ = std::fs::remove_file(path);
    // SAFETY: plain unix socket setup; the fd is owned immediately.
    unsafe {
        let fd = sys::check(libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) as _, "socket")?;
        let sock = OwnedFd::from_raw_fd(fd as RawFd);
        let mut a: libc::sockaddr_un = std::mem::zeroed();
        a.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (d, s) in a.sun_path.iter_mut().zip(path.bytes()) {
            *d = s as libc::c_char;
        }
        sys::check(libc::bind(sock.as_raw_fd(), (&a as *const libc::sockaddr_un).cast(), std::mem::size_of::<libc::sockaddr_un>() as u32) as _, "bind")?;
        // root in a container that was given it, as Docker's root:docker 0660.
        let path = std::ffi::CString::new(path).map_err(|_| io::Error::other("NUL in path"))?;
        libc::chmod(path.as_ptr(), 0o660);
        sys::check(libc::listen(sock.as_raw_fd(), 64) as _, "listen")?;
        Ok(sock)
    }
}

pub fn accept_engine(listener: &OwnedFd) -> Option<Relay> {
    // SAFETY: accept4 on a listening socket we own; the fd is owned immediately.
    let fd = unsafe { libc::accept4(listener.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    // SAFETY: fresh descriptor.
    let client = unsafe { OwnedFd::from_raw_fd(fd) };
    let Ok(host) = dial_host(ENGINE_VSOCK_PORT) else { return Some(Relay::dead_one(client)) };
    if sys::set_nonblocking(host.as_raw_fd()).is_err() {
        return Some(Relay::dead_one(client));
    }
    Some(Relay { host, target: Some(client), connected: true, host_connecting: false, gpu_bridge: false, header: Vec::new(), up: Pipe::new(), down: Pipe::new(), dead: false, udp: false, framed: false, udp_peer: None })
}

/// The agent's listener for datagrams to the host's address in the VM, on
/// the TCP listener's port: a transparent socket (`IP_TRANSPARENT`: it will
/// bind addresses that are not its own) bound to every address, told each
/// datagram's destination by `IP_RECVORIGDSTADDR`. `SO_REUSEADDR`: each
/// session's socket binds an address and port another session's socket has
/// too (another client of the same host port, and the listener itself).
pub fn listen_host_udp(port: u16) -> io::Result<OwnedFd> {
    let sock = host_udp_socket()?;
    // SAFETY: binding a socket we own to the wildcard address, and setting a socket option on it.
    unsafe {
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        a.sin_port = port.to_be();
        sys::check(libc::bind(sock.as_raw_fd(), (&a as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32) as _, "bind")?;
        let one: libc::c_int = 1;
        sys::check(libc::setsockopt(sock.as_raw_fd(), libc::IPPROTO_IP, libc::IP_RECVORIGDSTADDR, (&one as *const libc::c_int).cast(), 4) as _, "IP_RECVORIGDSTADDR")?;
    }
    Ok(sock)
}

/// A non-blocking UDP socket with `IP_TRANSPARENT` and `SO_REUSEADDR` (see
/// `listen_host_udp`).
fn host_udp_socket() -> io::Result<OwnedFd> {
    // SAFETY: plain socket creation; the fd is owned immediately, then two socket options are set on it.
    unsafe {
        let fd = sys::check(libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, libc::IPPROTO_UDP as i32) as _, "socket")?;
        let sock = OwnedFd::from_raw_fd(fd as RawFd);
        let one: libc::c_int = 1;
        sys::check(libc::setsockopt(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, (&one as *const libc::c_int).cast(), 4) as _, "SO_REUSEADDR")?;
        sys::check(libc::setsockopt(sock.as_raw_fd(), libc::IPPROTO_IP, libc::IP_TRANSPARENT, (&one as *const libc::c_int).cast(), 4) as _, "IP_TRANSPARENT")?;
        Ok(sock)
    }
}

fn sockaddr4(addr: std::net::SocketAddrV4) -> libc::sockaddr_in {
    // SAFETY: a sockaddr_in is plain data; all-zero is valid before filling it in.
    let mut a: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    a.sin_family = libc::AF_INET as libc::sa_family_t;
    a.sin_port = addr.port().to_be();
    a.sin_addr.s_addr = u32::from_ne_bytes(addr.ip().octets());
    a
}

/// A session's socket: bound to the address its client's first datagram
/// arrived at, and connected to the client. The replies leave from that
/// address, the one the client dialled, and the kernel delivers the client's
/// next datagrams to it rather than to the listener.
fn host_udp_session(addr: std::net::SocketAddrV4, peer: std::net::SocketAddrV4) -> io::Result<OwnedFd> {
    let sock = host_udp_socket()?;
    // SAFETY: bind and connect on a socket we own, with a sockaddr each of whose size is passed along.
    unsafe {
        sys::check(libc::bind(sock.as_raw_fd(), (&sockaddr4(addr) as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32) as _, "bind host udp session")?;
        sys::check(libc::connect(sock.as_raw_fd(), (&sockaddr4(peer) as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32) as _, "connect")?;
    }
    Ok(sock)
}

/// One datagram of `fd` with where it came from, and for the listener where
/// it was sent to (`IP_RECVORIGDSTADDR`, as the packet carries it): the host
/// address for a datagram tproxy took, the listener's own for one the output
/// chain redirected. `None` when nothing is queued.
fn recv_datagram(fd: RawFd, buf: &mut [u8]) -> io::Result<Option<(usize, std::net::SocketAddrV4, Option<std::net::SocketAddrV4>)>> {
    // SAFETY: recvmsg into a buffer we own; the name and control buffers are local, each with its size passed along.
    unsafe {
        let mut from: libc::sockaddr_in = std::mem::zeroed();
        let mut control = [0u8; 64];
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = (&mut from as *mut libc::sockaddr_in).cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as u32;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        // socklen_t on musl, size_t on glibc: let the target decide.
        msg.msg_controllen = control.len() as _;
        let n = libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT);
        if n < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::WouldBlock { Ok(None) } else { Err(e) };
        }
        let addr = |s: libc::sockaddr_in| std::net::SocketAddrV4::new(std::net::Ipv4Addr::from(s.sin_addr.s_addr.to_ne_bytes()), u16::from_be(s.sin_port));
        let mut dst = None;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::IPPROTO_IP && (*cmsg).cmsg_type == libc::IP_RECVORIGDSTADDR {
                dst = Some(addr(std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::sockaddr_in>())));
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        Ok(Some((n as usize, addr(from), dst)))
    }
}

/// The listener of `listen_host_udp` in the worker's loop. Each client's
/// first datagram opens a session: a stream to the host's relay for its
/// datagrams and replies, and a socket of its own (see `host_udp_session`)
/// that takes the client's next datagrams. A datagram of a client that has a
/// session, on the listener because it was sent before the session's socket
/// existed, is handed to that session.
struct HostUdp<'a> {
    listener: &'a OwnedFd,
    host_addr: [u8; 4],
    relay_port: u16,
    buf: Vec<u8>,
}

impl HostUdp<'_> {
    /// The port of the Mac's loopback a datagram to the listener was
    /// sent to. At the host address (tproxy) it is the port the client
    /// dialled; at the listener's own port (the VM's datagrams, redirected
    /// by the output chain) it is conntrack's to say. Anything else, a
    /// datagram sent straight to the listener, would be a way past the rules
    /// to the Mac's loopback: refused, as a direct TCP connection is.
    fn loopback_port(&self, dst: std::net::SocketAddrV4, peer: std::net::SocketAddrV4) -> Option<u16> {
        let (ip, port) = (dst.ip().octets(), dst.port());
        let port = if ip == self.host_addr {
            port
        } else if port == self.relay_port {
            let Some((was_ip, was_port)) = super::netlink::redirected_dst((ip, port), (peer.ip().octets(), peer.port())).ok().flatten() else {
                return None;
            };
            if was_ip != self.host_addr {
                return None;
            }
            was_port
        } else {
            return None;
        };
        (port != self.relay_port).then_some(port)
    }

    fn take(&mut self, relays: &mut Vec<Relay>, dial: &mut impl FnMut() -> io::Result<(OwnedFd, bool)>) {
        // Cap UDP listener work per poll tick so a UDP flood cannot starve TCP
        // relays, ICMP relays, or shutdown signals.
        const MAX_UDP_PER_TICK: usize = 64;
        for _ in 0..MAX_UDP_PER_TICK {
            let (n, peer, dst) = match recv_datagram(self.listener.as_raw_fd(), &mut self.buf) {
                Ok(Some((n, peer, Some(dst)))) => (n, peer, dst),
                Ok(_) => return,
                Err(e) => {
                    eprintln!("kiri-relay: UDP to the host: {e}");
                    return;
                }
            };
            // Always validate destination before looking up any existing session
            // so direct packets to the relay port or another destination port
            // never hijack an active session.
            let Some(port) = self.loopback_port(dst, peer) else { continue };
            let key = (peer, dst, port);
            if let Some(r) = relays.iter_mut().find(|r| !r.dead && r.udp_peer() == Some(key)) {
                r.feed_datagram(&self.buf[..n]);
                continue;
            }
            // Drop any dead or same-4-tuple session holding the `(dst, peer)`
            // binding before opening the replacement.
            relays.retain(|r| r.udp_peer().is_none_or(|(p, d, _)| !(p == peer && d == dst)));
            // Drain the datagram without opening a session if the cap is reached
            // and no half-closed relay can be retired.
            if !ensure_relay_slot(relays, "relay session cap reached (UDP)") {
                continue;
            }
            let (Ok(socket), Ok((host, connecting))) = (host_udp_session(dst, peer), dial()) else { continue };
            if sys::set_nonblocking(host.as_raw_fd()).is_err() {
                continue;
            }
            let mut down = Pipe::new();
            let mut header = [127, 0, 0, 1, 0, 0];
            header[4..].copy_from_slice(&port.to_be_bytes());
            down.buf.extend_from_slice(&header);
            let mut relay = Relay { host, target: Some(socket), connected: !connecting, host_connecting: false, gpu_bridge: false, header: Vec::new(), up: Pipe::new(), down, dead: false, udp: true, framed: false, udp_peer: Some(key) };
            relay.feed_datagram(&self.buf[..n]);
            relays.push(relay);
        }
    }
}

static VM_RELAYS_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Forked child serving the VM's `host_bound` (`:1026`) and `egress` (`:1038`)
/// TCP-to-vsock relays independently of `agent::serve_loop` (#1085). Keeping
/// these in a separate process preserves the agent's single-threaded `clone3`
/// invariant while ensuring kernel-originated connections (such as `mount(2)`
/// for an NFS or CIFS volume redirected in `output`) and interactive starts
/// never deadlock against the agent's own poll loop.
pub struct VmRelays {
    #[cfg_attr(not(test), allow(dead_code))]
    pid: libc::pid_t,
    _alive: OwnedFd,
}

impl VmRelays {
    #[cfg(test)]
    pub fn pid(&self) -> libc::pid_t {
        self.pid
    }
}

impl Drop for VmRelays {
    fn drop(&mut self) {
        let _ = VM_RELAYS_PID.compare_exchange(
            self.pid,
            0,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

/// Records when `reap` collects a child: if it was the VM relay worker, marks
/// it gone so `agent::serve_loop` can spawn a replacement.
pub fn exited(pid: libc::pid_t) {
    if pid > 0 {
        let _ = VM_RELAYS_PID.compare_exchange(
            pid,
            -1,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

/// True once if the VM relay worker exited unexpectedly while `VmRelays` was held.
pub fn take_vm_relays_crash() -> bool {
    VM_RELAYS_PID
        .compare_exchange(-1, 0, std::sync::atomic::Ordering::AcqRel, std::sync::atomic::Ordering::Relaxed)
        .is_ok()
}

pub fn start_vm_relays(host_addr: [u8; 4], host_port: u16, egress_port: u16) -> io::Result<VmRelays> {
    let host_listener = listen_host_bound(host_port)?;
    let egress_listener = listen_host_bound(egress_port)?;
    // Without it the TCP relays run as they do: nothing is sent to it then.
    let udp_listener = listen_host_udp(host_port).inspect_err(|e| eprintln!("kiri-init: no relay for UDP to the host's address: {e}")).ok();
    let worker = start_vm_relays_inner(
        host_listener,
        egress_listener,
        udp_listener,
        host_addr,
        host_port,
        true,
        || dial_host(HOST_VSOCK_PORT),
        || dial_host(EGRESS_VSOCK_PORT),
        || super::transport::dial_nonblock(super::icmp_relay::EGRESS_ICMP_PORT),
        || super::transport::dial_nonblock(HOST_UDP_VSOCK_PORT),
    )?;
    VM_RELAYS_PID.store(worker.pid, std::sync::atomic::Ordering::Release);
    Ok(worker)
}

#[allow(clippy::too_many_arguments)]
pub fn start_vm_relays_with(
    host_listener: OwnedFd,
    egress_listener: OwnedFd,
    udp_listener: Option<OwnedFd>,
    host_addr: [u8; 4],
    host_port: u16,
    dial_host_bound: impl FnMut() -> io::Result<OwnedFd>,
    dial_egress: impl FnMut() -> io::Result<OwnedFd>,
    dial_host_udp: impl FnMut() -> io::Result<(OwnedFd, bool)>,
) -> io::Result<VmRelays> {
    start_vm_relays_inner(
        host_listener,
        egress_listener,
        udp_listener,
        host_addr,
        host_port,
        false,
        dial_host_bound,
        dial_egress,
        || Err(io::Error::new(io::ErrorKind::Unsupported, "icmp relay disabled in test")),
        dial_host_udp,
    )
}

#[allow(clippy::too_many_arguments)]
fn start_vm_relays_inner(
    host_listener: OwnedFd,
    egress_listener: OwnedFd,
    udp_listener: Option<OwnedFd>,
    host_addr: [u8; 4],
    host_port: u16,
    enable_icmp: bool,
    mut dial_host_bound: impl FnMut() -> io::Result<OwnedFd>,
    mut dial_egress: impl FnMut() -> io::Result<OwnedFd>,
    mut dial_icmp: impl FnMut() -> io::Result<(OwnedFd, bool)>,
    mut dial_host_udp: impl FnMut() -> io::Result<(OwnedFd, bool)>,
) -> io::Result<VmRelays> {
    let (alive_r, alive_w) = sys::pipe()?;
    let (ready_r, ready_w) = sys::pipe()?;
    let mut keep = vec![host_listener.as_raw_fd(), egress_listener.as_raw_fd(), alive_r.as_raw_fd(), ready_w.as_raw_fd()];
    keep.extend(udp_listener.as_ref().map(OwnedFd::as_raw_fd));
    let ranges = sys::close_ranges(&keep);
    // SAFETY: the agent is single-threaded, so fork creates a consistent copy;
    // the child closes every other descriptor before signalling readiness.
    match unsafe { libc::fork() } {
        0 => {
            drop(alive_w);
            drop(ready_r);
            let ok = close_worker_fds(&ranges);
            let b = [if ok { b'1' } else { b'0' }];
            // SAFETY: writing one byte to the parent over our owned pipe.
            unsafe { libc::write(ready_w.as_raw_fd(), b.as_ptr().cast(), 1) };
            drop(ready_w);
            if !ok {
                // SAFETY: exiting child without running parent destructors.
                unsafe { libc::_exit(1) };
            }
            // The worker owns one descriptor pair per relay, so it needs more
            // than the agent's soft descriptor limit: raise it to the hard one.
            raise_nofile();
            // Restore default signal mask (the parent blocks SIGCHLD for signalfd)
            // and name the worker process for ps / diagnostics.
            // SAFETY: valid zeroed sigset and static NUL-terminated name in single-threaded child.
            unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
                libc::prctl(libc::PR_SET_NAME, c"kiri-relay".as_ptr());
            }
            let mut icmp = if enable_icmp {
                super::icmp_relay::IcmpRelay::open(host_addr)
                    .inspect_err(|e| eprintln!("kiri-relay: ICMP egress relay unavailable: {e}"))
                    .ok()
            } else {
                None
            };
            vm_relays_loop(
                &host_listener,
                &egress_listener,
                udp_listener.as_ref(),
                &alive_r,
                host_addr,
                host_port,
                &mut icmp,
                &mut dial_host_bound,
                &mut dial_egress,
                &mut dial_icmp,
                &mut dial_host_udp,
            );
            // SAFETY: exiting child without running parent destructors.
            unsafe { libc::_exit(0) }
        }
        pid if pid < 0 => Err(io::Error::last_os_error()),
        pid => {
            drop((host_listener, egress_listener, udp_listener, alive_r, ready_w));
            let mut b = [0u8; 1];
            let n = loop {
                // SAFETY: reading one byte into a local buffer.
                let n = unsafe { libc::read(ready_r.as_raw_fd(), b.as_mut_ptr().cast(), 1) };
                if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break n;
            };
            if n != 1 || b[0] != b'1' {
                // SAFETY: killing and reaping our own failed child.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    libc::waitpid(pid, std::ptr::null_mut(), 0);
                }
                return Err(io::Error::other("the VM relay worker could not close the agent's descriptors"));
            }
            Ok(VmRelays { pid, _alive: alive_w })
        }
    }
}

/// Raise the worker's soft descriptor limit to its hard limit. Each relay
/// holds two descriptors, and the agent's inherited soft limit (1024 here)
/// is far below what a busy VM's published ports, egress and UDP sessions
/// need. This buys headroom; HALF_CLOSED_IDLE is what keeps the sessions
/// from piling up in the first place.
fn raise_nofile() {
    // SAFETY: getrlimit/setrlimit on a zeroed rlimit of this process.
    unsafe {
        let mut rl: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) != 0 || rl.rlim_cur >= rl.rlim_max {
            return;
        }
        rl.rlim_cur = rl.rlim_max;
        if libc::setrlimit(libc::RLIMIT_NOFILE, &rl) != 0 {
            eprintln!("kiri-relay: raise RLIMIT_NOFILE: {}", io::Error::last_os_error());
        }
    }
}

/// At the session cap, retire the half-closed relay idle for the longest.
/// New clients stay in the listen backlog until a slot is free: accepting one
/// and then failing to dial the host would reset it instead.
fn retire_stalest_half_closed(relays: &mut [Relay]) -> bool {
    let Some((i, _)) = relays.iter().enumerate()
        .filter(|(_, r)| r.is_half_closed())
        .max_by(|a, b| a.1.idle().cmp(&b.1.idle()))
    else {
        return false;
    };
    relays[i].dead = true;
    true
}

fn listener_readable(fd: RawFd) -> bool {
    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // SAFETY: non-blocking readiness check on an owned listening socket.
    unsafe { libc::poll(&mut pfd, 1, 0) > 0 && (pfd.revents & libc::POLLIN) != 0 }
}

/// Ensures `relays.len() < MAX_RELAYS`, retiring and dropping the stalest
/// half-closed session only when a new client actually needs a slot.
fn ensure_relay_slot(relays: &mut Vec<Relay>, context: &str) -> bool {
    if relays.len() < MAX_RELAYS {
        return true;
    }
    if retire_stalest_half_closed(relays) {
        relays.retain(|r| !r.dead);
        if relays.len() < MAX_RELAYS {
            return true;
        }
    }
    note_fd_error(context, &io::Error::from_raw_os_error(libc::EMFILE));
    false
}

fn close_worker_fds(ranges: &[(libc::c_uint, libc::c_uint)]) -> bool {
    for &(first, last) in ranges {
        // SAFETY: closing unused inherited descriptors in the forked worker.
        if unsafe { libc::syscall(libc::SYS_close_range, first, last, 0) } == 0 {
            continue;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
            return false;
        }
        let high = std::fs::read_dir("/proc/self/fd")
            .ok()
            .and_then(|list| list.flatten().filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<libc::c_uint>().ok())).max());
        let Some(high) = high else { return false };
        for fd in first..=last.min(high) {
            // SAFETY: closing individual unused descriptors on pre-5.9 kernels.
            unsafe { libc::close(fd as RawFd) };
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn vm_relays_loop(
    host_listener: &OwnedFd,
    egress_listener: &OwnedFd,
    udp_listener: Option<&OwnedFd>,
    alive: &OwnedFd,
    host_addr: [u8; 4],
    host_port: u16,
    icmp: &mut Option<super::icmp_relay::IcmpRelay>,
    dial_host_bound: &mut impl FnMut() -> io::Result<OwnedFd>,
    dial_egress: &mut impl FnMut() -> io::Result<OwnedFd>,
    dial_icmp: &mut impl FnMut() -> io::Result<(OwnedFd, bool)>,
    dial_host_udp: &mut impl FnMut() -> io::Result<(OwnedFd, bool)>,
) {
    let mut udp = udp_listener.map(|l| HostUdp { listener: l, host_addr, relay_port: host_port, buf: vec![0; MAX_DATAGRAM] });
    let mut relays: Vec<Relay> = Vec::new();
    let mut fds: Vec<libc::pollfd> = Vec::with_capacity(16);
    loop {
        let can_accept = relays.len() < MAX_RELAYS || relays.iter().any(Relay::is_half_closed);
        fds.clear();
        fds.push(libc::pollfd { fd: alive.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        // Do not poll TCP listeners while at capacity with nothing to evict,
        // so queued clients stay in the kernel backlog instead of busy-spinning.
        fds.push(libc::pollfd { fd: if can_accept { host_listener.as_raw_fd() } else { -1 }, events: libc::POLLIN, revents: 0 });
        fds.push(libc::pollfd { fd: if can_accept { egress_listener.as_raw_fd() } else { -1 }, events: libc::POLLIN, revents: 0 });
        // Always present (fd -1 is ignored by poll), so the relays start after it.
        fds.push(libc::pollfd { fd: udp.as_ref().map_or(-1, |u| u.listener.as_raw_fd()), events: libc::POLLIN, revents: 0 });
        let icmp_start = fds.len();
        if let Some(ir) = icmp.as_ref() {
            ir.interest(&mut fds);
        }
        let relays_start = fds.len();
        for r in &relays {
            r.interest(&mut fds);
        }
        let timeout = if relays.iter().any(Relay::is_half_closed) { HALF_CLOSED_POLL_MS } else { -1 };
        // SAFETY: `fds` is a valid pollfd slice.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if fds[0].revents != 0 {
            return;
        }
        if fds[1].revents != 0 {
            let mut pending = true;
            while pending && ensure_relay_slot(&mut relays, "relay session cap reached") {
                let Some(r) = accept_host_bound_with(host_listener, host_addr, host_port, &mut *dial_host_bound) else { break };
                if !r.dead {
                    relays.push(r);
                }
                pending = listener_readable(host_listener.as_raw_fd());
            }
        }
        if fds[2].revents != 0 {
            let mut pending = true;
            while pending && ensure_relay_slot(&mut relays, "relay session cap reached") {
                let Some(r) = accept_egress_with(egress_listener, host_addr, &mut *dial_egress) else { break };
                if !r.dead {
                    relays.push(r);
                }
                pending = listener_readable(egress_listener.as_raw_fd());
            }
        }
        if fds[3].revents != 0 && let Some(udp) = &mut udp {
            udp.take(&mut relays, &mut *dial_host_udp);
        }
        if let Some(ir) = icmp.as_mut() {
            for pfd in &fds[icmp_start..relays_start] {
                if pfd.revents != 0 {
                    ir.step(pfd.fd, pfd.revents, &mut *dial_icmp);
                }
            }
        }
        for pfd in &fds[relays_start..] {
            if pfd.revents == 0 {
                continue;
            }
            if let Some(r) = relays.iter_mut().find(|r| r.owns(pfd.fd)) {
                r.step();
            }
        }
        for r in &mut relays {
            r.poll_peer_close();
        }
        relays.retain(|r| !r.dead);
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    /// The host relay takes connections redirected from the host's address
    /// and from the VM's loopback (`127.0.0.1` and `::1`) on another port
    /// (published ports), never direct connections to the relay's own port or
    /// other addresses.
    #[test]
    fn the_host_relay_takes_the_host_address_and_loopback() {
        let host = [198, 19, 248, 254];
        let relay = 1026;
        assert!(super::redirected_from(host, 8080, host, relay));
        assert!(super::redirected_from(host, relay, host, relay));
        assert!(super::redirected_from([127, 0, 0, 1], 5999, host, relay));
        assert!(!super::redirected_from([127, 0, 0, 1], relay, host, relay), "direct loopback connection to the relay");
        for other in [[192, 168, 64, 2], [172, 17, 0, 1], [127, 0, 0, 2], [0, 0, 0, 0]] {
            assert!(!super::redirected_from(other, 5999, host, relay), "{other:?}");
            assert!(!super::redirected_from(other, relay, host, relay), "{other:?}");
        }
        let lo6 = super::super::netlink::LOOPBACK6;
        assert!(super::redirected_from6(lo6, 5999, relay));
        assert!(!super::redirected_from6(lo6, relay, relay), "direct ::1 connection to the relay");
        for other6 in [
            [0; 16],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1],
            [0xfd, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1],
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ] {
            assert!(!super::redirected_from6(other6, 5999, relay), "{other6:?}");
            assert!(!super::redirected_from6(other6, relay, relay), "{other6:?}");
        }
    }

    #[test]
    fn framed_reads_carry_their_length_and_end_with_an_empty_frame() {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors pipe writes.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: pipe succeeded, so both are fresh and ours.
        let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        // SAFETY: writing a local buffer to a pipe we own.
        assert_eq!(unsafe { libc::write(w.as_raw_fd(), b"abc".as_ptr().cast(), 3) }, 3);
        drop(w);
        let mut buf = Vec::new();
        assert_eq!(super::read_frame_into(r.as_raw_fd(), &mut buf, super::BUF).unwrap(), 3);
        assert_eq!(super::read_frame_into(r.as_raw_fd(), &mut buf, super::BUF).unwrap(), 0);
        assert_eq!(buf, [0, 0, 0, 3, b'a', b'b', b'c', 0, 0, 0, 0]);
        // No room for a frame: not read, and not taken for EOF.
        let full = buf.len() + 4;
        assert_eq!(super::read_frame_into(r.as_raw_fd(), &mut buf, full).unwrap(), 1);
    }

    #[test]
    fn ssh_agent_socket_stays_out_of_the_host_run_host_services() {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        // In the VM the socket is the VM's own /run/host-services; on a Linux
        // host it moves under Kiri's /run/kiri, so Docker Desktop for Linux
        // keeps its docker.proxy.sock there (#420).
        assert_eq!(super::ssh_agent_sock_for(false), "/run/host-services/ssh-auth.sock");
        assert_eq!(super::ssh_agent_sock_for(true), "/run/kiri/host-services/ssh-auth.sock");

        let root = std::path::PathBuf::from(format!("/tmp/kiri-ssh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let sock = root.join("kiri/host-services/ssh-auth.sock");
        let sock_str = sock.to_str().unwrap();
        let listener = super::listen_ssh_agent_at(sock_str).unwrap();
        assert!(!root.join("host-services").exists(), "sibling host-services must not be created");
        let dir_mode = std::fs::metadata(root.join("kiri/host-services")).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "parent directory must be 0700 so unprivileged host users cannot traverse it");
        let meta = std::fs::symlink_metadata(&sock).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.permissions().mode() & 0o777, 0o777);
        drop(listener);

        // An existing broader directory is tightened to 0700 and a stale socket is replaced.
        std::fs::set_permissions(root.join("kiri/host-services"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let listener = super::listen_ssh_agent_at(sock_str).unwrap();
        let dir_mode = std::fs::metadata(root.join("kiri/host-services")).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        drop(listener);

        // A symlink at the host-services directory is refused without chmodding
        // its target or unlinking an existing file inside it.
        std::fs::remove_dir_all(root.join("kiri/host-services")).unwrap();
        let victim = root.join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let canary = victim.join("ssh-auth.sock");
        std::fs::write(&canary, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, root.join("kiri/host-services")).unwrap();
        assert!(super::listen_ssh_agent_at(sock_str).is_err());
        assert_eq!(std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(std::fs::read(&canary).unwrap(), b"keep", "symlink target contents must not be unlinked");

        let long = format!("{}/{}", root.display(), "a".repeat(120));
        assert_eq!(super::listen_ssh_agent_at(&long).unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn egress_dst_guard_rejects_local_and_allows_vpn_and_public_destinations() {
        let host = super::super::net::HOST_ADDR;
        assert!(!super::egress_dst_allowed([127, 0, 0, 1], 443, host));
        assert!(!super::egress_dst_allowed([0, 0, 0, 0], 443, host));
        assert!(!super::egress_dst_allowed([169, 254, 169, 254], 80, host));
        assert!(!super::egress_dst_allowed([224, 0, 0, 1], 80, host));
        assert!(!super::egress_dst_allowed([255, 255, 255, 255], 80, host));
        assert!(!super::egress_dst_allowed(host, 80, host));
        assert!(!super::egress_dst_allowed([10, 0, 5, 10], 0, host));
        assert!(super::egress_dst_allowed([10, 0, 5, 10], 443, host));
        assert!(super::egress_dst_allowed([10, 254, 99, 10], 8443, host));
        assert!(super::egress_dst_allowed([198, 18, 2, 3], 443, host));
    }

    /// A forked child that holds an empty network namespace of its own, for
    /// a test's "container": the file is that namespace, to send from it in
    /// with `netlink::in_netns`. The caller reaps the child.
    fn spawn_netns_holder() -> (libc::pid_t, std::fs::File) {
        let mut pipe = [0; 2];
        assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe {
                libc::close(pipe[0]);
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    libc::_exit(1);
                }
                let _ = libc::write(pipe[1], b"1".as_ptr().cast(), 1);
                libc::close(pipe[1]);
                loop {
                    libc::pause();
                }
            }
        }
        unsafe { libc::close(pipe[1]) };
        let mut b = [0u8; 1];
        assert_eq!(unsafe { libc::read(pipe[0], b.as_mut_ptr().cast(), 1) }, 1);
        unsafe { libc::close(pipe[0]) };
        let ns = std::fs::File::open(format!("/proc/{pid}/ns/net")).expect("open child netns");
        (pid, ns)
    }

    #[test]
    fn egress_redirect_relays_vpn_tcp_with_original_dst_and_exempts_bridge_peers() {
        use std::io::{Read, Write};
        use super::super::{net, netlink, sys};

        // Requires root (CAP_NET_ADMIN / CLONE_NEWNET) on Linux.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }

        // Run inside a forked child with its own root network namespace so the
        // host machine's interfaces and nftables rules are never touched.
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            sys::close_now(&sys::close_ranges(&[]));
            unsafe {
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    libc::_exit(2);
                }
            }
            let mut nl = netlink::Netlink::open(libc::NETLINK_ROUTE).unwrap();
            netlink::set_up(&mut nl, 1).unwrap();
            netlink::create_bridge(&mut nl, "eth0").unwrap();
            let eth0 = netlink::index_of("eth0").unwrap();
            netlink::add_address(&mut nl, eth0, [192, 168, 64, 2], 24).unwrap();
            netlink::set_up(&mut nl, eth0).unwrap();
            netlink::add_default_route(&mut nl, eth0, [192, 168, 64, 1]).unwrap();
            sys::write_file("/proc/sys/net/ipv4/ip_forward", "1").unwrap();

            let (c1_pid, c1_ns) = spawn_netns_holder();
            let (c2_pid, c2_ns) = spawn_netns_holder();

            let mut bridges = net::Bridges::default();
            net::attach_container(
                &mut bridges,
                "kiri0",
                "kv_eg1",
                c1_pid,
                None,
                [172, 18, 0, 2],
                16,
                [172, 18, 0, 1],
                None,
                None,
                net::Plug::default(),
            )
            .unwrap();
            net::attach_container(
                &mut bridges,
                "kiri0",
                "kv_eg2",
                c2_pid,
                None,
                [172, 18, 0, 3],
                16,
                [172, 18, 0, 1],
                None,
                None,
                net::Plug::default(),
            )
            .unwrap();

            let skip = [([127, 0, 0, 0], 8), ([172, 18, 0, 0], 16), ([192, 168, 64, 0], 24)];
            netlink::install_nat_with_egress(
                eth0,
                net::HOST_ADDR,
                net::HOST_RELAY_PORT,
                true,
                &[],
                [192, 168, 64, 1],
                &["kiri0".to_owned()],
                None,
                net::EGRESS_RELAY_PORT,
                &[([10, 254, 99, 0], 24)],
                &skip,
            )
            .unwrap();

            let listener = super::listen_host_bound(net::EGRESS_RELAY_PORT).unwrap();

            // 1) Container 1 dials mock VPN destination 10.254.99.10:8443.
            let c1_sock = netlink::in_netns(&c1_ns, || super::connect([10, 254, 99, 10], 8443)).unwrap();
            let mut pfd = libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            assert_eq!(unsafe { libc::poll(&mut pfd, 1, 2000) }, 1, "egress listener must receive redirected SYN");

            let mut pair = [0; 2];
            assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, pair.as_mut_ptr()) }, 0);
            let mut mock_host = unsafe { std::fs::File::from_raw_fd(pair[0]) };
            let relay_host = unsafe { OwnedFd::from_raw_fd(pair[1]) };

            let mut relay = super::accept_egress_with(&listener, net::HOST_ADDR, || Ok(relay_host)).expect("accept_egress");
            assert!(!relay.dead, "redirected VPN connection must be accepted");

            let mut hdr = [0u8; 6];
            mock_host.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr, [10, 254, 99, 10, 0x20, 0xfb], "SO_ORIGINAL_DST must report 10.254.99.10:8443");

            let mut c1_pfd = libc::pollfd { fd: c1_sock.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
            assert_eq!(unsafe { libc::poll(&mut c1_pfd, 1, 2000) }, 1);
            let req = b"GET /vpn HTTP/1.1\r\n\r\n";
            assert_eq!(unsafe { libc::write(c1_sock.as_raw_fd(), req.as_ptr().cast(), req.len()) }, req.len() as isize);

            relay.step();
            let mut got_req = vec![0u8; req.len()];
            mock_host.read_exact(&mut got_req).unwrap();
            assert_eq!(got_req, req);

            let resp = b"HTTP/1.1 200 OK\r\n\r\nvpn-ok";
            mock_host.write_all(resp).unwrap();
            drop(mock_host);

            for _ in 0..20 {
                relay.step();
                if relay.dead {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            unsafe {
                let flags = libc::fcntl(c1_sock.as_raw_fd(), libc::F_GETFL);
                libc::fcntl(c1_sock.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK);
            }
            let mut c1_file = unsafe { std::fs::File::from_raw_fd(c1_sock.as_raw_fd()) };
            std::mem::forget(c1_sock);
            let mut got_resp = vec![0u8; resp.len()];
            c1_file.read_exact(&mut got_resp).unwrap();
            assert_eq!(got_resp, resp);
            let mut eof = [0u8; 1];
            assert_eq!(c1_file.read(&mut eof).unwrap(), 0, "relay must pass clean EOF to container");

            // 2) Even under full host egress (0.0.0.0/0), container-to-container
            // TCP on the bridge (172.18.0.2 -> 172.18.0.3:9090) is exempt and
            // connects directly without hitting the egress relay listener.
            netlink::install_nat_with_egress(
                eth0,
                net::HOST_ADDR,
                net::HOST_RELAY_PORT,
                true,
                &[],
                [192, 168, 64, 1],
                &["kiri0".to_owned()],
                None,
                net::EGRESS_RELAY_PORT,
                &[([0, 0, 0, 0], 0)],
                &skip,
            )
            .unwrap();

            let peer_listener = netlink::in_netns(&c2_ns, || std::net::TcpListener::bind("172.18.0.3:9090")).unwrap();
            let mut peer_client = netlink::in_netns(&c1_ns, || std::net::TcpStream::connect("172.18.0.3:9090")).unwrap();
            let mut check_egress = libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            assert_eq!(unsafe { libc::poll(&mut check_egress, 1, 50) }, 0, "bridge peer traffic must not hit egress listener");
            let (mut peer_accepted, _) = peer_listener.accept().unwrap();
            peer_client.write_all(b"peer-ping").unwrap();
            let mut peer_buf = [0u8; 9];
            peer_accepted.read_exact(&mut peer_buf).unwrap();
            assert_eq!(&peer_buf, b"peer-ping");

            unsafe {
                libc::kill(c1_pid, libc::SIGKILL);
                libc::kill(c2_pid, libc::SIGKILL);
                libc::_exit(0);
            }
        }
        let mut status: libc::c_int = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "child failed with status {status}");
    }

    /// A datagram frame whose length can never fit the relay's buffer ends
    /// the session with an error; before, the relay waited for it for good.
    #[test]
    fn a_datagram_frame_too_long_for_the_buffer_ends_the_relay() {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors socketpair writes.
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, 0, fds.as_mut_ptr()) }, 0);
        // SAFETY: socketpair succeeded, so both are fresh and ours.
        let (host, peer) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let mut frame = vec![0xffu8, 0xff];
        frame.resize(super::BUF + 8, 0);
        // SAFETY: writing a local buffer to a socket we own.
        let n = unsafe { libc::write(peer.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
        assert!(n > super::BUF as isize / 2, "{n}");
        let mut t = [0; 2];
        // SAFETY: as above, a datagram pair for the relay's target side.
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0, t.as_mut_ptr()) }, 0);
        // SAFETY: socketpair succeeded, so both are fresh and ours.
        let (target, _far) = unsafe { (OwnedFd::from_raw_fd(t[0]), OwnedFd::from_raw_fd(t[1])) };
        let (mut up, mut down) = (super::Pipe::new(), super::Pipe::new());
        let mut ended = false;
        for _ in 0..8 {
            if super::udp_step(host.as_raw_fd(), target.as_raw_fd(), &mut up, &mut down).is_err() {
                ended = true;
                break;
            }
        }
        assert!(ended && up.shut && down.shut, "the relay waits for a frame that cannot fit");
    }

    /// Outbound TCP sockets originated by the VM itself (such as the kernel's
    /// NFSv4 client during `mount(2)`, redirected in `output` to `:1038` or
    /// `:1026`) complete their handshake and RPC exchange through the forked
    /// `VmRelays` worker even while the parent agent thread is blocked (#1085).
    #[test]
    fn forked_vm_relays_pump_output_redirected_rpc_while_parent_blocks() {
        use crate::linux::{net, netlink, sys};
        use std::io::{Read, Write};
        use std::os::unix::net::{UnixListener, UnixStream};

        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let sock_dir = std::env::temp_dir().join(format!("kiri-vm-relays-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sock_dir);
        std::fs::create_dir_all(&sock_dir).unwrap();
        let egress_sock = sock_dir.join("h1038.sock");
        let host_sock = sock_dir.join("h1026.sock");

        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            sys::close_now(&sys::close_ranges(&[]));
            unsafe {
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    libc::_exit(2);
                }
            }
            let mut nl = netlink::Netlink::open(libc::NETLINK_ROUTE).unwrap();
            netlink::set_up(&mut nl, 1).unwrap();
            netlink::create_bridge(&mut nl, "eth0").unwrap();
            let eth0 = netlink::index_of("eth0").unwrap();
            netlink::add_address(&mut nl, eth0, [192, 168, 64, 2], 24).unwrap();
            netlink::set_up(&mut nl, eth0).unwrap();
            netlink::add_default_route(&mut nl, eth0, [192, 168, 64, 1]).unwrap();
            sys::write_file("/proc/sys/net/ipv4/ip_forward", "1").unwrap();

            let skip = [([127, 0, 0, 0], 8), ([192, 168, 64, 0], 24)];
            netlink::install_nat_with_egress(
                eth0,
                net::HOST_ADDR,
                net::HOST_RELAY_PORT,
                true,
                &[],
                [192, 168, 64, 1],
                &[],
                None,
                net::EGRESS_RELAY_PORT,
                &[([10, 0, 0, 0], 12)],
                &skip,
            )
            .unwrap();

            let mock_egress = UnixListener::bind(&egress_sock).unwrap();
            let mock_host = UnixListener::bind(&host_sock).unwrap();
            // Separate mock Mac host process answering the 6-byte header + 44-byte RPC NULL.
            let host_srv = unsafe { libc::fork() };
            assert!(host_srv >= 0);
            if host_srv == 0 {
                let (mut stream, _) = mock_egress.accept().unwrap();
                let mut hdr = [0u8; 6];
                stream.read_exact(&mut hdr).unwrap();
                assert_eq!(hdr, [10, 0, 2, 10, 0x08, 0x01], "expected 10.0.2.10:2049");
                let mut rpc_call = [0u8; 44];
                stream.read_exact(&mut rpc_call).unwrap();
                assert_eq!(&rpc_call[..4], b"\x80\x00\x00\x28");
                stream.write_all(&[0x80, 0x00, 0x00, 0x14, 0x28, 0xb0, 0xf2, 0x05, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
                drop(stream);

                let (mut hstream, _) = mock_host.accept().unwrap();
                let mut hhdr = [0u8; 6];
                hstream.read_exact(&mut hhdr).unwrap();
                assert_eq!(hhdr, [127, 0, 0, 1, 0x08, 0x01], "expected host.docker.internal:2049 -> 127.0.0.1:2049");
                let mut ping = [0u8; 4];
                hstream.read_exact(&mut ping).unwrap();
                assert_eq!(&ping, b"nfs4");
                hstream.write_all(b"ok24").unwrap();
                hstream.shutdown(std::net::Shutdown::Write).unwrap();
                // Wait briefly before full close so vm_relays_loop enters the
                // half-closed state with host omitted from interest(), then verify
                // the bounded poll timeout detects the delayed full close (#1412).
                std::thread::sleep(std::time::Duration::from_millis(50));
                drop(hstream);
                unsafe { libc::_exit(0) };
            }
            drop((mock_egress, mock_host));

            // Extra descriptor in the parent agent that the relay worker must NOT keep open.
            let (leak_r, leak_w) = sys::pipe().unwrap();

            let host_l = super::listen_host_bound(net::HOST_RELAY_PORT).unwrap();
            let egress_l = super::listen_host_bound(net::EGRESS_RELAY_PORT).unwrap();
            let host_path = host_sock.clone();
            let egress_path = egress_sock.clone();
            let worker = super::start_vm_relays_with(
                host_l,
                egress_l,
                None,
                net::HOST_ADDR,
                net::HOST_RELAY_PORT,
                move || UnixStream::connect(&host_path).map(OwnedFd::from),
                move || UnixStream::connect(&egress_path).map(OwnedFd::from),
                || Err(std::io::Error::other("no UDP listener was passed")),
            )
            .unwrap();
            let worker_pid = worker.pid();

            // Verify worker closed `leak_w`: dropping parent's `leak_w` yields immediate EOF on `leak_r`.
            drop(leak_w);
            let mut probe = [0u8; 1];
            assert_eq!(unsafe { libc::read(leak_r.as_raw_fd(), probe.as_mut_ptr().cast(), 1) }, 0, "worker must not hold parent descriptors");

            // Parent blocks synchronously (never calling `relay.step()`), simulating `libc::mount` for NFSv4!
            let mut nfs = std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([10, 0, 2, 10], 2049)),
                std::time::Duration::from_secs(2),
            )
            .unwrap();
            nfs.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            let mut call = [0u8; 44];
            call[..8].copy_from_slice(&[0x80, 0x00, 0x00, 0x28, 0x28, 0xb0, 0xf2, 0x05]);
            nfs.write_all(&call).unwrap();
            let mut reply = [0u8; 24];
            nfs.read_exact(&mut reply).unwrap();
            assert_eq!(&reply[..8], &[0x80, 0x00, 0x00, 0x14, 0x28, 0xb0, 0xf2, 0x05]);
            drop(nfs);

            // Also verify `host.docker.internal:2049` (`output` -> `:1026`) works while parent blocks,
            // AND that a delayed full close from the host after `SHUT_WR` retires the relay inside
            // the live `vm_relays_loop` poll loop via the 250 ms timer while the client stays
            // completely silent (#1412).
            let count_fds = |pid: i32| -> usize {
                std::fs::read_dir(format!("/proc/{pid}/fd")).unwrap().count()
            };
            // Wait briefly for the previous `nfs` relay to close so `baseline_fds` reflects idle worker.
            let mut baseline_fds = count_fds(worker_pid);
            for _ in 0..20 {
                std::thread::sleep(std::time::Duration::from_millis(20));
                let cur = count_fds(worker_pid);
                if cur < baseline_fds {
                    baseline_fds = cur;
                } else {
                    break;
                }
            }
            let mut host_nfs = std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from((net::HOST_ADDR, 2049)),
                std::time::Duration::from_secs(2),
            )
            .unwrap();
            host_nfs.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            host_nfs.write_all(b"nfs4").unwrap();
            let mut hreply = [0u8; 4];
            host_nfs.read_exact(&mut hreply).unwrap();
            assert_eq!(&hreply, b"ok24");
            let mut eof_b = [0u8; 1];
            assert_eq!(host_nfs.read(&mut eof_b).unwrap(), 0, "delayed full host close must deliver EOF");
            // Keep `host_nfs` completely silent (no writes!): only the 250 ms
            // `HALF_CLOSED_POLL_MS` timer can wake `vm_relays_loop` to detect the
            // delayed full host close and retire both relay descriptors.
            let mut retired = false;
            for _ in 0..40 {
                if count_fds(worker_pid) <= baseline_fds {
                    retired = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            assert!(
                retired,
                "vm_relays_loop must retire half-closed relay silently via timer (baseline={baseline_fds}, now={})",
                count_fds(worker_pid)
            );
            drop(host_nfs);

            drop(worker);
            let mut wstatus: libc::c_int = 0;
            assert_eq!(unsafe { libc::waitpid(worker_pid, &mut wstatus, 0) }, worker_pid);
            assert!(libc::WIFEXITED(wstatus) && libc::WEXITSTATUS(wstatus) == 0);
            let mut hstatus: libc::c_int = 0;
            assert_eq!(unsafe { libc::waitpid(host_srv, &mut hstatus, 0) }, host_srv);
            assert!(libc::WIFEXITED(hstatus) && libc::WEXITSTATUS(hstatus) == 0);
            unsafe { libc::_exit(0) };
        }
        let mut status: libc::c_int = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        let _ = std::fs::remove_dir_all(&sock_dir);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "child failed with status {status}");
    }

    #[test]
    fn relay_retires_on_host_full_close_and_never_polls_zero_events() {
        use std::io::{Read, Write};
        use std::net::Shutdown;
        use std::os::unix::net::UnixStream;

        // 1. Half-close from host (`SHUT_WR` only): relay forwards EOF to target,
        //    stays alive while target can still send, and omits any zero-event
        //    pollfd so the poll loop cannot busy-spin on POLLHUP (#1412).
        {
            let (mut host_peer, host_fd) = UnixStream::pair().unwrap();
            let (mut target_peer, target_fd) = UnixStream::pair().unwrap();
            host_fd.set_nonblocking(true).unwrap();
            target_fd.set_nonblocking(true).unwrap();

            let mut relay = super::Relay {
                host: OwnedFd::from(host_fd),
                target: Some(OwnedFd::from(target_fd)),
                connected: true,
                host_connecting: false,
                gpu_bridge: false,
                header: Vec::new(),
                up: super::Pipe::new(),
                down: super::Pipe::new(),
                dead: false,
                udp: false,
                framed: false,
                udp_peer: None,
            };

            host_peer.write_all(b"banner").unwrap();
            host_peer.shutdown(Shutdown::Write).unwrap();
            for _ in 0..4 {
                relay.step();
            }
            assert!(relay.up.shut, "target write half must be shut down after host EOF");
            assert!(!relay.dead, "write-only host half-close must keep relay alive for client upload");

            let mut interest = Vec::new();
            relay.interest(&mut interest);
            assert!(
                interest.iter().all(|p| p.events != 0),
                "interest must never push zero-event pollfds: {interest:?}"
            );

            // Client still reads the banner + EOF and can still send upstream bytes.
            let mut got = String::new();
            target_peer.read_to_string(&mut got).unwrap();
            assert_eq!(got, "banner");
            target_peer.write_all(b"upload").unwrap();
            relay.step();
            let mut up = [0u8; 6];
            host_peer.read_exact(&mut up).unwrap();
            assert_eq!(&up, b"upload");
        }

        // 2. Full close from host (`drop(host_peer)`): once buffered bytes drain
        //    and target sees EOF, relay retires (`dead = true`) immediately even
        //    if the container still holds its write side open (#1412).
        {
            let (mut host_peer, host_fd) = UnixStream::pair().unwrap();
            let (mut target_peer, target_fd) = UnixStream::pair().unwrap();
            host_fd.set_nonblocking(true).unwrap();
            target_fd.set_nonblocking(true).unwrap();

            let mut relay = super::Relay {
                host: OwnedFd::from(host_fd),
                target: Some(OwnedFd::from(target_fd)),
                connected: true,
                host_connecting: false,
                gpu_bridge: false,
                header: Vec::new(),
                up: super::Pipe::new(),
                down: super::Pipe::new(),
                dead: false,
                udp: false,
                framed: false,
                udp_peer: None,
            };

            host_peer.write_all(b"done").unwrap();
            drop(host_peer);
            for _ in 0..4 {
                relay.step();
                if relay.dead {
                    break;
                }
            }
            assert!(relay.dead, "full host close must retire relay once response drains");
            drop(relay);
            let mut got = String::new();
            target_peer.read_to_string(&mut got).unwrap();
            assert_eq!(got, "done");
        }

        // 3. Delayed full close after half-close (`poll_peer_close` + `is_half_closed`):
        //    after `SHUT_WR`, host disappears from `interest()`; when host later
        //    closes completely while target is silent, `poll_peer_close()` retires
        //    the relay cleanly (#1412).
        {
            let (mut host_peer, host_fd) = UnixStream::pair().unwrap();
            let (_target_peer, target_fd) = UnixStream::pair().unwrap();
            host_fd.set_nonblocking(true).unwrap();
            target_fd.set_nonblocking(true).unwrap();

            let mut relay = super::Relay {
                host: OwnedFd::from(host_fd),
                target: Some(OwnedFd::from(target_fd)),
                connected: true,
                host_connecting: false,
                gpu_bridge: false,
                header: Vec::new(),
                up: super::Pipe::new(),
                down: super::Pipe::new(),
                dead: false,
                udp: false,
                framed: false,
                udp_peer: None,
            };

            host_peer.write_all(b"hi").unwrap();
            host_peer.shutdown(Shutdown::Write).unwrap();
            for _ in 0..4 {
                relay.step();
            }
            assert!(relay.is_half_closed());
            relay.poll_peer_close();
            assert!(!relay.dead, "must stay alive while host only half-closed");

            // Now host closes completely while target stays quiet.
            drop(host_peer);
            relay.poll_peer_close();
            assert!(relay.dead, "delayed full host close must retire half-closed relay");
        }

        // 4. Framed TCP and UDP backpressure: `interest()` must not request POLLIN
        //    on `target` when `down.buf` lacks room for a frame/datagram (#1412).
        {
            let (_h, host_fd) = UnixStream::pair().unwrap();
            let (_t, target_fd) = UnixStream::pair().unwrap();
            let mut framed_relay = super::Relay {
                host: OwnedFd::from(host_fd),
                target: Some(OwnedFd::from(target_fd)),
                connected: true,
                host_connecting: false,
                gpu_bridge: false,
                header: Vec::new(),
                up: super::Pipe::new(),
                down: super::Pipe::new(),
                dead: false,
                udp: false,
                framed: true,
                udp_peer: None,
            };
            framed_relay.down.buf.resize(super::BUF - 4, b'x');
            let mut fds = Vec::new();
            framed_relay.interest(&mut fds);
            let target_raw = framed_relay.target.as_ref().unwrap().as_raw_fd();
            assert!(
                !fds.iter().any(|p| p.fd == target_raw && p.events & libc::POLLIN != 0),
                "framed relay with <= 4 bytes left must not poll target POLLIN"
            );

            let (_h2, host_fd2) = UnixStream::pair().unwrap();
            let (_t2, target_fd2) = UnixStream::pair().unwrap();
            let mut udp_relay = super::Relay {
                host: OwnedFd::from(host_fd2),
                target: Some(OwnedFd::from(target_fd2)),
                connected: true,
                host_connecting: false,
                gpu_bridge: false,
                header: Vec::new(),
                up: super::Pipe::new(),
                down: super::Pipe::new(),
                dead: false,
                udp: true,
                framed: false,
                udp_peer: None,
            };
            udp_relay.down.buf.resize(super::BUF * 2 - super::MAX_DATAGRAM, b'y');
            let mut ufds = Vec::new();
            udp_relay.interest(&mut ufds);
            let utarget_raw = udp_relay.target.as_ref().unwrap().as_raw_fd();
            assert!(
                !ufds.iter().any(|p| p.fd == utarget_raw && p.events & libc::POLLIN != 0),
                "UDP relay without room for MAX_DATAGRAM must not poll target POLLIN"
            );
        }

        // 5. Pending TCP connect (`target.is_some() && !connected`): must not poll
        //    host POLLIN while `connect()` is in flight, or queued client bytes
        //    would busy-spin `try_step` on `ENOTCONN` (#1412).
        {
            let (_h, host_fd) = UnixStream::pair().unwrap();
            let (_t, target_fd) = UnixStream::pair().unwrap();
            let pending = super::Relay {
                host: OwnedFd::from(host_fd),
                target: Some(OwnedFd::from(target_fd)),
                connected: false,
                host_connecting: false,
                gpu_bridge: false,
                header: Vec::new(),
                up: super::Pipe::new(),
                down: super::Pipe::new(),
                dead: false,
                udp: false,
                framed: false,
                udp_peer: None,
            };
            let mut pfds = Vec::new();
            pending.interest(&mut pfds);
            let host_raw = pending.host.as_raw_fd();
            let target_raw = pending.target.as_ref().unwrap().as_raw_fd();
            assert!(
                !pfds.iter().any(|p| p.fd == host_raw && p.events & libc::POLLIN != 0),
                "pending TCP connect must not poll host POLLIN: {pfds:?}"
            );
            assert!(
                pfds.iter().any(|p| p.fd == target_raw && p.events == libc::POLLOUT),
                "pending TCP connect must poll target POLLOUT: {pfds:?}"
            );
        }
    }

    #[test]
    fn vm_bridge_gateway_published_port_reaches_container_from_peer_and_self_and_blocks_internal_and_loopback() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use super::super::{net, netlink, sys};

        if unsafe { libc::geteuid() } != 0 {
            return;
        }

        struct Holder {
            pid: libc::pid_t,
            _life: OwnedFd,
            ns: std::fs::File,
        }
        impl Drop for Holder {
            fn drop(&mut self) {
                unsafe {
                    libc::kill(self.pid, libc::SIGKILL);
                    let mut st = 0;
                    libc::waitpid(self.pid, &mut st, 0);
                }
            }
        }

        let spawn_netns_holder = || -> Holder {
            let (ready_r, ready_w) = sys::pipe().unwrap();
            let (life_r, life_w) = sys::pipe().unwrap();
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0);
            if pid == 0 {
                drop((ready_r, life_w));
                unsafe {
                    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                    if libc::unshare(libc::CLONE_NEWNET) != 0 {
                        libc::_exit(1);
                    }
                    let _ = libc::write(ready_w.as_raw_fd(), b"1".as_ptr().cast(), 1);
                }
                drop(ready_w);
                let mut b = [0u8; 1];
                unsafe { libc::read(life_r.as_raw_fd(), b.as_mut_ptr().cast(), 1) };
                unsafe { libc::_exit(0) };
            }
            drop((ready_w, life_r));
            let mut b = [0u8; 1];
            assert_eq!(unsafe { libc::read(ready_r.as_raw_fd(), b.as_mut_ptr().cast(), 1) }, 1);
            let ns = std::fs::File::open(format!("/proc/{pid}/ns/net")).expect("open child netns");
            Holder { pid, _life: life_w, ns }
        };

        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            sys::close_now(&sys::close_ranges(&[]));
            unsafe {
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    libc::_exit(2);
                }
            }
            let mut nl = netlink::Netlink::open(libc::NETLINK_ROUTE).unwrap();
            netlink::set_up(&mut nl, 1).unwrap();
            sys::write_file("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
            let _ = sys::write_file("/proc/sys/net/bridge/bridge-nf-call-iptables", "0");

            let c1 = spawn_netns_holder();
            let c2 = spawn_netns_holder();
            let c3 = spawn_netns_holder();
            let c4 = spawn_netns_holder();
            let c5 = spawn_netns_holder();

            let mut bridges = net::Bridges::default();
            net::attach_container(&mut bridges, "kiri0", "kv_gw1", c1.pid, None, [172, 18, 0, 2], 16, [172, 18, 0, 1], None, None, net::Plug::default()).unwrap();
            net::attach_container(&mut bridges, "kiri0", "kv_gw2", c2.pid, None, [172, 18, 0, 3], 16, [172, 18, 0, 1], None, None, net::Plug::default()).unwrap();
            let internal_plug = net::Plug { internal: true, ..net::Plug::default() };
            net::attach_container(&mut bridges, "kiri1", "kv_gw3", c3.pid, None, [172, 19, 0, 2], 16, [172, 19, 0, 1], None, None, internal_plug).unwrap();
            // Separate `enable_icc=false` bridge: peers cannot reach each other directly at L2.
            let no_icc_plug = net::Plug { no_icc: true, ..net::Plug::default() };
            net::attach_container(&mut bridges, "kiri2", "kv_gw4", c4.pid, None, [172, 20, 0, 2], 16, [172, 20, 0, 1], None, None, no_icc_plug).unwrap();
            net::attach_container(&mut bridges, "kiri2", "kv_gw5", c5.pid, None, [172, 20, 0, 3], 16, [172, 20, 0, 1], None, None, no_icc_plug).unwrap();

            let dnat = [
                netlink::Dnat { udp: false, host_ip: [0; 4], host_port: 18080, to_ip: [172, 18, 0, 2], to_port: 8080 },
                netlink::Dnat { udp: false, host_ip: netlink::LOOPBACK, host_port: 18081, to_ip: [172, 18, 0, 2], to_port: 8080 },
            ];
            let internal = [netlink::InternalBridge { name: "kiri1".into(), gw4: Some([172, 19, 0, 1]), gw6: None }];
            netlink::install_nat_full(
                0,
                net::HOST_ADDR,
                net::HOST_RELAY_PORT,
                true,
                &dnat,
                [0; 4],
                &["kiri0".into(), "kiri1".into(), "kiri2".into()],
                &internal,
                None,
                net::EGRESS_RELAY_PORT,
                &[],
                &[],
                None,
                &[],
                true,
            )
            .unwrap();

            // Keep listener alive across ALL positive AND negative checks so a broken
            // DNAT rule cannot falsely pass by hitting an already-closed listener.
            let listener = netlink::in_netns(&c1.ns, || TcpListener::bind("0.0.0.0:8080")).unwrap();
            listener.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let accepted = Arc::new(AtomicUsize::new(0));
            let stop_srv = Arc::clone(&stop);
            let accepted_srv = Arc::clone(&accepted);
            let srv = std::thread::spawn(move || {
                while !stop_srv.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut conn, _)) => {
                            accepted_srv.fetch_add(1, Ordering::SeqCst);
                            let _ = conn.set_write_timeout(Some(std::time::Duration::from_secs(1)));
                            let _ = conn.write_all(b"ok");
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            // 1. Peer container on same bridge reaches published port via bridge gateway (#1352).
            let mut peer = netlink::in_netns(&c2.ns, || {
                TcpStream::connect_timeout(&std::net::SocketAddr::from(([172, 18, 0, 1], 18080)), std::time::Duration::from_secs(2))
            })
            .unwrap();
            peer.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            let mut buf = [0u8; 2];
            peer.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ok");
            drop(peer);

            // 2. Self-hairpin: server container reaches its own published port via bridge gateway.
            let mut myself = netlink::in_netns(&c1.ns, || {
                TcpStream::connect_timeout(&std::net::SocketAddr::from(([172, 18, 0, 1], 18080)), std::time::Duration::from_secs(2))
            })
            .unwrap();
            myself.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            let mut buf2 = [0u8; 2];
            myself.read_exact(&mut buf2).unwrap();
            assert_eq!(&buf2, b"ok");
            drop(myself);

            // 3. Loopback-only published port (`127.0.0.1:18081`) is refused on the bridge gateway
            //    while the server listener is STILL live.
            let lb_err = netlink::in_netns(&c2.ns, || {
                TcpStream::connect_timeout(&std::net::SocketAddr::from(([172, 18, 0, 1], 18081)), std::time::Duration::from_secs(2))
            })
            .unwrap_err();
            assert_eq!(lb_err.kind(), std::io::ErrorKind::ConnectionRefused, "loopback-only port must not answer on gateway: {lb_err}");

            // 4. Container on `--internal` bridge cannot reach published port via its gateway
            //    while the server listener is STILL live.
            let int_err = netlink::in_netns(&c3.ns, || {
                TcpStream::connect_timeout(&std::net::SocketAddr::from(([172, 19, 0, 1], 18080)), std::time::Duration::from_secs(2))
            })
            .unwrap_err();
            assert_eq!(int_err.kind(), std::io::ErrorKind::ConnectionRefused, "--internal bridge must not hit published-port DNAT: {int_err}");

            // 5. `enable_icc=false` bridge still isolates peers even with hairpin enabled on ports.
            let _icc_srv = netlink::in_netns(&c4.ns, || TcpListener::bind("0.0.0.0:9090")).unwrap();
            let icc_res = netlink::in_netns(&c5.ns, || {
                TcpStream::connect_timeout(&std::net::SocketAddr::from(([172, 20, 0, 2], 9090)), std::time::Duration::from_millis(250))
            });
            assert!(icc_res.is_err(), "enable_icc=false peers must remain isolated even with hairpin_mode=1");

            stop.store(true, Ordering::Relaxed);
            srv.join().unwrap();
            assert_eq!(accepted.load(Ordering::SeqCst), 2, "only the two legitimate gateway connects may reach listener");

            drop((c1, c2, c3, c4, c5));
            unsafe { libc::_exit(0) };
        }
        let mut status: libc::c_int = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "child failed with status {status}");
    }

    /// A datagram framed for the host's relay, or back from it.
    fn frame(datagram: &[u8]) -> Vec<u8> {
        let mut f = (datagram.len() as u16).to_be_bytes().to_vec();
        f.extend_from_slice(datagram);
        f
    }

    /// A client that sends two datagrams to `to` on one socket, and reads
    /// what comes back for each: (reply, the address it came from).
    fn udp_two(to: std::net::SocketAddrV4, name: &str) -> std::io::Result<[(String, std::net::SocketAddrV4); 2]> {
        let s = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))?;
        s.connect(to)?;
        s.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
        let mut out = Vec::new();
        for i in 0..2 {
            s.send(format!("ping {name} {i}").as_bytes())?;
            let mut b = [0u8; 128];
            let (n, from) = s.recv_from(&mut b)?;
            let from = match from {
                std::net::SocketAddr::V4(from) => from,
                std::net::SocketAddr::V6(_) => return Err(std::io::Error::other("an IPv6 reply")),
            };
            out.push((String::from_utf8_lossy(&b[..n]).into_owned(), from));
        }
        Ok(out.try_into().unwrap())
    }

    /// The Mac's relay on 1042 for a test's child: two sessions, each the
    /// `ip[4] port[2]` header then two datagrams answered as `pong <text>`;
    /// then for a while any further connection counts against the test.
    /// Reports the two headers and that count on `report`: 13 bytes.
    fn host_relay_process(sock: &std::path::Path, report: &std::os::fd::OwnedFd) -> i32 {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        let Ok(mac) = UnixListener::bind(sock) else { return 1 };
        let mut out = Vec::new();
        for _ in 0..2 {
            let Ok((mut s, _)) = mac.accept() else { return 1 };
            let mut header = [0u8; 6];
            if s.set_read_timeout(Some(std::time::Duration::from_secs(5))).is_err() || s.read_exact(&mut header).is_err() {
                return 1;
            }
            for _ in 0..2 {
                let mut len = [0u8; 2];
                if s.read_exact(&mut len).is_err() {
                    return 1;
                }
                let mut d = vec![0u8; u16::from_be_bytes(len) as usize];
                if s.read_exact(&mut d).is_err() || !d.starts_with(b"ping ") {
                    return 1;
                }
                let reply = format!("pong {}", String::from_utf8_lossy(&d[5..]));
                if s.write_all(&frame(reply.as_bytes())).is_err() {
                    return 1;
                }
            }
            out.extend_from_slice(&header);
        }
        let Ok(()) = mac.set_nonblocking(true) else { return 1 };
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
        let mut extra = 0;
        while std::time::Instant::now() < deadline {
            match mac.accept() {
                Ok(_) => extra += 1,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(std::time::Duration::from_millis(20)),
                Err(_) => break,
            }
        }
        out.push(extra.min(255) as u8);
        // SAFETY: writing the report on our own pipe.
        unsafe { libc::write(report.as_raw_fd(), out.as_ptr().cast(), out.len()) };
        0
    }

    /// UDP to the host address reaches the Mac's loopback, as TCP does: from
    /// a bridged container, taken by the tproxy rule with the port it
    /// dialled; and from the VM itself, redirected in the output chain, the
    /// port read back from conntrack. Each client hears from the address it
    /// dialled, on its socket, for as long as it goes on sending. A datagram
    /// sent straight to the relay's own port, and DNS, opens no session.
    #[test]
    fn host_udp_sessions_relay_datagrams_from_bridges_and_the_vm_itself() {
        use super::super::{net, netlink, sys};
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::net::UnixStream;

        // Requires root (CAP_NET_ADMIN / CLONE_NEWNET) on Linux.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }

        let sock_dir = std::env::temp_dir().join(format!("kiri-host-udp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sock_dir);
        std::fs::create_dir_all(&sock_dir).unwrap();
        let host_sock = sock_dir.join("h1042.sock");

        // A child with a network namespace of its own, so nothing of the
        // host machine's is touched: the VM, with a bridge and two
        // "containers" on it, the rules and the relay worker.
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            // A panic unwinds out of what is, to this fork, a secondary thread,
            // and the runtime would then exit with 0: the test would pass. A
            // hook answers a panic with the harness's own exit code instead.
            std::panic::set_hook(Box::new(|info| {
                eprintln!("child {info}");
                // SAFETY: exiting this fork at once, without unwinding.
                unsafe { libc::_exit(101) };
            }));
            sys::close_now(&sys::close_ranges(&[]));
            unsafe {
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    libc::_exit(2);
                }
            }
            let mut nl = netlink::Netlink::open(libc::NETLINK_ROUTE).unwrap();
            netlink::set_up(&mut nl, 1).unwrap();
            netlink::create_bridge(&mut nl, "eth0").unwrap();
            let eth0 = netlink::index_of("eth0").unwrap();
            netlink::add_address(&mut nl, eth0, [192, 168, 64, 2], 24).unwrap();
            netlink::set_up(&mut nl, eth0).unwrap();
            netlink::add_default_route(&mut nl, eth0, [192, 168, 64, 1]).unwrap();
            sys::write_file("/proc/sys/net/ipv4/ip_forward", "1").unwrap();

            let (c1_pid, c1_ns) = spawn_netns_holder();
            let (c2_pid, c2_ns) = spawn_netns_holder();
            let mut bridges = net::Bridges::default();
            for (veth, pid, ip) in [("kv_hu1", c1_pid, [172, 18, 0, 2]), ("kv_hu2", c2_pid, [172, 18, 0, 3])] {
                net::attach_container(&mut bridges, "kiri0", veth, pid, None, ip, 16, [172, 18, 0, 1], None, None, net::Plug::default()).unwrap();
            }
            let skip = [([127, 0, 0, 0], 8), ([172, 18, 0, 0], 16), ([192, 168, 64, 0], 24)];
            // As the VM has it (`net::uplink`): with the bridge hooks on, a
            // datagram from a bridge port reaches the UDP layer without the
            // socket the tproxy rule assigned to it (NO_SOCKET), and is dropped.
            sys::write_file("/proc/sys/net/bridge/bridge-nf-call-iptables", "0").unwrap();
            netlink::install_nat_with_egress(eth0, net::HOST_ADDR, net::HOST_RELAY_PORT, true, &[], [192, 168, 64, 1], &["kiri0".to_owned()], None, net::EGRESS_RELAY_PORT, &[], &skip).unwrap();
            netlink::install_tproxy_routing(net::HOST_ADDR).unwrap();
            netlink::install_tproxy_routing(net::HOST_ADDR).unwrap(); // there already

            // The Mac's relay: a process of its own, as the fork below needs
            // a single-threaded process.
            let (report_r, report_w) = sys::pipe().unwrap();
            let host_srv = unsafe { libc::fork() };
            assert!(host_srv >= 0);
            if host_srv == 0 {
                // SAFETY: exiting the stand-in without running destructors.
                unsafe { libc::_exit(host_relay_process(&host_sock, &report_w)) };
            }
            drop(report_w);

            let host_l = super::listen_host_bound(net::HOST_RELAY_PORT).unwrap();
            let egress_l = super::listen_host_bound(net::EGRESS_RELAY_PORT).unwrap();
            let udp_l = super::listen_host_udp(net::HOST_RELAY_PORT).unwrap();
            let udp_path = host_sock.clone();
            let worker = super::start_vm_relays_with(
                host_l,
                egress_l,
                Some(udp_l),
                net::HOST_ADDR,
                net::HOST_RELAY_PORT,
                || Err::<OwnedFd, _>(std::io::Error::other("no host-bound TCP in this test")),
                || Err::<OwnedFd, _>(std::io::Error::other("no egress TCP in this test")),
                move || UnixStream::connect(&udp_path).map(|s| (OwnedFd::from(s), false)),
            )
            .unwrap();
            let worker_pid = worker.pid();

            // 1) A bridged container: taken by tproxy, with the port it dialled.
            let bridged = netlink::in_netns(&c1_ns, || udp_two("198.19.248.254:2521".parse().unwrap(), "bridge")).unwrap();
            // 2) The VM itself: redirected in the output chain, the port
            //    from conntrack.
            let local = udp_two("198.19.248.254:2522".parse().unwrap(), "vm").unwrap();
            for (got, name) in [(&bridged[..], "bridge"), (&local[..], "vm")] {
                for (i, (reply, from)) in got.iter().enumerate() {
                    assert_eq!(reply, &format!("pong {name} {i}"), "each datagram answered, in the client's own session");
                    assert_eq!(*from, format!("198.19.248.254:{}", if name == "bridge" { 2521 } else { 2522 }).parse().unwrap(), "from the address the client dialled");
                }
            }
            // 3) No session for the relay's own port (dialled, or redirected
            //    onto) or for DNS, from the VM or from a bridge.
            for to in ["198.19.248.254:1026", "127.0.0.1:1026", "198.19.248.254:53"] {
                let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
                s.connect(to.parse::<std::net::SocketAddr>().unwrap()).unwrap();
                s.set_read_timeout(Some(std::time::Duration::from_millis(200))).unwrap();
                s.send(b"ping straight").unwrap();
                let mut b = [0u8; 64];
                assert!(s.recv_from(&mut b).is_err(), "{to} must not be relayed");
            }
            netlink::in_netns(&c2_ns, || {
                let s = std::net::UdpSocket::bind("0.0.0.0:0")?;
                s.connect("198.19.248.254:1026".parse::<std::net::SocketAddr>().unwrap())?;
                s.set_read_timeout(Some(std::time::Duration::from_millis(200)))?;
                s.send(b"ping straight")?;
                let mut b = [0u8; 64];
                assert!(s.recv_from(&mut b).is_err(), "the relay's own port, from a bridge, must not be relayed");
                Ok::<(), std::io::Error>(())
            })
            .unwrap();

            let mut report = [0u8; 13];
            // SAFETY: reading the report on our own pipe.
            assert_eq!(unsafe { libc::read(report_r.as_raw_fd(), report.as_mut_ptr().cast(), report.len()) }, 13);
            let mac_port = |port: u16| [127, 0, 0, 1].iter().copied().chain(port.to_be_bytes()).collect::<Vec<u8>>();
            assert_eq!(&report[..6], mac_port(2521), "the bridged client: the Mac's loopback, port 2521");
            assert_eq!(&report[6..12], mac_port(2522), "the VM's own client: the Mac's loopback, port 2522");
            assert_eq!(report[12], 0, "no session for anything else");

            drop(worker);
            // SAFETY: reaping our own children: the worker, the stand-in, the namespace holders.
            unsafe {
                libc::waitpid(worker_pid, std::ptr::null_mut(), 0);
                libc::kill(c1_pid, libc::SIGKILL);
                libc::kill(c2_pid, libc::SIGKILL);
                libc::waitpid(c1_pid, std::ptr::null_mut(), 0);
                libc::waitpid(c2_pid, std::ptr::null_mut(), 0);
                let mut hstatus: libc::c_int = 0;
                assert_eq!(libc::waitpid(host_srv, &mut hstatus, 0), host_srv);
                assert!(libc::WIFEXITED(hstatus) && libc::WEXITSTATUS(hstatus) == 0);
                libc::_exit(0);
            }
        }
        let mut status: libc::c_int = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        let _ = std::fs::remove_dir_all(&sock_dir);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "child failed with status {status}");
    }

    /// A relay whose peer only ACKs our FIN (FIN_WAIT2) must not keep both
    /// descriptors forever: the worker's descriptor limit is shared by every
    /// published port, egress connection and UDP session.
    fn stalled_relay() -> (UnixStream, UnixStream, super::Relay) {
        use std::io::Write;
        use std::net::Shutdown;
        use std::os::unix::net::UnixStream;

        let (mut host_peer, host_fd) = UnixStream::pair().unwrap();
        let (target_peer, target_fd) = UnixStream::pair().unwrap();
        host_fd.set_nonblocking(true).unwrap();
        target_fd.set_nonblocking(true).unwrap();
        let mut relay = super::Relay {
            host: OwnedFd::from(host_fd),
            target: Some(OwnedFd::from(target_fd)),
            connected: true,
            host_connecting: false,
            gpu_bridge: false,
            header: Vec::new(),
            up: super::Pipe::new(),
            down: super::Pipe::new(),
            dead: false,
            udp: false,
            framed: false,
            udp_peer: None,
        };
        host_peer.write_all(b"hi").unwrap();
        host_peer.shutdown(Shutdown::Write).unwrap();
        for _ in 0..4 {
            relay.step();
        }
        assert!(relay.is_half_closed(), "fixture must be half-closed");
        (host_peer, target_peer, relay)
    }

    fn peer_closed(sock: &UnixStream) -> bool {
        let mut pfd = libc::pollfd { fd: sock.as_raw_fd(), events: 0, revents: 0 };
        // SAFETY: polling a single valid pollfd we own.
        unsafe { libc::poll(&mut pfd, 1, 0) >= 0 && (pfd.revents & libc::POLLHUP) != 0 }
    }

    #[test]
    fn stalled_half_closed_relay_is_retired_and_frees_its_descriptors() {
        let (host_peer, target_peer, mut relay) = stalled_relay();
        relay.poll_peer_close();
        assert!(!relay.dead, "a fresh half-close keeps serving the client's upload");
        assert!(!peer_closed(&host_peer), "host side stays open while relay is alive");
        assert!(!peer_closed(&target_peer), "target side stays open while relay is alive");

        let stale = Instant::now() - super::HALF_CLOSED_IDLE - Duration::from_secs(1);
        relay.up.last_io = stale;
        relay.down.last_io = stale;
        relay.poll_peer_close();
        assert!(relay.dead, "a stalled half-closed relay must be retired after HALF_CLOSED_IDLE");
        drop(relay);
        assert!(peer_closed(&host_peer), "host descriptor must be closed when relay is dropped");
        assert!(peer_closed(&target_peer), "target descriptor must be closed when relay is dropped");
    }

    #[test]
    fn bytes_moving_in_a_half_closed_relay_reset_the_idle_deadline() {
        use std::io::{Read, Write};

        let (mut host_peer, mut target_peer, mut relay) = stalled_relay();
        let stale = Instant::now() - super::HALF_CLOSED_IDLE - Duration::from_secs(1);
        relay.up.last_io = stale;
        relay.down.last_io = stale;

        // The client's upload is still flowing: pump() must refresh the clock.
        target_peer.write_all(b"upload").unwrap();
        relay.step();
        assert!(relay.idle() < super::HALF_CLOSED_IDLE, "activity must reset the idle clock");
        relay.poll_peer_close();
        assert!(!relay.dead, "a half-closed relay carrying bytes must not be cut off");
        let mut got = [0u8; 6];
        host_peer.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"upload");
    }

    #[test]
    fn a_pile_of_stalled_half_closed_relays_gives_its_descriptors_back() {
        // The incident in the guest: hundreds of FIN_WAIT2 peers never send
        // their FIN, and the worker's 1024 descriptors are all held by them.
        // Verify POLLHUP directly on both peer ends so parallel tests never race
        // on process-wide /proc/self/fd counts (150 * 4 = 600 fds fits inside a
        // 1024 soft RLIMIT_NOFILE).
        let mut pairs: Vec<_> = (0..150).map(|_| stalled_relay()).collect();
        let mut relays: Vec<_> = pairs.iter_mut().map(|(_, _, r)| r).collect();

        let stale = Instant::now() - super::HALF_CLOSED_IDLE - Duration::from_secs(1);
        for r in &mut relays {
            r.up.last_io = stale;
            r.down.last_io = stale;
            r.poll_peer_close();
        }
        assert!(relays.iter().all(|r| r.dead), "every stalled relay must be retired");
        let peers: Vec<_> = pairs.into_iter().map(|(h, t, r)| { drop(r); (h, t) }).collect();
        assert!(
            peers.iter().all(|(h, t)| peer_closed(h) && peer_closed(t)),
            "both descriptors of every relay must be released"
        );
    }

    #[test]
    fn session_cap_retires_the_stalest_half_closed_relay() {
        let (_ah, _at, a) = stalled_relay();
        let (_bh, _bt, mut b) = stalled_relay();
        let (_ch, _ct, c) = stalled_relay();
        let stale = Instant::now() - super::HALF_CLOSED_IDLE - Duration::from_secs(10);
        b.up.last_io = stale;
        b.down.last_io = stale;
        let mut relays = vec![a, b, c];
        assert!(super::retire_stalest_half_closed(&mut relays));
        assert!(!relays[0].dead && relays[1].dead && !relays[2].dead, "only the stalest is retired");
    }
}
