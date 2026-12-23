//! Virtio-VSOCK device (device ID 19) with full stream credit accounting,
//! half-close (`SHUT_WR`), guest->host listeners, and host->guest `connect()`.
//!
//! Each vsock stream is bridged to a real macOS `AF_UNIX` `SOCK_STREAM`
//! `socketpair`, so callers (`kiri` daemon) receive a standard `OwnedFd` that
//! supports `poll`, `shutdown`, `try_clone`, and blocking or non-blocking I/O.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::mem::GuestMemory;
use super::virtio::{VIRTIO_F_VERSION_1, VirtQueue, VirtioDevice};

pub const HOST_CID: u64 = 2;
pub const GUEST_CID: u64 = 3;

/// The device's queue to the guest, and the one from it.
const RX: usize = 0;
const TX: usize = 1;

const HDR_LEN: usize = 44;
const TYPE_STREAM: u16 = 1;

const OP_REQUEST: u16 = 1;
const OP_RESPONSE: u16 = 2;
const OP_RST: u16 = 3;
const OP_SHUTDOWN: u16 = 4;
const OP_RW: u16 = 5;
const OP_CREDIT_UPDATE: u16 = 6;
const OP_CREDIT_REQUEST: u16 = 7;

const SHUTDOWN_RCV: u32 = 1 << 0;
const SHUTDOWN_SEND: u32 = 1 << 1;

const HOST_BUF_ALLOC: u32 = 256 * 1024;
const CREDIT_UPDATE_THRESHOLD: u32 = 64 * 1024;
/// Matches Linux's `VIRTIO_VSOCK_DEFAULT_RX_BUF_SIZE` (4096 bytes) so each
/// `OP_RW` packet fits cleanly inside a single guest RX descriptor chain.
/// `VirtioVsock::handle_queue(0)` also dynamically splits any larger packet
/// if a guest posts smaller RX buffers.
const MAX_RW_CHUNK: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ConnKey {
    host_port: u32,
    guest_port: u32,
}

#[derive(Clone)]
struct VsockPacket {
    src_cid: u64,
    dst_cid: u64,
    src_port: u32,
    dst_port: u32,
    op: u16,
    flags: u32,
    buf_alloc: u32,
    fwd_cnt: u32,
    payload: Vec<u8>,
}

impl VsockPacket {
    /// Splits an oversized `OP_RW` packet so `self.payload.len() <= max_payload`,
    /// returning the remaining tail packet (if any) to re-queue at the front.
    fn split_for_cap(&mut self, max_payload: usize) -> Option<Self> {
        if self.op == OP_RW && self.payload.len() > max_payload {
            let rest = self.payload.split_off(max_payload);
            let mut next = self.clone();
            next.payload = rest;
            Some(next)
        } else {
            None
        }
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < HDR_LEN {
            return None;
        }
        let len = u32::from_le_bytes(raw[24..28].try_into().unwrap()) as usize;
        let payload = raw.get(HDR_LEN..HDR_LEN + len)?.to_vec();
        Some(Self {
            src_cid: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            dst_cid: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
            src_port: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            dst_port: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
            op: u16::from_le_bytes(raw[30..32].try_into().unwrap()),
            flags: u32::from_le_bytes(raw[32..36].try_into().unwrap()),
            buf_alloc: u32::from_le_bytes(raw[36..40].try_into().unwrap()),
            fwd_cnt: u32::from_le_bytes(raw[40..44].try_into().unwrap()),
            payload,
        })
    }

    fn encode_header(&self, out: &mut [u8; HDR_LEN]) {
        out[0..8].copy_from_slice(&self.src_cid.to_le_bytes());
        out[8..16].copy_from_slice(&self.dst_cid.to_le_bytes());
        out[16..20].copy_from_slice(&self.src_port.to_le_bytes());
        out[20..24].copy_from_slice(&self.dst_port.to_le_bytes());
        out[24..28].copy_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out[28..30].copy_from_slice(&TYPE_STREAM.to_le_bytes());
        out[30..32].copy_from_slice(&self.op.to_le_bytes());
        out[32..36].copy_from_slice(&self.flags.to_le_bytes());
        out[36..40].copy_from_slice(&self.buf_alloc.to_le_bytes());
        out[40..44].copy_from_slice(&self.fwd_cnt.to_le_bytes());
    }
}

pub type ListenerCallback = Arc<dyn Fn(OwnedFd) + Send + Sync>;

struct PendingDial {
    result: Mutex<Option<io::Result<OwnedFd>>>,
    cv: Condvar,
    host_end: Mutex<Option<OwnedFd>>,
}

struct Conn {
    vmm_fd: OwnedFd,
    /// Bytes received from guest waiting to be written into `vmm_fd`.
    to_host: VecDeque<u8>,
    /// Guest's advertised receive window & forwarded count.
    peer_buf_alloc: u32,
    peer_fwd_cnt: u32,
    /// Total bytes sent host -> guest.
    tx_cnt: u32,
    /// Total bytes delivered guest -> `vmm_fd`.
    host_fwd_cnt: u32,
    /// Last `host_fwd_cnt` reported to guest.
    last_reported_fwd_cnt: u32,
    guest_sent_shutdown: bool,
    host_sent_eof: bool,
    credit_req_sent: bool,
    established: bool,
    pending_dial: Option<Arc<PendingDial>>,
}

impl Conn {
    fn peer_credit(&self) -> usize {
        if !self.established {
            return 0;
        }
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.peer_buf_alloc.saturating_sub(in_flight) as usize
    }

    fn host_buf_space(&self) -> usize {
        (HOST_BUF_ALLOC as usize).saturating_sub(self.to_host.len())
    }
}

fn make_socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    // SAFETY: valid 2-element array for `socketpair`.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let host_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let vmm_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    for fd in [host_fd.as_raw_fd(), vmm_fd.as_raw_fd()] {
        let one: libc::c_int = 1;
        // SAFETY: valid socket fd.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let sz: libc::c_int = 256 * 1024;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&sz as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&sz as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    // Only the VMM side is non-blocking; the caller side stays blocking (standard `OwnedFd`).
    unsafe {
        let flags = libc::fcntl(vmm_fd.as_raw_fd(), libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(vmm_fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    Ok((host_fd, vmm_fd))
}

fn make_wake_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    // SAFETY: valid 2-element array for `pipe`.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    for fd in [r.as_raw_fd(), w.as_raw_fd()] {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }
    Ok((r, w))
}

struct VsockInner {
    listeners: HashMap<u32, ListenerCallback>,
    conns: HashMap<ConnKey, Conn>,
    rx_packets: VecDeque<VsockPacket>,
}

/// Host-side handle to the vsock subsystem (register listeners, dial guest ports,
/// wake I/O worker).
pub struct VsockHost {
    inner: Arc<Mutex<VsockInner>>,
    wake_w: OwnedFd,
    next_ephemeral: AtomicU32,
    guest_stopped: AtomicBool,
    stop: Arc<AtomicBool>,
}

impl VsockHost {
    pub fn new() -> io::Result<(Arc<Self>, OwnedFd)> {
        let (wake_r, wake_w) = make_wake_pipe()?;
        let host = Arc::new(Self {
            inner: Arc::new(Mutex::new(VsockInner {
                listeners: HashMap::new(),
                conns: HashMap::new(),
                rx_packets: VecDeque::new(),
            })),
            wake_w,
            next_ephemeral: AtomicU32::new(0x4000_0000),
            guest_stopped: AtomicBool::new(false),
            stop: Arc::new(AtomicBool::new(false)),
        });
        Ok((host, wake_r))
    }

    pub fn wake(&self) {
        let b = [1u8; 1];
        // SAFETY: non-blocking write of 1 byte to self-owned wake pipe.
        unsafe {
            let _ = libc::write(self.wake_w.as_raw_fd(), b.as_ptr().cast(), 1);
        }
    }

    pub fn listen(&self, port: u32, cb: ListenerCallback) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.listeners.insert(port, cb);
    }

    pub fn connect(&self, guest_port: u32, timeout: Duration) -> io::Result<OwnedFd> {
        let (host_fd, vmm_fd) = make_socketpair()?;
        let host_port = self.next_ephemeral.fetch_add(1, Ordering::Relaxed);
        let key = ConnKey { host_port, guest_port };
        let pending = Arc::new(PendingDial {
            result: Mutex::new(None),
            cv: Condvar::new(),
            host_end: Mutex::new(Some(host_fd)),
        });
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            // With `inner` locked, so whoever closes the connections finds this one or it isn't made.
            if self.stopped() {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "VM is stopping"));
            }
            g.conns.insert(
                key,
                Conn {
                    vmm_fd,
                    to_host: VecDeque::new(),
                    peer_buf_alloc: 0,
                    peer_fwd_cnt: 0,
                    tx_cnt: 0,
                    host_fwd_cnt: 0,
                    last_reported_fwd_cnt: 0,
                    guest_sent_shutdown: false,
                    host_sent_eof: false,
                    credit_req_sent: false,
                    established: false,
                    pending_dial: Some(Arc::clone(&pending)),
                },
            );
            g.rx_packets.push_back(VsockPacket {
                src_cid: HOST_CID,
                dst_cid: GUEST_CID,
                src_port: host_port,
                dst_port: guest_port,
                op: OP_REQUEST,
                flags: 0,
                buf_alloc: HOST_BUF_ALLOC,
                fwd_cnt: 0,
                payload: Vec::new(),
            });
        }
        self.wake();

        let deadline = Instant::now() + timeout;
        let mut res = pending.result.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            // Before the answer, whose connection closes with the guest.
            if self.stopped() {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "VM stopped"));
            }
            if let Some(res) = res.take() {
                return res;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                drop(res);
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                g.conns.remove(&key);
                return Err(io::Error::new(io::ErrorKind::TimedOut, format!("vsock connect to port {guest_port} timed out")));
            }
            let (guard, _) = pending.cv.wait_timeout(res, left.min(Duration::from_millis(50))).unwrap_or_else(|e| e.into_inner());
            res = guard;
        }
    }

    fn stopped(&self) -> bool {
        self.guest_stopped.load(Ordering::Acquire) || self.stop.load(Ordering::Acquire)
    }

    /// The guest has stopped, so the I/O worker closes every connection, each as
    /// soon as all that the guest had sent on it is in the host's socket.
    pub fn set_guest_stopped(&self) {
        self.guest_stopped.store(true, Ordering::Release);
        self.wake();
    }

    /// Closes every connection at once, unread bytes and all, and ends the I/O worker.
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Release);
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            for (_, c) in g.conns.drain() {
                if let Some(p) = c.pending_dial {
                    let mut r = p.result.lock().unwrap_or_else(|e| e.into_inner());
                    if r.is_none() {
                        *r = Some(Err(io::Error::new(io::ErrorKind::NotConnected, "VM stopped")));
                        p.cv.notify_all();
                    }
                }
            }
        }
        self.wake();
    }
}

pub struct VirtioVsock {
    host: Arc<VsockHost>,
}

impl VirtioVsock {
    pub fn new(host: Arc<VsockHost>) -> Self {
        Self { host }
    }

    fn handle_tx_packet(&self, pkt: VsockPacket) {
        let mut g = self.host.inner.lock().unwrap_or_else(|e| e.into_inner());
        let key = ConnKey { host_port: pkt.dst_port, guest_port: pkt.src_port };

        match pkt.op {
            // Its connections are being closed, or are closed already.
            OP_REQUEST if self.host.stopped() => {}
            OP_REQUEST => {
                if let Some(cb) = g.listeners.get(&pkt.dst_port).cloned() {
                    match make_socketpair() {
                        Ok((host_fd, vmm_fd)) => {
                            g.conns.insert(
                                key,
                                Conn {
                                    vmm_fd,
                                    to_host: VecDeque::new(),
                                    peer_buf_alloc: pkt.buf_alloc,
                                    peer_fwd_cnt: pkt.fwd_cnt,
                                    tx_cnt: 0,
                                    host_fwd_cnt: 0,
                                    last_reported_fwd_cnt: 0,
                                    guest_sent_shutdown: false,
                                    host_sent_eof: false,
                                    credit_req_sent: false,
                                    established: true,
                                    pending_dial: None,
                                },
                            );
                            g.rx_packets.push_back(VsockPacket {
                                src_cid: HOST_CID,
                                dst_cid: GUEST_CID,
                                src_port: key.host_port,
                                dst_port: key.guest_port,
                                op: OP_RESPONSE,
                                flags: 0,
                                buf_alloc: HOST_BUF_ALLOC,
                                fwd_cnt: 0,
                                payload: Vec::new(),
                            });
                            drop(g);
                            cb(host_fd);
                            self.host.wake();
                            return;
                        }
                        Err(_) => {
                            g.rx_packets.push_back(VsockPacket {
                                src_cid: HOST_CID,
                                dst_cid: GUEST_CID,
                                src_port: key.host_port,
                                dst_port: key.guest_port,
                                op: OP_RST,
                                flags: 0,
                                buf_alloc: 0,
                                fwd_cnt: 0,
                                payload: Vec::new(),
                            });
                        }
                    }
                } else {
                    g.rx_packets.push_back(VsockPacket {
                        src_cid: HOST_CID,
                        dst_cid: GUEST_CID,
                        src_port: key.host_port,
                        dst_port: key.guest_port,
                        op: OP_RST,
                        flags: 0,
                        buf_alloc: 0,
                        fwd_cnt: 0,
                        payload: Vec::new(),
                    });
                }
            }
            OP_RESPONSE => {
                if let Some(c) = g.conns.get_mut(&key) {
                    c.peer_buf_alloc = pkt.buf_alloc;
                    c.peer_fwd_cnt = pkt.fwd_cnt;
                    c.credit_req_sent = false;
                    c.established = true;
                    if let Some(p) = c.pending_dial.take() {
                        let fd = p.host_end.lock().unwrap_or_else(|e| e.into_inner()).take();
                        let mut r = p.result.lock().unwrap_or_else(|e| e.into_inner());
                        *r = Some(fd.ok_or_else(|| io::Error::other("missing socketpair fd")));
                        p.cv.notify_all();
                    }
                }
            }
            OP_RST => {
                if let Some(c) = g.conns.remove(&key)
                    && let Some(p) = c.pending_dial
                {
                    let mut r = p.result.lock().unwrap_or_else(|e| e.into_inner());
                    if r.is_none() {
                        *r = Some(Err(io::Error::new(io::ErrorKind::ConnectionRefused, "vsock connection refused")));
                        p.cv.notify_all();
                    }
                }
            }
            OP_SHUTDOWN => {
                let mut remove_conn = false;
                if let Some(c) = g.conns.get_mut(&key) {
                    c.peer_buf_alloc = pkt.buf_alloc;
                    c.peer_fwd_cnt = pkt.fwd_cnt;
                    if pkt.flags & SHUTDOWN_SEND != 0 {
                        c.guest_sent_shutdown = true;
                        if c.to_host.is_empty() {
                            unsafe {
                                let _ = libc::shutdown(c.vmm_fd.as_raw_fd(), libc::SHUT_WR);
                            }
                        }
                    }
                    if pkt.flags & SHUTDOWN_RCV != 0 {
                        c.host_sent_eof = true;
                    }
                    if c.guest_sent_shutdown && c.host_sent_eof && c.to_host.is_empty() {
                        remove_conn = true;
                    }
                }
                if remove_conn {
                    g.conns.remove(&key);
                    g.rx_packets.push_back(VsockPacket {
                        src_cid: HOST_CID,
                        dst_cid: GUEST_CID,
                        src_port: key.host_port,
                        dst_port: key.guest_port,
                        op: OP_RST,
                        flags: 0,
                        buf_alloc: 0,
                        fwd_cnt: 0,
                        payload: Vec::new(),
                    });
                }
            }
            OP_RW => {
                let mut send_rst = false;
                if let Some(c) = g.conns.get_mut(&key) {
                    c.peer_buf_alloc = pkt.buf_alloc;
                    c.peer_fwd_cnt = pkt.fwd_cnt;
                    c.credit_req_sent = false;
                    if !pkt.payload.is_empty() {
                        c.to_host.extend(&pkt.payload);
                        // Opportunistically flush non-blocking to `vmm_fd` immediately.
                        let closed = drain_to_host(c);
                        if closed {
                            send_rst = true;
                        } else if c.host_fwd_cnt.wrapping_sub(c.last_reported_fwd_cnt) >= CREDIT_UPDATE_THRESHOLD {
                            c.last_reported_fwd_cnt = c.host_fwd_cnt;
                            let fwd = c.host_fwd_cnt;
                            g.rx_packets.push_back(VsockPacket {
                                src_cid: HOST_CID,
                                dst_cid: GUEST_CID,
                                src_port: key.host_port,
                                dst_port: key.guest_port,
                                op: OP_CREDIT_UPDATE,
                                flags: 0,
                                buf_alloc: HOST_BUF_ALLOC,
                                fwd_cnt: fwd,
                                payload: Vec::new(),
                            });
                        }
                    }
                } else {
                    send_rst = true;
                }
                if send_rst {
                    g.conns.remove(&key);
                    g.rx_packets.push_back(VsockPacket {
                        src_cid: HOST_CID,
                        dst_cid: GUEST_CID,
                        src_port: key.host_port,
                        dst_port: key.guest_port,
                        op: OP_RST,
                        flags: 0,
                        buf_alloc: 0,
                        fwd_cnt: 0,
                        payload: Vec::new(),
                    });
                }
            }
            OP_CREDIT_UPDATE => {
                if let Some(c) = g.conns.get_mut(&key) {
                    c.peer_buf_alloc = pkt.buf_alloc;
                    c.peer_fwd_cnt = pkt.fwd_cnt;
                    c.credit_req_sent = false;
                }
            }
            OP_CREDIT_REQUEST => {
                if let Some(c) = g.conns.get_mut(&key) {
                    c.peer_buf_alloc = pkt.buf_alloc;
                    c.peer_fwd_cnt = pkt.fwd_cnt;
                    c.last_reported_fwd_cnt = c.host_fwd_cnt;
                    let fwd = c.host_fwd_cnt;
                    g.rx_packets.push_back(VsockPacket {
                        src_cid: HOST_CID,
                        dst_cid: GUEST_CID,
                        src_port: key.host_port,
                        dst_port: key.guest_port,
                        op: OP_CREDIT_UPDATE,
                        flags: 0,
                        buf_alloc: HOST_BUF_ALLOC,
                        fwd_cnt: fwd,
                        payload: Vec::new(),
                    });
                }
            }
            _ => {}
        }
        drop(g);
        self.host.wake();
    }
}

/// Drains buffered guest->host bytes into `c.vmm_fd` non-blockingly. Returns `true` if peer closed (`EPIPE`/`ECONNRESET`).
fn drain_to_host(c: &mut Conn) -> bool {
    let fd = c.vmm_fd.as_raw_fd();
    while !c.to_host.is_empty() {
        let (front, _) = c.to_host.as_slices();
        if front.is_empty() {
            c.to_host.make_contiguous();
            continue;
        }
        // SAFETY: valid non-blocking unix stream socket with `SO_NOSIGPIPE`.
        let n = unsafe { libc::write(fd, front.as_ptr().cast(), front.len()) };
        if n > 0 {
            let n = n as usize;
            c.to_host.drain(..n);
            c.host_fwd_cnt = c.host_fwd_cnt.wrapping_add(n as u32);
        } else if n < 0 {
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::WouldBlock => break,
                io::ErrorKind::Interrupted => continue,
                _ => return true,
            }
        } else {
            return true;
        }
    }
    if c.to_host.is_empty() && c.guest_sent_shutdown {
        unsafe {
            let _ = libc::shutdown(fd, libc::SHUT_WR);
        }
    }
    false
}

impl VirtioDevice for VirtioVsock {
    fn device_id(&self) -> u32 {
        19
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1
    }

    fn num_queues(&self) -> usize {
        // 0 = rx, 1 = tx, 2 = event
        3
    }

    fn read_config(&self, offset: u64, size: usize) -> u64 {
        let bytes = GUEST_CID.to_le_bytes();
        let off = offset as usize;
        let mut val = 0u64;
        for i in 0..size.min(8) {
            if let Some(&b) = bytes.get(off + i) {
                val |= (b as u64) << (i * 8);
            }
        }
        val
    }

    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool {
        let mut signaled = false;
        match queue_idx {
            RX => {
                loop {
                    let pkt = {
                        let mut g = self.host.inner.lock().unwrap_or_else(|e| e.into_inner());
                        g.rx_packets.pop_front()
                    };
                    let Some(mut pkt) = pkt else { break };
                    let Some(head) = q.pop_avail(mem) else {
                        let mut g = self.host.inner.lock().unwrap_or_else(|e| e.into_inner());
                        g.rx_packets.push_front(pkt);
                        break;
                    };
                    let chain = q.collect_chain(mem, head);
                    let chain_cap: usize = chain.iter().map(|d| d.len as usize).sum();
                    if chain_cap < HDR_LEN {
                        let mut g = self.host.inner.lock().unwrap_or_else(|e| e.into_inner());
                        g.rx_packets.push_front(pkt);
                        q.push_used(mem, head, 0);
                        signaled = true;
                        break;
                    }
                    // Never truncate an `OP_RW` packet to fit a smaller guest RX
                    // descriptor chain (Linux posts 4096-byte payload buffers):
                    // split and re-queue any excess payload at the front of `rx_packets`.
                    let max_payload = chain_cap - HDR_LEN;
                    if let Some(next_pkt) = pkt.split_for_cap(max_payload) {
                        let mut g = self.host.inner.lock().unwrap_or_else(|e| e.into_inner());
                        g.rx_packets.push_front(next_pkt);
                    }
                    let mut hdr = [0u8; HDR_LEN];
                    pkt.encode_header(&mut hdr);
                    let mut total_bytes = Vec::with_capacity(HDR_LEN + pkt.payload.len());
                    total_bytes.extend_from_slice(&hdr);
                    total_bytes.extend_from_slice(&pkt.payload);

                    let mut off = 0usize;
                    for d in chain {
                        if off >= total_bytes.len() {
                            break;
                        }
                        let cap = (d.len as usize).min(total_bytes.len() - off);
                        if mem.write_bytes(d.addr, &total_bytes[off..off + cap]).is_ok() {
                            off += cap;
                        }
                    }
                    q.push_used(mem, head, off as u32);
                    signaled = true;
                }
            }
            TX => {
                while let Some(head) = q.pop_avail(mem) {
                    let chain = q.collect_chain(mem, head);
                    let mut raw = Vec::new();
                    for d in chain {
                        let len = d.len as usize;
                        if len > 0 {
                            let start = raw.len();
                            raw.resize(start + len, 0);
                            if mem.read_bytes(d.addr, &mut raw[start..]).is_err() {
                                raw.truncate(start);
                            }
                        }
                    }
                    q.push_used(mem, head, 0);
                    signaled = true;
                    if let Some(pkt) = VsockPacket::decode(&raw) {
                        self.handle_tx_packet(pkt);
                    }
                }
            }
            // Queue 2: Event queue (not used in steady state)
            2 => {}
            _ => {}
        }
        signaled
    }
}

/// Spawns the background vsock I/O worker that polls host socketpairs and
/// delivers host->guest `OP_RW` / `OP_SHUTDOWN` / `OP_CREDIT_UPDATE` packets
/// into the vsock RX virtqueue. `serve_queue` runs the device's side of one of its
/// queues, with the device locked.
pub fn spawn_vsock_worker(
    host: Arc<VsockHost>,
    wake_r: OwnedFd,
    mut serve_queue: impl FnMut(usize) + Send + 'static,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().name("kiri-vsock-io".into()).spawn(move || {
        let mut pollfds: Vec<libc::pollfd> = Vec::new();
        let mut keys: Vec<ConnKey> = Vec::new();
        let mut read_buf = vec![0u8; MAX_RW_CHUNK];

        while !host.stop.load(Ordering::Acquire) {
            pollfds.clear();
            keys.clear();
            pollfds.push(libc::pollfd { fd: wake_r.as_raw_fd(), events: libc::POLLIN, revents: 0 });

            let guest_stopped = host.guest_stopped.load(Ordering::Acquire);
            if guest_stopped {
                // Another vCPU may still be taking packets from the guest, or not have got to
                // them. After this they are all in `to_host`, for the sweep below.
                serve_queue(TX);
            }

            let mut need_deliver = false;
            {
                let mut g = host.inner.lock().unwrap_or_else(|e| e.into_inner());
                let VsockInner { conns, rx_packets, .. } = &mut *g;
                if guest_stopped {
                    // `true` from the drain: the host's end is gone too, so nobody reads the rest.
                    conns.retain(|_, c| !drain_to_host(c) && !c.to_host.is_empty());
                }
                for (&k, c) in conns.iter_mut() {
                    let mut ev = 0i16;
                    if c.established && !c.host_sent_eof && rx_packets.len() < 128 {
                        if c.peer_credit() > 0 {
                            ev |= libc::POLLIN;
                        } else if !c.credit_req_sent {
                            c.credit_req_sent = true;
                            let fwd = c.host_fwd_cnt;
                            rx_packets.push_back(VsockPacket {
                                src_cid: HOST_CID,
                                dst_cid: GUEST_CID,
                                src_port: k.host_port,
                                dst_port: k.guest_port,
                                op: OP_CREDIT_REQUEST,
                                flags: 0,
                                buf_alloc: HOST_BUF_ALLOC,
                                fwd_cnt: fwd,
                                payload: Vec::new(),
                            });
                        }
                    }
                    if !c.to_host.is_empty() {
                        ev |= libc::POLLOUT;
                    }
                    if ev != 0 {
                        pollfds.push(libc::pollfd { fd: c.vmm_fd.as_raw_fd(), events: ev, revents: 0 });
                        keys.push(k);
                    }
                }
                if !rx_packets.is_empty() {
                    need_deliver = true;
                }
            }

            if need_deliver {
                serve_queue(RX);
            }

            // SAFETY: valid `pollfds` slice.
            let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, 50) };
            if rc <= 0 {
                continue;
            }
            if pollfds[0].revents & libc::POLLIN != 0 {
                let mut drain = [0u8; 64];
                while unsafe { libc::read(wake_r.as_raw_fd(), drain.as_mut_ptr().cast(), drain.len()) } > 0 {}
            }

            let mut produced = false;
            {
                let mut g = host.inner.lock().unwrap_or_else(|e| e.into_inner());
                let VsockInner { conns, rx_packets, .. } = &mut *g;
                let mut to_remove = Vec::new();
                for (i, &key) in keys.iter().enumerate() {
                    let rev = pollfds[i + 1].revents;
                    if rev == 0 {
                        continue;
                    }
                    let Some(c) = conns.get_mut(&key) else { continue };
                    let fd: RawFd = c.vmm_fd.as_raw_fd();

                    if rev & libc::POLLOUT != 0 && !c.to_host.is_empty() {
                        let closed = drain_to_host(c);
                        if closed {
                            to_remove.push((key, true));
                            continue;
                        }
                        if c.host_fwd_cnt.wrapping_sub(c.last_reported_fwd_cnt) >= CREDIT_UPDATE_THRESHOLD
                            || (c.host_buf_space() >= (HOST_BUF_ALLOC as usize) / 2
                                && c.host_fwd_cnt != c.last_reported_fwd_cnt)
                        {
                            c.last_reported_fwd_cnt = c.host_fwd_cnt;
                            let fwd = c.host_fwd_cnt;
                            rx_packets.push_back(VsockPacket {
                                src_cid: HOST_CID,
                                dst_cid: GUEST_CID,
                                src_port: key.host_port,
                                dst_port: key.guest_port,
                                op: OP_CREDIT_UPDATE,
                                flags: 0,
                                buf_alloc: HOST_BUF_ALLOC,
                                fwd_cnt: fwd,
                                payload: Vec::new(),
                            });
                            produced = true;
                        }
                    }

                    if rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 && !c.host_sent_eof {
                        for _ in 0..16 {
                            if rx_packets.len() >= 128 {
                                break;
                            }
                            let credit = c.peer_credit().min(MAX_RW_CHUNK);
                            if credit == 0 {
                                break;
                            }
                            let n = unsafe { libc::read(fd, read_buf.as_mut_ptr().cast(), credit) };
                            if n > 0 {
                                let n = n as usize;
                                c.tx_cnt = c.tx_cnt.wrapping_add(n as u32);
                                let fwd = c.host_fwd_cnt;
                                c.last_reported_fwd_cnt = fwd;
                                rx_packets.push_back(VsockPacket {
                                    src_cid: HOST_CID,
                                    dst_cid: GUEST_CID,
                                    src_port: key.host_port,
                                    dst_port: key.guest_port,
                                    op: OP_RW,
                                    flags: 0,
                                    buf_alloc: HOST_BUF_ALLOC,
                                    fwd_cnt: fwd,
                                    payload: read_buf[..n].to_vec(),
                                });
                                produced = true;
                                if n < credit {
                                    break;
                                }
                            } else if n == 0 {
                                c.host_sent_eof = true;
                                let fwd = c.host_fwd_cnt;
                                rx_packets.push_back(VsockPacket {
                                    src_cid: HOST_CID,
                                    dst_cid: GUEST_CID,
                                    src_port: key.host_port,
                                    dst_port: key.guest_port,
                                    op: OP_SHUTDOWN,
                                    flags: SHUTDOWN_SEND,
                                    buf_alloc: HOST_BUF_ALLOC,
                                    fwd_cnt: fwd,
                                    payload: Vec::new(),
                                });
                                produced = true;
                                if c.guest_sent_shutdown && c.to_host.is_empty() {
                                    to_remove.push((key, false));
                                }
                                break;
                            } else {
                                let err = io::Error::last_os_error();
                                if err.kind() != io::ErrorKind::WouldBlock && err.kind() != io::ErrorKind::Interrupted {
                                    to_remove.push((key, true));
                                }
                                break;
                            }
                        }
                    }
                }
                for (key, send_rst) in to_remove {
                    conns.remove(&key);
                    if send_rst {
                        rx_packets.push_back(VsockPacket {
                            src_cid: HOST_CID,
                            dst_cid: GUEST_CID,
                            src_port: key.host_port,
                            dst_port: key.guest_port,
                            op: OP_RST,
                            flags: 0,
                            buf_alloc: 0,
                            fwd_cnt: 0,
                            payload: Vec::new(),
                        });
                        produced = true;
                    }
                }
            }

            if produced {
                serve_queue(RX);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc::{self, Receiver};

    use super::super::on_stop;
    use crate::Event;

    const PORT: u32 = 1024;

    /// The host's side with its I/O worker running, and the device the guest talks to.
    fn running_host() -> (Arc<VsockHost>, VirtioVsock) {
        let (host, wake_r) = VsockHost::new().unwrap();
        spawn_vsock_worker(Arc::clone(&host), wake_r, |_| {}).unwrap();
        let guest = VirtioVsock::new(Arc::clone(&host));
        (host, guest)
    }

    fn from_guest(op: u16, payload: &[u8]) -> VsockPacket {
        VsockPacket {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 5000,
            dst_port: PORT,
            op,
            flags: 0,
            buf_alloc: 0,
            fwd_cnt: 0,
            payload: payload.to_vec(),
        }
    }

    /// The guest connects to the host; returns the host's end, whose reads give up after 5 s.
    fn guest_connects(host: &VsockHost, guest: &VirtioVsock) -> UnixStream {
        let (tx, rx) = mpsc::channel();
        host.listen(PORT, Arc::new(move |fd| tx.send(fd).unwrap()));
        guest.handle_tx_packet(from_guest(OP_REQUEST, &[]));
        let conn = UnixStream::from(rx.recv_timeout(Duration::from_secs(5)).unwrap());
        // macOS refuses this once the other end has closed, and then no read waits.
        let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
        conn
    }

    /// More than the socket holds, so part of it stays in the device until the host reads.
    fn guest_sends_1_mib(guest: &VirtioVsock) -> Vec<u8> {
        let sent: Vec<u8> = (0..1u32 << 20).map(|i| (i % 251) as u8).collect();
        for chunk in sent.chunks(64 << 10) {
            guest.handle_tx_packet(from_guest(OP_RW, chunk));
        }
        sent
    }

    /// Runs what the engine runs when the VM stops by itself.
    fn vm_stops(host: &Arc<VsockHost>, reason: &Arc<Mutex<Option<String>>>) -> Receiver<Event> {
        let (tx, events) = mpsc::channel();
        let on_stop = on_stop(Arc::clone(reason), Arc::default(), Arc::clone(host), tx);
        on_stop(Some("failed to remap".into()));
        events
    }

    /// The daemon learns that the VM is gone from the agent's connection closing, and asks why
    /// right then, so the connection stays open until the reason is there.
    #[test]
    fn a_vm_that_stops_itself_closes_the_agents_connection() {
        let (host, guest) = running_host();
        let mut agent = guest_connects(&host, &guest);
        let reason: Arc<Mutex<Option<String>>> = Arc::default();
        let unrecorded = reason.lock().unwrap();
        let stopping = thread::spawn({
            let (host, reason) = (Arc::clone(&host), Arc::clone(&reason));
            move || vm_stops(&host, &reason)
        });
        let (long, short) = (agent.read_timeout().unwrap(), Duration::from_millis(100));
        agent.set_read_timeout(Some(short)).unwrap();
        let early = agent.read(&mut [0; 16]).map_err(|e| e.kind());
        assert_eq!(early, Err(io::ErrorKind::WouldBlock), "no reason yet");
        agent.set_read_timeout(long).unwrap();

        drop(unrecorded);

        assert_eq!(agent.read(&mut [0; 16]).expect("still open"), 0);
        let why = reason.lock().unwrap().clone();
        assert_eq!(
            why.as_deref(),
            Some("VM stopped with error: failed to remap")
        );
        let event = stopping.join().unwrap().try_recv();
        assert!(matches!(event, Ok(Event::Stopped(Some(_)))));
    }

    /// Whatever the guest itself had left unread.
    #[test]
    fn what_a_guest_sent_before_it_stopped_is_still_read() {
        let (host, guest) = running_host();
        let mut conn = guest_connects(&host, &guest);
        conn.write_all(b"unread by the guest").unwrap();
        let sent = guest_sends_1_mib(&guest);

        vm_stops(&host, &Arc::default());

        let mut got = Vec::new();
        conn.read_to_end(&mut got).expect("still open");
        assert_eq!(got.len(), sent.len());
        assert!(got == sent);
    }

    /// Another vCPU can stop the VM while one takes a packet, with the device locked, and
    /// before the guest's last packet is taken.
    #[test]
    fn packets_on_their_way_when_the_guest_stops_are_still_read() {
        let (host, wake_r) = VsockHost::new().unwrap();
        let guest = Arc::new(VirtioVsock::new(Arc::clone(&host)));
        let device = Arc::new(Mutex::new(Vec::new()));
        let serve_queue = {
            let (device, guest) = (Arc::clone(&device), Arc::clone(&guest));
            move |queue| {
                if queue == TX {
                    let mut sent = device.lock().unwrap();
                    sent.drain(..).for_each(|p| guest.handle_tx_packet(p));
                }
            }
        };
        spawn_vsock_worker(Arc::clone(&host), wake_r, serve_queue).unwrap();
        let mut conn = guest_connects(&host, &guest);
        let mut sent = device.lock().unwrap();

        vm_stops(&host, &Arc::default());

        // Long enough for a worker that doesn't wait for the device to close the connection.
        thread::sleep(Duration::from_millis(100));
        guest.handle_tx_packet(from_guest(OP_RW, b"taken, "));
        sent.push(from_guest(OP_RW, b"queued"));
        drop(sent);
        let mut got = String::new();
        conn.read_to_string(&mut got).expect("still open");
        assert_eq!(got, "taken, queued");
    }

    /// `poll` returns at once for a socket whose other end has closed, so keeping one spins the worker.
    #[test]
    fn a_stopped_guests_connection_goes_when_its_reader_does() {
        let (host, guest) = running_host();
        let conn = guest_connects(&host, &guest);
        guest_sends_1_mib(&guest);

        vm_stops(&host, &Arc::default());
        drop(conn);

        let deadline = Instant::now() + Duration::from_secs(5);
        while !host.inner.lock().unwrap().conns.is_empty() {
            assert!(Instant::now() < deadline, "still kept");
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// A dial the guest had not answered, one made after it stopped, and a connection it had
    /// asked for. After `shutdown` no worker is left to close one.
    #[test]
    fn nothing_connects_to_or_from_a_stopped_guest() {
        let (host, guest) = running_host();
        let dial = |host: &VsockHost| {
            let dialled = host.connect(7000, Duration::from_secs(5));
            dialled.unwrap_err().kind()
        };
        let waiting = thread::spawn({
            let host = Arc::clone(&host);
            move || dial(&host)
        });
        while host.inner.lock().unwrap().conns.is_empty() {
            assert!(!waiting.is_finished(), "gave up before the guest stopped");
            thread::yield_now();
        }

        vm_stops(&host, &Arc::default());

        assert_eq!(waiting.join().unwrap(), io::ErrorKind::NotConnected);
        assert_eq!(dial(&host), io::ErrorKind::NotConnected);
        host.listen(PORT, Arc::new(|_| panic!("accepted a stopped guest")));
        guest.handle_tx_packet(from_guest(OP_REQUEST, &[]));
        host.shutdown();
        assert_eq!(dial(&host), io::ErrorKind::NotConnected);
        guest.handle_tx_packet(from_guest(OP_REQUEST, &[]));
        assert!(host.inner.lock().unwrap().conns.is_empty());
    }

    /// The connection is closed already, so its end is no use to the caller.
    #[test]
    fn a_dial_answered_as_the_guest_stops_fails() {
        let (host, _guest) = running_host();
        let dialling = thread::spawn({
            let host = Arc::clone(&host);
            move || host.connect(7000, Duration::from_secs(5))
        });
        let dial = loop {
            assert!(!dialling.is_finished(), "gave up before the guest stopped");
            if let Some(c) = host.inner.lock().unwrap().conns.values().next() {
                break c.pending_dial.clone().unwrap();
            }
            thread::yield_now();
        };
        let mut answer = dial.result.lock().unwrap();

        host.set_guest_stopped();

        *answer = Some(Ok(dial.host_end.lock().unwrap().take().unwrap()));
        drop(answer);
        let dialled = dialling.join().unwrap();
        assert_eq!(dialled.unwrap_err().kind(), io::ErrorKind::NotConnected);
    }

    #[test]
    fn vsock_packet_roundtrip_preserves_header_and_payload() {
        let pkt = VsockPacket {
            src_cid: HOST_CID,
            dst_cid: GUEST_CID,
            src_port: 0x4000_0001,
            dst_port: 5000,
            op: OP_RW,
            flags: SHUTDOWN_SEND,
            buf_alloc: HOST_BUF_ALLOC,
            fwd_cnt: 123_456,
            payload: b"hello-kiri-hvf".to_vec(),
        };
        let mut raw = vec![0u8; HDR_LEN + pkt.payload.len()];
        let mut hdr = [0u8; HDR_LEN];
        pkt.encode_header(&mut hdr);
        raw[..HDR_LEN].copy_from_slice(&hdr);
        raw[HDR_LEN..].copy_from_slice(&pkt.payload);

        let dec = VsockPacket::decode(&raw).expect("decode packet");
        assert_eq!(dec.src_cid, HOST_CID);
        assert_eq!(dec.dst_cid, GUEST_CID);
        assert_eq!(dec.src_port, 0x4000_0001);
        assert_eq!(dec.dst_port, 5000);
        assert_eq!(dec.op, OP_RW);
        assert_eq!(dec.flags, SHUTDOWN_SEND);
        assert_eq!(dec.buf_alloc, HOST_BUF_ALLOC);
        assert_eq!(dec.fwd_cnt, 123_456);
        assert_eq!(dec.payload, b"hello-kiri-hvf");
        assert!(VsockPacket::decode(&raw[..HDR_LEN - 1]).is_none());
        assert!(VsockPacket::decode(&raw[..HDR_LEN + 2]).is_none());
    }

    #[test]
    fn vsock_rx_splits_large_rw_packets_without_truncation() {
        let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let mut cur = VsockPacket {
            src_cid: HOST_CID,
            dst_cid: GUEST_CID,
            src_port: 0x4000_0001,
            dst_port: 5000,
            op: OP_RW,
            flags: 0,
            buf_alloc: HOST_BUF_ALLOC,
            fwd_cnt: 0,
            payload: payload.clone(),
        };
        let mut reassembled = Vec::new();
        let mut chunks = 0usize;
        loop {
            let tail = cur.split_for_cap(4096);
            assert!(cur.payload.len() <= 4096);
            reassembled.extend_from_slice(&cur.payload);
            chunks += 1;
            match tail {
                Some(next) => cur = next,
                None => break,
            }
        }
        assert_eq!(chunks, 3);
        assert_eq!(reassembled, payload);
    }
}
