//! A self-contained userspace Ethernet / ARP / DHCP / ICMP / UDP / TCP NAT
//! stack for the VM's network card.
//!
//! Runs completely unprivileged on macOS (no root and no restricted
//! `com.apple.vm.networking` entitlement), answers DHCP in < 1 ms on
//! `192.168.64.2/24` (gateway `192.168.64.1`), and forwards TCP, UDP, DNS,
//! and ICMP echo traffic using standard macOS sockets.
//!
//! It deals in Ethernet frames only. How frames reach the guest is a
//! [`GuestLink`]: the hvf backend's own virtio-net device, or, on the
//! Virtualization.framework backend, a datagram socket pair whose other end
//! is a `VZFileHandleNetworkDeviceAttachment` ([`SocketLink`]). The latter
//! gives the VM a network card without macOS InternetSharing, so nothing
//! claims the Mac's port 53 and every protocol, UDP included, gets out (#1467).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::qos::with_fast_cores;

const ETH_HLEN: usize = 14;
const ETH_P_IPV4: u16 = 0x0800;
const ETH_P_ARP: u16 = 0x0806;

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

pub const GW_IP: [u8; 4] = [192, 168, 64, 1];
pub const GUEST_IP: [u8; 4] = [192, 168, 64, 2];
const SUBNET_MASK: [u8; 4] = [255, 255, 255, 0];
const GW_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x01];

const TCP_MSS: usize = 1460;
const TCP_RECV_WIN: u16 = 65535;
const TCP_MAX_INFLIGHT: usize = 128 * 1024;
const MAX_UDP_PAYLOAD: usize = 1472;
const MAX_UDP_FLOWS: usize = 2048;
const MAX_TCP_FLOWS: usize = 1024;
const MAX_TCP_TO_HOST: usize = TCP_RECV_WIN as usize;
const RX_DATA_CAP: usize = 1024;
const RX_CTRL_CAP: usize = 4096;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_RETX_INTERVAL: Duration = Duration::from_millis(250);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_UNACKED_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_FIN_TIMEOUT: Duration = Duration::from_secs(60);

/// Refcount incremented by the daemon while a container publishes host port 53
/// so userspace NAT skips host loopback DNS (`127.0.0.1`/`::1`) and prevents a
/// relay loop (#760).
static SKIP_LOOPBACK_DNS_REFS: AtomicUsize = AtomicUsize::new(0);

pub fn enter_skip_loopback_dns() {
    SKIP_LOOPBACK_DNS_REFS.fetch_add(1, Ordering::Relaxed);
}

pub fn leave_skip_loopback_dns() {
    let _ = SKIP_LOOPBACK_DNS_REFS.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| Some(n.saturating_sub(1)));
}

fn udp_idle_timeout(remote_port: u16) -> Duration {
    if remote_port == 53 {
        UDP_DNS_IDLE_TIMEOUT
    } else {
        UDP_IDLE_TIMEOUT
    }
}

pub fn parse_mac(s: &str) -> io::Result<[u8; 6]> {
    let mut mac = [0u8; 6];
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("bad MAC address: {s}")));
    }
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("bad MAC octet: {p}")))?;
    }
    Ok(mac)
}

/// Parses `/etc/resolv.conf` content for the host's upstream DNS server.
/// Respects host loopback resolvers when `allow_loopback` is true (i.e.
/// `KIRI_HOST_LOOPBACK` is on and no container publishes host port 53), skips
/// link-local IPv6 addresses (`fe80::/10` need an interface scope), and falls
/// back to 1.1.1.1 only when no usable nameserver is configured.
fn read_host_dns_from(s: &str, allow_loopback: bool) -> IpAddr {
    let mut first_v6: Option<Ipv6Addr> = None;
    for line in s.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("nameserver") else { continue };
        let token = rest.split_whitespace().next().unwrap_or("");
        if let Ok(ip) = token.parse::<Ipv4Addr>() {
            if !ip.is_unspecified() && ip.octets() != GW_IP && (allow_loopback || !ip.is_loopback()) {
                return IpAddr::V4(ip);
            }
        } else if first_v6.is_none()
            && !token.contains('%')
            && let Ok(ip6) = token.parse::<Ipv6Addr>()
            && !ip6.is_unspecified()
            && !ip6.is_unicast_link_local()
            && (allow_loopback || !ip6.is_loopback())
        {
            first_v6 = Some(ip6);
        }
    }
    first_v6.map_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), IpAddr::V6)
}

fn read_host_dns_ip(allow_loopback: bool) -> IpAddr {
    match std::fs::read_to_string("/etc/resolv.conf") {
        Ok(s) => read_host_dns_from(&s, allow_loopback),
        Err(_) => IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    }
}

fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn transport_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += u16::from_be_bytes([src[0], src[1]]) as u32;
    sum += u16::from_be_bytes([src[2], src[3]]) as u32;
    sum += u16::from_be_bytes([dst[0], dst[1]]) as u32;
    sum += u16::from_be_bytes([dst[2], dst[3]]) as u32;
    sum += proto as u32;
    sum += payload.len() as u32;
    let mut i = 0;
    while i + 1 < payload.len() {
        sum += u16::from_be_bytes([payload[i], payload[i + 1]]) as u32;
        i += 2;
    }
    if i < payload.len() {
        sum += (payload[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_eth_ipv4(dst_mac: [u8; 6], src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = 20 + payload.len();
    let mut frame = Vec::with_capacity(ETH_HLEN + total_len);
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&GW_MAC);
    frame.extend_from_slice(&ETH_P_IPV4.to_be_bytes());

    let ip_start = frame.len();
    frame.push(0x45); // IPv4, IHL=5
    frame.push(0); // DSCP/ECN
    frame.extend_from_slice(&(total_len as u16).to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes()); // ID
    frame.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    frame.push(64); // TTL
    frame.push(proto);
    frame.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    let csum = ip_checksum(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn build_udp_frame(dst_mac: [u8; 6], src_ip: [u8; 4], src_port: u16, dst_ip: [u8; 4], dst_port: u16, data: &[u8]) -> Vec<u8> {
    let udp_len = (8 + data.len()) as u16;
    let mut udp = Vec::with_capacity(udp_len as usize);
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(data);
    let mut csum = transport_checksum(src_ip, dst_ip, IPPROTO_UDP, &udp);
    if csum == 0 {
        csum = 0xffff;
    }
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    build_eth_ipv4(dst_mac, src_ip, dst_ip, IPPROTO_UDP, &udp)
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_frame(
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss_opt: bool,
    data: &[u8],
) -> Vec<u8> {
    let hdr_len = if mss_opt { 24 } else { 20 };
    let mut tcp = Vec::with_capacity(hdr_len + data.len());
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(((hdr_len / 4) as u8) << 4);
    tcp.push(flags);
    tcp.extend_from_slice(&window.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes()); // checksum
    tcp.extend_from_slice(&0u16.to_be_bytes()); // urgent
    if mss_opt {
        tcp.extend_from_slice(&[2, 4, (TCP_MSS >> 8) as u8, (TCP_MSS & 0xff) as u8]);
    }
    tcp.extend_from_slice(data);
    let csum = transport_checksum(src_ip, dst_ip, IPPROTO_TCP, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    build_eth_ipv4(dst_mac, src_ip, dst_ip, IPPROTO_TCP, &tcp)
}

fn set_cloexec(fd: RawFd) {
    // SAFETY: valid owned fd.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFD);
        if fl >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC);
        }
    }
}

fn make_nonblock_sock(domain: libc::c_int, ty: libc::c_int, proto: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: standard POSIX socket creation.
    let fd = unsafe { libc::socket(domain, ty, proto) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    set_cloexec(fd);
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    Ok(owned)
}

fn connect_sock_ip(fd: RawFd, ip: IpAddr, port: u16) -> libc::c_int {
    match ip {
        IpAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: port.to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(v4.octets()) },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::connect(
                    fd,
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        IpAddr::V6(v6) => {
            let sa = libc::sockaddr_in6 {
                sin6_len: std::mem::size_of::<libc::sockaddr_in6>() as u8,
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: port.to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr { s6_addr: v6.octets() },
                sin6_scope_id: 0,
            };
            unsafe {
                libc::connect(
                    fd,
                    (&sa as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    }
}

fn make_wake_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    for fd in [r.as_raw_fd(), w.as_raw_fd()] {
        set_cloexec(fd);
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }
    Ok((r, w))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    guest_ip: [u8; 4],
    guest_port: u16,
    remote_ip: [u8; 4],
    remote_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    Connecting,
    Established,
    FinSent,
    Closed,
}

/// Monotonic generation ID for `TcpFlow` so stale poll revents can never
/// match a replacement flow even if the OS recycles the exact same `RawFd`.
static NEXT_TCP_FLOW_ID: AtomicU64 = AtomicU64::new(1);

fn next_tcp_flow_id() -> u64 {
    NEXT_TCP_FLOW_ID.fetch_add(1, Ordering::Relaxed)
}

struct TcpFlow {
    id: u64,
    fd: OwnedFd,
    state: TcpState,
    /// Next sequence number we will send to the guest.
    host_seq: u32,
    /// Highest sequence number ACKed by the guest.
    host_ack_from_guest: u32,
    /// Next sequence number we expect from the guest.
    guest_rcv_nxt: u32,
    /// Guest's advertised receive window (scaled if negotiated).
    guest_win: usize,
    guest_wscale: u8,
    /// Bytes received from guest waiting to be written to host socket.
    to_host: VecDeque<u8>,
    /// Unacknowledged bytes sent to guest (starts after any unacked SYN).
    unacked: VecDeque<u8>,
    /// `Some(isn)` while our `SYN+ACK` has not yet been ACKed by the guest.
    syn_ack_seq: Option<u32>,
    guest_fin: bool,
    host_fin_seq: Option<u32>,
    host_fin_acked: bool,
    /// Set once `write(fd)` hits `EPIPE`/`ECONNRESET`: further guest upload
    /// bytes are ACKed & discarded while the poll worker finishes draining
    /// unread peer response bytes (e.g. HTTP 413) until EOF (`FIN`) or read error.
    host_write_closed: bool,
    /// Most recent receive window advertised to the guest.
    last_rx_win: u16,
    last_tx: Instant,
    /// Last time `unacked` became empty or made forward ACK progress.
    last_ack_progress: Instant,
    last_active: Instant,
}

fn tcp_recv_win(flow: &TcpFlow) -> u16 {
    (TCP_RECV_WIN as usize).saturating_sub(flow.to_host.len()).min(TCP_RECV_WIN as usize) as u16
}

/// Drains `flow.to_host` into the host socket; returns `(reset, win_update_ack)`.
/// When a previously advertised small/zero receive window reopens to at least
/// one MSS (or empties), emits a pure ACK so guest uploads never stall.
fn drain_tcp_and_maybe_ack(guest_mac: [u8; 6], k: FlowKey, flow: &mut TcpFlow) -> (bool, Option<Vec<u8>>) {
    if drain_tcp_to_host(flow) {
        return (true, None);
    }
    let after_win = tcp_recv_win(flow);
    let reopened = flow.last_rx_win < TCP_MSS as u16 && (after_win >= TCP_MSS as u16 || (flow.to_host.is_empty() && after_win > flow.last_rx_win));
    if reopened {
        flow.last_rx_win = after_win;
        let ack = build_tcp_frame(
            guest_mac,
            k.remote_ip,
            k.remote_port,
            k.guest_ip,
            k.guest_port,
            flow.host_seq,
            flow.guest_rcv_nxt,
            TCP_ACK,
            after_win,
            false,
            &[],
        );
        return (false, Some(ack));
    }
    (false, None)
}

struct UdpFlow {
    fd: OwnedFd,
    /// Destination IP to spoof as source when replying (e.g. `GW_IP` for DNS).
    reply_src_ip: [u8; 4],
    reply_src_port: u16,
    /// Real host/remote peer IP and port this flow is connected to; replies from
    /// any other sender are dropped.
    expected_peer_ip: IpAddr,
    expected_peer_port: u16,
    last_active: Instant,
}

fn udp_reply_matches_peer_storage(
    from: &libc::sockaddr_storage,
    from_len: libc::socklen_t,
    expected_ip: IpAddr,
    expected_port: u16,
) -> bool {
    match expected_ip {
        IpAddr::V4(v4) => {
            if (from_len as usize) < std::mem::size_of::<libc::sockaddr_in>()
                || from.ss_family != libc::AF_INET as libc::sa_family_t
            {
                return false;
            }
            // SAFETY: checked family and length above.
            let sa = unsafe { &*(from as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            sa.sin_addr.s_addr.to_ne_bytes() == v4.octets() && u16::from_be(sa.sin_port) == expected_port
        }
        IpAddr::V6(v6) => {
            if (from_len as usize) < std::mem::size_of::<libc::sockaddr_in6>()
                || from.ss_family != libc::AF_INET6 as libc::sa_family_t
            {
                return false;
            }
            // SAFETY: checked family and length above.
            let sa = unsafe { &*(from as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            sa.sin6_addr.s6_addr == v6.octets() && u16::from_be(sa.sin6_port) == expected_port
        }
    }
}

/// Rewrites the ICMP identifier on Echo Reply (`type == 0`) while preserving
/// bytes 4..6 (unused / next-hop MTU) on ICMP error replies (`type == 3`, `11`, etc.).
fn rewrite_icmp_reply(icmp_slice: &[u8], guest_id: u16) -> Option<Vec<u8>> {
    if icmp_slice.len() < 8 {
        return None;
    }
    let mut reply = icmp_slice.to_vec();
    if reply[0] == 0 {
        reply[4..6].copy_from_slice(&guest_id.to_be_bytes());
    }
    reply[2] = 0;
    reply[3] = 0;
    let csum = ip_checksum(&reply);
    reply[2..4].copy_from_slice(&csum.to_be_bytes());
    Some(reply)
}

struct IcmpFlow {
    fd: OwnedFd,
    guest_ip: [u8; 4],
    remote_ip: [u8; 4],
    guest_id: u16,
    last_active: Instant,
}

struct NetState {
    guest_mac: [u8; 6],
    host_loopback: bool,
    /// Predicate returning true for host loopback ports serving the container-domain
    /// router (`domains::routes`), which must never be reached via the gateway rewrite.
    router_port: Option<fn(u16) -> bool>,
    rx_frames: VecDeque<Vec<u8>>,
    tcp: HashMap<FlowKey, TcpFlow>,
    udp: HashMap<FlowKey, UdpFlow>,
    icmp: Vec<IcmpFlow>,
    isn_counter: u32,
}

/// Resolves the host socket destination IP for a guest UDP/TCP packet, or
/// returns `None` when the destination is refused (#1527):
/// - Port 0 is never forwarded.
/// - Gateway port 53 (UDP/TCP DNS) forwards to the host's upstream DNS server
///   (skipping loopback resolvers when `host_loopback` is off or when a
///   container publishes host port 53).
/// - Other gateway ports rewrite to `127.0.0.1` only when `host_loopback` is
///   enabled (`KIRI_HOST_LOOPBACK`) and the port is not served by the
///   container-domain router (`router_port`).
/// - Direct loopback (`127.0.0.0/8`) and unspecified (`0.0.0.0`) destinations
///   on the VM interface are always refused so raw frames cannot bypass
///   `KIRI_HOST_LOOPBACK=off`.
#[cfg(test)]
fn resolve_nat_dst(dst_ip: [u8; 4], dst_port: u16, host_loopback: bool, dns: impl FnOnce() -> [u8; 4]) -> Option<[u8; 4]> {
    match resolve_nat_dst_ip(dst_ip, dst_port, host_loopback, None, || IpAddr::V4(Ipv4Addr::from(dns()))) {
        Some(IpAddr::V4(v4)) => Some(v4.octets()),
        _ => None,
    }
}

fn resolve_nat_dst_ip(
    dst_ip: [u8; 4],
    dst_port: u16,
    host_loopback: bool,
    router_port: Option<fn(u16) -> bool>,
    dns: impl FnOnce() -> IpAddr,
) -> Option<IpAddr> {
    if dst_port == 0 {
        return None;
    }
    if dst_ip == GW_IP {
        if dst_port == 53 {
            return Some(dns());
        }
        if !host_loopback || router_port.is_some_and(|f| f(dst_port)) {
            return None;
        }
        return Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let addr = Ipv4Addr::from(dst_ip);
    if addr.is_loopback() || addr.is_unspecified() {
        return None;
    }
    Some(IpAddr::V4(addr))
}

impl NetState {
    fn push_rx(&mut self, frame: Vec<u8>) {
        if self.rx_frames.len() < RX_DATA_CAP {
            self.rx_frames.push_back(frame);
        }
    }

    /// Queues control frames (ARP, DHCP, TCP SYN+ACK, FIN, RST, pure ACK) with
    /// headroom above `RX_DATA_CAP` so burst downloads cannot drop control state.
    fn push_rx_control(&mut self, frame: Vec<u8>) {
        if self.rx_frames.len() < RX_CTRL_CAP {
            self.rx_frames.push_back(frame);
        }
    }

    fn next_isn(&mut self) -> u32 {
        self.isn_counter = self.isn_counter.wrapping_add(0x0101_0001);
        self.isn_counter
    }

    fn handle_tx_frame(&mut self, frame: &[u8]) {
        if frame.len() < ETH_HLEN {
            return;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        match ethertype {
            ETH_P_ARP => self.handle_arp(&frame[ETH_HLEN..]),
            ETH_P_IPV4 => self.handle_ipv4(&frame[ETH_HLEN..]),
            _ => {}
        }
    }

    fn handle_arp(&mut self, arp: &[u8]) {
        if arp.len() < 28 {
            return;
        }
        let op = u16::from_be_bytes([arp[6], arp[7]]);
        if op != 1 {
            return; // only ARP Request
        }
        let sender_mac: [u8; 6] = arp[8..14].try_into().unwrap();
        let sender_ip: [u8; 4] = arp[14..18].try_into().unwrap();
        let target_ip: [u8; 4] = arp[24..28].try_into().unwrap();
        if target_ip != GW_IP {
            return;
        }
        let mut reply = Vec::with_capacity(42);
        reply.extend_from_slice(&sender_mac);
        reply.extend_from_slice(&GW_MAC);
        reply.extend_from_slice(&ETH_P_ARP.to_be_bytes());
        reply.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
        reply.extend_from_slice(&ETH_P_IPV4.to_be_bytes());
        reply.push(6);
        reply.push(4);
        reply.extend_from_slice(&2u16.to_be_bytes()); // ARP Reply
        reply.extend_from_slice(&GW_MAC);
        reply.extend_from_slice(&GW_IP);
        reply.extend_from_slice(&sender_mac);
        reply.extend_from_slice(&sender_ip);
        self.push_rx_control(reply);
    }

    fn handle_ipv4(&mut self, pkt: &[u8]) {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if ihl < 20 || total_len < ihl || total_len > pkt.len() {
            return;
        }
        let proto = pkt[9];
        let src_ip: [u8; 4] = pkt[12..16].try_into().unwrap();
        let dst_ip: [u8; 4] = pkt[16..20].try_into().unwrap();
        let body = &pkt[ihl..total_len];

        match proto {
            IPPROTO_UDP => self.handle_udp(src_ip, dst_ip, body),
            IPPROTO_TCP => self.handle_tcp(src_ip, dst_ip, body),
            IPPROTO_ICMP => self.handle_icmp(src_ip, dst_ip, body),
            _ => {}
        }
    }

    fn handle_dhcp(&mut self, dhcp: &[u8]) {
        if dhcp.len() < 240 || dhcp[0] != 1 {
            return; // BOOTREQUEST only
        }
        // Check DHCP magic cookie 99.130.83.99
        if dhcp[236..240] != [99, 130, 83, 99] {
            return;
        }
        let xid = &dhcp[4..8];
        let chaddr = &dhcp[28..34];
        let mut msg_type = 0u8;
        let mut i = 240;
        while i < dhcp.len() {
            let opt = dhcp[i];
            if opt == 255 {
                break;
            }
            if opt == 0 {
                i += 1;
                continue;
            }
            if i + 1 >= dhcp.len() {
                break;
            }
            let len = dhcp[i + 1] as usize;
            if i + 2 + len > dhcp.len() {
                break;
            }
            if opt == 53 && len >= 1 {
                msg_type = dhcp[i + 2];
            }
            i += 2 + len;
        }
        let reply_type = match msg_type {
            1 => 2u8, // DISCOVER -> OFFER
            3 => 5u8, // REQUEST -> ACK
            _ => return,
        };

        let flags = [dhcp[10], dhcp[11]];
        let broadcast = (dhcp[10] & 0x80) != 0;
        let ciaddr_zero = dhcp[12..16] == [0, 0, 0, 0];

        let mut resp = vec![0u8; 240];
        resp[0] = 2; // BOOTREPLY
        resp[1] = 1; // Ethernet
        resp[2] = 6; // HLEN
        resp[4..8].copy_from_slice(xid);
        resp[10..12].copy_from_slice(&flags);
        resp[16..20].copy_from_slice(&GUEST_IP); // yiaddr
        resp[20..24].copy_from_slice(&GW_IP); // siaddr
        resp[28..34].copy_from_slice(chaddr);
        resp[236..240].copy_from_slice(&[99, 130, 83, 99]);

        // Options: msg type, server ID, lease time (86400s), subnet mask, router, DNS, end
        resp.extend_from_slice(&[53, 1, reply_type]);
        resp.extend_from_slice(&[54, 4]);
        resp.extend_from_slice(&GW_IP);
        resp.extend_from_slice(&[51, 4]);
        resp.extend_from_slice(&86400u32.to_be_bytes());
        resp.extend_from_slice(&[1, 4]);
        resp.extend_from_slice(&SUBNET_MASK);
        resp.extend_from_slice(&[3, 4]);
        resp.extend_from_slice(&GW_IP);
        resp.extend_from_slice(&[6, 4]);
        resp.extend_from_slice(&GW_IP);
        resp.push(255);
        if resp.len() < 300 {
            resp.resize(300, 0);
        }

        // RFC 2131: when the client sets the BROADCAST flag (or has no IP yet),
        // both OFFER and ACK must be sent to 255.255.255.255 / ff:ff:ff:ff:ff:ff
        // so an AF_INET SOCK_DGRAM bound to 0.0.0.0:68 receives them before IP assignment.
        let use_broadcast = broadcast || ciaddr_zero || reply_type == 2;
        let dst_mac = if use_broadcast { [0xff; 6] } else { self.guest_mac };
        let dst_ip = if use_broadcast { [255, 255, 255, 255] } else { GUEST_IP };
        let frame = build_udp_frame(dst_mac, GW_IP, 67, dst_ip, 68, &resp);
        self.push_rx_control(frame);
    }

    fn allow_loopback_dns(&self) -> bool {
        self.host_loopback && SKIP_LOOPBACK_DNS_REFS.load(Ordering::Relaxed) == 0
    }

    fn reap_tcp_flows(&mut self, now: Instant) {
        let guest_mac = self.guest_mac;
        let mut rsts = Vec::new();
        self.tcp.retain(|&k, f| match f.state {
            TcpState::Closed => false,
            TcpState::Connecting => {
                if now.saturating_duration_since(f.last_active) >= TCP_CONNECT_TIMEOUT {
                    rsts.push(build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        0,
                        f.guest_rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        false,
                        &[],
                    ));
                    false
                } else {
                    true
                }
            }
            TcpState::FinSent => now.saturating_duration_since(f.last_active) < TCP_FIN_TIMEOUT,
            // Keep healthy idle Established TCP connections alive (Postgres pools,
            // SSH, WebSockets), but reap half-open (unacked SYN+ACK), stalled
            // unacked-data, and half-closed guest-FIN flows so dead containers
            // never leak TCP table slots or spin retransmissions forever.
            TcpState::Established => {
                if f.syn_ack_seq.is_some() && now.saturating_duration_since(f.last_active) >= TCP_CONNECT_TIMEOUT {
                    rsts.push(build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        f.host_seq,
                        f.guest_rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        false,
                        &[],
                    ));
                    return false;
                }
                if !f.unacked.is_empty() && now.saturating_duration_since(f.last_ack_progress) >= TCP_UNACKED_TIMEOUT {
                    rsts.push(build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        f.host_seq,
                        f.guest_rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        false,
                        &[],
                    ));
                    return false;
                }
                if f.guest_fin && now.saturating_duration_since(f.last_active) >= TCP_FIN_TIMEOUT {
                    rsts.push(build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        f.host_seq,
                        f.guest_rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        false,
                        &[],
                    ));
                    return false;
                }
                true
            }
        });
        for rst in rsts {
            self.push_rx_control(rst);
        }
    }

    fn reap_udp_flows(&mut self, now: Instant) {
        self.udp.retain(|k, f| now.saturating_duration_since(f.last_active) < udp_idle_timeout(k.remote_port));
    }

    /// Evicts the UDP flow closest to its own idle expiry so older port-53 DNS
    /// lookups are recycled before healthy tunnels without starving fresh DNS
    /// queries when non-DNS flows fill the table (#1567).
    fn evict_soonest_expiring_udp_flow(&mut self) -> bool {
        let victim = self
            .udp
            .iter()
            .min_by_key(|(k, f)| f.last_active + udp_idle_timeout(k.remote_port))
            .map(|(&k, _)| k);
        match victim {
            Some(k) => self.udp.remove(&k).is_some(),
            None => false,
        }
    }

    /// Frees at least one UDP descriptor on `EMFILE`/`ENFILE`: reaps expired
    /// flows first, and only evicts the soonest-expiring live flow if reaping
    /// freed nothing (#1567).
    fn free_one_udp_fd(&mut self, now: Instant) -> bool {
        let before = self.udp.len();
        self.reap_udp_flows(now);
        self.udp.len() < before || self.evict_soonest_expiring_udp_flow()
    }

    /// Reaps expired UDP flows and, if still at `max_flows`, evicts the flow
    /// closest to expiry so high-rate DNS recursion does not starve outbound
    /// UDP (#1567).
    fn make_room_for_udp_flow(&mut self, max_flows: usize, now: Instant) -> bool {
        if max_flows == 0 {
            return false;
        }
        if self.udp.len() < max_flows {
            return true;
        }
        self.reap_udp_flows(now);
        while self.udp.len() >= max_flows {
            if !self.evict_soonest_expiring_udp_flow() {
                break;
            }
        }
        self.udp.len() < max_flows
    }

    fn handle_udp(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4], udp: &[u8]) {
        self.handle_udp_with_cap(src_ip, dst_ip, udp, MAX_UDP_FLOWS);
    }

    fn handle_udp_with_cap(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4], udp: &[u8], max_flows: usize) {
        let allow_lb = self.allow_loopback_dns();
        self.handle_udp_with_ip_and_dns(src_ip, dst_ip, udp, max_flows, || read_host_dns_ip(allow_lb), connect_sock_ip);
    }

    #[cfg(test)]
    fn handle_udp_with(
        &mut self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        udp: &[u8],
        max_flows: usize,
        connect_fn: impl FnOnce(RawFd, &libc::sockaddr_in) -> libc::c_int,
    ) {
        let allow_lb = self.allow_loopback_dns();
        self.handle_udp_with_ip_and_dns(src_ip, dst_ip, udp, max_flows, || read_host_dns_ip(allow_lb), |fd, ip, port| match ip {
            IpAddr::V4(v4) => {
                let sa = libc::sockaddr_in {
                    sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: port.to_be(),
                    sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(v4.octets()) },
                    sin_zero: [0; 8],
                };
                connect_fn(fd, &sa)
            }
            IpAddr::V6(_) => -1,
        });
    }

    fn handle_udp_with_ip_and_dns(
        &mut self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        udp: &[u8],
        max_flows: usize,
        dns_fn: impl FnOnce() -> IpAddr,
        connect_fn: impl FnOnce(RawFd, IpAddr, u16) -> libc::c_int,
    ) {
        if udp.len() < 8 {
            return;
        }
        let src_port = u16::from_be_bytes([udp[0], udp[1]]);
        let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        let len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        if len < 8 || len > udp.len() {
            return;
        }
        let payload = &udp[8..len];
        if src_port == 68 && dst_port == 67 {
            self.handle_dhcp(payload);
            return;
        }

        let Some(real_dst_ip) = resolve_nat_dst_ip(dst_ip, dst_port, self.host_loopback, self.router_port, dns_fn) else {
            return;
        };

        // Key on guest-visible `dst_ip` (not `real_dst_ip`) so `GW_IP:53` and direct
        // queries to the same upstream IP never collide and mis-spoof `reply_src_ip`.
        let key = FlowKey { guest_ip: src_ip, guest_port: src_port, remote_ip: dst_ip, remote_port: dst_port };
        let now = Instant::now();
        // If host upstream DNS changed (e.g. Wi-Fi/VPN switch), replace any stale
        // flow on this source port whose connected peer no longer matches `real_dst_ip`.
        if self.udp.get(&key).is_some_and(|f| f.expected_peer_ip != real_dst_ip) {
            self.udp.remove(&key);
        }
        let fd = if let Some(flow) = self.udp.get_mut(&key) {
            flow.last_active = now;
            flow.fd.as_raw_fd()
        } else {
            if max_flows == 0 {
                return;
            }
            let domain = match real_dst_ip {
                IpAddr::V4(_) => libc::AF_INET,
                IpAddr::V6(_) => libc::AF_INET6,
            };
            // Open and connect the new socket before evicting an existing flow so
            // an unreachable peer or offline host never closes a live flow for
            // nothing. On EMFILE/ENFILE, free an idle/soonest-expiring slot once.
            let sock = match make_nonblock_sock(domain, libc::SOCK_DGRAM, 0) {
                Ok(s) => s,
                Err(e) if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                    if !self.free_one_udp_fd(now) {
                        return;
                    }
                    let Ok(s) = make_nonblock_sock(domain, libc::SOCK_DGRAM, 0) else { return };
                    s
                }
                Err(_) => return,
            };
            // Connect the UDP socket to its single real peer so the kernel filters
            // out datagrams from unrelated senders before they reach recvfrom.
            let rc = connect_fn(sock.as_raw_fd(), real_dst_ip, dst_port);
            if rc != 0 {
                return;
            }
            if !self.make_room_for_udp_flow(max_flows, now) {
                return;
            }
            let raw = sock.as_raw_fd();
            self.udp.insert(
                key,
                UdpFlow {
                    fd: sock,
                    reply_src_ip: dst_ip,
                    reply_src_port: dst_port,
                    expected_peer_ip: real_dst_ip,
                    expected_peer_port: dst_port,
                    last_active: now,
                },
            );
            raw
        };

        // SAFETY: valid connected UDP socket and payload buffer.
        unsafe {
            let _ = libc::send(fd, payload.as_ptr().cast(), payload.len(), 0);
        }
    }

    fn handle_icmp(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4], icmp: &[u8]) {
        if icmp.len() < 8 || icmp[0] != 8 || icmp[1] != 0 {
            return; // Echo Request only
        }
        if dst_ip == GW_IP {
            let mut reply = icmp.to_vec();
            reply[0] = 0; // Echo Reply
            reply[2] = 0;
            reply[3] = 0;
            let csum = ip_checksum(&reply);
            reply[2..4].copy_from_slice(&csum.to_be_bytes());
            let frame = build_eth_ipv4(self.guest_mac, GW_IP, src_ip, IPPROTO_ICMP, &reply);
            self.push_rx(frame);
            return;
        }
        let dst_addr = Ipv4Addr::from(dst_ip);
        if dst_addr.is_loopback() || dst_addr.is_unspecified() {
            return;
        }
        // Unprivileged macOS ICMP datagram socket!
        let Ok(sock) = make_nonblock_sock(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP) else { return };
        let guest_id = u16::from_be_bytes([icmp[4], icmp[5]]);
        let sa = libc::sockaddr_in {
            sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(dst_ip) },
            sin_zero: [0; 8],
        };
        let sent = unsafe {
            libc::sendto(
                sock.as_raw_fd(),
                icmp.as_ptr().cast(),
                icmp.len(),
                0,
                (&sa as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if sent > 0 && self.icmp.len() < 64 {
            self.icmp.push(IcmpFlow {
                fd: sock,
                guest_ip: src_ip,
                remote_ip: dst_ip,
                guest_id,
                last_active: Instant::now(),
            });
        }
    }

    fn handle_tcp(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4], tcp: &[u8]) {
        if tcp.len() < 20 {
            return;
        }
        let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap());
        let ack = u32::from_be_bytes(tcp[8..12].try_into().unwrap());
        let data_off = ((tcp[12] >> 4) as usize) * 4;
        if data_off < 20 || data_off > tcp.len() {
            return;
        }
        let flags = tcp[13];
        let win = u16::from_be_bytes([tcp[14], tcp[15]]);
        let payload = &tcp[data_off..];
        let key = FlowKey { guest_ip: src_ip, guest_port: src_port, remote_ip: dst_ip, remote_port: dst_port };

        if flags & TCP_RST != 0 {
            self.tcp.remove(&key);
            return;
        }

        if flags & TCP_SYN != 0 && flags & TCP_ACK == 0 {
            self.handle_tcp_syn(src_ip, src_port, dst_ip, dst_port, seq, win, tcp, data_off, MAX_TCP_FLOWS);
            return;
        }

        let Some(flow) = self.tcp.get_mut(&key) else {
            if flags & TCP_ACK != 0 {
                self.push_rx_control(build_tcp_frame(
                    self.guest_mac, dst_ip, dst_port, src_ip, src_port, ack, 0, TCP_RST, 0, false, &[],
                ));
            }
            return;
        };
        let now = Instant::now();
        flow.last_active = now;

        if flags & TCP_ACK != 0 {
            flow.guest_win = (win as usize) << flow.guest_wscale;
            let acked = ack.wrapping_sub(flow.host_ack_from_guest) as i32;
            // RFC 1122 4.2.2.17: a valid zero-window ACK shows the guest is
            // still alive under receive-buffer pressure; keep the unacked
            // stall timer from killing the connection while it persists.
            if acked == 0 && flow.guest_win == 0 {
                flow.last_ack_progress = now;
            }
            if acked > 0 {
                flow.last_ack_progress = now;
                let mut rem = acked as usize;
                // Consume our SYN+ACK sequence number if guest ACKed it.
                if let Some(syn_seq) = flow.syn_ack_seq
                    && rem > 0
                    && flow.host_ack_from_guest == syn_seq
                {
                    flow.host_ack_from_guest = flow.host_ack_from_guest.wrapping_add(1);
                    flow.syn_ack_seq = None;
                    rem -= 1;
                }
                let drain = rem.min(flow.unacked.len());
                flow.unacked.drain(..drain);
                rem -= drain;
                flow.host_ack_from_guest = flow.host_ack_from_guest.wrapping_add(drain as u32);
                // Consume FIN sequence number if guest ACKed our FIN.
                if let Some(fin_seq) = flow.host_fin_seq
                    && rem > 0
                    && flow.host_ack_from_guest == fin_seq
                {
                    flow.host_ack_from_guest = flow.host_ack_from_guest.wrapping_add(1);
                    flow.host_fin_acked = true;
                    if flow.guest_fin && flow.to_host.is_empty() {
                        flow.state = TcpState::Closed;
                    }
                }
            }
        }

        let mut need_ack = false;
        let mut accepted_all = true;
        let mut host_reset = false;
        if !payload.is_empty() {
            if seq == flow.guest_rcv_nxt {
                if flow.host_write_closed {
                    // Peer already closed its read half; while Established, ACK
                    // and discard further upload bytes so the poll worker can
                    // finish draining the peer's response before FIN.
                    if flow.state == TcpState::Established && flow.syn_ack_seq.is_none() {
                        flow.guest_rcv_nxt = flow.guest_rcv_nxt.wrapping_add(payload.len() as u32);
                        need_ack = true;
                    } else {
                        host_reset = true;
                    }
                } else {
                    let room = MAX_TCP_TO_HOST.saturating_sub(flow.to_host.len());
                    let take = payload.len().min(room);
                    if take > 0 {
                        flow.to_host.extend(&payload[..take]);
                        flow.guest_rcv_nxt = flow.guest_rcv_nxt.wrapping_add(take as u32);
                        if drain_tcp_to_host(flow) {
                            flow.host_write_closed = true;
                            flow.to_host.clear();
                            if flow.state != TcpState::Established || flow.syn_ack_seq.is_some() {
                                host_reset = true;
                            }
                        }
                    }
                    accepted_all = take == payload.len();
                    need_ack = true;
                }
            } else {
                // Out-of-order or retransmit: ACK our current expected seq.
                accepted_all = false;
                need_ack = true;
            }
        } else if seq != flow.guest_rcv_nxt {
            // Zero-window or keep-alive probe (empty segment with old seq): reply
            // with a pure ACK carrying our live receive window.
            need_ack = true;
        }

        if host_reset {
            let rst = build_tcp_frame(
                self.guest_mac,
                dst_ip,
                dst_port,
                src_ip,
                src_port,
                flow.host_seq,
                flow.guest_rcv_nxt,
                TCP_RST | TCP_ACK,
                0,
                false,
                &[],
            );
            self.tcp.remove(&key);
            self.push_rx_control(rst);
            return;
        }

        if flags & TCP_FIN != 0 && accepted_all && seq.wrapping_add(payload.len() as u32) == flow.guest_rcv_nxt {
            flow.guest_fin = true;
            flow.guest_rcv_nxt = flow.guest_rcv_nxt.wrapping_add(1);
            need_ack = true;
            if flow.to_host.is_empty() {
                unsafe {
                    let _ = libc::shutdown(flow.fd.as_raw_fd(), libc::SHUT_WR);
                }
                if flow.host_fin_acked {
                    flow.state = TcpState::Closed;
                }
            }
        }

        let closed = flow.state == TcpState::Closed;
        let ack_frame = if need_ack {
            let rx_win = tcp_recv_win(flow);
            flow.last_rx_win = rx_win;
            Some(build_tcp_frame(
                self.guest_mac,
                dst_ip,
                dst_port,
                src_ip,
                src_port,
                flow.host_seq,
                flow.guest_rcv_nxt,
                TCP_ACK,
                rx_win,
                false,
                &[],
            ))
        } else {
            None
        };
        if let Some(f) = ack_frame {
            self.push_rx_control(f);
        }

        if closed {
            self.tcp.remove(&key);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_tcp_syn(
        &mut self,
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        seq: u32,
        win: u16,
        tcp: &[u8],
        data_off: usize,
        max_flows: usize,
    ) {
        let key = FlowKey { guest_ip: src_ip, guest_port: src_port, remote_ip: dst_ip, remote_port: dst_port };
        let now = Instant::now();
        // Deduplicate retransmitted SYN while connecting or waiting for SYN+ACK
        // acknowledgment so slow VPN/WAN handshakes are never restarted. Do not
        // refresh `last_active` on duplicate SYN so blackholed peers still expire
        // cleanly at `TCP_CONNECT_TIMEOUT`.
        if let Some(existing) = self.tcp.get_mut(&key) {
            if existing.state == TcpState::Connecting && seq.wrapping_add(1) == existing.guest_rcv_nxt {
                return;
            }
            if existing.state == TcpState::Established
                && let Some(isn) = existing.syn_ack_seq
                && seq.wrapping_add(1) == existing.guest_rcv_nxt
            {
                existing.last_tx = now;
                let rcv_nxt = existing.guest_rcv_nxt;
                let rx_win = tcp_recv_win(existing);
                existing.last_rx_win = rx_win;
                self.push_rx_control(build_tcp_frame(
                    self.guest_mac,
                    dst_ip,
                    dst_port,
                    src_ip,
                    src_port,
                    isn,
                    rcv_nxt,
                    TCP_SYN | TCP_ACK,
                    rx_win,
                    true,
                    &[],
                ));
                return;
            }
        }

        let mut wscale = 0u8;
        let mut oi = 20;
        while oi < data_off {
            let kind = tcp[oi];
            if kind == 0 {
                break;
            }
            if kind == 1 {
                oi += 1;
                continue;
            }
            if oi + 1 >= data_off {
                break;
            }
            let olen = tcp[oi + 1] as usize;
            if olen < 2 || oi + olen > data_off {
                break;
            }
            if kind == 3 && olen == 3 {
                wscale = tcp[oi + 2].min(14);
            }
            oi += olen;
        }

        let allow_lb = self.allow_loopback_dns();
        let Some(target_ip) = resolve_nat_dst_ip(dst_ip, dst_port, self.host_loopback, self.router_port, || read_host_dns_ip(allow_lb)) else {
            self.push_rx_control(build_tcp_frame(
                self.guest_mac, dst_ip, dst_port, src_ip, src_port, 0, seq.wrapping_add(1), TCP_RST | TCP_ACK, 0, false, &[],
            ));
            return;
        };

        if !self.tcp.contains_key(&key) && self.tcp.len() >= max_flows {
            self.reap_tcp_flows(now);
        }
        if !self.tcp.contains_key(&key) && self.tcp.len() >= max_flows {
            self.push_rx_control(build_tcp_frame(
                self.guest_mac, dst_ip, dst_port, src_ip, src_port, 0, seq.wrapping_add(1), TCP_RST | TCP_ACK, 0, false, &[],
            ));
            return;
        }

        let domain = match target_ip {
            IpAddr::V4(_) => libc::AF_INET,
            IpAddr::V6(_) => libc::AF_INET6,
        };
        let sock = match make_nonblock_sock(domain, libc::SOCK_STREAM, 0) {
            Ok(s) => s,
            Err(e) if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                let _ = self.free_one_udp_fd(now);
                match make_nonblock_sock(domain, libc::SOCK_STREAM, 0) {
                    Ok(s) => s,
                    Err(_) => {
                        self.push_rx_control(build_tcp_frame(
                            self.guest_mac, dst_ip, dst_port, src_ip, src_port, 0, seq.wrapping_add(1), TCP_RST | TCP_ACK, 0, false, &[],
                        ));
                        return;
                    }
                }
            }
            Err(_) => {
                self.push_rx_control(build_tcp_frame(
                    self.guest_mac, dst_ip, dst_port, src_ip, src_port, 0, seq.wrapping_add(1), TCP_RST | TCP_ACK, 0, false, &[],
                ));
                return;
            }
        };
        unsafe {
            let one: libc::c_int = 1;
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let rc = connect_sock_ip(sock.as_raw_fd(), target_ip, dst_port);
        let connected_now = rc == 0;
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINPROGRESS) {
                self.push_rx_control(build_tcp_frame(
                    self.guest_mac, dst_ip, dst_port, src_ip, src_port, 0, seq.wrapping_add(1), TCP_RST | TCP_ACK, 0, false, &[],
                ));
                return;
            }
        }

        let isn = self.next_isn();
        // We do not advertise WScale in SYN+ACK, so the guest's raw window applies directly.
        let _ = wscale;
        let mut flow = TcpFlow {
            id: next_tcp_flow_id(),
            fd: sock,
            state: if connected_now { TcpState::Established } else { TcpState::Connecting },
            host_seq: if connected_now { isn.wrapping_add(1) } else { isn },
            host_ack_from_guest: isn,
            guest_rcv_nxt: seq.wrapping_add(1),
            guest_win: (win as usize).max(TCP_MSS),
            guest_wscale: 0,
            to_host: VecDeque::new(),
            unacked: VecDeque::new(),
            syn_ack_seq: connected_now.then_some(isn),
            guest_fin: false,
            host_fin_seq: None,
            host_fin_acked: false,
            host_write_closed: false,
            last_rx_win: TCP_RECV_WIN,
            last_tx: now,
            last_ack_progress: now,
            last_active: now,
        };
        if connected_now {
            let f = build_tcp_frame(
                self.guest_mac,
                dst_ip,
                dst_port,
                src_ip,
                src_port,
                isn,
                flow.guest_rcv_nxt,
                TCP_SYN | TCP_ACK,
                TCP_RECV_WIN,
                true,
                &[],
            );
            flow.last_tx = now;
            self.push_rx_control(f);
        }
        self.tcp.insert(key, flow);
    }
}

fn drain_tcp_to_host(flow: &mut TcpFlow) -> bool {
    let fd = flow.fd.as_raw_fd();
    while !flow.to_host.is_empty() {
        let (front, _) = flow.to_host.as_slices();
        if front.is_empty() {
            flow.to_host.make_contiguous();
            continue;
        }
        let n = unsafe { libc::write(fd, front.as_ptr().cast(), front.len()) };
        if n > 0 {
            flow.to_host.drain(..(n as usize));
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
    if flow.to_host.is_empty() && flow.guest_fin {
        unsafe {
            let _ = libc::shutdown(fd, libc::SHUT_WR);
        }
        if flow.host_fin_acked {
            flow.state = TcpState::Closed;
        }
    }
    false
}

fn retransmit_tcp_frames(g: &mut NetState, now: Instant) {
    let guest_mac = g.guest_mac;
    let mut retx_ctrl = Vec::new();
    let mut retx_data = Vec::new();
    for (&k, f) in &mut g.tcp {
        if now.saturating_duration_since(f.last_tx) < TCP_RETX_INTERVAL {
            continue;
        }
        if let Some(isn) = f.syn_ack_seq {
            let rx_win = tcp_recv_win(f);
            f.last_rx_win = rx_win;
            retx_ctrl.push(build_tcp_frame(
                guest_mac,
                k.remote_ip,
                k.remote_port,
                k.guest_ip,
                k.guest_port,
                isn,
                f.guest_rcv_nxt,
                TCP_SYN | TCP_ACK,
                rx_win,
                true,
                &[],
            ));
            f.last_tx = now;
        } else if !f.unacked.is_empty() {
            let mut chunk = Vec::with_capacity(TCP_MSS.min(f.unacked.len()));
            for &b in f.unacked.iter().take(TCP_MSS) {
                chunk.push(b);
            }
            let rx_win = tcp_recv_win(f);
            f.last_rx_win = rx_win;
            retx_data.push(build_tcp_frame(
                guest_mac,
                k.remote_ip,
                k.remote_port,
                k.guest_ip,
                k.guest_port,
                f.host_ack_from_guest,
                f.guest_rcv_nxt,
                TCP_ACK | TCP_PSH,
                rx_win,
                false,
                &chunk,
            ));
            f.last_tx = now;
        } else if let Some(fin_seq) = f.host_fin_seq
            && !f.host_fin_acked
        {
            let rx_win = tcp_recv_win(f);
            f.last_rx_win = rx_win;
            retx_ctrl.push(build_tcp_frame(
                guest_mac,
                k.remote_ip,
                k.remote_port,
                k.guest_ip,
                k.guest_port,
                fin_seq,
                f.guest_rcv_nxt,
                TCP_FIN | TCP_ACK,
                rx_win,
                false,
                &[],
            ));
            f.last_tx = now;
        }
    }
    for frame in retx_ctrl {
        g.push_rx_control(frame);
    }
    for frame in retx_data {
        g.push_rx(frame);
    }
}

/// Computes the optimal `poll()` timeout so an idle VM burns zero CPU wakeups
/// while active retransmissions and UDP/ICMP/handshake timers stay responsive.
fn next_poll_timeout_ms(g: &NetState) -> libc::c_int {
    if !g.rx_frames.is_empty() {
        return 50;
    }
    let needs_fast_retx = g.tcp.values().any(|f| {
        f.syn_ack_seq.is_some()
            || !f.unacked.is_empty()
            || (f.host_fin_seq.is_some() && !f.host_fin_acked)
    });
    if needs_fast_retx {
        return 50;
    }
    let has_expiring_flows = !g.udp.is_empty()
        || !g.icmp.is_empty()
        || g.tcp.values().any(|f| {
            matches!(f.state, TcpState::Connecting | TcpState::FinSent) || f.guest_fin
        });
    if has_expiring_flows {
        return 1000;
    }
    -1
}

pub struct NetHost {
    state: Arc<Mutex<NetState>>,
    wake_w: OwnedFd,
    stop: Arc<AtomicBool>,
}

impl NetHost {
    pub fn new(guest_mac: [u8; 6], host_loopback: bool, router_port: Option<fn(u16) -> bool>) -> io::Result<(Arc<Self>, OwnedFd)> {
        let (wake_r, wake_w) = make_wake_pipe()?;
        let host = Arc::new(Self {
            state: Arc::new(Mutex::new(NetState {
                guest_mac,
                host_loopback,
                router_port,
                rx_frames: VecDeque::new(),
                tcp: HashMap::new(),
                udp: HashMap::new(),
                icmp: Vec::new(),
                isn_counter: 0x1000_0000,
            })),
            wake_w,
            stop: Arc::new(AtomicBool::new(false)),
        });
        Ok((host, wake_r))
    }

    pub fn wake(&self) {
        let b = [1u8; 1];
        unsafe {
            let _ = libc::write(self.wake_w.as_raw_fd(), b.as_ptr().cast(), 1);
        }
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Release);
        self.wake();
    }

    fn state(&self) -> std::sync::MutexGuard<'_, NetState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The next frame for the guest, if any.
    pub fn pop_rx(&self) -> Option<Vec<u8>> {
        self.state().rx_frames.pop_front()
    }

    /// Puts back a frame the guest could not take yet, first in line.
    pub fn unpop_rx(&self, frame: Vec<u8>) {
        self.state().rx_frames.push_front(frame);
    }

    /// Whether frames are waiting for the guest.
    pub fn has_rx(&self) -> bool {
        !self.state().rx_frames.is_empty()
    }

    /// An Ethernet frame the guest sent.
    pub fn from_guest(&self, frame: &[u8]) {
        self.state().handle_tx_frame(frame);
    }
}

impl std::fmt::Debug for NetHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetHost").finish_non_exhaustive()
    }
}

/// How the worker hands frames to the guest and takes frames from it.
pub trait GuestLink: Send + 'static {
    /// Hands the guest the frames waiting in `host`, as many as it takes now.
    fn deliver(&mut self, host: &NetHost);

    /// A descriptor the worker polls for this link, with the events wanted.
    fn poll_fd(&self) -> Option<(RawFd, i16)> {
        None
    }

    /// The descriptor from [`GuestLink::poll_fd`] reported `revents`.
    fn ready(&mut self, _host: &NetHost, _revents: i16) {}
}

/// The Virtualization.framework end of the stack: a connected datagram
/// socket, one Ethernet frame per datagram, whose peer is the VM's
/// `VZFileHandleNetworkDeviceAttachment`.
pub struct SocketLink {
    fd: OwnedFd,
    buf: Vec<u8>,
    /// The socket was full: wait for `POLLOUT` before sending again.
    blocked: bool,
}

/// Socket buffers as other Virtualization.framework hosts size them (vfkit):
/// the receive side at least four times the send side, as Apple asks.
const LINK_SNDBUF: libc::c_int = 1 << 20;
const LINK_RCVBUF: libc::c_int = 4 << 20;

impl SocketLink {
    /// The link, and the descriptor to hand the VM's network attachment.
    pub fn pair() -> io::Result<(SocketLink, OwnedFd)> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` has room for the two descriptors socketpair writes.
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: socketpair succeeded, so both are fresh descriptors we own.
        let (ours, vm) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        for fd in [&ours, &vm] {
            set_cloexec(fd.as_raw_fd());
            for (opt, size) in [(libc::SO_SNDBUF, LINK_SNDBUF), (libc::SO_RCVBUF, LINK_RCVBUF)] {
                // SAFETY: a valid socket and an int-sized option value.
                let rc = unsafe {
                    libc::setsockopt(
                        fd.as_raw_fd(),
                        libc::SOL_SOCKET,
                        opt,
                        (&size as *const libc::c_int).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        // SAFETY: fcntl on a descriptor we own.
        unsafe {
            let flags = libc::fcntl(ours.as_raw_fd(), libc::F_GETFL);
            if flags < 0 || libc::fcntl(ours.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok((SocketLink { fd: ours, buf: vec![0u8; 65536], blocked: false }, vm))
    }
}

impl std::fmt::Debug for SocketLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocketLink").field("fd", &self.fd).field("blocked", &self.blocked).finish_non_exhaustive()
    }
}

impl GuestLink for SocketLink {
    fn deliver(&mut self, host: &NetHost) {
        while let Some(frame) = host.pop_rx() {
            // SAFETY: a valid socket and a buffer of `frame.len()` bytes.
            let n = unsafe { libc::send(self.fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::ENOBUFS)) {
                    host.unpop_rx(frame);
                    self.blocked = true;
                    return;
                }
                // Anything else (the VM is gone, a frame too large): drop
                // the frame, as a network card would.
            }
        }
        self.blocked = false;
    }

    fn poll_fd(&self) -> Option<(RawFd, i16)> {
        Some((self.fd.as_raw_fd(), libc::POLLIN | if self.blocked { libc::POLLOUT } else { 0 }))
    }

    fn ready(&mut self, host: &NetHost, revents: i16) {
        if revents & libc::POLLIN != 0 {
            // A bounded batch, so a busy guest can't starve the host side.
            for _ in 0..256 {
                // SAFETY: a valid socket and a buffer of `buf.len()` bytes.
                let n = unsafe { libc::recv(self.fd.as_raw_fd(), self.buf.as_mut_ptr().cast(), self.buf.len(), 0) };
                if n <= 0 {
                    break;
                }
                host.from_guest(&self.buf[..n as usize]);
            }
        }
        if revents & (libc::POLLIN | libc::POLLOUT) != 0 {
            self.deliver(host);
        }
    }
}

/// The stack on a [`SocketLink`], with its worker thread; stopped when
/// dropped.
#[derive(Debug)]
pub struct SocketNat {
    host: Arc<NetHost>,
    worker: Option<JoinHandle<()>>,
}

impl SocketNat {
    /// Starts the stack for a guest network card with MAC address `mac`
    /// (`aa:bb:cc:dd:ee:ff`). Returns it and the descriptor for the VM's
    /// `VZFileHandleNetworkDeviceAttachment`.
    pub fn start(mac: &str, host_loopback: bool, router_port: Option<fn(u16) -> bool>) -> io::Result<(SocketNat, OwnedFd)> {
        let mac = parse_mac(mac)?;
        let (link, vm_end) = SocketLink::pair()?;
        let (host, wake_r) = NetHost::new(mac, host_loopback, router_port)?;
        // Only the hvf backend's threads ask for the performance cores.
        let worker = spawn_net_worker(Arc::clone(&host), wake_r, link, false)?;
        Ok((SocketNat { host, worker: Some(worker) }, vm_end))
    }
}

impl Drop for SocketNat {
    fn drop(&mut self) {
        self.host.shutdown();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

enum PollTag {
    Tcp(FlowKey, u64),
    Udp(FlowKey),
    Icmp(usize),
}

/// Handles one polled TCP flow event (`POLLIN`/`POLLOUT`/`POLLHUP`/`POLLERR`).
/// Returns `(produced_frames, should_drop_flow)`.
///
/// When `to_host` drain hits `EPIPE`/`ECONNRESET` on `POLLHUP`, clears `to_host`
/// (preventing a `POLLOUT` spin) and still drains any readable response bytes
/// (e.g. HTTP 413/401) and clean EOF (`FIN`) from the peer before falling back
/// to `RST`.
fn process_tcp_poll_event(
    guest_mac: [u8; 6],
    k: FlowKey,
    f: &mut TcpFlow,
    rev: i16,
    now: Instant,
    pkt_buf: &mut [u8],
    out_frames: &mut Vec<(Vec<u8>, bool)>,
) -> (bool, bool) {
    let fd = f.fd.as_raw_fd();
    let mut produced = false;

    if f.state == TcpState::Connecting {
        if rev & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) == 0 {
            return (false, false);
        }
        f.last_active = now;
        let mut so_err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut so_err as *mut libc::c_int).cast(),
                &mut len,
            );
        }
        if so_err == 0 && rev & libc::POLLERR == 0 {
            let isn = f.host_seq;
            f.host_seq = isn.wrapping_add(1);
            f.host_ack_from_guest = isn;
            f.syn_ack_seq = Some(isn);
            f.state = TcpState::Established;
            f.last_tx = now;
            f.last_ack_progress = now;
            out_frames.push((
                build_tcp_frame(
                    guest_mac,
                    k.remote_ip,
                    k.remote_port,
                    k.guest_ip,
                    k.guest_port,
                    isn,
                    f.guest_rcv_nxt,
                    TCP_SYN | TCP_ACK,
                    TCP_RECV_WIN,
                    true,
                    &[],
                ),
                true,
            ));
            return (true, false);
        }
        out_frames.push((
            build_tcp_frame(
                guest_mac,
                k.remote_ip,
                k.remote_port,
                k.guest_ip,
                k.guest_port,
                0,
                f.guest_rcv_nxt,
                TCP_RST | TCP_ACK,
                0,
                false,
                &[],
            ),
            true,
        ));
        return (true, true);
    }

    // Treat POLLHUP | POLLERR as writable when `to_host` is non-empty
    // because macOS can return POLLHUP without POLLOUT on a closed peer.
    if rev & (libc::POLLOUT | libc::POLLHUP | libc::POLLERR) != 0 && !f.to_host.is_empty() {
        f.last_active = now;
        let (reset, win_ack) = drain_tcp_and_maybe_ack(guest_mac, k, f);
        if reset {
            f.host_write_closed = true;
            f.to_host.clear();
            if f.state != TcpState::Established || f.syn_ack_seq.is_some() {
                out_frames.push((
                    build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        f.host_seq,
                        f.guest_rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        false,
                        &[],
                    ),
                    true,
                ));
                return (true, true);
            }
        } else if let Some(ack) = win_ack {
            out_frames.push((ack, true));
            produced = true;
        }
    }

    let mut dropped = false;

    if f.state == TcpState::Established && f.syn_ack_seq.is_none() && rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
        f.last_active = now;
        for _ in 0..16 {
            let max_send = f.guest_win.min(TCP_MAX_INFLIGHT);
            let room = max_send.saturating_sub(f.unacked.len()).min(TCP_MSS);
            if room == 0 {
                break;
            }
            let n = unsafe { libc::read(fd, pkt_buf.as_mut_ptr().cast(), room) };
            if n > 0 {
                let n = n as usize;
                let was_empty = f.unacked.is_empty();
                let seq = f.host_seq;
                f.host_seq = seq.wrapping_add(n as u32);
                f.unacked.extend(&pkt_buf[..n]);
                if was_empty {
                    f.last_ack_progress = now;
                }
                f.last_tx = now;
                let rx_win = tcp_recv_win(f);
                f.last_rx_win = rx_win;
                out_frames.push((
                    build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        seq,
                        f.guest_rcv_nxt,
                        TCP_ACK | TCP_PSH,
                        rx_win,
                        false,
                        &pkt_buf[..n],
                    ),
                    false,
                ));
                produced = true;
            } else if n == 0 {
                let seq = f.host_seq;
                f.host_fin_seq = Some(seq);
                f.host_seq = seq.wrapping_add(1);
                f.state = TcpState::FinSent;
                f.last_tx = now;
                let rx_win = tcp_recv_win(f);
                f.last_rx_win = rx_win;
                out_frames.push((
                    build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        seq,
                        f.guest_rcv_nxt,
                        TCP_FIN | TCP_ACK,
                        rx_win,
                        false,
                        &[],
                    ),
                    true,
                ));
                produced = true;
                break;
            } else {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::WouldBlock && err.kind() != io::ErrorKind::Interrupted {
                    out_frames.push((
                        build_tcp_frame(
                            guest_mac,
                            k.remote_ip,
                            k.remote_port,
                            k.guest_ip,
                            k.guest_port,
                            f.host_seq,
                            f.guest_rcv_nxt,
                            TCP_RST | TCP_ACK,
                            0,
                            false,
                            &[],
                        ),
                        true,
                    ));
                    dropped = true;
                    produced = true;
                }
                break;
            }
        }
    }

    (produced, dropped)
}

pub fn spawn_net_worker(
    host: Arc<NetHost>,
    wake_r: OwnedFd,
    mut link: impl GuestLink,
    fast_cores: bool,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().name("kiri-net-io".into()).spawn(with_fast_cores(fast_cores, move || {
        let mut pollfds: Vec<libc::pollfd> = Vec::new();
        let mut tags: Vec<PollTag> = Vec::new();
        let mut pkt_buf = vec![0u8; 65536];

        while !host.stop.load(Ordering::Acquire) {
            // Deliver any already-queued RX frames BEFORE building `pollfds` so
            // backpressured TCP sockets (when `rx_frames.len() >= 512`) regain
            // `POLLIN` immediately on both VirtioLink and SocketLink instead of
            // risking a `poll(-1)` stall.
            if host.has_rx() {
                link.deliver(&host);
            }
            let retransmit_or_reap_produced = {
                let mut g = host.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                let before = g.rx_frames.len();
                retransmit_tcp_frames(&mut g, now);
                g.reap_udp_flows(now);
                g.icmp.retain(|f| now.saturating_duration_since(f.last_active) < Duration::from_secs(15));
                g.reap_tcp_flows(now);
                g.rx_frames.len() > before
            };
            if retransmit_or_reap_produced {
                link.deliver(&host);
            }

            pollfds.clear();
            tags.clear();
            pollfds.push(libc::pollfd { fd: wake_r.as_raw_fd(), events: libc::POLLIN, revents: 0 });

            let poll_timeout_ms = {
                let g = host.state.lock().unwrap_or_else(|e| e.into_inner());
                for (&k, f) in &g.tcp {
                    let mut ev = 0i16;
                    match f.state {
                        TcpState::Connecting => ev |= libc::POLLOUT,
                        TcpState::Established => {
                            let max_send = f.guest_win.min(TCP_MAX_INFLIGHT);
                            if f.syn_ack_seq.is_none() && f.unacked.len() < max_send && g.rx_frames.len() < 512 {
                                ev |= libc::POLLIN;
                            }
                            if !f.to_host.is_empty() {
                                ev |= libc::POLLOUT;
                            }
                        }
                        TcpState::FinSent => {
                            if !f.to_host.is_empty() {
                                ev |= libc::POLLOUT;
                            }
                        }
                        TcpState::Closed => {}
                    }
                    if ev != 0 {
                        pollfds.push(libc::pollfd { fd: f.fd.as_raw_fd(), events: ev, revents: 0 });
                        tags.push(PollTag::Tcp(k, f.id));
                    }
                }
                for (&k, f) in &g.udp {
                    pollfds.push(libc::pollfd { fd: f.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                    tags.push(PollTag::Udp(k));
                }
                for (idx, f) in g.icmp.iter().enumerate() {
                    pollfds.push(libc::pollfd { fd: f.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                    tags.push(PollTag::Icmp(idx));
                }
                next_poll_timeout_ms(&g)
            };
            // The link's own descriptor goes last, after the flows' (whose
            // slots `tags` numbers from 1).
            let link_slot = link.poll_fd().map(|(fd, events)| {
                pollfds.push(libc::pollfd { fd, events, revents: 0 });
                pollfds.len() - 1
            });

            let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, poll_timeout_ms) };
            if rc <= 0 {
                continue;
            }
            if pollfds[0].revents & libc::POLLIN != 0 {
                let mut drain = [0u8; 64];
                while unsafe { libc::read(wake_r.as_raw_fd(), drain.as_mut_ptr().cast(), drain.len()) } > 0 {}
            }
            if let Some(slot) = link_slot
                && pollfds[slot].revents != 0
            {
                link.ready(&host, pollfds[slot].revents);
            }

            let mut produced = false;
            {
                let mut g = host.state.lock().unwrap_or_else(|e| e.into_inner());
                let guest_mac = g.guest_mac;
                let now = Instant::now();
                // Single ordered queue of `(frame, is_ctrl)` preserves wire order
                // (e.g. data before FIN) while letting control frames use RX_CTRL_CAP.
                let mut out_frames: Vec<(Vec<u8>, bool)> = Vec::new();
                let mut drop_tcp: Vec<FlowKey> = Vec::new();
                let mut done_icmp: Vec<usize> = Vec::new();

                for (i, tag) in tags.iter().enumerate() {
                    let rev = pollfds[i + 1].revents;
                    if rev == 0 {
                        continue;
                    }
                    match *tag {
                        PollTag::Tcp(k, tag_id) => {
                            let Some(f) = g.tcp.get_mut(&k) else { continue };
                            if f.id != tag_id {
                                continue;
                            }
                            let (p, drop_it) = process_tcp_poll_event(guest_mac, k, f, rev, now, &mut pkt_buf, &mut out_frames);
                            if p {
                                produced = true;
                            }
                            if drop_it {
                                drop_tcp.push(k);
                            }
                        }
                        PollTag::Udp(k) => {
                            let Some(f) = g.udp.get_mut(&k) else { continue };
                            f.last_active = now;
                            loop {
                                let mut from: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                                let mut from_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                                // Read up to MAX_UDP_PAYLOAD + 1 so datagrams larger than a single
                                // Ethernet MTU are detected and dropped rather than silently truncated.
                                let n = unsafe {
                                    libc::recvfrom(
                                        f.fd.as_raw_fd(),
                                        pkt_buf.as_mut_ptr().cast(),
                                        MAX_UDP_PAYLOAD + 1,
                                        0,
                                        (&mut from as *mut libc::sockaddr_storage).cast(),
                                        &mut from_len,
                                    )
                                };
                                if n > 0 {
                                    let len = n as usize;
                                    if len <= MAX_UDP_PAYLOAD && udp_reply_matches_peer_storage(&from, from_len, f.expected_peer_ip, f.expected_peer_port) {
                                        out_frames.push((
                                            build_udp_frame(
                                                guest_mac,
                                                f.reply_src_ip,
                                                f.reply_src_port,
                                                k.guest_ip,
                                                k.guest_port,
                                                &pkt_buf[..len],
                                            ),
                                            false,
                                        ));
                                        produced = true;
                                    }
                                } else {
                                    break;
                                }
                            }
                        }
                        PollTag::Icmp(idx) => {
                            let Some(f) = g.icmp.get(idx) else { continue };
                            let n = unsafe { libc::recv(f.fd.as_raw_fd(), pkt_buf.as_mut_ptr().cast(), 1500, 0) };
                            if n > 0 {
                                let raw = &pkt_buf[..n as usize];
                                // macOS SOCK_DGRAM IPPROTO_ICMP returns the IPv4 header + ICMP payload.
                                let icmp_slice = if raw.len() >= 28 && (raw[0] >> 4) == 4 {
                                    let ihl = ((raw[0] & 0x0f) as usize) * 4;
                                    raw.get(ihl..).unwrap_or(raw)
                                } else {
                                    raw
                                };
                                if let Some(reply) = rewrite_icmp_reply(icmp_slice, f.guest_id) {
                                    out_frames.push((
                                        build_eth_ipv4(
                                            guest_mac,
                                            f.remote_ip,
                                            f.guest_ip,
                                            IPPROTO_ICMP,
                                            &reply,
                                        ),
                                        false,
                                    ));
                                    done_icmp.push(idx);
                                    produced = true;
                                }
                            }
                        }
                    }
                }

                for k in drop_tcp {
                    g.tcp.remove(&k);
                }
                done_icmp.sort_unstable();
                done_icmp.dedup();
                for idx in done_icmp.into_iter().rev() {
                    if idx < g.icmp.len() {
                        g.icmp.remove(idx);
                    }
                }
                for (frame, is_ctrl) in out_frames {
                    if is_ctrl {
                        g.push_rx_control(frame);
                    } else {
                        g.push_rx(frame);
                    }
                }
            }

            if produced {
                link.deliver(&host);
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::thread::JoinHandleExt;

    /// The guest asking who has `GW_IP`.
    fn arp_request_for_gateway(mac: [u8; 6]) -> Vec<u8> {
        let mut arp = vec![0u8; 42];
        arp[0..6].fill(0xff);
        arp[6..12].copy_from_slice(&mac);
        arp[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
        arp[14..16].copy_from_slice(&1u16.to_be_bytes());
        arp[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
        arp[18] = 6;
        arp[19] = 4;
        arp[20..22].copy_from_slice(&1u16.to_be_bytes());
        arp[22..28].copy_from_slice(&mac);
        arp[28..32].copy_from_slice(&GUEST_IP);
        arp[38..42].copy_from_slice(&GW_IP);
        arp
    }

    /// The Virtualization.framework path: a frame written to the VM's end of
    /// the socket pair reaches the stack, and its answer comes back there,
    /// one frame per datagram (#1467).
    #[test]
    fn a_socket_link_carries_frames_both_ways() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let (nat, vm) = SocketNat::start("aa:bb:cc:dd:ee:ff", true, None).unwrap();
        let timeout = libc::timeval { tv_sec: 5, tv_usec: 0 };
        // SAFETY: a valid socket and a timeval-sized option value.
        unsafe {
            libc::setsockopt(
                vm.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        let arp = arp_request_for_gateway(mac);
        // SAFETY: a valid socket and a buffer of `arp.len()` bytes.
        let sent = unsafe { libc::send(vm.as_raw_fd(), arp.as_ptr().cast(), arp.len(), 0) };
        assert_eq!(sent, arp.len() as isize);
        let mut reply = [0u8; 2048];
        // SAFETY: a valid socket and a buffer of `reply.len()` bytes.
        let n = unsafe { libc::recv(vm.as_raw_fd(), reply.as_mut_ptr().cast(), reply.len(), 0) };
        assert_eq!(n, 42, "one ARP reply, as one datagram");
        assert_eq!(&reply[0..6], &mac);
        assert_eq!(&reply[20..22], &2u16.to_be_bytes());
        assert_eq!(&reply[22..28], &GW_MAC);
        assert_eq!(&reply[28..32], &GW_IP);
        // Apple's engine runs the VM at its own priority, and this thread stays as it was.
        let worker = nat.worker.as_ref().unwrap().as_pthread_t();
        assert_eq!(crate::qos::class_of(worker), crate::qos::ORDINARY);
        drop(nat);
    }

    #[test]
    fn the_worker_asks_for_the_fast_cores() {
        use crate::qos::{FAST, class_here};

        struct ClassLink(std::sync::mpsc::Sender<u32>);
        impl GuestLink for ClassLink {
            fn deliver(&mut self, host: &NetHost) {
                while host.pop_rx().is_some() {}
                self.0.send(class_here()).unwrap();
            }
        }

        let (host, wake_r) = NetHost::new([2; 6], true, None).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = spawn_net_worker(Arc::clone(&host), wake_r, ClassLink(tx), true).unwrap();
        host.from_guest(&arp_request_for_gateway([2; 6]));
        host.wake();
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(FAST));
        host.shutdown();
        worker.join().unwrap();
    }

    #[test]
    fn parses_mac_and_answers_arp_and_dhcp() {
        let mac = parse_mac("aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert!(parse_mac("bad").is_err());

        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
        };

        // ARP request for GW_IP -> expects ARP reply
        st.handle_tx_frame(&arp_request_for_gateway(mac));
        let reply = st.rx_frames.pop_front().expect("ARP reply");
        assert_eq!(&reply[20..22], &2u16.to_be_bytes());
        assert_eq!(&reply[22..28], &GW_MAC);
        assert_eq!(&reply[28..32], &GW_IP);

        // DHCP DISCOVER -> expects broadcast DHCPOFFER assigning GUEST_IP
        let mut dhcp = vec![0u8; 244];
        dhcp[0] = 1;
        dhcp[4..8].copy_from_slice(&[1, 2, 3, 4]);
        dhcp[10] = 0x80; // BROADCAST flag
        dhcp[28..34].copy_from_slice(&mac);
        dhcp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        dhcp[240..244].copy_from_slice(&[53, 1, 1, 255]);
        let req = build_udp_frame(GW_MAC, [0, 0, 0, 0], 68, [255, 255, 255, 255], 67, &dhcp);
        st.handle_tx_frame(&req);
        let offer = st.rx_frames.pop_front().expect("DHCP offer");
        assert_eq!(&offer[0..6], &[0xff; 6]);
        assert_eq!(&offer[ETH_HLEN + 16..ETH_HLEN + 20], &[255, 255, 255, 255]);
        assert_eq!(&offer[ETH_HLEN + 20 + 8 + 16..ETH_HLEN + 20 + 8 + 20], &GUEST_IP);

        // DHCP REQUEST (with BROADCAST flag and ciaddr=0) -> expects broadcast DHCPACK
        dhcp[242] = 3; // DHCPREQUEST
        let req2 = build_udp_frame(GW_MAC, [0, 0, 0, 0], 68, [255, 255, 255, 255], 67, &dhcp);
        st.handle_tx_frame(&req2);
        let ack = st.rx_frames.pop_front().expect("DHCP ack");
        assert_eq!(&ack[0..6], &[0xff; 6]);
        assert_eq!(&ack[ETH_HLEN + 16..ETH_HLEN + 20], &[255, 255, 255, 255]);
        assert_eq!(&ack[ETH_HLEN + 20 + 8 + 16..ETH_HLEN + 20 + 8 + 20], &GUEST_IP);
        assert_eq!(ack[ETH_HLEN + 20 + 8 + 242], 5); // DHCPACK
    }

    #[test]
    fn udp_nat_forwards_matching_peer_drops_spoofed_and_oversized_datagrams() {
        use std::net::UdpSocket;

        let make_sa = |ip: [u8; 4], port: u16| -> libc::sockaddr_storage {
            let mut st: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let sa = libc::sockaddr_in {
                sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: port.to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(ip) },
                sin_zero: [0; 8],
            };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (&sa as *const libc::sockaddr_in).cast::<u8>(),
                    (&mut st as *mut libc::sockaddr_storage).cast::<u8>(),
                    std::mem::size_of::<libc::sockaddr_in>(),
                );
            }
            st
        };
        let sa_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let expect_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert!(udp_reply_matches_peer_storage(&make_sa([127, 0, 0, 1], 5353), sa_len, expect_ip, 5353));
        assert!(!udp_reply_matches_peer_storage(&make_sa([127, 0, 0, 2], 5353), sa_len, expect_ip, 5353));
        assert!(!udp_reply_matches_peer_storage(&make_sa([127, 0, 0, 1], 5354), sa_len, expect_ip, 5353));
        assert!(!udp_reply_matches_peer_storage(&make_sa([127, 0, 0, 1], 5353), 4, expect_ip, 5353));

        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        srv.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let server_thread = thread::spawn(move || {
            let mut buf = [0u8; 256];
            for _ in 0..3 {
                let Ok((n, peer)) = srv.recv_from(&mut buf) else { break };
                match &buf[..n] {
                    b"ping" => { let _ = srv.send_to(b"pong", peer); }
                    b"big" => { let _ = srv.send_to(&vec![b'X'; MAX_UDP_PAYLOAD + 20], peer); }
                    b"after" => { let _ = srv.send_to(b"ok", peer); }
                    _ => {}
                }
            }
        });

        let (nat, vm) = SocketNat::start("aa:bb:cc:dd:ee:01", true, None).unwrap();
        let timeout = libc::timeval { tv_sec: 5, tv_usec: 0 };
        unsafe {
            libc::setsockopt(
                vm.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        let send_udp = |payload: &[u8]| {
            let frame = build_udp_frame(GW_MAC, GUEST_IP, 40001, GW_IP, port, payload);
            let n = unsafe { libc::send(vm.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
            assert_eq!(n, frame.len() as isize);
        };
        let recv_udp_payload = || -> Vec<u8> {
            let mut buf = [0u8; 2048];
            let n = unsafe { libc::recv(vm.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            assert!(n > (ETH_HLEN + 20 + 8) as isize, "short UDP frame: {n}");
            let len = n as usize;
            assert_eq!(&buf[ETH_HLEN + 12..ETH_HLEN + 16], &GW_IP);
            buf[ETH_HLEN + 20 + 8..len].to_vec()
        };

        send_udp(b"ping");
        assert_eq!(recv_udp_payload(), b"pong");
        send_udp(b"big");
        thread::sleep(Duration::from_millis(50));
        send_udp(b"after");
        assert_eq!(recv_udp_payload(), b"ok");

        drop(nat);
        let _ = server_thread.join();
    }

    #[test]
    fn tcp_nat_enforces_flow_cap_and_to_host_buffer_bound() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
        };
        let (r_fd, w_fd) = make_wake_pipe().unwrap();
        let key = FlowKey { guest_ip: GUEST_IP, guest_port: 50000, remote_ip: GW_IP, remote_port: 8080 };
        let now = Instant::now();
        st.tcp.insert(
            key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: w_fd,
                state: TcpState::Established,
                host_seq: 100,
                host_ack_from_guest: 100,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                guest_wscale: 0,
                to_host: VecDeque::from(vec![b'a'; MAX_TCP_TO_HOST - 10]),
                unacked: VecDeque::new(),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
                last_ack_progress: now,
                last_active: now,
            },
        );
        let syn_frame = build_tcp_frame(GW_MAC, GUEST_IP, 50001, GW_IP, 8080, 10, 0, TCP_SYN, TCP_RECV_WIN, false, &[]);
        st.handle_tcp_syn(GUEST_IP, 50001, GW_IP, 8080, 10, TCP_RECV_WIN, &syn_frame[ETH_HLEN + 20..], 20, 1);
        assert_eq!(st.tcp.len(), 1, "flow cap must reject excess SYN");
        let rst = st.rx_frames.pop_front().expect("RST frame on flow cap");
        assert_ne!(rst[ETH_HLEN + 20 + 13] & TCP_RST, 0, "expected TCP_RST when flow cap reached");

        // 2. Hard guest-to-host buffer cap + zero-window probe + drain window-update ACK.
        // Fill the pipe buffer first so the write stalls without closing the reader yet.
        let fill = [0u8; 4096];
        loop {
            let n = unsafe { libc::write(st.tcp.get(&key).unwrap().fd.as_raw_fd(), fill.as_ptr().cast(), fill.len()) };
            if n <= 0 {
                break;
            }
        }
        let data = vec![b'z'; 100];
        let seg = build_tcp_frame(GW_MAC, GUEST_IP, 50000, GW_IP, 8080, 1, 100, TCP_ACK | TCP_PSH, TCP_RECV_WIN, false, &data);
        st.handle_tx_frame(&seg);
        let flow = st.tcp.get(&key).expect("flow still tracked");
        assert_eq!(flow.to_host.len(), MAX_TCP_TO_HOST, "to_host must cap at MAX_TCP_TO_HOST");
        assert_eq!(flow.guest_rcv_nxt, 11, "must advance guest_rcv_nxt only by accepted bytes");
        assert_eq!(flow.last_rx_win, 0, "must advertise 0 receive window when full");
        let full_ack = st.rx_frames.pop_front().expect("zero-window ACK");
        assert_eq!(u16::from_be_bytes([full_ack[ETH_HLEN + 20 + 14], full_ack[ETH_HLEN + 20 + 15]]), 0);

        // Zero-window probe (0-byte segment with seq = guest_rcv_nxt - 1) must be ACKed.
        let zwp = build_tcp_frame(GW_MAC, GUEST_IP, 50000, GW_IP, 8080, 10, 100, TCP_ACK, TCP_RECV_WIN, false, &[]);
        st.handle_tx_frame(&zwp);
        let zwp_ack = st.rx_frames.pop_front().expect("zero-window probe must elicit pure ACK");
        assert_ne!(zwp_ack[ETH_HLEN + 20 + 13] & TCP_ACK, 0);

        // Drain the pipe reader so POLLOUT drain frees room in to_host and emits a window-update ACK.
        let mut sink = [0u8; 8192];
        loop {
            let n = unsafe { libc::read(r_fd.as_raw_fd(), sink.as_mut_ptr().cast(), sink.len()) };
            if n <= 0 {
                break;
            }
        }
        let flow = st.tcp.get_mut(&key).unwrap();
        let (reset, win_ack) = drain_tcp_and_maybe_ack(mac, key, flow);
        assert!(!reset, "healthy drain must not reset");
        let win_ack = win_ack.expect("drain after zero window must emit window-update ACK");
        let reopened = u16::from_be_bytes([win_ack[ETH_HLEN + 20 + 14], win_ack[ETH_HLEN + 20 + 15]]);
        assert!(reopened >= TCP_MSS as u16, "reopened window must be >= MSS, got {reopened}");
        drop(r_fd);
    }

    #[test]
    fn tcp_remote_first_close_reaps_flow_when_guest_acks_before_fin() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x03];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
        };
        let (_r_fd, w_fd) = make_wake_pipe().unwrap();
        let key = FlowKey { guest_ip: GUEST_IP, guest_port: 51000, remote_ip: GW_IP, remote_port: 8080 };
        let now = Instant::now();
        // Remote already sent FIN at seq 200 -> host_seq = 201, state = FinSent.
        st.tcp.insert(
            key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: w_fd,
                state: TcpState::FinSent,
                host_seq: 201,
                host_ack_from_guest: 200,
                guest_rcv_nxt: 50,
                guest_win: 65535,
                guest_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: Some(200),
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
                last_ack_progress: now,
                last_active: now,
            },
        );

        // Step 1: Guest ACKs host FIN first (ack = 201), without sending FIN yet.
        let ack_fin = build_tcp_frame(GW_MAC, GUEST_IP, 51000, GW_IP, 8080, 50, 201, TCP_ACK, TCP_RECV_WIN, false, &[]);
        st.handle_tx_frame(&ack_fin);
        let flow = st.tcp.get(&key).expect("flow must stay open until guest sends FIN");
        assert!(flow.host_fin_acked);
        assert_eq!(flow.state, TcpState::FinSent);

        // Step 2: Guest sends its own FIN -> must emit ACK and immediately reap the flow.
        let guest_fin = build_tcp_frame(GW_MAC, GUEST_IP, 51000, GW_IP, 8080, 50, 201, TCP_FIN | TCP_ACK, TCP_RECV_WIN, false, &[]);
        st.handle_tx_frame(&guest_fin);
        let ack = st.rx_frames.pop_front().expect("ACK for guest FIN");
        assert_ne!(ack[ETH_HLEN + 20 + 13] & TCP_ACK, 0);
        assert_eq!(u32::from_be_bytes(ack[ETH_HLEN + 20 + 8..ETH_HLEN + 20 + 12].try_into().unwrap()), 51);
        assert!(!st.tcp.contains_key(&key), "remote-first close must remove flow immediately after guest FIN");
    }

    #[test]
    fn tcp_retransmit_advertises_live_receive_window() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x04];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
        };
        let (_r_fd, w_fd) = make_wake_pipe().unwrap();
        let key = FlowKey { guest_ip: GUEST_IP, guest_port: 52000, remote_ip: GW_IP, remote_port: 8080 };
        let old = Instant::now() - TCP_RETX_INTERVAL - Duration::from_millis(50);
        st.tcp.insert(
            key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: w_fd,
                state: TcpState::Established,
                host_seq: 110,
                host_ack_from_guest: 100,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                guest_wscale: 0,
                to_host: VecDeque::from(vec![b'b'; MAX_TCP_TO_HOST]),
                unacked: VecDeque::from(b"0123456789".to_vec()),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: old,
                last_ack_progress: old,
                last_active: old,
            },
        );

        retransmit_tcp_frames(&mut st, Instant::now());
        let retx = st.rx_frames.pop_front().expect("retransmit frame");
        let win = u16::from_be_bytes([retx[ETH_HLEN + 20 + 14], retx[ETH_HLEN + 20 + 15]]);
        assert_eq!(win, 0, "retransmit must advertise live 0 receive window when to_host is full");
        assert_eq!(st.tcp.get(&key).unwrap().last_rx_win, 0);

        // Drain 4096 bytes and retransmit again -> live window reflects freed space.
        let f = st.tcp.get_mut(&key).unwrap();
        f.to_host.drain(..4096);
        f.last_tx = Instant::now() - TCP_RETX_INTERVAL - Duration::from_millis(50);
        retransmit_tcp_frames(&mut st, Instant::now());
        let retx2 = st.rx_frames.pop_front().expect("second retransmit frame");
        let win2 = u16::from_be_bytes([retx2[ETH_HLEN + 20 + 14], retx2[ETH_HLEN + 20 + 15]]);
        assert_eq!(win2, 4096, "retransmit must advertise updated live receive window");
        assert_eq!(st.tcp.get(&key).unwrap().last_rx_win, 4096);
    }

    /// `KIRI_HOST_LOOPBACK=off` must also block guest TCP and UDP traffic to
    /// the userspace NAT gateway (`192.168.64.1`, non-53) as well as raw
    /// loopback/unspecified destinations, while keeping DNS on port 53 (#1527).
    #[test]
    fn gateway_and_loopback_respect_host_loopback_off() {
        use std::net::{TcpListener, UdpSocket};

        // Policy matrix: DNS port 53 always goes to upstream DNS; other gateway
        // ports only map to 127.0.0.1 when host_loopback is true; port 0 and
        // direct 127.0.0.0/8 or 0.0.0.0 destinations are always refused.
        assert_eq!(resolve_nat_dst(GW_IP, 53, false, || [1, 1, 1, 1]), Some([1, 1, 1, 1]));
        assert_eq!(resolve_nat_dst(GW_IP, 53, true, || [1, 1, 1, 1]), Some([1, 1, 1, 1]));
        assert_eq!(resolve_nat_dst(GW_IP, 8080, false, || [1, 1, 1, 1]), None);
        assert_eq!(resolve_nat_dst(GW_IP, 8080, true, || [1, 1, 1, 1]), Some([127, 0, 0, 1]));
        assert_eq!(resolve_nat_dst(GW_IP, 0, true, || [1, 1, 1, 1]), None);
        assert_eq!(resolve_nat_dst([127, 0, 0, 1], 8080, false, || [1, 1, 1, 1]), None);
        assert_eq!(resolve_nat_dst([127, 0, 0, 1], 8080, true, || [1, 1, 1, 1]), None);
        assert_eq!(resolve_nat_dst([0, 0, 0, 0], 8080, false, || [1, 1, 1, 1]), None);
        assert_eq!(resolve_nat_dst([0, 0, 0, 0], 8080, true, || [1, 1, 1, 1]), None);
        assert_eq!(resolve_nat_dst([93, 184, 216, 34], 443, false, || [1, 1, 1, 1]), Some([93, 184, 216, 34]));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let tcp_port = listener.local_addr().unwrap().port();

        let udp_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp_srv.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let udp_port = udp_srv.local_addr().unwrap().port();

        // Direct NetState check with host_loopback=false: TCP SYN to GW_IP,
        // 127.0.0.1, and 0.0.0.0 must emit immediate RST+ACK and never dial.
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x05];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: false,
            router_port: None,
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
        };
        for (i, dst) in [GW_IP, [127, 0, 0, 1], [0, 0, 0, 0]].into_iter().enumerate() {
            let syn = build_tcp_frame(GW_MAC, GUEST_IP, 53000 + i as u16, dst, tcp_port, 10, 0, TCP_SYN, TCP_RECV_WIN, false, &[]);
            st.handle_tx_frame(&syn);
            let rst = st.rx_frames.pop_front().expect("expected immediate RST+ACK");
            assert_eq!(rst[ETH_HLEN + 20 + 13], TCP_RST | TCP_ACK);
            assert!(st.tcp.is_empty(), "refused SYN to {dst:?} must not create a TCP flow");

            let udp = build_udp_frame(GW_MAC, GUEST_IP, 54000 + i as u16, dst, udp_port, b"probe");
            st.handle_tx_frame(&udp);
            assert!(st.udp.is_empty(), "refused UDP to {dst:?} must not create a UDP flow");
        }

        // End-to-end SocketNat worker with host_loopback=false also refuses gateway TCP & UDP.
        let (nat, vm) = SocketNat::start("aa:bb:cc:dd:ee:06", false, None).unwrap();
        let timeout = libc::timeval { tv_sec: 2, tv_usec: 0 };
        unsafe {
            libc::setsockopt(
                vm.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        let syn = build_tcp_frame(GW_MAC, GUEST_IP, 55001, GW_IP, tcp_port, 10, 0, TCP_SYN, TCP_RECV_WIN, false, &[]);
        let sent = unsafe { libc::send(vm.as_raw_fd(), syn.as_ptr().cast(), syn.len(), 0) };
        assert_eq!(sent, syn.len() as isize);
        let mut reply = [0u8; 2048];
        let n = unsafe { libc::recv(vm.as_raw_fd(), reply.as_mut_ptr().cast(), reply.len(), 0) };
        assert!(n >= (ETH_HLEN + 20 + 20) as isize, "expected RST+ACK frame, got {n}");
        assert_eq!(reply[ETH_HLEN + 20 + 13], TCP_RST | TCP_ACK);

        let udp = build_udp_frame(GW_MAC, GUEST_IP, 55002, GW_IP, udp_port, b"probe");
        let sent = unsafe { libc::send(vm.as_raw_fd(), udp.as_ptr().cast(), udp.len(), 0) };
        assert_eq!(sent, udp.len() as isize);

        let mut buf = [0u8; 64];
        assert!(udp_srv.recv_from(&mut buf).is_err(), "UDP datagram to gateway reached 127.0.0.1 with host_loopback=false");
        assert!(listener.accept().is_err(), "TCP SYN to gateway reached 127.0.0.1 with host_loopback=false");
        drop(nat);
    }

    #[test]
    fn udp_dns_flows_expire_faster_and_cap_evicts_oldest_dns_first() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x07];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
        };
        let insert_flow = |st: &mut NetState, guest_port: u16, remote_ip: [u8; 4], remote_port: u16, last_active: Instant| {
            let (_r_fd, w_fd) = make_wake_pipe().unwrap();
            let key = FlowKey { guest_ip: GUEST_IP, guest_port, remote_ip, remote_port };
            st.udp.insert(
                key,
                UdpFlow {
                    fd: w_fd,
                    reply_src_ip: remote_ip,
                    reply_src_port: remote_port,
                    expected_peer_ip: IpAddr::V4(Ipv4Addr::from(remote_ip)),
                    expected_peer_port: remote_port,
                    last_active,
                },
            );
            key
        };

        // 1. DNS (port 53) flows reap after UDP_DNS_IDLE_TIMEOUT (10s), while
        // non-DNS UDP flows stay active until UDP_IDLE_TIMEOUT (60s).
        let base = Instant::now();
        let now = base + Duration::from_secs(60);
        let dns_expired = insert_flow(&mut st, 41001, [1, 1, 1, 1], 53, now - UDP_DNS_IDLE_TIMEOUT - Duration::from_secs(1));
        let dns_fresh = insert_flow(&mut st, 41002, [1, 1, 1, 1], 53, now - Duration::from_secs(2));
        let wg_active = insert_flow(&mut st, 41003, [9, 9, 9, 9], 51820, now - UDP_DNS_IDLE_TIMEOUT - Duration::from_secs(5));
        st.reap_udp_flows(now);
        assert!(!st.udp.contains_key(&dns_expired), "port 53 flow older than UDP_DNS_IDLE_TIMEOUT must expire");
        assert!(st.udp.contains_key(&dns_fresh), "fresh port 53 flow must stay");
        assert!(st.udp.contains_key(&wg_active), "non-DNS UDP flow younger than UDP_IDLE_TIMEOUT must stay");

        // 2. When full of active flows, eviction picks the flow closest to its
        // own expiry: an older port 53 flow (5s left) is evicted before a
        // healthy non-DNS tunnel (40s left).
        st.udp.clear();
        let old_tunnel = insert_flow(&mut st, 42001, [9, 9, 9, 9], 1194, now - Duration::from_secs(20));
        let older_dns = insert_flow(&mut st, 42002, [1, 1, 1, 1], 53, now - Duration::from_secs(5));
        let newer_dns = insert_flow(&mut st, 42003, [8, 8, 8, 8], 53, now - Duration::from_secs(1));
        assert!(st.make_room_for_udp_flow(3, now));
        assert_eq!(st.udp.len(), 2);
        assert!(st.udp.contains_key(&old_tunnel), "persistent non-DNS flow with more TTL left must be preserved");
        assert!(!st.udp.contains_key(&older_dns), "port 53 flow closest to expiry must be evicted first");
        assert!(st.udp.contains_key(&newer_dns), "newer port 53 flow must remain");

        // 3. A fresh DNS query must not be starved by nearly-expired non-DNS flows:
        // stale non-DNS (55s idle -> 5s left) is evicted before fresh DNS (1s idle -> 9s left).
        st.udp.clear();
        let stale_non_dns = insert_flow(&mut st, 42501, [9, 9, 9, 9], 3478, now - Duration::from_secs(55));
        let mid_non_dns = insert_flow(&mut st, 42502, [9, 9, 9, 9], 1194, now - Duration::from_secs(30));
        let fresh_dns = insert_flow(&mut st, 42503, [1, 1, 1, 1], 53, now - Duration::from_secs(1));
        assert!(st.make_room_for_udp_flow(3, now));
        assert_eq!(st.udp.len(), 2);
        assert!(!st.udp.contains_key(&stale_non_dns), "nearly-expired non-DNS flow must be evicted before a fresh DNS query");
        assert!(st.udp.contains_key(&mid_non_dns), "mid-aged non-DNS flow must remain");
        assert!(st.udp.contains_key(&fresh_dns), "fresh DNS query must survive eviction");

        // 4. EMFILE/ENFILE descriptor recovery: reaps expired flows without evicting
        // live flows, evicts one soonest-expiring flow when nothing is expired, and
        // returns false when the table is empty.
        st.udp.clear();
        assert!(!st.free_one_udp_fd(now), "empty table cannot free a descriptor");
        let exp_dns = insert_flow(&mut st, 42801, [1, 1, 1, 1], 53, now - UDP_DNS_IDLE_TIMEOUT - Duration::from_secs(1));
        let keep_live = insert_flow(&mut st, 42802, [9, 9, 9, 9], 1194, now - Duration::from_secs(2));
        assert!(st.free_one_udp_fd(now));
        assert!(!st.udp.contains_key(&exp_dns), "expired flow must be reaped");
        assert!(st.udp.contains_key(&keep_live), "live flow must stay when reaping already freed a descriptor");
        assert!(st.free_one_udp_fd(now), "with only live flows left, one must be evicted");
        assert!(st.udp.is_empty());

        // 5. A failed connect() at cap must not evict an existing flow.
        st.udp.clear();
        let kept_a = insert_flow(&mut st, 42901, [9, 9, 9, 9], 3478, base);
        let kept_b = insert_flow(&mut st, 42902, [9, 9, 9, 9], 1194, base);
        let bad_query = build_udp_frame(GW_MAC, GUEST_IP, 42903, GW_IP, 9999, b"connect-fail");
        let mut connect_called = false;
        st.handle_udp_with(GUEST_IP, GW_IP, &bad_query[ETH_HLEN + 20..], 2, |_, _| {
            connect_called = true;
            -1
        });
        assert!(connect_called, "destination must reach connect_fn");
        assert_eq!(st.udp.len(), 2);
        assert!(st.udp.contains_key(&kept_a));
        assert!(st.udp.contains_key(&kept_b));

        // 6. When no port 53 flows exist, eviction picks the soonest-expiring flow,
        // and handle_udp_with_cap accepts a brand-new UDP flow at cap (#1567).
        st.udp.clear();
        let live_now = Instant::now();
        let oldest_non_dns = insert_flow(&mut st, 43001, [9, 9, 9, 9], 3478, live_now - Duration::from_secs(10));
        let newer_non_dns = insert_flow(&mut st, 43002, [9, 9, 9, 9], 1194, live_now - Duration::from_secs(2));
        let dns_srv = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_port = dns_srv.local_addr().unwrap().port();
        dns_srv.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let query = build_udp_frame(GW_MAC, GUEST_IP, 43003, GW_IP, srv_port, b"dns-cap-test");
        st.handle_udp_with_cap(GUEST_IP, GW_IP, &query[ETH_HLEN + 20..], 2);
        assert_eq!(st.udp.len(), 2, "table must stay bounded at cap");
        assert!(!st.udp.contains_key(&oldest_non_dns), "oldest flow must be evicted at cap");
        assert!(st.udp.contains_key(&newer_non_dns), "newer flow must stay");
        let mut recv_buf = [0u8; 64];
        let (n, _) = dns_srv.recv_from(&mut recv_buf).expect("new UDP flow after eviction must forward packet");
        assert_eq!(&recv_buf[..n], b"dns-cap-test");
    }

    #[test]
    fn tcp_retransmits_syn_ack_and_fin_dedups_syn_and_protects_control_frames() {
        // 1. Sockets and wake pipes must have FD_CLOEXEC set.
        let sock = make_nonblock_sock(libc::AF_INET, libc::SOCK_DGRAM, 0).unwrap();
        let (wr, ww) = make_wake_pipe().unwrap();
        for fd in [sock.as_raw_fd(), wr.as_raw_fd(), ww.as_raw_fd()] {
            let fl = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert_ne!(fl & libc::FD_CLOEXEC, 0, "usernet fd must have FD_CLOEXEC");
        }
        drop((sock, wr, ww));

        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x08];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
        };

        // 2. Retransmitted SYN while Connecting must keep the existing socket and ISN.
        let (_r1, w1) = make_wake_pipe().unwrap();
        let orig_fd = w1.as_raw_fd();
        let key = FlowKey { guest_ip: GUEST_IP, guest_port: 56001, remote_ip: GW_IP, remote_port: 8080 };
        let now = Instant::now();
        st.tcp.insert(
            key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: w1,
                state: TcpState::Connecting,
                host_seq: 0x1234_5678,
                host_ack_from_guest: 0x1234_5678,
                guest_rcv_nxt: 101,
                guest_win: 65535,
                guest_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
                last_ack_progress: now,
                last_active: now,
            },
        );
        let dup_syn = build_tcp_frame(GW_MAC, GUEST_IP, 56001, GW_IP, 8080, 100, 0, TCP_SYN, TCP_RECV_WIN, false, &[]);
        st.tcp.get_mut(&key).unwrap().last_active = now - Duration::from_secs(10);
        let before_active = st.tcp.get(&key).unwrap().last_active;
        st.handle_tx_frame(&dup_syn);
        let f = st.tcp.get(&key).expect("connecting flow must survive duplicate SYN");
        assert_eq!(f.fd.as_raw_fd(), orig_fd, "duplicate SYN must not replace connecting socket");
        assert_eq!(f.host_seq, 0x1234_5678, "duplicate SYN must not change ISN");
        assert_eq!(f.last_active, before_active, "duplicate SYN must not reset connect timeout");

        // 3. Unacked FIN must be retransmitted by retransmit_tcp_frames.
        st.rx_frames.clear();
        {
            let f = st.tcp.get_mut(&key).unwrap();
            f.state = TcpState::FinSent;
            f.host_seq = 201;
            f.host_ack_from_guest = 200;
            f.host_fin_seq = Some(200);
            f.host_fin_acked = false;
            f.last_tx = now - TCP_RETX_INTERVAL - Duration::from_millis(50);
        }
        retransmit_tcp_frames(&mut st, now);
        let fin_retx = st.rx_frames.pop_front().expect("unacked FIN must be retransmitted");
        assert_eq!(fin_retx[ETH_HLEN + 20 + 13] & (TCP_FIN | TCP_ACK), TCP_FIN | TCP_ACK);

        // 4. handle_tcp hitting EPIPE in FinSent immediately RSTs and removes
        //    the flow (in Established it preserves the flow so the poll worker
        //    can drain unread peer response bytes first).
        st.rx_frames.clear();
        let (r_closed, w_broken) = make_wake_pipe().unwrap();
        drop(r_closed); // closes read end so write() fails with EPIPE
        let epipe_key = FlowKey { guest_ip: GUEST_IP, guest_port: 56002, remote_ip: GW_IP, remote_port: 8081 };
        st.tcp.insert(
            epipe_key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: w_broken,
                state: TcpState::FinSent,
                host_seq: 501,
                host_ack_from_guest: 500,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                guest_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: Some(500),
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
                last_ack_progress: now,
                last_active: now,
            },
        );
        let data_seg = build_tcp_frame(GW_MAC, GUEST_IP, 56002, GW_IP, 8081, 1, 500, TCP_ACK | TCP_PSH, TCP_RECV_WIN, false, b"hello");
        st.handle_tx_frame(&data_seg);
        assert!(!st.tcp.contains_key(&epipe_key), "EPIPE in FinSent must remove flow");
        let rst = st.rx_frames.pop_front().expect("EPIPE in FinSent must emit RST");
        assert_ne!(rst[ETH_HLEN + 20 + 13] & TCP_RST, 0);

        // 5. Unacked SYN+ACK must be retransmitted, and control frames must survive RX_DATA_CAP saturation.
        st.rx_frames.clear();
        for _ in 0..RX_DATA_CAP {
            st.push_rx(vec![0u8; 60]);
        }
        assert_eq!(st.rx_frames.len(), RX_DATA_CAP);
        let (_r2, w2) = make_wake_pipe().unwrap();
        let syn_key = FlowKey { guest_ip: GUEST_IP, guest_port: 56003, remote_ip: GW_IP, remote_port: 8082 };
        let old = now - TCP_RETX_INTERVAL - Duration::from_millis(50);
        st.tcp.insert(
            syn_key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: w2,
                state: TcpState::Established,
                host_seq: 901,
                host_ack_from_guest: 900,
                guest_rcv_nxt: 11,
                guest_win: 65535,
                guest_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                syn_ack_seq: Some(900),
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: old,
                last_ack_progress: old,
                last_active: old,
            },
        );
        retransmit_tcp_frames(&mut st, now);
        assert_eq!(st.rx_frames.len(), RX_DATA_CAP + 1, "SYN+ACK control retransmit must not be dropped at RX_DATA_CAP");
        let syn_ack = st.rx_frames.back().unwrap();
        assert_eq!(syn_ack[ETH_HLEN + 20 + 13], TCP_SYN | TCP_ACK);

        // 6. Half-open unacked SYN+ACK and stalled unacked data MUST be reaped with RST,
        //    while truly idle Established TCP connections survive past 300s and sleep (-1).
        let after_timeout = now + TCP_CONNECT_TIMEOUT + Duration::from_secs(1);
        st.rx_frames.clear();
        st.reap_tcp_flows(after_timeout);
        assert!(!st.tcp.contains_key(&syn_key), "unacked SYN+ACK must expire at TCP_CONNECT_TIMEOUT");
        assert!(st.rx_frames.back().is_some_and(|f| f[ETH_HLEN + 20 + 13] & TCP_RST != 0));

        // Stalled unacked data also reaps after TCP_UNACKED_TIMEOUT with RST.
        let (_r3, w3) = make_wake_pipe().unwrap();
        let unacked_key = FlowKey { guest_ip: GUEST_IP, guest_port: 56004, remote_ip: GW_IP, remote_port: 8083 };
        st.tcp.insert(
            unacked_key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: w3,
                state: TcpState::Established,
                host_seq: 110,
                host_ack_from_guest: 100,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                guest_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::from(b"0123456789".to_vec()),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
                last_ack_progress: now,
                last_active: now,
            },
        );
        st.rx_frames.clear();
        st.reap_tcp_flows(now + TCP_UNACKED_TIMEOUT + Duration::from_secs(1));
        assert!(!st.tcp.contains_key(&unacked_key), "stalled unacked data must expire with RST");
        assert!(st.rx_frames.back().is_some_and(|f| f[ETH_HLEN + 20 + 13] & TCP_RST != 0));

        // Truly idle Established TCP flow (no pending SYN+ACK, no unacked data, no guest_fin) survives 600s.
        st.tcp.clear();
        st.rx_frames.clear();
        let (_r4, w4) = make_wake_pipe().unwrap();
        let idle_key = FlowKey { guest_ip: GUEST_IP, guest_port: 56005, remote_ip: GW_IP, remote_port: 8084 };
        st.tcp.insert(
            idle_key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: w4,
                state: TcpState::Established,
                host_seq: 100,
                host_ack_from_guest: 100,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                guest_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
                last_ack_progress: now,
                last_active: now,
            },
        );
        // Half-closed guest_fin flow expires at TCP_FIN_TIMEOUT with RST.
        let (_r5, w5) = make_wake_pipe().unwrap();
        let gfin_key = FlowKey { guest_ip: GUEST_IP, guest_port: 56006, remote_ip: GW_IP, remote_port: 8085 };
        st.tcp.insert(
            gfin_key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: w5,
                state: TcpState::Established,
                host_seq: 100,
                host_ack_from_guest: 100,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                guest_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                syn_ack_seq: None,
                guest_fin: true,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
                last_ack_progress: now,
                last_active: now,
            },
        );
        assert_eq!(next_poll_timeout_ms(&st), 1000, "guest_fin flow needs reap wakeup");
        st.reap_tcp_flows(now + Duration::from_secs(600));
        assert!(!st.tcp.contains_key(&gfin_key), "half-closed guest_fin flow must expire at TCP_FIN_TIMEOUT");
        assert!(st.rx_frames.back().is_some_and(|f| f[ETH_HLEN + 20 + 13] & TCP_RST != 0));
        st.rx_frames.clear();
        assert!(st.tcp.contains_key(&idle_key), "idle Established TCP flow must survive past 300s");
        assert_eq!(next_poll_timeout_ms(&st), -1);

        // 7. RFC 1122 4.2.2.17: a valid zero-window ACK refreshes `last_ack_progress`
        // so a guest under receive-buffer pressure is not killed at TCP_UNACKED_TIMEOUT.
        let (_r6, w6) = make_wake_pipe().unwrap();
        let zwin_key = FlowKey { guest_ip: GUEST_IP, guest_port: 56007, remote_ip: GW_IP, remote_port: 8086 };
        let stale_ack = Instant::now() - TCP_UNACKED_TIMEOUT - Duration::from_secs(5);
        st.tcp.insert(
            zwin_key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: w6,
                state: TcpState::Established,
                host_seq: 110,
                host_ack_from_guest: 100,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                guest_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::from(b"0123456789".to_vec()),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: stale_ack,
                last_ack_progress: stale_ack,
                last_active: stale_ack,
            },
        );
        let zwin_ack = build_tcp_frame(GW_MAC, GUEST_IP, 56007, GW_IP, 8086, 1, 100, TCP_ACK, 0, false, &[]);
        st.handle_tx_frame(&zwin_ack);
        st.reap_tcp_flows(Instant::now());
        assert!(st.tcp.contains_key(&zwin_key), "zero-window ACK must keep unacked flow alive");
    }

    #[test]
    fn tcp_pollhup_delivers_peer_response_before_teardown() {
        // Use a non-blocking stream socketpair with SO_NOSIGPIPE so dropping the
        // peer deterministically forces write() -> EPIPE while leaving unread
        // peer response bytes queued in the kernel receive buffer.
        let make_stream_pair = || -> (OwnedFd, OwnedFd) {
            let mut fds = [0 as libc::c_int; 2];
            assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) }, 0);
            let a = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            let b = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            let one: libc::c_int = 1;
            let sz: libc::c_int = 128 * 1024;
            for fd in [&a, &b] {
                unsafe {
                    libc::setsockopt(
                        fd.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_NOSIGPIPE,
                        (&one as *const libc::c_int).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                    for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
                        libc::setsockopt(
                            fd.as_raw_fd(),
                            libc::SOL_SOCKET,
                            opt,
                            (&sz as *const libc::c_int).cast(),
                            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                        );
                    }
                    let fl = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
                    assert!(libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK) >= 0);
                }
            }
            (a, b)
        };

        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0a];
        let key = FlowKey { guest_ip: GUEST_IP, guest_port: 58001, remote_ip: GW_IP, remote_port: 8080 };
        let mut pkt_buf = vec![0u8; 65536];

        // Case 1: Peer sends HTTP 413 and closes while guest still has buffered upload bytes.
        let (local, peer) = make_stream_pair();
        let reply = b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n";
        let wn = unsafe { libc::write(peer.as_raw_fd(), reply.as_ptr().cast(), reply.len()) };
        assert_eq!(wn, reply.len() as isize);
        // Shut down both directions explicitly so a parallel test's fork/exec
        // cannot delay EPIPE/EOF by transiently holding a dup of `peer`.
        unsafe {
            libc::shutdown(peer.as_raw_fd(), libc::SHUT_WR);
            libc::shutdown(local.as_raw_fd(), libc::SHUT_WR);
        }
        drop(peer);

        let mut flow = TcpFlow {
            id: next_tcp_flow_id(),
            fd: local,
            state: TcpState::Established,
            host_seq: 1000,
            host_ack_from_guest: 1000,
            guest_rcv_nxt: 50,
            guest_win: 65535,
            guest_wscale: 0,
            to_host: VecDeque::from(vec![b'x'; MAX_TCP_TO_HOST]),
            unacked: VecDeque::new(),
            syn_ack_seq: None,
            guest_fin: false,
            host_fin_seq: None,
            host_fin_acked: false,
            host_write_closed: false,
            last_rx_win: 0,
            last_tx: Instant::now(),
            last_ack_progress: Instant::now(),
            last_active: Instant::now(),
        };
        let mut out_frames = Vec::new();
        let (produced, dropped) = process_tcp_poll_event(
            mac,
            key,
            &mut flow,
            libc::POLLIN | libc::POLLHUP,
            Instant::now(),
            &mut pkt_buf,
            &mut out_frames,
        );
        assert!(produced);
        assert!(flow.to_host.is_empty(), "EPIPE must clear to_host to prevent POLLOUT spin");
        assert!(!dropped, "clean EOF after unread 413 should transition to FinSent, not bare RST");
        assert_eq!(flow.state, TcpState::FinSent);
        assert_eq!(out_frames.len(), 2, "must emit exact [DATA(413), FIN] without a spurious window ACK");
        assert_eq!(&out_frames[0].0[ETH_HLEN + 20 + 20..], reply);
        assert_eq!(out_frames[1].0[ETH_HLEN + 20 + 13] & (TCP_FIN | TCP_ACK), TCP_FIN | TCP_ACK);

        // Case 2: Peer closes with no unread data while flow is already in FinSent -> must RST and drop.
        let (local2, peer2) = make_stream_pair();
        unsafe {
            libc::shutdown(peer2.as_raw_fd(), libc::SHUT_WR);
            libc::shutdown(local2.as_raw_fd(), libc::SHUT_WR);
        }
        drop(peer2);
        let mut flow2 = TcpFlow {
            id: next_tcp_flow_id(),
            fd: local2,
            state: TcpState::FinSent,
            host_seq: 2000,
            host_ack_from_guest: 1999,
            guest_rcv_nxt: 60,
            guest_win: 65535,
            guest_wscale: 0,
            to_host: VecDeque::from(b"late-upload".to_vec()),
            unacked: VecDeque::new(),
            syn_ack_seq: None,
            guest_fin: false,
            host_fin_seq: Some(1999),
            host_fin_acked: false,
            host_write_closed: false,
            last_rx_win: TCP_RECV_WIN,
            last_tx: Instant::now(),
            last_ack_progress: Instant::now(),
            last_active: Instant::now(),
        };
        out_frames.clear();
        let (produced2, dropped2) = process_tcp_poll_event(
            mac,
            key,
            &mut flow2,
            libc::POLLHUP,
            Instant::now(),
            &mut pkt_buf,
            &mut out_frames,
        );
        assert!(produced2);
        assert!(dropped2, "EPIPE in FinSent with nothing to read must emit RST and drop flow");
        assert_eq!(out_frames.len(), 1);
        assert_ne!(out_frames[0].0[ETH_HLEN + 20 + 13] & TCP_RST, 0);

        // Case 3: Zero guest window at EPIPE must NOT RST/drop the flow; once
        // the window reopens, the unread 413 response + FIN are delivered.
        let (local3, peer3) = make_stream_pair();
        assert_eq!(unsafe { libc::write(peer3.as_raw_fd(), reply.as_ptr().cast(), reply.len()) }, reply.len() as isize);
        unsafe {
            libc::shutdown(peer3.as_raw_fd(), libc::SHUT_WR);
            libc::shutdown(local3.as_raw_fd(), libc::SHUT_WR);
        }
        drop(peer3);
        let mut flow3 = TcpFlow {
            id: next_tcp_flow_id(),
            fd: local3,
            state: TcpState::Established,
            host_seq: 3000,
            host_ack_from_guest: 3000,
            guest_rcv_nxt: 70,
            guest_win: 0, // zero window at the moment of EPIPE
            guest_wscale: 0,
            to_host: VecDeque::from(b"blocked-upload".to_vec()),
            unacked: VecDeque::new(),
            syn_ack_seq: None,
            guest_fin: false,
            host_fin_seq: None,
            host_fin_acked: false,
            host_write_closed: false,
            last_rx_win: TCP_RECV_WIN,
            last_tx: Instant::now(),
            last_ack_progress: Instant::now(),
            last_active: Instant::now(),
        };
        out_frames.clear();
        let (_, dropped3) = process_tcp_poll_event(mac, key, &mut flow3, libc::POLLIN | libc::POLLHUP, Instant::now(), &mut pkt_buf, &mut out_frames);
        assert!(!dropped3, "zero guest window at EPIPE must not RST/drop unread peer response");
        assert!(flow3.host_write_closed);
        assert!(flow3.to_host.is_empty());
        flow3.guest_win = 65535;
        let (produced3b, dropped3b) = process_tcp_poll_event(mac, key, &mut flow3, libc::POLLIN | libc::POLLHUP, Instant::now(), &mut pkt_buf, &mut out_frames);
        assert!(produced3b && !dropped3b);
        assert_eq!(flow3.state, TcpState::FinSent);
        assert_eq!(&out_frames[0].0[ETH_HLEN + 20 + 20..], reply);
        assert_eq!(out_frames[1].0[ETH_HLEN + 20 + 13] & (TCP_FIN | TCP_ACK), TCP_FIN | TCP_ACK);

        // Case 4: Guest upload arrives BEFORE poll AND reply exceeds one pass
        // (> 16 * TCP_MSS = 23,360 bytes), with another guest upload between passes.
        let (local4, peer4) = make_stream_pair();
        let big_reply: Vec<u8> = (0..(32 * 1024)).map(|i| (i % 251) as u8).collect();
        let mut written = 0usize;
        while written < big_reply.len() {
            let n = unsafe { libc::write(peer4.as_raw_fd(), big_reply[written..].as_ptr().cast(), big_reply.len() - written) };
            assert!(n > 0);
            written += n as usize;
        }
        unsafe {
            libc::shutdown(peer4.as_raw_fd(), libc::SHUT_WR);
            libc::shutdown(local4.as_raw_fd(), libc::SHUT_WR);
        }
        drop(peer4);
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
        };
        let key4 = FlowKey { guest_ip: GUEST_IP, guest_port: 58004, remote_ip: GW_IP, remote_port: 8080 };
        st.tcp.insert(
            key4,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: local4,
                state: TcpState::Established,
                host_seq: 4000,
                host_ack_from_guest: 4000,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                guest_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: Instant::now(),
                last_ack_progress: Instant::now(),
                last_active: Instant::now(),
            },
        );
        // Guest upload segment arrives before poll -> hits EPIPE, marks host_write_closed, keeps flow.
        let early_up = build_tcp_frame(GW_MAC, GUEST_IP, 58004, GW_IP, 8080, 1, 4000, TCP_ACK | TCP_PSH, TCP_RECV_WIN, false, b"early-upload");
        st.handle_tx_frame(&early_up);
        assert!(st.tcp.get(&key4).is_some_and(|f| f.host_write_closed && f.to_host.is_empty()));

        // Pass 1 drains first 16 * TCP_MSS bytes.
        let mut received = Vec::new();
        out_frames.clear();
        {
            let f = st.tcp.get_mut(&key4).unwrap();
            let (p, d) = process_tcp_poll_event(mac, key4, f, libc::POLLIN | libc::POLLHUP, Instant::now(), &mut pkt_buf, &mut out_frames);
            assert!(p && !d);
            assert_eq!(f.state, TcpState::Established);
        }
        for (frame, _) in out_frames.drain(..) {
            received.extend_from_slice(&frame[ETH_HLEN + 20 + 20..]);
        }
        assert_eq!(received.len(), 16 * TCP_MSS);

        // Guest ACKs pass 1 data and sends another upload segment between passes -> must NOT reset.
        let ack_seq = 4000u32.wrapping_add(received.len() as u32);
        let mid_up = build_tcp_frame(GW_MAC, GUEST_IP, 58004, GW_IP, 8080, 13, ack_seq, TCP_ACK | TCP_PSH, TCP_RECV_WIN, false, b"mid-upload");
        st.handle_tx_frame(&mid_up);
        assert!(st.tcp.contains_key(&key4), "subsequent guest upload must be discarded without resetting unread reply");

        // Pass 2 drains remaining bytes + FIN.
        {
            let f = st.tcp.get_mut(&key4).unwrap();
            let (p, d) = process_tcp_poll_event(mac, key4, f, libc::POLLIN | libc::POLLHUP, Instant::now(), &mut pkt_buf, &mut out_frames);
            assert!(p && !d);
            assert_eq!(f.state, TcpState::FinSent);
        }
        let mut saw_fin = false;
        for (frame, _) in out_frames.drain(..) {
            let flags = frame[ETH_HLEN + 20 + 13];
            if flags & TCP_FIN != 0 {
                saw_fin = true;
            } else {
                received.extend_from_slice(&frame[ETH_HLEN + 20 + 20..]);
            }
        }
        assert!(saw_fin);
        assert_eq!(received, big_reply, "full 32 KiB reply must arrive byte-for-byte intact");
    }

    #[test]
    fn udp_flow_key_isolates_gateway_dns_from_direct_ip() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x09];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
        };
        let upstream = [8, 8, 8, 8];
        // Same guest port 57001 sending to GW_IP:53 and directly to upstream:53 must NOT collide.
        let q1 = build_udp_frame(GW_MAC, GUEST_IP, 57001, GW_IP, 53, b"q1");
        let q2 = build_udp_frame(GW_MAC, GUEST_IP, 57001, upstream, 53, b"q2");
        st.handle_udp_with_ip_and_dns(
            GUEST_IP,
            GW_IP,
            &q1[ETH_HLEN + 20..],
            MAX_UDP_FLOWS,
            || IpAddr::V4(Ipv4Addr::from(upstream)),
            |_, _, _| 0,
        );
        st.handle_udp_with_ip_and_dns(
            GUEST_IP,
            upstream,
            &q2[ETH_HLEN + 20..],
            MAX_UDP_FLOWS,
            || IpAddr::V4(Ipv4Addr::from(upstream)),
            |_, _, _| 0,
        );
        assert_eq!(st.udp.len(), 2, "GW_IP:53 and direct upstream:53 must have distinct UDP flow keys");

        // Changing upstream DNS (e.g. Wi-Fi/VPN switch) replaces the existing GW_IP:53 flow.
        let new_upstream = [9, 9, 9, 9];
        st.handle_udp_with_ip_and_dns(
            GUEST_IP,
            GW_IP,
            &q1[ETH_HLEN + 20..],
            MAX_UDP_FLOWS,
            || IpAddr::V4(Ipv4Addr::from(new_upstream)),
            |_, _, _| 0,
        );
        let gw_key = FlowKey { guest_ip: GUEST_IP, guest_port: 57001, remote_ip: GW_IP, remote_port: 53 };
        assert_eq!(st.udp.get(&gw_key).unwrap().expected_peer_ip, IpAddr::V4(Ipv4Addr::from(new_upstream)));

        // ICMP Echo Reply rewrites guest_id; ICMP Dest Unreachable preserves bytes 4..6 (MTU/unused).
        let echo_reply = [0u8, 0, 0, 0, 0x11, 0x22, 0x00, 0x01];
        let rewritten_echo = rewrite_icmp_reply(&echo_reply, 0xabcd).unwrap();
        assert_eq!(&rewritten_echo[4..6], &[0xab, 0xcd]);
        let dest_unreach = [3u8, 4, 0, 0, 0x00, 0x00, 0x05, 0xdc];
        let rewritten_err = rewrite_icmp_reply(&dest_unreach, 0xabcd).unwrap();
        assert_eq!(&rewritten_err[4..6], &[0x00, 0x00], "ICMP error must not overwrite bytes 4..6");

        // Host DNS parser honors loopback only when allowed (#1527 / #760), skips
        // link-local IPv6 (fe80::1%en0), and uses global IPv6 without leaking to 1.1.1.1.
        assert_eq!(read_host_dns_from("nameserver 127.0.0.1\n", true), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(read_host_dns_from("nameserver 127.0.0.1\n", false), IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(read_host_dns_from("nameserver ::1\n", false), IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(
            read_host_dns_from("nameserver fe80::1%en0\nnameserver 2001:4860:4860::8888\n", true),
            IpAddr::V6("2001:4860:4860::8888".parse().unwrap())
        );
        assert_eq!(read_host_dns_from("nameserver fe80::1%en0\n", true), IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(read_host_dns_from("# empty\n", true), IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));

        // Port-53 relay loop guard (#760) suppresses loopback DNS dynamically.
        assert!(st.allow_loopback_dns());
        enter_skip_loopback_dns();
        assert!(!st.allow_loopback_dns());
        leave_skip_loopback_dns();
        assert!(st.allow_loopback_dns());
    }

    #[test]
    fn gateway_rewrite_refuses_container_domain_router_ports() {
        let is_router: fn(u16) -> bool = |p| matches!(p, 80 | 443 | 8080);
        // Domain-router ports on GW_IP are refused even when host_loopback is enabled.
        for port in [80u16, 443, 8080] {
            assert_eq!(
                resolve_nat_dst_ip(GW_IP, port, true, Some(is_router), || IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                None,
                "GW_IP:{port} must not reach the domain router"
            );
        }
        // Non-router loopback ports and DNS port 53 remain allowed when host_loopback is on.
        assert_eq!(
            resolve_nat_dst_ip(GW_IP, 5432, true, Some(is_router), || IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert_eq!(
            resolve_nat_dst_ip(GW_IP, 53, true, Some(is_router), || IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        );
        // External IPs on port 80/443 are unaffected by the local router-port guard.
        assert_eq!(
            resolve_nat_dst_ip([93, 184, 216, 34], 443, true, Some(is_router), || IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        );

        // End-to-end TCP SYN to GW_IP on a router port receives RST and creates no flow.
        let mut st = NetState {
            guest_mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x10],
            host_loopback: true,
            router_port: Some(is_router),
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1000,
        };
        let syn = build_tcp_frame(GW_MAC, GUEST_IP, 51234, GW_IP, 80, 1, 0, TCP_SYN, 65535, false, &[]);
        st.handle_tx_frame(&syn);
        assert!(st.tcp.is_empty(), "router port TCP SYN must not open a NAT flow");
        let rst = st.rx_frames.pop_front().expect("RST reply expected for refused router port");
        assert_ne!(rst[ETH_HLEN + 20 + 13] & TCP_RST, 0, "expected TCP RST flag");
    }
}
