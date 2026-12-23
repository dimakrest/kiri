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
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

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
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_RETX_INTERVAL: Duration = Duration::from_millis(250);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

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

fn read_host_dns() -> Ipv4Addr {
    if let Ok(s) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in s.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver")
                && let Ok(ip) = rest.trim().parse::<Ipv4Addr>()
                && !ip.is_loopback()
                && !ip.is_unspecified()
            {
                return ip;
            }
        }
    }
    Ipv4Addr::new(1, 1, 1, 1)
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

fn make_nonblock_sock(domain: libc::c_int, ty: libc::c_int, proto: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: standard POSIX socket creation.
    let fd = unsafe { libc::socket(domain, ty, proto) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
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

fn make_wake_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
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

struct TcpFlow {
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
    /// Unacknowledged bytes sent to guest (starts at `host_ack_from_guest`).
    unacked: VecDeque<u8>,
    guest_fin: bool,
    host_fin_seq: Option<u32>,
    host_fin_acked: bool,
    /// Most recent receive window advertised to the guest.
    last_rx_win: u16,
    last_tx: Instant,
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
    expected_peer_ip: [u8; 4],
    expected_peer_port: u16,
    last_active: Instant,
}

fn udp_reply_matches_peer(from: &libc::sockaddr_in, from_len: libc::socklen_t, expected_ip: [u8; 4], expected_port: u16) -> bool {
    (from_len as usize) >= std::mem::size_of::<libc::sockaddr_in>()
        && from.sin_family == libc::AF_INET as libc::sa_family_t
        && from.sin_addr.s_addr.to_ne_bytes() == expected_ip
        && u16::from_be(from.sin_port) == expected_port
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
    rx_frames: VecDeque<Vec<u8>>,
    tcp: HashMap<FlowKey, TcpFlow>,
    udp: HashMap<FlowKey, UdpFlow>,
    icmp: Vec<IcmpFlow>,
    isn_counter: u32,
}

/// Resolves the host socket destination IP for a guest UDP/TCP packet, or
/// returns `None` when the destination is refused (#1527):
/// - Port 0 is never forwarded.
/// - Gateway port 53 (UDP/TCP DNS) always forwards to the host's non-loopback
///   upstream DNS server.
/// - Other gateway ports rewrite to `127.0.0.1` only when `host_loopback` is
///   enabled (`KIRI_HOST_LOOPBACK`).
/// - Direct loopback (`127.0.0.0/8`) and unspecified (`0.0.0.0`) destinations
///   on the VM interface are always refused so raw frames cannot bypass
///   `KIRI_HOST_LOOPBACK=off`.
fn resolve_nat_dst(dst_ip: [u8; 4], dst_port: u16, host_loopback: bool, dns: impl FnOnce() -> [u8; 4]) -> Option<[u8; 4]> {
    if dst_port == 0 {
        return None;
    }
    if dst_ip == GW_IP {
        if dst_port == 53 {
            return Some(dns());
        }
        return host_loopback.then_some([127, 0, 0, 1]);
    }
    let addr = Ipv4Addr::from(dst_ip);
    if addr.is_loopback() || addr.is_unspecified() {
        return None;
    }
    Some(dst_ip)
}

impl NetState {
    fn push_rx(&mut self, frame: Vec<u8>) {
        if self.rx_frames.len() < 1024 {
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
        self.push_rx(reply);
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
        self.push_rx(frame);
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
        self.handle_udp_with(src_ip, dst_ip, udp, max_flows, |fd, sa| unsafe {
            libc::connect(
                fd,
                (sa as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        });
    }

    fn handle_udp_with(
        &mut self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        udp: &[u8],
        max_flows: usize,
        connect_fn: impl FnOnce(RawFd, &libc::sockaddr_in) -> libc::c_int,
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

        let Some(real_dst_ip) = resolve_nat_dst(dst_ip, dst_port, self.host_loopback, || read_host_dns().octets()) else {
            return;
        };

        let sa = libc::sockaddr_in {
            sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: dst_port.to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(real_dst_ip) },
            sin_zero: [0; 8],
        };

        let key = FlowKey { guest_ip: src_ip, guest_port: src_port, remote_ip: real_dst_ip, remote_port: dst_port };
        let now = Instant::now();
        let fd = if let Some(flow) = self.udp.get_mut(&key) {
            flow.last_active = now;
            flow.fd.as_raw_fd()
        } else {
            if max_flows == 0 {
                return;
            }
            // Open and connect the new socket before evicting an existing flow so
            // an unreachable peer or offline host never closes a live flow for
            // nothing. On EMFILE/ENFILE, free an idle/soonest-expiring slot once.
            let sock = match make_nonblock_sock(libc::AF_INET, libc::SOCK_DGRAM, 0) {
                Ok(s) => s,
                Err(e) if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                    if !self.free_one_udp_fd(now) {
                        return;
                    }
                    let Ok(s) = make_nonblock_sock(libc::AF_INET, libc::SOCK_DGRAM, 0) else { return };
                    s
                }
                Err(_) => return,
            };
            // Connect the UDP socket to its single real peer so the kernel filters
            // out datagrams from unrelated senders before they reach recvfrom.
            let rc = connect_fn(sock.as_raw_fd(), &sa);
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
                self.push_rx(build_tcp_frame(
                    self.guest_mac, dst_ip, dst_port, src_ip, src_port, ack, 0, TCP_RST, 0, false, &[],
                ));
            }
            return;
        };
        flow.last_active = Instant::now();

        if flags & TCP_ACK != 0 {
            flow.guest_win = (win as usize) << flow.guest_wscale;
            let acked = ack.wrapping_sub(flow.host_ack_from_guest) as i32;
            if acked > 0 {
                let mut rem = acked as usize;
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
        if !payload.is_empty() {
            if seq == flow.guest_rcv_nxt {
                let room = MAX_TCP_TO_HOST.saturating_sub(flow.to_host.len());
                let take = payload.len().min(room);
                if take > 0 {
                    flow.to_host.extend(&payload[..take]);
                    flow.guest_rcv_nxt = flow.guest_rcv_nxt.wrapping_add(take as u32);
                    let _ = drain_tcp_to_host(flow);
                }
                accepted_all = take == payload.len();
                need_ack = true;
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
            self.push_rx(f);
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

        let Some(target_ip) = resolve_nat_dst(dst_ip, dst_port, self.host_loopback, || read_host_dns().octets()) else {
            self.push_rx(build_tcp_frame(
                self.guest_mac, dst_ip, dst_port, src_ip, src_port, 0, seq.wrapping_add(1), TCP_RST | TCP_ACK, 0, false, &[],
            ));
            return;
        };

        if !self.tcp.contains_key(&key) && self.tcp.len() >= max_flows {
            self.push_rx(build_tcp_frame(
                self.guest_mac, dst_ip, dst_port, src_ip, src_port, 0, seq.wrapping_add(1), TCP_RST | TCP_ACK, 0, false, &[],
            ));
            return;
        }

        let sock = match make_nonblock_sock(libc::AF_INET, libc::SOCK_STREAM, 0) {
            Ok(s) => s,
            Err(_) => {
                self.push_rx(build_tcp_frame(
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
        }
        let sa = libc::sockaddr_in {
            sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: dst_port.to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(target_ip) },
            sin_zero: [0; 8],
        };
        let rc = unsafe {
            libc::connect(
                sock.as_raw_fd(),
                (&sa as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        let connected_now = rc == 0;
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINPROGRESS) {
                self.push_rx(build_tcp_frame(
                    self.guest_mac, dst_ip, dst_port, src_ip, src_port, 0, seq.wrapping_add(1), TCP_RST | TCP_ACK, 0, false, &[],
                ));
                return;
            }
        }

        let isn = self.next_isn();
        let now = Instant::now();
        // We do not advertise WScale in SYN+ACK, so the guest's raw window applies directly.
        let _ = wscale;
        let mut flow = TcpFlow {
            fd: sock,
            state: if connected_now { TcpState::Established } else { TcpState::Connecting },
            host_seq: if connected_now { isn.wrapping_add(1) } else { isn },
            host_ack_from_guest: if connected_now { isn.wrapping_add(1) } else { isn },
            guest_rcv_nxt: seq.wrapping_add(1),
            guest_win: (win as usize).max(TCP_MSS),
            guest_wscale: 0,
            to_host: VecDeque::new(),
            unacked: VecDeque::new(),
            guest_fin: false,
            host_fin_seq: None,
            host_fin_acked: false,
            last_rx_win: TCP_RECV_WIN,
            last_tx: now,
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
            self.push_rx(f);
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
    let mut retx_frames = Vec::new();
    for (&k, f) in &mut g.tcp {
        if !f.unacked.is_empty() && now.duration_since(f.last_tx) >= TCP_RETX_INTERVAL {
            let mut chunk = Vec::with_capacity(TCP_MSS.min(f.unacked.len()));
            for &b in f.unacked.iter().take(TCP_MSS) {
                chunk.push(b);
            }
            let rx_win = tcp_recv_win(f);
            f.last_rx_win = rx_win;
            retx_frames.push(build_tcp_frame(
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
        }
    }
    for frame in retx_frames {
        g.push_rx(frame);
    }
}

pub struct NetHost {
    state: Arc<Mutex<NetState>>,
    wake_w: OwnedFd,
    stop: Arc<AtomicBool>,
}

impl NetHost {
    pub fn new(guest_mac: [u8; 6], host_loopback: bool) -> io::Result<(Arc<Self>, OwnedFd)> {
        let (wake_r, wake_w) = make_wake_pipe()?;
        let host = Arc::new(Self {
            state: Arc::new(Mutex::new(NetState {
                guest_mac,
                host_loopback,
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
    pub fn start(mac: &str, host_loopback: bool) -> io::Result<(SocketNat, OwnedFd)> {
        let mac = parse_mac(mac)?;
        let (link, vm_end) = SocketLink::pair()?;
        let (host, wake_r) = NetHost::new(mac, host_loopback)?;
        let worker = spawn_net_worker(Arc::clone(&host), wake_r, link)?;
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
    Tcp(FlowKey),
    Udp(FlowKey),
    Icmp(usize),
}

pub fn spawn_net_worker(host: Arc<NetHost>, wake_r: OwnedFd, mut link: impl GuestLink) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().name("kiri-net-io".into()).spawn(move || {
        let mut pollfds: Vec<libc::pollfd> = Vec::new();
        let mut tags: Vec<PollTag> = Vec::new();
        let mut pkt_buf = vec![0u8; 65536];

        while !host.stop.load(Ordering::Acquire) {
            pollfds.clear();
            tags.clear();
            pollfds.push(libc::pollfd { fd: wake_r.as_raw_fd(), events: libc::POLLIN, revents: 0 });

            let mut need_deliver = false;
            {
                let mut g = host.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();

                // Retransmit unacked TCP bytes if guest missed an RX packet.
                retransmit_tcp_frames(&mut g, now);

                // Expire idle UDP / ICMP / closed TCP flows.
                g.reap_udp_flows(now);
                g.icmp.retain(|f| now.duration_since(f.last_active) < Duration::from_secs(15));
                g.tcp.retain(|_, f| f.state != TcpState::Closed && now.duration_since(f.last_active) < TCP_IDLE_TIMEOUT);

                if !g.rx_frames.is_empty() {
                    need_deliver = true;
                }

                for (&k, f) in &g.tcp {
                    let mut ev = 0i16;
                    match f.state {
                        TcpState::Connecting => ev |= libc::POLLOUT,
                        TcpState::Established => {
                            let max_send = f.guest_win.min(TCP_MAX_INFLIGHT);
                            if f.unacked.len() < max_send && g.rx_frames.len() < 512 {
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
                        tags.push(PollTag::Tcp(k));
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
            }

            if need_deliver {
                link.deliver(&host);
            }
            // The link's own descriptor goes last, after the flows' (whose
            // slots `tags` numbers from 1).
            let link_slot = link.poll_fd().map(|(fd, events)| {
                pollfds.push(libc::pollfd { fd, events, revents: 0 });
                pollfds.len() - 1
            });

            let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, 50) };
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
                let mut new_frames: Vec<Vec<u8>> = Vec::new();
                let mut drop_tcp: Vec<FlowKey> = Vec::new();
                let mut done_icmp: Vec<usize> = Vec::new();

                for (i, tag) in tags.iter().enumerate() {
                    let rev = pollfds[i + 1].revents;
                    if rev == 0 {
                        continue;
                    }
                    match *tag {
                        PollTag::Tcp(k) => {
                            let Some(f) = g.tcp.get_mut(&k) else { continue };
                            let fd: RawFd = f.fd.as_raw_fd();
                            f.last_active = now;

                            if f.state == TcpState::Connecting {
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
                                    f.host_ack_from_guest = f.host_seq;
                                    f.state = TcpState::Established;
                                    f.last_tx = now;
                                    new_frames.push(build_tcp_frame(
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
                                    ));
                                    produced = true;
                                } else {
                                    new_frames.push(build_tcp_frame(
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
                                    drop_tcp.push(k);
                                    produced = true;
                                }
                                continue;
                            }

                            if rev & libc::POLLOUT != 0 && !f.to_host.is_empty() {
                                let (reset, win_ack) = drain_tcp_and_maybe_ack(guest_mac, k, f);
                                if reset {
                                    new_frames.push(build_tcp_frame(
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
                                    drop_tcp.push(k);
                                    produced = true;
                                    continue;
                                }
                                if let Some(ack) = win_ack {
                                    new_frames.push(ack);
                                    produced = true;
                                }
                            }

                            if f.state == TcpState::Established && rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                                for _ in 0..16 {
                                    let max_send = f.guest_win.min(TCP_MAX_INFLIGHT);
                                    let room = max_send.saturating_sub(f.unacked.len()).min(TCP_MSS);
                                    if room == 0 {
                                        break;
                                    }
                                    let n = unsafe { libc::read(fd, pkt_buf.as_mut_ptr().cast(), room) };
                                    if n > 0 {
                                        let n = n as usize;
                                        let seq = f.host_seq;
                                        f.host_seq = seq.wrapping_add(n as u32);
                                        f.unacked.extend(&pkt_buf[..n]);
                                        f.last_tx = now;
                                        let rx_win = tcp_recv_win(f);
                                        f.last_rx_win = rx_win;
                                        new_frames.push(build_tcp_frame(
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
                                        new_frames.push(build_tcp_frame(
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
                                        ));
                                        produced = true;
                                        break;
                                    } else {
                                        let err = io::Error::last_os_error();
                                        if err.kind() != io::ErrorKind::WouldBlock && err.kind() != io::ErrorKind::Interrupted {
                                            new_frames.push(build_tcp_frame(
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
                                            drop_tcp.push(k);
                                            produced = true;
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                        PollTag::Udp(k) => {
                            let Some(f) = g.udp.get_mut(&k) else { continue };
                            f.last_active = now;
                            loop {
                                let mut from: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                                let mut from_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
                                // Read up to MAX_UDP_PAYLOAD + 1 so datagrams larger than a single
                                // Ethernet MTU are detected and dropped rather than silently truncated.
                                let n = unsafe {
                                    libc::recvfrom(
                                        f.fd.as_raw_fd(),
                                        pkt_buf.as_mut_ptr().cast(),
                                        MAX_UDP_PAYLOAD + 1,
                                        0,
                                        (&mut from as *mut libc::sockaddr_in).cast(),
                                        &mut from_len,
                                    )
                                };
                                if n > 0 {
                                    let len = n as usize;
                                    if len <= MAX_UDP_PAYLOAD && udp_reply_matches_peer(&from, from_len, f.expected_peer_ip, f.expected_peer_port) {
                                        new_frames.push(build_udp_frame(
                                            guest_mac,
                                            f.reply_src_ip,
                                            f.reply_src_port,
                                            k.guest_ip,
                                            k.guest_port,
                                            &pkt_buf[..len],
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
                                if icmp_slice.len() >= 8 {
                                    let mut reply = icmp_slice.to_vec();
                                    reply[4..6].copy_from_slice(&f.guest_id.to_be_bytes());
                                    reply[2] = 0;
                                    reply[3] = 0;
                                    let csum = ip_checksum(&reply);
                                    reply[2..4].copy_from_slice(&csum.to_be_bytes());
                                    new_frames.push(build_eth_ipv4(
                                        guest_mac,
                                        f.remote_ip,
                                        f.guest_ip,
                                        IPPROTO_ICMP,
                                        &reply,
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
                for frame in new_frames {
                    g.push_rx(frame);
                }
            }

            if produced {
                link.deliver(&host);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let (nat, vm) = SocketNat::start("aa:bb:cc:dd:ee:ff", true).unwrap();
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
        drop(nat);
    }

    #[test]
    fn parses_mac_and_answers_arp_and_dhcp() {
        let mac = parse_mac("aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert!(parse_mac("bad").is_err());

        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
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

        let make_sa = |ip: [u8; 4], port: u16| libc::sockaddr_in {
            sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(ip) },
            sin_zero: [0; 8],
        };
        let sa_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        assert!(udp_reply_matches_peer(&make_sa([127, 0, 0, 1], 5353), sa_len, [127, 0, 0, 1], 5353));
        assert!(!udp_reply_matches_peer(&make_sa([127, 0, 0, 2], 5353), sa_len, [127, 0, 0, 1], 5353));
        assert!(!udp_reply_matches_peer(&make_sa([127, 0, 0, 1], 5354), sa_len, [127, 0, 0, 1], 5353));
        assert!(!udp_reply_matches_peer(&make_sa([127, 0, 0, 1], 5353), 4, [127, 0, 0, 1], 5353));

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

        let (nat, vm) = SocketNat::start("aa:bb:cc:dd:ee:01", true).unwrap();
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
                fd: w_fd,
                state: TcpState::Established,
                host_seq: 100,
                host_ack_from_guest: 100,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                guest_wscale: 0,
                to_host: VecDeque::from(vec![b'a'; MAX_TCP_TO_HOST - 10]),
                unacked: VecDeque::new(),
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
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
                fd: w_fd,
                state: TcpState::FinSent,
                host_seq: 201,
                host_ack_from_guest: 200,
                guest_rcv_nxt: 50,
                guest_win: 65535,
                guest_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                guest_fin: false,
                host_fin_seq: Some(200),
                host_fin_acked: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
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
                fd: w_fd,
                state: TcpState::Established,
                host_seq: 110,
                host_ack_from_guest: 100,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                guest_wscale: 0,
                to_host: VecDeque::from(vec![b'b'; MAX_TCP_TO_HOST]),
                unacked: VecDeque::from(b"0123456789".to_vec()),
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: old,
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
        let (nat, vm) = SocketNat::start("aa:bb:cc:dd:ee:06", false).unwrap();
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
                    expected_peer_ip: remote_ip,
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
}
