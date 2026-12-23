//! Published ports, host side: a listener per `-p` binding on the Mac. Each
//! client connection is passed on over the VM's NAT network to a port the
//! guest kernel forwards (DNAT) to the container, so the guest copies
//! nothing; vsock is several times slower in Virtualization.framework. Where
//! that network is unreachable (a VPN that takes over its routes, an older
//! agent), the connection gets its own vsock stream into the VM instead,
//! whose agent connects to the container and relays. No root either way.
//!
//! On a Linux host the daemon shares the kernel with the containers: the
//! kernel forwards (DNAT) every published port reached on a non-loopback
//! address, and the daemon relays the host's own loopback connections
//! itself, with splice(2), as Docker's userland proxy does. A relay ends
//! the client's TCP connection on `lo` and opens a second one to the
//! container, so the work of one stream is split across two flows and
//! CPUs; through the bridge alone, one CPU carried it all and the port
//! ran at about half of Docker's speed on 127.0.0.1.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::vmlink::VmLink;

/// The guest agent's vsock port for forwarded connections.
const RELAY_PORT: u32 = 1025;
/// …and for forwarded UDP, one stream per client address.
const UDP_RELAY_PORT: u32 = 1029;
/// Forwarded connections whose replies come back framed, so their end is
/// a frame and not the stream's half-close, which Virtualization.framework
/// sometimes drops; agents before it have only `RELAY_PORT`.
const RELAY_FRAMED_PORT: u32 = 1030;
static NO_FRAMED_RELAY: AtomicBool = AtomicBool::new(false);
static FRAMED_RELAY_SEEN: AtomicBool = AtomicBool::new(false);
/// The VM also refuses a dial when a burst fills its queue: the waits before
/// trying again. Nothing has been sent by then, so nothing is sent twice.
const REFUSED_WAITS: [Duration; 5] = [Duration::from_millis(5), Duration::from_millis(10), Duration::from_millis(20), Duration::from_millis(40), Duration::from_millis(80)];
/// A UDP client quiet this long has its session closed, as conntrack does.
const UDP_IDLE: Duration = Duration::from_secs(60);
/// Port-53 DNS queries churn many short-lived client ports, so reap faster
/// to avoid filling the 1024-session cap (#760).
const UDP_DNS_IDLE: Duration = Duration::from_secs(10);
/// A TCP peer that takes none of the relay's bytes for this long is given up
/// on. Quiet is not stuck: nothing limits how long a connection may idle,
/// as with docker-proxy (#388).
const TCP_STALL: Duration = Duration::from_secs(300);
/// Keepalive finds a peer that went away without a word (a laptop that
/// slept, a pulled cable), so its session is freed. Go's defaults, which
/// docker-proxy runs with.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(15);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const KEEPALIVE_PROBES: libc::c_int = 9;
/// Each takes two threads, and a Mac may allow a process no more than 2048
/// (`kern.num_taskthreads`): the rest are left for the engine's API.
const MAX_TCP_SESSIONS: usize = if cfg!(target_os = "macos") { 896 } else { 1024 };
static TCP_SESSIONS: AtomicUsize = AtomicUsize::new(0);
/// Connections from other machines (a port published on 0.0.0.0 is open
/// to the LAN): each may hold this many at once, and all of them together
/// half of `MAX_TCP_SESSIONS`, so a LAN host keeping idle connections open
/// can neither use up the Mac's own (loopback is not limited by these) nor
/// every other machine's.
const MAX_PEER_SESSIONS: usize = 64;
const MAX_REMOTE_SESSIONS: usize = MAX_TCP_SESSIONS / 2;
static REMOTE_SESSIONS: Mutex<BTreeMap<IpAddr, usize>> = Mutex::new(BTreeMap::new());
/// Guest ports the VM's kernel forwards published TCP ports on, one per
/// binding: above Linux's ephemeral range (32768-60999), so never a port
/// the guest picks for a connection of its own.
const NAT_PORTS: std::ops::RangeInclusive<u16> = 61000..=65535;
static NAT_IN_USE: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());
/// A connect over the NAT network answers in well under a millisecond, or
/// not at all when something else has its route. A SYN the network dropped
/// would be sent again only after 1 s: the connection goes over vsock
/// instead, where the agent connects within the guest.
const NAT_CONNECT: Duration = Duration::from_millis(300);
/// After a connect found no route (a VPN, or macOS's Local Network
/// permission not given), or two in a row had no answer, connections go
/// over vsock this long before the NAT network is tried again.
const NAT_RETRY: Duration = Duration::from_secs(30);

struct NatFallbackState {
    down_until: Mutex<Option<Instant>>,
    timeouts: AtomicUsize,
    /// True while the NAT network is currently unreachable (cleared on recovery).
    down: AtomicBool,
    /// Set once this run has warned that the NAT network is unreachable.
    warned: AtomicBool,
}

impl NatFallbackState {
    const fn new() -> Self {
        Self {
            down_until: Mutex::new(None),
            timeouts: AtomicUsize::new(0),
            down: AtomicBool::new(false),
            warned: AtomicBool::new(false),
        }
    }

    fn usable_at(&self, now: Instant) -> bool {
        let mut down = self.down_until.lock().unwrap_or_else(|e| e.into_inner());
        match *down {
            Some(t) if now < t => false,
            Some(_) => {
                *down = None;
                true
            }
            None => true,
        }
    }
}

static NAT_STATE: NatFallbackState = NatFallbackState::new();
/// IPv4 subnets of `--internal` networks, synced from `Engine` as
/// defence-in-depth so `ports` never binds, NAT-publishes, or vsock-relays an
/// `--internal` network endpoint.
static INTERNAL_SUBNETS: Mutex<Vec<([u8; 4], u8)>> = Mutex::new(Vec::new());

pub fn set_internal_subnets(subnets: Vec<([u8; 4], u8)>) {
    *INTERNAL_SUBNETS.lock().unwrap_or_else(|e| e.into_inner()) = subnets;
}

fn current_internal_subnets() -> Vec<([u8; 4], u8)> {
    INTERNAL_SUBNETS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn is_internal_ip_in(ip: [u8; 4], subnets: &[([u8; 4], u8)]) -> bool {
    ip != [0; 4] && subnets.iter().any(|&(net, prefix)| cidr_contains(net, prefix, ip))
}

fn check_open_endpoint(ip: [u8; 4], target_internal: bool, internal_subnets: &[([u8; 4], u8)]) -> io::Result<()> {
    if target_internal || is_internal_ip_in(ip, internal_subnets) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot forward host port to an --internal network",
        ));
    }
    Ok(())
}
/// Running VM's shared NAT state on macOS (`0` = not booted / read config,
/// `1` = booted without `VZNATNetworkDeviceAttachment`, `2` = booted with it).
static SHARED_NAT_STATE: AtomicU8 = AtomicU8::new(0);

pub fn set_shared_nat_active(active: Option<bool>) {
    let val = match active {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    };
    SHARED_NAT_STATE.store(val, Ordering::Relaxed);
}

pub fn shared_nat_active() -> bool {
    match SHARED_NAT_STATE.load(Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => super::engine::shared_nat(),
    }
}

/// Running VM's userspace NAT state on macOS, encoded as `SHARED_NAT_STATE`.
/// With it the VM has `eth0` but no InternetSharing: no `vmnet` bridge the Mac
/// can dial the guest on, so published ports stay relayed over vsock (#1467).
static USERSPACE_NAT_STATE: AtomicU8 = AtomicU8::new(0);

pub fn set_userspace_nat_active(active: Option<bool>) {
    let val = match active {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    };
    USERSPACE_NAT_STATE.store(val, Ordering::Relaxed);
}

pub fn userspace_nat_active() -> bool {
    match USERSPACE_NAT_STATE.load(Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => super::engine::userspace_nat(),
    }
}

/// Whether the VM has a network card of its own (`eth0`), behind shared NAT
/// or Kiri's userspace NAT, rather than host egress over vsock.
pub fn vm_has_uplink() -> bool {
    shared_nat_active() || userspace_nat_active()
}

static HOST_PORT_53_BINDS: AtomicUsize = AtomicUsize::new(0);

struct HostPort53Guard;

impl HostPort53Guard {
    fn acquire() -> Self {
        HOST_PORT_53_BINDS.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for HostPort53Guard {
    fn drop(&mut self) {
        HOST_PORT_53_BINDS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// True while at least one container publishes host port 53 on loopback or
/// wildcard, so `dns::mac_resolvers` skips `127.0.0.1:53` / `[::1]:53` (#760).
pub fn host_port_53_published() -> bool {
    HOST_PORT_53_BINDS.load(Ordering::Relaxed) > 0
}

fn binds_host_dns_port(bound: &[(Binding, String, u16)]) -> bool {
    bound.iter().any(|(_, ip, port)| {
        *port == 53
            && (ip.is_empty()
                || ip == "0.0.0.0"
                || ip == "::"
                || ip.parse::<IpAddr>().is_ok_and(|a| a.is_loopback()))
    })
}
/// New connections over the NAT network: a burst of `NAT_BURST`, then
/// `NAT_RATE` a second; the rest go over vsock, which takes thousands a
/// second (bulk transfers are what the NAT network is for). Each connection
/// there is a flow in the Mac's packet filter, whose state table (10,000
/// entries, shared by the whole Mac) keeps it for up to 90 s after it
/// closes. Once that is full the Mac drops every new SYN on the network
/// until entries expire: ab against a host-network nginx in the guest
/// stopped after 9,706 connections. And the guest masquerades each one to
/// a random port of the bridge address, which, past a few hundred a second,
/// lands on ports the container still holds in TIME_WAIT with timestamps
/// from another connection: the SYN is dropped (PAWS) and retried after 1 s.
const NAT_BURST: f64 = 512.0;
const NAT_RATE: f64 = 32.0;
static NAT_BUDGET: Mutex<Option<(f64, Instant)>> = Mutex::new(None);
/// Per read and write in the relays: a buffer that starts small, so an
/// idle or chatty connection holds little, and doubles each time a read
/// fills it, so a bulk transfer makes fewer, larger system calls (1 MiB
/// costs a quarter less CPU per byte than 256 KiB from the VM to the Mac).
const COPY_BUF: usize = 64 * 1024;
const COPY_BUF_MAX: usize = 1024 * 1024;

/// A guest port in `NAT_PORTS`, free again when dropped.
struct NatPort(u16);

impl Drop for NatPort {
    fn drop(&mut self) {
        NAT_IN_USE.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
    }
}

fn nat_port() -> Option<NatPort> {
    let mut used = NAT_IN_USE.lock().unwrap_or_else(|e| e.into_inner());
    // The lowest free one: a port is reused only once its rule is gone.
    let port = NAT_PORTS.clone().find(|p| !used.contains(p))?;
    used.insert(port);
    Some(NatPort(port))
}

/// Takes one new connection's place from the NAT network's budget, if one is left.
fn nat_budget() -> bool {
    let mut budget = NAT_BUDGET.lock().unwrap_or_else(|e| e.into_inner());
    let (left, ok) = take_budget(*budget, Instant::now());
    *budget = Some(left);
    ok
}

/// A token bucket: `NAT_BURST` full, `NAT_RATE` a second back.
fn take_budget(state: Option<(f64, Instant)>, now: Instant) -> ((f64, Instant), bool) {
    let (tokens, at) = state.unwrap_or((NAT_BURST, now));
    let tokens = (tokens + now.saturating_duration_since(at).as_secs_f64() * NAT_RATE).min(NAT_BURST);
    if tokens >= 1.0 { ((tokens - 1.0, now), true) } else { ((tokens, now), false) }
}

/// One relayed connection; `peer` is set for one from another machine.
struct TcpPermit {
    peer: Option<IpAddr>,
}

impl Drop for TcpPermit {
    fn drop(&mut self) {
        TCP_SESSIONS.fetch_sub(1, Ordering::AcqRel);
        if let Some(peer) = self.peer {
            let mut peers = REMOTE_SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = peers.get_mut(&peer) {
                *n -= 1;
                if *n == 0 {
                    peers.remove(&peer);
                }
            }
        }
    }
}

fn tcp_permit(peer: IpAddr) -> Option<TcpPermit> {
    let peer = peer.to_canonical();
    let mut remote = (!peer.is_loopback()).then(|| REMOTE_SESSIONS.lock().unwrap_or_else(|e| e.into_inner()));
    let over = remote.as_ref().and_then(|peers| {
        let from_peer = peers.get(&peer).copied().unwrap_or(0);
        if from_peer >= MAX_PEER_SESSIONS {
            return Some((MAX_PEER_SESSIONS, "from one machine", from_peer));
        }
        let from_remote = peers.values().sum::<usize>();
        (from_remote >= MAX_REMOTE_SESSIONS).then_some((MAX_REMOTE_SESSIONS, "from other machines", from_remote))
    });
    if let Some((max, from, open)) = over {
        drop(remote);
        return refused(peer, max, from, open);
    }
    let mut current = TCP_SESSIONS.load(Ordering::Relaxed);
    loop {
        if current >= MAX_TCP_SESSIONS {
            drop(remote);
            return refused(peer, MAX_TCP_SESSIONS, "in all", current);
        }
        match TCP_SESSIONS.compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => current = actual,
        }
    }
    if let Some(peers) = &mut remote {
        *peers.entry(peer).or_default() += 1;
    }
    Some(TcpPermit { peer: remote.map(|_| peer) })
}

/// A warning that could repeat on every connection is written at most
/// this often, with the count of those not written since.
const WARN_EVERY: Duration = Duration::from_secs(10);

struct Throttled(Mutex<(Option<Instant>, usize)>);

impl Throttled {
    const fn new() -> Self {
        Self(Mutex::new((None, 0)))
    }

    /// `Some(skipped)` when this one is written, `None` when it is counted.
    fn due(&self, now: Instant) -> Option<usize> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let (last, skipped) = &mut *state;
        if last.is_some_and(|t| now.saturating_duration_since(t) < WARN_EVERY) {
            *skipped += 1;
            return None;
        }
        *last = Some(now);
        Some(std::mem::take(skipped))
    }
}

static NO_PERMIT: Throttled = Throttled::new();
static RELAY_FAILED: Throttled = Throttled::new();
static NO_THREAD: Throttled = Throttled::new();

/// Runs one connection on its own thread. Out of threads, `f` is dropped,
/// which closes that connection and frees its permit; this says why.
fn spawn_relay(name: &str, f: impl FnOnce() + Send + 'static) {
    if let Err(e) = std::thread::Builder::new().name(name.into()).spawn(f)
        && let Some(skipped) = NO_THREAD.due(Instant::now())
    {
        crate::diag::warn!("a connection was closed: no thread could be started for it", relay = name, error = e, also_closed = skipped);
    }
}

/// A connection turned away at a session limit is closed at once; this
/// says why, since the client sees only a reset. `open` is the count the
/// limit `max` applies to. Called with no lock held.
fn refused(peer: IpAddr, max: usize, from: &'static str, open: usize) -> Option<TcpPermit> {
    if let Some(skipped) = NO_PERMIT.due(Instant::now()) {
        crate::diag::warn!("a connection was closed: too many relayed connections are open", limit = format!("{max} {from}"), open = open, peer = peer, also_closed = skipped);
    }
    None
}

/// Errors that say nothing about Kiri: nothing listens on the container's
/// port (a Linux host dials it itself; on a Mac a refused vsock dial is the
/// VM's relay, see `vm_relay_refused`), the endpoint is not open to the
/// Mac, or the container's end went away.
fn expected_relay_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
    )
}

/// A refused vsock dial means the VM's relay is not listening, not the
/// container's port (the relay reports that by closing the stream): Kiri's
/// own failure, so it must not read as `ConnectionRefused`.
fn vm_relay_refused(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::ConnectionRefused {
        io::Error::other(format!("the VM's port relay is not listening: {e}"))
    } else {
        e
    }
}

fn relay_failed(port: u16, e: &io::Error) {
    if expected_relay_error(e) {
        crate::diag::debug!("published port connection ended", port = port, error = e);
    } else if let Some(skipped) = RELAY_FAILED.due(Instant::now()) {
        crate::diag::warn!("a published port's connection failed", port = port, error = e, also_failed = skipped);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub container_port: u16,
    /// `tcp` or `udp`.
    pub proto: String,
    /// Empty means all interfaces, as Docker does.
    pub host_ip: String,
    /// 0 asks for any free port; the chosen one is reported once bound.
    pub host_port: u16,
}

/// One active published port binding reported to `kiri-win` (`/kiri/win-ports`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PublishedPort {
    pub proto: String,
    pub host_ip: String,
    pub host_port: u16,
}

static WINDOWS_HOST_IPS: Mutex<Option<KnownHostIps>> = Mutex::new(None);
static IPCONFIG_PROBE_LOCK: Mutex<()> = Mutex::new(());

/// How long a live `kiri-win` push (`POST /kiri/win-ports`, sent every 3 s and
/// before container operations) or a recent `ipconfig.exe` probe stays fresh
/// for internal `wsl_ipv4` mirrored-mode checks on `-p 8080:80` (`0.0.0.0`).
const LIVE_HOST_IPS_TTL: Duration = Duration::from_secs(10);

/// Short freshness window within which a just-pushed `kiri-win` list (from
/// `before_container_op`) or a probe that just ran moments earlier satisfies
/// an explicit `-p <WinLANIP>:port:cport` lookup without spawning a second
/// `ipconfig.exe`.
const EXPLICIT_BIND_FRESH_TTL: Duration = Duration::from_millis(400);

/// The Windows host interface addresses the daemon knows of.
#[derive(Debug, Default, PartialEq, Eq)]
struct KnownHostIps {
    addresses: BTreeSet<IpAddr>,
    /// `true` only when pushed live in memory by `kiri-win` via
    /// `POST /kiri/win-ports` (`false` when loaded from disk at startup or
    /// probed via `ipconfig.exe`).
    from_windows: bool,
    /// Monotonic timestamp of the last live `kiri-win` push or `ipconfig.exe`
    /// probe; `None` when loaded from `win-host-ips.json` on disk at startup.
    updated_at: Option<Instant>,
}

impl KnownHostIps {
    fn clean_addresses(ips: &[String]) -> BTreeSet<IpAddr> {
        let loopback = [IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)];
        let mut addresses = BTreeSet::from(loopback);
        addresses.extend(
            ips.iter()
                .filter_map(|s| parse_host_ip(s))
                .filter(|ip| !ip.is_unspecified() && !ip.is_multicast()),
        );
        addresses
    }

    /// A live list as `kiri-win` sent it (online or offline). Loopback is
    /// always included, and `from_windows` stays true even when the PC is
    /// offline and reports only loopback addresses.
    fn reported_by_windows(ips: &[String]) -> Self {
        Self::reported_by_windows_at(ips, Instant::now())
    }

    fn reported_by_windows_at(ips: &[String], now: Instant) -> Self {
        Self {
            addresses: Self::clean_addresses(ips),
            from_windows: true,
            updated_at: Some(now),
        }
    }

    /// Snapshot loaded from `win-host-ips.json` on disk at startup: serves as
    /// fallback when WSL interop cannot run `ipconfig.exe` (such as Kiri's own
    /// distro), but is never marked live (`from_windows: false`,
    /// `updated_at: None`) so interop-enabled distros refresh via `ipconfig.exe`
    /// while `kiri-win` is closed.
    fn loaded_from_disk(ips: &[String]) -> Self {
        Self {
            addresses: Self::clean_addresses(ips),
            from_windows: false,
            updated_at: None,
        }
    }

    fn probed_at(mut addresses: BTreeSet<IpAddr>, now: Instant) -> Self {
        addresses.insert(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        addresses.insert(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        Self {
            addresses,
            from_windows: false,
            updated_at: Some(now),
        }
    }
}

/// Parses a bare or bracketed IPv4/IPv6 host address, stripping any `%scope`
/// suffix and canonicalising IPv4-mapped IPv6 addresses.
pub fn parse_host_ip(s: &str) -> Option<IpAddr> {
    let bare = s.trim().strip_prefix('[').and_then(|i| i.strip_suffix(']')).unwrap_or(s.trim());
    let bare = bare.split('%').next().unwrap_or(bare);
    let bare = bare.strip_prefix('[').and_then(|i| i.strip_suffix(']')).unwrap_or(bare);
    bare.parse::<IpAddr>().ok().map(|a| a.to_canonical())
}

/// Records the Windows host interface IPs pushed by `kiri-win` and persists
/// them in the daemon state directory when the list changes so container
/// starts after a daemon restart still recognise Windows interface addresses.
pub fn set_windows_host_ips(ips: &[String]) {
    let dir = super::state_dir().ok();
    set_windows_host_ips_in(&WINDOWS_HOST_IPS, dir.as_deref(), ips);
}

fn persist_windows_host_ips(state_dir: Option<&std::path::Path>, addresses: &BTreeSet<IpAddr>) {
    let Some(dir) = state_dir else {
        return;
    };
    let list: Vec<String> = addresses.iter().map(ToString::to_string).collect();
    if let Ok(bytes) = serde_json::to_vec(&list) {
        let tmp = dir.join("win-host-ips.json.tmp");
        let path = dir.join("win-host-ips.json");
        if std::fs::write(&tmp, bytes).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

fn set_windows_host_ips_in(
    known: &Mutex<Option<KnownHostIps>>,
    state_dir: Option<&std::path::Path>,
    ips: &[String],
) {
    set_windows_host_ips_at(known, state_dir, ips, Instant::now());
}

fn set_windows_host_ips_at(
    known: &Mutex<Option<KnownHostIps>>,
    state_dir: Option<&std::path::Path>,
    ips: &[String],
    now: Instant,
) {
    let reported = KnownHostIps::reported_by_windows_at(ips, now);
    let should_persist = {
        let mut guard = known.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = load_persisted_windows_host_ips_from(state_dir);
        }
        let same_addrs = guard
            .as_ref()
            .is_some_and(|prev| prev.addresses == reported.addresses);
        let missing_file = state_dir.is_some_and(|d| !d.join("win-host-ips.json").is_file());
        *guard = Some(reported);
        !same_addrs || missing_file
    };
    if should_persist
        && let Some(addrs) = known
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|k| k.addresses.clone())
    {
        persist_windows_host_ips(state_dir, &addrs);
    }
}

fn load_persisted_windows_host_ips_from(state_dir: Option<&std::path::Path>) -> Option<KnownHostIps> {
    let path = state_dir?.join("win-host-ips.json");
    let bytes = std::fs::read(path).ok()?;
    let list: Vec<String> = serde_json::from_slice(&bytes).ok()?;
    Some(KnownHostIps::loaded_from_disk(&list))
}

/// Extracts Windows host interface IPv4 and IPv6 addresses from `ipconfig.exe`
/// output in a locale-independent way: in every Windows locale, each adapter's
/// IPv4 address line is immediately followed by its `255.x.x.x` subnet mask
/// line, whereas the default gateway comes after the subnet mask.
pub fn parse_ipconfig_addrs(output: &str) -> BTreeSet<IpAddr> {
    let mut set = BTreeSet::from([
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
    ]);
    let mut pending_v4: Option<std::net::Ipv4Addr> = None;
    let mut seen_mask_in_section = false;
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        // Adapter section header (e.g. `Ethernet adapter vEthernet (WSL):`).
        if line.ends_with(':') && !line.contains(". :") && !line.contains(" : ") {
            pending_v4 = None;
            seen_mask_in_section = false;
            continue;
        }
        let val = match line.split_once(": ") {
            Some((_, right)) => right.trim(),
            None => match line.strip_suffix(':') {
                Some(_) => continue,
                None => line,
            },
        };
        let token = val.split(['(', '%', ' ']).next().unwrap_or("").trim();
        if token.is_empty() {
            continue;
        }
        if let Ok(v4) = token.parse::<std::net::Ipv4Addr>() {
            if v4.octets()[0] == 255 {
                seen_mask_in_section = true;
                if let Some(interface_ip) = pending_v4.take()
                    && !interface_ip.is_unspecified()
                    && !interface_ip.is_multicast()
                {
                    set.insert(IpAddr::V4(interface_ip));
                }
            } else {
                pending_v4 = Some(v4);
            }
        } else if !seen_mask_in_section
            && let Some(IpAddr::V6(v6)) = parse_host_ip(token)
            && !v6.is_unspecified()
            && !v6.is_multicast()
        {
            set.insert(IpAddr::V6(v6));
        }
    }
    set
}

/// Pure check for whether Windows PE interop can execute inside this WSL 2
/// distro without hanging for 10 s in `/init` (`UtilAcceptVsock` timeout):
/// `/etc/wsl.conf` must not disable `[interop]`, at least one `WSLInterop`
/// `binfmt_misc` handler must be `enabled`, and an interop socket must exist
/// (`$WSL_INTEROP` or `/run/WSL/*_interop`).
fn wsl_interop_enabled_in(
    wsl_conf: Option<&str>,
    binfmt_rules: &[Option<&str>],
    has_env_socket: bool,
    run_wsl_entries: Option<&[&str]>,
) -> bool {
    if let Some(conf) = wsl_conf {
        let mut in_interop = false;
        for raw in conf.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if let Some(sec) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                in_interop = sec.trim().eq_ignore_ascii_case("interop");
                continue;
            }
            if in_interop
                && let Some((k, v)) = line.split_once('=')
                && k.trim().eq_ignore_ascii_case("enabled")
                && matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0" | "no" | "off")
            {
                return false;
            }
        }
    }
    let binfmt_ok = binfmt_rules
        .iter()
        .flatten()
        .any(|rule| rule.lines().next().map(str::trim) == Some("enabled"));
    if !binfmt_ok {
        return false;
    }
    has_env_socket
        || run_wsl_entries.is_some_and(|names| names.iter().any(|n| n.ends_with("_interop")))
}

fn wsl_interop_enabled() -> bool {
    let wsl_conf = std::fs::read_to_string("/etc/wsl.conf").ok();
    let r1 = std::fs::read_to_string("/proc/sys/fs/binfmt_misc/WSLInterop").ok();
    let r2 = std::fs::read_to_string("/proc/sys/fs/binfmt_misc/WSLInterop-late").ok();
    let has_env_socket = std::env::var_os("WSL_INTEROP")
        .is_some_and(|p| !p.is_empty() && std::path::Path::new(&p).exists());
    let entries: Option<Vec<String>> = std::fs::read_dir("/run/WSL").ok().map(|rd| {
        rd.flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect()
    });
    let entry_refs: Option<Vec<&str>> = entries
        .as_ref()
        .map(|v| v.iter().map(String::as_str).collect());
    wsl_interop_enabled_in(
        wsl_conf.as_deref(),
        &[r1.as_deref(), r2.as_deref()],
        has_env_socket,
        entry_refs.as_deref(),
    )
}

fn can_probe_windows_host_ips_from_wsl() -> bool {
    let Some(wsl) = super::binds::wsl() else {
        return false;
    };
    wsl_interop_enabled()
        && std::path::Path::new(&format!("{}c/Windows/System32/ipconfig.exe", wsl.root)).is_file()
}

fn probe_windows_host_ips_from_wsl() -> Option<BTreeSet<IpAddr>> {
    let wsl = super::binds::wsl()?;
    if !wsl_interop_enabled() {
        return None;
    }
    let ipconfig = format!("{}c/Windows/System32/ipconfig.exe", wsl.root);
    let out = std::process::Command::new(ipconfig)
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    (!text.trim().is_empty()).then(|| parse_ipconfig_addrs(&text))
}

/// Whether `ip` is a valid interface address on the Windows host when running
/// inside WSL 2 (used when an explicit `-p <host_ip>:port:cport` bind receives
/// `EADDRNOTAVAIL`).
pub fn is_windows_host_ip(ip: &str) -> bool {
    let Some(addr) = parse_host_ip(ip) else {
        return false;
    };
    if addr.is_unspecified() || addr.is_multicast() {
        return false;
    }
    lookup_host_ip(&WINDOWS_HOST_IPS, addr, true, probe_windows_host_ips_from_wsl)
}

/// Whether WSL's own `eth0` IPv4 address belongs to the Windows host
/// (`networkingMode=mirrored`), checked on every published-port start without
/// spawning `ipconfig.exe` while `kiri-win` or a recent probe is fresh.
fn is_wsl_mirrored_host_ip(ip: std::net::Ipv4Addr) -> bool {
    lookup_host_ip(
        &WINDOWS_HOST_IPS,
        IpAddr::V4(ip),
        false,
        probe_windows_host_ips_from_wsl,
    )
}

fn host_ip_cache_decision(
    ips: &KnownHostIps,
    addr: IpAddr,
    explicit_bind: bool,
    now: Instant,
) -> Option<bool> {
    if addr.is_loopback() {
        return Some(true);
    }
    let listed = ips.addresses.contains(&addr);
    let ttl = if explicit_bind {
        EXPLICIT_BIND_FRESH_TTL
    } else {
        LIVE_HOST_IPS_TTL
    };
    let is_fresh = ips
        .updated_at
        .is_some_and(|t| now.saturating_duration_since(t) < ttl);
    if explicit_bind {
        // Explicit `-p <IP>:port:cport` after Linux `bind()` returned EADDRNOTAVAIL:
        // - Trust a hit without probing only when refreshed moments ago (e.g.
        //   pushed by `kiri-win`'s `before_container_op` or probed earlier in
        //   the same `ports::start`).
        // - On a miss, always run one fresh probe unless `ipconfig.exe` itself
        //   just ran moments ago (`!ips.from_windows && is_fresh`), so a DHCP
        //   or Wi-Fi change within `kiri-win`'s background sync window never
        //   fails `-p <new_ip>:port:cport` with EADDRNOTAVAIL.
        if listed && is_fresh {
            return Some(true);
        }
        if !listed && !ips.from_windows && is_fresh {
            return Some(false);
        }
        None
    } else if is_fresh {
        // Internal `wsl_ipv4` mirrored-mode check (runs on `-p 8080:80` / `0.0.0.0`):
        // while `kiri-win` or a recent probe is within `LIVE_HOST_IPS_TTL`,
        // answer both hits and NAT-mode misses immediately with zero spawns.
        Some(listed)
    } else {
        None
    }
}

fn lookup_host_ip(
    known: &Mutex<Option<KnownHostIps>>,
    addr: IpAddr,
    explicit_bind: bool,
    probe: impl FnOnce() -> Option<BTreeSet<IpAddr>>,
) -> bool {
    let dir = super::state_dir().ok();
    let can_probe = can_probe_windows_host_ips_from_wsl();
    lookup_host_ip_with(
        known,
        Some(&IPCONFIG_PROBE_LOCK),
        dir.as_deref(),
        addr,
        explicit_bind,
        can_probe,
        Instant::now(),
        probe,
    )
}

#[cfg(test)]
fn lookup_host_ip_in(
    known: &Mutex<Option<KnownHostIps>>,
    state_dir: Option<&std::path::Path>,
    addr: IpAddr,
    probe: impl FnOnce() -> Option<BTreeSet<IpAddr>>,
) -> bool {
    lookup_host_ip_with(
        known,
        None,
        state_dir,
        addr,
        false,
        true,
        Instant::now(),
        probe,
    )
}

#[allow(clippy::too_many_arguments)]
fn lookup_host_ip_with(
    known: &Mutex<Option<KnownHostIps>>,
    probe_lock: Option<&Mutex<()>>,
    state_dir: Option<&std::path::Path>,
    addr: IpAddr,
    explicit_bind: bool,
    can_probe: bool,
    now: Instant,
    probe: impl FnOnce() -> Option<BTreeSet<IpAddr>>,
) -> bool {
    {
        let mut guard = known.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = load_persisted_windows_host_ips_from(state_dir);
        }
        if !can_probe {
            return addr.is_loopback()
                || guard.as_ref().is_some_and(|ips| ips.addresses.contains(&addr));
        }
        if let Some(ips) = guard.as_ref()
            && let Some(answer) = host_ip_cache_decision(ips, addr, explicit_bind, now)
        {
            return answer;
        }
    }
    // Serialise concurrent `ipconfig.exe` probes so parallel container starts
    // (`docker compose up`) share a single probe instead of spawning a herd.
    let _serial = probe_lock.map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
    if _serial.is_some() {
        let recheck_now = Instant::now();
        let guard = known.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ips) = guard.as_ref()
            && let Some(answer) = host_ip_cache_decision(ips, addr, explicit_bind, recheck_now)
        {
            return answer;
        }
    }
    // Not under `known` lock: the probe waits for a Windows program.
    let probe_began = Instant::now();
    let Some(probed) = probe() else {
        return false;
    };
    let finished_at = now + probe_began.elapsed();
    let fresh = KnownHostIps::probed_at(probed, finished_at);
    let hit = fresh.addresses.contains(&addr);
    let should_persist = {
        let mut guard = known.lock().unwrap_or_else(|e| e.into_inner());
        // Keep a newer live `kiri-win` push if one arrived while `ipconfig.exe` ran.
        if let Some(prev) = guard.as_ref()
            && prev.from_windows
            && prev.updated_at.is_some_and(|t| t > now)
        {
            return prev.addresses.contains(&addr);
        }
        let same_addrs = guard
            .as_ref()
            .is_some_and(|prev| prev.addresses == fresh.addresses);
        let missing_file = state_dir.is_some_and(|d| !d.join("win-host-ips.json").is_file());
        // Replace (never `.extend`) so stale Wi-Fi/DHCP addresses are evicted.
        *guard = Some(fresh);
        !same_addrs || missing_file
    };
    if should_persist
        && let Some(addrs) = known
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|k| k.addresses.clone())
    {
        persist_windows_host_ips(state_dir, &addrs);
    }
    hit
}

/// The WSL 2 distro's primary internal IPv4 address (`eth0` / default route
/// interface), which `kiri-win` on Windows forwards TCP and UDP ports to.
pub fn wsl_ipv4() -> Option<std::net::Ipv4Addr> {
    let default_iface = std::fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|routes| {
            routes.lines().skip(1).find_map(|l| {
                let mut f = l.split_whitespace();
                let iface = f.next()?;
                let dst = f.next()?;
                (dst == "00000000").then(|| iface.to_owned())
            })
        });
    let addrs: Vec<(String, std::net::Ipv4Addr)> = super::network::host_interface_ipv4()
        .into_iter()
        .filter(|(_, ip)| !ip.is_loopback() && !ip.is_unspecified())
        .collect();
    if let Some(def) = default_iface.as_deref()
        && let Some((_, ip)) = addrs.iter().find(|(n, _)| n == def)
    {
        return Some(*ip);
    }
    if let Some((_, ip)) = addrs.iter().find(|(n, _)| n == "eth0") {
        return Some(*ip);
    }
    addrs
        .into_iter()
        .find(|(n, _)| {
            !n.starts_with("lo")
                && !n.starts_with("kiri")
                && !n.starts_with("veth")
                && !n.starts_with("docker")
                && !n.starts_with("br-")
                && !n.starts_with("cni")
                && !n.starts_with("flannel")
        })
        .map(|(_, ip)| ip)
}

/// Monotonic generation tagging each `Forwards` publish batch so a stale
/// `Forwards::drop` -> `Msg::Unpublish` can never wipe the DNAT rules of a
/// newly restarted container with the same ID (#649).
static PUBLISH_GEN: AtomicU64 = AtomicU64::new(1);

fn publish_key(id: &str) -> String {
    format!("{id}:{}", PUBLISH_GEN.fetch_add(1, Ordering::Relaxed))
}

/// A running forward for one container; dropping it closes every listener.
pub struct Forwards {
    wake: Vec<OwnedFd>,
    threads: Vec<JoinHandle<()>>,
    /// Linux host: the kernel forwards these (sockets stay bound so the
    /// ports read as taken); dropping tells the agent to stop.
    kernel: Option<(Arc<VmLink>, String, Vec<TcpListener>, Vec<UdpSocket>)>,
    /// In the VM: the guest ports its kernel forwards for these listeners;
    /// dropping tells the agent to stop, then frees the ports.
    nat: Option<(Arc<VmLink>, String, Vec<NatPort>)>,
    /// In the VM: the ports also published on the VM's own loopback, for
    /// `--network host` containers (`loopback_ports`); dropping tells the
    /// agent to stop if `nat` didn't already unpublish the container.
    loopback: Option<(Arc<VmLink>, String)>,
    /// Tracks an active host port-53 binding while these forwards stay up (#760).
    host_port_53: Option<HostPort53Guard>,
    /// Reported bindings: (binding, user-requested host address, host port).
    pub bound: Vec<(Binding, String, u16)>,
    /// Actual listening socket endpoints: (proto, bind IP, host port), including
    /// macOS loopback fallback wildcards and WSL eth0/auxiliary sockets.
    pub(super) bound_sockets: Vec<(String, String, u16)>,
    /// Guest target IPv4 address these forwards point to (`[0; 4]` in test dummies without an IP).
    pub(super) target_ip: [u8; 4],
    #[cfg(test)]
    on_drop: Option<Box<dyn FnOnce() + Send>>,
}

#[cfg(test)]
impl Forwards {
    /// Test helper: builds a `Forwards` that runs `on_drop` (after joining any
    /// listener thread and closing any bound socket) when dropped.
    pub(super) fn test_dummy(bound: Vec<(Binding, String, u16)>, listener: Option<TcpListener>, on_drop: impl FnOnce() + Send + 'static) -> Forwards {
        Self::test_dummy_for([0; 4], bound, listener, on_drop)
    }

    pub(super) fn test_dummy_for(
        target_ip: [u8; 4],
        bound: Vec<(Binding, String, u16)>,
        listener: Option<TcpListener>,
        on_drop: impl FnOnce() + Send + 'static,
    ) -> Forwards {
        let mut wake = Vec::new();
        let mut threads = Vec::new();
        if let Some(l) = listener {
            let (wake_r, wake_w) = pipe().unwrap();
            wake.push(wake_w);
            threads.push(
                std::thread::Builder::new()
                    .name("kiri-test-port".into())
                    .spawn(move || {
                        let _keep = l;
                        let mut pfd = libc::pollfd { fd: wake_r.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                        // SAFETY: polling a single owned pipe descriptor until its write end closes.
                        unsafe { libc::poll(&mut pfd, 1, -1) };
                    })
                    .unwrap(),
            );
        }
        Forwards {
            wake,
            threads,
            kernel: None,
            nat: None,
            loopback: None,
            host_port_53: None,
            bound,
            bound_sockets: Vec::new(),
            target_ip,
            on_drop: Some(Box::new(on_drop)),
        }
    }
}

impl std::fmt::Debug for Forwards {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forwards").field("bound", &self.bound).finish()
    }
}

impl Drop for Forwards {
    fn drop(&mut self) {
        let mut unpublished = false;
        if let Some((vm, id, ..)) = self.kernel.take() {
            let _ = vm.unpublish(&id);
            unpublished = true;
        }
        if let Some((vm, id, _ports)) = self.nat.take() {
            let _ = vm.unpublish(&id);
            unpublished = true;
        }
        if let Some((vm, id)) = self.loopback.take()
            && !unpublished
        {
            let _ = vm.unpublish(&id);
        }
        // Closing the write ends wakes every listener thread.
        self.wake.clear();
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        #[cfg(test)]
        if let Some(f) = self.on_drop.take() {
            f();
        }
    }
}

/// A wake pipe: closing the write end stops a listener's thread. Both ends
/// are close-on-exec: a child the daemon starts later (on a Linux host, the
/// agent) would otherwise hold a copy of the write end, the pipe would never
/// close, and stopping the listener would wait forever.
pub(super) fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors pipe2/pipe writes.
    #[cfg(target_os = "linux")]
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe succeeded, so both are fresh and ours.
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    for fd in [&r, &w] {
        // SAFETY: F_SETFD on a descriptor we own.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((r, w))
}

fn kernel_host_ip(ip: &str) -> Option<[u8; 4]> {
    if ip.is_empty() || ip == "0.0.0.0" { Some([0; 4]) } else { ip.parse::<std::net::Ipv4Addr>().ok().map(|a| a.octets()) }
}

/// Linux host: whether the kernel forwards a binding on `ip`. Every IPv4
/// address but loopback (the rule for 0.0.0.0 skips 127.0.0.0/8 too):
/// loopback is relayed, so the bridges never need `route_localnet`.
fn kernel_forwards(ip: &str) -> bool {
    kernel_host_ip(ip).is_some_and(|a| a[0] != 127)
}

/// Linux host: whether a binding's listener also relays, for the
/// connections the kernel leaves to it: loopback, IPv6, and the 127.0.0.1
/// share of one on every address.
fn relays_too(ip: &str) -> bool {
    !kernel_forwards(ip) || kernel_host_ip(ip) == Some([0; 4])
}

#[cfg(target_os = "macos")]
fn bind_loopback_interface(fd: std::os::fd::RawFd, is_ipv6: bool) -> io::Result<()> {
    // SAFETY: `c"lo0"` is a static NUL-terminated C string.
    let idx = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
    if idx == 0 {
        return Err(io::Error::last_os_error());
    }
    let (level, opt) = if is_ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    };
    // SAFETY: `idx` is a `c_uint` interface index matching `setsockopt`.
    if unsafe { libc::setsockopt(fd, level, opt, (&idx as *const libc::c_uint).cast(), std::mem::size_of::<libc::c_uint>() as libc::socklen_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn bind_loopback_interface(_fd: std::os::fd::RawFd, _is_ipv6: bool) -> io::Result<()> {
    Ok(())
}

/// A socket bound to `addr`; an IPv6 one with IPV6_V6ONLY, so `[::]:port`
/// sits beside `0.0.0.0:port` (as Docker binds both) instead of clashing
/// with it, and serves IPv6 alone.
fn bind_socket(addr: SocketAddr, udp: bool) -> io::Result<OwnedFd> {
    bind_socket_on_if(addr, udp, false)
}

fn bind_socket_on_if(addr: SocketAddr, udp: bool, bind_lo0: bool) -> io::Result<OwnedFd> {
    let family = if addr.is_ipv6() { libc::AF_INET6 } else { libc::AF_INET };
    let base_ty = if udp { libc::SOCK_DGRAM } else { libc::SOCK_STREAM };
    // Close-on-exec, as std's sockets are: a child the daemon starts while
    // the port is published (the kiri-forge worker, a credential helper)
    // would otherwise keep a copy and hold the port after its container is
    // gone (#1089). Linux sets it atomically with the socket; F_SETFD covers
    // macOS (which has no SOCK_CLOEXEC) as well.
    #[cfg(target_os = "linux")]
    let ty = base_ty | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let ty = base_ty;
    // SAFETY: plain socket creation; owned at once.
    let fd = unsafe { libc::socket(family, ty, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is fresh and ours.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: F_SETFD on a descriptor we own; prevents daemon subprocesses
    // such as `kiri-forge worker` from inheriting published-port sockets (#1089).
    if unsafe { libc::fcntl(sock.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let one: libc::c_int = 1;
    let set = |level, opt| {
        // SAFETY: setsockopt with an int of the stated size.
        unsafe { libc::setsockopt(sock.as_raw_fd(), level, opt, (&one as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t) }
    };
    // As std's TcpListener::bind does: a port in TIME_WAIT can be bound again.
    if !udp {
        set(libc::SOL_SOCKET, libc::SO_REUSEADDR);
    }
    if addr.is_ipv6() && set(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY) != 0 {
        return Err(io::Error::last_os_error());
    }
    if cfg!(target_os = "macos") && bind_lo0 {
        bind_loopback_interface(sock.as_raw_fd(), addr.is_ipv6())?;
    }
    // SAFETY: the sockaddr storage is filled for `addr`'s family and sized to match.
    let (storage, len) = sockaddr_of(addr);
    if unsafe { libc::bind(sock.as_raw_fd(), (&storage as *const libc::sockaddr_storage).cast(), len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: listen on a bound stream socket we own.
    if !udp && unsafe { libc::listen(sock.as_raw_fd(), 1024) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sock)
}

fn sockaddr_of(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: sockaddr_storage is plain data; all-zero is valid.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(a) => {
            // SAFETY: sockaddr_storage is large and aligned enough for a sockaddr_in.
            let sin = unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = a.port().to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
            #[cfg(target_os = "macos")]
            {
                sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            }
            std::mem::size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(a) => {
            // SAFETY: as above, for a sockaddr_in6.
            let sin6 = unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = a.port().to_be();
            sin6.sin6_addr.s6_addr = a.ip().octets();
            sin6.sin6_scope_id = a.scope_id();
            #[cfg(target_os = "macos")]
            {
                sin6.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
            }
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (storage, len as libc::socklen_t)
}

/// `host_ip` and `port` as a socket address: `::1` and `[::1]` both work,
/// as the CLI sends `-p [::1]:8080:80` bare and the API may bracket it.
fn host_addr(ip: &str, port: u16) -> io::Result<SocketAddr> {
    let bare = ip.strip_prefix('[').and_then(|i| i.strip_suffix(']')).unwrap_or(ip);
    bare.parse::<IpAddr>().map(|a| SocketAddr::new(a, port)).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("bad host address {ip}")))
}

/// What one binding listens on: its own address, or with no address the
/// network's default (`host_binding_ipv4`), or with neither (or a default of
/// 0.0.0.0) both 0.0.0.0 and `::` (the IPv6 one only when the host has
/// IPv6), as Docker binds them and lists them in `docker port`. A default
/// of `::` binds IPv6 alone; any other address binds only itself.
fn listen_addrs(b: &Binding, default: Option<IpAddr>) -> Vec<(String, bool)> {
    match (b.host_ip.as_str(), default) {
        ("", Some(ip)) if ip != IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED) => vec![(ip.to_string(), true)],
        ("", _) => vec![("0.0.0.0".to_owned(), true), ("::".to_owned(), false)],
        (ip, _) => vec![(ip.strip_prefix('[').and_then(|i| i.strip_suffix(']')).unwrap_or(ip).to_owned(), true)],
    }
}

/// The program that has `port` on this Mac, when it is another program:
/// an engine left running beside Kiri (the one containers were imported
/// from) or a server on the Mac holds the port, and "already allocated"
/// alone reads as if Kiri had lost track of its own containers. None when
/// Kiri itself has it, or when neither `lsof` nor `netstat -anv` finds a holder.
#[cfg(target_os = "macos")]
fn holder(port: u16, udp: bool) -> Option<String> {
    let spec = if udp { format!("-iUDP:{port}") } else { format!("-iTCP:{port}") };
    let mut cmd = std::process::Command::new("/usr/sbin/lsof");
    cmd.args(["-nP", &spec, "-Fc"]);
    if !udp {
        cmd.arg("-sTCP:LISTEN");
    }
    if let Ok(out) = cmd.stderr(std::process::Stdio::null()).output()
        && let Some(name) = holder_in(&String::from_utf8_lossy(&out.stdout))
    {
        return Some(name);
    }
    let proto = if udp { "udp" } else { "tcp" };
    let out = std::process::Command::new("/usr/sbin/netstat")
        .args(["-anv", "-p", proto])
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    holder_in_netstat(&String::from_utf8_lossy(&out.stdout), port, udp, std::process::id(), super::vmnet::process_name)
}

#[cfg(not(target_os = "macos"))]
fn holder(_port: u16, _udp: bool) -> Option<String> {
    None
}

/// The first command in `lsof -Fc` output (`p<pid>` and `c<command>`
/// lines) that is not Kiri's own.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn holder_in(lsof: &str) -> Option<String> {
    lsof.lines().filter_map(|l| l.strip_prefix('c')).map(str::trim).find(|c| !c.is_empty() && !c.to_ascii_lowercase().starts_with("kiri")).map(str::to_owned)
}

/// Fallback holder lookup from `netstat -anv` when unprivileged `lsof` cannot
/// inspect root-owned sockets (e.g. `mDNSResponder` on port 53, #760).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn holder_in_netstat(
    netstat: &str,
    port: u16,
    udp: bool,
    self_pid: u32,
    mut resolve_pid: impl FnMut(u32) -> Option<String>,
) -> Option<String> {
    for (name, pid) in super::vmnet::parse_netstat_listeners(netstat, port, udp) {
        if pid == self_pid {
            continue;
        }
        let Some(resolved) = name.or_else(|| resolve_pid(pid)) else { continue };
        let trimmed = resolved.trim();
        if !trimmed.is_empty() && !trimmed.to_ascii_lowercase().starts_with("kiri") {
            return Some(trimmed.to_owned());
        }
    }
    None
}

fn is_non_default_ipv4_loopback(ip: &str) -> bool {
    ip.parse::<std::net::Ipv4Addr>().is_ok_and(|v4| v4.is_loopback() && v4 != std::net::Ipv4Addr::LOCALHOST)
}

/// Whether a listener on `bound_ip` and a bind attempt on `ip` can clash.
/// Both addresses are parsed to `IpAddr` so non-canonical IPv6 forms
/// (`::1` vs `0:0:0:0:0:0:0:1`, `::` vs `0:0::0`) compare accurately.
/// A wildcard (`0.0.0.0` or `::`) covers concrete addresses of its own family
/// only (`IPV6_V6ONLY` keeps IPv4 and IPv6 wildcards separate).
pub fn bound_ip_overlaps(bound_ip: &str, ip: &str) -> bool {
    fn parse(s: &str) -> Option<IpAddr> {
        s.trim_start_matches('[').trim_end_matches(']').parse().ok()
    }
    match (parse(bound_ip), parse(ip)) {
        (Some(a), Some(b)) => a == b || ((a.is_unspecified() || b.is_unspecified()) && a.is_ipv4() == b.is_ipv4()),
        _ => bound_ip == ip,
    }
}

impl Forwards {
    /// Whether any listener held by these forwards overlaps `(port, proto, ip)`.
    /// Checks actual listening sockets first (covering macOS low-port wildcard
    /// fallback and WSL `eth0`/auxiliary sockets) and falls back to `bound`
    /// (for test fixtures that construct `Forwards` directly).
    pub(super) fn holds_port(&self, port: u16, proto: &str, ip: &str) -> bool {
        if !self.bound_sockets.is_empty() {
            self.bound_sockets
                .iter()
                .any(|(p, bind_ip, bound_port)| *bound_port == port && p == proto && bound_ip_overlaps(bind_ip, ip))
        } else {
            self.bound
                .iter()
                .any(|(b, bound_ip, bound_port)| *bound_port == port && b.proto == proto && bound_ip_overlaps(bound_ip, ip))
        }
    }
}

fn format_bind_error(
    e: io::Error,
    shown_ip: &str,
    bare_ip: &str,
    host_port: u16,
    holder_name: Option<&str>,
    is_macos: bool,
    shared_nat_active: bool,
) -> io::Error {
    if e.kind() == io::ErrorKind::AddrInUse {
        let by = holder_name.map(|name| format!(" (in use by {name})")).unwrap_or_default();
        let mut msg = format!("Bind for {shown_ip}:{host_port} failed: port is already allocated{by}");
        let held_by_container = holder_name.is_some_and(|n| n.starts_with("container "));
        if is_macos
            && host_port == 53
            && !held_by_container
            && (shared_nat_active || holder_name.is_some_and(|n| n.eq_ignore_ascii_case("mDNSResponder")))
        {
            msg.push_str("; macOS shared NAT uses port 53 (mDNSResponder): run `kiri vm set --shared-nat off` and restart Kiri, or bind a high port with `/etc/resolver/<domain>` (`port <N>`)");
        }
        return io::Error::new(e.kind(), msg);
    }
    if is_macos
        && (e.kind() == io::ErrorKind::AddrNotAvailable || e.raw_os_error() == Some(libc::EADDRNOTAVAIL))
        && is_non_default_ipv4_loopback(bare_ip)
    {
        return io::Error::new(
            e.kind(),
            format!("Bind for {shown_ip}:{host_port} failed: address is not assigned on macOS (run `sudo ifconfig lo0 alias {bare_ip}` or use `127.0.0.1`)"),
        );
    }
    e
}

fn wildcard_of(addr: SocketAddr) -> SocketAddr {
    let ip = if addr.is_ipv6() {
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    };
    SocketAddr::new(ip, addr.port())
}

/// Whether `peer` may use a listener or UDP socket: when a macOS low-port
/// loopback binding (`127.0.0.1:<port>` or `[::1]:<port>`, `port < 1024`) fell
/// back to the wildcard address (`loopback_only`), only loopback peers
/// (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`) are accepted (#473).
fn peer_allowed(peer: IpAddr, loopback_only: bool) -> bool {
    !loopback_only || peer.to_canonical().is_loopback()
}

fn bind_with_macos_low_loopback_checked(
    addr: SocketAddr,
    port: u16,
    is_udp: bool,
    step_aside: impl FnMut(u16) -> bool,
) -> Result<(OwnedFd, bool), (io::Error, bool)> {
    let bind = |a: SocketAddr, u: bool| {
        let bind_lo0 = addr.ip().is_loopback() && a.ip().is_unspecified();
        bind_socket_on_if(a, u, bind_lo0)
    };
    bind_with_macos_low_loopback_detail(addr, port, is_udp, cfg!(target_os = "macos"), bind, step_aside)
}

#[cfg(test)]
fn bind_with_macos_low_loopback(
    addr: SocketAddr,
    port: u16,
    is_udp: bool,
    step_aside: impl FnMut(u16) -> bool,
) -> io::Result<(OwnedFd, bool)> {
    bind_with_macos_low_loopback_checked(addr, port, is_udp, step_aside).map_err(|(e, _)| e)
}

fn bind_with_macos_low_loopback_detail<T>(
    addr: SocketAddr,
    port: u16,
    is_udp: bool,
    is_macos: bool,
    mut bind: impl FnMut(SocketAddr, bool) -> io::Result<T>,
    mut step_aside: impl FnMut(u16) -> bool,
) -> Result<(T, bool), (io::Error, bool)> {
    let mut try_bind = |a: SocketAddr| {
        bind(a, is_udp).or_else(|e| {
            if e.kind() == io::ErrorKind::AddrInUse && !is_udp && port != 0 && step_aside(port) {
                bind(a, false)
            } else {
                Err(e)
            }
        })
    };
    match try_bind(addr) {
        Ok(s) => Ok((s, false)),
        // On macOS XNU, unprivileged processes get EACCES (`PermissionDenied`)
        // when binding `127.0.0.1:<port>` or `[::1]:<port>` for `port < 1024`,
        // even though XNU lets unprivileged processes bind `0.0.0.0:<port>` and
        // `[::]:<port>` (#473). Fall back to the wildcard of the same family
        // (stepping the container-domain router aside on AddrInUse via
        // `try_bind`) and filter non-loopback peers in `accept_loop`/`udp_loop`.
        Err(e)
            if is_macos
                && e.kind() == io::ErrorKind::PermissionDenied
                && addr.ip().is_loopback()
                && (1..1024).contains(&port) =>
        {
            try_bind(wildcard_of(addr)).map(|s| (s, true)).map_err(|e| (e, true))
        }
        Err(e) => Err((e, false)),
    }
}

#[cfg(test)]
fn bind_with_macos_low_loopback_with<T>(
    addr: SocketAddr,
    port: u16,
    is_udp: bool,
    is_macos: bool,
    bind: impl FnMut(SocketAddr, bool) -> io::Result<T>,
    step_aside: impl FnMut(u16) -> bool,
) -> io::Result<(T, bool)> {
    bind_with_macos_low_loopback_detail(addr, port, is_udp, is_macos, bind, step_aside).map_err(|(e, _)| e)
}

/// Result of attempting Linux-host kernel DNAT publication for a container's
/// bound sockets (`publish_linux_host`).
struct LinuxPublish<T, U> {
    any_published: bool,
    kernel_bound: Vec<(Binding, String, u16)>,
    kernel_tcp: Vec<T>,
    kernel_udp: Vec<U>,
    relay_tcp: Vec<(Binding, Option<String>, String, u16, bool, T)>,
    relay_udp: Vec<(Binding, Option<String>, String, u16, bool, U)>,
    fallback_error: Option<io::Error>,
}

/// Linux host: installs kernel DNAT rules for every non-loopback IPv4 binding
/// and separates kernel-only sockets (kept bound to reserve the ports) from
/// user-space relayed ones (`relay_direct` / `udp_loop`). If any `publish`
/// fails — notably when the host firewall blocks kernel `FORWARD` (#649) —
/// unpublishes `publish_id` and leaves every socket in the user-space relay
/// lists so remote connections are accepted on `INPUT` via `relay_direct`
/// instead of being blackholed by `prerouting` DNAT.
fn publish_linux_host<T, U>(
    publish_id: &str,
    target_ip: [u8; 4],
    tcp: Vec<(Binding, Option<String>, String, u16, bool, T)>,
    udp: Vec<(Binding, Option<String>, String, u16, bool, U)>,
    mut publish: impl FnMut(kiri_proto::Publish<'_>) -> io::Result<()>,
    mut unpublish: impl FnMut(&str),
) -> LinuxPublish<T, U> {
    let all = udp
        .iter()
        .map(|(b, _, bind_ip, port, _, _)| (b, bind_ip, *port, true))
        .chain(tcp.iter().map(|(b, _, bind_ip, port, _, _)| (b, bind_ip, *port, false)));
    let mut published = Ok(false);
    for (b, bind_ip, port, is_udp) in all.filter(|(_, bind_ip, ..)| kernel_forwards(bind_ip)) {
        let p = kiri_proto::Publish {
            id: publish_id,
            udp: is_udp,
            host_ip: kernel_host_ip(bind_ip).expect("checked IPv4 binding"),
            host_port: port,
            to_ip: target_ip,
            to_port: b.container_port,
        };
        published = publish(p).map(|()| true);
        if published.is_err() {
            break;
        }
    }
    match published {
        Ok(any_published) => {
            // Sockets only the kernel serves stay bound, so the ports read as taken.
            let (kernel_udp, relay_udp): (Vec<_>, Vec<_>) = udp.into_iter().partition(|(_, _, bind_ip, ..)| !relays_too(bind_ip));
            let (kernel_tcp, relay_tcp): (Vec<_>, Vec<_>) = tcp.into_iter().partition(|(_, _, bind_ip, ..)| !relays_too(bind_ip));
            let mut kernel_bound = Vec::with_capacity(kernel_udp.len() + kernel_tcp.len());
            kernel_bound.extend(kernel_udp.iter().filter_map(|(b, rep_ip, _, port, _, _)| rep_ip.as_ref().map(|ip| (b.clone(), ip.clone(), *port))));
            kernel_bound.extend(kernel_tcp.iter().filter_map(|(b, rep_ip, _, port, _, _)| rep_ip.as_ref().map(|ip| (b.clone(), ip.clone(), *port))));
            LinuxPublish {
                any_published,
                kernel_bound,
                kernel_tcp: kernel_tcp.into_iter().map(|(.., s)| s).collect(),
                kernel_udp: kernel_udp.into_iter().map(|(.., s)| s).collect(),
                relay_tcp,
                relay_udp,
                fallback_error: None,
            }
        }
        Err(e) => {
            unpublish(publish_id);
            LinuxPublish {
                any_published: false,
                kernel_bound: Vec::new(),
                kernel_tcp: Vec::new(),
                kernel_udp: Vec::new(),
                relay_tcp: tcp,
                relay_udp: udp,
                fallback_error: Some(e),
            }
        }
    }
}

/// Binds every port first (so a clash fails the start cleanly), then starts
/// one accept thread per listener. `default_ip` is the address a binding
/// with none of its own listens on (the network's `host_binding_ipv4`).
pub fn start(vm: Arc<VmLink>, id: &str, bindings: &[Binding], target_ip: [u8; 4], default_ip: Option<IpAddr>) -> io::Result<Forwards> {
    start_checked(vm, id, bindings, target_ip, default_ip, false, &current_internal_subnets(), &|_port, _proto, _ip| None)
}

/// `start`, with the engine's answer to which of its containers holds a port
/// that is in use. `ports.rs` does not know about containers: the caller
/// passes a resolver, and `holder()` stays the fallback for a program outside
/// Kiri. The resolver sees (host port, protocol, bind address).
pub fn start_with_holder(
    vm: Arc<VmLink>,
    id: &str,
    bindings: &[Binding],
    target_ip: [u8; 4],
    default_ip: Option<IpAddr>,
    resolve_holder: &dyn Fn(u16, &str, &str) -> Option<String>,
) -> io::Result<Forwards> {
    start_checked(vm, id, bindings, target_ip, default_ip, false, &current_internal_subnets(), resolve_holder)
}

// Test entry: the endpoint check's inputs and the holder resolver stay explicit.
#[allow(clippy::too_many_arguments)]
fn start_checked(
    vm: Arc<VmLink>,
    id: &str,
    bindings: &[Binding],
    target_ip: [u8; 4],
    default_ip: Option<IpAddr>,
    target_internal: bool,
    internal_subnets: &[([u8; 4], u8)],
    resolve_holder: &dyn Fn(u16, &str, &str) -> Option<String>,
) -> io::Result<Forwards> {
    check_open_endpoint(target_ip, target_internal, internal_subnets)?;
    let in_wsl = super::binds::wsl().is_some();
    // In WSL 2 NAT mode, `wsl_ipv4()` is WSL's dedicated internal `eth0` IP.
    // In mirrored/bridged mode, `wsl_ipv4()` is itself one of the Windows host
    // interface IPs; filter it out so we never bind an extra LAN socket for a
    // loopback-only (`-p 127.0.0.1:port/udp`) binding.
    let wsl_eth0 = if in_wsl {
        wsl_ipv4().filter(|ip| !is_wsl_mirrored_host_ip(*ip))
    } else {
        None
    };
    let mut listeners: Vec<(Binding, Option<String>, String, u16, bool, TcpListener)> = Vec::with_capacity(bindings.len());
    let mut udp: Vec<(Binding, Option<String>, String, u16, bool, UdpSocket)> = Vec::new();
    for b in bindings {
        // A port picked by the kernel (0) is picked once: the `::` listener
        // takes the one 0.0.0.0 got.
        let mut port = b.host_port;
        for (ip, required) in listen_addrs(b, default_ip) {
            let addr = host_addr(&ip, port)?;
            let taken = |e: io::Error, lookup_ip: &str| {
                let shown = if addr.is_ipv6() { format!("[{ip}]") } else { ip.clone() };
                // Docker's words, then who has the port: one of our own
                // containers first (matched against the socket address that
                // actually failed to bind), else the program outside Kiri.
                let by = (e.kind() == io::ErrorKind::AddrInUse)
                    .then(|| resolve_holder(b.host_port, &b.proto, lookup_ip).or_else(|| holder(b.host_port, b.proto == "udp")))
                    .flatten();
                format_bind_error(e, &shown, &ip, b.host_port, by.as_deref(), cfg!(target_os = "macos"), shared_nat_active())
            };
            let is_udp = b.proto == "udp";
            let (bound, bind_ip, loopback_only) = match bind_with_macos_low_loopback_checked(addr, port, is_udp, super::domains::step_aside) {
                Ok((s, true)) => (Ok(s), wildcard_of(addr).ip().to_string(), true),
                Ok((s, false)) => (Ok(s), ip.clone(), false),
                Err((e, true)) => (Err(e), wildcard_of(addr).ip().to_string(), true),
                // In WSL 2, a Windows host interface IP (`-p <WinLANIP>:port:cport`)
                // is not assigned inside the Linux VM (`EADDRNOTAVAIL` / os error 99).
                // When the IP belongs to a Windows host interface and WSL has a
                // distinct internal `eth0` IPv4 address, bind WSL's `eth0` address
                // (never 0.0.0.0, which would make wslrelay.exe expose 127.0.0.1:port
                // on Windows) while `kiri-win` binds `<WinLANIP>:port` on Windows and
                // forwards to `<wsl_eth0>:<port>`.
                Err((e, false))
                    if in_wsl
                        && (e.kind() == io::ErrorKind::AddrNotAvailable || e.raw_os_error() == Some(libc::EADDRNOTAVAIL))
                        && is_windows_host_ip(&ip) =>
                {
                    if let Some(fallback_ip) = wsl_eth0 {
                        let fallback_addr = SocketAddr::new(IpAddr::V4(fallback_ip), port);
                        (
                            bind_with_macos_low_loopback_checked(fallback_addr, port, is_udp, super::domains::step_aside)
                                .map(|(s, _)| s)
                                .map_err(|(e, _)| e),
                            fallback_ip.to_string(),
                            false,
                        )
                    } else {
                        (Err(e), ip.clone(), false)
                    }
                }
                Err((e, false)) => (Err(e), ip.clone(), false),
            };
            let sock = match bound {
                Ok(s) => s,
                Err(e) if required => return Err(taken(e, &bind_ip)),
                // No IPv6 on this host, or `::` of this port held by something
                // else: IPv4 alone, as Docker does without IPv6.
                Err(e) => {
                    crate::diag::debug!("published port has no IPv6 listener", port = port, error = e);
                    continue;
                }
            };
            if is_udp {
                let s = UdpSocket::from(sock);
                s.set_nonblocking(true)?;
                port = s.local_addr()?.port();
                udp.push((b.clone(), Some(ip), bind_ip.clone(), port, loopback_only, s));
                // WSL 2's localhostForwarding never forwards UDP, so `kiri-win`
                // forwards Windows UDP ports (including 127.0.0.1:port/udp) to
                // `<wsl_eth0>:<port>/udp`. Ensure `<wsl_eth0>:<port>/udp` is
                // also bound/DNATed inside WSL when the primary bind was loopback
                // or IPv6-only.
                if let Some(eth0) = wsl_eth0 {
                    let eth0_str = eth0.to_string();
                    if bind_ip != "0.0.0.0"
                        && bind_ip != eth0_str
                        && !udp.iter().any(|(_, _, bip, p, _, _)| *p == port && (bip == "0.0.0.0" || bip == &eth0_str))
                        && let Ok(aux_fd) = bind_socket(SocketAddr::new(IpAddr::V4(eth0), port), true)
                    {
                        let aux = UdpSocket::from(aux_fd);
                        let _ = aux.set_nonblocking(true);
                        udp.push((b.clone(), None, eth0_str, port, false, aux));
                    }
                }
                continue;
            }
            let l = TcpListener::from(sock);
            l.set_nonblocking(true)?;
            port = l.local_addr()?.port();
            listeners.push((b.clone(), Some(ip.clone()), bind_ip.clone(), port, loopback_only, l));
            if let Some(eth0) = wsl_eth0 {
                let eth0_str = eth0.to_string();
                if ip == "::"
                    && !listeners.iter().any(|(_, _, bip, p, _, _)| *p == port && (bip == "0.0.0.0" || bip == &eth0_str))
                    && let Ok(aux_fd) = bind_socket(SocketAddr::new(IpAddr::V4(eth0), port), false)
                {
                    let aux = TcpListener::from(aux_fd);
                    let _ = aux.set_nonblocking(true);
                    listeners.push((b.clone(), None, eth0_str, port, false, aux));
                }
            }
        }
    }
    let publish_id = publish_key(id);
    let mut bound_sockets: Vec<(String, String, u16)> = Vec::with_capacity(listeners.len() + udp.len());
    for (b, _, bind_ip, port, ..) in &listeners {
        bound_sockets.push((b.proto.clone(), bind_ip.clone(), *port));
    }
    for (b, _, bind_ip, port, ..) in &udp {
        bound_sockets.push((b.proto.clone(), bind_ip.clone(), *port));
    }
    let mut fw = Forwards {
        wake: Vec::new(),
        threads: Vec::new(),
        kernel: None,
        nat: None,
        loopback: None,
        host_port_53: None,
        bound: Vec::new(),
        bound_sockets,
        target_ip,
        #[cfg(test)]
        on_drop: None,
    };
    // On a Linux host the daemon shares the kernel with the containers, so
    // the kernel can rewrite the packets (nftables DNAT) instead of two
    // user-space relays copying every byte; that serves every address but
    // loopback. The listeners below relay the rest (and everything when the
    // host firewall blocks kernel FORWARD, #649).
    if cfg!(target_os = "linux") && target_ip != [127, 0, 0, 1] {
        let res = publish_linux_host(
            &publish_id,
            target_ip,
            listeners,
            udp,
            |p| vm.publish(p),
            |pid| {
                let _ = vm.unpublish(pid);
            },
        );
        if let Some(e) = res.fallback_error {
            crate::diag::warn!("kernel port forwarding failed; relaying in user space", id = &id[..id.len().min(12)], error = e);
        } else {
            fw.bound.extend(res.kernel_bound);
            if res.any_published {
                fw.kernel = Some((vm.clone(), publish_id.clone(), res.kernel_tcp, res.kernel_udp));
            }
        }
        udp = res.relay_udp;
        listeners = res.relay_tcp;
    }
    for (b, rep_ip, _bind_ip, port, loopback_only, sock) in udp {
        let (wake_r, wake_w) = pipe()?;
        fw.wake.push(wake_w);
        let vm = vm.clone();
        let container_port = b.container_port;
        fw.threads.push(std::thread::Builder::new().name(format!("kiri-udp-{port}")).spawn(move || {
            udp_loop(&sock, &wake_r, &vm, target_ip, container_port, loopback_only);
        })?);
        if let Some(ip) = rep_ip {
            fw.bound.push((b, ip, port));
        }
    }
    // In the VM: the guest kernel forwards each TCP binding from a port of
    // its own on the NAT network. A target on loopback (or a VM booted without
    // shared NAT) stays relayed over vsock.
    let mut nat = vec![None; listeners.len()];
    if cfg!(target_os = "macos") && shared_nat_active() && target_ip != [127, 0, 0, 1] && !listeners.is_empty() {
        match publish_nat(&vm, &publish_id, &listeners.iter().map(|(b, ..)| b.container_port).collect::<Vec<_>>(), target_ip) {
            Ok((addrs, ports)) => {
                nat = addrs.into_iter().map(Some).collect();
                fw.nat = Some((vm.clone(), publish_id.clone(), ports));
            }
            Err(e) => crate::diag::warn!("NAT port forwarding unavailable; relaying over vsock", id = &id[..id.len().min(12)], error = e),
        }
    }
    // In the VM: a `--network host` container shares the VM's network, not
    // the Mac's, so the VM's 127.0.0.1 has none of these ports, and bridged
    // containers dialing a bridge gateway (`<gateway>:<host_port>`, #1352)
    // need DNAT in the VM kernel. Publish wildcard bindings with `0.0.0.0`
    // (loopback redirect + bridge-gateway DNAT) and explicit `127.0.0.1`
    // bindings with `127.0.0.1` (loopback redirect only, matching Docker).
    // A target on loopback is itself a host-network container.
    if cfg!(target_os = "macos") && target_ip != [127, 0, 0, 1] {
        let ports = vm_published_ports(listeners.iter().filter_map(|(b, rep_ip, _, port, _, _)| rep_ip.as_deref().map(|ip| (b.container_port, ip, *port))));
        let mut published = false;
        for (host_ip, to_port, host_port) in ports {
            let p = kiri_proto::Publish { id: &publish_id, udp: false, host_ip, host_port, to_ip: target_ip, to_port };
            match vm.publish(p) {
                Ok(()) => published = true,
                Err(e) => crate::diag::warn!("published port not reachable from containers via VM loopback or bridge gateway", port = host_port, error = e),
            }
        }
        if published {
            fw.loopback = Some((vm.clone(), publish_id.clone()));
        }
    }
    for ((b, rep_ip, _bind_ip, port, loopback_only, listener), nat) in listeners.into_iter().zip(nat) {
        let (wake_r, wake_w) = pipe()?;
        fw.wake.push(wake_w);
        let vm = vm.clone();
        let container_port = b.container_port;
        fw.threads.push(std::thread::Builder::new().name(format!("kiri-port-{port}")).spawn(move || {
            accept_loop(&listener, &wake_r, &vm, target_ip, container_port, nat, loopback_only);
        })?);
        if let Some(ip) = rep_ip {
            fw.bound.push((b, ip, port));
        }
    }
    if binds_host_dns_port(&fw.bound) {
        fw.host_port_53 = Some(HostPort53Guard::acquire());
    }
    Ok(fw)
}

/// The TCP ports `(host_ip, container_port, host_port)` published into the
/// macOS VM: wildcard bindings (`""`, `"0.0.0.0"`) use `[0, 0, 0, 0]` so both
/// `--network host` loopback (`127.0.0.1` / `::1`) and bridged containers
/// dialing a bridge gateway (`<gateway>:<host_port>`, #1352) reach the
/// container; explicit `"127.0.0.1"` bindings use `[127, 0, 0, 1]` so only
/// loopback reaches them, matching Docker Engine.
fn vm_published_ports<'a>(bound: impl Iterator<Item = (u16, &'a str, u16)>) -> Vec<([u8; 4], u16, u16)> {
    let mut out: Vec<([u8; 4], u16, u16)> = Vec::new();
    for (container_port, ip, port) in bound {
        let host_ip = match ip {
            "" | "0.0.0.0" => [0, 0, 0, 0],
            "127.0.0.1" => [127, 0, 0, 1],
            _ => continue,
        };
        if let Some(existing) = out.iter_mut().find(|(_, _, p)| *p == port) {
            if host_ip == [0, 0, 0, 0] {
                existing.0 = [0, 0, 0, 0];
            }
        } else {
            out.push((host_ip, container_port, port));
        }
    }
    out
}

/// The TCP ports (container port, port bound on the Mac) that are on the
/// Mac's loopback: bound on 127.0.0.1 or on every IPv4 address, once each.
/// A port on one other address, or on IPv6 only, is not.
#[cfg(test)]
fn loopback_ports<'a>(bound: impl Iterator<Item = (u16, &'a str, u16)>) -> Vec<(u16, u16)> {
    vm_published_ports(bound).into_iter().map(|(_, c, p)| (c, p)).collect()
}

/// Asks the agent to forward a guest port to each container port, from the
/// Mac only; returns the address the Mac dials for each. All or nothing.
fn publish_nat(vm: &VmLink, id: &str, container_ports: &[u16], target_ip: [u8; 4]) -> io::Result<(Vec<SocketAddr>, Vec<NatPort>)> {
    check_open_endpoint(target_ip, false, &current_internal_subnets())?;
    let (guest_ip, gateway) = vm.uplink()?;
    set_vm_subnet(gateway, VM_UPLINK_PREFIX);
    let mut addrs = Vec::with_capacity(container_ports.len());
    let mut ports = Vec::with_capacity(container_ports.len());
    for &to_port in container_ports {
        let Some(p) = nat_port() else {
            let _ = vm.unpublish(id);
            return Err(io::Error::other("no free guest port"));
        };
        let publish = kiri_proto::Publish { id, udp: false, host_ip: guest_ip, host_port: p.0, to_ip: target_ip, to_port };
        if let Err(e) = vm.publish(publish) {
            let _ = vm.unpublish(id);
            return Err(e);
        }
        addrs.push(SocketAddr::from((guest_ip, p.0)));
        ports.push(p);
    }
    Ok((addrs, ports))
}

/// One client address's session: a stream into the guest relay.
struct UdpSession {
    to_guest: std::fs::File,
    last: Instant,
    reader: JoinHandle<()>,
    // Keeps the connection open until the session ends.
    _guest: Option<kiri_vmm::VsockStream>,
}

impl UdpSession {
    fn close(self) {
        // SAFETY: shutting down a socket we own wakes the reader with EOF.
        unsafe { libc::shutdown(self.to_guest.as_raw_fd(), libc::SHUT_RDWR) };
        let _ = self.reader.join();
    }
}

fn udp_idle_timeout(host_port: u16, container_port: u16) -> Duration {
    if host_port == 53 || container_port == 53 { UDP_DNS_IDLE } else { UDP_IDLE }
}

/// Datagrams from each client go to the container over its own session;
/// replies come back to that client. Quiet sessions close.
fn udp_loop(sock: &UdpSocket, wake: &OwnedFd, vm: &Arc<VmLink>, ip: [u8; 4], port: u16, loopback_only: bool) {
    let host_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    udp_loop_with(sock, wake, loopback_only, udp_idle_timeout(host_port, port), |s, peer| {
        open_udp_session(s, vm, ip, port, peer)
    });
}

fn udp_loop_with(
    sock: &UdpSocket,
    wake: &OwnedFd,
    loopback_only: bool,
    idle: Duration,
    mut open_session: impl FnMut(&UdpSocket, SocketAddr) -> io::Result<UdpSession>,
) {
    if cfg!(target_os = "macos") && loopback_only {
        let is_v6 = sock.local_addr().is_ok_and(|a| a.is_ipv6());
        let _ = bind_loopback_interface(sock.as_raw_fd(), is_v6);
    }
    let poll_ms = (idle.as_millis() / 2).clamp(100, 5_000) as libc::c_int;
    let mut sessions: std::collections::HashMap<SocketAddr, UdpSession> = std::collections::HashMap::new();
    let mut buf = vec![0u8; 65_536];
    loop {
        let mut fds = [
            libc::pollfd {
                fd: sock.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: polling two descriptors we own; wake up now and then to reap.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, poll_ms) };
        if n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            break;
        }
        if fds[1].revents != 0 {
            break; // the container stopped
        }
        while let Ok((len, peer)) = sock.recv_from(&mut buf) {
            if !peer_allowed(peer.ip(), loopback_only) {
                continue;
            }
            if !sessions.contains_key(&peer) {
                // Cap sessions so a source-spoofing flood cannot exhaust
                // threads and guest connections; drop the oldest to make room.
                if sessions.len() >= 1024 {
                    if let Some(old) = sessions.iter().min_by_key(|(_, s)| s.last).map(|(p, _)| *p) {
                        if let Some(s) = sessions.remove(&old) {
                            s.close();
                        }
                    }
                }
                match open_session(sock, peer) {
                    Ok(s) => {
                        sessions.insert(peer, s);
                    }
                    Err(_) => continue,
                }
            }
            let s = sessions.get_mut(&peer).expect("just inserted");
            s.last = Instant::now();
            let mut frame = Vec::with_capacity(len + 2);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
            frame.extend_from_slice(&buf[..len]);
            if s.to_guest.write_all(&frame).is_err() {
                if let Some(s) = sessions.remove(&peer) {
                    s.close();
                }
            }
        }
        let idle_peers: Vec<SocketAddr> = sessions.iter().filter(|(_, s)| s.last.elapsed() >= idle || s.reader.is_finished()).map(|(a, _)| *a).collect();
        for a in idle_peers {
            if let Some(s) = sessions.remove(&a) {
                s.close();
            }
        }
    }
    for (_, s) in sessions.drain() {
        s.close();
    }
}

fn open_udp_session(sock: &UdpSocket, vm: &VmLink, ip: [u8; 4], port: u16, peer: SocketAddr) -> io::Result<UdpSession> {
    check_open_endpoint(ip, false, &current_internal_subnets())?;
    let guest = vm.connect(UDP_RELAY_PORT)?;
    let mut to_guest = std::fs::File::from(guest.fd.try_clone()?);
    let mut header = [0u8; 6];
    header[..4].copy_from_slice(&ip);
    header[4..].copy_from_slice(&port.to_be_bytes());
    to_guest.write_all(&header)?;
    let mut from_guest = std::fs::File::from(guest.fd.try_clone()?);
    // A clone shares the socket (and its non-blocking mode); a send to a
    // client rarely has to wait, and a dropped reply is UDP's to lose.
    let reply = sock.try_clone()?;
    let reader = std::thread::Builder::new().name("kiri-udp-reply".into()).spawn(move || {
        let mut len = [0u8; 2];
        let mut data = vec![0u8; 65_536];
        while from_guest.read_exact(&mut len).is_ok() {
            let n = u16::from_be_bytes(len) as usize;
            if from_guest.read_exact(&mut data[..n]).is_err() {
                break;
            }
            let _ = reply.send_to(&data[..n], peer);
        }
    })?;
    Ok(UdpSession {
        to_guest,
        last: Instant::now(),
        reader,
        _guest: Some(guest),
    })
}

fn accept_loop(listener: &TcpListener, wake: &OwnedFd, vm: &Arc<VmLink>, ip: [u8; 4], port: u16, nat: Option<SocketAddr>, loopback_only: bool) {
    loop {
        let mut fds = [
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: polling two descriptors we own.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if fds[1].revents != 0 {
            return; // the container stopped
        }
        while let Ok((client, from)) = listener.accept() {
            if !peer_allowed(from.ip(), loopback_only)
                || (loopback_only && !client.local_addr().is_ok_and(|a| peer_allowed(a.ip(), true)))
            {
                continue;
            }
            let Some(permit) = tcp_permit(from.ip()) else {
                continue;
            };
            let vm = vm.clone();
            spawn_relay("kiri-conn", move || {
                // Held until the connection is done.
                let _permit = permit;
                if let Err(e) = relay(client, &vm, ip, port, nat) {
                    relay_failed(port, &e);
                }
            });
        }
    }
}

/// One client connection: a vsock stream to the agent, the target address,
/// then bytes both ways until both sides are done.
/// A vsock stream to the guest relay, already pointed at `ip:port`.
pub fn open_relay(vm: &VmLink, ip: [u8; 4], port: u16) -> io::Result<kiri_vmm::VsockStream> {
    let guest = vm.connect(RELAY_PORT)?;
    let mut header = [0u8; 6];
    header[..4].copy_from_slice(&ip);
    header[4..].copy_from_slice(&port.to_be_bytes());
    std::fs::File::from(guest.fd.try_clone()?).write_all(&header)?;
    Ok(guest)
}

/// Dials the agent's framed port. `None` for an older agent, which has none:
/// one that refuses every try and never took one. An agent that has taken one
/// is only busy, and is never left for the port that can lose a reply's end.
fn dial_framed<T>(seen: &AtomicBool, none: &AtomicBool, mut connect: impl FnMut() -> io::Result<T>) -> io::Result<Option<T>> {
    // `seen` wins: in a first burst, one dial can give up just before another is taken.
    if none.load(Ordering::Relaxed) && !seen.load(Ordering::Relaxed) {
        return Ok(None);
    }
    let mut waits = REFUSED_WAITS.iter();
    loop {
        match connect() {
            Ok(guest) => {
                seen.store(true, Ordering::Relaxed);
                return Ok(Some(guest));
            }
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => match waits.next() {
                Some(wait) => std::thread::sleep(*wait),
                None if seen.load(Ordering::Relaxed) => return Err(e),
                None => {
                    none.store(true, Ordering::Relaxed);
                    return Ok(None);
                }
            },
            Err(e) => return Err(e),
        }
    }
}

/// `open_relay` on the agent's framed port, where it has one; true if so.
fn open_framed_relay(vm: &VmLink, ip: [u8; 4], port: u16) -> io::Result<(kiri_vmm::VsockStream, bool)> {
    check_open_endpoint(ip, false, &current_internal_subnets())?;
    let Some(guest) = dial_framed(&FRAMED_RELAY_SEEN, &NO_FRAMED_RELAY, || vm.connect(RELAY_FRAMED_PORT))? else {
        return Ok((open_relay(vm, ip, port)?, false));
    };
    let mut header = [0u8; 6];
    header[..4].copy_from_slice(&ip);
    header[4..].copy_from_slice(&port.to_be_bytes());
    std::fs::File::from(guest.fd.try_clone()?).write_all(&header)?;
    Ok((guest, true))
}

#[derive(Debug)]
enum RelayTarget<N, V> {
    Nat(N),
    Vsock(V),
}

#[allow(clippy::too_many_arguments)]
fn dial_relay_target_with<N, V>(
    ip: [u8; 4],
    target_internal: bool,
    internal_subnets: &[([u8; 4], u8)],
    nat: Option<SocketAddr>,
    shared_nat: bool,
    nat_state: &NatFallbackState,
    now: Instant,
    has_nat_budget: impl FnOnce() -> bool,
    mut connect_nat: impl FnMut(SocketAddr) -> io::Result<N>,
    mut open_vsock: impl FnMut([u8; 4]) -> io::Result<V>,
    mut on_nat_unreachable: impl FnMut(bool, SocketAddr, &io::Error),
) -> io::Result<RelayTarget<N, V>> {
    check_open_endpoint(ip, target_internal, internal_subnets)?;
    if let Some(addr) = nat.filter(|_| shared_nat && nat_state.usable_at(now) && has_nat_budget()) {
        match connect_nat(addr) {
            Ok(guest) => {
                nat_state.timeouts.store(0, Ordering::Relaxed);
                nat_state.down.store(false, Ordering::Relaxed);
                return Ok(RelayTarget::Nat(guest));
            }
            // Refused is the container (not listening yet), and vsock gets
            // the same answer; no route is the network itself, and so is no
            // answer twice running. This connection goes over vsock either way.
            Err(e) if e.kind() != io::ErrorKind::ConnectionRefused => {
                let timed_out = e.kind() == io::ErrorKind::TimedOut;
                if !timed_out || nat_state.timeouts.fetch_add(1, Ordering::Relaxed) >= 1 {
                    nat_state.timeouts.store(0, Ordering::Relaxed);
                    *nat_state.down_until.lock().unwrap_or_else(|e| e.into_inner()) = Some(now + NAT_RETRY);
                    // Only log on the transition from reachable to unreachable:
                    // concurrent in-flight connections and repeated 30 s retries
                    // while still down do not repeat the line (#1428).
                    if !nat_state.down.swap(true, Ordering::Relaxed) {
                        let already_warned = nat_state.warned.swap(true, Ordering::Relaxed);
                        on_nat_unreachable(already_warned, addr, &e);
                    }
                }
            }
            Err(_) => {}
        }
    }
    open_vsock(ip).map(RelayTarget::Vsock)
}

fn relay(client: TcpStream, vm: &VmLink, ip: [u8; 4], port: u16, nat: Option<SocketAddr>) -> io::Result<()> {
    let internal_subnets = current_internal_subnets();
    check_open_endpoint(ip, false, &internal_subnets)?;
    // A client gone already fails here: a Mac's setsockopt(2) returns EINVAL
    // once the peer has reset. Nothing to relay, and nothing wrong with Kiri.
    if let Err(e) = client.set_nonblocking(false).and_then(|()| relayed_tcp(&client)) {
        crate::diag::debug!("published port client left before its connection was relayed", port = port, error = e);
        return Ok(());
    }
    // A Linux host reaches the container's address itself.
    if cfg!(target_os = "linux") {
        return relay_direct(client, ip, port);
    }
    let (guest, framed) = match dial_relay_target_with(
        ip,
        false,
        &internal_subnets,
        nat,
        shared_nat_active(),
        &NAT_STATE,
        Instant::now(),
        nat_budget,
        |addr| TcpStream::connect_timeout(&addr, NAT_CONNECT),
        |target_ip| open_framed_relay(vm, target_ip, port).map_err(vm_relay_refused),
        |already_warned, addr, e| {
            // Once a run as a warning, with what usually causes it;
            // each retry after that only notes it.
            if already_warned {
                crate::diag::info!("the VM's NAT network is still unreachable; published ports keep going over vsock", to = addr, error = e);
            } else {
                crate::diag::warn!("the VM's NAT network is unreachable, so published ports go over vsock (they still work); a VPN, or Kiri not allowed under Local Network in Privacy & Security, usually causes this", to = addr, error = e);
            }
        },
    )? {
        RelayTarget::Nat(guest) => return relay_tcp(client, guest),
        RelayTarget::Vsock(pair) => pair,
    };
    vsock_stall(guest.fd.as_raw_fd())?;
    let mut to_guest = std::fs::File::from(guest.fd.try_clone()?);
    let mut from_guest = std::fs::File::from(guest.fd.try_clone()?);
    let mut client_read = client.try_clone()?;
    let mut client_write = client;
    let up = std::thread::Builder::new().name("kiri-conn-up".into()).spawn(move || {
        let how = match pass_on(copy(&mut client_read, &mut to_guest)) {
            Shutdown::Write => libc::SHUT_WR,
            _ => libc::SHUT_RDWR,
        };
        // SAFETY: shutting down a socket we own.
        unsafe { libc::shutdown(to_guest.as_raw_fd(), how) };
    })?;
    let down = if framed { copy_frames(&mut from_guest, &mut client_write) } else { copy(&mut from_guest, &mut client_write) };
    let _ = client_write.shutdown(pass_on(down));
    let _ = up.join();
    // `guest` drops here: the vsock connection is released on the VM's queue.
    drop(guest);
    Ok(())
}

/// A client connection passed on over the NAT network: two sockets, with
/// each half-close passed on.
fn relay_tcp(client: TcpStream, guest: TcpStream) -> io::Result<()> {
    relayed_tcp(&guest)?;
    let (mut client_read, mut guest_write) = (client.try_clone()?, guest.try_clone()?);
    let up = std::thread::Builder::new().name("kiri-conn-up".into()).spawn(move || {
        let how = pass_on(copy(&mut client_read, &mut guest_write));
        let _ = guest_write.shutdown(how);
    })?;
    let (mut guest_read, mut client_write) = (guest, client);
    let how = pass_on(copy(&mut guest_read, &mut client_write));
    let _ = client_write.shutdown(how);
    let _ = up.join();
    Ok(())
}

/// How long a Linux host waits for a container to answer a connect: it is
/// on a local bridge, so it answers at once or refuses, unless it is busy.
const DIRECT_CONNECT: Duration = Duration::from_secs(2);
/// The pipe each spliced direction moves bytes through (Go's size, which
/// docker-proxy uses): fewer, larger system calls for a bulk transfer.
#[cfg(target_os = "linux")]
const SPLICE_PIPE: libc::c_int = 1 << 20;

/// Linux host: one client connection to the container's address, the bytes
/// moved by splice(2) through a pipe each way (never copied to user space),
/// one thread per direction, each half-close passed on.
fn relay_direct(client: TcpStream, ip: [u8; 4], port: u16) -> io::Result<()> {
    let target = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), DIRECT_CONNECT)?;
    relayed_tcp(&target)?;
    let (client_read, target_write) = (client.try_clone()?, target.try_clone()?);
    let up = std::thread::Builder::new().name("kiri-conn-up".into()).spawn(move || {
        let _ = target_write.shutdown(pass_on(splice_all(&client_read, &target_write)));
    })?;
    let _ = client.shutdown(pass_on(splice_all(&target, &client)));
    let _ = up.join();
    Ok(())
}

/// Moves everything `from` sends to `to` until its end (only a Linux host
/// relays directly; splice(2) is Linux's).
#[cfg(not(target_os = "linux"))]
fn splice_all(mut from: &TcpStream, mut to: &TcpStream) -> io::Result<()> {
    copy(&mut from, &mut to)
}

/// Moves everything `from` sends to `to` until its end, through a pipe.
#[cfg(target_os = "linux")]
fn splice_all(from: &TcpStream, to: &TcpStream) -> io::Result<()> {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors pipe2 writes.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe2 succeeded, so both are fresh and ours.
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // A bigger pipe is an optimisation only; the default 64 KiB works too.
    // SAFETY: fcntl on a pipe we own.
    let size = match unsafe { libc::fcntl(w.as_raw_fd(), libc::F_SETPIPE_SZ, SPLICE_PIPE) } {
        n if n > 0 => n as usize,
        _ => 64 * 1024,
    };
    let splice = |from: i32, to: i32, len: usize| loop {
        // SAFETY: splice between descriptors we own, no offsets.
        let n = unsafe { libc::splice(from, std::ptr::null_mut(), to, std::ptr::null_mut(), len, libc::SPLICE_F_MOVE) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    };
    loop {
        let n = splice(from.as_raw_fd(), w.as_raw_fd(), size)?;
        if n == 0 {
            return Ok(());
        }
        let mut left = n;
        while left > 0 {
            left -= splice(r.as_raw_fd(), to.as_raw_fd(), left)?;
        }
    }
}

fn copy(from: &mut impl Read, to: &mut impl Write) -> io::Result<()> {
    let mut buf = vec![0u8; COPY_BUF];
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        to.write_all(&buf[..n])?;
        if n == buf.len() && buf.len() < COPY_BUF_MAX {
            buf.resize(buf.len() * 2, 0);
        }
    }
}

/// What the agent sends on `RELAY_FRAMED_PORT`: `u32 len | bytes` frames,
/// an empty one last.
#[derive(Default)]
struct Deframer {
    head: [u8; 4],
    have: usize,
    left: usize,
}

impl Deframer {
    /// Passes the payload in `data` on to `to`; true once the end frame is in.
    fn feed(&mut self, mut data: &[u8], to: &mut impl Write) -> io::Result<bool> {
        while !data.is_empty() {
            if self.left > 0 {
                let n = self.left.min(data.len());
                to.write_all(&data[..n])?;
                self.left -= n;
                data = &data[n..];
                continue;
            }
            let n = (4 - self.have).min(data.len());
            self.head[self.have..self.have + n].copy_from_slice(&data[..n]);
            self.have += n;
            data = &data[n..];
            if self.have == 4 {
                self.have = 0;
                self.left = u32::from_be_bytes(self.head) as usize;
                if self.left == 0 {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

/// `copy` from a framed relay, up to its end frame (or the stream's end).
fn copy_frames(from: &mut impl Read, to: &mut impl Write) -> io::Result<()> {
    let mut buf = vec![0u8; COPY_BUF];
    let mut frames = Deframer::default();
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 || frames.feed(&buf[..n], to)? {
            return Ok(());
        }
        if n == buf.len() && buf.len() < COPY_BUF_MAX {
            buf.resize(buf.len() * 2, 0);
        }
    }
}

/// How a relay direction's end reaches the other socket. An end of stream is
/// a half-close, passed on as one. A failure (keepalive found the peer gone,
/// a write stalled) closes the other socket both ways, which also wakes the
/// opposite direction: with no read deadline it would otherwise wait on a
/// quiet peer forever, holding the session.
fn pass_on(copied: io::Result<()>) -> Shutdown {
    if copied.is_ok() { Shutdown::Write } else { Shutdown::Both }
}

/// Either end of a relayed TCP connection: no read deadline, a write one, and
/// keepalive.
fn relayed_tcp(s: &TcpStream) -> io::Result<()> {
    s.set_nodelay(true)?;
    s.set_write_timeout(Some(TCP_STALL))?;
    #[cfg(target_os = "macos")]
    let idle = libc::TCP_KEEPALIVE;
    #[cfg(not(target_os = "macos"))]
    let idle = libc::TCP_KEEPIDLE;
    let fd = s.as_raw_fd();
    let set = |level, name, v: libc::c_int| {
        // SAFETY: setting an int option on a socket we own, from a local.
        let r = unsafe { libc::setsockopt(fd, level, name, (&v as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t) };
        if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    };
    set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
    set(libc::IPPROTO_TCP, idle, KEEPALIVE_IDLE.as_secs() as _)?;
    set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, KEEPALIVE_INTERVAL.as_secs() as _)?;
    set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, KEEPALIVE_PROBES)
}

/// The vsock end: no read deadline, so a quiet connection stays (#388). The
/// client's end has keepalive; when it fails, the relay ends this one too.
fn vsock_stall(fd: std::os::fd::RawFd) -> io::Result<()> {
    let timeout = libc::timeval {
        tv_sec: TCP_STALL.as_secs() as _,
        tv_usec: 0,
    };
    // SAFETY: timeout is valid for the duration of the call on an owned socket.
    let result = unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDTIMEO, (&timeout as *const libc::timeval).cast(), std::mem::size_of::<libc::timeval>() as libc::socklen_t) };
    if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// What containers reach as `host.docker.internal`.
pub const HOST_ADDR: &str = "198.19.248.254";
/// vsock port the guest dials for host-bound connections.
pub const HOST_BOUND_PORT: u32 = 1026;

/// One host-bound connection from a container: the guest sends
/// `ip[4] port[2]` (always 127.0.0.1 today), and we connect to the Mac's
/// loopback at that port.
pub fn serve_host_bound(stream: kiri_vmm::VsockStream) {
    let Some(permit) = tcp_permit(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)) else {
        shutdown_fd(stream.fd.as_raw_fd(), libc::SHUT_RDWR);
        drop(stream);
        return;
    };
    spawn_relay("kiri-host-bound", move || {
        let _permit = permit;
        let _ = host_bound(stream);
    });
}

fn host_bound(stream: kiri_vmm::VsockStream) -> io::Result<()> {
    let res = host_bound_fd(stream.fd.as_raw_fd(), super::domains::routes, host_loopback(), |p| super::mirror::port() == Some(p));
    shutdown_fd(stream.fd.as_raw_fd(), libc::SHUT_RDWR);
    drop(stream);
    res
}

fn host_bound_fd(
    guest_fd: std::os::fd::RawFd,
    router: impl Fn(u16) -> bool,
    loopback_on: bool,
    kiris_own: impl Fn(u16) -> bool,
) -> io::Result<()> {
    let mut header = [0u8; 6];
    read_exact_timeout(guest_fd, &mut header, EGRESS_CONNECT)?;
    let port = host_bound_port(header, router, loopback_on, kiris_own)?;
    // Refused or unreachable: dropping closes the container's connection,
    // which is what it would see from a real host too.
    let target = dial_loopback(port)?;
    relayed_tcp(&target)?;
    relay_guest_target(guest_fd, target.as_raw_fd())
}

/// The port of the Mac's loopback that a host-bound session (TCP or UDP)
/// asks for with its `ip[4] port[2]` header, if it is relayed at all.
fn host_bound_port(header: [u8; 6], router: impl Fn(u16) -> bool, loopback_on: bool, kiris_own: impl Fn(u16) -> bool) -> io::Result<u16> {
    let ip = std::net::Ipv4Addr::new(header[0], header[1], header[2], header[3]);
    let port = u16::from_be_bytes([header[4], header[5]]);
    if !host_bound_allowed(ip, port, router) {
        crate::diag::warn!("refused a host-bound connection; only 127.0.0.1 is relayed, and never to a container-domain router", to = format!("{ip}:{port}"));
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "not relayed"));
    }
    if !loopback_relayed(loopback_on, port, kiris_own) {
        // Once a daemon: a CI job probing host.docker.internal would fill the log.
        if !LOOPBACK_REFUSAL_LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            crate::diag::info!("refused a container's connection to this Mac's loopback: KIRI_HOST_LOOPBACK is off (logged once)", port = port);
        }
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "host loopback is off"));
    }
    Ok(port)
}

/// vsock port the guest dials for each host-bound UDP session, one per
/// client address (see [`serve_host_udp`]).
pub const HOST_UDP_PORT: u32 = kiri_proto::HOST_UDP_PORT;
/// The largest datagram an IPv4 socket takes.
const MAX_HOST_DATAGRAM: usize = 65_507;
/// Framed replies waiting for the guest, or datagrams waiting for the
/// service, past which the relay stops reading that side.
const HOST_UDP_BACKLOG: usize = 256 * 1024;

/// One host-bound UDP session from a container: the guest sends the same
/// `ip[4] port[2]` header as for a connection, then datagrams framed
/// `u16 len | bytes` both ways, one stream per client address. Replies go
/// back on that stream, so the client hears from the address it dialled.
/// A session quiet for as long as one on a published port ends here: the
/// stream's end closes the guest's side.
pub fn serve_host_udp(stream: kiri_vmm::VsockStream) {
    let Some(permit) = tcp_permit(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)) else {
        shutdown_fd(stream.fd.as_raw_fd(), libc::SHUT_RDWR);
        drop(stream);
        return;
    };
    spawn_relay("kiri-host-udp", move || {
        let _permit = permit;
        let _ = host_udp(stream);
    });
}

fn host_udp(stream: kiri_vmm::VsockStream) -> io::Result<()> {
    // The build mirror is TCP-only; UDP never bypasses KIRI_HOST_LOOPBACK=off.
    let res = host_udp_fd(stream.fd.as_raw_fd(), super::domains::routes, host_loopback(), |_| false, loopback_udp);
    shutdown_fd(stream.fd.as_raw_fd(), libc::SHUT_RDWR);
    drop(stream);
    res
}

fn host_udp_fd(
    guest_fd: std::os::fd::RawFd,
    router: impl Fn(u16) -> bool,
    loopback_on: bool,
    kiris_own: impl Fn(u16) -> bool,
    mut dial: impl FnMut(u16, bool) -> io::Result<std::net::UdpSocket>,
) -> io::Result<()> {
    let mut header = [0u8; 6];
    read_exact_timeout(guest_fd, &mut header, EGRESS_CONNECT)?;
    let port = host_bound_port(header, router, loopback_on, kiris_own)?;
    if port == HOST_BOUND_PORT as u16 || port == HOST_UDP_PORT as u16 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "reserved relay port"));
    }
    let mut udp = dial(port, false)?;
    udp.set_nonblocking(true)?;
    relay_host_udp(guest_fd, &mut udp, port, udp_idle_timeout(port, port), &mut dial)
}

/// A socket to talk to the Mac's loopback at `port`: IPv4, or `::1` for a
/// server on IPv6 only (#258).
fn loopback_udp(port: u16, v6: bool) -> io::Result<std::net::UdpSocket> {
    let (local, service) = if v6 {
        (std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)), std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)))
    } else {
        (std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)), std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)))
    };
    connected_udp(local, service)
}

/// A UDP socket bound to `local` and connected to `service`: it sends there
/// and takes replies from there only.
fn connected_udp(local: std::net::SocketAddr, service: std::net::SocketAddr) -> io::Result<std::net::UdpSocket> {
    let s = std::net::UdpSocket::bind(local)?;
    s.connect(service)?;
    Ok(s)
}

/// Nothing listens at the address of a connected UDP socket: a later ICMP
/// port unreachable, read back as an error of the socket.
fn port_unreachable(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::ConnectionRefused
}

/// The socket's buffers are full; the datagram goes out when it is writable.
fn send_later(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::ENOBUFS)
}

/// Moves a session that was refused on 127.0.0.1 to `::1` (a server on IPv6
/// only, #258), once. UDP has no connect to fail, so this is learned from
/// the datagram before the switch: that one is lost.
fn to_ipv6(
    udp: &mut std::net::UdpSocket,
    v6: &mut bool,
    port: u16,
    dial: &mut impl FnMut(u16, bool) -> io::Result<std::net::UdpSocket>,
) -> io::Result<bool> {
    if *v6 {
        return Ok(false);
    }
    let next = dial(port, true)?;
    next.set_nonblocking(true)?;
    *udp = next;
    *v6 = true;
    Ok(true)
}

/// The session: datagrams from the guest stream to the loopback service,
/// replies back, until the guest ends the stream or nothing has moved for
/// `idle`, as long as a published port's session waits.
fn relay_host_udp(
    guest_fd: std::os::fd::RawFd,
    udp: &mut std::net::UdpSocket,
    port: u16,
    idle: Duration,
    dial: &mut impl FnMut(u16, bool) -> io::Result<std::net::UdpSocket>,
) -> io::Result<()> {
    set_nonblocking_cloexec(guest_fd)?;
    let poll_ms = (idle.as_millis() / 2).clamp(100, 5_000) as libc::c_int;
    let mut last = Instant::now();
    let mut from_guest: Vec<u8> = Vec::with_capacity(2 + MAX_HOST_DATAGRAM);
    let mut waiting: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
    let mut waiting_bytes: usize = 0;
    let mut to_guest: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; MAX_HOST_DATAGRAM];
    let mut v6 = false;
    loop {
        let can_queue_more = waiting.len() < 64 && waiting_bytes < HOST_UDP_BACKLOG;
        let can_queue_buffered = can_queue_more
            && from_guest.len() >= 2
            && {
                let len = u16::from_be_bytes([from_guest[0], from_guest[1]]) as usize;
                len > MAX_HOST_DATAGRAM
                    || (from_guest.len() >= 2 + len && (waiting.is_empty() || waiting_bytes + len <= HOST_UDP_BACKLOG))
            };
        let can_read_guest = can_queue_more && from_guest.len() < HOST_UDP_BACKLOG;
        let can_read_udp = to_guest.len() + 2 + MAX_HOST_DATAGRAM <= HOST_UDP_BACKLOG;
        let mut fds = [
            libc::pollfd {
                fd: guest_fd,
                events: (if can_read_guest { libc::POLLIN } else { 0 }) | if to_guest.is_empty() { 0 } else { libc::POLLOUT },
                revents: 0,
            },
            libc::pollfd {
                fd: udp.as_raw_fd(),
                events: (if can_read_udp { libc::POLLIN } else { 0 }) | if waiting.is_empty() { 0 } else { libc::POLLOUT },
                revents: 0,
            },
        ];
        let timeout = if can_queue_buffered { 0 } else { poll_ms };
        // SAFETY: polling two descriptors we own; waking now and then to reap.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
            continue;
        }
        if last.elapsed() >= idle {
            return Ok(()); // the client went away: closing the stream ends its guest session
        }
        let mut moved = false;
        if !v6 && udp.take_error()?.is_some_and(|e| port_unreachable(&e)) {
            to_ipv6(udp, &mut v6, port, dial)?;
            fds[1].revents = 0;
        }
        // The service's replies, framed for the guest (strictly bounded by HOST_UDP_BACKLOG).
        while to_guest.len() + 2 + MAX_HOST_DATAGRAM <= HOST_UDP_BACKLOG && fds[1].revents & libc::POLLIN != 0 {
            match udp.recv(&mut buf) {
                Ok(n) => {
                    to_guest.extend_from_slice(&(n as u16).to_be_bytes());
                    to_guest.extend_from_slice(&buf[..n]);
                    moved = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if port_unreachable(&e) => {
                    let _ = to_ipv6(udp, &mut v6, port, dial)?;
                    break;
                }
                // An ICMP the socket reports as another error: nothing to pass on.
                Err(_) => break,
            }
        }
        if !to_guest.is_empty() && fds[0].revents & libc::POLLOUT != 0 {
            // SAFETY: writing from a buffer we own to a descriptor we own.
            match unsafe { libc::write(guest_fd, to_guest.as_ptr().cast(), to_guest.len()) } {
                n if n > 0 => {
                    to_guest.drain(..n as usize);
                }
                -1 if send_later(&io::Error::last_os_error()) || io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
                _ => return Err(io::Error::last_os_error()),
            }
        }
        // The client's datagrams: each frame is one, bounded in both count and bytes.
        if fds[0].revents & libc::POLLIN != 0 && can_read_guest {
            // SAFETY: reading into a buffer we own.
            let n = unsafe { libc::read(guest_fd, buf.as_mut_ptr().cast(), buf.len()) };
            match n {
                0 => return Ok(()), // the guest ended the session
                -1 => {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::WouldBlock && e.kind() != io::ErrorKind::Interrupted {
                        return Err(e);
                    }
                }
                n => from_guest.extend_from_slice(&buf[..n as usize]),
            }
        }
        while waiting.len() < 64 && waiting_bytes < HOST_UDP_BACKLOG && from_guest.len() >= 2 {
            let len = u16::from_be_bytes([from_guest[0], from_guest[1]]) as usize;
            if len > MAX_HOST_DATAGRAM {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "datagram frame exceeds IPv4 UDP limit"));
            }
            if waiting_bytes + len > HOST_UDP_BACKLOG && !waiting.is_empty() {
                break;
            }
            if from_guest.len() < 2 + len {
                break;
            }
            waiting_bytes += len;
            waiting.push_back(from_guest[2..2 + len].to_vec());
            from_guest.drain(..2 + len);
        }
        while let Some(d) = waiting.front() {
            match udp.send(d) {
                Ok(_) => {
                    waiting_bytes -= d.len();
                    waiting.pop_front();
                    moved = true;
                }
                Err(e) if send_later(&e) => break,
                Err(e) if port_unreachable(&e) => {
                    if !to_ipv6(udp, &mut v6, port, dial)? {
                        // Already on IPv6 and still refused: drop this datagram as UDP may.
                        waiting_bytes -= d.len();
                        waiting.pop_front();
                    }
                }
                // Too long for the socket, or a socket error past saving: dropped, as UDP may.
                Err(_) => {
                    waiting_bytes -= d.len();
                    waiting.pop_front();
                }
            }
        }
        if moved {
            last = Instant::now();
        }
    }
}

/// The Mac's loopback at `port`: IPv4, then IPv6 for a server on `::1` only (#258).
fn dial_loopback(port: u16) -> io::Result<TcpStream> {
    let v4 = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    match TcpStream::connect_timeout(&v4, EGRESS_CONNECT) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == io::ErrorKind::TimedOut => Err(e),
        Err(e) => {
            let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
            TcpStream::connect_timeout(&v6, EGRESS_CONNECT).map_err(|_| e)
        }
    }
}

/// Whether containers reach this Mac's loopback through `host.docker.internal`
/// (`host.kiri.internal`, `host-gateway`). On by default, as with Docker
/// Desktop and OrbStack (#258). `KIRI_HOST_LOOPBACK=off` (or `0`, `false`,
/// `no`) in the daemon's environment turns it off, for workloads that must
/// not reach the services listening on 127.0.0.1 and ::1, such as CI jobs
/// (#995): pf can't stop the engine's own connections there, since macOS
/// skips lo0 while a VM runs. Read once, when the daemon starts.
pub fn host_loopback() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| host_loopback_from(std::env::var("KIRI_HOST_LOOPBACK").ok().as_deref()))
}

/// `KIRI_HOST_LOOPBACK`'s value: only an explicit off turns it off, so a
/// typo leaves Kiri as it was.
fn host_loopback_from(v: Option<&str>) -> bool {
    !v.map(str::trim).is_some_and(|v| ["off", "0", "false", "no"].iter().any(|o| v.eq_ignore_ascii_case(o)))
}

static LOOPBACK_REFUSAL_LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether a host-bound connection to `port` is relayed to the Mac's
/// loopback. With it off, only Kiri's own server there is: the image
/// mirror builds pull through (token-checked, and the engine's own).
fn loopback_relayed(on: bool, port: u16, kiris_own: impl Fn(u16) -> bool) -> bool {
    on || kiris_own(port)
}

/// The guest's relay only ever asks for the Mac's loopback on a non-zero port;
/// anything else is a guest process speaking the protocol itself. A router's
/// port is refused too: it serves this Mac, and would take a container to any
/// container.
fn host_bound_allowed(ip: std::net::Ipv4Addr, port: u16, router: impl Fn(u16) -> bool) -> bool {
    ip == std::net::Ipv4Addr::LOCALHOST && port != 0 && !router(port)
}

/// How long an outbound host-dialed TCP connection waits to connect.
const EGRESS_CONNECT: Duration = Duration::from_secs(10);
/// Default macOS `VZNATNetworkDeviceAttachment` (`bridge100`) subnet.
pub const DEFAULT_VM_SUBNET: ([u8; 4], u8) = ([192, 168, 64, 0], 24);
/// RFC 2544 benchmarking range used as a synthetic Fake-IP pool by macOS
/// security network extensions (#367).
pub const FAKE_IP_CIDR: ([u8; 4], u8) = ([198, 18, 0, 0], 15);
/// Prefix of the VM's NAT uplink: `VZNATNetworkDeviceAttachment` leases a /24.
pub const VM_UPLINK_PREFIX: u8 = 24;
/// Additional VM NAT bridge subnets learned at runtime (`bridge100`, guest
/// uplink), via `set_vm_subnet`.
static VM_SUBNETS: Mutex<Vec<([u8; 4], u8)>> = Mutex::new(Vec::new());

pub fn ipv4_mask(prefix: u8) -> u32 {
    let p = prefix.min(32);
    if p == 0 { 0 } else { u32::MAX << (32 - p) }
}

pub fn mask_ipv4(ip: [u8; 4], prefix: u8) -> [u8; 4] {
    (u32::from_be_bytes(ip) & ipv4_mask(prefix)).to_be_bytes()
}

pub fn cidr_contains(net: [u8; 4], prefix: u8, ip: [u8; 4]) -> bool {
    let mask = ipv4_mask(prefix);
    (u32::from_be_bytes(ip) & mask) == (u32::from_be_bytes(net) & mask)
}

/// Whether the host egress dialer may connect to `ip:port` on behalf of a
/// container. Rejects loopback (`127.0.0.0/8`), unspecified (`0.0.0.0/8`),
/// link-local (`169.254.0.0/16`), multicast and reserved (`224.0.0.0/4`,
/// `240.0.0.0/4`, broadcast), `host.docker.internal` (`198.19.248.254`),
/// port 0, and the VM's own NAT bridge subnet (`192.168.64.0/24` and any
/// subnet in `vm_subnets`).
pub fn egress_allowed(ip: std::net::Ipv4Addr, port: u16, vm_subnets: &[([u8; 4], u8)]) -> bool {
    let o = ip.octets();
    if port == 0
        || o[0] == 0
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || o[0] >= 224
        || o == [198, 19, 248, 254]
        || cidr_contains(DEFAULT_VM_SUBNET.0, DEFAULT_VM_SUBNET.1, o)
        || vm_subnets.iter().any(|&(net, prefix)| cidr_contains(net, prefix, o))
    {
        return false;
    }
    true
}

/// Records the VM's NAT uplink subnet, learned from the agent's `Uplink`
/// (its gateway is the Mac's side of the NAT network), so the host egress
/// dialer refuses it as it does `DEFAULT_VM_SUBNET` even when macOS picked
/// another bridge subnet.
pub fn set_vm_subnet(gateway: [u8; 4], prefix: u8) {
    let prefix = prefix.min(32);
    let net = (mask_ipv4(gateway, prefix), prefix);
    let mut subnets = VM_SUBNETS.lock().unwrap_or_else(|e| e.into_inner());
    if !subnets.contains(&net) {
        subnets.push(net);
    }
}

fn current_vm_subnets() -> Vec<([u8; 4], u8)> {
    VM_SUBNETS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Whether the host egress dialer may connect to `ip:port` now, given the VM
/// NAT subnets learned so far.
fn egress_target_allowed(ip: std::net::Ipv4Addr, port: u16) -> bool {
    egress_allowed(ip, port, &current_vm_subnets())
}

/// One outbound TCP connection redirected from a container to the host
/// dialer (`kiri_proto::EGRESS_TCP_PORT`): the guest sends `ip[4] port[2]`,
/// and the daemon dials it from the host process so macOS split-tunnel VPN
/// routes (`utun*`, `ipsec*`, `ppp*`, #319) and NetworkExtension socket
/// filters (#367, #616) carry the connection.
pub fn serve_egress(stream: kiri_vmm::VsockStream) {
    let Some(permit) = tcp_permit(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)) else {
        shutdown_fd(stream.fd.as_raw_fd(), libc::SHUT_RDWR);
        drop(stream);
        return;
    };
    spawn_relay("kiri-egress", move || {
        let _permit = permit;
        let _ = egress(stream);
    });
}

fn egress(stream: kiri_vmm::VsockStream) -> io::Result<()> {
    let guest_fd = stream.fd.as_raw_fd();
    let res = (|| -> io::Result<()> {
        let mut header = [0u8; 6];
        read_exact_timeout(guest_fd, &mut header, EGRESS_CONNECT)?;
        let ip = std::net::Ipv4Addr::new(header[0], header[1], header[2], header[3]);
        let port = u16::from_be_bytes([header[4], header[5]]);
        if !egress_target_allowed(ip, port) {
            crate::diag::warn!("refused an outbound egress connection to a restricted address", to = format!("{ip}:{port}"));
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "egress target not allowed"));
        }
        let target = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), EGRESS_CONNECT)?;
        relayed_tcp(&target)?;
        relay_guest_target(guest_fd, target.as_raw_fd())
    })();
    shutdown_fd(guest_fd, libc::SHUT_RDWR);
    drop(stream);
    res
}

const MAX_ICMP_SESSIONS: usize = 4;
const MAX_ICMP_FLOWS: usize = 128;
const MAX_ICMP_PER_SRC: usize = 32;
const MAX_ICMP_TRACKED_SEQS: usize = 32;
const MAX_ICMP_RECV_PER_TICK: usize = 32;
const ICMP_FLOW_IDLE: Duration = Duration::from_secs(15);
const MAX_ICMP_OUT_BUF: usize = 256 * 1024;
const MAX_ICMP_IN_BUF: usize = 64 * 1024;
const ICMP_FRAME_HDR_LEN: usize = 10;

static ICMP_SESSIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct IcmpSessionGuard;
impl IcmpSessionGuard {
    fn acquire() -> Option<Self> {
        let mut cur = ICMP_SESSIONS.load(std::sync::atomic::Ordering::Acquire);
        loop {
            if cur >= MAX_ICMP_SESSIONS {
                return None;
            }
            match ICMP_SESSIONS.compare_exchange_weak(
                cur,
                cur + 1,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self),
                Err(actual) => cur = actual,
            }
        }
    }
}
impl Drop for IcmpSessionGuard {
    fn drop(&mut self) {
        ICMP_SESSIONS.fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

/// Global ICMP flow quota and host Echo ID allocator shared across all active
/// `serve_egress_icmp` sessions so global caps (128 total, 32 per source) and
/// unique host Echo IDs hold even across overlapping sessions.
struct IcmpGlobalQuota {
    max_total: usize,
    max_per_src: usize,
    total: usize,
    per_src: std::collections::HashMap<[u8; 4], usize>,
    used_ids: std::collections::HashSet<u16>,
    next_id: u16,
}

impl IcmpGlobalQuota {
    fn new(max_total: usize, max_per_src: usize) -> Self {
        // Start in the high ephemeral range to minimize collisions with host `ping`.
        Self {
            max_total,
            max_per_src,
            total: 0,
            per_src: std::collections::HashMap::new(),
            used_ids: std::collections::HashSet::new(),
            next_id: 0x8000,
        }
    }

    fn alloc(&mut self, guest_src: [u8; 4]) -> Option<u16> {
        if self.total >= self.max_total {
            return None;
        }
        let src_count = self.per_src.get(&guest_src).copied().unwrap_or(0);
        if src_count >= self.max_per_src {
            return None;
        }
        let mut candidate = self.next_id;
        for _ in 0..=u16::MAX {
            if candidate != 0 && !self.used_ids.contains(&candidate) {
                self.used_ids.insert(candidate);
                self.next_id = candidate.wrapping_add(1);
                if self.next_id == 0 {
                    self.next_id = 0x8000;
                }
                self.total += 1;
                *self.per_src.entry(guest_src).or_insert(0) += 1;
                return Some(candidate);
            }
            candidate = candidate.wrapping_add(1);
        }
        None
    }

    fn release(&mut self, guest_src: [u8; 4], host_id: u16) {
        if self.used_ids.remove(&host_id) {
            self.total = self.total.saturating_sub(1);
            if let Some(c) = self.per_src.get_mut(&guest_src) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    self.per_src.remove(&guest_src);
                }
            }
        }
    }
}

fn global_icmp_quota() -> &'static Arc<Mutex<IcmpGlobalQuota>> {
    static QUOTA: std::sync::OnceLock<Arc<Mutex<IcmpGlobalQuota>>> = std::sync::OnceLock::new();
    QUOTA.get_or_init(|| Arc::new(Mutex::new(IcmpGlobalQuota::new(MAX_ICMP_FLOWS, MAX_ICMP_PER_SRC))))
}

fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += (b as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn csum_replace_u16(old_csum: u16, old_val: u16, new_val: u16) -> u16 {
    let mut sum = (!old_csum as u32) + (!old_val as u16 as u32) + (new_val as u32);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn encode_icmp_frame(ip_a: [u8; 4], ip_b: [u8; 4], ttl: u8, icmp: &[u8]) -> Option<Vec<u8>> {
    let body_len = ICMP_FRAME_HDR_LEN.checked_add(icmp.len())?;
    if !(kiri_proto::EGRESS_ICMP_MIN_FRAME..=kiri_proto::EGRESS_ICMP_MAX_FRAME).contains(&body_len) {
        return None;
    }
    let mut out = Vec::with_capacity(2 + body_len);
    out.extend_from_slice(&(body_len as u16).to_be_bytes());
    out.extend_from_slice(&ip_a);
    out.extend_from_slice(&ip_b);
    out.push(ttl);
    out.push(0);
    out.extend_from_slice(icmp);
    Some(out)
}

fn decode_icmp_frame(body: &[u8]) -> Option<([u8; 4], [u8; 4], u8, &[u8])> {
    if !(kiri_proto::EGRESS_ICMP_MIN_FRAME..=kiri_proto::EGRESS_ICMP_MAX_FRAME).contains(&body.len()) {
        return None;
    }
    let ip_a = [body[0], body[1], body[2], body[3]];
    let ip_b = [body[4], body[5], body[6], body[7]];
    let ttl = body[8];
    let icmp = &body[ICMP_FRAME_HDR_LEN..];
    Some((ip_a, ip_b, ttl, icmp))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct IcmpFlowKey {
    guest_src: [u8; 4],
    dst_ip: [u8; 4],
    guest_id: u16,
}

struct IcmpFlow {
    key: IcmpFlowKey,
    host_id: u16,
    recent_seqs: std::collections::VecDeque<(u16, Instant)>,
    last_active: Instant,
}

impl IcmpFlow {
    fn record_seq(&mut self, seq: u16, now: Instant) {
        self.last_active = now;
        if let Some(entry) = self.recent_seqs.iter_mut().find(|(s, _)| *s == seq) {
            entry.1 = now;
            return;
        }
        if self.recent_seqs.len() >= MAX_ICMP_TRACKED_SEQS {
            self.recent_seqs.pop_front();
        }
        self.recent_seqs.push_back((seq, now));
    }

    fn has_recent_seq(&self, seq: u16, now: Instant, idle: Duration) -> bool {
        self.recent_seqs
            .iter()
            .any(|&(s, t)| s == seq && now.duration_since(t) < idle)
    }
}

/// Session-local table of active ICMP echo flows backed by a shared
/// [`IcmpGlobalQuota`] so global caps and unique host Echo IDs hold across
/// all concurrent sessions.
struct IcmpFlowTable {
    flows: Vec<IcmpFlow>,
    quota: Arc<Mutex<IcmpGlobalQuota>>,
    idle: Duration,
}

impl IcmpFlowTable {
    fn new(quota: Arc<Mutex<IcmpGlobalQuota>>, idle: Duration) -> Self {
        Self { flows: Vec::new(), quota, idle }
    }

    fn gc(&mut self, now: Instant) {
        let idle = self.idle;
        let quota = &self.quota;
        self.flows.retain(|f| {
            let keep = now.duration_since(f.last_active) < idle;
            if !keep {
                quota.lock().unwrap_or_else(std::sync::PoisonError::into_inner).release(f.key.guest_src, f.host_id);
            }
            keep
        });
    }

    /// Looks up or allocates a flow for `key`, records `seq`, and returns the
    /// flow's globally unique `host_id` to stamp into the outbound Echo Request.
    fn prepare_outbound(&mut self, key: IcmpFlowKey, seq: u16, now: Instant) -> Option<u16> {
        if let Some(f) = self.flows.iter_mut().find(|f| f.key == key) {
            f.record_seq(seq, now);
            return Some(f.host_id);
        }
        self.gc(now);
        let host_id = self.quota.lock().unwrap_or_else(std::sync::PoisonError::into_inner).alloc(key.guest_src)?;
        let mut flow = IcmpFlow {
            key,
            host_id,
            recent_seqs: std::collections::VecDeque::with_capacity(8),
            last_active: now,
        };
        flow.record_seq(seq, now);
        self.flows.push(flow);
        Some(host_id)
    }

    /// Correlates an incoming packet from the shared `SOCK_DGRAM / IPPROTO_ICMP`
    /// socket against active flows by `(host_id, dst_ip, seq)`. On an exact
    /// match, refreshes only that flow and returns `(reply_src, guest_src, ttl,
    /// rewritten_icmp)`. Unrelated host traffic is dropped without refreshing
    /// any flow.
    fn correlate_and_rewrite_reply(
        &mut self,
        raw: &[u8],
        peer_ip: [u8; 4],
        now: Instant,
        bsd_quoted_ip_len: bool,
    ) -> Option<([u8; 4], [u8; 4], u8, Vec<u8>)> {
        // On Darwin/XNU, SOCK_DGRAM/IPPROTO_ICMP returns the IPv4 header +
        // ICMP payload with ip_len converted to host byte order (payload len),
        // never big-endian total length; use recvfrom's exact byte count.
        let (reply_src, reply_ttl, icmp_slice) = if raw.len() >= 28 && (raw[0] >> 4) == 4 {
            let ihl = ((raw[0] & 0x0f) as usize) * 4;
            if ihl < 20 || raw.len() < ihl + 8 {
                return None;
            }
            let src = [raw[12], raw[13], raw[14], raw[15]];
            (if src == [0; 4] { peer_ip } else { src }, raw[8], &raw[ihl..])
        } else {
            (peer_ip, 64, raw)
        };
        if icmp_slice.len() < 8 {
            return None;
        }
        let kind = icmp_slice[0];
        let code = icmp_slice[1];
        if kind == 0 && code == 0 {
            let rx_id = u16::from_be_bytes([icmp_slice[4], icmp_slice[5]]);
            let rx_seq = u16::from_be_bytes([icmp_slice[6], icmp_slice[7]]);
            let idle = self.idle;
            let flow = self.flows.iter_mut().find(|f| {
                f.host_id == rx_id
                    && f.key.dst_ip == reply_src
                    && f.has_recent_seq(rx_seq, now, idle)
            })?;
            flow.last_active = now;
            let guest_src = flow.key.guest_src;
            let guest_id = flow.key.guest_id;
            let mut reply = icmp_slice.to_vec();
            reply[4..6].copy_from_slice(&guest_id.to_be_bytes());
            reply[2] = 0;
            reply[3] = 0;
            let csum = icmp_checksum(&reply);
            reply[2..4].copy_from_slice(&csum.to_be_bytes());
            return Some((reply_src, guest_src, reply_ttl, reply));
        }
        if (kind == 3 || kind == 11) && icmp_slice.len() >= 36 && (icmp_slice[8] >> 4) == 4 {
            let inner_ihl = ((icmp_slice[8] & 0x0f) as usize) * 4;
            if inner_ihl < 20 || icmp_slice.len() < 8 + inner_ihl + 8 {
                return None;
            }
            // Only forward errors quoting an ICMP Echo Request sent by one of our flows.
            if icmp_slice[8 + 9] != libc::IPPROTO_ICMP as u8 {
                return None;
            }
            let q = 8 + inner_ihl;
            if icmp_slice[q] != 8 || icmp_slice[q + 1] != 0 {
                return None;
            }
            let q_dst = [icmp_slice[8 + 16], icmp_slice[8 + 17], icmp_slice[8 + 18], icmp_slice[8 + 19]];
            let q_id = u16::from_be_bytes([icmp_slice[q + 4], icmp_slice[q + 5]]);
            let q_seq = u16::from_be_bytes([icmp_slice[q + 6], icmp_slice[q + 7]]);
            let idle = self.idle;
            let flow = self.flows.iter_mut().find(|f| {
                f.host_id == q_id
                    && f.key.dst_ip == q_dst
                    && f.has_recent_seq(q_seq, now, idle)
            })?;
            flow.last_active = now;
            let guest_src = flow.key.guest_src;
            let guest_id = flow.key.guest_id;
            let mut reply = icmp_slice.to_vec();
            // XNU converts icp->icmp_ip.ip_len to host byte order in ip_icmp.c
            // before raw socket delivery; restore network byte order first.
            if bsd_quoted_ip_len {
                let host_len = u16::from_ne_bytes([reply[8 + 2], reply[8 + 3]]);
                reply[8 + 2..8 + 4].copy_from_slice(&host_len.to_be_bytes());
            }
            // Restore the guest's source IP in the quoted IPv4 header and recompute its checksum.
            reply[8 + 12..8 + 16].copy_from_slice(&guest_src);
            reply[8 + 10] = 0;
            reply[8 + 11] = 0;
            let inner_ip_csum = icmp_checksum(&reply[8..8 + inner_ihl]);
            reply[8 + 10..8 + 12].copy_from_slice(&inner_ip_csum.to_be_bytes());
            // Restore the guest's ICMP id in the quoted Echo Request header.
            let old_qcsum = u16::from_be_bytes([reply[q + 2], reply[q + 3]]);
            reply[q + 4..q + 6].copy_from_slice(&guest_id.to_be_bytes());
            let new_qcsum = csum_replace_u16(old_qcsum, q_id, guest_id);
            reply[q + 2..q + 4].copy_from_slice(&new_qcsum.to_be_bytes());
            // Recompute outer ICMP checksum.
            reply[2] = 0;
            reply[3] = 0;
            let csum = icmp_checksum(&reply);
            reply[2..4].copy_from_slice(&csum.to_be_bytes());
            return Some((reply_src, guest_src, reply_ttl, reply));
        }
        None
    }
}

impl Drop for IcmpFlowTable {
    fn drop(&mut self) {
        let mut q = self.quota.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for f in self.flows.drain(..) {
            q.release(f.key.guest_src, f.host_id);
        }
    }
}

/// Rewrites an outbound ICMP Echo Request's identifier to `host_id` and
/// recomputes its checksum.
fn stamp_outbound_icmp_echo(icmp: &[u8], host_id: u16) -> Option<Vec<u8>> {
    if icmp.len() < 8 || icmp[0] != 8 || icmp[1] != 0 {
        return None;
    }
    let mut out = icmp.to_vec();
    out[4..6].copy_from_slice(&host_id.to_be_bytes());
    out[2] = 0;
    out[3] = 0;
    let csum = icmp_checksum(&out);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    Some(out)
}

/// Parses and drains all complete ICMP relay frames from `in_buf`, invoking
/// `on_frame` for each. Returns `false` if a frame header violates length bounds.
fn drain_icmp_in_frames(
    in_buf: &mut Vec<u8>,
    mut on_frame: impl FnMut([u8; 4], [u8; 4], u8, &[u8]),
) -> bool {
    loop {
        if in_buf.len() < 2 {
            return true;
        }
        let frame_len = u16::from_be_bytes([in_buf[0], in_buf[1]]) as usize;
        if !(kiri_proto::EGRESS_ICMP_MIN_FRAME..=kiri_proto::EGRESS_ICMP_MAX_FRAME).contains(&frame_len) {
            return false;
        }
        if in_buf.len() < 2 + frame_len {
            return true;
        }
        if let Some((ip_a, ip_b, ttl, icmp)) = decode_icmp_frame(&in_buf[2..2 + frame_len]) {
            on_frame(ip_a, ip_b, ttl, icmp);
        }
        in_buf.drain(..2 + frame_len);
    }
}

fn open_icmp_dgram_socket() -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    // SAFETY: creating a non-blocking, close-on-exec unprivileged ICMP datagram socket.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let sock = std::os::fd::OwnedFd::from_raw_fd(fd);
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd_flags = libc::fcntl(fd, libc::F_GETFD);
        if fd_flags < 0 || libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(sock)
    }
}

fn set_fd_nonblock(fd: std::os::fd::RawFd) -> io::Result<()> {
    // SAFETY: setting O_NONBLOCK on a valid descriptor we own.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn sockaddr_v4(ip: [u8; 4]) -> libc::sockaddr_in {
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    #[cfg(target_os = "macos")]
    {
        sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    }
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_port = 0;
    sa.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(ip) };
    sa
}

/// Persistent framed outbound ICMP echo relay (`kiri_proto::EGRESS_ICMP_PORT`,
/// #1413): carries ICMP Echo Requests from containers when host egress is
/// active (VPN routes, macOS network extensions, or `KIRI_SHARED_NAT=0`) using
/// a single unprivileged macOS `SOCK_DGRAM / IPPROTO_ICMP` socket per session
/// and globally unique Echo IDs so replies are strictly correlated back to the
/// originating container.
pub fn serve_egress_icmp(stream: kiri_vmm::VsockStream) {
    let Some(guard) = IcmpSessionGuard::acquire() else {
        shutdown_fd(stream.fd.as_raw_fd(), libc::SHUT_RDWR);
        drop(stream);
        return;
    };
    if std::thread::Builder::new()
        .name("kiri-egress-icmp".into())
        .spawn(move || {
            let _guard = guard;
            let _ = egress_icmp_loop(stream);
        })
        .is_err()
    {
        // Guard is dropped when the thread fails to spawn.
    }
}

fn egress_icmp_loop(stream: kiri_vmm::VsockStream) -> io::Result<()> {
    let guest_fd = stream.fd.as_raw_fd();
    let res = (|| -> io::Result<()> {
        set_fd_nonblock(guest_fd)?;
        let icmp_sock = open_icmp_dgram_socket()?;
        let mut last_ttl: u8 = 0;
        let mut table = IcmpFlowTable::new(global_icmp_quota().clone(), ICMP_FLOW_IDLE);
        let mut in_buf: Vec<u8> = Vec::new();
        let mut out_buf: Vec<u8> = Vec::new();
        let mut recv_buf = [0u8; 2048];
        loop {
            let now = Instant::now();
            table.gc(now);
            let mut guest_ev = libc::POLLIN;
            if !out_buf.is_empty() {
                guest_ev |= libc::POLLOUT;
            }
            let mut fds = [
                libc::pollfd { fd: guest_fd, events: guest_ev, revents: 0 },
                libc::pollfd { fd: icmp_sock.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            ];
            let timeout = if table.flows.is_empty() { -1 } else { 1000 };
            // SAFETY: valid 2-element pollfd array.
            let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
            if n < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(io::Error::last_os_error());
            }
            let guest_rev = fds[0].revents;
            if guest_rev & (libc::POLLERR | libc::POLLNVAL) != 0 {
                return Ok(());
            }
            if guest_rev & libc::POLLOUT != 0 && !flush_icmp_vsock(guest_fd, &mut out_buf) {
                return Ok(());
            }
            if guest_rev & (libc::POLLIN | libc::POLLHUP) != 0 {
                let mut closed = false;
                for _ in 0..MAX_ICMP_RECV_PER_TICK {
                    // SAFETY: non-blocking read from guest vsock.
                    let r = unsafe { libc::recv(guest_fd, recv_buf.as_mut_ptr().cast(), recv_buf.len(), 0) };
                    if r > 0 {
                        if in_buf.len() + (r as usize) > MAX_ICMP_IN_BUF {
                            return Ok(());
                        }
                        in_buf.extend_from_slice(&recv_buf[..r as usize]);
                        let now = Instant::now();
                        let ok = drain_icmp_in_frames(&mut in_buf, |guest_src, dst_ip, ttl, icmp| {
                            if icmp.len() < 8
                                || icmp[0] != 8
                                || icmp[1] != 0
                                || !egress_target_allowed(std::net::Ipv4Addr::from(dst_ip), 1)
                            {
                                return;
                            }
                            let guest_id = u16::from_be_bytes([icmp[4], icmp[5]]);
                            let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
                            let key = IcmpFlowKey { guest_src, dst_ip, guest_id };
                            let Some(host_id) = table.prepare_outbound(key, seq, now) else { return };
                            let Some(outbound) = stamp_outbound_icmp_echo(icmp, host_id) else { return };
                            let desired_ttl = if ttl > 0 { ttl } else { 64 };
                            if desired_ttl != last_ttl {
                                let ttl_val: libc::c_int = desired_ttl as libc::c_int;
                                // SAFETY: setting IP_TTL on our owned AF_INET socket.
                                if unsafe {
                                    libc::setsockopt(
                                        icmp_sock.as_raw_fd(),
                                        libc::IPPROTO_IP,
                                        libc::IP_TTL,
                                        (&ttl_val as *const libc::c_int).cast(),
                                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                                    )
                                } == 0
                                {
                                    last_ttl = desired_ttl;
                                }
                            }
                            let sa = sockaddr_v4(dst_ip);
                            // SAFETY: sending ICMP Echo Request to validated IPv4 target.
                            let _ = unsafe {
                                libc::sendto(
                                    icmp_sock.as_raw_fd(),
                                    outbound.as_ptr().cast(),
                                    outbound.len(),
                                    0,
                                    (&sa as *const libc::sockaddr_in).cast(),
                                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                                )
                            };
                        });
                        if !ok {
                            return Ok(());
                        }
                    } else if r == 0 {
                        closed = true;
                        break;
                    } else {
                        let e = io::Error::last_os_error();
                        if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted {
                            break;
                        }
                        return Ok(());
                    }
                }
                if closed {
                    return Ok(());
                }
            }
            if fds[1].revents & libc::POLLIN != 0 {
                let now = Instant::now();
                for _ in 0..MAX_ICMP_RECV_PER_TICK {
                    let mut peer: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                    let mut peer_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
                    // SAFETY: non-blocking recvfrom on our owned ICMP socket.
                    let r = unsafe {
                        libc::recvfrom(
                            icmp_sock.as_raw_fd(),
                            recv_buf.as_mut_ptr().cast(),
                            recv_buf.len(),
                            0,
                            (&mut peer as *mut libc::sockaddr_in).cast(),
                            &mut peer_len,
                        )
                    };
                    if r <= 0 {
                        break;
                    }
                    let peer_ip = peer.sin_addr.s_addr.to_ne_bytes();
                    if let Some((reply_src, guest_src, reply_ttl, reply_icmp)) = table.correlate_and_rewrite_reply(
                        &recv_buf[..r as usize],
                        peer_ip,
                        now,
                        cfg!(target_os = "macos"),
                    ) && let Some(frame) = encode_icmp_frame(reply_src, guest_src, reply_ttl, &reply_icmp)
                        && out_buf.len() + frame.len() <= MAX_ICMP_OUT_BUF
                    {
                        out_buf.extend_from_slice(&frame);
                    }
                }
            }
            if !out_buf.is_empty() && !flush_icmp_vsock(guest_fd, &mut out_buf) {
                return Ok(());
            }
        }
    })();
    shutdown_fd(guest_fd, libc::SHUT_RDWR);
    drop(stream);
    res
}

fn flush_icmp_vsock(guest_fd: std::os::fd::RawFd, out_buf: &mut Vec<u8>) -> bool {
    while !out_buf.is_empty() {
        // SAFETY: non-blocking send on guest vsock.
        let n = unsafe { libc::send(guest_fd, out_buf.as_ptr().cast(), out_buf.len(), 0) };
        if n > 0 {
            out_buf.drain(..n as usize);
        } else {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted {
                return true;
            }
            return false;
        }
    }
    true
}
/// Whether `name` is a tunnel interface that macOS `InternetSharing` does not
/// NAT `bridge100` out of (`utun*`, `ipsec*`, `ppp*`, `gpd*`, `feth*`).
pub fn is_tunnel_iface(name: &str) -> bool {
    ["utun", "ipsec", "ppp", "gpd", "feth"]
        .iter()
        .any(|prefix| name.strip_prefix(prefix).is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())))
}

/// Collapses a set of IPv4 CIDRs, removing duplicates, sub-prefixes already
/// covered by a broader prefix, and merging aligned sibling halves (such as
/// OpenVPN `def1`'s `0.0.0.0/1` + `128.0.0.0/1` → `0.0.0.0/0`).
pub fn collapse_cidrs(cidrs: impl IntoIterator<Item = ([u8; 4], u8)>) -> Vec<([u8; 4], u8)> {
    let mut list: Vec<([u8; 4], u8)> = cidrs
        .into_iter()
        .map(|(ip, prefix)| {
            let p = prefix.min(32);
            (mask_ipv4(ip, p), p)
        })
        .collect();
    list.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    list.dedup();
    let mut disjoint: Vec<([u8; 4], u8)> = Vec::with_capacity(list.len());
    for (net, prefix) in list {
        if !disjoint.iter().any(|&(broader_net, broader_prefix)| broader_prefix <= prefix && cidr_contains(broader_net, broader_prefix, net)) {
            disjoint.push((net, prefix));
        }
    }
    disjoint.sort_by_key(|&(net, prefix)| (u32::from_be_bytes(net), prefix));
    let mut merged: Vec<(u32, u8)> = Vec::with_capacity(disjoint.len());
    for (net, prefix) in disjoint {
        let mut cur = (u32::from_be_bytes(net), prefix);
        while let Some(&(prev_net, prev_prefix)) = merged.last() {
            if prev_prefix != cur.1 || prev_prefix == 0 {
                break;
            }
            let parent_prefix = prev_prefix - 1;
            let parent_mask = ipv4_mask(parent_prefix);
            if (prev_net & parent_mask) == (cur.0 & parent_mask) {
                merged.pop();
                cur = (prev_net & parent_mask, parent_prefix);
            } else {
                break;
            }
        }
        merged.push(cur);
    }
    let mut out: Vec<([u8; 4], u8)> = merged.into_iter().map(|(net, prefix)| (net.to_be_bytes(), prefix)).collect();
    out.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    out
}

/// An active (`IFF_UP | IFF_RUNNING`) macOS tunnel interface (`utun*`,
/// `ipsec*`, `ppp*`, `gpd*`, `feth*`) carrying a non-loopback, non-link-local
/// IPv4 address (distinguishing active VPN tunnels from macOS's dormant
/// IDS/iCloud `utun*` interfaces, which only carry `fe80::` link-local IPv6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveTunnel {
    pub name: String,
    pub ip: [u8; 4],
    pub prefix: u8,
    pub peer: Option<[u8; 4]>,
    pub point_to_point: bool,
}

fn is_routable_tunnel_ipv4(ip: [u8; 4]) -> bool {
    ip[0] != 0 && ip[0] != 127 && !(ip[0] == 169 && ip[1] == 254) && ip[0] < 224
}

fn is_tunnel_route_skippable(dst: [u8; 4], prefix: u8) -> bool {
    dst[0] == 127
        || (dst[0] == 169 && dst[1] == 254)
        || dst[0] >= 224
        || (dst == [0, 0, 0, 0] && prefix == 32)
}

/// Parses a macOS `sysctl([CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0])`
/// binary routing table buffer and returns the collapsed IPv4 CIDR prefixes
/// whose outgoing interface is a tunnel (`is_tunnel_iface`), skipping
/// loopback, link-local and multicast/reserved destinations.
#[cfg(test)]
pub fn parse_macos_routes(buf: &[u8], ifname_of: impl Fn(u16) -> Option<String>) -> Vec<([u8; 4], u8)> {
    parse_macos_routes_with_tunnels(buf, ifname_of, &[])
}

/// Parses a macOS `NET_RT_DUMP` buffer together with active IPv4 tunnel
/// interfaces (`active_tunnels` from `getifaddrs`), returning the collapsed
/// IPv4 CIDR prefixes that must route through the host egress dialer (#932):
/// - Unscoped routes on any tunnel interface (`is_tunnel_iface`) are kept.
/// - `RTF_IFSCOPE` routes on non-tunnel interfaces and dormant tunnels
///   without an IPv4 address are ignored.
/// - On an active IPv4 tunnel, non-default `RTF_IFSCOPE` split routes are
///   kept, and an `RTF_IFSCOPE` default route (`0.0.0.0/0`) is promoted when
///   that tunnel has no explicit non-endpoint narrower routes (catching
///   macOS 15+ `includeAllNetworks` / built-in IKEv2 / IPSec / PPP full
///   tunnels without misclassifying split-tunnel OpenVPN/Tailscale/WireGuard).
/// - An active IPv4 tunnel with no explicit non-endpoint routes in the route
///   table contributes `0.0.0.0/0` when it is a `/32` (or `/0`)
///   point-to-point tunnel (NECP policy-routed VPN), or its own subnet when
///   it has a `1..=31` netmask.
/// Tunnel prefixes that require host egress relay and narrower unscoped
/// non-tunnel prefixes (`en0`, `en7`, `bridge0`, etc.) that override broader
/// split-tunnel routes on macOS (#1085).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacosEgressPlan {
    pub tunnel_routes: Vec<([u8; 4], u8)>,
    pub bypass_routes: Vec<([u8; 4], u8)>,
}

#[cfg(test)]
pub fn parse_macos_routes_with_tunnels(
    buf: &[u8],
    ifname_of: impl Fn(u16) -> Option<String>,
    active_tunnels: &[ActiveTunnel],
) -> Vec<([u8; 4], u8)> {
    parse_macos_egress_plan(buf, ifname_of, active_tunnels).tunnel_routes
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn parse_macos_egress_plan(
    buf: &[u8],
    ifname_of: impl Fn(u16) -> Option<String>,
    active_tunnels: &[ActiveTunnel],
) -> MacosEgressPlan {
    const RTM_HDR_LEN: usize = 92;
    const RTM_VERSION: u8 = 5;
    const RTF_UP: i32 = 0x1;
    const RTF_HOST: i32 = 0x4;
    const RTF_REJECT: i32 = 0x8;
    const RTF_LLINFO: i32 = 0x400;
    const RTF_BLACKHOLE: i32 = 0x1000;
    const RTF_WASCLONED: i32 = 0x20000;
    const RTF_BROADCAST: i32 = 0x400000;
    const RTF_MULTICAST: i32 = 0x800000;
    const RTF_IFSCOPE: i32 = 0x1000000;
    const AF_INET_U8: u8 = libc::AF_INET as u8;

    #[cfg(target_os = "macos")]
    const _: () = assert!(std::mem::size_of::<libc::rt_msghdr>() == RTM_HDR_LEN);

    let mut entries: Vec<([u8; 4], u8, String, bool)> = Vec::new();
    let mut non_tunnel_raw: Vec<([u8; 4], u8)> = Vec::new();
    let mut off = 0;
    while off + RTM_HDR_LEN <= buf.len() {
        let msglen = u16::from_ne_bytes([buf[off], buf[off + 1]]) as usize;
        if msglen < RTM_HDR_LEN || off + msglen > buf.len() {
            break;
        }
        let msg = &buf[off..off + msglen];
        off += msglen;

        let version = msg[2];
        if version != RTM_VERSION {
            continue;
        }
        let ifindex = u16::from_ne_bytes([msg[4], msg[5]]);
        let flags = i32::from_ne_bytes([msg[8], msg[9], msg[10], msg[11]]);
        let addrs = i32::from_ne_bytes([msg[12], msg[13], msg[14], msg[15]]);
        if flags & RTF_UP == 0 || flags & (RTF_WASCLONED | RTF_LLINFO) != 0 || addrs & 0x1 == 0 {
            continue;
        }
        let is_ifscope = flags & RTF_IFSCOPE != 0;
        let mut pos = RTM_HDR_LEN;
        let mut dst: Option<[u8; 4]> = None;
        let mut mask_prefix: Option<u8> = None;
        let mut ok = true;
        for bit in 0..8 {
            if addrs & (1 << bit) == 0 {
                continue;
            }
            if pos + 2 > msg.len() {
                ok = false;
                break;
            }
            let sa_len = msg[pos];
            let sa_family = msg[pos + 1];
            let step = if sa_len == 0 { 4 } else { ((sa_len as usize) + 3) & !3 };
            if bit == 0 {
                if sa_family != AF_INET_U8 || sa_len < 8 || pos + 8 > msg.len() {
                    ok = false;
                    break;
                }
                dst = Some([msg[pos + 4], msg[pos + 5], msg[pos + 6], msg[pos + 7]]);
            } else if bit == 2 {
                let mut mask = [0u8; 4];
                let avail = (sa_len as usize).min(msg.len().saturating_sub(pos)).saturating_sub(4).min(4);
                if avail > 0 {
                    mask[..avail].copy_from_slice(&msg[pos + 4..pos + 4 + avail]);
                }
                mask_prefix = Some(u32::from_be_bytes(mask).leading_ones() as u8);
            }
            if pos + step > msg.len() {
                break;
            }
            pos += step;
        }
        if !ok {
            continue;
        }
        let Some(dst_ip) = dst else { continue };
        let prefix = if flags & RTF_HOST != 0 {
            32
        } else {
            mask_prefix.unwrap_or(0)
        };
        let Some(ifname) = ifname_of(ifindex).filter(|s| !s.is_empty()) else { continue };
        let net = mask_ipv4(dst_ip, prefix);
        if is_tunnel_route_skippable(net, prefix) {
            continue;
        }
        if is_tunnel_iface(&ifname) {
            entries.push((net, prefix, ifname, is_ifscope));
        } else if !is_ifscope
            && prefix > 0
            && !ifname.starts_with("lo")
            && flags & (RTF_REJECT | RTF_BLACKHOLE | RTF_BROADCAST | RTF_MULTICAST) == 0
        {
            non_tunnel_raw.push((net, prefix));
        }
    }

    let is_active_tunnel = |name: &str| active_tunnels.iter().any(|t| t.name == name && is_tunnel_iface(&t.name) && is_routable_tunnel_ipv4(t.ip));
    let mut routes = Vec::new();
    for &(dst, prefix, ref ifname, is_ifscope) in &entries {
        if !is_ifscope || (prefix > 0 && is_active_tunnel(ifname)) {
            routes.push((dst, prefix));
        }
    }
    for t in active_tunnels {
        if !is_tunnel_iface(&t.name) || !is_routable_tunnel_ipv4(t.ip) {
            continue;
        }
        let is_endpoint = |dst: [u8; 4], prefix: u8| prefix == 32 && (dst == t.ip || t.peer == Some(dst));
        let mut has_unscoped_default = false;
        let mut has_ifscope_default = false;
        let mut has_explicit_narrower = false;
        for &(dst, prefix, ref ifname, is_ifscope) in &entries {
            if ifname != &t.name {
                continue;
            }
            if prefix == 0 {
                if is_ifscope {
                    has_ifscope_default = true;
                } else {
                    has_unscoped_default = true;
                }
            } else if !is_endpoint(dst, prefix) {
                has_explicit_narrower = true;
            }
        }
        if has_unscoped_default {
            continue;
        }
        if has_ifscope_default && !has_explicit_narrower {
            routes.push(([0, 0, 0, 0], 0));
        } else if !has_explicit_narrower {
            if t.point_to_point && (t.prefix == 0 || t.prefix == 32) {
                routes.push(([0, 0, 0, 0], 0));
            } else if (1..=31).contains(&t.prefix) {
                let net = mask_ipv4(t.ip, t.prefix);
                if !is_tunnel_route_skippable(net, t.prefix) {
                    routes.push((net, t.prefix));
                }
            }
        }
    }
    let mut tunnel_routes = collapse_cidrs(routes.iter().copied());
    // When split-tunnel prefixes (`prefix > 0`, no full-tunnel `/0`) are active,
    // keep any unscoped non-tunnel subnet (`en0` `10.0.1.0/24`) that is strictly
    // more specific than a covering tunnel prefix (`utun4` `10.0.0.0/12`, #1085)
    // and not covered by an equal-or-narrower tunnel route.
    let bypass_routes = if tunnel_routes.is_empty() || tunnel_routes.iter().any(|&(_, p)| p == 0) {
        Vec::new()
    } else {
        let kept = non_tunnel_raw.into_iter().filter(|&(b_net, b_prefix)| {
            tunnel_routes.iter().any(|&(t_net, t_prefix)| t_prefix < b_prefix && cidr_contains(t_net, t_prefix, b_net))
                && !routes.iter().any(|&(t_net, t_prefix)| t_prefix >= b_prefix && cidr_contains(t_net, t_prefix, b_net))
        });
        collapse_cidrs(kept)
    };
    if !bypass_routes.is_empty() {
        for &(t_net, t_prefix) in &routes {
            if bypass_routes.iter().any(|&(b_net, b_prefix)| b_prefix < t_prefix && cidr_contains(b_net, b_prefix, t_net))
                && !tunnel_routes.contains(&(t_net, t_prefix))
            {
                tunnel_routes.push((t_net, t_prefix));
            }
        }
        tunnel_routes.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    }
    MacosEgressPlan { tunnel_routes, bypass_routes }
}

/// Whether `identifier` is a split-tunnel/mesh packet-tunnel extension known to
/// coexist cleanly with macOS `vmnet` NAT via standard unscoped kernel subnet
/// routes on `utun*` (Tailscale, WireGuard). All other activated third-party
/// `networkextension` SystemExtensions — including enterprise SASE / VPN
/// `com.apple.networkextension.packet-tunnel` extensions (GlobalProtect,
/// Zscaler, Netskope, Cisco Secure Client, Cloudflare WARP, FortiClient,
/// Jamf Trust, Twingate) whose tunnels use `RTF_IFSCOPE` routes or sub-1500
/// MTUs that break `vmnet` PMTUD / TLS 1.3 ClientHello (#350, #932) — enable
/// host egress relay.
fn is_pure_packet_tunnel_ext(identifier: &str) -> bool {
    identifier.starts_with("io.tailscale.") || identifier.starts_with("com.wireguard.")
}

fn is_network_ext_category(cat: &str) -> bool {
    matches!(
        cat,
        "com.apple.system_extension.network_extension" | "com.apple.developer.networking.networkextension"
    )
}

/// Parses `/Library/SystemExtensions/db.plist` (either XML plist or `bplist00`
/// binary plist) and returns true when an active (`activated_enabled`)
/// third-party macOS NetworkExtension content filter, transparent proxy or
/// DNS proxy is enabled (#367, #616).
pub fn has_active_network_extension(plist: &[u8]) -> bool {
    if plist.starts_with(b"bplist00") {
        has_active_network_extension_bplist(plist)
    } else if let Ok(xml) = std::str::from_utf8(plist) {
        has_active_network_extension_xml(xml)
    } else {
        false
    }
}

fn has_active_network_extension_xml(xml: &str) -> bool {
    // Walk top-level <dict> entries inside <key>extensions</key><array>...</array>
    // (or any <dict> if the snippet is not wrapped in <key>extensions</key>).
    let scope = match xml.find("<key>extensions</key>") {
        Some(idx) => &xml[idx..],
        None => xml,
    };
    for dict in xml_extension_dicts(scope) {
        let Some(id) = xml_key_string(dict, "identifier") else { continue };
        let Some(state) = xml_key_string(dict, "state") else { continue };
        if state != "activated_enabled" || id.is_empty() || id.starts_with("com.apple.") {
            continue;
        }
        let has_net_cat = dict.contains("com.apple.system_extension.network_extension")
            || dict.contains("com.apple.developer.networking.networkextension");
        if !has_net_cat {
            continue;
        }
        if is_pure_packet_tunnel_ext(id) {
            continue;
        }
        return true;
    }
    false
}

/// Extracts each extension `<dict>...</dict>` block from `xml`, tracking
/// nested `<dict>` depth so sub-dictionaries (`bundleVersion`, `container`,
/// `stagedBundleURL`) stay inside their parent extension block.
fn xml_extension_dicts(xml: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let base_depth = if xml.trim_start().starts_with("<key>extensions</key>") { 1 } else { 2 };
    let mut depth = 0usize;
    let mut start: Option<usize> = None;
    let mut i = 0;
    let bytes = xml.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if xml[i..].starts_with("<dict>") || xml[i..].starts_with("<dict ") {
                depth += 1;
                if depth == base_depth && start.is_none() {
                    start = Some(i);
                }
                i += 6;
                continue;
            } else if xml[i..].starts_with("</dict>") {
                if depth == base_depth
                    && let Some(s) = start.take()
                {
                    out.push(&xml[s..i + 7]);
                }
                depth = depth.saturating_sub(1);
                i += 7;
                continue;
            }
        }
        i += 1;
    }
    if out.is_empty() && base_depth == 2 {
        // Fallback for a bare `<dict>...</dict>` fixture at depth 1.
        return xml_extension_dicts_at(xml, 1);
    }
    out
}

fn xml_extension_dicts_at(xml: &str, target_depth: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start: Option<usize> = None;
    let mut i = 0;
    let bytes = xml.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if xml[i..].starts_with("<dict>") || xml[i..].starts_with("<dict ") {
                depth += 1;
                if depth == target_depth && start.is_none() {
                    start = Some(i);
                }
                i += 6;
                continue;
            } else if xml[i..].starts_with("</dict>") {
                if depth == target_depth
                    && let Some(s) = start.take()
                {
                    out.push(&xml[s..i + 7]);
                }
                depth = depth.saturating_sub(1);
                i += 7;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn xml_key_string<'a>(dict: &'a str, key: &str) -> Option<&'a str> {
    let pattern = format!("<key>{key}</key>");
    let idx = dict.find(&pattern)?;
    let rest = dict[idx + pattern.len()..].trim_start();
    let rest = rest.strip_prefix("<string>")?;
    let end = rest.find("</string>")?;
    Some(rest[..end].trim())
}

#[derive(Debug)]
enum BplistObj<'a> {
    Str(&'a str),
    Array(Vec<usize>),
    Dict(Vec<(usize, usize)>),
    Other,
}

fn read_be_uint(b: &[u8]) -> Option<usize> {
    if b.is_empty() || b.len() > 8 {
        return None;
    }
    let mut v = 0usize;
    for &byte in b {
        v = (v << 8) | (byte as usize);
    }
    Some(v)
}

fn bplist_len(buf: &[u8], pos: usize, low: u8) -> Option<(usize, usize)> {
    if low != 0x0f {
        return Some((low as usize, pos));
    }
    let marker = *buf.get(pos)?;
    if (marker >> 4) != 0x1 {
        return None;
    }
    let nbytes = 1usize << (marker & 0x0f);
    let end = pos.checked_add(1)?.checked_add(nbytes)?;
    let len = read_be_uint(buf.get(pos + 1..end)?)?;
    Some((len, end))
}

fn parse_bplist(buf: &[u8]) -> Option<(usize, Vec<BplistObj<'_>>)> {
    if buf.len() < 40 || !buf.starts_with(b"bplist00") {
        return None;
    }
    let trailer = &buf[buf.len() - 32..];
    let offset_size = trailer[6] as usize;
    let ref_size = trailer[7] as usize;
    if !(1..=8).contains(&offset_size) || !(1..=8).contains(&ref_size) {
        return None;
    }
    let num_objects = read_be_uint(&trailer[8..16])?;
    let top_object = read_be_uint(&trailer[16..24])?;
    let offset_table = read_be_uint(&trailer[24..32])?;
    if num_objects == 0 || num_objects > 65_536 || top_object >= num_objects {
        return None;
    }
    let table_end = offset_table.checked_add(num_objects.checked_mul(offset_size)?)?;
    if table_end > buf.len() - 32 {
        return None;
    }
    let mut objs = Vec::with_capacity(num_objects);
    for i in 0..num_objects {
        let off_pos = offset_table + i * offset_size;
        let obj_off = read_be_uint(buf.get(off_pos..off_pos + offset_size)?)?;
        let marker = *buf.get(obj_off)?;
        let kind = marker >> 4;
        let low = marker & 0x0f;
        let obj = match kind {
            0x4 => {
                let (len, start) = bplist_len(buf, obj_off + 1, low)?;
                let _ = buf.get(start..start.checked_add(len)?)?;
                BplistObj::Other
            }
            0x5 => {
                let (len, start) = bplist_len(buf, obj_off + 1, low)?;
                let s = std::str::from_utf8(buf.get(start..start.checked_add(len)?)?).ok()?;
                BplistObj::Str(s)
            }
            0xa => {
                let (count, start) = bplist_len(buf, obj_off + 1, low)?;
                if count > 65_536 {
                    return None;
                }
                let mut items = Vec::with_capacity(count);
                for j in 0..count {
                    let p = start.checked_add(j.checked_mul(ref_size)?)?;
                    items.push(read_be_uint(buf.get(p..p.checked_add(ref_size)?)?)?);
                }
                BplistObj::Array(items)
            }
            0xd => {
                let (count, start) = bplist_len(buf, obj_off + 1, low)?;
                if count > 65_536 {
                    return None;
                }
                let vals_start = start.checked_add(count.checked_mul(ref_size)?)?;
                let mut pairs = Vec::with_capacity(count);
                for j in 0..count {
                    let kp = start + j * ref_size;
                    let vp = vals_start + j * ref_size;
                    let k = read_be_uint(buf.get(kp..kp.checked_add(ref_size)?)?)?;
                    let v = read_be_uint(buf.get(vp..vp.checked_add(ref_size)?)?)?;
                    pairs.push((k, v));
                }
                BplistObj::Dict(pairs)
            }
            _ => BplistObj::Other,
        };
        objs.push(obj);
    }
    Some((top_object, objs))
}

fn has_active_network_extension_bplist(buf: &[u8]) -> bool {
    let Some((top, objs)) = parse_bplist(buf) else { return false };
    let get_dict_field = |pairs: &[(usize, usize)], key: &str| -> Option<usize> {
        pairs.iter().find_map(|&(k, v)| match objs.get(k) {
            Some(BplistObj::Str(s)) if *s == key => Some(v),
            _ => None,
        })
    };
    let get_str = |idx: usize| -> Option<&str> {
        match objs.get(idx) {
            Some(BplistObj::Str(s)) => Some(*s),
            _ => None,
        }
    };
    let Some(BplistObj::Dict(root)) = objs.get(top) else { return false };
    let Some(ext_idx) = get_dict_field(root, "extensions") else { return false };
    let Some(BplistObj::Array(items)) = objs.get(ext_idx) else { return false };
    for &item in items {
        let Some(BplistObj::Dict(pairs)) = objs.get(item) else { continue };
        let Some(id) = get_dict_field(pairs, "identifier").and_then(get_str) else { continue };
        let Some(state) = get_dict_field(pairs, "state").and_then(get_str) else { continue };
        if state != "activated_enabled" || id.is_empty() || id.starts_with("com.apple.") {
            continue;
        }
        let has_net_cat = get_dict_field(pairs, "categories").is_some_and(|cidx| match objs.get(cidx) {
            Some(BplistObj::Array(cats)) => cats.iter().any(|&c| get_str(c).is_some_and(is_network_ext_category)),
            _ => false,
        });
        if !has_net_cat {
            continue;
        }
        if is_pure_packet_tunnel_ext(id) {
            continue;
        }
        return true;
    }
    false
}

fn parse_cidr_str(s: &str) -> Option<([u8; 4], u8)> {
    let (ip, prefix) = s.trim().split_once('/')?;
    let ip = ip.parse::<std::net::Ipv4Addr>().ok()?.octets();
    let prefix: u8 = prefix.parse().ok().filter(|&p| p <= 32)?;
    Some((mask_ipv4(ip, prefix), prefix))
}

/// Computes the egress CIDR strings to send to the guest given:
/// - `env_mode`: `KIRI_HOST_EGRESS` (`auto`, `always`, `off`, or comma-separated CIDRs)
/// - `shared_nat`: whether the macOS VM attached `VZNATNetworkDeviceAttachment`
/// - `has_net_ext`: whether an active third-party macOS NetworkExtension filter/proxy is enabled
/// - `tunnel_routes`: IPv4 prefixes routed over tunnel interfaces (`utun*`, `ipsec*`, `ppp*`, `gpd*`, `feth*`)
/// - `is_macos`: whether the host is macOS
#[cfg(test)]
pub fn host_egress_routes_with_nat(
    env_mode: Option<&str>,
    shared_nat: bool,
    has_net_ext: bool,
    tunnel_routes: &[([u8; 4], u8)],
    is_macos: bool,
) -> Vec<String> {
    host_egress_routes_with_bypass(env_mode, shared_nat, has_net_ext, tunnel_routes, &[], is_macos)
}

pub fn host_egress_routes_with_bypass(
    env_mode: Option<&str>,
    shared_nat: bool,
    has_net_ext: bool,
    tunnel_routes: &[([u8; 4], u8)],
    bypass_routes: &[([u8; 4], u8)],
    is_macos: bool,
) -> Vec<String> {
    let mode = env_mode.map(str::trim).unwrap_or("auto");
    if mode.eq_ignore_ascii_case("off") || mode.eq_ignore_ascii_case("0") || mode.eq_ignore_ascii_case("false") || mode.eq_ignore_ascii_case("no") {
        return Vec::new();
    }
    if mode.eq_ignore_ascii_case("always") || mode.eq_ignore_ascii_case("1") || mode.eq_ignore_ascii_case("true") || mode.eq_ignore_ascii_case("all") {
        return vec!["0.0.0.0/0".into()];
    }
    if mode.contains('/') {
        let mut inc = Vec::new();
        let mut exc = Vec::new();
        for tok in mode.split(',') {
            let tok = tok.trim();
            if let Some(rest) = tok.strip_prefix('!') {
                if let Some(c) = parse_cidr_str(rest) {
                    exc.push(c);
                }
            } else if let Some(c) = parse_cidr_str(tok) {
                inc.push(c);
            }
        }
        let mut out: Vec<String> = collapse_cidrs(inc)
            .into_iter()
            .map(|(ip, p)| format!("{}.{}.{}.{}/{p}", ip[0], ip[1], ip[2], ip[3]))
            .collect();
        if !out.is_empty() {
            out.extend(
                collapse_cidrs(exc)
                    .into_iter()
                    .map(|(ip, p)| format!("!{}.{}.{}.{}/{p}", ip[0], ip[1], ip[2], ip[3])),
            );
        }
        return out;
    }
    if !is_macos {
        return Vec::new();
    }
    if !shared_nat || has_net_ext {
        return vec!["0.0.0.0/0".into()];
    }
    let mut all = tunnel_routes.to_vec();
    all.push(FAKE_IP_CIDR);
    let mut collapsed = collapse_cidrs(all);
    if !bypass_routes.is_empty() {
        for &(t_net, t_prefix) in tunnel_routes {
            if bypass_routes.iter().any(|&(b_net, b_prefix)| b_prefix < t_prefix && cidr_contains(b_net, b_prefix, t_net))
                && !collapsed.contains(&(t_net, t_prefix))
            {
                collapsed.push((t_net, t_prefix));
            }
        }
        collapsed.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    }
    let mut out: Vec<String> = collapsed
        .into_iter()
        .map(|(ip, p)| format!("{}.{}.{}.{}/{p}", ip[0], ip[1], ip[2], ip[3]))
        .collect();
    out.extend(
        bypass_routes
            .iter()
            .map(|&(ip, p)| format!("!{}.{}.{}.{}/{p}", ip[0], ip[1], ip[2], ip[3])),
    );
    out
}

#[cfg(test)]
pub fn host_egress_routes_for(
    env_mode: Option<&str>,
    has_net_ext: bool,
    tunnel_routes: &[([u8; 4], u8)],
    is_macos: bool,
) -> Vec<String> {
    host_egress_routes_with_nat(env_mode, true, has_net_ext, tunnel_routes, is_macos)
}

#[cfg(target_os = "macos")]
fn dump_macos_route_table() -> Option<Vec<u8>> {
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, libc::AF_INET, libc::NET_RT_DUMP, 0];
    let mut len: libc::size_t = 0;
    // SAFETY: sysctl with null oldp queries the required buffer size.
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 6, std::ptr::null_mut(), &mut len, std::ptr::null_mut(), 0) } != 0 || len == 0 {
        return None;
    }
    // Add headroom in case a route is added between the two calls.
    len = len.saturating_add(4096);
    let mut buf = vec![0u8; len];
    // SAFETY: sysctl writes at most `len` bytes into `buf`.
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 6, buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) } != 0 {
        return None;
    }
    buf.truncate(len);
    Some(buf)
}

#[cfg(target_os = "macos")]
fn macos_ifname(index: u16) -> Option<String> {
    let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
    // SAFETY: `buf` is IFNAMSIZ bytes, as if_indextoname requires.
    let ptr = unsafe { libc::if_indextoname(index as libc::c_uint, buf.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    // SAFETY: if_indextoname NUL-terminates `buf` on success.
    Some(unsafe { std::ffi::CStr::from_ptr(ptr) }.to_string_lossy().into_owned())
}

#[cfg(target_os = "macos")]
fn macos_active_ipv4_tunnels() -> Vec<ActiveTunnel> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs allocates `list`, freed below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = list;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node from `getifaddrs`.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
            continue;
        }
        let flags = ifa.ifa_flags as i32;
        if flags & (libc::IFF_UP | libc::IFF_RUNNING) != (libc::IFF_UP | libc::IFF_RUNNING)
            || flags & libc::IFF_LOOPBACK != 0
        {
            continue;
        }
        // SAFETY: `ifa_addr` is non-null.
        if i32::from(unsafe { (*ifa.ifa_addr).sa_family }) != libc::AF_INET {
            continue;
        }
        // SAFETY: `ifa_name` is NUL-terminated by `getifaddrs`.
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_string_lossy().into_owned();
        if !is_tunnel_iface(&name) {
            continue;
        }
        // SAFETY: `sa_family == AF_INET` guarantees a `sockaddr_in`.
        let ip = unsafe { (*(ifa.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr }.to_ne_bytes();
        if !is_routable_tunnel_ipv4(ip) {
            continue;
        }
        let prefix = if !ifa.ifa_netmask.is_null() {
            // SAFETY: `ifa_netmask` is non-null; `sa_len` gives its valid byte length.
            let sa_len = unsafe { (*ifa.ifa_netmask).sa_len } as usize;
            let sa_family = i32::from(unsafe { (*ifa.ifa_netmask).sa_family });
            if sa_family == libc::AF_INET || sa_family == 0 {
                let avail = sa_len.saturating_sub(4).min(4);
                let mut mask = [0u8; 4];
                if avail > 0 {
                    // SAFETY: `4 + avail <= sa_len`, within the kernel-allocated sockaddr.
                    let bytes = unsafe { std::slice::from_raw_parts(ifa.ifa_netmask.cast::<u8>(), sa_len) };
                    mask[..avail].copy_from_slice(&bytes[4..4 + avail]);
                }
                u32::from_be_bytes(mask).leading_ones() as u8
            } else {
                32
            }
        } else {
            32
        };
        let point_to_point = flags & libc::IFF_POINTOPOINT != 0;
        let peer = if point_to_point && !ifa.ifa_dstaddr.is_null() {
            // SAFETY: `ifa_dstaddr` is non-null.
            let sa_family = i32::from(unsafe { (*ifa.ifa_dstaddr).sa_family });
            let sa_len = unsafe { (*ifa.ifa_dstaddr).sa_len } as usize;
            if sa_family == libc::AF_INET && sa_len >= 8 {
                // SAFETY: `sa_family == AF_INET` and `sa_len >= 8` guarantees `sin_addr` is readable.
                let bytes = unsafe { std::slice::from_raw_parts(ifa.ifa_dstaddr.cast::<u8>(), 8) };
                Some([bytes[4], bytes[5], bytes[6], bytes[7]])
            } else {
                None
            }
        } else {
            None
        };
        let tunnel = ActiveTunnel { name, ip, prefix, peer, point_to_point };
        if !out.contains(&tunnel) {
            out.push(tunnel);
        }
    }
    // SAFETY: `list` came from `getifaddrs` and is freed once.
    unsafe { libc::freeifaddrs(list) };
    out
}

pub fn current_egress_routes() -> Vec<String> {
    let env_mode = std::env::var("KIRI_HOST_EGRESS").ok();
    #[cfg(target_os = "macos")]
    let (has_ext, plan) = {
        let ext = std::fs::read("/Library/SystemExtensions/db.plist")
            .ok()
            .is_some_and(|b| has_active_network_extension(&b));
        let active_tunnels = macos_active_ipv4_tunnels();
        let dump = dump_macos_route_table().unwrap_or_default();
        let plan = parse_macos_egress_plan(&dump, macos_ifname, &active_tunnels);
        (ext, plan)
    };
    #[cfg(not(target_os = "macos"))]
    let (has_ext, plan) = (false, MacosEgressPlan::default());
    host_egress_routes_with_bypass(
        env_mode.as_deref(),
        vm_has_uplink(),
        has_ext,
        &plan.tunnel_routes,
        &plan.bypass_routes,
        cfg!(target_os = "macos"),
    )
}

/// Sends the initial egress routes to `vm` and, on macOS, watches `PF_ROUTE`
/// for routing table changes (a VPN connecting or disconnecting while Kiri
/// runs) so `Msg::SetEgressRoutes` stays current without restarting the VM.
pub fn sync_egress_routes(vm: &Arc<VmLink>) {
    let initial = current_egress_routes();
    if !initial.is_empty() {
        let _ = vm.set_egress_routes(&initial);
    }
    #[cfg(target_os = "macos")]
    {
        let weak = Arc::downgrade(vm);
        let _ = std::thread::Builder::new().name("kiri-route-watch".into()).spawn(move || {
            watch_macos_routes(weak, initial);
        });
    }
}

#[cfg(target_os = "macos")]
fn watch_macos_routes(weak: std::sync::Weak<VmLink>, mut last: Vec<String>) {
    // SAFETY: opening a raw PF_ROUTE socket to hear kernel routing changes.
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
    let sock = if fd >= 0 {
        // SAFETY: `fd` is a fresh descriptor owned only here.
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            let tv = libc::timeval { tv_sec: 2, tv_usec: 0 };
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
            Some(OwnedFd::from_raw_fd(fd))
        }
    } else {
        None
    };
    let mut buf = [0u8; 4096];
    loop {
        match &sock {
            Some(s) => {
                // SAFETY: reading into a local buffer with SO_RCVTIMEO set.
                let n = unsafe { libc::read(s.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    // Drain any burst of route messages before dumping once.
                    // SAFETY: non-blocking recv into a local buffer.
                    while unsafe { libc::recv(s.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) } > 0 {}
                    // Refresh `scutil --dns` split-DNS resolvers immediately when
                    // a VPN connects or disconnects, even if a security network
                    // extension already kept `current_egress_routes()` at 0.0.0.0/0 (#1067).
                    super::dns::invalidate_scutil_cache();
                }
            }
            None => std::thread::sleep(Duration::from_secs(2)),
        }
        let Some(vm) = weak.upgrade().filter(|v| !v.is_disconnected()) else {
            return;
        };
        let next = current_egress_routes();
        if next != last {
            last = next;
            let _ = vm.set_egress_routes(&last);
        }
    }
}

/// vsock port the guest dials for SSH agent connections.
pub const SSH_AGENT_PORT: u32 = 1027;

/// Host SSH agent socket last bind-mounted explicitly by a host-side create
/// (or restored at start from a strict user agent mount) on macOS. Validated
/// before storing (canonicalized, owned Unix socket, allowed SSH agent path,
/// never Kiri's own socket) and re-checked on every connection.
static PREFERRED_SSH_AUTH_SOCK: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

/// Normalizes an absolute path lexically (`//`, `/./`, `/../`) without
/// touching the filesystem.
fn lexical_clean_path(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    format!("/{}", out.join("/"))
}

/// Whether `path` is Apple launchd's default per-session SSH agent socket:
/// `/private/tmp/com.apple.launchd.<id>/Listeners`,
/// `/tmp/com.apple.launchd.<id>/Listeners`,
/// `/private/var/run/com.apple.launchd.<id>/Listeners`, or
/// `/var/run/com.apple.launchd.<id>/Listeners`.
pub(crate) fn is_launchd_ssh_sock(path: &std::path::Path) -> bool {
    let Some(s) = path.to_str() else { return false };
    if !s.starts_with('/') {
        return false;
    }
    let clean = lexical_clean_path(s);
    const PREFIXES: &[&str] = &["/private/tmp/", "/tmp/", "/private/var/run/", "/var/run/"];
    let Some(rest) = PREFIXES.iter().find_map(|p| clean.strip_prefix(p)) else {
        return false;
    };
    let Some(dir) = rest.strip_suffix("/Listeners") else {
        return false;
    };
    dir.starts_with("com.apple.launchd.")
        && !dir.contains('/')
        && dir.len() > "com.apple.launchd.".len()
}

/// Whether `path` exists as a Unix domain socket owned by this process's
/// effective UID (follows symlinks, matching `UnixStream::connect`).
pub(crate) fn is_owned_unix_socket(path: &std::path::Path) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    // SAFETY: geteuid only reads this process's effective user ID.
    meta.file_type().is_socket() && meta.uid() == unsafe { libc::geteuid() }
}

fn is_kiri_run_dir(dir: &std::path::Path) -> bool {
    match dir.file_name().and_then(|n| n.to_str()) {
        Some("kiri") => true,
        Some("run") => dir
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(".kiri") || n == "kiri"),
        _ => false,
    }
}

/// Whether `path` is Kiri's own daemon socket or sits inside Kiri's runtime
/// socket directory (`~/.kiri*/run/` or `/run/kiri/`). Never allowed as an SSH
/// agent upstream.
pub(crate) fn is_kiri_socket_path(path: &std::path::Path) -> bool {
    let Some(s) = path.to_str() else { return false };
    if super::binds::engine_socket(s).is_some() {
        return true;
    }
    let clean = std::path::PathBuf::from(lexical_clean_path(s));
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| clean.clone());
    for own in [super::socket_path().ok(), super::home_socket_path().ok()].into_iter().flatten() {
        let own_clean = std::path::PathBuf::from(lexical_clean_path(&own.to_string_lossy()));
        let own_canon = std::fs::canonicalize(&own).unwrap_or_else(|_| own_clean.clone());
        if canon == own_canon || clean == own_clean {
            return true;
        }
        if let Some(dir) = own_canon.parent()
            && is_kiri_run_dir(dir)
            && canon.starts_with(dir)
        {
            return true;
        }
        if let Some(dir) = own_clean.parent()
            && is_kiri_run_dir(dir)
            && clean.starts_with(dir)
        {
            return true;
        }
    }
    false
}

/// Whether `path` (already canonicalized when on disk, or lexically cleaned
/// otherwise) names a well-known macOS SSH agent socket:
/// - Apple launchd's `com.apple.launchd.*/Listeners`
/// - GnuPG's `S.gpg-agent.ssh` under a Mac user or temp share
/// - 1Password's `~/.1password/agent.sock` or
///   `~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock`
pub(crate) fn is_known_mac_ssh_agent_sock_path(path: &std::path::Path) -> bool {
    if is_launchd_ssh_sock(path) {
        return true;
    }
    let Some(s) = path.to_str() else { return false };
    if !s.starts_with('/') {
        return false;
    }
    let clean = lexical_clean_path(s);
    if clean.ends_with("/S.gpg-agent.ssh") {
        const SHARES: &[&str] = &[
            "/Users/",
            "/Volumes/",
            "/private/tmp/",
            "/tmp/",
            "/private/var/folders/",
            "/var/folders/",
        ];
        if SHARES.iter().any(|p| clean.starts_with(p)) {
            return true;
        }
        for var in ["HOME", "GNUPGHOME"] {
            if let Some(dir) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                let base = lexical_clean_path(&dir.to_string_lossy());
                if clean.strip_prefix(&base).is_some_and(|r| r.starts_with('/')) {
                    return true;
                }
            }
        }
        return false;
    }
    const ONE_PASSWORD_SUFFIXES: &[&str] = &[
        "/.1password/agent.sock",
        "/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock",
    ];
    for suffix in ONE_PASSWORD_SUFFIXES {
        if let Some(prefix) = clean.strip_suffix(suffix) {
            if prefix.starts_with("/Users/") || prefix.starts_with("/Volumes/") {
                return true;
            }
            if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty())
                && prefix == lexical_clean_path(&home.to_string_lossy())
            {
                return true;
            }
        }
    }
    false
}

/// Strict allowlist used when restoring a preferred SSH agent socket on
/// container start (without caller context): only permits launchd's
/// `Listeners`, 1Password's `agent.sock` directly under the user's `$HOME`,
/// or GnuPG's `S.gpg-agent.ssh` inside `~/.gnupg`, `$GNUPGHOME`, or
/// `gpgconf --list-dirs agent-ssh-socket`.
fn is_strict_mac_ssh_agent_sock_path_for(
    path: &std::path::Path,
    home: Option<&std::path::Path>,
    gnupg_home: Option<&std::path::Path>,
    gpgconf_sock: Option<&std::path::Path>,
) -> bool {
    if is_launchd_ssh_sock(path) {
        return true;
    }
    let Some(s) = path.to_str() else { return false };
    if !s.starts_with('/') {
        return false;
    }
    let clean = lexical_clean_path(s);
    let same = |candidate: std::path::PathBuf| -> bool {
        let cand_clean = lexical_clean_path(&candidate.to_string_lossy());
        if clean == cand_clean {
            return true;
        }
        std::fs::canonicalize(&candidate)
            .ok()
            .and_then(|c| c.to_str().map(lexical_clean_path))
            .is_some_and(|c| c == clean)
    };
    if let Some(h) = home {
        for rel in [
            ".gnupg/S.gpg-agent.ssh",
            ".1password/agent.sock",
            "Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock",
        ] {
            if same(h.join(rel)) {
                return true;
            }
        }
    }
    if let Some(g) = gnupg_home
        && same(g.join("S.gpg-agent.ssh"))
    {
        return true;
    }
    if let Some(sock) = gpgconf_sock
        && same(sock.to_path_buf())
    {
        return true;
    }
    false
}

/// Whether a `gpg-agent.conf` file enables SSH agent support via an
/// uncommented `enable-ssh-support` directive.
fn gpg_agent_ssh_enabled(conf: &str) -> bool {
    let mut enabled = false;
    for line in conf.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        match line.split_whitespace().next() {
            Some("enable-ssh-support") => enabled = true,
            Some("no-enable-ssh-support") => enabled = false,
            _ => {}
        }
    }
    enabled
}

fn launchctl_getenv(var: &str) -> Option<std::path::PathBuf> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let out = std::process::Command::new("/bin/launchctl")
        .args(["getenv", var])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let p = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!p.is_empty()).then(|| p.into())
}

fn gpgconf_candidates() -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            if !dir.as_os_str().is_empty() {
                out.push(dir.join("gpgconf"));
            }
        }
    }
    for fallback in [
        "/opt/homebrew/bin/gpgconf",
        "/usr/local/bin/gpgconf",
        "/usr/local/MacGPG2/bin/gpgconf",
    ] {
        let p = std::path::PathBuf::from(fallback);
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

fn is_executable_file(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
}

fn gpgconf_agent_ssh_socket(gnupg_home: Option<&std::path::Path>) -> Option<std::path::PathBuf> {
    let bin = gpgconf_candidates().into_iter().find(|p| is_executable_file(p))?;
    let mut cmd = std::process::Command::new(bin);
    cmd.args(["--list-dirs", "agent-ssh-socket"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Some(dir) = gnupg_home {
        cmd.env("GNUPGHOME", dir);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!s.is_empty()).then(|| std::path::PathBuf::from(s))
}

/// Checks whether GPG SSH support is enabled in `$GNUPGHOME/gpg-agent.conf`
/// (when `GNUPGHOME` is set) or `~/.gnupg/gpg-agent.conf`, and if so returns
/// candidate GPG SSH agent socket paths in preference order.
fn gather_gpg_ssh_info(
    gnupg_home: Option<&std::path::Path>,
    home: Option<&std::path::Path>,
    gpgconf_sock: impl FnOnce(Option<&std::path::Path>) -> Option<std::path::PathBuf>,
) -> (bool, Vec<std::path::PathBuf>) {
    let conf_dir = gnupg_home.map(std::path::Path::to_path_buf).or_else(|| home.map(|h| h.join(".gnupg")));
    let enabled = conf_dir
        .as_deref()
        .and_then(|d| std::fs::read_to_string(d.join("gpg-agent.conf")).ok())
        .is_some_and(|text| gpg_agent_ssh_enabled(&text));
    if !enabled {
        return (false, Vec::new());
    }
    let mut socks = Vec::new();
    let mut push_unique = |p: std::path::PathBuf| {
        if !p.as_os_str().is_empty() && !socks.contains(&p) {
            socks.push(p);
        }
    };
    if let Some(g) = gnupg_home {
        push_unique(g.join("S.gpg-agent.ssh"));
    }
    if let Some(s) = gpgconf_sock(gnupg_home) {
        push_unique(s);
    }
    if let Some(h) = home {
        push_unique(h.join(".gnupg/S.gpg-agent.ssh"));
    }
    (true, socks)
}

/// Inputs to [`resolve_ssh_auth_sock_candidates`], factored out so the macOS
/// resolution order can be unit-tested without touching process environment or
/// spawning `launchctl`/`gpgconf`.
#[derive(Default)]
struct SshAuthInputs {
    preferred: Option<std::path::PathBuf>,
    env_sock: Option<std::path::PathBuf>,
    launchctl_sock: Option<std::path::PathBuf>,
    gpg_ssh_enabled: bool,
    gpg_sockets: Vec<std::path::PathBuf>,
}

/// Orders live host SSH agent socket candidates on macOS:
/// 1. Explicit host SSH agent socket recorded from a Mac bind mount.
/// 2. Explicit non-launchd `$SSH_AUTH_SOCK` in this process's environment.
/// 3. Explicit non-launchd `launchctl getenv SSH_AUTH_SOCK`.
/// 4. GnuPG's `S.gpg-agent.ssh` when `gpg-agent.conf` has `enable-ssh-support`.
/// 5. Fallback to launchd's default `com.apple.launchd.*/Listeners` socket.
fn resolve_ssh_auth_sock_candidates(
    inputs: &SshAuthInputs,
    is_live: impl Fn(&std::path::Path) -> bool,
) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut push_unique = |p: &std::path::Path| {
        if !p.as_os_str().is_empty() && !out.iter().any(|existing: &std::path::PathBuf| existing == p) {
            out.push(p.to_path_buf());
        }
    };
    // 1) Explicit host SSH agent socket recorded from a Mac bind mount.
    if let Some(p) = inputs.preferred.as_deref()
        && is_live(p)
    {
        push_unique(p);
    }
    // 2) Explicit non-launchd $SSH_AUTH_SOCK from daemon environment.
    if let Some(p) = inputs.env_sock.as_deref()
        && !is_launchd_ssh_sock(p)
        && is_live(p)
    {
        push_unique(p);
    }
    // 3) Explicit non-launchd `launchctl getenv SSH_AUTH_SOCK`.
    if let Some(p) = inputs.launchctl_sock.as_deref()
        && !is_launchd_ssh_sock(p)
        && is_live(p)
    {
        push_unique(p);
    }
    // 4) GPG SSH agent socket when `enable-ssh-support` is configured.
    if inputs.gpg_ssh_enabled {
        for p in &inputs.gpg_sockets {
            if is_live(p) {
                push_unique(p);
            }
        }
    }
    // 5) Fallback to launchd's Listeners socket from env or launchctl.
    for p in [inputs.env_sock.as_deref(), inputs.launchctl_sock.as_deref()].into_iter().flatten() {
        if is_live(p) {
            push_unique(p);
        }
    }
    out
}

#[cfg(test)]
fn resolve_ssh_auth_sock(
    inputs: &SshAuthInputs,
    is_live: impl Fn(&std::path::Path) -> bool,
) -> Option<std::path::PathBuf> {
    resolve_ssh_auth_sock_candidates(inputs, is_live).into_iter().next()
}

fn gather_ssh_auth_inputs(include_preferred: bool) -> SshAuthInputs {
    let preferred = if include_preferred {
        PREFERRED_SSH_AUTH_SOCK.lock().unwrap_or_else(|e| e.into_inner()).clone()
    } else {
        None
    };
    let env_sock = std::env::var_os("SSH_AUTH_SOCK")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);
    if !cfg!(target_os = "macos") {
        return SshAuthInputs {
            preferred: None,
            env_sock,
            launchctl_sock: None,
            gpg_ssh_enabled: false,
            gpg_sockets: Vec::new(),
        };
    }
    let launchctl_sock = launchctl_getenv("SSH_AUTH_SOCK");
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);
    let gnupg_home = std::env::var_os("GNUPGHOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| launchctl_getenv("GNUPGHOME"));
    let (gpg_ssh_enabled, gpg_sockets) = gather_gpg_ssh_info(
        gnupg_home.as_deref(),
        home.as_deref(),
        gpgconf_agent_ssh_socket,
    );
    SshAuthInputs {
        preferred,
        env_sock,
        launchctl_sock,
        gpg_ssh_enabled,
        gpg_sockets,
    }
}

fn ssh_auth_sock_candidates_for(include_preferred: bool) -> Vec<std::path::PathBuf> {
    let inputs = gather_ssh_auth_inputs(include_preferred);
    if cfg!(target_os = "macos") {
        resolve_ssh_auth_sock_candidates(&inputs, is_owned_unix_socket)
    } else {
        // On Linux the daemon may run as root while $SSH_AUTH_SOCK belongs
        // to a non-root user, so keep the existing env behavior.
        inputs.env_sock.into_iter().collect()
    }
}

/// The host's discovered SSH agent socket, ignoring any previously recorded
/// bind-mount preference (so bind-mount validation cannot bootstrap itself).
pub(crate) fn default_ssh_auth_sock() -> Option<std::path::PathBuf> {
    ssh_auth_sock_candidates_for(false).into_iter().next()
}

/// Whether `canon` (already canonicalized) matches the daemon's discovered
/// host SSH agent socket (`default_ssh_auth_sock()`).
pub(crate) fn matches_default_ssh_auth_sock(canon: &std::path::Path) -> bool {
    let Some(default) = default_ssh_auth_sock() else { return false };
    let default_canon = std::fs::canonicalize(&default).unwrap_or(default);
    canon == default_canon
}

fn set_preferred_ssh_auth_sock_inner(path: &std::path::Path, strict: bool) -> bool {
    let Ok(canon) = std::fs::canonicalize(path) else {
        return false;
    };
    if !is_owned_unix_socket(&canon) || is_kiri_socket_path(&canon) {
        return false;
    }
    let allowed = if strict {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from);
        let gnupg_home = std::env::var_os("GNUPGHOME")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .or_else(|| launchctl_getenv("GNUPGHOME"));
        let gpgconf_sock = canon
            .file_name()
            .is_some_and(|n| n == "S.gpg-agent.ssh")
            .then(|| gpgconf_agent_ssh_socket(gnupg_home.as_deref()))
            .flatten();
        is_strict_mac_ssh_agent_sock_path_for(&canon, home.as_deref(), gnupg_home.as_deref(), gpgconf_sock.as_deref())
            || matches_default_ssh_auth_sock(&canon)
    } else {
        is_known_mac_ssh_agent_sock_path(&canon) || matches_default_ssh_auth_sock(&canon)
    };
    if !allowed {
        return false;
    }
    *PREFERRED_SSH_AUTH_SOCK.lock().unwrap_or_else(|e| e.into_inner()) = Some(canon);
    true
}

/// Records an explicitly bind-mounted Mac SSH agent socket (from a host
/// caller) as the preferred upstream for `serve_ssh_agent`, after verifying
/// canonical path, Unix socket type, current-UID ownership, allowlist, and
/// that it is never Kiri's own daemon socket.
pub(crate) fn set_preferred_ssh_auth_sock(path: &std::path::Path) -> bool {
    set_preferred_ssh_auth_sock_inner(path, false)
}

/// Strict variant used on container start (when caller identity is no longer
/// present): only records sockets under the user's own GPG/1Password/launchd
/// locations or matching `default_ssh_auth_sock()`.
pub(crate) fn set_preferred_ssh_auth_sock_strict(path: &std::path::Path) -> bool {
    set_preferred_ssh_auth_sock_inner(path, true)
}

#[cfg(test)]
pub(crate) static PREFERRED_SSH_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub(crate) fn current_preferred_ssh_auth_sock() -> Option<std::path::PathBuf> {
    PREFERRED_SSH_AUTH_SOCK.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

#[cfg(test)]
pub(crate) fn clear_preferred_ssh_auth_sock() {
    *PREFERRED_SSH_AUTH_SOCK.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// One container connection to the SSH agent, relayed to the Mac's agent.
pub fn serve_ssh_agent(stream: kiri_vmm::VsockStream) {
    let Some(permit) = tcp_permit(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)) else {
        shutdown_fd(stream.fd.as_raw_fd(), libc::SHUT_RDWR);
        drop(stream);
        return;
    };
    spawn_relay("kiri-ssh-agent", move || {
        let _permit = permit;
        let guest_fd = stream.fd.as_raw_fd();
        if let Some(agent) = ssh_auth_sock_candidates_for(true)
            .into_iter()
            .find_map(|path| std::os::unix::net::UnixStream::connect(path).ok())
        {
            let _ = relay_guest_target(guest_fd, agent.as_raw_fd());
        }
        shutdown_fd(guest_fd, libc::SHUT_RDWR);
        drop(stream);
    });
}

/// vsock port the guest dials for the macOS Apple Silicon per-container GPU
/// socket channel (`--gpus`, #356).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub const GPU_BRIDGE_PORT: u32 = kiri_proto::GPU_BRIDGE_PORT;

/// Maximum concurrent GPU bridge streams relayed to the host socket so GPU
/// traffic cannot starve SSH agent or port-forwarding relays.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const MAX_GPU_BRIDGE_CONNS: usize = 64;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
static GPU_BRIDGE_ACTIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
struct GpuBridgePermit;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl GpuBridgePermit {
    fn try_acquire() -> Option<Self> {
        use std::sync::atomic::Ordering;
        let mut cur = GPU_BRIDGE_ACTIVE.load(Ordering::Acquire);
        loop {
            if cur >= MAX_GPU_BRIDGE_CONNS {
                return None;
            }
            match GPU_BRIDGE_ACTIVE.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self),
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl Drop for GpuBridgePermit {
    fn drop(&mut self) {
        GPU_BRIDGE_ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

/// Returns whether `path` / `md` points to Kiri's own control sockets (Docker
/// API, containerd API, CRI, or keeper sockets) by path name or `(dev, ino)`
/// identity, which the GPU bridge must never dial.
#[cfg(any(all(target_os = "macos", target_arch = "aarch64"), test))]
fn is_kiri_control_socket(path: &std::path::Path, md: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    if let Some(s) = path.to_str()
        && super::binds::engine_socket(s).is_some()
    {
        return true;
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if matches!(name, "docker.sock" | "containerd.sock" | "cri.sock" | "api.sock" | "ctl.sock") {
        return true;
    }
    let id = (md.dev(), md.ino());
    for own in [
        super::socket_path().ok(),
        super::home_socket_path().ok(),
        super::containerd::socket_path().ok(),
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(own_md) = std::fs::metadata(&own)
            && (own_md.dev(), own_md.ino()) == id
        {
            return true;
        }
        let own_canon = std::fs::canonicalize(&own).unwrap_or(own);
        if path == own_canon {
            return true;
        }
    }
    false
}

/// Validates a host GPU bridge Unix socket path:
/// - Must be a real Unix socket (NOT a symlink) owned by the current effective UID.
/// - Its immediate parent directory must be owned by `euid` with no group/world
///   write bits (`mode & 0o022 == 0`).
/// - Every ancestor directory up to `/` must be owned by `euid` or root (`0`)
///   and either non-group/world-writable or a root-owned sticky directory.
/// - Must not match any of Kiri's own control sockets by path or `(dev, ino)`.
#[cfg(any(all(target_os = "macos", target_arch = "aarch64"), test))]
pub(crate) fn validated_gpu_bridge_sock(path: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let lmd = std::fs::symlink_metadata(path).ok()?;
    if lmd.file_type().is_symlink() || !lmd.file_type().is_socket() {
        return None;
    }
    // SAFETY: geteuid only reads this process's effective UID.
    let euid = unsafe { libc::geteuid() };
    if lmd.uid() != euid {
        return None;
    }
    let parent = path.parent()?;
    let parent_canon = std::fs::canonicalize(parent).ok()?;
    let parent_md = std::fs::metadata(&parent_canon).ok()?;
    if !parent_md.is_dir() || parent_md.uid() != euid || parent_md.mode() & 0o022 != 0 {
        return None;
    }
    // Verify the entire ancestor directory chain up to `/`.
    let mut anc = parent_canon.parent();
    while let Some(dir) = anc {
        let md = std::fs::metadata(dir).ok()?;
        if !md.is_dir() {
            return None;
        }
        let owner_ok = md.uid() == euid || md.uid() == 0;
        let perms_ok = md.mode() & 0o022 == 0 || (md.uid() == 0 && md.mode() & 0o1000 != 0);
        if !owner_ok || !perms_ok {
            return None;
        }
        anc = dir.parent();
    }
    let resolved = parent_canon.join(path.file_name()?);
    let rmd = std::fs::symlink_metadata(&resolved).ok()?;
    if rmd.file_type().is_symlink() || !rmd.file_type().is_socket() || rmd.uid() != euid {
        return None;
    }
    if is_kiri_control_socket(&resolved, &rmd) {
        return None;
    }
    Some(resolved)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn gpu_bridge_sock_path() -> Option<std::path::PathBuf> {
    let raw = match std::env::var_os("KIRI_GPU_SOCK").filter(|v| !v.is_empty()) {
        Some(p) => std::path::PathBuf::from(p),
        None => super::state_dir().ok()?.join("run/gpu.sock"),
    };
    validated_gpu_bridge_sock(&raw)
}

#[cfg(any(all(target_os = "macos", target_arch = "aarch64"), test))]
fn peer_matches_euid(sock: &std::os::unix::net::UnixStream) -> bool {
    #[cfg(target_os = "macos")]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: getpeereid writes peer euid/egid of an owned connected Unix socket.
        if unsafe { libc::getpeereid(sock.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return false;
        }
        // SAFETY: geteuid only reads this process's effective UID.
        uid == unsafe { libc::geteuid() }
    }
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: SO_PEERCRED writes a ucred struct for an owned connected Unix socket.
        if unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        } != 0
        {
            return false;
        }
        // SAFETY: geteuid only reads this process's effective UID.
        cred.uid == unsafe { libc::geteuid() }
    }
}

/// Probes whether `path` has a live GPU bridge server accepting connections
/// owned by the current effective UID, using a bounded non-blocking connect
/// so a stale leftover socket file never tricks `--gpus` into succeeding.
#[cfg(any(all(target_os = "macos", target_arch = "aarch64"), test))]
pub(crate) fn probe_gpu_bridge_sock(path: &std::path::Path) -> bool {
    let Some(valid) = validated_gpu_bridge_sock(path) else {
        return false;
    };
    let Ok(bytes) = std::ffi::CString::new(valid.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    // SAFETY: plain non-blocking AF_UNIX socket creation and bounded connect probe.
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return false;
        }
        let owned = OwnedFd::from_raw_fd(fd);
        if set_nonblocking_cloexec(owned.as_raw_fd()).is_err() {
            return false;
        }
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let slice = bytes.as_bytes_with_nul();
        if slice.len() > addr.sun_path.len() {
            return false;
        }
        std::ptr::copy_nonoverlapping(slice.as_ptr(), addr.sun_path.as_mut_ptr().cast(), slice.len());
        let rc = libc::connect(
            owned.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        );
        if rc != 0 {
            let err = io::Error::last_os_error().raw_os_error();
            if !matches!(err, Some(libc::EINPROGRESS | libc::EAGAIN)) {
                return false;
            }
            let mut pfd = libc::pollfd { fd: owned.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
            if libc::poll(&mut pfd, 1, 100) <= 0 || pfd.revents & libc::POLLOUT == 0 {
                return false;
            }
            let mut so_err: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            if libc::getsockopt(
                owned.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut so_err as *mut libc::c_int).cast(),
                &mut len,
            ) != 0
                || so_err != 0
            {
                return false;
            }
        }
        let stream = std::os::unix::net::UnixStream::from(owned);
        peer_matches_euid(&stream)
    }
}

/// Whether the host Apple Silicon GPU bridge is both path-validated and
/// actively accepting connections from the current effective UID.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn gpu_bridge_available() -> bool {
    let raw = match std::env::var_os("KIRI_GPU_SOCK").filter(|v| !v.is_empty()) {
        Some(p) => std::path::PathBuf::from(p),
        None => match super::state_dir() {
            Ok(d) => d.join("run/gpu.sock"),
            Err(_) => return false,
        },
    };
    probe_gpu_bridge_sock(&raw)
}

/// One container connection to `/run/kiri/gpu.sock`, relayed over vsock to
/// `~/.kiri/run/gpu.sock` (or `KIRI_GPU_SOCK`) on Apple Silicon (#356).
/// Uses a dedicated connection cap separate from TCP port forwarding and
/// authenticates the connected peer UID via `getpeereid` before relaying.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn serve_gpu_bridge(stream: kiri_vmm::VsockStream) {
    let Some(permit) = GpuBridgePermit::try_acquire() else {
        shutdown_fd(stream.fd.as_raw_fd(), libc::SHUT_RDWR);
        drop(stream);
        return;
    };
    spawn_relay("kiri-gpu-bridge", move || {
        let _permit = permit;
        let guest_fd = stream.fd.as_raw_fd();
        if let Some(sock_path) = gpu_bridge_sock_path()
            && let Ok(host) = std::os::unix::net::UnixStream::connect(sock_path)
            && peer_matches_euid(&host)
        {
            let _ = relay_guest_target(guest_fd, host.as_raw_fd());
        }
        shutdown_fd(guest_fd, libc::SHUT_RDWR);
        drop(stream);
    });
}

/// vsock port the guest dials for the engine's API: containers that mount
/// the docker socket (crates/kiri/src/daemon/binds.rs).
pub const ENGINE_API_PORT: u32 = 1036;

/// One container connection to the engine's API, served like any other
/// client's, marked as a container's.
pub fn serve_engine_api(stream: kiri_vmm::VsockStream, engine: std::sync::Weak<super::engine::Engine>) {
    let Some(permit) = super::try_acquire_container_conn() else {
        drop(stream);
        return;
    };
    spawn_relay("kiri-engine-api", move || {
        let _permit = permit;
        // Served here rather than through the daemon's socket, so the API
        // knows these requests are a container's (caller.rs).
        let Some(engine) = engine.upgrade() else { return };
        let _ = relay_engine_api(&stream.fd, move |ours| {
            let _ = super::api::serve(ours, engine, super::caller::Caller::Container);
        });
        drop(stream);
    });
}

fn set_nonblocking_cloexec(fd: std::os::fd::RawFd) -> io::Result<()> {
    // SAFETY: fcntl on a descriptor we own.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: F_GETFL takes no extra args on a descriptor we own.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_NONBLOCK == 0 {
        // SAFETY: F_SETFL with O_NONBLOCK on a descriptor we own.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(target_os = "macos")]
    {
        let one: libc::c_int = 1;
        // SAFETY: best-effort SO_NOSIGPIPE on a descriptor we own.
        unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, (&one as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t) };
    }
    Ok(())
}

fn shutdown_fd(fd: std::os::fd::RawFd, how: libc::c_int) {
    // SAFETY: caller owns or keeps `fd` alive for the duration of the relay.
    unsafe { libc::shutdown(fd, how) };
}

/// Returns true when `fd`'s peer has closed its read side (full `close()` or
/// `SHUT_RDWR`) so any further write would fail with `EPIPE` / `ECONNRESET`.
/// On macOS Unix domain socketpairs (`VZVirtioSocketConnection`), `POLLHUP`
/// also fires on peer `SHUT_WR`, whereas a zero-byte `send()` returns `0` for
/// a write half-close and `EPIPE` once the peer has fully closed (#1412).
fn peer_write_closed(fd: std::os::fd::RawFd) -> bool {
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT;
    #[cfg(not(target_os = "linux"))]
    let flags = libc::MSG_DONTWAIT;
    // SAFETY: zero-length send on a non-blocking socket with SIGPIPE suppressed
    // (`SO_NOSIGPIPE` on macOS via `set_nonblocking_cloexec`, `MSG_NOSIGNAL` on Linux).
    let n = unsafe { libc::send(fd, std::ptr::null(), 0, flags) };
    if n >= 0 {
        return false;
    }
    matches!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::EPIPE | libc::ECONNRESET | libc::ENOTCONN)
    )
}

/// How often a guest-EOF relay re-checks whether the guest has closed its read
/// side while waiting on a quiet host target (#1412).
const GUEST_CLOSE_POLL: Duration = Duration::from_millis(250);

/// Grace window after the host target closes its write side (`t_eof` with
/// `t2g` drained) while the guest stream has not yet closed: on macOS
/// `Virtualization.framework`, `shutdown(guest_fd, SHUT_WR)` is not forwarded
/// across `VZVirtioSocketConnection` until `VsockStream` is dropped (#1077).
/// Waiting briefly while `guest_fd` is idle lets any actively streaming client
/// upload continue without truncation, gives `Virtualization.framework` time
/// to drain the XPC socketpair into the guest virtio ring, and tears down idle
/// half-open streams promptly so neither threads nor descriptors leak.
const POST_TARGET_EOF_GRACE: Duration = Duration::from_millis(200);

fn read_exact_timeout(fd: std::os::fd::RawFd, buf: &mut [u8], timeout: Duration) -> io::Result<()> {
    set_nonblocking_cloexec(fd)?;
    let deadline = Instant::now() + timeout;
    let mut got = 0;
    while got < buf.len() {
        // SAFETY: `buf[got..]` is writable and `fd` is owned by the caller.
        let n = unsafe { libc::read(fd, buf[got..].as_mut_ptr().cast(), buf.len() - got) };
        if n > 0 {
            got += n as usize;
            continue;
        }
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(c) if c == libc::EAGAIN || c == libc::EWOULDBLOCK => {}
            _ => return Err(e),
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out reading guest relay header"));
        }
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let wait_ms = rem.as_millis().clamp(1, 5_000) as libc::c_int;
        // SAFETY: polling single descriptor owned by the caller.
        let r = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
        if r < 0 {
            let pe = io::Error::last_os_error();
            if pe.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(pe);
        }
        if r == 0 && Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out reading guest relay header"));
        }
    }
    Ok(())
}

/// Single-thread `O_NONBLOCK` `poll()` bidirectional relay between a guest
/// `VsockStream` descriptor and a host TCP or Unix stream, with zero `dup()`s
/// of either descriptor (#1077).
fn relay_guest_target(guest_fd: std::os::fd::RawFd, target_fd: std::os::fd::RawFd) -> io::Result<()> {
    relay_guest_target_with(guest_fd, target_fd, TCP_STALL, POST_TARGET_EOF_GRACE)
}

fn relay_guest_target_with(
    guest_fd: std::os::fd::RawFd,
    target_fd: std::os::fd::RawFd,
    stall: Duration,
    post_target_eof_grace: Duration,
) -> io::Result<()> {
    const CAP: usize = 64 * 1024;
    set_nonblocking_cloexec(guest_fd)?;
    set_nonblocking_cloexec(target_fd)?;

    let mut g2t: VecDeque<u8> = VecDeque::with_capacity(CAP);
    let mut t2g: VecDeque<u8> = VecDeque::with_capacity(CAP);
    let mut g_eof = false;
    let mut t_eof = false;
    let mut g_shut_wr = false;
    let mut t_shut_wr = false;
    let mut t_write_closed = false;
    let mut g2t_stall: Option<Instant> = None;
    let mut t2g_stall: Option<Instant> = None;
    let mut g_eof_idle_since: Option<Instant> = None;
    let mut t_eof_idle_since: Option<Instant> = None;
    let mut tmp = [0u8; 32 * 1024];

    loop {
        if (g_eof || t_write_closed) && g2t.is_empty() && t_eof && t2g.is_empty() {
            break;
        }
        // Once the guest has closed its write side (or the target refused
        // writes, suppressing further guest reads) and nothing is queued for
        // the target, check whether the guest actually closed the whole stream
        // (e.g. aborted client or OOM-killed container against a hung upstream
        // proxy, #1412): no response could ever be delivered, so tear down now
        // instead of pinning the thread and descriptors forever.
        if (g_eof || t_write_closed) && g2t.is_empty() && !t_eof {
            if peer_write_closed(guest_fd) {
                break;
            }
            if t2g.is_empty() {
                if g_eof_idle_since.is_none() {
                    g_eof_idle_since = Some(Instant::now());
                }
            } else {
                g_eof_idle_since = None;
            }
        } else {
            g_eof_idle_since = None;
        }
        if t_eof && t2g.is_empty() && g2t.is_empty() && !g_eof && !t_write_closed {
            if t_eof_idle_since.is_none() {
                t_eof_idle_since = Some(Instant::now());
            }
        } else {
            t_eof_idle_since = None;
        }

        let mut earliest_rem: Option<Duration> = None;
        let mut update_rem = |rem: Duration| {
            earliest_rem = Some(match earliest_rem {
                Some(cur) => cur.min(rem),
                None => rem,
            });
        };
        if !t2g.is_empty()
            && let Some(since) = t2g_stall
        {
            update_rem(stall.saturating_sub(since.elapsed()));
        }
        if !g2t.is_empty()
            && !t_write_closed
            && let Some(since) = g2t_stall
        {
            update_rem(stall.saturating_sub(since.elapsed()));
        }
        if let Some(since) = g_eof_idle_since {
            update_rem(stall.saturating_sub(since.elapsed()));
        }
        if let Some(since) = t_eof_idle_since {
            update_rem(post_target_eof_grace.saturating_sub(since.elapsed()));
        }
        let timeout_ms: libc::c_int = match earliest_rem {
            Some(rem) if rem.is_zero() => break,
            Some(rem) => {
                let cap_ms = if g_eof_idle_since.is_some() {
                    GUEST_CLOSE_POLL.as_millis()
                } else {
                    5_000
                };
                rem.as_millis().clamp(1, cap_ms) as libc::c_int
            }
            None => -1,
        };

        let mut g_ev: libc::c_short = 0;
        if !g_eof && !t_write_closed && g2t.len() < CAP {
            g_ev |= libc::POLLIN;
        }
        if !t2g.is_empty() {
            g_ev |= libc::POLLOUT;
        }

        let mut t_ev: libc::c_short = 0;
        if !t_eof && t2g.len() < CAP {
            t_ev |= libc::POLLIN;
        }
        if !g2t.is_empty() && !t_write_closed {
            t_ev |= libc::POLLOUT;
        }

        if g_ev == 0 && t_ev == 0 {
            break;
        }

        let mut fds = [
            libc::pollfd {
                fd: if g_ev != 0 { guest_fd } else { -1 },
                events: g_ev,
                revents: 0,
            },
            libc::pollfd {
                fd: if t_ev != 0 { target_fd } else { -1 },
                events: t_ev,
                revents: 0,
            },
        ];
        // SAFETY: polling owned descriptors (or -1 when inactive).
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        let mut guest_dead = false;
        let mut pushed_g2t = false;
        let mut pushed_t2g = false;

        if !g_eof && !t_write_closed && g2t.len() < CAP && fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let before = g2t.len();
            match drain_nonblock(guest_fd, &mut g2t, CAP, &mut tmp) {
                Ok(eof) => {
                    g_eof = eof;
                    pushed_g2t = g2t.len() > before;
                }
                Err(_) => guest_dead = true,
            }
        }

        if !t_eof && t2g.len() < CAP && fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let before = t2g.len();
            match drain_nonblock(target_fd, &mut t2g, CAP, &mut tmp) {
                Ok(eof) => {
                    t_eof = eof;
                    pushed_t2g = t2g.len() > before;
                }
                Err(_) => t_eof = true,
            }
        }

        if !g2t.is_empty() && !t_write_closed && (pushed_g2t || fds[1].revents & (libc::POLLOUT | libc::POLLHUP | libc::POLLERR) != 0) {
            match flush_nonblock(target_fd, &mut g2t, CAP) {
                Ok(wrote) => {
                    if g2t.is_empty() {
                        g2t_stall = None;
                    } else if wrote > 0 || g2t_stall.is_none() {
                        g2t_stall = Some(Instant::now());
                    }
                }
                Err(_) => {
                    t_write_closed = true;
                    g2t.clear();
                    g2t_stall = None;
                }
            }
        }

        if !guest_dead && !t2g.is_empty() && (pushed_t2g || fds[0].revents & (libc::POLLOUT | libc::POLLHUP | libc::POLLERR) != 0) {
            match flush_nonblock(guest_fd, &mut t2g, CAP) {
                Ok(wrote) => {
                    if t2g.is_empty() {
                        t2g_stall = None;
                    } else if wrote > 0 || t2g_stall.is_none() {
                        t2g_stall = Some(Instant::now());
                    }
                }
                Err(_) => guest_dead = true,
            }
        }

        if guest_dead {
            break;
        }

        if pushed_g2t {
            t_eof_idle_since = None;
        }
        if pushed_t2g {
            g_eof_idle_since = None;
        }

        if g_eof && g2t.is_empty() && !t_shut_wr && !t_write_closed {
            shutdown_fd(target_fd, libc::SHUT_WR);
            t_shut_wr = true;
        }
        if t_eof && t2g.is_empty() && !g_shut_wr {
            shutdown_fd(guest_fd, libc::SHUT_WR);
            g_shut_wr = true;
        }
    }

    shutdown_fd(target_fd, libc::SHUT_RDWR);
    shutdown_fd(guest_fd, libc::SHUT_RDWR);
    Ok(())
}

/// Non-blocking drain into `buf` up to `cap`; returns `Ok(true)` on EOF.
fn drain_nonblock(fd: std::os::fd::RawFd, buf: &mut VecDeque<u8>, cap: usize, tmp: &mut [u8]) -> io::Result<bool> {
    while buf.len() < cap {
        let want = (cap - buf.len()).min(tmp.len());
        // SAFETY: `tmp` has at least `want` writable bytes and `fd` is open.
        let n = unsafe { libc::read(fd, tmp.as_mut_ptr().cast(), want) };
        if n > 0 {
            buf.extend(&tmp[..n as usize]);
        } else if n == 0 {
            return Ok(true);
        } else {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(c) if c == libc::EAGAIN || c == libc::EWOULDBLOCK => return Ok(false),
                _ => return Err(e),
            }
        }
    }
    Ok(false)
}

/// Non-blocking flush from `buf` (`<= chunk_cap` per write); returns bytes written.
fn flush_nonblock(fd: std::os::fd::RawFd, buf: &mut VecDeque<u8>, chunk_cap: usize) -> io::Result<usize> {
    let mut wrote = 0;
    while !buf.is_empty() {
        let (head, _) = buf.as_slices();
        if head.is_empty() {
            buf.make_contiguous();
            continue;
        }
        let want = head.len().min(chunk_cap);
        // SAFETY: `head` has at least `want` readable bytes and `fd` is open.
        let n = unsafe { libc::write(fd, head.as_ptr().cast(), want) };
        if n > 0 {
            let n = n as usize;
            buf.drain(..n);
            wrote += n;
        } else if n == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        } else {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(c) if c == libc::EAGAIN || c == libc::EWOULDBLOCK => break,
                _ => return Err(e),
            }
        }
    }
    Ok(wrote)
}

/// Relays one guest engine-API stream to `serve` over a local `UnixStream`
/// pair using a single-thread `O_NONBLOCK` `poll()` state machine (no `dup()`
/// of `VZVirtioSocketConnection`, bounded 64 KiB buffers each way). Once
/// `serve` exits (after `HEADER_TIMEOUT`, `Connection: close`, 400, 403, 413,
/// or EOF) and any buffered response drains (or stalls past `TCP_STALL`),
/// both directions of `guest` are shut down (`SHUT_RDWR`) so a half-open
/// guest connection can never leave a relay blocked or pin a container permit.
fn relay_engine_api(
    guest: &OwnedFd,
    serve: impl FnOnce(std::os::unix::net::UnixStream) + Send + 'static,
) -> io::Result<()> {
    relay_engine_api_with(guest, TCP_STALL, serve)
}

fn relay_engine_api_with(
    guest: &OwnedFd,
    stall: Duration,
    serve: impl FnOnce(std::os::unix::net::UnixStream) + Send + 'static,
) -> io::Result<()> {
    struct DoneSignal {
        ours: std::os::unix::net::UnixStream,
        _done_w: OwnedFd,
    }
    impl Drop for DoneSignal {
        fn drop(&mut self) {
            let _ = self.ours.shutdown(Shutdown::Write);
        }
    }

    const CAP: usize = 64 * 1024;
    let guest_fd = guest.as_raw_fd();
    set_nonblocking_cloexec(guest_fd)?;
    let (api, ours) = std::os::unix::net::UnixStream::pair()?;
    let api_fd = api.as_raw_fd();
    set_nonblocking_cloexec(api_fd)?;
    let (done_r, done_w) = pipe()?;
    set_nonblocking_cloexec(done_r.as_raw_fd())?;
    let signal = DoneSignal {
        ours: ours.try_clone()?,
        _done_w: done_w,
    };
    let served = match std::thread::Builder::new().name("kiri-api".into()).spawn(move || {
        let _signal = signal;
        serve(ours);
    }) {
        Ok(t) => t,
        Err(e) => {
            shutdown_fd(guest_fd, libc::SHUT_RDWR);
            return Err(e);
        }
    };

    let mut g2a: VecDeque<u8> = VecDeque::with_capacity(CAP);
    let mut a2g: VecDeque<u8> = VecDeque::with_capacity(CAP);
    let mut g_eof = false;
    let mut a_eof = false;
    let mut g_shut_wr = false;
    let mut a_shut_wr = false;
    let mut a_write_closed = false;
    let mut done_closed = false;
    let mut a2g_stall: Option<Instant> = None;
    let mut tmp = [0u8; 32 * 1024];

    loop {
        if a_eof && a2g.is_empty() && done_closed {
            break;
        }
        if !a2g.is_empty()
            && let Some(since) = a2g_stall
            && since.elapsed() >= stall
        {
            break;
        }

        let mut g_ev: libc::c_short = 0;
        if !g_eof && !a_write_closed && g2a.len() < CAP {
            g_ev |= libc::POLLIN;
        }
        if !a2g.is_empty() {
            g_ev |= libc::POLLOUT;
        }

        let mut a_ev: libc::c_short = 0;
        if !a_eof && a2g.len() < CAP {
            a_ev |= libc::POLLIN;
        }
        if !g2a.is_empty() && !a_write_closed {
            a_ev |= libc::POLLOUT;
        }

        let timeout_ms: libc::c_int = if !a2g.is_empty()
            && let Some(since) = a2g_stall
        {
            let rem = stall.saturating_sub(since.elapsed());
            if rem.is_zero() {
                break;
            }
            rem.as_millis().clamp(1, 5_000) as libc::c_int
        } else {
            -1
        };

        let mut fds = [
            libc::pollfd {
                fd: if g_ev != 0 { guest_fd } else { -1 },
                events: g_ev,
                revents: 0,
            },
            libc::pollfd {
                fd: if a_ev != 0 { api_fd } else { -1 },
                events: a_ev,
                revents: 0,
            },
            libc::pollfd {
                fd: if done_closed { -1 } else { done_r.as_raw_fd() },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: polling descriptors we own (or -1 to skip).
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        if fds[2].revents != 0 {
            let mut b = [0u8; 16];
            // SAFETY: draining `done_r` we own to observe pipe closure.
            let r = unsafe { libc::read(done_r.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
            if r == 0 || (fds[2].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0) {
                done_closed = true;
            }
        }

        let mut guest_dead = false;
        let mut pushed_g2a = false;
        let mut pushed_a2g = false;

        if !g_eof && !a_write_closed && g2a.len() < CAP && fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let before = g2a.len();
            match drain_nonblock(guest_fd, &mut g2a, CAP, &mut tmp) {
                Ok(eof) => {
                    g_eof = eof;
                    pushed_g2a = g2a.len() > before;
                }
                Err(_) => guest_dead = true,
            }
        }

        if !a_eof && a2g.len() < CAP && fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let before = a2g.len();
            match drain_nonblock(api_fd, &mut a2g, CAP, &mut tmp) {
                Ok(eof) => {
                    a_eof = eof;
                    pushed_a2g = a2g.len() > before;
                }
                Err(_) => a_eof = true,
            }
        }

        if !g2a.is_empty() && !a_write_closed && (pushed_g2a || fds[1].revents & (libc::POLLOUT | libc::POLLHUP | libc::POLLERR) != 0) {
            if flush_nonblock(api_fd, &mut g2a, CAP).is_err() {
                a_write_closed = true;
                g2a.clear();
            }
        }

        if !guest_dead && !a2g.is_empty() && (pushed_a2g || fds[0].revents & (libc::POLLOUT | libc::POLLHUP | libc::POLLERR) != 0) {
            match flush_nonblock(guest_fd, &mut a2g, CAP) {
                Ok(wrote) => {
                    if a2g.is_empty() {
                        a2g_stall = None;
                    } else if wrote > 0 || a2g_stall.is_none() {
                        a2g_stall = Some(Instant::now());
                    }
                }
                Err(_) => guest_dead = true,
            }
        }

        if guest_dead {
            break;
        }

        if g_eof && g2a.is_empty() && !a_shut_wr && !a_write_closed {
            shutdown_fd(api_fd, libc::SHUT_WR);
            a_shut_wr = true;
        }
        if a_eof && a2g.is_empty() && !g_shut_wr {
            shutdown_fd(guest_fd, libc::SHUT_WR);
            g_shut_wr = true;
        }
    }

    // Close `api` before joining `served`: on macOS XNU, `shutdown(SHUT_RDWR)`
    // alone does not wake a peer thread blocked writing to `ours`; closing `api`
    // wakes both blocked reads and blocked writes on `ours` immediately.
    drop(api);
    shutdown_fd(guest_fd, libc::SHUT_RDWR);
    let _ = served.join();
    Ok(())
}

/// The TCP ports in a container's `/proc/net/tcp` and `tcp6` lines that are
/// listening: those a published port reaches, then those it does not. The
/// relay dials the container's IPv4 address, so a socket bound to loopback
/// alone, or to one IPv6 address, is out of its reach; with host networking
/// it dials 127.0.0.1, so loopback is in reach there. Each port once, sorted.
pub fn listening<S: AsRef<str>>(lines: &[S], host_network: bool) -> (Vec<u16>, Vec<u16>) {
    use std::collections::BTreeSet;
    use std::net::{Ipv4Addr, Ipv6Addr};
    let v4_reach = |ip: Ipv4Addr| !ip.is_loopback() || host_network;
    let (mut reach, mut local) = (BTreeSet::new(), BTreeSet::new());
    for line in lines {
        let f: Vec<&str> = line.as_ref().split_whitespace().collect();
        // The fourth field is the state; 0A is LISTEN.
        if f.get(3) != Some(&"0A") {
            continue;
        }
        let Some((addr, port)) = f.get(1).and_then(|a| a.split_once(':')) else { continue };
        let Ok(port) = u16::from_str_radix(port, 16) else { continue };
        // The kernel prints each 32-bit word of the address in the guest's
        // own byte order, which is little-endian on every guest we run.
        let words: Option<Vec<[u8; 4]>> = (0..addr.len() / 8).map(|i| addr.get(i * 8..i * 8 + 8).and_then(|w| u32::from_str_radix(w, 16).ok()).map(u32::to_le_bytes)).collect();
        let ok = match (addr.len(), words) {
            (8, Some(w)) => v4_reach(Ipv4Addr::from(w[0])),
            (32, Some(w)) => {
                let ip = Ipv6Addr::from(<[u8; 16]>::try_from(w.concat()).unwrap_or_default());
                ip.is_unspecified() || ip.to_ipv4_mapped().is_some_and(v4_reach)
            }
            _ => continue,
        };
        if port != 0 {
            if ok { reach.insert(port) } else { local.insert(port) };
        }
    }
    let local = local.difference(&reach).copied().collect();
    (reach.into_iter().collect(), local)
}

#[cfg(test)]
mod tests {
    use super::{MAX_PEER_SESSIONS, MAX_REMOTE_SESSIONS, MAX_TCP_SESSIONS, NAT_PORTS, REMOTE_SESSIONS, TCP_SESSIONS, Throttled, WARN_EVERY, connected_udp, dial_loopback, expected_relay_error, host_bound_allowed, host_loopback_from, kernel_forwards, kernel_host_ip, listening, loopback_relayed, nat_port, relays_too, tcp_permit, vm_relay_refused};
    use std::io;
    use std::net::IpAddr;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    /// A network's `host_binding_ipv4` is used only by a binding that names
    /// no address: an explicit one (0.0.0.0 too) wins; 0.0.0.0 as the default
    /// is the usual dual-stack wildcard; `::` is IPv6 alone.
    #[test]
    fn the_network_default_host_address_applies_only_to_bindings_without_one() {
        let b = |ip: &str| super::Binding { container_port: 80, proto: "tcp".into(), host_ip: ip.into(), host_port: 8080 };
        let b_udp = |ip: &str| super::Binding { container_port: 80, proto: "udp".into(), host_ip: ip.into(), host_port: 8080 };
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let both = vec![("0.0.0.0".to_owned(), true), ("::".to_owned(), false)];
        assert_eq!(super::listen_addrs(&b(""), None), both);
        assert_eq!(super::listen_addrs(&b(""), ip("0.0.0.0")), both);
        assert_eq!(super::listen_addrs(&b(""), ip("127.0.0.1")), vec![("127.0.0.1".to_owned(), true)]);
        assert_eq!(super::listen_addrs(&b_udp(""), ip("127.0.0.1")), vec![("127.0.0.1".to_owned(), true)]);
        assert_eq!(super::listen_addrs(&b(""), ip("::")), vec![("::".to_owned(), true)]);
        assert_eq!(super::listen_addrs(&b(""), ip("::1")), vec![("::1".to_owned(), true)]);
        assert_eq!(super::listen_addrs(&b("0.0.0.0"), ip("127.0.0.1")), vec![("0.0.0.0".to_owned(), true)]);
        assert_eq!(super::listen_addrs(&b("[::1]"), ip("127.0.0.1")), vec![("::1".to_owned(), true)]);
        assert_eq!(super::listen_addrs(&b("10.0.0.2"), None), vec![("10.0.0.2".to_owned(), true)]);
    }

    /// host.docker.internal reaches the Mac's loopback, but never the
    /// container-domain router there: its Host header would take a container
    /// to any other container, past the networks that keep them apart.
    #[test]
    fn containers_never_reach_the_domain_routers() {
        let local = std::net::Ipv4Addr::LOCALHOST;
        let router = |p: u16| p == 80 || p == 443;
        assert!(!host_bound_allowed(local, 80, router));
        assert!(!host_bound_allowed(local, 443, router));
        assert!(host_bound_allowed(local, 5432, router), "other loopback services stay reachable");
        assert!(!host_bound_allowed(std::net::Ipv4Addr::new(10, 0, 0, 1), 5432, router), "loopback only");
    }

    /// `KIRI_HOST_LOOPBACK=off` keeps containers away from the Mac's
    /// loopback (#995), all but the engine's own image mirror, which builds
    /// pull through. Unset, or anything but an off, leaves it as it was.
    #[test]
    fn host_loopback_off_refuses_all_but_the_mirror() {
        for off in ["off", "OFF", " 0 ", "false", "FALSE", "no", "NO"] {
            assert!(!host_loopback_from(Some(off)), "{off:?}");
        }
        for on in [None, Some(""), Some("on"), Some("1"), Some("yes"), Some("of")] {
            assert!(host_loopback_from(on), "{on:?}");
        }
        let mirror = |p: u16| p == 5050;
        assert!(loopback_relayed(true, 5432, mirror), "on: every port");
        assert!(!loopback_relayed(false, 5432, mirror), "off: a Mac service is refused");
        assert!(loopback_relayed(false, 5050, mirror), "off: Kiri's own mirror still answers builds");
        assert!(!loopback_relayed(false, 5050, |_| false), "off, with no mirror: nothing");
    }

    /// A pair standing in for the guest's stream: the relay's side and the test's.
    fn host_udp_guest() -> (std::os::fd::OwnedFd, std::os::unix::net::UnixStream) {
        use std::os::fd::FromRawFd;
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) }, 0);
        // SAFETY: socketpair succeeded, so both descriptors are fresh and ours.
        unsafe { (std::os::fd::OwnedFd::from_raw_fd(fds[0]), std::os::unix::net::UnixStream::from_raw_fd(fds[1])) }
    }

    fn frame(d: &[u8]) -> Vec<u8> {
        let mut f = (d.len() as u16).to_be_bytes().to_vec();
        f.extend_from_slice(d);
        f
    }

    /// A UDP service on `bind`, echoing what it gets (at most `count`
    /// datagrams, for up to 5 s each).
    fn udp_echo(bind: &str, count: usize) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        let s = std::net::UdpSocket::bind(bind).unwrap();
        let addr = s.local_addr().unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let t = std::thread::spawn(move || {
            let mut b = [0u8; 1000];
            for _ in 0..count {
                let (n, from) = s.recv_from(&mut b).unwrap();
                s.send_to(&b[..n], from).unwrap();
            }
        });
        (addr, t)
    }

    /// A host-bound UDP session is the TCP header and its checks, then
    /// datagrams framed both ways, until the guest ends the stream.
    #[test]
    fn host_udp_relays_framed_datagrams_to_the_loopback() {
        use std::io::{Read, Write};
        let (service, server) = udp_echo("127.0.0.1:0", 2);
        let port = service.port();
        let (guest, mut peer) = host_udp_guest();
        let relay = std::thread::spawn(move || {
            super::host_udp_fd(guest.as_raw_fd(), |_| false, true, |_| false, |p, v6| {
                assert_eq!(p, port);
                assert!(!v6, "a server on 127.0.0.1 needs no ::1");
                connected_udp("127.0.0.1:0".parse().unwrap(), service)
            })
        });
        let mut hello = vec![127, 0, 0, 1, 0, 0];
        hello[4..].copy_from_slice(&port.to_be_bytes());
        hello.extend(frame(b"ping-1"));
        hello.extend(frame(b"ping-22"));
        peer.write_all(&hello).unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let mut echoed = vec![0u8; frame(b"ping-1").len() + frame(b"ping-22").len()];
        peer.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed[..frame(b"ping-1").len()], &frame(b"ping-1"), "each datagram is its own frame");
        assert_eq!(&echoed[frame(b"ping-1").len()..], &frame(b"ping-22"));
        drop(peer); // the guest ended the session
        relay.join().unwrap().unwrap();
        server.join().unwrap();
    }

    /// Nothing listens on 127.0.0.1 and something does on ::1 (#258): the
    /// refusal moves the session to IPv6. The datagram before it is lost.
    #[test]
    fn host_udp_falls_back_to_a_server_on_ipv6_only() {
        use std::io::{Read, Write};
        let (service, server) = udp_echo("[::1]:0", 1);
        // A port that was bound a moment ago and is closed now.
        let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let (guest, mut peer) = host_udp_guest();
        let relay = std::thread::spawn(move || {
            super::host_udp_fd(guest.as_raw_fd(), |_| false, true, |_| false, |_, v6| {
                let local = if v6 { "[::1]:0" } else { "127.0.0.1:0" };
                connected_udp(local.parse().unwrap(), if v6 { service } else { closed })
            })
        });
        let mut hello = vec![127, 0, 0, 1];
        hello.extend_from_slice(&service.port().to_be_bytes());
        peer.write_all(&hello).unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_millis(500))).unwrap();
        let mut reached = false;
        for i in 0..20 {
            let ping = format!("ping-{i}").into_bytes();
            peer.write_all(&frame(&ping)).unwrap();
            let mut echoed = vec![0u8; ping.len() + 2];
            if peer.read_exact(&mut echoed).is_ok() {
                assert_eq!(echoed, frame(&ping), "the reply is the datagram's own");
                reached = true;
                break;
            }
        }
        drop(peer);
        relay.join().unwrap().unwrap();
        server.join().unwrap();
        assert!(reached, "datagrams reach a server on ::1 once 127.0.0.1 refused");
    }

    /// A session nothing moves on ends by itself (the guest closes its side
    /// once the stream does); the guest's end ends it first.
    #[test]
    fn host_udp_closes_a_quiet_session() {
        let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let mut dial = |_, _| -> std::io::Result<std::net::UdpSocket> { panic!("a quiet session has nothing to fall back to") };
        let idle = std::time::Duration::from_millis(300);

        let (guest, _peer) = host_udp_guest();
        let mut udp = connected_udp("127.0.0.1:0".parse().unwrap(), closed).unwrap();
        let started = std::time::Instant::now();
        super::relay_host_udp(guest.as_raw_fd(), &mut udp, 9, idle, &mut dial).unwrap();
        assert!(started.elapsed() >= idle && started.elapsed() < std::time::Duration::from_secs(2), "ends once nothing moved for the idle time");

        let (guest, peer) = host_udp_guest();
        let mut udp = connected_udp("127.0.0.1:0".parse().unwrap(), closed).unwrap();
        let (done_w, done) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || {
            let r = super::relay_host_udp(guest.as_raw_fd(), &mut udp, 9, std::time::Duration::from_secs(30), &mut dial);
            let _ = done_w.send(());
            r
        });
        drop(peer); // the guest ended the session
        done.recv_timeout(std::time::Duration::from_secs(2)).expect("the guest's end ends the session long before the idle time");
        t.join().unwrap().unwrap();
    }

    /// A UDP session is refused what a host-bound connection is: another
    /// address than the loopback, port 0, reserved relay ports, a domain
    /// router's port, and any port (even on a non-router port) with
    /// `KIRI_HOST_LOOPBACK=off`. Nothing is dialled then.
    #[test]
    fn host_udp_refuses_what_host_bound_refuses() {
        use std::io::Write;
        let router = |p: u16| p == 443;
        for (ip, port, on) in [
            ([10, 0, 0, 1], 18994u16, true),
            ([198, 19, 248, 254], 18994, true),
            ([127, 0, 0, 1], 443, true),
            ([127, 0, 0, 1], 0, true),
            ([127, 0, 0, 1], super::HOST_BOUND_PORT as u16, true),
            ([127, 0, 0, 1], super::HOST_UDP_PORT as u16, true),
            ([127, 0, 0, 1], 18994, false),
        ] {
            let (guest, mut peer) = host_udp_guest();
            let mut hello = ip.to_vec();
            hello.extend_from_slice(&port.to_be_bytes());
            peer.write_all(&hello).unwrap();
            let e = super::host_udp_fd(guest.as_raw_fd(), router, on, |_| false, |_, _| panic!("nothing is dialled for {ip:?}:{port}")).unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{ip:?}:{port} on={on}");
        }
    }

    #[test]
    fn host_udp_rejects_oversized_frames() {
        use std::io::Write;
        let (guest, mut peer) = host_udp_guest();
        let mut hello = [127, 0, 0, 1, 0, 0];
        hello[4..].copy_from_slice(&18994u16.to_be_bytes());
        peer.write_all(&hello).unwrap();
        // Send a frame length past MAX_HOST_DATAGRAM (65_507).
        peer.write_all(&65_530u16.to_be_bytes()).unwrap();
        let e = super::host_udp_fd(
            guest.as_raw_fd(),
            |_| false,
            true,
            |_| false,
            |_, _| std::net::UdpSocket::bind("127.0.0.1:0"),
        )
        .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    }

    /// A published port's socket and wake pipe are close-on-exec, so a child
    /// started while it is published (the kiri-forge worker) gets no copy, and
    /// the port and wake pipe close cleanly once the daemon drops them (#1089).
    #[test]
    fn a_published_port_is_not_held_by_a_child_started_while_it_was_published() {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        let cloexec = |fd: &std::os::fd::OwnedFd| {
            // SAFETY: F_GETFD on a descriptor we own.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            flags >= 0 && flags & libc::FD_CLOEXEC != 0
        };
        for (addr, udp) in [("127.0.0.1:0", false), ("127.0.0.1:0", true), ("[::1]:0", false), ("[::1]:0", true)] {
            let Ok(fd) = super::bind_socket(addr.parse().unwrap(), udp) else { continue };
            assert!(cloexec(&fd), "{addr} udp={udp}");
        }
        #[cfg(target_os = "macos")]
        for udp in [false, true] {
            assert!(cloexec(&super::bind_socket_on_if("127.0.0.1:0".parse().unwrap(), udp, true).unwrap()));
        }

        let (pipe_r, pipe_w) = super::pipe().unwrap();
        assert!(cloexec(&pipe_r) && cloexec(&pipe_w));

        // Bind outside the OS ephemeral port range (32768..65535) so parallel
        // test threads opening loopback sockets cannot steal the port between
        // `drop(fd)` and the immediate rebind check below.
        let (fd, port) = bind_non_ephemeral_test_port(false);
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        drop(fd);
        drop(pipe_w);
        let again = rebind_while_child_lives(port);
        let mut pipe_file = std::fs::File::from(pipe_r);
        let mut buf = [0u8; 1];
        let eof = pipe_file.read(&mut buf);
        let _ = child.kill();
        let _ = child.wait();
        assert!(again.is_ok(), "port {port} still held by the child: {:?}", again.err());
        assert_eq!(eof.unwrap(), 0, "wake pipe write end must not be inherited by child");
    }

    /// A Mac server on `::1` only (Node's `localhost`) is reached; one on
    /// both loopbacks is reached on 127.0.0.1, as before (#258).
    #[test]
    fn host_docker_internal_reaches_a_server_on_either_loopback() {
        let v6 = std::net::TcpListener::bind("[::1]:0").unwrap();
        let port = v6.local_addr().unwrap().port();
        assert_eq!(dial_loopback(port).unwrap().peer_addr().unwrap().ip(), IpAddr::from(std::net::Ipv6Addr::LOCALHOST));
        let v4 = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        assert_eq!(dial_loopback(port).unwrap().peer_addr().unwrap().ip(), IpAddr::from(std::net::Ipv4Addr::LOCALHOST));
        drop((v4, v6));
        // A parallel test's fork can hold copies of the listeners for a
        // moment: until it execs or exits, a dial still connects or is reset.
        let refused = |r: &std::io::Result<std::net::TcpStream>| r.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused);
        let mut gone = dial_loopback(port);
        for _ in 0..25 {
            if refused(&gone) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
            gone = dial_loopback(port);
        }
        assert!(refused(&gone), "nothing listens on port {port}, yet the dial gave {gone:?}");
    }

    /// A clash names the other program holding the port, never Kiri itself.
    #[test]
    fn a_taken_port_names_the_program_that_has_it() {
        use super::holder_in;
        assert_eq!(holder_in("p85299\ncPython\nf3\n").as_deref(), Some("Python"));
        assert_eq!(holder_in("p10\nckiri\nf7\np11\ncOrbStack Helper\nf9\n").as_deref(), Some("OrbStack Helper"));
        assert_eq!(holder_in("p10\nckiri\nf7\n"), None);
        assert_eq!(holder_in("p10\ncKiri Dev\n"), None);
        assert_eq!(holder_in(""), None);
    }

    #[test]
    fn non_ipv4_bindings_never_become_wildcard() {
        assert_eq!(kernel_host_ip(""), Some([0; 4]));
        assert_eq!(kernel_host_ip("0.0.0.0"), Some([0; 4]));
        assert_eq!(kernel_host_ip("127.0.0.1"), Some([127, 0, 0, 1]));
        for ip in ["::", "::1", "[::1]", "2001:db8::1", "not-an-ip"] {
            assert_eq!(kernel_host_ip(ip), None, "{ip}");
        }
    }

    #[test]
    fn linux_hosts_relay_loopback_and_forward_the_rest() {
        // The kernel takes every IPv4 address but loopback.
        for ip in ["", "0.0.0.0", "192.168.1.5", "10.0.0.1"] {
            assert!(kernel_forwards(ip), "{ip}");
        }
        for ip in ["127.0.0.1", "127.0.0.2", "::1", "::", "not-an-ip"] {
            assert!(!kernel_forwards(ip), "{ip}");
        }
        // The relay takes loopback, IPv6, and every-address's 127.0.0.1 share.
        for ip in ["", "0.0.0.0", "127.0.0.1", "::1", "::"] {
            assert!(relays_too(ip), "{ip}");
        }
        assert!(!relays_too("192.168.1.5"));
    }

    const TCP: [&str; 5] = [
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
        "   0: 00000000:11D7 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4101 1 0000000000000000 100 0 0 10 0",
        "   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4102 1 0000000000000000 100 0 0 10 0",
        "   2: 0200A8C0:11D7 0100A8C0:C350 01 00000000:00000000 00:00000000 00000000     0        0 4103 1 0000000000000000 20 4 30 10 -1",
        "   3: 0200A8C0:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4104 1 0000000000000000 100 0 0 10 0",
    ];
    const TCP6: [&str; 5] = [
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
        "   0: 00000000000000000000000000000000:11D7 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4201 1 0000000000000000 100 0 0 10 0",
        "   1: 00000000000000000000000001000000:0CEA 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4202 1 0000000000000000 100 0 0 10 0",
        "   2: 0000000000000000FFFF00000100007F:2382 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4203 1 0000000000000000 100 0 0 10 0",
        "   3: 0000000000000000FFFF00000200A8C0:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4204 1 0000000000000000 100 0 0 10 0",
    ];

    #[test]
    fn ipv4_listeners_only_and_loopback_apart() {
        // 4567 on every address, 443 on the container's own; 8080 on loopback
        // only; the established 4567 connection and the header are skipped.
        assert_eq!(listening(&TCP, false), (vec![443, 4567], vec![8080]));
        assert_eq!(listening(&TCP, true), (vec![443, 4567, 8080], vec![]));
    }

    #[test]
    fn ipv6_listeners() {
        // [::]:4567 and ::ffff:192.168.0.2:80 are reachable over IPv4; [::1]:3306
        // and ::ffff:127.0.0.1:9090 are loopback.
        assert_eq!(listening(&TCP6, false), (vec![80, 4567], vec![3306, 9090]));
        // The relay's 127.0.0.1 reaches a mapped loopback socket, never ::1.
        assert_eq!(listening(&TCP6, true), (vec![80, 4567, 9090], vec![3306]));
    }

    #[test]
    fn a_port_on_both_families_counts_once() {
        let both: Vec<&str> = TCP.iter().chain(TCP6.iter()).copied().collect();
        assert_eq!(listening(&both, false), (vec![80, 443, 4567], vec![3306, 8080, 9090]));
        // Bound to loopback and to every address: reachable, not listed twice.
        let lines = [TCP[1], TCP[3].replace("0200A8C0:11D7", "0100007F:11D7").replace(" 01 ", " 0A ").as_str()].map(str::to_owned);
        assert_eq!(listening(&lines, false), (vec![4567], vec![]));
        assert_eq!(listening(&["garbage", "1: zz:11D7 0:0 0A", ""], false), (vec![], vec![]));
    }

    /// A quiet connection stays open, as through docker-proxy (#388); keepalive
    /// finds a peer that went away instead.
    #[test]
    fn relayed_tcp_waits_out_quiet_peers_and_probes_for_gone_ones() {
        use super::{KEEPALIVE_IDLE, TCP_STALL, relayed_tcp};
        use std::os::fd::AsRawFd;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let s = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        relayed_tcp(&s).unwrap();
        assert_eq!(s.read_timeout().unwrap(), None);
        assert_eq!(s.write_timeout().unwrap(), Some(TCP_STALL));
        assert!(s.nodelay().unwrap());
        let opt = |level, name| {
            let mut v: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: reading an int option of a socket we own into a local.
            assert_eq!(unsafe { libc::getsockopt(s.as_raw_fd(), level, name, (&mut v as *mut libc::c_int).cast(), &mut len) }, 0);
            v
        };
        assert_ne!(opt(libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
        #[cfg(target_os = "macos")]
        let idle = libc::TCP_KEEPALIVE;
        #[cfg(not(target_os = "macos"))]
        let idle = libc::TCP_KEEPIDLE;
        assert_eq!(opt(libc::IPPROTO_TCP, idle), KEEPALIVE_IDLE.as_secs() as libc::c_int);
    }

    #[test]
    fn throttled_warnings_count_the_ones_skipped() {
        let throttled = Throttled::new();
        let now = Instant::now();
        assert_eq!(throttled.due(now), Some(0));
        assert_eq!(throttled.due(now + Duration::from_secs(1)), None);
        assert_eq!(throttled.due(now + WARN_EVERY - Duration::from_millis(1)), None);
        assert_eq!(throttled.due(now + WARN_EVERY), Some(2));
        assert_eq!(throttled.due(now + WARN_EVERY + Duration::from_secs(1)), None);
    }

    #[test]
    fn a_refused_vm_relay_is_not_an_expected_error() {
        assert!(expected_relay_error(&io::Error::from(io::ErrorKind::ConnectionRefused)));
        assert!(!expected_relay_error(&vm_relay_refused(io::Error::from(io::ErrorKind::ConnectionRefused))));
        assert!(expected_relay_error(&vm_relay_refused(io::Error::from(io::ErrorKind::PermissionDenied))));
    }

    #[test]
    fn tcp_permits_are_bounded_and_released() {
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let held: Vec<_> = (0..MAX_TCP_SESSIONS).map(|_| tcp_permit(local).expect("permit below limit")).collect();
        assert!(tcp_permit(local).is_none());
        drop(held);
        assert_eq!(TCP_SESSIONS.load(Ordering::Relaxed), 0);
        assert!(tcp_permit(local).is_some());
        assert_eq!(TCP_SESSIONS.load(Ordering::Relaxed), 0);

        // One LAN host: its own share only, and the Mac still gets in.
        let lan: IpAddr = "192.168.2.50".parse().unwrap();
        let flood: Vec<_> = (0..MAX_PEER_SESSIONS).map(|_| tcp_permit(lan).expect("below the peer limit")).collect();
        assert!(tcp_permit(lan).is_none());
        assert!(tcp_permit("::ffff:192.168.2.50".parse().unwrap()).is_none(), "a v4-mapped address is the same peer");
        assert!(tcp_permit("192.168.2.51".parse().unwrap()).is_some());
        assert!(tcp_permit(local).is_some());
        assert!(tcp_permit("::1".parse().unwrap()).is_some());
        // Many LAN hosts: half the sessions at most, the rest stay for the Mac.
        let many: Vec<_> = (0..MAX_REMOTE_SESSIONS)
            .filter_map(|i| tcp_permit(IpAddr::from([10, 0, (i / 250) as u8, (i % 250) as u8 + 1])))
            .collect();
        assert_eq!(flood.len() + many.len(), MAX_REMOTE_SESSIONS);
        assert!(tcp_permit("10.9.9.9".parse().unwrap()).is_none());
        let mac: Vec<_> = (0..MAX_TCP_SESSIONS - MAX_REMOTE_SESSIONS).map(|_| tcp_permit(local).expect("the Mac's share")).collect();
        assert!(tcp_permit(local).is_none());
        drop((flood, many, mac));
        assert_eq!(TCP_SESSIONS.load(Ordering::Relaxed), 0);
        assert!(REMOTE_SESSIONS.lock().unwrap().is_empty());
    }

    #[test]
    fn the_nat_budget_is_a_burst_then_a_rate() {
        use std::time::{Duration, Instant};
        // How many connections get through at `at`, and the state after.
        let drain = |mut state: Option<(f64, Instant)>, at: Instant| {
            let mut n = 0;
            while let (next, true) = super::take_budget(state, at) {
                state = Some(next);
                n += 1;
            }
            (n, state.unwrap_or_else(|| super::take_budget(state, at).0))
        };
        let t0 = Instant::now();
        let (took, state) = drain(None, t0);
        assert_eq!(took, super::NAT_BURST as usize);
        assert!(!super::take_budget(Some(state), t0).1);
        // A second later, `NAT_RATE` more; never more than the burst.
        let later = |secs| t0 + Duration::from_secs(secs);
        assert_eq!(drain(Some(state), later(1)).0, super::NAT_RATE as usize);
        assert_eq!(super::take_budget(None, later(3600)).0 .0, super::NAT_BURST - 1.0);
        assert_eq!(super::take_budget(Some(state), later(3600)).0 .0, super::NAT_BURST - 1.0);
    }

    #[test]
    fn frames_pass_their_payload_and_stop_at_the_empty_one() {
        let mut stream = Vec::new();
        for part in [&b"HTTP/1.0 200 OK\r\n"[..], b"", b"after the end"] {
            stream.extend_from_slice(&(part.len() as u32).to_be_bytes());
            stream.extend_from_slice(part);
        }
        // Whole, and cut at every byte: frames and lengths split across reads.
        for cut in 0..stream.len() {
            let (mut d, mut out) = (super::Deframer::default(), Vec::new());
            let ended = d.feed(&stream[..cut], &mut out).unwrap() || d.feed(&stream[cut..], &mut out).unwrap();
            assert!(ended, "cut at {cut}");
            assert_eq!(out, b"HTTP/1.0 200 OK\r\n", "cut at {cut}");
        }
        let mut out = Vec::new();
        super::copy_frames(&mut &stream[..], &mut out).unwrap();
        assert_eq!(out, b"HTTP/1.0 200 OK\r\n");
        // A stream that stops without its end frame ends the copy too.
        let mut out = Vec::new();
        super::copy_frames(&mut &stream[..10], &mut out).unwrap();
        assert_eq!(out, b"HTTP/1");
    }

    #[test]
    fn loopback_ports_are_the_ones_on_the_macs_loopback() {
        let bound = [(80, "0.0.0.0", 8080), (80, "::", 8080), (81, "", 8081), (5000, "127.0.0.1", 5999), (5000, "127.0.0.1", 5999), (443, "192.168.1.5", 8443), (53, "::1", 5353)];
        assert_eq!(super::loopback_ports(bound.into_iter()), vec![(80, 8080), (81, 8081), (5000, 5999)]);
        assert_eq!(
            super::vm_published_ports(bound.into_iter()),
            vec![([0, 0, 0, 0], 80, 8080), ([0, 0, 0, 0], 81, 8081), ([127, 0, 0, 1], 5000, 5999)]
        );
        // Wildcard wins over loopback-only if both appear for the same port.
        let upgrade = [(80, "127.0.0.1", 8080), (80, "0.0.0.0", 8080)];
        assert_eq!(super::vm_published_ports(upgrade.into_iter()), vec![([0, 0, 0, 0], 80, 8080)]);
    }

    #[test]
    fn nat_ports_are_the_lowest_free_and_released() {
        let a = nat_port().expect("free port");
        let b = nat_port().expect("free port");
        assert!(NAT_PORTS.contains(&a.0) && NAT_PORTS.contains(&b.0));
        assert_ne!(a.0, b.0);
        // Above Linux's ephemeral range, so never a guest connection's own.
        assert!(*NAT_PORTS.start() > 60999);
        let freed = a.0;
        drop(a);
        let c = nat_port().expect("free port");
        assert_eq!(c.0, freed);
    }

    #[test]
    fn host_egress_dialer_rejects_ssrf_and_allows_vpn_and_public_targets() {
        use super::egress_allowed;
        use std::net::Ipv4Addr;
        let extra = [([192, 168, 105, 0], 24)];
        // Loopback, unspecified, link-local (cloud metadata), multicast, broadcast,
        // host.docker.internal, port 0, and the VM NAT bridge subnets are rejected.
        for bad in [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(127, 0, 0, 53),
            Ipv4Addr::new(127, 255, 255, 254),
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(169, 254, 0, 1),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(239, 255, 255, 250),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::new(255, 255, 255, 255),
            Ipv4Addr::new(198, 19, 248, 254),
            Ipv4Addr::new(192, 168, 64, 1),
            Ipv4Addr::new(192, 168, 64, 18),
            Ipv4Addr::new(192, 168, 105, 1),
        ] {
            assert!(!egress_allowed(bad, 443, &extra), "{bad} must be rejected");
        }
        assert!(!egress_allowed(Ipv4Addr::new(10, 0, 5, 10), 0, &extra), "port 0 must be rejected");

        // Split-tunnel VPN RFC1918 targets, Tailscale CGNAT, NetworkExtension
        // Fake-IP (198.18.0.0/15), and public internet targets are allowed.
        for ok in [
            Ipv4Addr::new(10, 0, 5, 10),
            Ipv4Addr::new(172, 16, 4, 20),
            Ipv4Addr::new(192, 168, 1, 50),
            Ipv4Addr::new(100, 64, 1, 2),
            Ipv4Addr::new(198, 18, 2, 3),
            Ipv4Addr::new(35, 190, 46, 17),
            Ipv4Addr::new(1, 1, 1, 1),
        ] {
            assert!(egress_allowed(ok, 443, &extra), "{ok} must be allowed");
        }
    }

    #[test]
    fn host_egress_dialer_rejects_the_learned_vm_subnet() {
        use std::net::Ipv4Addr;
        // macOS picked another NAT bridge subnet than the default one.
        let inside = Ipv4Addr::new(192, 168, 205, 7);
        let gateway = Ipv4Addr::new(192, 168, 205, 1);
        let outside = Ipv4Addr::new(192, 168, 206, 7);
        assert!(super::egress_target_allowed(inside, 443), "not learned yet");
        super::set_vm_subnet(gateway.octets(), super::VM_UPLINK_PREFIX);
        super::set_vm_subnet(gateway.octets(), super::VM_UPLINK_PREFIX);
        assert_eq!(super::current_vm_subnets().iter().filter(|&&s| s == ([192, 168, 205, 0], 24)).count(), 1);
        assert!(!super::egress_target_allowed(inside, 443), "{inside} is in the VM's NAT subnet");
        assert!(!super::egress_target_allowed(gateway, 443), "{gateway} is the Mac's side of the NAT");
        assert!(super::egress_target_allowed(outside, 443), "{outside} is outside it");
    }

    /// Builds a BSD `rt_msghdr` (92 bytes) followed by `RTA_DST`, optional
    /// `RTA_GATEWAY`, and optional truncated `RTA_NETMASK` sockaddrs, matching
    /// macOS `sysctl([CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0])`.
    fn bsd_rtm(ifindex: u16, flags: i32, dst: [u8; 4], mask: Option<&[u8]>) -> Vec<u8> {
        let mut msg = vec![0u8; 92];
        msg[2] = 5; // RTM_VERSION
        msg[3] = 4; // RTM_GET
        msg[4..6].copy_from_slice(&ifindex.to_ne_bytes());
        msg[8..12].copy_from_slice(&flags.to_ne_bytes());
        let mut addrs: i32 = 0x1 | 0x2; // RTA_DST | RTA_GATEWAY
        if mask.is_some() {
            addrs |= 0x4; // RTA_NETMASK
        }
        msg[12..16].copy_from_slice(&addrs.to_ne_bytes());
        // RTA_DST: sockaddr_in (16 bytes)
        let mut sa_dst = [0u8; 16];
        sa_dst[0] = 16;
        sa_dst[1] = libc::AF_INET as u8;
        sa_dst[4..8].copy_from_slice(&dst);
        msg.extend_from_slice(&sa_dst);
        // RTA_GATEWAY: sockaddr_in (16 bytes)
        let mut sa_gw = [0u8; 16];
        sa_gw[0] = 16;
        sa_gw[1] = libc::AF_INET as u8;
        sa_gw[4..8].copy_from_slice(&[192, 168, 1, 1]);
        msg.extend_from_slice(&sa_gw);
        // RTA_NETMASK: BSD radix-tree variable-length sockaddr
        if let Some(m) = mask {
            if m.is_empty() {
                // sa_len = 0 (/0 default route mask) occupies 4 rounded bytes.
                msg.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                let sa_len = (4 + m.len()) as u8;
                let padded = ((sa_len as usize) + 3) & !3;
                let mut sa_mask = vec![0u8; padded];
                sa_mask[0] = sa_len;
                sa_mask[1] = libc::AF_INET as u8;
                sa_mask[4..4 + m.len()].copy_from_slice(m);
                msg.extend_from_slice(&sa_mask);
            }
        }
        let msglen = msg.len() as u16;
        msg[0..2].copy_from_slice(&msglen.to_ne_bytes());
        msg
    }

    #[test]
    fn macos_net_rt_dump_extracts_vpn_tunnel_prefixes_and_skips_ifscope_and_cloned() {
        const RTF_UP: i32 = 0x1;
        const RTF_GATEWAY: i32 = 0x2;
        const RTF_HOST: i32 = 0x4;
        const RTF_LLINFO: i32 = 0x400;
        const RTF_STATIC: i32 = 0x800;
        const RTF_WASCLONED: i32 = 0x20000;
        const RTF_IFSCOPE: i32 = 0x1000000;

        let mut dump = Vec::new();
        // Primary default route on en0 (index 1): 0.0.0.0/0
        dump.extend_from_slice(&bsd_rtm(1, RTF_UP | RTF_GATEWAY | RTF_STATIC, [0, 0, 0, 0], Some(&[])));
        // Interface-scoped default route on utun4 (index 2): must be ignored!
        dump.extend_from_slice(&bsd_rtm(2, RTF_UP | RTF_IFSCOPE, [0, 0, 0, 0], Some(&[])));
        // OpenVPN split-tunnel route 10.0.5.0/24 on utun4 (index 2), truncated 3-byte radix mask
        dump.extend_from_slice(&bsd_rtm(2, RTF_UP | RTF_STATIC, [10, 0, 5, 0], Some(&[255, 255, 255])));
        // Redundant /32 host route inside 10.0.5.0/24 on utun4: collapsed into 10.0.5.0/24
        dump.extend_from_slice(&bsd_rtm(2, RTF_UP | RTF_HOST, [10, 0, 5, 10], None));
        // Corporate /16 route on ipsec0 (index 3), truncated 2-byte radix mask
        dump.extend_from_slice(&bsd_rtm(3, RTF_UP | RTF_STATIC, [172, 20, 0, 0], Some(&[255, 255])));
        // Tailscale CGNAT 100.64.0.0/10 on utun5 (index 4), truncated 2-byte radix mask
        dump.extend_from_slice(&bsd_rtm(4, RTF_UP | RTF_STATIC, [100, 64, 0, 0], Some(&[255, 192])));
        // Multicast 224.0.0.0/4 and loopback on utun4: must be ignored
        dump.extend_from_slice(&bsd_rtm(2, RTF_UP, [224, 0, 0, 0], Some(&[240])));
        dump.extend_from_slice(&bsd_rtm(2, RTF_UP | RTF_HOST, [127, 0, 0, 1], None));
        // Cloned ARP entry on utun4 and regular LAN route on en0: must be ignored
        dump.extend_from_slice(&bsd_rtm(2, RTF_UP | RTF_WASCLONED | RTF_LLINFO, [10, 99, 0, 1], None));
        dump.extend_from_slice(&bsd_rtm(1, RTF_UP, [192, 168, 1, 0], Some(&[255, 255, 255])));

        let ifname = |idx: u16| match idx {
            1 => Some("en0".into()),
            2 => Some("utun4".into()),
            3 => Some("ipsec0".into()),
            4 => Some("utun5".into()),
            _ => None,
        };
        let routes = super::parse_macos_routes(&dump, ifname);
        assert_eq!(
            routes,
            vec![
                ([100, 64, 0, 0], 10),
                ([172, 20, 0, 0], 16),
                ([10, 0, 5, 0], 24),
            ]
        );
    }

    #[test]
    fn system_extensions_plist_detects_active_security_extensions_and_ignores_inactive_or_tailscale() {
        let active_kaspersky_and_forticlient = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>extensions</key>
    <array>
        <dict>
            <key>bundleVersion</key>
            <dict>
                <key>CFBundleShortVersionString</key>
                <string>26.0.0</string>
            </dict>
            <key>categories</key>
            <array>
                <string>com.apple.system_extension.network_extension</string>
            </array>
            <key>identifier</key>
            <string>com.kaspersky.kav.sysext</string>
            <key>state</key>
            <string>activated_enabled</string>
        </dict>
        <dict>
            <key>categories</key>
            <array>
                <string>com.apple.developer.networking.networkextension</string>
            </array>
            <key>identifier</key>
            <string>com.fortinet.forticlient.macos.vpn.nwextension</string>
            <key>state</key>
            <string>terminated_waiting_to_uninstall_on_reboot</string>
        </dict>
    </array>
</dict>
</plist>"#;
        assert!(super::has_active_network_extension(active_kaspersky_and_forticlient));

        let deactivated_or_tailscale = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>extensions</key>
    <array>
        <dict>
            <key>categories</key>
            <array>
                <string>com.apple.developer.networking.networkextension</string>
            </array>
            <key>identifier</key>
            <string>com.fortinet.forticlient.macos.vpn.nwextension</string>
            <key>state</key>
            <string>terminated_waiting_to_uninstall_on_reboot</string>
        </dict>
        <dict>
            <key>categories</key>
            <array>
                <string>com.apple.system_extension.network_extension</string>
            </array>
            <key>identifier</key>
            <string>io.tailscale.ipn.macsys.network-extension</string>
            <key>state</key>
            <string>activated_enabled</string>
        </dict>
        <dict>
            <key>categories</key>
            <array>
                <string>com.apple.system_extension.endpoint_security</string>
            </array>
            <key>identifier</key>
            <string>com.example.edr.esext</string>
            <key>state</key>
            <string>activated_enabled</string>
        </dict>
    </array>
</dict>
</plist>"#;
        assert!(!super::has_active_network_extension(deactivated_or_tailscale));

        assert_eq!(
            super::host_egress_routes_for(Some("auto"), false, &[([10, 0, 5, 0], 24)], true),
            vec!["198.18.0.0/15", "10.0.5.0/24"]
        );
        assert_eq!(
            super::host_egress_routes_for(Some("auto"), true, &[([10, 0, 5, 0], 24)], true),
            vec!["0.0.0.0/0"]
        );
        assert_eq!(
            super::host_egress_routes_for(Some("always"), false, &[], false),
            vec!["0.0.0.0/0"]
        );
        assert!(super::host_egress_routes_for(Some("off"), true, &[([10, 0, 5, 0], 24)], true).is_empty());
        assert_eq!(
            super::host_egress_routes_for(Some("10.254.99.0/24"), false, &[], false),
            vec!["10.254.99.0/24"]
        );
    }

    #[test]
    fn a_list_from_windows_answers_without_running_ipconfig() {
        let probe = || panic!("ipconfig.exe must not run while Windows' list is known");
        let online = std::sync::Mutex::new(Some(super::KnownHostIps::reported_by_windows(&["192.0.2.50".into()])));
        assert!(super::lookup_host_ip_in(&online, None, "192.0.2.50".parse().unwrap(), probe));
        assert!(super::lookup_host_ip_in(&online, None, "127.0.0.1".parse().unwrap(), probe));
        assert!(!super::lookup_host_ip_in(&online, None, "198.51.100.1".parse().unwrap(), probe));

        // Offline / Airplane-mode laptops report only loopback (or empty); kiri-win's
        // report is still authoritative and must not trigger an ipconfig.exe probe.
        for offline_ips in [&["127.0.0.1".to_owned(), "::1".to_owned()][..], &[][..]] {
            let offline = std::sync::Mutex::new(Some(super::KnownHostIps::reported_by_windows(offline_ips)));
            assert!(super::lookup_host_ip_in(&offline, None, "127.0.0.1".parse().unwrap(), probe));
            assert!(super::lookup_host_ip_in(&offline, None, "::1".parse().unwrap(), probe));
            assert!(!super::lookup_host_ip_in(&offline, None, "172.24.5.99".parse().unwrap(), probe));
        }
    }

    #[test]
    fn persisted_windows_host_ips_round_trip_without_running_ipconfig() {
        let dir = std::env::temp_dir().join(format!(
            "kiri-win-host-ips-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let writer = std::sync::Mutex::new(None);
        super::set_windows_host_ips_in(
            &writer,
            Some(&dir),
            &["192.0.2.50".into(), "[2001:db8::42]%12".into(), "0.0.0.0".into()],
        );
        assert!(dir.join("win-host-ips.json").is_file());

        // After a daemon restart (`None` in memory), persisted win-host-ips.json answers directly
        // when WSL interop cannot run `ipconfig.exe` (such as Kiri's own distro).
        let restarted = std::sync::Mutex::new(None);
        let probe = || panic!("persisted win-host-ips.json must answer without probing ipconfig.exe when interop is off");
        let now = std::time::Instant::now();
        assert!(super::lookup_host_ip_with(&restarted, None, Some(&dir), "192.0.2.50".parse().unwrap(), true, false, now, probe));
        assert!(super::lookup_host_ip_with(&restarted, None, Some(&dir), "2001:db8::42".parse().unwrap(), true, false, now, probe));
        assert!(super::lookup_host_ip_with(&restarted, None, Some(&dir), "127.0.0.1".parse().unwrap(), true, false, now, probe));
        assert!(!super::lookup_host_ip_with(&restarted, None, Some(&dir), "172.24.5.99".parse().unwrap(), false, false, now, probe));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wifi_ip_change_replaces_stale_host_ips_without_spawning_ipconfig_on_wildcard_ports() {
        use std::collections::BTreeSet;
        use std::net::IpAddr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;
        use std::time::{Duration, Instant};
        let dir = std::env::temp_dir().join(format!(
            "kiri-win-wifi-switch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let old_wifi: IpAddr = "192.168.1.50".parse().unwrap();
        let new_wifi: IpAddr = "10.0.0.25".parse().unwrap();
        let wsl_nat_eth0: IpAddr = "172.25.16.1".parse().unwrap();
        let t0 = Instant::now();

        // 1. Live `kiri-win` push at `t0`: wildcard `-p 8080:80` checks `wsl_nat_eth0`
        //    (`explicit_bind = false`) and must spawn zero `ipconfig.exe` probes.
        let known = Mutex::new(None);
        super::set_windows_host_ips_at(&known, Some(&dir), &["192.168.1.50".into()], t0);
        assert!(!super::lookup_host_ip_with(
            &known,
            None,
            Some(&dir),
            wsl_nat_eth0,
            false,
            true,
            t0 + Duration::from_secs(2),
            || panic!("wildcard -p 8080:80 must not spawn ipconfig.exe while kiri-win is live"),
        ));

        // Unchanged `kiri-win` heartbeats refresh `updated_at` in memory so `from_windows`
        // stays live past `LIVE_HOST_IPS_TTL` without spawning `ipconfig.exe`.
        super::set_windows_host_ips_at(&known, Some(&dir), &["192.168.1.50".into()], t0 + Duration::from_secs(9));
        assert!(!super::lookup_host_ip_with(
            &known,
            None,
            Some(&dir),
            wsl_nat_eth0,
            false,
            true,
            t0 + Duration::from_secs(15),
            || panic!("heartbeat must refresh updated_at even when addresses did not change"),
        ));

        // 2. Wi-Fi switches `192.168.1.50 -> 10.0.0.25` while `kiri-win` IS open:
        //    (a) Even 600 ms into `kiri-win`'s 3 s background window (e.g. a direct WSL CLI
        //        `docker run`), explicit `-p 10.0.0.25:8080:80` and `-p 192.168.1.50:8080:80`
        //        re-probe once via `ipconfig.exe`, replace `192.168.1.50`, accept `10.0.0.25`,
        //        and reject stale `192.168.1.50`.
        let t_mid = t0 + Duration::from_millis(9_600);
        assert!(super::lookup_host_ip_with(
            &known,
            None,
            Some(&dir),
            new_wifi,
            true,
            true,
            t_mid,
            || Some([new_wifi].into()),
        ));
        assert!(!super::lookup_host_ip_with(
            &known,
            None,
            Some(&dir),
            old_wifi,
            true,
            true,
            t_mid + Duration::from_millis(10),
            || panic!("probe just ran 10 ms ago and already evicted 192.168.1.50"),
        ));

        //    (b) When `kiri-win` pushes the updated list via `before_container_op`,
        //        `10.0.0.25` is accepted and stale `192.168.1.50` is rejected with zero
        //        `ipconfig.exe` spawns on Kiri Linux (`can_probe = false`) and on hits.
        let t_push = t0 + Duration::from_secs(20);
        super::set_windows_host_ips_at(&known, Some(&dir), &["10.0.0.25".into()], t_push);
        assert!(super::lookup_host_ip_with(
            &known,
            None,
            Some(&dir),
            new_wifi,
            true,
            true,
            t_push + Duration::from_millis(20),
            || panic!("fresh before_container_op hit must not spawn ipconfig.exe"),
        ));
        assert!(!super::lookup_host_ip_with(
            &known,
            None,
            Some(&dir),
            old_wifi,
            true,
            false,
            t_push + Duration::from_millis(20),
            || panic!("interop=false must never spawn ipconfig.exe"),
        ));

        // 3. Daemon restarts while `kiri-win` is CLOSED: `win-host-ips.json` on disk
        //    loads with `from_windows: false, updated_at: None`. When Wi-Fi switches
        //    back or moves to a new address, interop-enabled WSL re-probes, replaces
        //    the persisted snapshot on disk, rejects the stale IP, and accepts the new IP.
        super::persist_windows_host_ips(Some(&dir), &BTreeSet::from([old_wifi]));
        let loaded = super::load_persisted_windows_host_ips_from(Some(&dir)).unwrap();
        assert!(!loaded.from_windows);
        assert!(loaded.updated_at.is_none());

        let restarted_closed = Mutex::new(None);
        let probes = AtomicUsize::new(0);
        // Simulate `ports::start`: internal `wsl_nat_eth0` check followed 1 ms later by
        // explicit `-p 192.168.1.50:8080:80` and `-p 10.0.0.25:8080:80` checks.
        assert!(!super::lookup_host_ip_with(
            &restarted_closed,
            None,
            Some(&dir),
            wsl_nat_eth0,
            false,
            true,
            t0 + Duration::from_secs(30),
            || {
                probes.fetch_add(1, Ordering::SeqCst);
                Some([new_wifi].into())
            },
        ));
        assert!(!super::lookup_host_ip_with(
            &restarted_closed,
            None,
            Some(&dir),
            old_wifi,
            true,
            true,
            t0 + Duration::from_secs(30) + Duration::from_millis(1),
            || panic!("stale 192.168.1.50 was already replaced by the probe 1 ms earlier"),
        ));
        assert!(super::lookup_host_ip_with(
            &restarted_closed,
            None,
            Some(&dir),
            new_wifi,
            true,
            true,
            t0 + Duration::from_secs(30) + Duration::from_millis(2),
            || panic!("new 10.0.0.25 was already cached by the probe 2 ms earlier"),
        ));
        assert_eq!(probes.load(Ordering::SeqCst), 1);

        let on_disk: Vec<String> = serde_json::from_slice(&std::fs::read(dir.join("win-host-ips.json")).unwrap()).unwrap();
        assert!(on_disk.iter().any(|ip| ip == "10.0.0.25"), "{on_disk:?}");
        assert!(!on_disk.iter().any(|ip| ip == "192.168.1.50"), "{on_disk:?}");

        // 4. `kiri-win` was open (`192.168.1.50`), then closed so `LIVE_HOST_IPS_TTL`
        //    expired (`+ 15 s`), and Wi-Fi changed to `10.0.0.25`: expired `from_windows`
        //    re-probes and evicts `192.168.1.50`.
        let expired = Mutex::new(Some(super::KnownHostIps::reported_by_windows_at(&["192.168.1.50".into()], t0)));
        assert!(!super::lookup_host_ip_with(
            &expired,
            None,
            Some(&dir),
            old_wifi,
            true,
            true,
            t0 + Duration::from_secs(15),
            || Some([new_wifi].into()),
        ));
        assert!(super::lookup_host_ip_with(
            &expired,
            None,
            Some(&dir),
            new_wifi,
            true,
            true,
            t0 + Duration::from_secs(15) + Duration::from_millis(5),
            || panic!("fresh probe already recorded 10.0.0.25"),
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipconfig_runs_while_windows_has_sent_no_list() {
        let known = std::sync::Mutex::new(None);
        let found: std::net::IpAddr = "192.0.2.50".parse().unwrap();
        assert!(super::lookup_host_ip_in(&known, None, found, || Some([found].into())));
        // What the probe found is kept: no second run for the same address.
        assert!(super::lookup_host_ip_in(&known, None, found, || panic!("already known")));
        assert!(!super::lookup_host_ip_in(&known, None, "198.51.100.1".parse().unwrap(), || None));
    }

    #[test]
    fn wsl_interop_guard_skips_ipconfig_when_interop_is_disabled() {
        let enabled_rule = "enabled\ninterpreter /init\nflags: P\noffset 0\nmagic 4d5a\n";
        let disabled_rule = "disabled\ninterpreter /init\n";
        let kiri_wsl_conf = "[boot]\nsystemd = false\n[interop]\n# No Windows binaries in Kiri Linux\nenabled = false\n";

        // Kiri Linux has [interop] enabled = false in /etc/wsl.conf: even when
        // another WSL distro registered binfmt_misc WSLInterop globally, PE
        // launch must be skipped rather than waiting 10 s in /init.
        assert!(!super::wsl_interop_enabled_in(
            Some(kiri_wsl_conf),
            &[Some(enabled_rule), None],
            true,
            Some(&["1_interop"]),
        ));
        for val in ["0", "no", "OFF"] {
            let conf = format!("[interop]\nenabled = {val}\n");
            assert!(!super::wsl_interop_enabled_in(Some(&conf), &[Some(enabled_rule)], true, None));
        }

        // Disabled or missing binfmt_misc handler, or missing interop socket, must also skip.
        assert!(!super::wsl_interop_enabled_in(None, &[Some(disabled_rule), None], true, Some(&["1_interop"])));
        assert!(!super::wsl_interop_enabled_in(None, &[None, None], true, Some(&["1_interop"])));
        assert!(!super::wsl_interop_enabled_in(None, &[Some(enabled_rule)], false, Some(&["other.sock"])));
        assert!(!super::wsl_interop_enabled_in(None, &[Some(enabled_rule)], false, None));

        // User WSL distro with interop on (via $WSL_INTEROP or /run/WSL/1_interop) permits probing.
        assert!(super::wsl_interop_enabled_in(
            Some("[boot]\nsystemd=true\n"),
            &[Some(enabled_rule), None],
            false,
            Some(&["1_interop"]),
        ));
        assert!(super::wsl_interop_enabled_in(
            Some("[interop]\nenabled = true\n"),
            &[None, Some(enabled_rule)],
            true,
            None,
        ));
    }

    #[test]
    fn ipconfig_parser_extracts_windows_interface_ips_and_excludes_gateways_and_masks() {
        let sample = "\
Windows IP Configuration\r\n\
\r\n\
Ethernet adapter vEthernet (WSL):\r\n\
\r\n\
   Connection-specific DNS Suffix  . : \r\n\
   Link-local IPv6 Address . . . . . : fe80::1234:5678:9abc:def0%42\r\n\
   IPv4 Address. . . . . . . . . . . : 198.51.100.1\r\n\
   Subnet Mask . . . . . . . . . . . : 255.255.240.0\r\n\
   Default Gateway . . . . . . . . . : \r\n\
\r\n\
Wireless LAN adapter Wi-Fi:\r\n\
\r\n\
   Connection-specific DNS Suffix  . : lan\r\n\
   IPv6 Address. . . . . . . . . . . : 2001:db8::42(Preferred)\r\n\
   Link-local IPv6 Address . . . . . : fe80::abcd:ef01:2345:6789%18\r\n\
   IPv4 Address. . . . . . . . . . . : 192.0.2.50(Preferred)\r\n\
   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n\
   Default Gateway . . . . . . . . . : fe80::1%18\r\n\
                                       192.0.2.1\r\n";
        let ips = super::parse_ipconfig_addrs(sample);
        assert!(ips.contains(&"127.0.0.1".parse().unwrap()));
        assert!(ips.contains(&"::1".parse().unwrap()));
        assert!(ips.contains(&"198.51.100.1".parse().unwrap()));
        assert!(ips.contains(&"192.0.2.50".parse().unwrap()));
        assert!(ips.contains(&"2001:db8::42".parse().unwrap()));
        // Subnet masks, default gateways, and arbitrary bogus IPs must not match.
        assert!(!ips.contains(&"255.255.255.0".parse().unwrap()));
        assert!(!ips.contains(&"255.255.240.0".parse().unwrap()));
        assert!(!ips.contains(&"192.0.2.1".parse().unwrap()));
        assert!(!ips.contains(&"fe80::1".parse().unwrap()));
        assert!(!ips.contains(&"203.0.113.99".parse().unwrap()));
    }

    #[test]
    fn engine_api_relay_tears_down_half_open_guest_and_releases_permit() {
        use std::io::{BufReader, Read, Write};
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        use std::time::{Duration, Instant};

        let cap = super::super::ConnCap::for_test(1);

        // 1. Idle guest that never sends and never closes: when `api::serve`
        //    exits after HEADER_TIMEOUT, both directions shut down promptly and
        //    the container permit is released.
        {
            let permit = cap.try_acquire_for_test().unwrap();
            let (mut guest_client, guest_server) = UnixStream::pair().unwrap();
            guest_client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let guest_fd = OwnedFd::from(guest_server);
            let t0 = Instant::now();
            let t = std::thread::spawn(move || {
                let _permit = permit;
                super::relay_engine_api(&guest_fd, |ours| {
                    let mut r = BufReader::new(ours);
                    let _ = super::super::http::read_request_with_timeout(&mut r, Duration::from_millis(60), |_, _| false);
                })
                .unwrap();
            });
            // Keep `guest_client` open (half-open) until the relay finishes.
            let mut reply = Vec::new();
            guest_client.read_to_end(&mut reply).unwrap();
            t.join().unwrap();
            assert!(reply.is_empty());
            assert!(t0.elapsed() < Duration::from_secs(2), "idle relay hung for {:?}", t0.elapsed());
            assert_eq!(cap.open(), 0, "container permit must be released after timeout");
            drop(guest_client);
        }

        // 2. Guest sends a request that ends the connection (403 / Next::Close)
        //    and keeps its write side open: guest still receives the full 403
        //    response, and the relay exits promptly without pinning the permit.
        {
            let permit = cap.try_acquire_for_test().unwrap();
            let (mut guest_client, guest_server) = UnixStream::pair().unwrap();
            guest_client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let guest_fd = OwnedFd::from(guest_server);
            let t0 = Instant::now();
            let t = std::thread::spawn(move || {
                let _permit = permit;
                super::relay_engine_api(&guest_fd, |ours| {
                    let mut w = ours.try_clone().unwrap();
                    let mut r = BufReader::new(ours);
                    let req = super::super::http::read_request_with_timeout(&mut r, Duration::from_secs(2), |_, _| false)
                        .unwrap()
                        .unwrap();
                    super::super::http::serving(&req);
                    super::super::http::error(&mut w, 403, "forbidden").unwrap();
                })
                .unwrap();
            });
            guest_client.write_all(b"POST /kiri/stop HTTP/1.1\r\nHost: d\r\n\r\n").unwrap();
            // Intentionally do NOT shut down guest_client's write half.
            let mut reply = Vec::new();
            guest_client.read_to_end(&mut reply).unwrap();
            t.join().unwrap();
            let text = String::from_utf8_lossy(&reply);
            assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{text}");
            assert!(text.contains("forbidden"), "{text}");
            assert!(t0.elapsed() < Duration::from_secs(2), "403 relay hung for {:?}", t0.elapsed());
            assert_eq!(cap.open(), 0, "container permit must be released after 403");
            drop(guest_client);
        }

        // 3. Guest sends a 413 Too Large request with `http::close` linger while
        //    keeping its write side open: guest receives the full 413 response
        //    and the relay finishes after linger instead of hanging forever.
        {
            let permit = cap.try_acquire_for_test().unwrap();
            let (mut guest_client, guest_server) = UnixStream::pair().unwrap();
            guest_client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let guest_fd = OwnedFd::from(guest_server);
            let t0 = Instant::now();
            let t = std::thread::spawn(move || {
                let _permit = permit;
                super::relay_engine_api(&guest_fd, |ours| {
                    let mut w = ours.try_clone().unwrap();
                    let mut r = BufReader::new(ours);
                    let req = super::super::http::read_request_with_timeout(&mut r, Duration::from_secs(2), |_, _| false)
                        .unwrap()
                        .unwrap();
                    assert!(req.too_large());
                    let _ = super::super::http::refuse_too_large(&req, &mut w, &mut r);
                })
                .unwrap();
            });
            guest_client
                .write_all(b"POST /containers/create HTTP/1.1\r\nHost: d\r\nContent-Length: 100000000\r\n\r\n")
                .unwrap();
            // Intentionally do NOT close guest_client's write half.
            let mut reply = Vec::new();
            guest_client.read_to_end(&mut reply).unwrap();
            t.join().unwrap();
            let text = String::from_utf8_lossy(&reply);
            assert!(text.starts_with("HTTP/1.1 413 Request Entity Too Large\r\n"), "{text}");
            assert!(t0.elapsed() < Duration::from_secs(3), "413 relay hung for {:?}", t0.elapsed());
            assert_eq!(cap.open(), 0, "container permit must be released after 413");
            drop(guest_client);
        }

        // 4. Normal guest half-close (`SHUT_WR` after sending request) still
        //    receives the full HTTP response cleanly.
        {
            let permit = cap.try_acquire_for_test().unwrap();
            let (mut guest_client, guest_server) = UnixStream::pair().unwrap();
            guest_client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let guest_fd = OwnedFd::from(guest_server);
            let t = std::thread::spawn(move || {
                let _permit = permit;
                super::relay_engine_api(&guest_fd, |ours| {
                    let mut w = ours.try_clone().unwrap();
                    let mut r = BufReader::new(ours);
                    let req = super::super::http::read_request_with_timeout(&mut r, Duration::from_secs(2), |_, _| false)
                        .unwrap()
                        .unwrap();
                    super::super::http::serving(&req);
                    super::super::http::respond(&mut w, 200, "text/plain", b"OK").unwrap();
                    assert!(super::super::http::read_request_with_timeout(&mut r, Duration::from_secs(2), |_, _| false).unwrap().is_none());
                })
                .unwrap();
            });
            guest_client.write_all(b"GET /_ping HTTP/1.1\r\nHost: d\r\n\r\n").unwrap();
            guest_client.shutdown(std::net::Shutdown::Write).unwrap();
            let mut reply = Vec::new();
            guest_client.read_to_end(&mut reply).unwrap();
            t.join().unwrap();
            let text = String::from_utf8_lossy(&reply);
            assert!(text.starts_with("HTTP/1.1 200 OK\r\n") && text.ends_with("\r\n\r\nOK"), "{text}");
            assert_eq!(cap.open(), 0);
        }
    }

    #[test]
    fn ssh_auth_sock_resolution_prefers_gpg_over_launchd_and_honors_explicit_overrides() {
        use std::path::{Path, PathBuf};
        let p = PathBuf::from;
        let launchd_tmp = p("/private/tmp/com.apple.launchd.abc123/Listeners");
        let launchd_var = p("/var/run/com.apple.launchd.xyz789/Listeners");
        let gpg = p("/Users/alice/.gnupg/S.gpg-agent.ssh");
        let onepass = p("/Users/alice/.1password/agent.sock");
        let custom = p("/Users/alice/.ssh/custom-agent.sock");
        let all_live = |_: &Path| true;

        // 1) GPG with enable-ssh-support wins over launchd Listeners (both /private/tmp and /var/run forms).
        for launchd in [&launchd_tmp, &launchd_var] {
            let inputs = super::SshAuthInputs {
                preferred: None,
                env_sock: Some(launchd.clone()),
                launchctl_sock: Some(launchd.clone()),
                gpg_ssh_enabled: true,
                gpg_sockets: vec![gpg.clone()],
            };
            assert_eq!(super::resolve_ssh_auth_sock(&inputs, all_live), Some(gpg.clone()), "{launchd:?}");
            // Launchd remains as fallback candidate behind GPG if GPG's socket is stale.
            assert_eq!(super::resolve_ssh_auth_sock_candidates(&inputs, all_live), vec![gpg.clone(), launchd.clone()]);
        }

        // 2) Without enable-ssh-support, launchd stays selected even if S.gpg-agent.ssh exists.
        let disabled_gpg = super::SshAuthInputs {
            preferred: None,
            env_sock: Some(launchd_tmp.clone()),
            launchctl_sock: Some(launchd_tmp.clone()),
            gpg_ssh_enabled: false,
            gpg_sockets: vec![gpg.clone()],
        };
        assert_eq!(super::resolve_ssh_auth_sock(&disabled_gpg, all_live), Some(launchd_tmp.clone()));

        // 3) Explicit non-launchd `launchctl getenv SSH_AUTH_SOCK` wins over launchd env and GPG.
        let launchctl_override = super::SshAuthInputs {
            preferred: None,
            env_sock: Some(launchd_var.clone()),
            launchctl_sock: Some(onepass.clone()),
            gpg_ssh_enabled: true,
            gpg_sockets: vec![gpg.clone()],
        };
        assert_eq!(super::resolve_ssh_auth_sock(&launchctl_override, all_live), Some(onepass.clone()));

        // 4) Explicit non-launchd process env `$SSH_AUTH_SOCK` wins over launchctl and GPG.
        let env_override = super::SshAuthInputs {
            preferred: None,
            env_sock: Some(custom.clone()),
            launchctl_sock: Some(onepass.clone()),
            gpg_ssh_enabled: true,
            gpg_sockets: vec![gpg.clone()],
        };
        assert_eq!(super::resolve_ssh_auth_sock(&env_override, all_live), Some(custom.clone()));

        // 5) Recorded bind-mount `preferred` wins over everything when live,
        //    and falls through cleanly when missing/dead.
        let with_preferred = super::SshAuthInputs {
            preferred: Some(gpg.clone()),
            env_sock: Some(custom.clone()),
            launchctl_sock: Some(onepass.clone()),
            gpg_ssh_enabled: true,
            gpg_sockets: vec![gpg.clone()],
        };
        assert_eq!(super::resolve_ssh_auth_sock(&with_preferred, all_live), Some(gpg.clone()));
        assert_eq!(
            super::resolve_ssh_auth_sock(&with_preferred, |cand| cand != gpg.as_path()),
            Some(custom.clone())
        );

        // 6) Dead explicit env_sock falls through to live GPG socket.
        let dead_env = super::SshAuthInputs {
            preferred: None,
            env_sock: Some(custom.clone()),
            launchctl_sock: Some(launchd_tmp.clone()),
            gpg_ssh_enabled: true,
            gpg_sockets: vec![gpg.clone()],
        };
        assert_eq!(
            super::resolve_ssh_auth_sock(&dead_env, |cand| cand != custom.as_path()),
            Some(gpg)
        );
    }

    #[test]
    fn gpg_agent_conf_parsing_and_socket_discovery() {
        use std::path::PathBuf;
        assert!(super::gpg_agent_ssh_enabled("enable-ssh-support\n"));
        assert!(super::gpg_agent_ssh_enabled("  enable-ssh-support  # for git\n"));
        assert!(super::gpg_agent_ssh_enabled("default-cache-ttl 600\nenable-ssh-support\n"));
        assert!(!super::gpg_agent_ssh_enabled("# enable-ssh-support\n"));
        assert!(!super::gpg_agent_ssh_enabled("#enable-ssh-support\n"));
        assert!(!super::gpg_agent_ssh_enabled("   # enable-ssh-support\n"));
        assert!(!super::gpg_agent_ssh_enabled("enable-ssh-support-extra\n"));
        assert!(!super::gpg_agent_ssh_enabled("enable-ssh-support\nno-enable-ssh-support\n"));
        assert!(!super::gpg_agent_ssh_enabled(""));

        let root = std::env::temp_dir().join(format!("kiri-gpg-conf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let custom_gnupg = root.join("custom-gnupg");
        std::fs::create_dir_all(home.join(".gnupg")).unwrap();
        std::fs::create_dir_all(&custom_gnupg).unwrap();

        // Commented-out enable-ssh-support does NOT enable GPG discovery or run gpgconf.
        std::fs::write(home.join(".gnupg/gpg-agent.conf"), "# enable-ssh-support\n").unwrap();
        let (enabled, socks) = super::gather_gpg_ssh_info(None, Some(&home), |_| panic!("gpgconf must not be called when disabled"));
        assert!(!enabled);
        assert!(socks.is_empty());

        // Uncommented enable-ssh-support under ~/.gnupg discovers gpgconf socket then ~/.gnupg/S.gpg-agent.ssh.
        std::fs::write(home.join(".gnupg/gpg-agent.conf"), "default-cache-ttl 300\nenable-ssh-support # on\n").unwrap();
        let gpgconf_path = PathBuf::from("/private/var/folders/aa/bb/T/gnupg/S.gpg-agent.ssh");
        let (enabled, socks) = super::gather_gpg_ssh_info(None, Some(&home), |_| Some(gpgconf_path.clone()));
        assert!(enabled);
        assert_eq!(socks, vec![gpgconf_path.clone(), home.join(".gnupg/S.gpg-agent.ssh")]);

        // Custom GNUPGHOME takes precedence over ~/.gnupg and orders $GNUPGHOME -> gpgconf -> ~/.gnupg.
        std::fs::write(custom_gnupg.join("gpg-agent.conf"), "enable-ssh-support\n").unwrap();
        let (enabled, socks) = super::gather_gpg_ssh_info(Some(&custom_gnupg), Some(&home), |dir| {
            assert_eq!(dir, Some(custom_gnupg.as_path()));
            Some(gpgconf_path.clone())
        });
        assert!(enabled);
        assert_eq!(socks, vec![custom_gnupg.join("S.gpg-agent.ssh"), gpgconf_path, home.join(".gnupg/S.gpg-agent.ssh")]);

        // Custom GNUPGHOME without enable-ssh-support does NOT silently inherit ~/.gnupg/gpg-agent.conf.
        std::fs::write(custom_gnupg.join("gpg-agent.conf"), "# enable-ssh-support\n").unwrap();
        let (enabled, socks) = super::gather_gpg_ssh_info(Some(&custom_gnupg), Some(&home), |_| panic!("should not run gpgconf"));
        assert!(!enabled);
        assert!(socks.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn mac_ssh_agent_socket_allowlist_and_preferred_security() {
        use std::os::unix::net::UnixListener;
        use std::path::Path;

        // Launchd detection covers both /tmp and /var/run (+ /private/*) layouts.
        for ok in [
            "/private/tmp/com.apple.launchd.abc123/Listeners",
            "/tmp/com.apple.launchd.abc123/Listeners",
            "/private/var/run/com.apple.launchd.oQTvCAtcQS/Listeners",
            "/var/run/com.apple.launchd.oQTvCAtcQS/Listeners",
            "/var/run//com.apple.launchd.abc/Listeners",
        ] {
            assert!(super::is_launchd_ssh_sock(Path::new(ok)), "{ok}");
            assert!(super::is_known_mac_ssh_agent_sock_path(Path::new(ok)), "{ok}");
        }
        for bad in [
            "/tmp/com.apple.launchd./Listeners",
            "/tmp/com.apple.launchd.abc/sub/Listeners",
            "/Users/alice/com.apple.launchd.abc/Listeners",
            "/var/run/docker.sock",
            "tmp/com.apple.launchd.abc/Listeners",
        ] {
            assert!(!super::is_launchd_ssh_sock(Path::new(bad)), "{bad}");
        }

        // Known Mac agent socket paths vs rejected non-SSH paths.
        for ok in [
            "/Users/alice/.gnupg/S.gpg-agent.ssh",
            "/Users/alice/.config/gnupg/S.gpg-agent.ssh",
            "/Users/alice/.1password/agent.sock",
            "/Users/alice/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock",
        ] {
            assert!(super::is_known_mac_ssh_agent_sock_path(Path::new(ok)), "{ok}");
        }
        for bad in [
            "/Users/alice/.kiri/run/docker.sock",
            "/var/run/docker.sock",
            "/tmp/postgres.sock",
            "/etc/S.gpg-agent.ssh",
            "/Users/alice/S.gpg-agent",
        ] {
            assert!(!super::is_known_mac_ssh_agent_sock_path(Path::new(bad)), "{bad}");
        }

        // Strict path allowlist only permits user's own GPG/1Password/launchd paths.
        let fake_home = Path::new("/Users/alice");
        let fake_gnupg = Path::new("/Users/alice/.config/gnupg");
        let fake_gpgconf = Path::new("/private/var/folders/aa/bb/T/d.1234/S.gpg-agent.ssh");
        assert!(super::is_strict_mac_ssh_agent_sock_path_for(Path::new("/Users/alice/.gnupg/S.gpg-agent.ssh"), Some(fake_home), None, None));
        assert!(super::is_strict_mac_ssh_agent_sock_path_for(Path::new("/Users/alice/.config/gnupg/S.gpg-agent.ssh"), Some(fake_home), Some(fake_gnupg), None));
        assert!(super::is_strict_mac_ssh_agent_sock_path_for(fake_gpgconf, Some(fake_home), None, Some(fake_gpgconf)));
        assert!(super::is_strict_mac_ssh_agent_sock_path_for(Path::new("/Users/alice/.1password/agent.sock"), Some(fake_home), None, None));
        assert!(!super::is_strict_mac_ssh_agent_sock_path_for(Path::new("/tmp/untrusted/S.gpg-agent.ssh"), Some(fake_home), None, None));
        assert!(!super::is_strict_mac_ssh_agent_sock_path_for(Path::new("/Users/alice/.kiri/run/docker.sock"), Some(fake_home), None, None));

        // Live Unix socket security checks for set_preferred_ssh_auth_sock.
        let _guard = super::PREFERRED_SSH_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        super::clear_preferred_ssh_auth_sock();

        let dir = std::env::temp_dir().join(format!("kiri-ssh-pref-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Regular file named S.gpg-agent.ssh is rejected (not a socket).
        let reg = dir.join("reg");
        std::fs::create_dir_all(&reg).unwrap();
        let reg_file = reg.join("S.gpg-agent.ssh");
        std::fs::write(&reg_file, b"not a socket").unwrap();
        assert!(!super::set_preferred_ssh_auth_sock(&reg_file));
        assert!(super::current_preferred_ssh_auth_sock().is_none());

        // Arbitrary socket named docker.sock is rejected, AND a symlink named
        // S.gpg-agent.ssh pointing to docker.sock is ALSO rejected after canonicalize.
        let docker_sock = dir.join("docker.sock");
        let _docker_listener = UnixListener::bind(&docker_sock).unwrap();
        assert!(!super::set_preferred_ssh_auth_sock(&docker_sock));
        let evil_link_dir = dir.join("evil");
        std::fs::create_dir_all(&evil_link_dir).unwrap();
        let evil_link = evil_link_dir.join("S.gpg-agent.ssh");
        std::os::unix::fs::symlink(&docker_sock, &evil_link).unwrap();
        assert!(!super::set_preferred_ssh_auth_sock(&evil_link), "symlink to docker.sock must be rejected");
        assert!(super::current_preferred_ssh_auth_sock().is_none());

        // A real owned S.gpg-agent.ssh Unix socket is accepted by set_preferred_ssh_auth_sock
        // (for host callers), while set_preferred_ssh_auth_sock_strict rejects temp paths
        // outside ~/.gnupg / $GNUPGHOME / gpgconf.
        let gpg_sock = dir.join("S.gpg-agent.ssh");
        let _gpg_listener = UnixListener::bind(&gpg_sock).unwrap();
        assert!(!super::set_preferred_ssh_auth_sock_strict(&gpg_sock));
        assert!(super::current_preferred_ssh_auth_sock().is_none());
        assert!(super::set_preferred_ssh_auth_sock(&gpg_sock));
        assert_eq!(super::current_preferred_ssh_auth_sock(), Some(std::fs::canonicalize(&gpg_sock).unwrap()));

        super::clear_preferred_ssh_auth_sock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn macos_low_loopback_fallback_and_step_aside() {
        use std::io;
        use std::net::SocketAddr;

        let eacces = || io::Error::from(io::ErrorKind::PermissionDenied);
        let eaddrinuse = || io::Error::from(io::ErrorKind::AddrInUse);

        // 1. macOS 127.0.0.1:80 EACCES -> falls back to 0.0.0.0:80 with loopback_only = true.
        let mut tried = Vec::new();
        let (bound, lo_only) = super::bind_with_macos_low_loopback_with(
            "127.0.0.1:80".parse().unwrap(),
            80,
            false,
            true,
            |a, udp| {
                tried.push((a, udp));
                if a == "127.0.0.1:80".parse::<SocketAddr>().unwrap() { Err(eacces()) } else { Ok(a) }
            },
            |_| panic!("should not step aside when wildcard is free"),
        )
        .unwrap();
        assert_eq!(bound, "0.0.0.0:80".parse().unwrap());
        assert!(lo_only);
        assert_eq!(tried, vec![("127.0.0.1:80".parse().unwrap(), false), ("0.0.0.0:80".parse().unwrap(), false)]);

        // 2. macOS 127.0.0.1:80 EACCES, then 0.0.0.0:80 EADDRINUSE (domain router) ->
        //    steps router aside and retries 0.0.0.0:80 cleanly.
        let mut stepped = Vec::new();
        let mut wildcard_attempts = 0usize;
        let (bound, lo_only) = super::bind_with_macos_low_loopback_with(
            "127.0.0.1:80".parse().unwrap(),
            80,
            false,
            true,
            |a, _| {
                if a.ip().is_loopback() {
                    Err(eacces())
                } else {
                    wildcard_attempts += 1;
                    if wildcard_attempts == 1 { Err(eaddrinuse()) } else { Ok(a) }
                }
            },
            |p| {
                stepped.push(p);
                true
            },
        )
        .unwrap();
        assert_eq!(bound, "0.0.0.0:80".parse().unwrap());
        assert!(lo_only);
        assert_eq!(stepped, vec![80]);
        assert_eq!(wildcard_attempts, 2);

        // 3. macOS [::1]:443 EACCES -> falls back to [::]:443 with loopback_only = true.
        let (bound, lo_only) = super::bind_with_macos_low_loopback_with(
            "[::1]:443".parse().unwrap(),
            443,
            false,
            true,
            |a, _| if a.ip().is_loopback() { Err(eacces()) } else { Ok(a) },
            |_| false,
        )
        .unwrap();
        assert_eq!(bound, "[::]:443".parse().unwrap());
        assert!(lo_only);

        // 4. macOS 127.0.0.1:53 UDP EACCES -> falls back to 0.0.0.0:53 UDP.
        let (bound, lo_only) = super::bind_with_macos_low_loopback_with(
            "127.0.0.1:53".parse().unwrap(),
            53,
            true,
            true,
            |a, udp| {
                assert!(udp);
                if a.ip().is_loopback() { Err(eacces()) } else { Ok(a) }
            },
            |_| panic!("UDP must never step aside TCP domain router"),
        )
        .unwrap();
        assert_eq!(bound, "0.0.0.0:53".parse().unwrap());
        assert!(lo_only);

        // 5. High port (>= 1024), non-loopback IP, port 0, and non-macOS do NOT fall back.
        for (addr, port, is_macos) in [
            ("127.0.0.1:1024", 1024, true),
            ("127.0.0.1:8080", 8080, true),
            ("127.0.0.1:0", 0, true),
            ("192.168.1.5:80", 80, true),
            ("127.0.0.1:80", 80, false),
        ] {
            let mut calls = 0usize;
            let err = super::bind_with_macos_low_loopback_with(
                addr.parse().unwrap(),
                port,
                false,
                is_macos,
                |_, _| {
                    calls += 1;
                    Err::<SocketAddr, _>(eacces())
                },
                |_| false,
            )
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{addr} mac={is_macos}");
            assert_eq!(calls, 1, "must not retry wildcard for {addr} mac={is_macos}");
        }

        // 6. Direct bind succeeding keeps loopback_only = false.
        let (bound, lo_only) = super::bind_with_macos_low_loopback_with(
            "127.0.0.1:81".parse().unwrap(),
            81,
            false,
            true,
            |a, _| Ok(a),
            |_| false,
        )
        .unwrap();
        assert_eq!(bound, "127.0.0.1:81".parse().unwrap());
        assert!(!lo_only);
    }

    #[test]
    fn peer_allowed_enforces_loopback_only_when_fallback_active() {
        for lo in ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1", "::ffff:127.0.0.2"] {
            let ip: IpAddr = lo.parse().unwrap();
            assert!(super::peer_allowed(ip, true), "loopback {lo} must be allowed");
            assert!(super::peer_allowed(ip, false), "loopback {lo} must be allowed without filter");
        }
        for remote in ["192.168.1.10", "10.0.0.5", "0.0.0.0", "2001:db8::1", "fe80::1", "::", "::ffff:192.168.1.10", "::ffff:10.0.0.1"] {
            let ip: IpAddr = remote.parse().unwrap();
            assert!(!super::peer_allowed(ip, true), "non-loopback {remote} must be rejected under loopback_only");
            assert!(super::peer_allowed(ip, false), "non-loopback {remote} must be allowed when not loopback_only");
        }
    }

    #[test]
    fn shared_nat_disabled_forces_full_host_egress_and_tracks_state() {
        use super::super::engine::{parse_bool_env, shared_nat_for};

        for t in ["1", "on", "ON", "true", "True", "yes", " yes "] {
            assert_eq!(parse_bool_env(t), Some(true), "{t}");
        }
        for f in ["0", "off", "OFF", "false", "False", "no", " no "] {
            assert_eq!(parse_bool_env(f), Some(false), "{f}");
        }
        for bad in ["", "maybe", "2", "auto"] {
            assert_eq!(parse_bool_env(bad), None, "{bad}");
        }

        // Env overrides vm.json, vm.json overrides default (true), invalid env falls back.
        assert!(shared_nat_for(None, None));
        assert!(!shared_nat_for(None, Some(false)));
        assert!(shared_nat_for(None, Some(true)));
        assert!(!shared_nat_for(Some("0"), Some(true)));
        assert!(shared_nat_for(Some("on"), Some(false)));
        assert!(!shared_nat_for(Some("bogus"), Some(false)));
        assert!(shared_nat_for(Some("bogus"), None));

        // When shared_nat is false on macOS, auto mode routes all IPv4 TCP through host egress.
        assert_eq!(
            super::host_egress_routes_with_nat(None, false, false, &[], true),
            vec!["0.0.0.0/0"]
        );
        assert_eq!(
            super::host_egress_routes_with_nat(Some("auto"), false, false, &[([10, 0, 5, 0], 24)], true),
            vec!["0.0.0.0/0"]
        );
        assert_eq!(
            super::host_egress_routes_with_nat(Some("auto"), true, false, &[([10, 0, 5, 0], 24)], true),
            vec!["198.18.0.0/15", "10.0.5.0/24"]
        );
        assert!(super::host_egress_routes_with_nat(Some("off"), false, false, &[], true).is_empty());
        assert!(super::host_egress_routes_with_nat(None, false, false, &[], false).is_empty());

        super::set_shared_nat_active(Some(false));
        assert!(!super::shared_nat_active());
        super::set_shared_nat_active(Some(true));
        assert!(super::shared_nat_active());

        // Userspace NAT (#1467): the VM has eth0, so egress goes out through
        // it, but there is no InternetSharing bridge for the Mac to dial the
        // guest's address on, so published ports stay relayed over vsock.
        super::set_shared_nat_active(Some(false));
        super::set_userspace_nat_active(Some(true));
        assert!(!super::shared_nat_active());
        assert!(super::vm_has_uplink());
        super::set_userspace_nat_active(Some(false));
        assert!(!super::vm_has_uplink());
        super::set_userspace_nat_active(None);
        super::set_shared_nat_active(None);
    }

    #[test]
    fn engine_api_relay_bidirectional_saturation_never_deadlocks_and_releases_permit() {
        use std::io::{Read, Write};
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::net::UnixStream;
        use std::time::{Duration, Instant};

        const UP_BYTES: usize = 4 << 20;
        const DOWN_BYTES: usize = 16 << 20;

        let shrink_bufs = |fd: std::os::fd::RawFd| {
            let small: libc::c_int = 4096;
            for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
                // SAFETY: shrinking socket buffer on a descriptor we own for saturation testing.
                unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, opt, (&small as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t) };
            }
        };

        let cap = super::super::ConnCap::for_test(1);
        let permit = cap.try_acquire_for_test().unwrap();
        let (mut guest_client_r, guest_server) = UnixStream::pair().unwrap();
        shrink_bufs(guest_client_r.as_raw_fd());
        shrink_bufs(guest_server.as_raw_fd());
        guest_client_r.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        guest_client_r.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut guest_client_w = guest_client_r.try_clone().unwrap();

        let guest_fd = OwnedFd::from(guest_server);
        let t0 = Instant::now();
        let relay = std::thread::spawn(move || {
            let _permit = permit;
            super::relay_engine_api(&guest_fd, move |mut ours_w| {
                shrink_bufs(ours_w.as_raw_fd());
                let mut ours_r = ours_w.try_clone().unwrap();
                let reader = std::thread::spawn(move || {
                    let mut buf = vec![0u8; 32 * 1024];
                    let mut got = 0usize;
                    loop {
                        let n = ours_r.read(&mut buf).unwrap();
                        if n == 0 {
                            break;
                        }
                        for &b in &buf[..n] {
                            assert_eq!(b, ((got % 251) as u8), "upload byte mismatch at {got}");
                            got += 1;
                        }
                    }
                    assert_eq!(got, UP_BYTES);
                });
                let down_chunk: Vec<u8> = (0..(64 * 1024)).map(|i| ((i * 7) % 253) as u8).collect();
                let mut sent = 0usize;
                while sent < DOWN_BYTES {
                    let take = (DOWN_BYTES - sent).min(down_chunk.len());
                    ours_w.write_all(&down_chunk[..take]).unwrap();
                    sent += take;
                }
                let _ = ours_w.shutdown(std::net::Shutdown::Write);
                reader.join().unwrap();
            })
            .unwrap();
        });

        let uploader = std::thread::spawn(move || {
            let mut chunk = vec![0u8; 32 * 1024];
            let mut sent = 0usize;
            while sent < UP_BYTES {
                let take = (UP_BYTES - sent).min(chunk.len());
                for (i, b) in chunk[..take].iter_mut().enumerate() {
                    *b = ((sent + i) % 251) as u8;
                }
                guest_client_w.write_all(&chunk[..take]).unwrap();
                sent += take;
            }
            guest_client_w.shutdown(std::net::Shutdown::Write).unwrap();
        });

        let mut buf = vec![0u8; 32 * 1024];
        let mut got_down = 0usize;
        loop {
            let n = guest_client_r.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            for &b in &buf[..n] {
                let expected = (((got_down % (64 * 1024)) * 7) % 253) as u8;
                assert_eq!(b, expected, "download byte mismatch at {got_down}");
                got_down += 1;
            }
        }
        assert_eq!(got_down, DOWN_BYTES);
        uploader.join().unwrap();
        relay.join().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(10), "bidirectional saturation took {:?}", t0.elapsed());
        assert_eq!(cap.open(), 0, "container permit must be released after bidirectional saturation");
    }

    #[test]
    fn engine_api_relay_tears_down_stalled_half_open_guest() {
        use std::io::Write;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        use std::time::{Duration, Instant};

        let cap = super::super::ConnCap::for_test(1);
        let permit = cap.try_acquire_for_test().unwrap();
        let (guest_client, guest_server) = UnixStream::pair().unwrap();
        let guest_fd = OwnedFd::from(guest_server);
        let t0 = Instant::now();
        let t = std::thread::spawn(move || {
            let _permit = permit;
            super::relay_engine_api_with(&guest_fd, Duration::from_millis(80), |mut ours| {
                // Flood past socket + 64 KiB relay buffers while guest never reads.
                let payload = vec![0x41u8; 512 * 1024];
                for _ in 0..8 {
                    if ours.write_all(&payload).is_err() {
                        break;
                    }
                }
            })
            .unwrap();
        });
        t.join().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(2), "stalled guest relay hung for {:?}", t0.elapsed());
        assert_eq!(cap.open(), 0, "container permit must be released after stall teardown");
        drop(guest_client);
    }

    #[test]
    fn netstat_holder_fallback_and_port53_bind_guidance() {
        use std::io;

        let udp_netstat = "\
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)     rhiwat shiwat process:pid state\n\
udp4       0      0  *.5353                 *.*                                786896   9216 mDNSResponder:111 0x0000\n\
udp4       0      0  *.53                   *.*                                786896   9216 kiri-daemon:222 0x0000\n\
udp4       0      0  192.168.64.1.53        *.*                                786896   9216 mDNSResponder:333 0x0000\n";
        assert_eq!(super::holder_in_netstat(udp_netstat, 53, true, 999, |_| None).as_deref(), Some("mDNSResponder"));
        assert_eq!(super::holder_in_netstat(udp_netstat, 53, true, 333, |_| None), None, "skips self pid and kiri*");

        let tcp_netstat = "\
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)     rhiwat shiwat    pid   epid  state\n\
tcp4       0      0  127.0.0.1.53           127.0.0.1.51234        ESTABLISHED 131072 131072    444      0 0x0102\n\
tcp4       0      0  *.53                   *.*                    LISTEN      131072 131072    555      0 0x0100\n";
        assert_eq!(
            super::holder_in_netstat(tcp_netstat, 53, false, 999, |pid| (pid == 555).then(|| "mDNSResponder".to_owned())).as_deref(),
            Some("mDNSResponder")
        );

        let e_in_use = || io::Error::from(io::ErrorKind::AddrInUse);
        let msg_shared = super::format_bind_error(e_in_use(), "0.0.0.0", "0.0.0.0", 53, None, true, true).to_string();
        assert!(msg_shared.contains("kiri vm set --shared-nat off"), "{msg_shared}");
        assert!(msg_shared.contains("/etc/resolver/<domain>"), "{msg_shared}");

        let msg_mdns = super::format_bind_error(e_in_use(), "127.0.0.1", "127.0.0.1", 53, Some("mDNSResponder"), true, false).to_string();
        assert!(msg_mdns.contains("(in use by mDNSResponder)"), "{msg_mdns}");
        assert!(msg_mdns.contains("kiri vm set --shared-nat off"), "{msg_mdns}");

        let msg_other = super::format_bind_error(e_in_use(), "127.0.0.1", "127.0.0.1", 53, Some("dnsmasq"), true, false).to_string();
        assert!(msg_other.contains("(in use by dnsmasq)"), "{msg_other}");
        assert!(!msg_other.contains("--shared-nat off"), "{msg_other}");

        let msg_container = super::format_bind_error(e_in_use(), "0.0.0.0", "0.0.0.0", 8000, Some("container \"api\""), true, false).to_string();
        assert!(msg_container.contains("port is already allocated"), "{msg_container}");
        assert!(msg_container.contains("(in use by container \"api\")"), "{msg_container}");

        let msg_container_53 = super::format_bind_error(e_in_use(), "0.0.0.0", "0.0.0.0", 53, Some("container \"dns\""), true, true).to_string();
        assert!(msg_container_53.contains("(in use by container \"dns\")"), "{msg_container_53}");
        assert!(!msg_container_53.contains("mDNSResponder"), "do not contradict container holder with mDNSResponder hint: {msg_container_53}");

        let msg_linux = super::format_bind_error(e_in_use(), "0.0.0.0", "0.0.0.0", 53, None, false, true).to_string();
        assert!(!msg_linux.contains("--shared-nat off"), "{msg_linux}");

        let e_notavail = || io::Error::from_raw_os_error(libc::EADDRNOTAVAIL);
        let msg_alias = super::format_bind_error(e_notavail(), "127.0.0.53", "127.0.0.53", 53, None, true, false).to_string();
        assert!(msg_alias.contains("sudo ifconfig lo0 alias 127.0.0.53"), "{msg_alias}");
        assert!(msg_alias.contains("127.0.0.1"), "{msg_alias}");

        let err_plain = super::format_bind_error(e_notavail(), "192.168.1.99", "192.168.1.99", 53, None, true, false);
        assert_eq!(err_plain.raw_os_error(), Some(libc::EADDRNOTAVAIL));
    }

    /// A port held by one of our containers clashes with a bind on the same
    /// address family only; IPv4 and IPv6 wildcards are separate listeners.
    #[test]
    fn bound_ip_overlaps_only_with_its_own_family() {
        assert!(super::bound_ip_overlaps("0.0.0.0", "0.0.0.0"));
        assert!(super::bound_ip_overlaps("0.0.0.0", "127.0.0.1"));
        assert!(super::bound_ip_overlaps("127.0.0.1", "0.0.0.0"));
        assert!(super::bound_ip_overlaps("::", "::1"));
        assert!(super::bound_ip_overlaps("::1", "[::]"));
        assert!(super::bound_ip_overlaps("::1", "0:0:0:0:0:0:0:1"));
        assert!(super::bound_ip_overlaps("0:0::0", "::1"));
        assert!(super::bound_ip_overlaps("127.0.0.1", "127.0.0.1"));
        assert!(!super::bound_ip_overlaps("0.0.0.0", "::"));
        assert!(!super::bound_ip_overlaps("::", "127.0.0.1"));
        assert!(!super::bound_ip_overlaps("127.0.0.1", "192.168.1.9"));

        // Actual listening sockets override reported addresses (e.g. macOS low-port
        // wildcard fallback or WSL eth0 fallback).
        let mut fw = super::Forwards::test_dummy(
            vec![(super::Binding { container_port: 80, proto: "tcp".into(), host_ip: "127.0.0.1".into(), host_port: 80 }, "127.0.0.1".into(), 80)],
            None,
            || {},
        );
        fw.bound_sockets.push(("tcp".into(), "0.0.0.0".into(), 80));
        assert!(fw.holds_port(80, "tcp", "192.168.1.5"), "wildcard fallback socket clashes with concrete IPv4");
        assert!(!fw.holds_port(80, "tcp", "::1"), "IPv4 wildcard fallback does not clash with IPv6");
    }

    #[test]
    fn macos_loopback_only_udp_binds_lo0_interface_and_uses_short_dns_idle() {
        use std::time::Duration;

        assert_eq!(super::udp_idle_timeout(53, 53), Duration::from_secs(10));
        assert_eq!(super::udp_idle_timeout(53, 8053), Duration::from_secs(10));
        assert_eq!(super::udp_idle_timeout(5353, 53), Duration::from_secs(10));
        assert_eq!(super::udp_idle_timeout(8080, 80), Duration::from_secs(60));

        assert!(super::binds_host_dns_port(&[(super::Binding { host_ip: String::new(), host_port: 53, container_port: 53, proto: "udp".into() }, "0.0.0.0".into(), 53)]));
        assert!(super::binds_host_dns_port(&[(super::Binding { host_ip: "127.0.0.1".into(), host_port: 53, container_port: 53, proto: "udp".into() }, "127.0.0.1".into(), 53)]));
        assert!(super::binds_host_dns_port(&[(super::Binding { host_ip: "::1".into(), host_port: 53, container_port: 53, proto: "udp".into() }, "::1".into(), 53)]));
        assert!(!super::binds_host_dns_port(&[(super::Binding { host_ip: "192.168.1.5".into(), host_port: 53, container_port: 53, proto: "udp".into() }, "192.168.1.5".into(), 53)]));
        assert!(!super::binds_host_dns_port(&[(super::Binding { host_ip: "127.0.0.1".into(), host_port: 5353, container_port: 53, proto: "udp".into() }, "127.0.0.1".into(), 5353)]));

        let before = super::HOST_PORT_53_BINDS.load(Ordering::Relaxed);
        let guard = super::HostPort53Guard::acquire();
        assert!(super::host_port_53_published());
        assert_eq!(super::HOST_PORT_53_BINDS.load(Ordering::Relaxed), before + 1);
        drop(guard);
        assert_eq!(super::HOST_PORT_53_BINDS.load(Ordering::Relaxed), before);

        #[cfg(target_os = "macos")]
        {
            use std::net::UdpSocket;
            use std::os::fd::AsRawFd;

            let lo0 = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
            assert_ne!(lo0, 0);

            let bound_if = |fd: std::os::fd::RawFd, is_v6: bool| -> libc::c_uint {
                let mut val: libc::c_uint = 0;
                let mut len = std::mem::size_of::<libc::c_uint>() as libc::socklen_t;
                let (lvl, opt) = if is_v6 { (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF) } else { (libc::IPPROTO_IP, libc::IP_BOUND_IF) };
                // SAFETY: reading an int socket option from a descriptor we own.
                assert_eq!(unsafe { libc::getsockopt(fd, lvl, opt, (&mut val as *mut libc::c_uint).cast(), &mut len) }, 0);
                val
            };

            let fd_lo = super::bind_socket_on_if("0.0.0.0:0".parse().unwrap(), true, true).unwrap();
            assert_eq!(bound_if(fd_lo.as_raw_fd(), false), lo0);
            drop(fd_lo);

            let fd_any = super::bind_socket_on_if("0.0.0.0:0".parse().unwrap(), true, false).unwrap();
            assert_eq!(bound_if(fd_any.as_raw_fd(), false), 0);
            drop(fd_any);

            if let Ok(fd_v6) = super::bind_socket_on_if("[::]:0".parse().unwrap(), true, true) {
                assert_eq!(bound_if(fd_v6.as_raw_fd(), true), lo0);
            }

            // Calling `udp_loop_with` with `loopback_only = true` also enforces `IP_BOUND_IF = lo0`,
            // serves loopback peers, and reaps idle DNS sessions after `idle`.
            let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
            sock.set_nonblocking(true).unwrap();
            let port = sock.local_addr().unwrap().port();
            assert_eq!(bound_if(sock.as_raw_fd(), false), 0);
            let (wake_r, wake_w) = super::pipe().unwrap();
            let sock_ref = sock.try_clone().unwrap();
            let (closed_tx, closed_rx) = std::sync::mpsc::channel::<()>();
            let t = std::thread::spawn(move || {
                super::udp_loop_with(&sock_ref, &wake_r, true, Duration::from_millis(120), |s, peer| {
                    use std::os::unix::net::UnixStream;
                    let (a, b) = UnixStream::pair()?;
                    let to_guest = std::fs::File::from(std::os::fd::OwnedFd::from(a));
                    let mut from_guest = std::fs::File::from(std::os::fd::OwnedFd::from(b));
                    let reply = s.try_clone()?;
                    let closed_tx = closed_tx.clone();
                    let reader = std::thread::spawn(move || {
                        use std::io::Read as _;
                        let mut len = [0u8; 2];
                        let mut data = vec![0u8; 65_536];
                        while from_guest.read_exact(&mut len).is_ok() {
                            let n = u16::from_be_bytes(len) as usize;
                            if from_guest.read_exact(&mut data[..n]).is_err() {
                                break;
                            }
                            let _ = reply.send_to(&data[..n], peer);
                        }
                        let _ = closed_tx.send(());
                    });
                    Ok(super::UdpSession {
                        to_guest,
                        last: std::time::Instant::now(),
                        reader,
                        _guest: None,
                    })
                });
            });
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while bound_if(sock.as_raw_fd(), false) != lo0 && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(bound_if(sock.as_raw_fd(), false), lo0);
            let client = UdpSocket::bind("127.0.0.1:0").unwrap();
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            client.send_to(b"dns-q", ("127.0.0.1", port)).unwrap();
            let mut reply_buf = [0u8; 16];
            let (rn, _) = client.recv_from(&mut reply_buf).unwrap();
            assert_eq!(&reply_buf[..rn], b"dns-q");
            closed_rx.recv_timeout(Duration::from_secs(2)).expect("idle DNS UDP session should be reaped");
            drop(wake_w);
            t.join().unwrap();
        }
    }

    #[test]
    fn linux_host_publish_falls_back_to_user_space_relay_when_forwarding_blocked() {
        use super::{Binding, publish_key, publish_linux_host};
        use std::io;

        let tcp_entry = |host_ip: &str, host_port: u16, container_port: u16, tag: &'static str| {
            let b = Binding { container_port, proto: "tcp".into(), host_ip: host_ip.into(), host_port };
            (b, Some(host_ip.to_owned()), host_ip.to_owned(), host_port, false, tag)
        };
        let udp_entry = |host_ip: &str, host_port: u16, container_port: u16, tag: &'static str| {
            let b = Binding { container_port, proto: "udp".into(), host_ip: host_ip.into(), host_port };
            (b, Some(host_ip.to_owned()), host_ip.to_owned(), host_port, false, tag)
        };

        // 1. Open forwarding: wildcard stays relayed (for loopback) + published,
        //    specific LAN IP moves to kernel-only, loopback & IPv6 stay relayed only.
        let mut published = Vec::new();
        let mut unpublished = Vec::new();
        let open = publish_linux_host(
            "cid:1",
            [172, 17, 0, 2],
            vec![
                tcp_entry("0.0.0.0", 8080, 80, "tcp-any"),
                tcp_entry("192.168.1.5", 8443, 443, "tcp-lan"),
                tcp_entry("127.0.0.1", 9000, 90, "tcp-lo"),
                tcp_entry("::", 8080, 80, "tcp-v6"),
            ],
            vec![
                udp_entry("0.0.0.0", 5353, 53, "udp-any"),
                udp_entry("192.168.1.5", 5354, 54, "udp-lan"),
            ],
            |p| {
                published.push((p.id.to_owned(), p.udp, p.host_ip, p.host_port, p.to_ip, p.to_port));
                Ok(())
            },
            |id| unpublished.push(id.to_owned()),
        );
        assert!(open.fallback_error.is_none());
        assert!(open.any_published);
        assert!(unpublished.is_empty());
        assert_eq!(published.len(), 4, "only non-loopback IPv4 bindings are DNATed");
        assert!(published.iter().all(|(id, ..)| id == "cid:1"));
        assert_eq!(open.kernel_tcp, vec!["tcp-lan"]);
        assert_eq!(open.kernel_udp, vec!["udp-lan"]);
        assert_eq!(open.relay_tcp.iter().map(|t| t.5).collect::<Vec<_>>(), vec!["tcp-any", "tcp-lo", "tcp-v6"]);
        assert_eq!(open.relay_udp.iter().map(|u| u.5).collect::<Vec<_>>(), vec!["udp-any"]);
        assert_eq!(open.kernel_bound.len(), 2);

        // 2. Host firewall blocks kernel FORWARD (#649): agent rejects publish,
        //    unpublish rolls back, and EVERY socket (including specific LAN IP)
        //    stays in user-space relay lists (`relay_direct` / `udp_loop`).
        let mut unpublished = Vec::new();
        let blocked = publish_linux_host(
            "cid:2",
            [172, 17, 0, 2],
            vec![
                tcp_entry("0.0.0.0", 8080, 80, "tcp-any"),
                tcp_entry("192.168.1.5", 8443, 443, "tcp-lan"),
                tcp_entry("127.0.0.1", 9000, 90, "tcp-lo"),
            ],
            vec![udp_entry("192.168.1.5", 5354, 54, "udp-lan")],
            |_| Err(io::Error::other("kernel forwarding is blocked by host firewall")),
            |id| unpublished.push(id.to_owned()),
        );
        assert!(blocked.fallback_error.is_some());
        assert!(!blocked.any_published);
        assert_eq!(unpublished, vec!["cid:2"]);
        assert!(blocked.kernel_tcp.is_empty());
        assert!(blocked.kernel_udp.is_empty());
        assert!(blocked.kernel_bound.is_empty());
        assert_eq!(blocked.relay_tcp.iter().map(|t| t.5).collect::<Vec<_>>(), vec!["tcp-any", "tcp-lan", "tcp-lo"]);
        assert_eq!(blocked.relay_udp.iter().map(|u| u.5).collect::<Vec<_>>(), vec!["udp-lan"]);

        // 3. Partial multi-binding failure rolls back the first publish too.
        let mut calls = 0usize;
        let mut unpublished = Vec::new();
        let partial = publish_linux_host(
            "cid:3",
            [172, 17, 0, 2],
            vec![tcp_entry("0.0.0.0", 8080, 80, "tcp-1"), tcp_entry("192.168.1.5", 8443, 443, "tcp-2")],
            Vec::<(Binding, Option<String>, String, u16, bool, &'static str)>::new(),
            |_| {
                calls += 1;
                if calls == 1 { Ok(()) } else { Err(io::Error::other("nftables error")) }
            },
            |id| unpublished.push(id.to_owned()),
        );
        assert!(partial.fallback_error.is_some());
        assert_eq!(unpublished, vec!["cid:3"]);
        assert_eq!(partial.relay_tcp.iter().map(|t| t.5).collect::<Vec<_>>(), vec!["tcp-1", "tcp-2"]);

        // 4. Restarting the same container gets a distinct publish key so a stale
        //    `Unpublish` can never wipe the restarted container's DNAT rules.
        let k1 = publish_key("same-container");
        let k2 = publish_key("same-container");
        assert_ne!(k1, k2);
        assert!(k1.starts_with("same-container:") && k2.starts_with("same-container:"));
    }

    #[test]
    fn enterprise_packet_tunnel_and_ifscope_vpn_routes_trigger_host_egress() {
        use super::{ActiveTunnel, collapse_cidrs, has_active_network_extension, parse_macos_routes_with_tunnels};

        // 1. OpenVPN `def1` sibling halves `0.0.0.0/1` + `128.0.0.0/1` collapse to `0.0.0.0/0`.
        assert_eq!(collapse_cidrs([([0, 0, 0, 0], 1), ([128, 0, 0, 0], 1)]), vec![([0, 0, 0, 0], 0)]);

        // 2. Enterprise packet-tunnel SystemExtensions (GlobalProtect, Cloudflare WARP, Zscaler)
        //    enable host egress relay, while Tailscale / WireGuard stay route-driven (#932).
        let make_xml = |id: &str| format!(
            "<plist version=\"1.0\"><dict><key>extensions</key><array><dict>\
             <key>identifier</key><string>{id}</string>\
             <key>state</key><string>activated_enabled</string>\
             <key>categories</key><array><string>com.apple.system_extension.network_extension</string></array>\
             <key>additionalLaunchdPlistEntries</key><data>com.apple.networkextension.packet-tunnel</data>\
             </dict></array></dict></plist>"
        );
        assert!(has_active_network_extension(make_xml("com.paloaltonetworks.GlobalProtect.client.extension").as_bytes()));
        assert!(has_active_network_extension(make_xml("com.cloudflare.1dot1dot1dot1.macos.warp.extension").as_bytes()));
        assert!(has_active_network_extension(make_xml("com.zscaler.zenith.tunnel").as_bytes()));
        assert!(!has_active_network_extension(make_xml("io.tailscale.ipn.macsys.network-extension").as_bytes()));
        assert!(!has_active_network_extension(make_xml("com.wireguard.macos.network-extension").as_bytes()));

        // 3. Active IPv4 point-to-point tunnel (`utun7`) with NECP policy routing or `RTF_IFSCOPE`
        //    default route promotes `0.0.0.0/0`, whereas a split-tunnel with an explicit subnet
        //    only routes its subnet, and dormant system `utun` without IPv4 contributes nothing.
        let p2p = ActiveTunnel { name: "utun7".into(), ip: [10, 66, 0, 2], prefix: 32, peer: Some([10, 66, 0, 1]), point_to_point: true };
        assert_eq!(parse_macos_routes_with_tunnels(&[], |_| None, &[p2p]), vec![([0, 0, 0, 0], 0)]);
        let sub = ActiveTunnel { name: "utun8".into(), ip: [100, 64, 1, 5], prefix: 10, peer: None, point_to_point: false };
        assert_eq!(parse_macos_routes_with_tunnels(&[], |_| None, &[sub]), vec![([100, 64, 0, 0], 10)]);
    }

    /// Runs again in a process of its own whose threads ask for a stack no
    /// machine has, so every one fails to start, as when out of threads.
    #[test]
    fn out_of_threads_closes_the_connection_and_frees_its_permit() {
        use std::io::Read as _;
        if std::env::var_os("KIRI_TEST_NO_THREADS").is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "daemon::ports::tests::out_of_threads_closes_the_connection_and_frees_its_permit", "--test-threads=1"])
                .env("KIRI_TEST_NO_THREADS", "1")
                .env("RUST_MIN_STACK", (1u64 << 60).to_string())
                .output()
                .unwrap();
            assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"), "the test did not run again");
            return;
        }
        assert!(std::thread::Builder::new().spawn(|| ()).is_err(), "threads still start");
        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        ours.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let permit = tcp_permit(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)).unwrap();
        super::spawn_relay("kiri-test", move || drop((theirs, permit)));
        assert_eq!(ours.read(&mut [0u8; 1]).unwrap(), 0, "the connection is closed");
        assert_eq!(TCP_SESSIONS.load(std::sync::atomic::Ordering::SeqCst), 0, "its permit is freed");
    }

    #[test]
    fn a_busy_vm_is_dialled_again_and_never_taken_for_an_older_one() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let refused = || std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        // Refused twice in a burst, then taken.
        let (seen, none, mut tries) = (AtomicBool::new(false), AtomicBool::new(false), 0);
        let got = super::dial_framed(&seen, &none, || {
            tries += 1;
            if tries < 3 { Err(refused()) } else { Ok(tries) }
        });
        assert_eq!(got.unwrap(), Some(3));
        // Refused every time later: that connection fails, the next is framed.
        assert_eq!(super::dial_framed::<()>(&seen, &none, || Err(refused())).unwrap_err().kind(), std::io::ErrorKind::ConnectionRefused);
        assert!(!none.load(Ordering::Relaxed));
        assert_eq!(super::dial_framed(&seen, &none, || Ok(1)).unwrap(), Some(1));
        // An agent that never took one is an older one, and isn't asked again.
        let seen = AtomicBool::new(false);
        assert_eq!(super::dial_framed::<()>(&seen, &none, || Err(refused())).unwrap(), None);
        assert_eq!(super::dial_framed::<()>(&seen, &none, || panic!("asked again")).unwrap(), None);
        // Unless one dialling beside it was taken just after: the agent was busy.
        seen.store(true, Ordering::Relaxed);
        assert_eq!(super::dial_framed(&seen, &none, || Ok(1)).unwrap(), Some(1));
    }

    fn open_fd_count_for_test() -> usize {
        #[cfg(target_os = "macos")]
        let dir = "/dev/fd";
        #[cfg(not(target_os = "macos"))]
        let dir = "/proc/self/fd";
        std::fs::read_dir(dir).map(|it| it.count()).unwrap_or(0)
    }

    #[test]
    fn host_bound_and_guest_target_relay_handle_half_close_without_leaking_fds_or_threads() {
        use sha2::{Digest as _, Sha256};
        use std::io::{Read as _, Write as _};
        use std::net::{Shutdown, TcpListener};
        use std::os::fd::AsRawFd as _;
        use std::os::unix::net::UnixStream;
        use std::time::{Duration, Instant};

        // 1. Host server sends EOF-delimited HTTP response and closes first while guest
        //    keeps its write half open (#1077): relay finishes promptly without hanging!
        {
            let srv = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = srv.local_addr().unwrap().port();
            let srv_t = std::thread::spawn(move || {
                let (mut conn, _) = srv.accept().unwrap();
                let mut req = [0u8; 64];
                let n = conn.read(&mut req).unwrap();
                assert_eq!(&req[..n], b"GET / HTTP/1.1\r\nHost: host\r\n\r\n");
                conn.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npong\n").unwrap();
                // Server closes first (`drop(conn)`), no Content-Length.
            });

            let (mut guest_client, guest_server) = UnixStream::pair().unwrap();
            let mut hdr = [127, 0, 0, 1, 0, 0];
            hdr[4..].copy_from_slice(&port.to_be_bytes());
            guest_client.write_all(&hdr).unwrap();
            guest_client.write_all(b"GET / HTTP/1.1\r\nHost: host\r\n\r\n").unwrap();

            let t0 = Instant::now();
            let relay_t = std::thread::spawn(move || {
                super::host_bound_fd(guest_server.as_raw_fd(), |_| false, true, |_| false).unwrap();
                super::shutdown_fd(guest_server.as_raw_fd(), libc::SHUT_RDWR);
                drop(guest_server);
            });
            // Wait for relay_t BEFORE closing guest_client: old blocking `copy` hung forever here!
            relay_t.join().unwrap();
            assert!(t0.elapsed() < Duration::from_secs(2), "host-closes-first relay took {:?}", t0.elapsed());
            srv_t.join().unwrap();

            let mut resp = String::new();
            guest_client.read_to_string(&mut resp).unwrap();
            assert_eq!(resp, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npong\n");
            drop(guest_client);
        }

        // 2. Guest half-closes write first (`nc -N`) against a slow server that replies
        //    after 3x `POST_TARGET_EOF_GRACE`: receives 100% of delayed response!
        {
            let srv = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = srv.local_addr().unwrap().port();
            let expected: Vec<u8> = (0..131_072usize).map(|i| ((i * 13 + 7) % 251) as u8).collect();
            let expected_srv = expected.clone();
            let srv_t = std::thread::spawn(move || {
                let (mut conn, _) = srv.accept().unwrap();
                let mut req = Vec::new();
                conn.read_to_end(&mut req).unwrap();
                assert_eq!(req, b"request-before-fin\n");
                std::thread::sleep(Duration::from_millis(160));
                conn.write_all(&expected_srv).unwrap();
            });

            let (mut guest_client, guest_server) = UnixStream::pair().unwrap();
            let relay_t = std::thread::spawn(move || {
                super::host_bound_fd(guest_server.as_raw_fd(), |_| false, true, |_| false).unwrap();
                super::shutdown_fd(guest_server.as_raw_fd(), libc::SHUT_RDWR);
                drop(guest_server);
            });
            let mut hdr = [127, 0, 0, 1, 0, 0];
            hdr[4..].copy_from_slice(&port.to_be_bytes());
            guest_client.write_all(&hdr).unwrap();
            guest_client.write_all(b"request-before-fin\n").unwrap();
            guest_client.shutdown(Shutdown::Write).unwrap();

            let mut got = Vec::new();
            guest_client.read_to_end(&mut got).unwrap();
            relay_t.join().unwrap();
            srv_t.join().unwrap();
            assert_eq!(got.len(), expected.len());
            assert_eq!(Sha256::digest(&got), Sha256::digest(&expected));
        }

        // 3. Server half-closes write early (`shutdown(Write)`) while client actively
        //    streams an upload across >200 ms: zero truncation of client upload!
        {
            let srv = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = srv.local_addr().unwrap().port();
            let upload: Vec<u8> = (0..262_144usize).map(|i| ((i * 29 + 3) % 253) as u8).collect();
            let upload_expect = upload.clone();
            let srv_t = std::thread::spawn(move || {
                let (mut conn, _) = srv.accept().unwrap();
                conn.write_all(b"EARLY-BANNER\n").unwrap();
                conn.shutdown(Shutdown::Write).unwrap();
                let mut got_up = Vec::new();
                conn.read_to_end(&mut got_up).unwrap();
                assert_eq!(got_up.len(), upload_expect.len());
                assert_eq!(Sha256::digest(&got_up), Sha256::digest(&upload_expect));
            });

            let (mut guest_client, guest_server) = UnixStream::pair().unwrap();
            let relay_t = std::thread::spawn(move || {
                super::host_bound_fd(guest_server.as_raw_fd(), |_| false, true, |_| false).unwrap();
                super::shutdown_fd(guest_server.as_raw_fd(), libc::SHUT_RDWR);
                drop(guest_server);
            });
            let mut hdr = [127, 0, 0, 1, 0, 0];
            hdr[4..].copy_from_slice(&port.to_be_bytes());
            guest_client.write_all(&hdr).unwrap();
            for chunk in upload.chunks(32768) {
                guest_client.write_all(chunk).unwrap();
                std::thread::sleep(Duration::from_millis(3));
            }
            guest_client.shutdown(Shutdown::Write).unwrap();

            let mut banner = String::new();
            guest_client.read_to_string(&mut banner).unwrap();
            assert_eq!(banner, "EARLY-BANNER\n");
            relay_t.join().unwrap();
            srv_t.join().unwrap();
        }

        // 4. Simultaneous 2 MiB bidirectional transfer preserves exact SHA-256 each way.
        {
            const BYTES: usize = 2 * 1024 * 1024;
            let up_data: Vec<u8> = (0..BYTES).map(|i| ((i * 17 + 11) % 251) as u8).collect();
            let down_data: Vec<u8> = (0..BYTES).map(|i| ((i * 31 + 5) % 249) as u8).collect();
            let up_want = Sha256::digest(&up_data);
            let down_want = Sha256::digest(&down_data);

            let srv = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = srv.local_addr().unwrap().port();
            let srv_t = std::thread::spawn(move || {
                let (conn, _) = srv.accept().unwrap();
                let mut cr = conn.try_clone().unwrap();
                let mut cw = conn;
                let writer = std::thread::spawn(move || {
                    cw.write_all(&down_data).unwrap();
                    cw.shutdown(Shutdown::Write).unwrap();
                });
                let mut got = Vec::with_capacity(BYTES);
                cr.read_to_end(&mut got).unwrap();
                writer.join().unwrap();
                assert_eq!(got.len(), BYTES);
                assert_eq!(Sha256::digest(&got), up_want);
            });

            let (guest_client, guest_server) = UnixStream::pair().unwrap();
            let relay_t = std::thread::spawn(move || {
                super::host_bound_fd(guest_server.as_raw_fd(), |_| false, true, |_| false).unwrap();
                super::shutdown_fd(guest_server.as_raw_fd(), libc::SHUT_RDWR);
                drop(guest_server);
            });
            let mut gr = guest_client.try_clone().unwrap();
            let mut gw = guest_client;
            let mut hdr = [127, 0, 0, 1, 0, 0];
            hdr[4..].copy_from_slice(&port.to_be_bytes());
            gw.write_all(&hdr).unwrap();
            let uploader = std::thread::spawn(move || {
                gw.write_all(&up_data).unwrap();
                gw.shutdown(Shutdown::Write).unwrap();
            });
            let mut got_down = Vec::with_capacity(BYTES);
            gr.read_to_end(&mut got_down).unwrap();
            uploader.join().unwrap();
            relay_t.join().unwrap();
            srv_t.join().unwrap();
            assert_eq!(got_down.len(), BYTES);
            assert_eq!(Sha256::digest(&got_down), down_want);
        }

        // 5. 64 host-closes-first connections, in bursts of 8, return open fd count to baseline.
        {
            let srv = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = srv.local_addr().unwrap().port();
            let srv_t = std::thread::spawn(move || {
                for _ in 0..64 {
                    let (mut conn, _) = srv.accept().unwrap();
                    let mut buf = [0u8; 16];
                    let _ = conn.read(&mut buf);
                    conn.write_all(b"done\n").unwrap();
                }
            });

            let fd_before = open_fd_count_for_test();
            // Run the 64 concurrent relays in 8 waves of 8 (16 threads peak instead
            // of 128) so parallel `cargo test` runs on macOS CI runners do not hit
            // per-user thread limits (EAGAIN / WouldBlock) while still exercising
            // 64 total host-closes-first relays before checking fd growth.
            for _ in 0..8 {
                let mut handles = Vec::with_capacity(8);
                for _ in 0..8 {
                    handles.push(std::thread::spawn(move || {
                        let (mut guest_client, guest_server) = UnixStream::pair().unwrap();
                        let relay = std::thread::spawn(move || {
                            super::host_bound_fd(guest_server.as_raw_fd(), |_| false, true, |_| false).unwrap();
                            super::shutdown_fd(guest_server.as_raw_fd(), libc::SHUT_RDWR);
                            drop(guest_server);
                        });
                        let mut hdr = [127, 0, 0, 1, 0, 0];
                        hdr[4..].copy_from_slice(&port.to_be_bytes());
                        guest_client.write_all(&hdr).unwrap();
                        guest_client.write_all(b"hi\n").unwrap();
                        relay.join().unwrap();
                        let mut out = String::new();
                        guest_client.read_to_string(&mut out).unwrap();
                        assert_eq!(out, "done\n");
                    }));
                }
                for h in handles {
                    h.join().unwrap();
                }
            }
            srv_t.join().unwrap();
            let mut fd_after = open_fd_count_for_test();
            // Retry briefly if an unrelated parallel unit test holds transient
            // descriptors; a real per-relay leak across 64 relays adds >= 64 fds.
            for _ in 0..5 {
                if fd_after <= fd_before + 24 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
                fd_after = open_fd_count_for_test();
            }
            assert!(
                fd_after <= fd_before + 24,
                "open descriptors grew across 64 host-closes-first relays: before={fd_before}, after={fd_after}"
            );
        }
    }

    #[test]
    fn guest_close_against_hung_upstream_retires_relay_promptly() {
        use std::io::{Read as _, Write as _};
        use std::net::{Shutdown, TcpListener};
        use std::os::fd::AsRawFd as _;
        use std::os::unix::net::UnixStream;
        use std::time::{Duration, Instant};

        // 1. Guest closes completely against a hung upstream proxy (never responds,
        //    never closes): relay must exit immediately without waiting TCP_STALL (#1412).
        {
            let srv = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = srv.local_addr().unwrap().port();
            let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
            let srv_t = std::thread::spawn(move || {
                let (mut conn, _) = srv.accept().unwrap();
                let mut req = [0u8; 32];
                let _ = conn.read(&mut req);
                // Hold open until test finishes: simulates a hung upstream proxy.
                let _ = hold_rx.recv_timeout(Duration::from_secs(5));
                drop(conn);
            });

            let (mut guest_client, guest_server) = UnixStream::pair().unwrap();
            let target = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            let relay_t = std::thread::spawn(move || {
                super::relay_guest_target_with(
                    guest_server.as_raw_fd(),
                    target.as_raw_fd(),
                    Duration::from_secs(60),
                    Duration::from_millis(200),
                )
                .unwrap();
            });
            guest_client.write_all(b"GET /slow HTTP/1.1\r\n\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(20));
            let t0 = Instant::now();
            drop(guest_client);
            relay_t.join().unwrap();
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "relay against hung upstream stayed alive {:?} after guest closed",
                t0.elapsed()
            );
            let _ = hold_tx.send(());
            srv_t.join().unwrap();
        }

        // 2. Guest half-closes write first, waits briefly, then closes completely
        //    against a hung upstream: relay stays alive during half-close and
        //    exits within ~GUEST_CLOSE_POLL once guest closes (#1412).
        {
            let srv = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = srv.local_addr().unwrap().port();
            let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
            let srv_t = std::thread::spawn(move || {
                let (_conn, _) = srv.accept().unwrap();
                let _ = hold_rx.recv_timeout(Duration::from_secs(5));
            });

            let (mut guest_client, guest_server) = UnixStream::pair().unwrap();
            let target = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            let relay_t = std::thread::spawn(move || {
                super::relay_guest_target_with(
                    guest_server.as_raw_fd(),
                    target.as_raw_fd(),
                    Duration::from_secs(60),
                    Duration::from_millis(200),
                )
                .unwrap();
            });
            guest_client.write_all(b"req").unwrap();
            guest_client.shutdown(Shutdown::Write).unwrap();
            std::thread::sleep(Duration::from_millis(50));
            let t0 = Instant::now();
            drop(guest_client);
            relay_t.join().unwrap();
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "half-closed relay stayed alive {:?} after full guest close",
                t0.elapsed()
            );
            let _ = hold_tx.send(());
            srv_t.join().unwrap();
        }

        // 3. Guest half-closes write and keeps read open against a hung upstream:
        //    bounded by `stall` instead of waiting forever (#1412).
        {
            let srv = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = srv.local_addr().unwrap().port();
            let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
            let srv_t = std::thread::spawn(move || {
                let (_conn, _) = srv.accept().unwrap();
                let _ = hold_rx.recv_timeout(Duration::from_secs(5));
            });

            let (mut guest_client, guest_server) = UnixStream::pair().unwrap();
            let target = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            let t0 = Instant::now();
            let relay_t = std::thread::spawn(move || {
                super::relay_guest_target_with(
                    guest_server.as_raw_fd(),
                    target.as_raw_fd(),
                    Duration::from_millis(120),
                    Duration::from_millis(200),
                )
                .unwrap();
            });
            guest_client.write_all(b"req").unwrap();
            guest_client.shutdown(Shutdown::Write).unwrap();
            relay_t.join().unwrap();
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "half-closed relay exceeded stall bound: {:?}",
                t0.elapsed()
            );
            drop(guest_client);
            let _ = hold_tx.send(());
            srv_t.join().unwrap();
        }

        // 4. Target rejects writes (`t_write_closed`, simulated by closing the
        //    relay's write half while `target_peer` keeps its write half open
        //    and silent): relay must still retire within `stall` instead of
        //    waiting forever (#1412).
        {
            let (target_peer, target_relay) = UnixStream::pair().unwrap();
            let (mut guest_client, guest_server) = UnixStream::pair().unwrap();
            target_relay.shutdown(Shutdown::Write).unwrap();
            let t0 = Instant::now();
            let relay_t = std::thread::spawn(move || {
                super::relay_guest_target_with(
                    guest_server.as_raw_fd(),
                    target_relay.as_raw_fd(),
                    Duration::from_millis(120),
                    Duration::from_millis(200),
                )
                .unwrap();
            });
            guest_client.write_all(b"trigger-epipe").unwrap();
            relay_t.join().unwrap();
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "target write-closed relay hung instead of retiring: {:?}",
                t0.elapsed()
            );
            drop((guest_client, target_peer));
        }
    }

    /// Binds a loopback TCP listener outside the OS ephemeral port range
    /// (`32768..65535`) so parallel tests allocating `:0` sockets cannot steal
    /// the port in the window between `drop(listener)` and immediate rebind.
    fn bind_non_ephemeral_test_port(use_macos_low_helper: bool) -> (std::os::fd::OwnedFd, u16) {
        use std::sync::atomic::{AtomicU16, Ordering};
        static NEXT_PORT: AtomicU16 = AtomicU16::new(24100);
        for _ in 0..2000 {
            let port = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
            let port = 24100 + (port.wrapping_sub(24100) % 4000);
            let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
            let res = if use_macos_low_helper {
                super::bind_with_macos_low_loopback(addr, 0, false, |_| false).map(|(fd, _)| fd)
            } else {
                super::bind_socket(addr, false)
            };
            if let Ok(fd) = res {
                return (fd, port);
            }
        }
        panic!("could not bind any free non-ephemeral loopback port in 24100..28100");
    }

    /// Binds `port` again after its socket was dropped, while a `sleep 30`
    /// started when it was open still runs. Retries for half a second: a
    /// parallel test's fork can hold a copy of the socket for a moment, until
    /// that child execs or exits. A `sleep` that inherited the socket (#1089)
    /// holds it for the full 30 seconds, so a real leak still fails.
    fn rebind_while_child_lives(port: u16) -> std::io::Result<std::os::fd::OwnedFd> {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let mut again = super::bind_socket(addr, false);
        for _ in 0..25 {
            if again.is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
            again = super::bind_socket(addr, false);
        }
        again
    }

    #[test]
    fn bound_sockets_set_close_on_exec_and_release_port_across_child_spawn() {
        use std::net::TcpListener;
        use std::os::fd::AsRawFd;

        let has_cloexec = |fd: std::os::fd::RawFd| unsafe { libc::fcntl(fd, libc::F_GETFD) & libc::FD_CLOEXEC != 0 };

        let tcp4 = super::bind_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
        assert!(has_cloexec(tcp4.as_raw_fd()), "TCPv4 listener must carry FD_CLOEXEC");
        let udp4 = super::bind_socket("127.0.0.1:0".parse().unwrap(), true).unwrap();
        assert!(has_cloexec(udp4.as_raw_fd()), "UDPv4 socket must carry FD_CLOEXEC");

        if let Ok(tcp6) = super::bind_socket("[::1]:0".parse().unwrap(), false) {
            assert!(has_cloexec(tcp6.as_raw_fd()), "TCPv6 listener must carry FD_CLOEXEC");
        }
        if let Ok(udp6) = super::bind_socket("[::1]:0".parse().unwrap(), true) {
            assert!(has_cloexec(udp6.as_raw_fd()), "UDPv6 socket must carry FD_CLOEXEC");
        }

        let (low_fd, port) = bind_non_ephemeral_test_port(true);
        assert!(has_cloexec(low_fd.as_raw_fd()));
        let listener = TcpListener::from(low_fd);

        // Spawn a long-lived child while `listener` is bound, drop `listener`,
        // and confirm `127.0.0.1:<port>` rebinds immediately (#1089).
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        drop(listener);
        assert!(child.try_wait().unwrap().is_none());
        let rebound = rebind_while_child_lives(port);
        let still_alive = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let _ = child.wait();
        assert!(still_alive, "the child must outlive the rebind, or it proves nothing");
        drop((rebound.expect("published port must rebind while child process stays alive"), tcp4, udp4));
    }

    #[test]
    fn narrower_non_tunnel_lan_prefix_bypasses_broader_tailscale_route() {
        const RTF_UP: i32 = 0x1;
        const RTF_GATEWAY: i32 = 0x2;
        const RTF_HOST: i32 = 0x4;
        const RTF_STATIC: i32 = 0x800;
        const RTF_IFSCOPE: i32 = 0x1000000;

        let ifname = |idx: u16| match idx {
            1 => Some("en0".into()),
            2 => Some("utun4".into()),
            3 => Some("lo0".into()),
            _ => None,
        };

        // Exact routing layout from #1085: Tailscale advertises `10.0.0.0/12` +
        // `100.64.0.0/10` on `utun4`, while `en0` carries the local LAN subnet
        // `10.0.1.0/24` (plus the Mac's own `/32` on `en0` and `lo0`).
        let mut dump = Vec::new();
        dump.extend_from_slice(&bsd_rtm(1, RTF_UP | RTF_GATEWAY | RTF_STATIC, [0, 0, 0, 0], Some(&[])));
        dump.extend_from_slice(&bsd_rtm(2, RTF_UP | RTF_STATIC, [100, 64, 0, 0], Some(&[255, 192])));
        dump.extend_from_slice(&bsd_rtm(2, RTF_UP | RTF_STATIC, [10, 0, 0, 0], Some(&[255, 240])));
        dump.extend_from_slice(&bsd_rtm(1, RTF_UP | RTF_STATIC, [10, 0, 1, 0], Some(&[255, 255, 255])));
        dump.extend_from_slice(&bsd_rtm(1, RTF_UP | RTF_HOST, [10, 0, 1, 5], None));
        dump.extend_from_slice(&bsd_rtm(3, RTF_UP | RTF_HOST, [100, 100, 1, 2], None));
        // Secondary interface-scoped route on `en0` (`RTF_IFSCOPE`) and disjoint LAN
        // `192.168.1.0/24` must NOT produce spurious bypasses.
        dump.extend_from_slice(&bsd_rtm(1, RTF_UP | RTF_IFSCOPE, [10, 0, 9, 0], Some(&[255, 255, 255])));
        dump.extend_from_slice(&bsd_rtm(1, RTF_UP | RTF_STATIC, [192, 168, 1, 0], Some(&[255, 255, 255])));

        let plan = super::parse_macos_egress_plan(&dump, ifname, &[]);
        assert_eq!(plan.tunnel_routes, vec![([100, 64, 0, 0], 10), ([10, 0, 0, 0], 12)]);
        assert_eq!(plan.bypass_routes, vec![([10, 0, 1, 0], 24)]);
        assert_eq!(
            super::host_egress_routes_with_bypass(None, true, false, &plan.tunnel_routes, &plan.bypass_routes, true),
            vec!["100.64.0.0/10", "10.0.0.0/12", "198.18.0.0/15", "!10.0.1.0/24"]
        );
        // When `shared_nat` is disabled or a security NetworkExtension is active,
        // full `0.0.0.0/0` host egress stays in effect without LAN bypasses.
        assert_eq!(
            super::host_egress_routes_with_bypass(None, false, false, &plan.tunnel_routes, &plan.bypass_routes, true),
            vec!["0.0.0.0/0"]
        );
        assert_eq!(
            super::host_egress_routes_with_bypass(None, true, true, &plan.tunnel_routes, &plan.bypass_routes, true),
            vec!["0.0.0.0/0"]
        );

        // If `utun4` also carries an explicit `/32` inside `10.0.1.0/24` (`10.0.1.200/32`),
        // that `/32` survives collapsing alongside `10.0.0.0/12` and `!10.0.1.0/24`.
        dump.extend_from_slice(&bsd_rtm(2, RTF_UP | RTF_HOST, [10, 0, 1, 200], None));
        let plan_with_host = super::parse_macos_egress_plan(&dump, ifname, &[]);
        assert_eq!(
            plan_with_host.tunnel_routes,
            vec![([100, 64, 0, 0], 10), ([10, 0, 0, 0], 12), ([10, 0, 1, 200], 32)]
        );
        assert_eq!(plan_with_host.bypass_routes, vec![([10, 0, 1, 0], 24)]);
        assert_eq!(
            super::host_egress_routes_with_bypass(None, true, false, &plan_with_host.tunnel_routes, &plan_with_host.bypass_routes, true),
            vec!["100.64.0.0/10", "10.0.0.0/12", "198.18.0.0/15", "10.0.1.200/32", "!10.0.1.0/24"]
        );

        // Explicit `KIRI_HOST_EGRESS` CIDR lists also accept `!cidr` exclusions.
        assert_eq!(
            super::host_egress_routes_with_bypass(Some("10.0.0.0/12,!10.0.1.0/24"), true, false, &[], &[], true),
            vec!["10.0.0.0/12", "!10.0.1.0/24"]
        );
    }

    #[test]
    fn internal_endpoint_never_falls_back_to_vsock_or_trips_nat_warning() {
        use std::io;
        use std::net::SocketAddr;
        use std::sync::atomic::Ordering;
        use std::time::{Duration, Instant};

        let nat_state = super::NatFallbackState::new();
        let internal_subnets = [([172, 18, 0, 0], 16)];
        let nat_addr: SocketAddr = "192.168.64.2:61000".parse().unwrap();
        let t0 = Instant::now();

        // 1. Endpoint on an `--internal` network (matched via explicit flag OR
        //    subnet) is rejected immediately: no NAT dial, no vsock fallback, no
        //    global NAT_DOWN_UNTIL flip, and no NAT-unreachable warning.
        for (ip, flag) in [([172, 19, 0, 2], true), ([172, 18, 0, 2], false)] {
            let mut nat_calls = 0usize;
            let mut vsock_calls = 0usize;
            let mut warnings = Vec::new();
            let err = super::dial_relay_target_with(
                ip,
                flag,
                &internal_subnets,
                Some(nat_addr),
                true,
                &nat_state,
                t0,
                || true,
                |_| {
                    nat_calls += 1;
                    Ok("nat")
                },
                |_| {
                    vsock_calls += 1;
                    Ok("vsock")
                },
                |already, addr, e| warnings.push((already, addr, e.to_string())),
            )
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(nat_calls, 0);
            assert_eq!(vsock_calls, 0);
            assert!(warnings.is_empty());
            assert_eq!(nat_state.timeouts.load(Ordering::Relaxed), 0);
            assert!(nat_state.down_until.lock().unwrap().is_none());
            assert!(!nat_state.warned.load(Ordering::Relaxed));
        }

        // 2. Also refuses vsock when `shared_nat = false` (`nat = None`).
        let mut vsock_calls = 0usize;
        let err = super::dial_relay_target_with::<&str, &str>(
            [172, 18, 0, 5],
            false,
            &internal_subnets,
            None,
            false,
            &nat_state,
            t0,
            || true,
            |_| Ok("nat"),
            |_| {
                vsock_calls += 1;
                Ok("vsock")
            },
            |_, _, _| {},
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(vsock_calls, 0);

        // 3. Open-network container immediately after still routes over NAT normally.
        let mut vsock_calls = 0usize;
        let mut warnings = Vec::new();
        let res = super::dial_relay_target_with(
            [172, 19, 0, 2],
            false,
            &internal_subnets,
            Some(nat_addr),
            true,
            &nat_state,
            t0,
            || true,
            |_| Ok("nat-stream"),
            |_| {
                vsock_calls += 1;
                Ok("vsock-stream")
            },
            |already, addr, e| warnings.push((already, addr, e.to_string())),
        )
        .unwrap();
        assert!(matches!(res, super::RelayTarget::Nat("nat-stream")));
        assert_eq!(vsock_calls, 0);
        assert!(warnings.is_empty());

        // 4. Open-network container NAT fallback stays unchanged: ConnectionRefused
        //    uses vsock without tripping NAT_DOWN_UNTIL or warning; two consecutive
        //    TimedOut attempts trip NAT_DOWN_UNTIL and emit the warning once, then
        //    info on retry after NAT_RETRY.
        let res = super::dial_relay_target_with::<&str, &str>(
            [172, 19, 0, 2],
            false,
            &internal_subnets,
            Some(nat_addr),
            true,
            &nat_state,
            t0,
            || true,
            |_| Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
            |_| Ok("vsock-refused"),
            |already, addr, e| warnings.push((already, addr, e.to_string())),
        )
        .unwrap();
        assert!(matches!(res, super::RelayTarget::Vsock("vsock-refused")));
        assert!(warnings.is_empty());
        assert!(nat_state.down_until.lock().unwrap().is_none());

        for attempt in 0..2 {
            let res = super::dial_relay_target_with::<&str, &str>(
                [172, 19, 0, 2],
                false,
                &internal_subnets,
                Some(nat_addr),
                true,
                &nat_state,
                t0,
                || true,
                |_| Err(io::Error::from(io::ErrorKind::TimedOut)),
                |_| Ok("vsock-timeout"),
                |already, addr, e| warnings.push((already, addr, e.to_string())),
            )
            .unwrap();
            assert!(matches!(res, super::RelayTarget::Vsock("vsock-timeout")));
            if attempt == 0 {
                assert!(warnings.is_empty());
                assert_eq!(nat_state.timeouts.load(Ordering::Relaxed), 1);
            }
        }
        assert_eq!(warnings.len(), 1);
        assert!(!warnings[0].0, "first unreachable trips NAT_WARNED");
        assert!(nat_state.warned.load(Ordering::Relaxed));
        assert_eq!(*nat_state.down_until.lock().unwrap(), Some(t0 + super::NAT_RETRY));

        // While within NAT_RETRY, NAT is skipped directly in favour of vsock.
        let mut nat_calls = 0usize;
        let res = super::dial_relay_target_with(
            [172, 19, 0, 2],
            false,
            &internal_subnets,
            Some(nat_addr),
            true,
            &nat_state,
            t0 + Duration::from_secs(5),
            || true,
            |_| {
                nat_calls += 1;
                Ok("nat")
            },
            |_| Ok("vsock-cached-down"),
            |already, addr, e| warnings.push((already, addr, e.to_string())),
        )
        .unwrap();
        assert!(matches!(res, super::RelayTarget::Vsock("vsock-cached-down")));
        assert_eq!(nat_calls, 0);

        // After NAT_RETRY expires, NAT is probed again; staying unreachable does
        // not repeat the log line (avoiding bursts and 30 s spam, #1428).
        let res = super::dial_relay_target_with::<&str, &str>(
            [172, 19, 0, 2],
            false,
            &internal_subnets,
            Some(nat_addr),
            true,
            &nat_state,
            t0 + super::NAT_RETRY + Duration::from_secs(1),
            || true,
            |_| Err(io::Error::from(io::ErrorKind::HostUnreachable)),
            |_| Ok("vsock-reprobe"),
            |already, addr, e| warnings.push((already, addr, e.to_string())),
        )
        .unwrap();
        assert!(matches!(res, super::RelayTarget::Vsock("vsock-reprobe")));
        assert_eq!(warnings.len(), 1, "staying unreachable does not repeat log line");

        // Once NAT recovers and later drops again, the new transition emits info (`already = true`) once.
        let t_recover = t0 + super::NAT_RETRY * 2 + Duration::from_secs(2);
        let res = super::dial_relay_target_with::<&str, &str>(
            [172, 19, 0, 2],
            false,
            &internal_subnets,
            Some(nat_addr),
            true,
            &nat_state,
            t_recover,
            || true,
            |_| Ok("nat-recovered"),
            |_| Ok("vsock"),
            |already, addr, e| warnings.push((already, addr, e.to_string())),
        )
        .unwrap();
        assert!(matches!(res, super::RelayTarget::Nat("nat-recovered")));
        assert_eq!(warnings.len(), 1);

        let res = super::dial_relay_target_with::<&str, &str>(
            [172, 19, 0, 2],
            false,
            &internal_subnets,
            Some(nat_addr),
            true,
            &nat_state,
            t_recover + Duration::from_secs(1),
            || true,
            |_| Err(io::Error::from(io::ErrorKind::HostUnreachable)),
            |_| Ok("vsock-redrop"),
            |already, addr, e| warnings.push((already, addr, e.to_string())),
        )
        .unwrap();
        assert!(matches!(res, super::RelayTarget::Vsock("vsock-redrop")));
        assert_eq!(warnings.len(), 2);
        assert!(warnings[1].0, "subsequent drop after recovery emits info once");
    }

    #[test]
    fn check_open_endpoint_rejects_internal_subnets_and_allows_open_endpoints() {
        let subnets = [([172, 18, 0, 0], 16), ([10, 99, 1, 0], 24)];
        assert_eq!(
            super::check_open_endpoint([172, 18, 0, 2], false, &subnets).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            super::check_open_endpoint([10, 99, 1, 42], false, &subnets).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            super::check_open_endpoint([172, 19, 0, 2], true, &[]).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(super::check_open_endpoint([172, 19, 0, 2], false, &subnets).is_ok());
        assert!(super::check_open_endpoint([127, 0, 0, 1], false, &subnets).is_ok());
        assert!(super::check_open_endpoint([0, 0, 0, 0], false, &subnets).is_ok());

        super::set_internal_subnets(vec![([10, 240, 0, 0], 24)]);
        assert!(super::is_internal_ip_in([10, 240, 0, 7], &super::current_internal_subnets()));
        assert!(!super::is_internal_ip_in([10, 241, 0, 7], &super::current_internal_subnets()));
        super::set_internal_subnets(Vec::new());
    }

    #[test]
    fn icmp_egress_rewrites_echo_and_error_replies_and_caps_flows_per_source() {
        let t0 = Instant::now();
        let quota = std::sync::Arc::new(std::sync::Mutex::new(super::IcmpGlobalQuota::new(4, 2)));
        let mut s1 = super::IcmpFlowTable::new(quota.clone(), Duration::from_secs(15));
        let mut s2 = super::IcmpFlowTable::new(quota.clone(), Duration::from_secs(15));

        // 1. Two concurrent containers pinging the same destination with the SAME guest_id
        // receive distinct host_ids, and each reply correlates only to its own container.
        let k_a = super::IcmpFlowKey { guest_src: [172, 18, 0, 2], dst_ip: [1, 1, 1, 1], guest_id: 0x1234 };
        let k_b = super::IcmpFlowKey { guest_src: [172, 18, 0, 3], dst_ip: [1, 1, 1, 1], guest_id: 0x1234 };
        let id_a = s1.prepare_outbound(k_a, 7, t0).unwrap();
        let id_b = s1.prepare_outbound(k_b, 7, t0).unwrap();
        assert_ne!(id_a, id_b, "concurrent containers must get distinct host echo IDs");

        // 2. 513-byte ICMP payload with Darwin BSD host-order ip_len (513 = 0x0201 LE -> 0x0102 = 258 BE)
        // must NOT be truncated!
        let payload_len = 513usize;
        let mut raw = vec![0u8; 20 + payload_len];
        raw[0] = 0x45;
        raw[2..4].copy_from_slice(&(payload_len as u16).to_le_bytes()); // Darwin BSD host-order payload len
        raw[8] = 57;
        raw[9] = libc::IPPROTO_ICMP as u8;
        raw[12..16].copy_from_slice(&[1, 1, 1, 1]);
        raw[16..20].copy_from_slice(&[192, 168, 1, 10]);
        raw[20] = 0; // Echo Reply
        raw[21] = 0;
        raw[24..26].copy_from_slice(&id_b.to_be_bytes());
        raw[26..28].copy_from_slice(&7u16.to_be_bytes());
        for b in &mut raw[28..] {
            *b = 0x41;
        }
        let (src, guest_src, ttl, reply) = s1.correlate_and_rewrite_reply(&raw, [1, 1, 1, 1], t0 + Duration::from_secs(1), true).unwrap();
        assert_eq!(src, [1, 1, 1, 1]);
        assert_eq!(guest_src, [172, 18, 0, 3], "reply delivered strictly to container B, never A");
        assert_eq!(ttl, 57);
        assert_eq!(reply.len(), 513, "513-byte BSD ip_len payload must not be truncated");
        assert_eq!(&reply[4..6], &0x1234u16.to_be_bytes(), "restores guest echo id");
        assert_eq!(&reply[6..8], &7u16.to_be_bytes(), "preserves echo seq");
        assert_eq!(super::icmp_checksum(&reply), 0, "recomputed ICMP checksum is valid");

        // Unrelated host ping reply (unknown id) is dropped and never refreshes container A.
        let mut unrelated = raw.clone();
        unrelated[24..26].copy_from_slice(&0x0042u16.to_be_bytes());
        assert!(s1.correlate_and_rewrite_reply(&unrelated, [1, 1, 1, 1], t0 + Duration::from_secs(10), true).is_none());
        // Container A's last_active stays at t0 (not refreshed to t0+10s), so it expires at t0+16s.
        s1.gc(t0 + Duration::from_secs(15) + Duration::from_millis(500));
        assert_eq!(s1.flows.len(), 1, "container A expired while refreshed container B survived");
        assert_eq!(s1.flows[0].key.guest_src, [172, 18, 0, 3]);

        // 3. ICMP Type 11 (Time Exceeded) and Type 3 (Dest Unreachable) with Darwin BSD
        // host-order quoted ip_len restore network byte order and verify quoted protocol/id/seq.
        for err_type in [3u8, 11u8] {
            let mut inner_echo = [8u8, 0, 0, 0, 0, 0, 0, 7];
            inner_echo[4..6].copy_from_slice(&id_b.to_be_bytes());
            let qcsum = super::icmp_checksum(&inner_echo);
            inner_echo[2..4].copy_from_slice(&qcsum.to_be_bytes());
            let mut err_pkt = vec![0u8; 20 + 8 + 20 + 8];
            err_pkt[0] = 0x45;
            err_pkt[2..4].copy_from_slice(&(36u16).to_le_bytes()); // outer BSD host-order payload len
            err_pkt[8] = 63;
            err_pkt[9] = libc::IPPROTO_ICMP as u8;
            err_pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
            err_pkt[20] = err_type;
            err_pkt[21] = 1;
            // Quoted IPv4 header with BSD host-order ip_len = 84 (0x0054 -> [0x54, 0x00] on LE)
            err_pkt[28] = 0x45;
            err_pkt[28 + 2..28 + 4].copy_from_slice(&(84u16).to_ne_bytes());
            err_pkt[28 + 9] = libc::IPPROTO_ICMP as u8;
            err_pkt[28 + 12..28 + 16].copy_from_slice(&[192, 168, 1, 10]);
            err_pkt[28 + 16..28 + 20].copy_from_slice(&[1, 1, 1, 1]);
            err_pkt[48..56].copy_from_slice(&inner_echo);

            let (esrc, egdst, ettl, ereply) = s1
                .correlate_and_rewrite_reply(&err_pkt, [10, 0, 0, 1], t0 + Duration::from_secs(2), true)
                .unwrap();
            assert_eq!(esrc, [10, 0, 0, 1]);
            assert_eq!(egdst, [172, 18, 0, 3]);
            assert_eq!(ettl, 63);
            assert_eq!(&ereply[8 + 2..8 + 4], &(84u16).to_be_bytes(), "restores quoted ip_len to network byte order");
            assert_eq!(&ereply[8 + 12..8 + 16], &[172, 18, 0, 3], "restores guest src IP");
            assert_eq!(&ereply[28 + 4..28 + 6], &0x1234u16.to_be_bytes(), "restores guest id");
            assert_eq!(super::icmp_checksum(&ereply), 0, "outer error checksum valid");
            assert_eq!(super::icmp_checksum(&ereply[8..28]), 0, "inner IPv4 checksum valid");
            assert_eq!(super::icmp_checksum(&ereply[28..36]), 0, "inner ICMP checksum valid");

            // Unrelated quoted TCP error must be rejected!
            let mut tcp_err = err_pkt.clone();
            tcp_err[28 + 9] = libc::IPPROTO_TCP as u8;
            assert!(s1.correlate_and_rewrite_reply(&tcp_err, [10, 0, 0, 1], t0 + Duration::from_secs(2), true).is_none());
        }

        // 4. Global flow caps are enforced across multiple concurrent sessions (s1 + s2).
        let t1 = t0 + Duration::from_secs(2);
        // s1 already holds 1 flow for .3; adding 1 more on s2 hits per-source cap of 2 globally.
        let k_b2 = super::IcmpFlowKey { guest_src: [172, 18, 0, 3], dst_ip: [8, 8, 8, 8], guest_id: 2 };
        let k_b3 = super::IcmpFlowKey { guest_src: [172, 18, 0, 3], dst_ip: [9, 9, 9, 9], guest_id: 3 };
        assert!(s2.prepare_outbound(k_b2, 1, t1).is_some());
        assert!(s2.prepare_outbound(k_b3, 1, t1).is_none(), "global per-source cap enforced across sessions");
        // Fill global total cap (4) using another container across s2.
        assert!(s2.prepare_outbound(super::IcmpFlowKey { guest_src: [172, 18, 0, 4], dst_ip: [1, 1, 1, 1], guest_id: 1 }, 1, t1).is_some());
        assert!(s2.prepare_outbound(super::IcmpFlowKey { guest_src: [172, 18, 0, 4], dst_ip: [8, 8, 8, 8], guest_id: 2 }, 1, t1).is_some());
        assert!(s2.prepare_outbound(super::IcmpFlowKey { guest_src: [172, 18, 0, 5], dst_ip: [1, 1, 1, 1], guest_id: 1 }, 1, t1).is_none(), "global total cap enforced across sessions");
        // Dropping s2 releases its 3 global slots immediately.
        drop(s2);
        assert!(s1.prepare_outbound(k_b3, 1, t1).is_some(), "dropping session releases global quota");

        // 5. Incremental frame parsing processes >64 KiB valid burst without hitting MAX_ICMP_IN_BUF.
        let sample_icmp = [8u8; 64];
        let one_frame = super::encode_icmp_frame([172, 18, 0, 2], [1, 1, 1, 1], 64, &sample_icmp).unwrap();
        let mut burst = Vec::new();
        let count = 1200; // > 88 KiB > MAX_ICMP_IN_BUF (64 KiB)
        for _ in 0..count {
            burst.extend_from_slice(&one_frame);
        }
        assert!(burst.len() > super::MAX_ICMP_IN_BUF);
        let mut in_buf = Vec::new();
        let mut parsed_count = 0usize;
        for chunk in burst.chunks(2048) {
            assert!(in_buf.len() + chunk.len() <= super::MAX_ICMP_IN_BUF);
            in_buf.extend_from_slice(chunk);
            assert!(super::drain_icmp_in_frames(&mut in_buf, |_, _, _, _| {
                parsed_count += 1;
            }));
        }
        assert_eq!(parsed_count, count);
        assert!(in_buf.is_empty());
    }

    #[test]
    fn gpu_bridge_sock_validation_blocks_control_sockets_and_world_writable_dirs() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("kiri-gpu-sock-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Valid owned socket in a private directory is accepted and live probe succeeds.
        let good = dir.join("gpu.sock");
        let good_listener = UnixListener::bind(&good).unwrap();
        assert!(super::validated_gpu_bridge_sock(&good).is_some());
        assert!(super::probe_gpu_bridge_sock(&good));

        // Dropping the listener leaves a stale socket file; live probe rejects it.
        drop(good_listener);
        assert!(!super::probe_gpu_bridge_sock(&good));
        let _good_rebound = UnixListener::bind({
            let _ = std::fs::remove_file(&good);
            &good
        })
        .unwrap();

        // Regular file is rejected.
        let plain = dir.join("plain.sock");
        std::fs::write(&plain, b"nope").unwrap();
        assert!(super::validated_gpu_bridge_sock(&plain).is_none());

        // Symlink socket (even pointing to a valid socket) is rejected.
        let sym_good = dir.join("sym-gpu.sock");
        std::os::unix::fs::symlink(&good, &sym_good).unwrap();
        assert!(super::validated_gpu_bridge_sock(&sym_good).is_none());

        // Symlink targeting Kiri's docker.sock is rejected.
        let docker = dir.join("docker.sock");
        let _docker_listener = UnixListener::bind(&docker).unwrap();
        assert!(super::validated_gpu_bridge_sock(&docker).is_none());
        let evil = dir.join("evil-gpu.sock");
        std::os::unix::fs::symlink(&docker, &evil).unwrap();
        assert!(super::validated_gpu_bridge_sock(&evil).is_none());

        // Socket inside a group-writable or world-writable directory is rejected.
        for mode in [0o770, 0o777] {
            let bad_dir = dir.join(format!("mode-{mode:o}"));
            std::fs::create_dir_all(&bad_dir).unwrap();
            std::fs::set_permissions(&bad_dir, std::fs::Permissions::from_mode(mode)).unwrap();
            let bad_sock = bad_dir.join("gpu.sock");
            let _bad_listener = UnixListener::bind(&bad_sock).unwrap();
            assert!(super::validated_gpu_bridge_sock(&bad_sock).is_none(), "mode {mode:o} must be rejected");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
