//! Boots Kiri's Linux guest with Apple's Virtualization.framework.
//!
//! Every Virtualization.framework object lives on one private serial dispatch
//! queue and is only touched there; the rest of Kiri sees plain Rust types and
//! events. The guest dials the host over vsock when it is ready, so start-up
//! needs no polling.


use std::cell::RefCell;
use std::io;
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, RwLock, TryLockError, Weak, atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering}};
use std::time::{Duration, Instant};

use block2::RcBlock;
use dispatch2::{DispatchQueue, DispatchQueueAttr, DispatchRetained};
use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::runtime::Bool;
use objc2::{AllocAnyThread, DefinedClass, Message, define_class, msg_send};
use objc2_foundation::{NSArray, NSDictionary, NSError, NSFileHandle, NSObject, NSObjectProtocol, NSString, NSURL};
use objc2_virtualization::*;

use crate::Share;

#[derive(Debug)]
pub struct Config {
    pub cpus: usize,
    pub memory_mib: u64,
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    pub cmdline: String,
    /// Where the guest console goes. `None` discards it.
    pub console: Option<OwnedFd>,
    /// vsock port the guest agent dials.
    pub agent_port: u32,
    /// Raw disk image for the guest's data (layers and containers): `/dev/vda`.
    pub disk: Option<PathBuf>,
    /// The host folders a bind mount may name, shared over virtiofs.
    pub share: Option<Share>,
    /// Share Rosetta with the guest over virtiofs under this tag, so it can
    /// run x86-64 Linux binaries. Ignored if Rosetta is not installed.
    pub rosetta_tag: Option<String>,
    /// Attach a NAT network card (`eth0` in the guest) with this MAC address
    /// (`aa:bb:cc:dd:ee:ff`). A stable address keeps the DHCP lease stable.
    pub nat_mac: Option<String>,
    /// Put that card behind Kiri's own userspace NAT ([`crate::usernet`]) on
    /// a `VZFileHandleNetworkDeviceAttachment`, instead of macOS shared NAT
    /// (InternetSharing) (#1467). The hvf backend always uses the userspace
    /// NAT and ignores this.
    pub nat_userspace: bool,
    /// Whether userspace NAT forwards non-DNS traffic sent to the VM gateway
    /// (`192.168.64.1`) to this Mac's `127.0.0.1` (`KIRI_HOST_LOOPBACK`, #1527).
    pub host_loopback: bool,
    /// Predicate returning true for host loopback ports served by the
    /// container-domain router, which userspace NAT must never forward to.
    pub router_port: Option<fn(u16) -> bool>,
    /// Optional split-horizon host DNS resolver for userspace NAT gateway port 53.
    pub dns_resolver: Option<crate::DnsResolver>,
    /// Enable nested virtualization (EL2 / `/dev/kvm` in the guest) on Apple
    /// Silicon M3+ / macOS 15+ (#1437).
    pub nested_virtualization: bool,
    /// Ask macOS to keep the HVF vCPU and device threads on the performance
    /// cores while other programs are busy (#1609). Only the hvf backend has
    /// such threads; Virtualization.framework runs the VM in its own process.
    pub fast_cores: bool,
}

#[derive(Debug)]
pub enum Event {
    /// The guest agent connected. The fd is a stream socket owned by the caller.
    GuestConnected(OwnedFd),
    /// The VM stopped, with the reason if it was an error.
    Stopped(Option<String>),
}

/// Lock-free (from `Vm`) handle that reports why the VM stopped (#1444).
#[derive(Clone, Debug)]
pub struct StopReason {
    reason: Arc<std::sync::Mutex<Option<String>>>,
}

impl StopReason {
    pub fn get(&self) -> Option<String> {
        if let Some(why) = self.reason.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            return Some(why);
        }
        // `VZVirtualMachineDelegate` callbacks arrive on the VM's serial queue
        // right beside vsock EOF; wait briefly before giving up.
        for _ in 0..10 {
            std::thread::sleep(Duration::from_millis(2));
            if let Some(why) = self.reason.lock().unwrap_or_else(|e| e.into_inner()).clone() {
                return Some(why);
            }
        }
        None
    }
}

#[derive(Debug)]
pub struct Vm(VmBackend);

enum VmBackend {
    Vz(VzVm),
    #[cfg(target_arch = "aarch64")]
    Hvf(crate::hvf::HvfVm),
}

impl std::fmt::Debug for VmBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Vz(_) => f.write_str("VmBackend::Vz"),
            #[cfg(target_arch = "aarch64")]
            Self::Hvf(_) => f.write_str("VmBackend::Hvf"),
        }
    }
}

#[derive(Debug)]
struct VzVm {
    queue: DispatchRetained<DispatchQueue>,
    inner: Option<OnQueue<Inner>>,
    events: Receiver<Event>,
    closing: Arc<AtomicBool>,
    connection: Option<Arc<ConnectionOwner>>,
    stop_reason: Arc<std::sync::Mutex<Option<String>>>,
    /// The connections the guest has open to every port of `listen`.
    guest_conns: ConnCount,
    /// The userspace NAT behind the VM's network card, if it has one. A
    /// field drops after `Drop for VzVm` has stopped the VM.
    _nat: Option<crate::usernet::SocketNat>,
}

/// Virtualization.framework objects, kept alive for as long as the VM runs.
/// Delegates are weak references in Objective-C, so they are held here too.
struct Inner {
    vm: Retained<VZVirtualMachine>,
    _vm_delegate: Retained<VmDelegate>,
    _listener: Retained<VZVirtioSocketListener>,
    _listener_delegate: Retained<ListenerDelegate>,
    /// Listeners added with `Vm::listen`, kept alive with the VM.
    extra: RefCell<Vec<(Retained<VZVirtioSocketListener>, Retained<PortDelegate>)>>,
}

/// Wraps a value that may only be used on the VM's queue.
///
/// Objective-C objects are not `Send`, but the queue serialises all access, so
/// moving them across threads is sound as long as they are only touched from
/// inside closures that run on that queue — which is the only way this module
/// ever reaches them.
struct OnQueue<T>(T);
// SAFETY: see the type's documentation; values are only touched on the queue.
unsafe impl<T> Send for OnQueue<T> {}

impl std::fmt::Debug for OnQueue<Inner> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnQueue<Inner>")
    }
}

struct ConnectionOwner {
    queue: DispatchRetained<DispatchQueue>,
    vm: RwLock<Option<OnQueue<Retained<VZVirtualMachine>>>>,
}

// SAFETY: the VM is accessed and released only on its owning queue.
unsafe impl Sync for ConnectionOwner {}

impl std::fmt::Debug for ConnectionOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConnectionOwner")
    }
}

impl Drop for ConnectionOwner {
    fn drop(&mut self) {
        if let Some(vm) = self.vm.get_mut().unwrap_or_else(|e| e.into_inner()).take() {
            self.queue.exec_sync(move || drop(vm));
        }
    }
}

impl ConnectionOwner {
    fn retire(&self, deadline: Instant) -> io::Result<()> {
        loop {
            let mut vm = match self.vm.try_write() {
                Ok(vm) => vm,
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "VM connections did not finish retiring"));
                    }
                    std::thread::sleep(left.min(Duration::from_millis(10)));
                    continue;
                }
            };
            let old = vm.take();
            drop(vm);
            if let Some(old) = old {
                self.queue.exec_sync(move || drop(old));
            }
            return Ok(());
        }
    }
}

impl Vm {
    pub fn is_supported() -> bool {
        // Explicit KIRI_VMM=hvf requires HVF support; a saved `vm.json` `"vmm": "hvf"`
        // on an unsupported Mac falls back to Virtualization.framework cleanly.
        #[cfg(target_arch = "aarch64")]
        if crate::hvf::enabled_by_env() {
            return crate::hvf::is_supported();
        }
        // SAFETY: a class property with no preconditions.
        unsafe { VZVirtualMachine::isSupported() }
    }

    /// Builds, validates and starts the VM. Returns once the backend reports
    /// the VM running; the guest connects later as an [`Event`].
    pub fn start(cfg: Config) -> io::Result<Vm> {
        #[cfg(target_arch = "aarch64")]
        if crate::hvf::enabled_by_env() || hvf_active() {
            return crate::hvf::HvfVm::start(cfg).map(|h| Vm(VmBackend::Hvf(h)));
        }
        #[cfg(target_arch = "aarch64")]
        if hvf_explicit() && !crate::hvf::is_supported() {
            eprintln!("[kiri-vmm] warning: vm.json requests vmm=hvf, which requires Apple Silicon and macOS 15+; falling back to Virtualization.framework");
        }
        VzVm::start(cfg).map(|v| Vm(VmBackend::Vz(v)))
    }

    /// Waits up to `timeout` for the next event.
    pub fn next_event(&self, timeout: Duration) -> Option<Event> {
        match &self.0 {
            VmBackend::Vz(v) => v.next_event(timeout),
            #[cfg(target_arch = "aarch64")]
            VmBackend::Hvf(h) => h.next_event(timeout),
        }
    }

    /// Shared handle populated when the backend reports VM stop, so the daemon
    /// can log the hypervisor error without locking the `Vm`.
    pub fn stop_reason_handle(&self) -> StopReason {
        let reason = match &self.0 {
            VmBackend::Vz(v) => v.stop_reason.clone(),
            #[cfg(target_arch = "aarch64")]
            VmBackend::Hvf(h) => h.stop_reason(),
        };
        StopReason { reason }
    }

    /// Stops the VM immediately, like pulling the power cord. Prefer asking the
    /// guest to power off; this is the fallback.
    pub fn force_stop(&self) {
        match &self.0 {
            VmBackend::Vz(v) => v.force_stop(),
            #[cfg(target_arch = "aarch64")]
            VmBackend::Hvf(h) => h.force_stop(),
        }
    }

    /// Confirms shutdown and releases resources before a successor opens its disk.
    pub fn retire(&mut self, graceful: Duration, forced: Duration) -> io::Result<()> {
        match &mut self.0 {
            VmBackend::Vz(v) => v.retire(graceful, forced),
            #[cfg(target_arch = "aarch64")]
            VmBackend::Hvf(h) => h.retire(graceful, forced),
        }
    }

    pub fn is_running(&self) -> bool {
        match &self.0 {
            VmBackend::Vz(v) => v.is_running(),
            #[cfg(target_arch = "aarch64")]
            VmBackend::Hvf(h) => h.is_running(),
        }
    }

    /// Asks the guest (through the balloon) to run in `bytes` of memory. The
    /// guest gives the rest back to macOS. Returns the previous target.
    pub fn set_memory_target(&self, bytes: u64) -> Option<u64> {
        match &self.0 {
            VmBackend::Vz(v) => v.set_memory_target(bytes),
            #[cfg(target_arch = "aarch64")]
            VmBackend::Hvf(h) => h.set_memory_target(bytes),
        }
    }

    /// Where the guest's memory is now, for diagnostics: only Kiri's own VM can tell.
    #[cfg(target_arch = "aarch64")]
    pub fn memory_view(&self) -> Option<io::Result<crate::hvf::memview::MemoryView>> {
        match &self.0 {
            VmBackend::Vz(_) => None,
            VmBackend::Hvf(h) => h.memory_view(),
        }
    }

    /// Accepts guest-initiated connections on `port`, passing each one to
    /// `handler` as a stream that releases its connection when dropped.
    pub fn listen(&self, port: u32, handler: Handler) -> io::Result<()> {
        match &self.0 {
            VmBackend::Vz(v) => v.listen(port, handler),
            #[cfg(target_arch = "aarch64")]
            VmBackend::Hvf(h) => {
                let handler = Arc::new(handler);
                h.listen(
                    port,
                    Arc::new(move |fd| {
                        // `Handler` contract requires non-blocking handoff
                        // (same as `PortDelegate::should_accept` under VZ),
                        // so invoke directly without spawning a redundant OS
                        // wrapper thread on the vCPU thread.
                        let stream = VsockStream { fd, vz: None, place: None };
                        handler(stream);
                    }),
                )
            }
        }
    }

    /// Opens a stream to a port the guest listens on.
    pub fn connect(&self, port: u32) -> io::Result<VsockStream> {
        self.connector().connect(port)
    }

    /// What opens streams to the guest's ports from any thread, while the
    /// `Vm` itself is kept elsewhere: a connect waits on the guest, so
    /// holding the `Vm` meanwhile would make connects take turns.
    pub fn connector(&self) -> Connector {
        match &self.0 {
            VmBackend::Vz(v) => v.connector(),
            #[cfg(target_arch = "aarch64")]
            VmBackend::Hvf(h) => Connector(ConnectorInner::Hvf(h.connector())),
        }
    }
}

impl VzVm {
    fn start(mut cfg: Config) -> io::Result<VzVm> {
        let console_master = cfg.console.take();
        let retry_deadline = Instant::now() + Duration::from_secs(5);
        let mut backoff = Duration::from_millis(25);
        loop {
            let console = match &console_master {
                Some(fd) => Some(fd.try_clone()?),
                None => None,
            };
            let attempt_cfg = Config {
                cpus: cfg.cpus,
                memory_mib: cfg.memory_mib,
                kernel: cfg.kernel.clone(),
                initrd: cfg.initrd.clone(),
                cmdline: cfg.cmdline.clone(),
                console,
                agent_port: cfg.agent_port,
                disk: cfg.disk.clone(),
                share: cfg.share.clone(),
                rosetta_tag: cfg.rosetta_tag.clone(),
                nat_mac: cfg.nat_mac.clone(),
                nat_userspace: cfg.nat_userspace,
                host_loopback: cfg.host_loopback,
                router_port: cfg.router_port,
                dns_resolver: cfg.dns_resolver.clone(),
                nested_virtualization: cfg.nested_virtualization,
                fast_cores: cfg.fast_cores,
            };
            match Self::start_once(attempt_cfg) {
                Ok(vm) => return Ok(vm),
                Err(e) if is_transient_storage_lock_error(&e) && Instant::now() < retry_deadline => {
                    let left = retry_deadline.saturating_duration_since(Instant::now());
                    std::thread::sleep(left.min(backoff));
                    backoff = (backoff * 2).min(Duration::from_millis(100));
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn start_once(cfg: Config) -> io::Result<VzVm> {
        let queue = DispatchQueue::new("dev.kiri.vm", DispatchQueueAttr::SERIAL);
        let (tx, events) = mpsc::channel();
        let (started_tx, started_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let stop_reason = Arc::new(std::sync::Mutex::new(None));
        // The userspace NAT runs before the VM, and stops with it.
        let (nat, nat_fd) = match (&cfg.nat_mac, cfg.nat_userspace) {
            (Some(mac), true) => {
                let (nat, fd) = crate::usernet::SocketNat::start_with_dns(
                    mac,
                    cfg.host_loopback,
                    cfg.router_port,
                    cfg.dns_resolver.clone(),
                )?;
                (Some(nat), Some(fd))
            }
            _ => (None, None),
        };

        let mut built: Option<io::Result<OnQueue<Inner>>> = None;
        let slot = OnQueue(&mut built);
        let q = queue.clone();
        let sr = stop_reason.clone();
        queue.exec_sync(move || {
            let slot = slot;
            *slot.0 = Some(build(cfg, nat_fd, &q, tx, sr).map(OnQueue));
            if let Some(Ok(inner)) = slot.0.as_ref() {
                let started_tx = started_tx.clone();
                let done = RcBlock::new(move |err: *mut NSError| {
                    // SAFETY: the framework passes either null or a valid NSError.
                    let res = unsafe { err.as_ref() }.map_or(Ok(()), |e| Err(describe(e)));
                    let _ = started_tx.try_send(res);
                });
                // SAFETY: called on the VM's queue, as the framework requires.
                unsafe { inner.0.vm.startWithCompletionHandler(&done) };
            }
        });
        let inner = built.expect("build ran synchronously")?;
        let connection = Arc::new(ConnectionOwner { queue: queue.clone(), vm: RwLock::new(Some(OnQueue(inner.0.vm.clone()))) });
        let vm = VzVm { queue, inner: Some(inner), events, closing: Arc::new(AtomicBool::new(false)), connection: Some(connection), stop_reason, guest_conns: ConnCount::new(MAX_GUEST_CONNS), _nat: nat };
        match started_rx.recv_timeout(Duration::from_secs(30)) {
            Ok(Ok(())) => Ok(vm),
            Ok(Err(e)) => Err(io::Error::other(format!("VM failed to start: {e}"))),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "VM did not start within 30 s")),
        }
    }

    fn next_event(&self, timeout: Duration) -> Option<Event> {
        self.events.recv_timeout(timeout).ok()
    }

    fn force_stop(&self) {
        let _ = self.force_stop_checked(Duration::from_secs(10));
    }

    fn force_stop_checked(&self, timeout: Duration) -> io::Result<()> {
        let Some(inner) = self.inner.as_ref() else { return Ok(()) };
        let inner = OnQueue(&inner.0);
        let (tx, rx) = mpsc::sync_channel::<Result<(), String>>(1);
        self.queue.exec_sync(move || {
            let inner = inner;
            // SAFETY: on the VM's queue.
            unsafe {
                if inner.0.vm.canStop() {
                    let done = RcBlock::new(move |err: *mut NSError| {
                        let result = err.as_ref().map_or(Ok(()), |e| Err(describe(e)));
                        let _ = tx.try_send(result);
                    });
                    inner.0.vm.stopWithCompletionHandler(&done);
                } else if matches!(inner.0.vm.state(), VZVirtualMachineState::Stopped | VZVirtualMachineState::Error) {
                    let _ = tx.try_send(Ok(()));
                } else {
                    let _ = tx.try_send(Err("the VM cannot be stopped in its current state".into()));
                }
            }
        });
        match rx.recv_timeout(timeout) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(io::Error::other(format!("VM did not stop: {e}"))),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "VM stop did not complete")),
        }
    }

    fn is_stopped(&self) -> bool {
        let Some(inner) = self.inner.as_ref() else { return true };
        let inner = OnQueue(&inner.0);
        let mut stopped = false;
        let out = OnQueue(&mut stopped);
        self.queue.exec_sync(move || {
            let (inner, out) = (inner, out);
            // SAFETY: on the VM's queue, as the framework requires.
            // Error is where a VM ends up when its process dies: it is not
            // running and never will again, so it has let go of its disk.
            *out.0 = matches!(unsafe { inner.0.vm.state() }, VZVirtualMachineState::Stopped | VZVirtualMachineState::Error);
        });
        stopped
    }

    /// Confirms shutdown and releases resources before a successor opens its disk.
    pub fn retire(&mut self, graceful: Duration, forced: Duration) -> io::Result<()> {
        let deadline = Instant::now() + graceful + forced;
        self.closing.store(true, Ordering::Release);
        super::stop::retire(|| Ok(self.is_stopped()), |timeout| self.force_stop_checked(timeout), graceful, forced)?;
        if let Some(connection) = &self.connection {
            connection.retire(deadline)?;
        }
        self.connection.take();
        if let Some(inner) = self.inner.take() {
            self.queue.exec_sync(move || drop(inner));
        }
        Ok(())
    }

    pub fn is_running(&self) -> bool {
        let Some(inner) = self.inner.as_ref() else { return false };
        let inner = OnQueue(&inner.0);
        let mut running = false;
        let out = OnQueue(&mut running);
        self.queue.exec_sync(move || {
            let (inner, out) = (inner, out);
            // SAFETY: on the VM's queue.
            *out.0 = unsafe { inner.0.vm.state() } == VZVirtualMachineState::Running;
        });
        running
    }
}

/// A host-initiated vsock stream into the guest. Under Virtualization.framework
/// the framework closes the socket when its connection object is released, so
/// the object lives as long as this and is released on the VM's queue on drop.
pub struct VsockStream {
    pub fd: OwnedFd,
    vz: Option<(OnQueue<Retained<VZVirtioSocketConnection>>, DispatchRetained<DispatchQueue>)>,
    /// Its place among the guest's connections, when the guest opened it.
    place: Option<GuestConn>,
}

/// Connections the guest may have open at once to all the ports of
/// `Vm::listen`, and to any one of them. Each holds descriptors of this
/// process, which serves the Docker API with the same limited number of them,
/// and anything in the guest that can open a vsock socket can make one. The
/// hvf backend's own limit for these ports is the same (`hvf/vsock.rs`); the
/// agent's control connection has a listener of its own and is not counted.
const MAX_GUEST_CONNS: usize = 2048 - 64;
/// So that no port's clients can use up what the others need. The busiest
/// port, outbound container TCP, never serves more than 896.
const MAX_GUEST_CONNS_PER_PORT: usize = 1024;

/// Counts open connections up to a limit.
#[derive(Clone, Debug)]
struct ConnCount {
    open: Arc<AtomicUsize>,
    max: usize,
}

/// One counted connection, given back when dropped.
struct ConnPlace(Arc<AtomicUsize>);

/// A guest connection's places: its port's, and the VM's.
type GuestConn = (ConnPlace, ConnPlace);

impl ConnCount {
    fn new(max: usize) -> ConnCount {
        ConnCount { open: Arc::new(AtomicUsize::new(0)), max }
    }

    fn take(&self) -> Option<ConnPlace> {
        self.open.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < self.max).then_some(n + 1)).ok()?;
        Some(ConnPlace(self.open.clone()))
    }

    /// A place at this port and one in `all`, or neither.
    fn take_with(&self, all: &ConnCount) -> Option<GuestConn> {
        Some((self.take()?, all.take()?))
    }
}

impl Drop for ConnPlace {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl std::fmt::Debug for VsockStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VsockStream").field("fd", &self.fd).finish()
    }
}

impl Drop for VsockStream {
    fn drop(&mut self) {
        // Given back once the framework's descriptor is closed too.
        let place = self.place.take();
        if let Some((conn, queue)) = self.vz.take() {
            queue.exec_async(move || {
                // SAFETY: on the VM's queue, as the framework requires; closes
                // the framework's own descriptor even when VZVirtioSocketDevice
                // still retains an accepted guest connection (#1077).
                unsafe { conn.0.close() };
                drop(conn);
                drop(place);
            });
        }
    }
}

/// What `Vm::listen` calls for each guest connection. It runs on the VM's
/// queue, so it should hand the stream to a thread and return.
pub type Handler = Box<dyn Fn(VsockStream) + Send + Sync>;

impl VzVm {
    fn set_memory_target(&self, bytes: u64) -> Option<u64> {
        let inner = OnQueue(&self.inner.as_ref()?.0);
        let mut previous = None;
        let out = OnQueue(&mut previous);
        self.queue.exec_sync(move || {
            let (inner, out) = (inner, out);
            // SAFETY: on the VM's queue, as the framework requires.
            unsafe {
                let Some(dev) = inner.0.vm.memoryBalloonDevices().firstObject() else { return };
                let Ok(dev) = Retained::downcast::<VZVirtioTraditionalMemoryBalloonDevice>(dev) else { return };
                *out.0 = Some(dev.targetVirtualMachineMemorySize());
                dev.setTargetVirtualMachineMemorySize(bytes);
            }
        });
        previous
    }

    fn listen(&self, port: u32, handler: Handler) -> io::Result<()> {
        if self.closing.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "the VM is retiring"));
        }
        let Some(inner) = self.inner.as_ref() else { return Err(io::Error::other("VM is gone")) };
        let inner = OnQueue(&inner.0);
        let handler = OnQueue(handler);
        let queue = self.queue.clone();
        let all_conns = self.guest_conns.clone();
        let mut result = Err(io::Error::other("vsock device missing"));
        let out = OnQueue(&mut result);
        self.queue.exec_sync(move || {
            let (inner, handler, out) = (inner, handler, out);
            // SAFETY: on the VM's queue, as the framework requires.
            unsafe {
                let device = inner.0.vm.socketDevices().firstObject();
                let Some(device) = device.and_then(|d| Retained::downcast::<VZVirtioSocketDevice>(d).ok()) else { return };
                let listener = VZVirtioSocketListener::new();
                let delegate = PortDelegate::new(handler.0, queue, all_conns);
                listener.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
                device.setSocketListener_forPort(&listener, port);
                inner.0.extra.borrow_mut().push((listener, delegate));
                *out.0 = Ok(());
            }
        });
        result
    }

    fn connector(&self) -> Connector {
        Connector(ConnectorInner::Vz {
            owner: self.connection.as_ref().map(Arc::downgrade).unwrap_or_default(),
            closing: self.closing.clone(),
        })
    }
}

enum ConnectorInner {
    Vz { owner: Weak<ConnectionOwner>, closing: Arc<AtomicBool> },
    #[cfg(target_arch = "aarch64")]
    Hvf(crate::hvf::HvfConnector),
}

/// Opens streams to a VM's guest ports (`Vm::connector`).
pub struct Connector(ConnectorInner);

impl std::fmt::Debug for Connector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Connector")
    }
}

impl Connector {
    /// Opens a stream to a port the guest listens on.
    pub fn connect(&self, port: u32) -> io::Result<VsockStream> {
        let (owner, closing) = match &self.0 {
            ConnectorInner::Vz { owner, closing } => (owner, closing),
            #[cfg(target_arch = "aarch64")]
            ConnectorInner::Hvf(h) => {
                let fd = h.connect(port)?;
                return Ok(VsockStream { fd, vz: None, place: None });
            }
        };
        if closing.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "the VM is retiring"));
        }
        let Some(owner) = owner.upgrade() else { return Err(io::Error::other("VM is gone")) };
        let vm = owner.vm.read().unwrap_or_else(|e| e.into_inner());
        if closing.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "the VM is retiring"));
        }
        let Some(vm) = vm.as_ref() else { return Err(io::Error::other("VM is gone")) };
        let vm = OnQueue(&vm.0);
        let (tx, rx) = mpsc::sync_channel::<Result<OnQueue<Retained<VZVirtioSocketConnection>>, String>>(1);
        owner.queue.exec_sync(move || {
            let vm = vm;
            // SAFETY: on the VM's queue, as the framework requires.
            unsafe {
                let device = vm.0.socketDevices().firstObject();
                let Some(device) = device.and_then(|d| Retained::downcast::<VZVirtioSocketDevice>(d).ok()) else {
                    let _ = tx.try_send(Err("VM has no vsock device".into()));
                    return;
                };
                let done = RcBlock::new(move |conn: *mut VZVirtioSocketConnection, err: *mut NSError| {
                    let result = match (conn.as_ref(), err.as_ref()) {
                        (Some(c), _) => Ok(OnQueue(c.retain())),
                        (None, Some(e)) => Err(describe(e)),
                        (None, None) => Err("vsock connect failed".into()),
                    };
                    let _ = tx.try_send(result);
                });
                device.connectToPort_completionHandler(port, &done);
            }
        });
        let conn = match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return Err(io::Error::new(io::ErrorKind::ConnectionRefused, e)),
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "vsock connect timed out")),
        };
        // SAFETY: the connection owns a valid descriptor while it is alive;
        // the duplicate is ours, close-on-exec, and independent of it.
        let fd = unsafe { libc::fcntl(conn.0.fileDescriptor(), libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(VsockStream { fd, vz: Some((conn, owner.queue.clone())), place: None })
    }
}

impl Drop for VzVm {
    fn drop(&mut self) {
        self.closing.store(true, Ordering::Release);
        if self.is_running() {
            self.force_stop();
        }
        // Release every framework object on the queue that owns it.
        if let Some(inner) = self.inner.take() {
            self.queue.exec_sync(move || drop(inner));
        }
    }
}

fn describe(e: &NSError) -> String {
    e.localizedDescription().to_string()
}

fn is_transient_storage_lock_error(err: &io::Error) -> bool {
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("storage device")
}

/// Packed VMM state from `vm.json`:
/// - bits `0..=1`: `vmm` (`0 = auto/unset`, `1 = vz`, `2 = hvf`)
/// - bit `2` (`0x04`): whether nested virtualization (`/dev/kvm`) is enabled
///   for capability-aware `"auto"` backend resolution.
///
/// Storing both fields in one `AtomicU8` guarantees readers never observe a
/// torn `(vmm, nested)` combination. `KIRI_VMM` in the environment always takes
/// precedence over `vm.json`.
static VMM_STATE: AtomicU8 = AtomicU8::new(0);

const VMM_CFG_MASK: u8 = 0x03;
const VMM_NESTED_BIT: u8 = 0x04;

fn encode_vmm_cfg(vmm: Option<&str>) -> u8 {
    match vmm.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("vz") => 1,
        Some("hvf") => 2,
        _ => 0,
    }
}

/// Atomically records both `"vmm"` and effective nested-virtualization state
/// from one configuration snapshot so readers never see a torn pair.
pub fn set_vmm_state(vmm: Option<&str>, nested: bool) {
    let bits = encode_vmm_cfg(vmm) | if nested { VMM_NESTED_BIT } else { 0 };
    VMM_STATE.store(bits, Ordering::Relaxed);
}

/// Records the `"vmm"` setting read from `vm.json` (`"auto"`, `"vz"`, or `"hvf"`).
pub fn set_vmm_config(vmm: Option<&str>) {
    let cfg = encode_vmm_cfg(vmm);
    let _ = VMM_STATE.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| Some((cur & !VMM_CFG_MASK) | cfg));
}

/// Records whether nested virtualization is enabled for capability-aware
/// `"auto"` VMM selection.
pub fn set_vmm_nested_config(nested: bool) {
    let _ = VMM_STATE.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
        Some(if nested { cur | VMM_NESTED_BIT } else { cur & !VMM_NESTED_BIT })
    });
}

#[cfg(any(target_arch = "aarch64", test))]
fn effective_vmm_pref_for(env: Option<&str>, cfg: u8) -> Option<&'static str> {
    if let Some(raw) = env {
        let t = raw.trim();
        if t.eq_ignore_ascii_case("hvf") {
            return Some("hvf");
        }
        if t.eq_ignore_ascii_case("vz") {
            return Some("vz");
        }
        if t.eq_ignore_ascii_case("auto") {
            return Some("auto");
        }
    }
    match cfg & VMM_CFG_MASK {
        1 => Some("vz"),
        2 => Some("hvf"),
        _ => None,
    }
}

#[cfg(any(target_arch = "aarch64", test))]
fn hvf_explicit_for(env: Option<&str>, cfg: u8) -> bool {
    effective_vmm_pref_for(env, cfg) == Some("hvf")
}

#[cfg(any(target_arch = "aarch64", test))]
fn hvf_selected_for(env: Option<&str>, cfg: u8, hvf_supported: bool, nested: bool) -> bool {
    crate::resolve_vmm_backend(effective_vmm_pref_for(env, cfg), hvf_supported, nested) == "hvf"
}

#[cfg(target_arch = "aarch64")]
fn hvf_explicit() -> bool {
    let env = std::env::var("KIRI_VMM").ok();
    hvf_explicit_for(env.as_deref(), VMM_STATE.load(Ordering::Relaxed) & VMM_CFG_MASK)
}

/// True when this Mac can run Kiri's native Hypervisor.framework backend
/// (Apple Silicon and macOS 15+ hardware GICv3).
pub fn hvf_supported() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        crate::hvf::is_supported()
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

/// True when Kiri's native Apple Silicon Hypervisor.framework backend is active.
pub fn hvf_active() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let env = std::env::var("KIRI_VMM").ok();
        let state = VMM_STATE.load(Ordering::Relaxed);
        hvf_selected_for(
            env.as_deref(),
            state & VMM_CFG_MASK,
            crate::hvf::is_supported(),
            (state & VMM_NESTED_BIT) != 0,
        )
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

fn vmm_backend_for(hvf: bool) -> &'static str {
    if hvf { "hvf" } else { "vz" }
}

/// Active macOS VMM backend name (`"hvf"` or `"vz"`), surfaced in `/info` and `kiri diag`.
pub fn vmm_backend() -> &'static str {
    vmm_backend_for(hvf_active())
}

#[cfg(any(target_arch = "aarch64", test))]
fn rosetta_allowed(hvf: bool, vz_installed: bool) -> bool {
    !hvf && vz_installed
}

/// Whether macOS has Rosetta for Linux installed
/// (`softwareupdate --install-rosetta` adds it).
#[cfg(target_arch = "aarch64")]
pub fn rosetta_installed() -> bool {
    if hvf_active() {
        return false;
    }
    // VZLinuxRosettaDirectoryShare arrived in macOS 13; on macOS 12 the
    // class does not exist, so check for it before touching it.
    if objc2::runtime::AnyClass::get(c"VZLinuxRosettaDirectoryShare").is_none() {
        return false;
    }
    // SAFETY: a class method with no arguments.
    let availability = unsafe { VZLinuxRosettaDirectoryShare::availability() };
    rosetta_allowed(false, availability == VZLinuxRosettaAvailability::Installed)
}

/// An Intel Mac has no Rosetta for Linux (the framework only has it on
/// Apple Silicon); its guest is x86-64, so amd64 images run natively.
#[cfg(not(target_arch = "aarch64"))]
pub fn rosetta_installed() -> bool {
    false
}

/// Whether Apple's Virtualization.framework supports nested virtualization
/// (`/dev/kvm` inside the Linux guest) on this Mac (Apple M3+ and macOS 15+)
/// for an explicit candidate `vmm` preference without mutating global state.
pub fn nested_virtualization_supported_for(vmm: Option<&str>) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let env = std::env::var("KIRI_VMM").ok();
        if hvf_explicit_for(env.as_deref(), encode_vmm_cfg(vmm)) && crate::hvf::is_supported() {
            return false;
        }
        use objc2::ClassType;
        // SAFETY: `respondsToSelector:` and `isNestedVirtualizationSupported`
        // are class methods with no side effects.
        unsafe {
            let cls = VZGenericPlatformConfiguration::class();
            let has_sel: bool = msg_send![cls, respondsToSelector: objc2::sel!(isNestedVirtualizationSupported)];
            has_sel && VZGenericPlatformConfiguration::isNestedVirtualizationSupported()
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = vmm;
        false
    }
}

/// Whether Apple's Virtualization.framework supports nested virtualization
/// (`/dev/kvm` inside the Linux guest) on this Mac (Apple M3+ and macOS 15+).
/// Uses a runtime selector check so macOS 12.3-14.x never crashes (#1437).
/// Returns false only when explicitly pinned to Hypervisor.framework (which has
/// no EL2); under `"auto"`, nested virtualization remains selectable and
/// automatically switches the backend to Virtualization.framework.
pub fn nested_virtualization_supported() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let cfg = match VMM_STATE.load(Ordering::Relaxed) & VMM_CFG_MASK {
            1 => Some("vz"),
            2 => Some("hvf"),
            _ => None,
        };
        nested_virtualization_supported_for(cfg)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

#[cfg(any(target_arch = "aarch64", test))]
fn nested_virtualization_reason_for(hvf_explicit_active: bool) -> &'static str {
    if hvf_explicit_active {
        #[cfg(target_arch = "aarch64")]
        {
            return crate::hvf::NO_NESTED_VIRTUALIZATION;
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            return "not available with the Hypervisor.framework backend";
        }
    }
    "requires Apple M3 or newer and macOS 15 or newer"
}

/// Human-readable explanation when nested virtualization cannot be enabled for
/// a candidate `vmm` preference without mutating global state.
pub fn nested_virtualization_unsupported_reason_for(vmm: Option<&str>) -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        let env = std::env::var("KIRI_VMM").ok();
        nested_virtualization_reason_for(
            hvf_explicit_for(env.as_deref(), encode_vmm_cfg(vmm)) && crate::hvf::is_supported(),
        )
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = vmm;
        "requires Apple Silicon (M3 or newer) and macOS 15 or newer"
    }
}

/// Human-readable explanation when nested virtualization cannot be enabled on
/// this Mac (#1437).
pub fn nested_virtualization_unsupported_reason() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        nested_virtualization_reason_for(hvf_explicit() && crate::hvf::is_supported())
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        "requires Apple Silicon (M3 or newer) and macOS 15 or newer"
    }
}

fn url(path: &std::path::Path) -> io::Result<Retained<NSURL>> {
    if !path.exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} not found", path.display())));
    }
    Ok(NSURL::fileURLWithPath(&NSString::from_str(&path.to_string_lossy())))
}

/// Runs on the VM's queue.
fn build(
    cfg: Config,
    nat_fd: Option<OwnedFd>,
    queue: &DispatchQueue,
    events: Sender<Event>,
    stop_reason: Arc<std::sync::Mutex<Option<String>>>,
) -> io::Result<Inner> {
    // SAFETY: plain configuration calls on objects created here, on the queue
    // that will own the VM.
    unsafe {
        let kernel = url(&cfg.kernel)?;
        let initrd = url(&cfg.initrd)?;
        let boot = VZLinuxBootLoader::initWithKernelURL(VZLinuxBootLoader::alloc(), &kernel);
        boot.setInitialRamdiskURL(Some(&initrd));
        boot.setCommandLine(&NSString::from_str(&cfg.cmdline));

        let conf = VZVirtualMachineConfiguration::new();
        conf.setBootLoader(Some(&boot));
        let platform = VZGenericPlatformConfiguration::new();
        if cfg.nested_virtualization {
            if !nested_virtualization_supported() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("nested virtualization is not supported on this Mac ({})", nested_virtualization_unsupported_reason()),
                ));
            }
            platform.setNestedVirtualizationEnabled(true);
        }
        conf.setPlatform(&platform);
        conf.setCPUCount(cfg.cpus);
        conf.setMemorySize(cfg.memory_mib * 1024 * 1024);

        let console = VZVirtioConsoleDeviceSerialPortConfiguration::new();
        let sink = cfg.console.map(|fd| NSFileHandle::initWithFileDescriptor_closeOnDealloc(
                NSFileHandle::alloc(),
                fd.into_raw_fd(),
                true,
            ));
        let attachment = VZFileHandleSerialPortAttachment::initWithFileHandleForReading_fileHandleForWriting(
            VZFileHandleSerialPortAttachment::alloc(),
            None,
            sink.as_deref(),
        );
        console.setAttachment(Some(&attachment));
        conf.setSerialPorts(&NSArray::from_retained_slice(&[Retained::into_super(console)]));

        conf.setSocketDevices(&NSArray::from_retained_slice(&[Retained::into_super(
            VZVirtioSocketDeviceConfiguration::new(),
        )]));
        conf.setEntropyDevices(&NSArray::from_retained_slice(&[Retained::into_super(
            VZVirtioEntropyDeviceConfiguration::new(),
        )]));
        // Lets the host take memory back from an idle guest.
        conf.setMemoryBalloonDevices(&NSArray::from_retained_slice(&[Retained::into_super(
            VZVirtioTraditionalMemoryBalloonDeviceConfiguration::new(),
        )]));

        if let Some(disk) = &cfg.disk {
            let disk_url = url(disk)?;
            // Cached with fsync: Apple's "full" sync is much slower, and the
            // disk only holds data the host can always send again.
            let attachment = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_cachingMode_synchronizationMode_error(
                VZDiskImageStorageDeviceAttachment::alloc(),
                &disk_url,
                false,
                VZDiskImageCachingMode::Cached,
                VZDiskImageSynchronizationMode::Fsync,
            )
            .map_err(|e| io::Error::other(format!("data disk: {}", describe(&e))))?;
            let block = VZVirtioBlockDeviceConfiguration::initWithAttachment(
                VZVirtioBlockDeviceConfiguration::alloc(),
                &attachment,
            );
            conf.setStorageDevices(&NSArray::from_retained_slice(&[Retained::into_super(block)]));
        }

        let mut shares = Vec::new();
        if let Some(s) = &cfg.share {
            // Named directories under one tag: the guest gets /Users,
            // /Volumes and /private, not the disk they sit on.
            let mut names: Vec<Retained<NSString>> = Vec::with_capacity(s.dirs.len());
            let mut dirs: Vec<Retained<VZSharedDirectory>> = Vec::with_capacity(s.dirs.len());
            for d in &s.dirs {
                let dir_url = url(&d.dir)?;
                names.push(NSString::from_str(&d.name));
                dirs.push(VZSharedDirectory::initWithURL_readOnly(VZSharedDirectory::alloc(), &dir_url, false));
            }
            let (keys, values): (Vec<&NSString>, Vec<&VZSharedDirectory>) = (names.iter().map(|n| &**n).collect(), dirs.iter().map(|d| &**d).collect());
            let directories = NSDictionary::from_slices(&keys, &values);
            let share = VZMultipleDirectoryShare::initWithDirectories(VZMultipleDirectoryShare::alloc(), &directories);
            let fs = VZVirtioFileSystemDeviceConfiguration::initWithTag(VZVirtioFileSystemDeviceConfiguration::alloc(), &NSString::from_str(&s.tag));
            fs.setShare(Some(&share));
            shares.push(Retained::into_super(fs));
        }
        // Rosetta for Linux exists only on Apple Silicon.
        #[cfg(target_arch = "aarch64")]
        if let Some(tag) = cfg.rosetta_tag.as_ref().filter(|_| rosetta_installed()) {
            match VZLinuxRosettaDirectoryShare::initWithError(VZLinuxRosettaDirectoryShare::alloc()) {
                Ok(rosetta) => {
                    let fs = VZVirtioFileSystemDeviceConfiguration::initWithTag(VZVirtioFileSystemDeviceConfiguration::alloc(), &NSString::from_str(tag));
                    fs.setShare(Some(&rosetta));
                    shares.push(Retained::into_super(fs));
                }
                Err(e) => eprintln!("kiri-vmm: Rosetta unavailable: {}", describe(&e)),
            }
        }
        if !shares.is_empty() {
            conf.setDirectorySharingDevices(&NSArray::from_retained_slice(&shares));
        }

        if let Some(mac) = &cfg.nat_mac {
            let net = VZVirtioNetworkDeviceConfiguration::new();
            match nat_fd {
                // Kiri's userspace NAT: one Ethernet frame per datagram.
                Some(fd) => {
                    let handle = NSFileHandle::initWithFileDescriptor_closeOnDealloc(NSFileHandle::alloc(), fd.into_raw_fd(), true);
                    let attachment = VZFileHandleNetworkDeviceAttachment::initWithFileHandle(VZFileHandleNetworkDeviceAttachment::alloc(), &handle);
                    net.setAttachment(Some(&attachment));
                }
                None => net.setAttachment(Some(&VZNATNetworkDeviceAttachment::new())),
            }
            let parsed = VZMACAddress::initWithString(VZMACAddress::alloc(), &NSString::from_str(mac))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("bad MAC address {mac}")))?;
            net.setMACAddress(&parsed);
            conf.setNetworkDevices(&NSArray::from_retained_slice(&[Retained::into_super(net)]));
        }

        conf.validateWithError().map_err(|e| io::Error::other(format!("invalid VM config: {}", describe(&e))))?;

        let vm = VZVirtualMachine::initWithConfiguration_queue(VZVirtualMachine::alloc(), &conf, queue);
        let vm_delegate = VmDelegate::new(events.clone(), stop_reason);
        vm.setDelegate(Some(ProtocolObject::from_ref(&*vm_delegate)));

        let listener = VZVirtioSocketListener::new();
        let listener_delegate = ListenerDelegate::new(events);
        listener.setDelegate(Some(ProtocolObject::from_ref(&*listener_delegate)));
        let socket = vm.socketDevices().firstObject().ok_or_else(|| io::Error::other("VM has no vsock device"))?;
        let socket: Retained<VZVirtioSocketDevice> = Retained::downcast(socket)
            .map_err(|_| io::Error::other("vsock device has an unexpected type"))?;
        socket.setSocketListener_forPort(&listener, cfg.agent_port);

        Ok(Inner { vm, _vm_delegate: vm_delegate, _listener: listener, _listener_delegate: listener_delegate, extra: RefCell::new(Vec::new()) })
    }
}

struct VmDelegateIvars {
    events: Sender<Event>,
    stop_reason: Arc<std::sync::Mutex<Option<String>>>,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and this type has no Drop.
    #[unsafe(super(NSObject))]
    #[name = "KiriVmDelegate"]
    #[ivars = VmDelegateIvars]
    struct VmDelegate;

    unsafe impl NSObjectProtocol for VmDelegate {}

    unsafe impl VZVirtualMachineDelegate for VmDelegate {
        #[unsafe(method(guestDidStopVirtualMachine:))]
        fn guest_did_stop(&self, _vm: &VZVirtualMachine) {
            *self.ivars().stop_reason.lock().unwrap_or_else(|e| e.into_inner()) = Some("guest powered off".to_owned());
            let _ = self.ivars().events.send(Event::Stopped(None));
        }

        #[unsafe(method(virtualMachine:didStopWithError:))]
        fn did_stop_with_error(&self, _vm: &VZVirtualMachine, error: &NSError) {
            let msg = describe(error);
            *self.ivars().stop_reason.lock().unwrap_or_else(|e| e.into_inner()) = Some(format!("VM stopped with error: {msg}"));
            let _ = self.ivars().events.send(Event::Stopped(Some(msg)));
        }
    }
);

impl VmDelegate {
    fn new(events: Sender<Event>, stop_reason: Arc<std::sync::Mutex<Option<String>>>) -> Retained<Self> {
        let this = Self::alloc().set_ivars(VmDelegateIvars { events, stop_reason });
        // SAFETY: NSObject's init on a freshly allocated object.
        unsafe { msg_send![super(this), init] }
    }
}

struct PortIvars {
    handler: Handler,
    queue: DispatchRetained<DispatchQueue>,
    /// The connections open to this port, and to all of the VM's.
    port_conns: ConnCount,
    all_conns: ConnCount,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and this type has no Drop.
    #[unsafe(super(NSObject))]
    #[name = "KiriVsockPortListener"]
    #[ivars = PortIvars]
    struct PortDelegate;

    unsafe impl NSObjectProtocol for PortDelegate {}

    unsafe impl VZVirtioSocketListenerDelegate for PortDelegate {
        #[unsafe(method(listener:shouldAcceptNewConnection:fromSocketDevice:))]
        fn should_accept(
            &self,
            _listener: &VZVirtioSocketListener,
            conn: &VZVirtioSocketConnection,
            _device: &VZVirtioSocketDevice,
        ) -> Bool {
            // Before a descriptor is made: one past the limit is refused, and
            // the framework closes it.
            let Some(place) = self.ivars().port_conns.take_with(&self.ivars().all_conns) else {
                return Bool::NO;
            };
            // SAFETY: the connection owns a valid descriptor while it is alive.
            let fd = unsafe { libc::fcntl(conn.fileDescriptor(), libc::F_DUPFD_CLOEXEC, 0) };
            if fd < 0 {
                return Bool::NO;
            }
            // SAFETY: `fd` is a fresh descriptor that nothing else owns.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            let stream = VsockStream { fd, vz: Some((OnQueue(conn.retain()), self.ivars().queue.clone())), place: Some(place) };
            (self.ivars().handler)(stream);
            Bool::YES
        }
    }
);

impl PortDelegate {
    fn new(handler: Handler, queue: DispatchRetained<DispatchQueue>, all_conns: ConnCount) -> Retained<Self> {
        let this = Self::alloc().set_ivars(PortIvars { handler, queue, port_conns: ConnCount::new(MAX_GUEST_CONNS_PER_PORT), all_conns });
        // SAFETY: NSObject's init on a freshly allocated object.
        unsafe { msg_send![super(this), init] }
    }
}

struct ListenerIvars {
    events: Sender<Event>,
    /// The framework closes a connection's socket when the connection object
    /// is released, so the accepted connection is kept until the VM goes away.
    /// There is only ever one: kiri-init dials once at boot.
    connections: RefCell<Vec<Retained<VZVirtioSocketConnection>>>,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and this type has no Drop.
    #[unsafe(super(NSObject))]
    #[name = "KiriVsockListener"]
    #[ivars = ListenerIvars]
    struct ListenerDelegate;

    unsafe impl NSObjectProtocol for ListenerDelegate {}

    unsafe impl VZVirtioSocketListenerDelegate for ListenerDelegate {
        #[unsafe(method(listener:shouldAcceptNewConnection:fromSocketDevice:))]
        fn should_accept(
            &self,
            _listener: &VZVirtioSocketListener,
            conn: &VZVirtioSocketConnection,
            _device: &VZVirtioSocketDevice,
        ) -> Bool {
            Bool::new(self.accept(conn))
        }
    }
);

impl ListenerDelegate {
    fn accept(&self, conn: &VZVirtioSocketConnection) -> bool {
        {
            let mut connections = self.ivars().connections.borrow_mut();
            // Once the control channel is up, anything else dialing this port
            // is a container that got hold of a vsock socket: refused, so the
            // framework closes it, rather than retained for the VM's lifetime.
            if !connections.is_empty() {
                return false;
            }
            // SAFETY: the connection owns a valid descriptor while it is alive;
            // the duplicate gives the caller its own close-on-exec reference.
            let fd = unsafe { libc::fcntl(conn.fileDescriptor(), libc::F_DUPFD_CLOEXEC, 0) };
            if fd < 0 {
                return false;
            }
            // SAFETY: `fd` is a fresh descriptor that nothing else owns.
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            connections.push(conn.retain());
            self.ivars().events.send(Event::GuestConnected(owned)).is_ok()
        }
    }

    fn new(events: Sender<Event>) -> Retained<Self> {
        let this = Self::alloc().set_ivars(ListenerIvars { events, connections: RefCell::new(Vec::new()) });
        // SAFETY: NSObject's init on a freshly allocated object.
        unsafe { msg_send![super(this), init] }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Virtualization.framework hands over every connection the guest makes,
    /// so guest root could use up this process's descriptors with silent ones.
    #[test]
    fn guest_connections_are_capped_per_port_and_in_all() {
        let all = ConnCount::new(5);
        let (a, b) = (ConnCount::new(3), ConnCount::new(3));
        let open = |c: &ConnCount| c.open.load(Ordering::Acquire);
        let on_a: Vec<_> = (0..3).map(|_| a.take_with(&all).unwrap()).collect();
        assert!(a.take_with(&all).is_none(), "one port's limit");
        assert_eq!((open(&a), open(&all)), (3, 3), "a refused connection takes no place");
        let on_b: Vec<_> = (0..2).map(|_| b.take_with(&all).unwrap()).collect();
        assert!(b.take_with(&all).is_none(), "the VM's limit, with room left at the port");
        assert_eq!((open(&b), open(&all)), (2, 5), "and none at the port either");

        // A stream holds its place until it is dropped.
        drop(on_a);
        let fd = OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
        let stream = VsockStream { fd, vz: None, place: a.take_with(&all) };
        assert_eq!((open(&a), open(&all)), (1, 3));
        drop(stream);
        drop(on_b);
        assert_eq!((open(&a), open(&b), open(&all)), (0, 0, 0));

        // Room for what the daemon serves on its busiest port, and no port
        // alone can fill the VM's.
        const { assert!(MAX_GUEST_CONNS_PER_PORT > 896 && MAX_GUEST_CONNS_PER_PORT < MAX_GUEST_CONNS) }
    }

    #[test]
    fn classifies_transient_storage_attachment_errors() {
        let storage_err = io::Error::other(
            "VM failed to start: Invalid virtual machine configuration. The storage device attachment is invalid.",
        );
        assert!(is_transient_storage_lock_error(&storage_err));

        let other_err = io::Error::other("VM failed to start: Invalid kernel image");
        assert!(!is_transient_storage_lock_error(&other_err));
    }

    #[test]
    fn hvf_backend_helpers_report_consistent_capabilities() {
        assert_eq!(vmm_backend_for(true), "hvf");
        assert_eq!(vmm_backend_for(false), "vz");
        // Under HVF, Apple's VZ Rosetta directory share is unavailable so
        // rosetta_installed() must report false (preserving BuildKit qemu-x86_64).
        assert!(!rosetta_allowed(true, true));
        assert!(!rosetta_allowed(true, false));
        assert!(rosetta_allowed(false, true));
        assert!(!rosetta_allowed(false, false));
    }

    #[test]
    fn hvf_preference_honors_env_over_config() {
        // Default / auto selects HVF when supported and nested virt is off,
        // and automatically selects VZ when nested virt is on or HVF unsupported.
        assert!(hvf_selected_for(None, 0, true, false));
        assert!(!hvf_selected_for(None, 0, true, true));
        assert!(!hvf_selected_for(None, 0, false, false));
        // Explicit vm.json vz / hvf.
        assert!(!hvf_selected_for(None, 1, true, false));
        assert!(hvf_selected_for(None, 2, true, false));
        assert!(hvf_selected_for(None, 2, true, true));
        assert!(!hvf_selected_for(None, 2, false, false));
        // Explicit KIRI_VMM env overrides vm.json in all directions.
        assert!(hvf_selected_for(Some("hvf"), 0, true, true));
        assert!(hvf_selected_for(Some("HVF"), 1, true, false));
        assert!(!hvf_selected_for(Some("vz"), 2, true, false));
        assert!(hvf_selected_for(Some("auto"), 1, true, false));
        assert!(!hvf_selected_for(Some("auto"), 2, true, true));
        // Unrecognized env falls back to vm.json config.
        assert!(hvf_selected_for(Some("bogus"), 2, true, false));
        assert!(!hvf_selected_for(Some("bogus"), 1, true, false));
        assert!(hvf_selected_for(Some("bogus"), 0, true, false));
        assert!(!hvf_selected_for(Some("bogus"), 0, true, true));
        // Explicit HVF pinning vs auto (auto keeps nested virt selectable).
        assert!(!hvf_explicit_for(None, 0));
        assert!(!hvf_explicit_for(Some("auto"), 2));
        assert!(!hvf_explicit_for(Some("vz"), 2));
        assert!(hvf_explicit_for(None, 2));
        assert!(hvf_explicit_for(Some("hvf"), 0));
        // Nested virtualization reason follows explicit HVF state.
        assert!(nested_virtualization_reason_for(true).contains("Hypervisor.framework"));
        assert!(nested_virtualization_reason_for(false).contains("Apple M3"));
    }
}
