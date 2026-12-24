//! Kiri's native ARM64 `Hypervisor.framework` VMM backend.
//!
//! Phase 1 provides hardware GICv3 (macOS 15+ via `dlsym`), guest RAM with
//! live `UnmapFree` (`hv_vm_unmap` + per-page `madvise(MADV_FREE)` +
//! `hv_vm_map`) host reclaim, pure-Rust FDT generation, PSCI 1.0 SMP boot,
//! `virtio-console`, `virtio-rng`, `virtio-blk` (with APFS `F_PUNCHHOLE`),
//! `virtio-vsock`, and `virtio-balloon` (`VIRTIO_BALLOON_F_REPORTING`).

#![allow(missing_debug_implementations)]

pub mod blk;
pub mod fdt;
pub mod ffi;
pub mod fs;
pub mod mem;
pub mod net;
pub mod rng;
pub mod vcpu;
pub mod virtio;
pub mod vsock;

use std::collections::VecDeque;
use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use blk::VirtioBlk;
use fdt::{FdtConfig, VirtioSlot, build_fdt};
use ffi::{
    HV_GIC_INT_EL1_PHYSICAL_TIMER, HV_GIC_INT_EL1_VIRTUAL_TIMER, gic_api, hv_err, hv_vm_create, hv_vm_destroy,
    hv_vm_get_max_vcpu_count, os_release,
};
use fs::VirtioFs;
use mem::{AllocKind, DEFAULT_RECLAIM_MODE, GuestMemory, RAM_BASE, ReclaimMode};
use net::{NetHost, VirtioLink, VirtioNet, parse_mac, spawn_net_worker};
use rng::VirtioRng;
use vcpu::{CpuStart, CpuWakeSlot, MmioRange, MmioTarget, StartRendezvous, StopCallback, VmShared, run_vcpu};
use virtio::{AsyncVirtioMmio, VirtioBalloon, VirtioConsole, VirtioMmio};
use vsock::{ListenerCallback, VirtioVsock, VsockHost, spawn_vsock_worker};

use crate::qos::with_fast_cores;

const VIRTIO_MMIO_BASE: u64 = 0x0a00_0000;
const VIRTIO_MMIO_STRIDE: u64 = 0x200;
const SPI_CONSOLE_OFFSET: u32 = 16;
const SPI_RNG_OFFSET: u32 = 17;
const SPI_BLK_OFFSET: u32 = 18;
const SPI_VSOCK_OFFSET: u32 = 19;
const SPI_BALLOON_OFFSET: u32 = 20;
const SPI_NET_OFFSET: u32 = 21;
const SPI_FS_OFFSET: u32 = 22;

/// Serializes `hv_vm_create` / `hv_vm_destroy` within a single process
/// (macOS allows at most one Hypervisor.framework VM per process at a time).
static HV_VM_LOCK: Mutex<()> = Mutex::new(());

fn align_up(v: u64, align: u64) -> u64 {
    if align <= 1 {
        return v;
    }
    (v + align - 1) & !(align - 1)
}

/// True when this Mac can run the native `Hypervisor.framework` backend
/// (Apple Silicon + macOS 15+ hardware GICv3).
pub fn is_supported() -> bool {
    gic_api().is_some()
}

/// Returns `true` when the user opted into the native HVF backend (`KIRI_VMM=hvf`).
pub fn enabled_by_env() -> bool {
    std::env::var("KIRI_VMM").ok().is_some_and(|v| v.eq_ignore_ascii_case("hvf"))
}

/// Why containers get no `/dev/kvm` with this backend, whatever the Mac.
pub const NO_NESTED_VIRTUALIZATION: &str = "not available with the Hypervisor.framework backend";

/// What the daemon logs for a stop. `None` for one Kiri asked for itself, as
/// Virtualization.framework reports none then either.
fn why_stopped(err: Option<&str>, closing: bool) -> Option<String> {
    match err {
        Some(e) => Some(format!("VM stopped with error: {e}")),
        None if closing => None,
        None => Some("guest powered off".to_owned()),
    }
}

/// Runs once, when the VM stops, whoever stopped it.
fn on_stop(
    reason: Arc<Mutex<Option<String>>>,
    closing: Arc<AtomicBool>,
    vsock: Arc<VsockHost>,
    events: Sender<crate::Event>,
) -> StopCallback {
    Box::new(move |err| {
        // Before the close and the event, so whoever they wake finds the reason.
        *reason.lock().unwrap_or_else(|e| e.into_inner()) =
            why_stopped(err.as_deref(), closing.load(Ordering::Acquire));
        // The daemon takes the VM for lost when the agent's connection closes,
        // which Virtualization.framework does by itself.
        vsock.set_guest_stopped();
        let _ = events.send(crate::Event::Stopped(err));
    })
}

struct GicLayout {
    gic: &'static ffi::GicApi,
    gicd_base: u64,
    gicd_size: u64,
    gicr_base: u64,
    gicr_size: u64,
    virtio_base: u64,
    spi_base: u32,
    spi_count: u32,
    vtimer_ppi: u32,
    ptimer_ppi: u32,
}

fn setup_hardware_gic() -> io::Result<GicLayout> {
    let gic = gic_api().ok_or_else(|| io::Error::other("macOS 15+ hv_gic_* API is not available on this macOS version"))?;
    let mut gicd_size = 0usize;
    let mut gicd_align = 0usize;
    let mut gicr_size = 0usize;
    let mut gicr_align = 0usize;
    let mut spi_base = 0u32;
    let mut spi_count = 0u32;
    let mut vtimer_ppi = 27u32;
    let mut ptimer_ppi = 30u32;
    unsafe {
        hv_err("hv_gic_get_distributor_size", (gic.get_distributor_size)(&mut gicd_size))?;
        hv_err("hv_gic_get_distributor_base_alignment", (gic.get_distributor_base_alignment)(&mut gicd_align))?;
        hv_err("hv_gic_get_redistributor_region_size", (gic.get_redistributor_region_size)(&mut gicr_size))?;
        hv_err("hv_gic_get_redistributor_base_alignment", (gic.get_redistributor_base_alignment)(&mut gicr_align))?;
        hv_err("hv_gic_get_spi_interrupt_range", (gic.get_spi_interrupt_range)(&mut spi_base, &mut spi_count))?;
        let _ = (gic.get_intid)(HV_GIC_INT_EL1_VIRTUAL_TIMER, &mut vtimer_ppi);
        let _ = (gic.get_intid)(HV_GIC_INT_EL1_PHYSICAL_TIMER, &mut ptimer_ppi);
    }

    let gicd_base = align_up(0x0800_0000, gicd_align as u64);
    let gicr_base = align_up(gicd_base + gicd_size as u64, gicr_align.max(0x10000) as u64);
    let virtio_base = align_up((gicr_base + gicr_size as u64).max(VIRTIO_MMIO_BASE), 0x1_0000);

    let gic_cfg = unsafe { (gic.config_create)() };
    if gic_cfg.is_null() {
        return Err(io::Error::other("hv_gic_config_create returned null"));
    }
    let gic_res = unsafe {
        hv_err("hv_gic_config_set_distributor_base", (gic.config_set_distributor_base)(gic_cfg, gicd_base))
            .and_then(|()| {
                hv_err(
                    "hv_gic_config_set_redistributor_base",
                    (gic.config_set_redistributor_base)(gic_cfg, gicr_base),
                )
            })
            .and_then(|()| hv_err("hv_gic_create", (gic.create)(gic_cfg)))
    };
    unsafe { os_release(gic_cfg) };
    gic_res?;

    Ok(GicLayout {
        gic,
        gicd_base,
        gicd_size: gicd_size as u64,
        gicr_base,
        gicr_size: gicr_size as u64,
        virtio_base,
        spi_base,
        spi_count,
        vtimer_ppi,
        ptimer_ppi,
    })
}

fn load_kernel_and_initrd(mem: &GuestMemory, kernel_path: &PathBuf, initrd_path: &PathBuf) -> io::Result<(u64, u64, u64)> {
    let kernel_bytes = std::fs::read(kernel_path)?;
    if kernel_bytes.len() < 64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "kernel Image too small"));
    }
    let text_offset = u64::from_le_bytes(kernel_bytes[8..16].try_into().unwrap());
    let image_size = u64::from_le_bytes(kernel_bytes[16..24].try_into().unwrap()).max(kernel_bytes.len() as u64);
    let kernel_gpa = RAM_BASE + if text_offset == 0 { 0x8_0000 } else { text_offset };
    mem.write_bytes(kernel_gpa, &kernel_bytes)?;

    let initrd_bytes = std::fs::read(initrd_path)?;
    let initrd_start = align_up(kernel_gpa + image_size + (2 << 20), 2 << 20);
    let initrd_end = initrd_start + initrd_bytes.len() as u64;
    mem.write_bytes(initrd_start, &initrd_bytes)?;
    Ok((kernel_gpa, initrd_start, initrd_end))
}

/// Full Phase 1 VM implementing the `kiri_vmm::Vm` contract on `Hypervisor.framework`.
pub struct HvfVm {
    events: Receiver<crate::Event>,
    mem: Option<Arc<GuestMemory>>,
    shared: Option<Arc<VmShared>>,
    vsock_host: Arc<VsockHost>,
    vsock_thread: Option<JoinHandle<()>>,
    net_host: Option<Arc<NetHost>>,
    net_thread: Option<JoinHandle<()>>,
    vcpu_threads: Vec<JoinHandle<io::Result<()>>>,
    ram_bytes: u64,
    memory_target: AtomicU64,
    closing: Arc<AtomicBool>,
    stop_reason: Arc<Mutex<Option<String>>>,
    destroyed: bool,
}

#[derive(Clone)]
pub struct HvfConnector {
    vsock_host: Arc<VsockHost>,
    closing: Arc<AtomicBool>,
}

impl HvfConnector {
    pub fn connect(&self, port: u32) -> io::Result<OwnedFd> {
        if self.closing.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "the VM is retiring"));
        }
        self.vsock_host.connect(port, Duration::from_secs(10))
    }
}

impl HvfVm {
    pub fn start(cfg: crate::Config) -> io::Result<Self> {
        let _lock = HV_VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !is_supported() {
            return Err(io::Error::other("Hypervisor.framework hardware GICv3 requires Apple Silicon and macOS 15+"));
        }
        if cfg.nested_virtualization {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("nested virtualization is {NO_NESTED_VIRTUALIZATION}")));
        }
        if cfg.rosetta_tag.is_some() {
            eprintln!("[kiri-vmm/hvf] note: Apple Rosetta directory share is unavailable under HVF; amd64 containers need binfmt/QEMU or default Virtualization.framework");
        }

        let mut max_cpus = 0u32;
        hv_err("hv_vm_get_max_vcpu_count", unsafe { hv_vm_get_max_vcpu_count(&mut max_cpus) })?;
        let cpus = cfg.cpus.clamp(1, max_cpus.max(1) as usize);

        hv_err("hv_vm_create", unsafe { hv_vm_create(std::ptr::null_mut()) })?;

        let (events_tx, events_rx) = mpsc::channel();
        let closing = Arc::new(AtomicBool::new(false));
        let stop_reason = Arc::new(Mutex::new(None));

        let res = (|| -> io::Result<Self> {
            let layout = setup_hardware_gic()?;
            let ram_bytes = cfg.memory_mib << 20;
            let mem = Arc::new(GuestMemory::new(ram_bytes as usize, AllocKind::Mmap, DEFAULT_RECLAIM_MODE)?);
            let (kernel_gpa, initrd_start, initrd_end) = load_kernel_and_initrd(&mem, &cfg.kernel, &cfg.initrd)?;

            let spi_start = layout.spi_base.max(32);
            let console_intid = spi_start + SPI_CONSOLE_OFFSET;
            let rng_intid = spi_start + SPI_RNG_OFFSET;
            let blk_intid = spi_start + SPI_BLK_OFFSET;
            let vsock_intid = spi_start + SPI_VSOCK_OFFSET;
            let balloon_intid = spi_start + SPI_BALLOON_OFFSET;
            let net_intid = spi_start + SPI_NET_OFFSET;
            let fs_intid = spi_start + SPI_FS_OFFSET;
            if fs_intid >= layout.spi_base + layout.spi_count {
                return Err(io::Error::other("not enough GIC SPIs for virtio devices"));
            }

            let mut slots = vec![
                VirtioSlot { base: layout.virtio_base, size: VIRTIO_MMIO_STRIDE, spi: console_intid - 32 },
                VirtioSlot {
                    base: layout.virtio_base + VIRTIO_MMIO_STRIDE,
                    size: VIRTIO_MMIO_STRIDE,
                    spi: rng_intid - 32,
                },
                VirtioSlot {
                    base: layout.virtio_base + VIRTIO_MMIO_STRIDE * 3,
                    size: VIRTIO_MMIO_STRIDE,
                    spi: vsock_intid - 32,
                },
                VirtioSlot {
                    base: layout.virtio_base + VIRTIO_MMIO_STRIDE * 4,
                    size: VIRTIO_MMIO_STRIDE,
                    spi: balloon_intid - 32,
                },
            ];

            let mut mmio_ranges = vec![
                MmioRange { base: layout.virtio_base, size: VIRTIO_MMIO_STRIDE, target: MmioTarget::Console },
                MmioRange {
                    base: layout.virtio_base + VIRTIO_MMIO_STRIDE,
                    size: VIRTIO_MMIO_STRIDE,
                    target: MmioTarget::Rng,
                },
                MmioRange {
                    base: layout.virtio_base + VIRTIO_MMIO_STRIDE * 3,
                    size: VIRTIO_MMIO_STRIDE,
                    target: MmioTarget::Vsock,
                },
                MmioRange {
                    base: layout.virtio_base + VIRTIO_MMIO_STRIDE * 4,
                    size: VIRTIO_MMIO_STRIDE,
                    target: MmioTarget::Balloon,
                },
            ];

            let blk = match &cfg.disk {
                Some(path) => {
                    let dev = VirtioBlk::open(path)?;
                    let blk_base = layout.virtio_base + VIRTIO_MMIO_STRIDE * 2;
                    slots.push(VirtioSlot { base: blk_base, size: VIRTIO_MMIO_STRIDE, spi: blk_intid - 32 });
                    mmio_ranges.push(MmioRange { base: blk_base, size: VIRTIO_MMIO_STRIDE, target: MmioTarget::Blk });
                    Some(AsyncVirtioMmio::spawn(
                        "kiri-blk-io",
                        blk_base,
                        VIRTIO_MMIO_STRIDE,
                        blk_intid,
                        layout.gic,
                        Arc::clone(&mem),
                        dev,
                        cfg.fast_cores,
                    )?)
                }
                None => None,
            };

            // Spawn `fs` before `net_thread` so `AsyncVirtioMmio::Drop` cleans
            // up both `blk` and `fs` automatically on any later error without
            // leaking `net_thread` or its `Arc<GuestMemory>` across `hv_vm_destroy()`.
            let fs = match cfg.share {
                Some(share) => {
                    let fs_base = layout.virtio_base + VIRTIO_MMIO_STRIDE * 6;
                    slots.push(VirtioSlot { base: fs_base, size: VIRTIO_MMIO_STRIDE, spi: fs_intid - 32 });
                    mmio_ranges.push(MmioRange { base: fs_base, size: VIRTIO_MMIO_STRIDE, target: MmioTarget::Fs });
                    Some(AsyncVirtioMmio::spawn(
                        "kiri-fs-io",
                        fs_base,
                        VIRTIO_MMIO_STRIDE,
                        fs_intid,
                        layout.gic,
                        Arc::clone(&mem),
                        VirtioFs::new(share),
                        cfg.fast_cores,
                    )?)
                }
                None => None,
            };

            let (net_host, net_mmio, mut net_thread) = match &cfg.nat_mac {
                Some(mac_str) => {
                    let mac = parse_mac(mac_str)?;
                    let net_base = layout.virtio_base + VIRTIO_MMIO_STRIDE * 5;
                    slots.push(VirtioSlot { base: net_base, size: VIRTIO_MMIO_STRIDE, spi: net_intid - 32 });
                    mmio_ranges.push(MmioRange { base: net_base, size: VIRTIO_MMIO_STRIDE, target: MmioTarget::Net });
                    let (nh, nwake_r) = NetHost::new(mac, cfg.host_loopback, cfg.router_port)?;
                    let nm = Arc::new(Mutex::new(VirtioMmio::new(
                        net_base,
                        VIRTIO_MMIO_STRIDE,
                        net_intid,
                        layout.gic,
                        Arc::clone(&mem),
                        VirtioNet::new(mac, Arc::clone(&nh)),
                    )));
                    let nt = spawn_net_worker(Arc::clone(&nh), nwake_r, VirtioLink(Arc::clone(&nm)), cfg.fast_cores)?;
                    (Some(nh), Some(nm), Some(nt))
                }
                None => (None, None, None),
            };

            let dtb = build_fdt(&FdtConfig {
                cpus,
                ram_base: RAM_BASE,
                ram_size: mem.size() as u64,
                gicd_base: layout.gicd_base,
                gicd_size: layout.gicd_size,
                gicr_base: layout.gicr_base,
                gicr_size: layout.gicr_size,
                vtimer_ppi: layout.vtimer_ppi,
                ptimer_ppi: layout.ptimer_ppi,
                cmdline: &cfg.cmdline,
                initrd: Some((initrd_start, initrd_end)),
                virtio_slots: &slots,
            });
            let fdt_gpa = align_up(initrd_end + (2 << 20), 2 << 20);
            if let Err(e) = mem.write_bytes(fdt_gpa, &dtb) {
                if let Some(nh) = &net_host {
                    nh.shutdown();
                }
                if let Some(h) = net_thread.take() {
                    let _ = h.join();
                }
                return Err(e);
            }

            let rx_queue = Arc::new(Mutex::new(VecDeque::new()));
            let console = VirtioMmio::new(
                layout.virtio_base,
                VIRTIO_MMIO_STRIDE,
                console_intid,
                layout.gic,
                Arc::clone(&mem),
                VirtioConsole::with_sink(rx_queue, cfg.console),
            );
            let rng = VirtioMmio::new(
                layout.virtio_base + VIRTIO_MMIO_STRIDE,
                VIRTIO_MMIO_STRIDE,
                rng_intid,
                layout.gic,
                Arc::clone(&mem),
                VirtioRng::new(),
            );
            let (vsock_host, wake_r) = match VsockHost::new() {
                Ok(pair) => pair,
                Err(e) => {
                    if let Some(nh) = &net_host {
                        nh.shutdown();
                    }
                    if let Some(h) = net_thread.take() {
                        let _ = h.join();
                    }
                    return Err(e);
                }
            };
            let agent_connected = Arc::new(AtomicBool::new(false));
            let agent_tx = events_tx.clone();
            vsock_host.listen(
                cfg.agent_port,
                Arc::new(move |fd: OwnedFd| {
                    // Single control channel per VM, matching apple.rs ListenerDelegate.
                    if !agent_connected.swap(true, Ordering::AcqRel) {
                        let _ = agent_tx.send(crate::Event::GuestConnected(fd));
                    }
                }),
            );
            let vsock_mmio = Arc::new(Mutex::new(VirtioMmio::new(
                layout.virtio_base + VIRTIO_MMIO_STRIDE * 3,
                VIRTIO_MMIO_STRIDE,
                vsock_intid,
                layout.gic,
                Arc::clone(&mem),
                VirtioVsock::new(Arc::clone(&vsock_host)),
            )));
            let vsock_dev = Arc::clone(&vsock_mmio);
            let serve = move |queue| vsock_dev.lock().unwrap_or_else(|e| e.into_inner()).serve_queue(queue);
            let mut vsock_thread = match spawn_vsock_worker(Arc::clone(&vsock_host), wake_r, serve, cfg.fast_cores) {
                Ok(h) => Some(h),
                Err(e) => {
                    if let Some(nh) = &net_host {
                        nh.shutdown();
                    }
                    if let Some(h) = net_thread.take() {
                        let _ = h.join();
                    }
                    return Err(e);
                }
            };

            let balloon = VirtioMmio::new(
                layout.virtio_base + VIRTIO_MMIO_STRIDE * 4,
                VIRTIO_MMIO_STRIDE,
                balloon_intid,
                layout.gic,
                Arc::clone(&mem),
                VirtioBalloon::new(),
            );

            let mut wake_slots = Vec::with_capacity(cpus);
            wake_slots.push(CpuWakeSlot::new(Some(CpuStart { pc: kernel_gpa, x0: fdt_gpa })));
            for _ in 1..cpus {
                wake_slots.push(CpuWakeSlot::new(None));
            }

            let shared = Arc::new(VmShared {
                stop: AtomicBool::new(false),
                mem: Arc::clone(&mem),
                vcpus_ready: StartRendezvous::new(cpus),
                vcpu_ids: Mutex::new(Vec::with_capacity(cpus)),
                wake_slots,
                mmio_ranges,
                console: Mutex::new(console),
                balloon: Mutex::new(balloon),
                rng: Some(Mutex::new(rng)),
                blk,
                vsock: Some(vsock_mmio),
                net: net_mmio,
                fs,
                on_stop: Mutex::new(Some(on_stop(
                    Arc::clone(&stop_reason),
                    Arc::clone(&closing),
                    Arc::clone(&vsock_host),
                    events_tx,
                ))),
            });

            let mut vcpu_threads = Vec::with_capacity(cpus);
            for cpu_idx in 0..cpus {
                let s = Arc::clone(&shared);
                match thread::Builder::new()
                    .name(format!("kiri-vcpu-{cpu_idx}"))
                    .spawn(with_fast_cores(cfg.fast_cores, move || run_vcpu(cpu_idx, s)))
                {
                    Ok(h) => vcpu_threads.push(h),
                    Err(e) => {
                        vsock_host.shutdown();
                        if let Some(nh) = &net_host {
                            nh.shutdown();
                        }
                        shared.request_stop_with(Some(format!("failed to spawn vCPU {cpu_idx}: {e}")));
                        for h in vcpu_threads.drain(..) {
                            let _ = h.join();
                        }
                        if let Some(h) = vsock_thread.take() {
                            let _ = h.join();
                        }
                        if let Some(h) = net_thread.take() {
                            let _ = h.join();
                        }
                        return Err(e);
                    }
                }
            }

            Ok(Self {
                events: events_rx,
                mem: Some(mem),
                shared: Some(shared),
                vsock_host,
                vsock_thread,
                net_host,
                net_thread,
                vcpu_threads,
                ram_bytes,
                memory_target: AtomicU64::new(ram_bytes),
                closing,
                stop_reason,
                destroyed: false,
            })
        })();

        if res.is_err() {
            unsafe {
                let _ = hv_vm_destroy();
            }
        }
        res
    }

    pub fn next_event(&self, timeout: Duration) -> Option<crate::Event> {
        self.events.recv_timeout(timeout).ok()
    }

    /// Where the reason for a stop goes (see `Vm::stop_reason_handle`).
    pub(crate) fn stop_reason(&self) -> Arc<Mutex<Option<String>>> {
        Arc::clone(&self.stop_reason)
    }

    pub fn is_running(&self) -> bool {
        self.shared.as_ref().is_some_and(|s| !s.stop.load(Ordering::Acquire))
    }

    pub fn force_stop(&self) {
        self.closing.store(true, Ordering::Release);
        self.vsock_host.shutdown();
        if let Some(nh) = &self.net_host {
            nh.shutdown();
        }
        if let Some(s) = &self.shared {
            s.request_stop();
        }
    }

    pub fn retire(&mut self, graceful: Duration, forced: Duration) -> io::Result<()> {
        self.closing.store(true, Ordering::Release);
        let grace_deadline = Instant::now() + graceful;
        while self.is_running() && Instant::now() < grace_deadline {
            thread::sleep(Duration::from_millis(10));
        }
        if self.is_running() {
            self.force_stop();
            let force_deadline = Instant::now() + forced;
            while self.is_running() && Instant::now() < force_deadline {
                thread::sleep(Duration::from_millis(10));
            }
        }
        self.teardown();
        Ok(())
    }

    pub fn set_memory_target(&self, bytes: u64) -> Option<u64> {
        let clamped = bytes.min(self.ram_bytes);
        let prev = self.memory_target.swap(clamped, Ordering::AcqRel);
        if let Some(s) = &self.shared {
            let balloon_bytes = self.ram_bytes.saturating_sub(clamped);
            let want_pages = (balloon_bytes >> 12).min(u32::MAX as u64) as u32;
            let mut b = s.balloon.lock().unwrap_or_else(|e| e.into_inner());
            let changed = b.dev.num_pages != want_pages;
            b.dev.num_pages = want_pages;
            if changed && b.is_driver_ok() {
                b.signal_config_change();
            }
        }
        Some(prev)
    }

    pub fn listen(&self, port: u32, cb: ListenerCallback) -> io::Result<()> {
        if self.closing.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "the VM is retiring"));
        }
        self.vsock_host.listen(port, cb);
        Ok(())
    }

    pub fn connector(&self) -> HvfConnector {
        HvfConnector { vsock_host: Arc::clone(&self.vsock_host), closing: Arc::clone(&self.closing) }
    }

    fn teardown(&mut self) {
        if self.destroyed {
            return;
        }
        self.destroyed = true;
        // Signal all threads to exit immediately, then serialize teardown and
        // `hv_vm_destroy` against any concurrent `HvfVm::start` (`HV_VM_LOCK`)
        // so `hv_vm_create` waits for teardown instead of failing with HV_BUSY.
        self.closing.store(true, Ordering::Release);
        self.vsock_host.shutdown();
        if let Some(nh) = &self.net_host {
            nh.shutdown();
        }
        if let Some(s) = &self.shared {
            s.request_stop();
        }
        let _lock = HV_VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for h in self.vcpu_threads.drain(..) {
            let _ = h.join();
        }
        if let Some(h) = self.vsock_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.net_thread.take() {
            let _ = h.join();
        }
        if let Some(s) = &self.shared {
            if let Some(blk) = &s.blk {
                blk.join();
            }
            if let Some(fs) = &s.fs {
                fs.join();
            }
        }
        // Drop all `Arc<GuestMemory>` owners before `hv_vm_destroy()`.
        self.shared.take();
        self.mem.take();
        unsafe {
            let _ = hv_vm_destroy();
        }
    }
}

impl Drop for HvfVm {
    fn drop(&mut self) {
        self.teardown();
    }
}

// --- Phase 0 standalone probe VM (kept for `examples/hvf_probe.rs`) ---

pub struct Phase0Config {
    pub cpus: usize,
    pub memory_mib: u64,
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    pub cmdline: String,
    pub alloc_kind: AllocKind,
    pub reclaim_mode: ReclaimMode,
    pub echo_stdout: bool,
}

pub struct Phase0Vm {
    pub boot_started: Instant,
    pub mem: Arc<GuestMemory>,
    pub shared: Arc<VmShared>,
    rx_queue: Arc<Mutex<VecDeque<u8>>>,
    threads: Vec<JoinHandle<io::Result<()>>>,
}

impl Phase0Vm {
    pub fn start(cfg: Phase0Config, on_output: virtio::OutputCallback) -> io::Result<Self> {
        let _lock = HV_VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let boot_started = Instant::now();

        let mut max_cpus = 0u32;
        hv_err("hv_vm_get_max_vcpu_count", unsafe { hv_vm_get_max_vcpu_count(&mut max_cpus) })?;
        let cpus = cfg.cpus.clamp(1, max_cpus.max(1) as usize);

        hv_err("hv_vm_create", unsafe { hv_vm_create(std::ptr::null_mut()) })?;

        let res = (|| -> io::Result<Self> {
            let layout = setup_hardware_gic()?;
            eprintln!(
                "[hvf] gicd={:#x}+{:#x} gicr={:#x}+{:#x} virtio={:#x} spi={}+{} vtimer={} ptimer={}",
                layout.gicd_base,
                layout.gicd_size,
                layout.gicr_base,
                layout.gicr_size,
                layout.virtio_base,
                layout.spi_base,
                layout.spi_count,
                layout.vtimer_ppi,
                layout.ptimer_ppi
            );

            let ram_bytes = (cfg.memory_mib as usize) << 20;
            let mem = Arc::new(GuestMemory::new(ram_bytes, cfg.alloc_kind, cfg.reclaim_mode)?);
            let (kernel_gpa, initrd_start, initrd_end) = load_kernel_and_initrd(&mem, &cfg.kernel, &cfg.initrd)?;

            let console_intid = layout.spi_base.max(32) + SPI_CONSOLE_OFFSET;
            let balloon_intid = layout.spi_base.max(32) + SPI_BALLOON_OFFSET;
            if balloon_intid >= layout.spi_base + layout.spi_count {
                return Err(io::Error::other("not enough GIC SPIs"));
            }

            let slots = [
                VirtioSlot { base: layout.virtio_base, size: VIRTIO_MMIO_STRIDE, spi: console_intid - 32 },
                VirtioSlot {
                    base: layout.virtio_base + VIRTIO_MMIO_STRIDE,
                    size: VIRTIO_MMIO_STRIDE,
                    spi: balloon_intid - 32,
                },
            ];

            let dtb = build_fdt(&FdtConfig {
                cpus,
                ram_base: RAM_BASE,
                ram_size: mem.size() as u64,
                gicd_base: layout.gicd_base,
                gicd_size: layout.gicd_size,
                gicr_base: layout.gicr_base,
                gicr_size: layout.gicr_size,
                vtimer_ppi: layout.vtimer_ppi,
                ptimer_ppi: layout.ptimer_ppi,
                cmdline: &cfg.cmdline,
                initrd: Some((initrd_start, initrd_end)),
                virtio_slots: &slots,
            });
            let fdt_gpa = align_up(initrd_end + (2 << 20), 2 << 20);
            mem.write_bytes(fdt_gpa, &dtb)?;

            let rx_queue = Arc::new(Mutex::new(VecDeque::new()));
            let console = VirtioMmio::new(
                slots[0].base,
                slots[0].size,
                console_intid,
                layout.gic,
                Arc::clone(&mem),
                VirtioConsole::new(Arc::clone(&rx_queue), cfg.echo_stdout, on_output),
            );
            let balloon = VirtioMmio::new(
                slots[1].base,
                slots[1].size,
                balloon_intid,
                layout.gic,
                Arc::clone(&mem),
                VirtioBalloon::new(),
            );

            let mut wake_slots = Vec::with_capacity(cpus);
            wake_slots.push(CpuWakeSlot::new(Some(CpuStart { pc: kernel_gpa, x0: fdt_gpa })));
            for _ in 1..cpus {
                wake_slots.push(CpuWakeSlot::new(None));
            }

            let shared = Arc::new(VmShared {
                stop: AtomicBool::new(false),
                mem: Arc::clone(&mem),
                vcpus_ready: StartRendezvous::new(cpus),
                vcpu_ids: Mutex::new(Vec::with_capacity(cpus)),
                wake_slots,
                mmio_ranges: vec![
                    MmioRange { base: slots[0].base, size: slots[0].size, target: MmioTarget::Console },
                    MmioRange { base: slots[1].base, size: slots[1].size, target: MmioTarget::Balloon },
                ],
                console: Mutex::new(console),
                balloon: Mutex::new(balloon),
                rng: None,
                blk: None,
                vsock: None,
                net: None,
                fs: None,
                on_stop: Mutex::new(None),
            });

            let mut threads = Vec::with_capacity(cpus);
            for cpu_idx in 0..cpus {
                let s = Arc::clone(&shared);
                match thread::Builder::new()
                    .name(format!("kiri-vcpu-{cpu_idx}"))
                    .spawn(move || run_vcpu(cpu_idx, s))
                {
                    Ok(h) => threads.push(h),
                    Err(e) => {
                        shared.request_stop_with(Some(format!("failed to spawn vCPU {cpu_idx}: {e}")));
                        for h in threads.drain(..) {
                            let _ = h.join();
                        }
                        return Err(e);
                    }
                }
            }

            Ok(Self { boot_started, mem, shared, rx_queue, threads })
        })();

        if res.is_err() {
            unsafe {
                let _ = hv_vm_destroy();
            }
        }
        res
    }

    pub fn send_console(&self, data: &[u8]) {
        {
            let mut rx = self.rx_queue.lock().unwrap_or_else(|e| e.into_inner());
            rx.extend(data);
        }
        let mut c = self.shared.console.lock().unwrap_or_else(|e| e.into_inner());
        c.try_deliver_rx();
    }

    pub fn set_balloon_bytes(&self, balloon_bytes: u64) {
        let mut b = self.shared.balloon.lock().unwrap_or_else(|e| e.into_inner());
        b.dev.num_pages = (balloon_bytes >> 12).min(u32::MAX as u64) as u32;
        b.signal_config_change();
    }

    pub fn stop_and_join(mut self, timeout: Duration) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        while !self.shared.stop.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        self.shared.request_stop();
        let mut first_err = None;
        for h in self.threads.drain(..) {
            match h.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) if first_err.is_none() => first_err = Some(e),
                Err(_) if first_err.is_none() => first_err = Some(io::Error::other("vcpu thread panicked")),
                _ => {}
            }
        }
        let _lock = HV_VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        drop(self.shared);
        drop(self.mem);
        unsafe {
            let _ = hv_vm_destroy();
        }
        if let Some(e) = first_err { Err(e) } else { Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As Virtualization.framework's delegate says it (#1444), and nothing
    /// for a stop Kiri asked for.
    #[test]
    fn a_stop_says_why_unless_kiri_asked_for_it() {
        assert_eq!(why_stopped(None, false).as_deref(), Some("guest powered off"));
        assert_eq!(why_stopped(Some("vCPU 0: bad exit"), false).as_deref(), Some("VM stopped with error: vCPU 0: bad exit"));
        assert_eq!(why_stopped(Some("vCPU 0: bad exit"), true).as_deref(), Some("VM stopped with error: vCPU 0: bad exit"));
        assert_eq!(why_stopped(None, true), None);
    }

    /// Asking for `/dev/kvm` (#1437) is refused before any VM is made, rather
    /// than booting without it while Settings says it is on.
    #[test]
    fn nested_virtualization_is_refused() {
        let cfg = crate::Config {
            cpus: 1,
            memory_mib: 256,
            kernel: PathBuf::from("/nonexistent"),
            initrd: PathBuf::from("/nonexistent"),
            cmdline: String::new(),
            console: None,
            agent_port: 1,
            disk: None,
            share: None,
            rosetta_tag: None,
            nat_mac: None,
            nat_userspace: false,
            host_loopback: true,
            router_port: None,
            nested_virtualization: true,
            fast_cores: true,
        };
        let e = HvfVm::start(cfg).err().expect("refused");
        assert_eq!(e.kind(), io::ErrorKind::Unsupported, "{e}");
        assert!(e.to_string().contains(NO_NESTED_VIRTUALIZATION), "{e}");
    }
}
