//! Kiri's native ARM64 `Hypervisor.framework` VMM backend.
//!
//! Phase 1 provides hardware GICv3 (macOS 15+ via `dlsym`), guest RAM with
//! live `UnmapFree` (`hv_vm_unmap` + per-page `madvise(MADV_FREE)` +
//! `hv_vm_map`) host reclaim, pure-Rust FDT generation, PSCI 1.0 SMP boot,
//! `virtio-console`, `virtio-rng`, `virtio-blk` (with APFS `F_PUNCHHOLE`),
//! `virtio-vsock`, and `virtio-balloon` (`VIRTIO_BALLOON_F_REPORTING`).

#![allow(missing_debug_implementations)]

pub mod blk;
pub mod direct_fs;
pub mod fdt;
pub mod ffi;
pub mod fs;
pub mod mem;
pub mod memview;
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
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use blk::VirtioBlk;
use fdt::{FdtConfig, VirtioSlot, build_fdt};
use ffi::{
    HV_GIC_INT_EL1_PHYSICAL_TIMER, HV_GIC_INT_EL1_VIRTUAL_TIMER, HV_NO_DEVICE, HV_SUCCESS, gic_api, hv_err,
    hv_support_enabled, hv_vm_create, hv_vm_destroy, hv_vm_get_max_vcpu_count, os_release, vm_config_api,
};
use fs::VirtioFs;
use mem::{AllocKind, DEFAULT_RECLAIM_MODE, GuestMemory, RAM_BASE, ReclaimMode};
use net::{NetHost, VirtioLink, VirtioNet, parse_mac, spawn_net_worker};
use rng::VirtioRng;
use vcpu::{CpuStart, CpuWakeSlot, MmioRange, MmioTarget, StartRendezvous, StopCallback, VmShared, run_vcpu};
use virtio::{AsyncVirtioMmio, ExitTracker, PooledVirtioMmio, VirtioBalloon, VirtioConsole, VirtioMmio};
use vsock::{ListenerCallback, VirtioVsock, VsockHost, spawn_vsock_worker};

use crate::qos::with_fast_cores;

const VIRTIO_MMIO_BASE: u64 = 0x0a00_0000;
const VIRTIO_MMIO_STRIDE: u64 = 0x200;
const VIRTIO_FS_WORKERS: usize = 4;
const SPI_CONSOLE_OFFSET: u32 = 16;
const SPI_RNG_OFFSET: u32 = 17;
const SPI_BLK_OFFSET: u32 = 18;
const SPI_VSOCK_OFFSET: u32 = 19;
const SPI_BALLOON_OFFSET: u32 = 20;
const SPI_NET_OFFSET: u32 = 21;
const SPI_FS_OFFSET: u32 = 22;

#[derive(Clone, Copy, PartialEq, Eq)]
enum VmSlotState {
    Idle,
    Active,
    Reaping,
    Failed,
}

/// Tracks the process-wide Hypervisor.framework VM slot (macOS allows at most
/// one HVF VM per process). Replacing a blocking mutex across `join()` with an
/// explicit state ensures `HvfVm::start` fails fast with `TimedOut` while a
/// detached reaper waits on a hung host I/O thread instead of deadlocking.
static HV_VM_SLOT: Mutex<VmSlotState> = Mutex::new(VmSlotState::Idle);

struct VmSlotGuard;

impl VmSlotGuard {
    fn acquire() -> io::Result<Self> {
        let mut slot = HV_VM_SLOT.lock().unwrap_or_else(|e| e.into_inner());
        match *slot {
            VmSlotState::Idle => {
                *slot = VmSlotState::Active;
                Ok(Self)
            }
            VmSlotState::Active => Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "a Hypervisor.framework VM is already active in this process",
            )),
            VmSlotState::Reaping => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "previous Hypervisor.framework VM is still waiting for blocked host I/O to finish",
            )),
            VmSlotState::Failed => Err(io::Error::other(
                "previous Hypervisor.framework VM failed to destroy",
            )),
        }
    }

    fn mark_reaping(&self) {
        let mut slot = HV_VM_SLOT.lock().unwrap_or_else(|e| e.into_inner());
        *slot = VmSlotState::Reaping;
    }

    fn mark_failed(&self) {
        let mut slot = HV_VM_SLOT.lock().unwrap_or_else(|e| e.into_inner());
        *slot = VmSlotState::Failed;
    }

    fn release(self) {
        let mut slot = HV_VM_SLOT.lock().unwrap_or_else(|e| e.into_inner());
        *slot = VmSlotState::Idle;
        std::mem::forget(self);
    }
}

impl Drop for VmSlotGuard {
    fn drop(&mut self) {
        let mut slot = HV_VM_SLOT.lock().unwrap_or_else(|e| e.into_inner());
        // Only auto-release `Active` slots; if a background reaper was marked
        // `Reaping` and panicked or failed to spawn before `hv_vm_destroy()`,
        // keep the slot `Reaping` so a new VM cannot collide with live threads.
        if *slot == VmSlotState::Active {
            *slot = VmSlotState::Idle;
        }
    }
}

fn align_up(v: u64, align: u64) -> u64 {
    if align <= 1 {
        return v;
    }
    (v + align - 1) & !(align - 1)
}

/// Computes the HVF IPA width required to map `[ram_base, ram_base + ram_bytes)`
/// and rejects memory ceilings beyond the host chip's `hv_vm_config_get_max_ipa_size`.
fn compute_ipa_bits(ram_base: u64, ram_bytes: u64, default_bits: u32, max_bits: u32) -> io::Result<u32> {
    let end = ram_base
        .checked_add(ram_bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "guest memory size overflows IPA address space"))?;
    let needed_bits = if end <= 1 { 1 } else { 64 - (end - 1).leading_zeros() };
    if needed_bits > max_bits {
        let max_end = if max_bits >= 64 { u64::MAX } else { 1u64 << max_bits };
        let max_mib = max_end.saturating_sub(ram_base) >> 20;
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "guest memory ({} MiB) exceeds this Mac's maximum HVF IPA width ({max_bits} bits, max {max_mib} MiB)",
                ram_bytes >> 20
            ),
        ));
    }
    Ok(needed_bits.max(default_bits))
}

/// Creates the process's HVF VM with an IPA width large enough for `ram_bytes`.
fn create_hv_vm(ram_bytes: u64) -> io::Result<()> {
    if let Some(api) = vm_config_api() {
        let mut default_bits = 36u32;
        let mut max_bits = 36u32;
        unsafe {
            hv_err("hv_vm_config_get_default_ipa_size", (api.get_default_ipa_size)(&mut default_bits))?;
            hv_err("hv_vm_config_get_max_ipa_size", (api.get_max_ipa_size)(&mut max_bits))?;
        }
        let target_bits = compute_ipa_bits(RAM_BASE, ram_bytes, default_bits, max_bits)?;
        let cfg = unsafe { (api.create)() };
        if cfg.is_null() {
            return Err(io::Error::other("hv_vm_config_create returned null"));
        }
        let res = unsafe {
            let set_res = if target_bits > default_bits {
                hv_err("hv_vm_config_set_ipa_size", (api.set_ipa_size)(cfg, target_bits))
            } else {
                Ok(())
            };
            set_res.and_then(|()| hv_err("hv_vm_create", hv_vm_create(cfg)))
        };
        unsafe { os_release(cfg) };
        res
    } else {
        hv_err("hv_vm_create", unsafe { hv_vm_create(std::ptr::null_mut()) })
    }
}

fn destroy_hv_vm() -> bool {
    let rc = unsafe { hv_vm_destroy() };
    if rc == HV_SUCCESS || rc == HV_NO_DEVICE {
        true
    } else {
        eprintln!("[kiri-vmm/hvf] hv_vm_destroy failed: 0x{:08x}", rc as u32);
        false
    }
}

fn finish_destroy_and_release_slot(slot_guard: Option<VmSlotGuard>) -> io::Result<()> {
    if destroy_hv_vm() {
        if let Some(g) = slot_guard {
            g.release();
        }
        Ok(())
    } else {
        if let Some(g) = slot_guard {
            // Keep the slot locked in `Failed` if `hv_vm_destroy` failed so a
            // new VM cannot collide with an undestroyed Hypervisor.framework context.
            g.mark_failed();
            drop(g);
        }
        Err(io::Error::other("hv_vm_destroy failed"))
    }
}

/// True when this Mac can run the native `Hypervisor.framework` backend
/// (Apple Silicon + `kern.hv_support == 1` + macOS 15+ hardware GICv3).
pub fn is_supported() -> bool {
    gic_api().is_some() && hv_support_enabled()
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

type ReapDone = Arc<(Mutex<Option<Result<(), String>>>, Condvar)>;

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
    exit_tracker: Arc<ExitTracker>,
    slot_guard: Option<VmSlotGuard>,
    reap_done: Option<ReapDone>,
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
        if cfg.nested_virtualization {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("nested virtualization is {NO_NESTED_VIRTUALIZATION}")));
        }
        if !is_supported() {
            return Err(io::Error::other("Hypervisor.framework hardware GICv3 requires Apple Silicon and macOS 15+"));
        }
        if cfg.rosetta_tag.is_some() {
            eprintln!("[kiri-vmm/hvf] note: Apple Rosetta directory share is unavailable under HVF; amd64 containers need binfmt/QEMU or default Virtualization.framework");
        }

        let slot_guard = VmSlotGuard::acquire()?;
        let ram_bytes = cfg.memory_mib << 20;

        let mut max_cpus = 0u32;
        hv_err("hv_vm_get_max_vcpu_count", unsafe { hv_vm_get_max_vcpu_count(&mut max_cpus) })?;
        let cpus = cfg.cpus.clamp(1, max_cpus.max(1) as usize);

        create_hv_vm(ram_bytes)?;

        let (events_tx, events_rx) = mpsc::channel();
        let closing = Arc::new(AtomicBool::new(false));
        let stop_reason = Arc::new(Mutex::new(None));
        let exit_tracker = ExitTracker::new();

        let res = (|| -> io::Result<Self> {
            let layout = setup_hardware_gic()?;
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
                    Some(AsyncVirtioMmio::spawn_tracked(
                        "kiri-blk-io",
                        blk_base,
                        VIRTIO_MMIO_STRIDE,
                        blk_intid,
                        layout.gic,
                        Arc::clone(&mem),
                        dev,
                        Some(Arc::clone(&exit_tracker)),
                        cfg.fast_cores,
                    )?)
                }
                None => None,
            };

            // Spawn `fs` before `net_thread` so Drop cleans up both `blk` and
            // `fs` automatically on any later error without leaking `net_thread`
            // or its `Arc<GuestMemory>` across `hv_vm_destroy()`.
            let fs = match cfg.share {
                Some(share) => {
                    let fs_base = layout.virtio_base + VIRTIO_MMIO_STRIDE * 6;
                    slots.push(VirtioSlot { base: fs_base, size: VIRTIO_MMIO_STRIDE, spi: fs_intid - 32 });
                    mmio_ranges.push(MmioRange { base: fs_base, size: VIRTIO_MMIO_STRIDE, target: MmioTarget::Fs });
                    Some(PooledVirtioMmio::spawn_tracked(
                        "kiri-fs-io",
                        VIRTIO_FS_WORKERS,
                        fs_intid,
                        layout.gic,
                        Arc::clone(&mem),
                        VirtioFs::new(share),
                        Some(Arc::clone(&exit_tracker)),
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
                    let (nh, nwake_r) = NetHost::new_with_dns_qos(
                        mac,
                        cfg.host_loopback,
                        cfg.router_port,
                        cfg.dns_resolver.clone(),
                        cfg.fast_cores,
                    )?;
                    let nm = Arc::new(Mutex::new(VirtioMmio::new(
                        net_base,
                        VIRTIO_MMIO_STRIDE,
                        net_intid,
                        layout.gic,
                        Arc::clone(&mem),
                        VirtioNet::new(mac, Arc::clone(&nh)),
                    )));
                    let net_guard = exit_tracker.track();
                    let nt = spawn_net_worker(
                        Arc::clone(&nh),
                        nwake_r,
                        VirtioLink::new(Arc::clone(&nm), Some(net_guard)),
                        cfg.fast_cores,
                    )?;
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
            vsock_host.set_priority_port(cfg.agent_port);
            vsock_host.set_single_conn_port(cfg.agent_port);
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
            let vsock_guard = exit_tracker.track();
            let serve = move |queue| {
                let _keep = &vsock_guard;
                vsock_dev.lock().unwrap_or_else(|e| e.into_inner()).serve_queue(queue);
            };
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

            let vsock_irq = vsock_mmio.lock().unwrap_or_else(|e| e.into_inner()).irq_handle();
            let net_irq = net_mmio.as_ref().map(|n| n.lock().unwrap_or_else(|e| e.into_inner()).irq_handle());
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
                vsock_irq: Some(vsock_irq),
                net: net_mmio,
                net_irq,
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
                let vcpu_guard = exit_tracker.track();
                match thread::Builder::new()
                    .name(format!("kiri-vcpu-{cpu_idx}"))
                    .spawn(with_fast_cores(cfg.fast_cores, move || {
                        let _guard = vcpu_guard;
                        run_vcpu(cpu_idx, s)
                    })) {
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
                exit_tracker,
                slot_guard: None,
                reap_done: None,
                ram_bytes,
                memory_target: AtomicU64::new(ram_bytes),
                closing,
                stop_reason,
                destroyed: false,
            })
        })();

        match res {
            Ok(mut vm) => {
                vm.slot_guard = Some(slot_guard);
                Ok(vm)
            }
            Err(e) => {
                // `res` already dropped all threads and `GuestMemory` owners
                // inside the closure; destroy the HV VM BEFORE releasing `slot_guard`.
                let _ = finish_destroy_and_release_slot(Some(slot_guard));
                Err(e)
            }
        }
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
        self.teardown_with_timeout(forced)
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

    /// Where the guest's memory is now, for diagnostics. None once the VM is gone.
    pub fn memory_view(&self) -> Option<io::Result<memview::MemoryView>> {
        let (mem, shared) = (self.mem.as_ref()?, self.shared.as_ref()?);
        // The balloon's lock only for the copy: the guest waits on it.
        let map = shared.balloon.lock().unwrap_or_else(|e| e.into_inner()).dev.balloon_map();
        Some(memview::view(mem, &map))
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

    fn wait_reap_done(done: &ReapDone, timeout: Duration) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        let mut finished = done.0.lock().unwrap_or_else(|e| e.into_inner());
        while finished.is_none() {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HVF VM teardown is still waiting for blocked host I/O",
                ));
            };
            if rem.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HVF VM teardown is still waiting for blocked host I/O",
                ));
            }
            let (next, res) = done.1.wait_timeout(finished, rem).unwrap_or_else(|e| e.into_inner());
            finished = next;
            if res.timed_out() && finished.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HVF VM teardown is still waiting for blocked host I/O",
                ));
            }
        }
        match finished.as_ref() {
            Some(Ok(())) => Ok(()),
            Some(Err(msg)) => Err(io::Error::other(msg.clone())),
            None => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HVF VM teardown is still waiting for blocked host I/O",
            )),
        }
    }

    fn teardown_with_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        if self.destroyed {
            if let Some(done) = &self.reap_done {
                return Self::wait_reap_done(done, timeout);
            }
            return Ok(());
        }
        self.destroyed = true;
        self.force_stop();

        // Drain open VirtioFS file descriptors off the retiring thread and close
        // them on a tracked helper so a blocked close(2) on a dead remote share
        // is also bounded by `timeout`. Keep them inside `fs_fds_slot` so a
        // spawn failure does not drop them synchronously before `wait_zero`.
        let fs_fds = self
            .shared
            .as_ref()
            .and_then(|s| s.fs.as_ref())
            .map(|fs| fs.dev().take_fds_for_close())
            .unwrap_or_default();
        let fs_fds_slot = Arc::new(Mutex::new((!fs_fds.is_empty()).then_some(fs_fds)));
        let (fs_close_thread, fs_close_spawn_failed) =
            if fs_fds_slot.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
                let guard = self.exit_tracker.track();
                let slot = Arc::clone(&fs_fds_slot);
                match thread::Builder::new().name("kiri-fs-close".into()).spawn(move || {
                    let _guard = guard;
                    let fds = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
                    drop(fds);
                }) {
                    Ok(h) => (Some(h), false),
                    Err(e) => {
                        eprintln!("[kiri-vmm/hvf] failed to spawn kiri-fs-close thread: {e}");
                        (None, true)
                    }
                }
            } else {
                (None, false)
            };

        let deadline = Instant::now() + timeout;
        let all_exited = self.exit_tracker.wait_zero(deadline);

        let vcpu_threads = std::mem::take(&mut self.vcpu_threads);
        let vsock_thread = self.vsock_thread.take();
        let net_thread = self.net_thread.take();
        let blk_worker = self.shared.as_ref().and_then(|s| s.blk.as_ref()).and_then(AsyncVirtioMmio::take_worker);
        let fs_workers = self
            .shared
            .as_ref()
            .and_then(|s| s.fs.as_ref())
            .map(PooledVirtioMmio::take_workers)
            .unwrap_or_default();
        let net_host = self.net_host.take();
        let shared = self.shared.take();
        let mem = self.mem.take();
        let slot_guard = self.slot_guard.take();

        if all_exited && !fs_close_spawn_failed {
            for h in vcpu_threads {
                let _ = h.join();
            }
            if let Some(h) = vsock_thread {
                let _ = h.join();
            }
            if let Some(h) = net_thread {
                let _ = h.join();
            }
            if let Some(h) = blk_worker {
                let _ = h.join();
            }
            for h in fs_workers {
                let _ = h.join();
            }
            if let Some(h) = fs_close_thread {
                let _ = h.join();
            }
            // Drop all `Arc<GuestMemory>` and host owners before `hv_vm_destroy()`.
            drop(net_host);
            drop(shared);
            drop(mem);
            let destroy_res = finish_destroy_and_release_slot(slot_guard);
            if let Err(ref e) = destroy_res {
                // Persist the failure so any subsequent `retire()` call reports
                // the error instead of falsely succeeding via `self.destroyed`.
                self.reap_done = Some(Arc::new((Mutex::new(Some(Err(e.to_string()))), Condvar::new())));
            }
            return destroy_res;
        }

        // At least one thread (e.g. a FUSE worker stuck in a dead SMB/NFS/iCloud
        // host call) did not exit before `timeout`. Move all unjoined handles,
        // `GuestMemory`, and `slot_guard` into a background reaper so guest RAM
        // stays mapped and valid while the stuck worker finishes, and return
        // `TimedOut` immediately instead of hanging `sleep_if_idle`/`vm()`.
        let done = Arc::new((Mutex::new(None), Condvar::new()));
        self.reap_done = Some(Arc::clone(&done));
        if let Some(ref g) = slot_guard {
            g.mark_reaping();
        }
        // Keep an Arc clone outside the reaper closure so if spawning the
        // reaper ALSO fails under thread exhaustion, dropping the rejected
        // closure does not synchronously run `close(2)` on a hung remote fd.
        let fs_fds_keep = Arc::clone(&fs_fds_slot);
        let done_bg = Arc::clone(&done);
        let reap_res = thread::Builder::new().name("kiri-hv-reap".into()).spawn(move || {
            for h in vcpu_threads {
                let _ = h.join();
            }
            if let Some(h) = vsock_thread {
                let _ = h.join();
            }
            if let Some(h) = net_thread {
                let _ = h.join();
            }
            if let Some(h) = blk_worker {
                let _ = h.join();
            }
            for h in fs_workers {
                let _ = h.join();
            }
            if let Some(h) = fs_close_thread {
                let _ = h.join();
            }
            let fds = fs_fds_slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            drop(fds);
            drop(net_host);
            drop(shared);
            drop(mem);
            let outcome = finish_destroy_and_release_slot(slot_guard).map_err(|e| e.to_string());
            let mut finished = done_bg.0.lock().unwrap_or_else(|e| e.into_inner());
            *finished = Some(outcome);
            done_bg.1.notify_all();
        });
        if let Err(e) = reap_res {
            // Leak the drained VirtioFS fds rather than blocking teardown
            // forever in `close(2)` after both close and reaper spawns failed.
            if fs_close_spawn_failed {
                std::mem::forget(fs_fds_keep);
            }
            let msg = format!("failed to spawn reaper thread: {e}");
            eprintln!("[kiri-vmm/hvf] {msg}");
            *HV_VM_SLOT.lock().unwrap_or_else(|e| e.into_inner()) = VmSlotState::Failed;
            let mut finished = done.0.lock().unwrap_or_else(|e| e.into_inner());
            *finished = Some(Err(msg.clone()));
            done.1.notify_all();
            return Err(io::Error::other(msg));
        }
        drop(fs_fds_keep);
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "HVF VM teardown timed out waiting for blocked host I/O",
        ))
    }
}

impl Drop for HvfVm {
    fn drop(&mut self) {
        if !self.destroyed {
            let _ = self.teardown_with_timeout(Duration::from_secs(5));
        }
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
    slot_guard: Option<VmSlotGuard>,
}

impl Phase0Vm {
    pub fn start(cfg: Phase0Config, on_output: virtio::OutputCallback) -> io::Result<Self> {
        let slot_guard = VmSlotGuard::acquire()?;
        let boot_started = Instant::now();

        let mut max_cpus = 0u32;
        hv_err("hv_vm_get_max_vcpu_count", unsafe { hv_vm_get_max_vcpu_count(&mut max_cpus) })?;
        let cpus = cfg.cpus.clamp(1, max_cpus.max(1) as usize);

        create_hv_vm(cfg.memory_mib << 20)?;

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
                vsock_irq: None,
                net: None,
                net_irq: None,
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

            Ok(Self { boot_started, mem, shared, rx_queue, threads, slot_guard: None })
        })();

        match res {
            Ok(mut vm) => {
                vm.slot_guard = Some(slot_guard);
                Ok(vm)
            }
            Err(e) => {
                let _ = finish_destroy_and_release_slot(Some(slot_guard));
                Err(e)
            }
        }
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
        drop(self.shared);
        drop(self.mem);
        let destroy_res = finish_destroy_and_release_slot(self.slot_guard.take());
        if let Some(e) = first_err { Err(e) } else { destroy_res }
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
            dns_resolver: None,
            nested_virtualization: true,
            fast_cores: true,
        };
        let e = HvfVm::start(cfg).err().expect("refused");
        assert_eq!(e.kind(), io::ErrorKind::Unsupported, "{e}");
        assert!(e.to_string().contains(NO_NESTED_VIRTUALIZATION), "{e}");
    }

    #[test]
    fn compute_ipa_bits_expands_above_36bit_default_and_rejects_above_max() {
        // Default 36-bit IPA fits up to 62 GiB above RAM_BASE (2 GiB).
        assert_eq!(compute_ipa_bits(RAM_BASE, 16 << 30, 36, 40).unwrap(), 36);
        assert_eq!(compute_ipa_bits(RAM_BASE, 62 << 30, 36, 40).unwrap(), 36);
        // 63 GiB + 2 GiB RAM_BASE needs 37 bits (65 GiB > 64 GiB).
        assert_eq!(compute_ipa_bits(RAM_BASE, 63 << 30, 36, 40).unwrap(), 37);
        assert_eq!(compute_ipa_bits(RAM_BASE, 96 << 30, 36, 40).unwrap(), 37);
        // Above host max IPA width returns a clear InvalidInput error.
        let err = compute_ipa_bits(RAM_BASE, 63 << 30, 36, 36).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("36 bits"), "{err}");
    }

    #[test]
    fn vm_slot_guard_rejects_start_while_reaping_and_recovers_after_drop() {
        let g = VmSlotGuard::acquire().expect("slot idle");
        assert_eq!(VmSlotGuard::acquire().err().unwrap().kind(), io::ErrorKind::ResourceBusy);
        g.mark_reaping();
        assert_eq!(VmSlotGuard::acquire().err().unwrap().kind(), io::ErrorKind::TimedOut);
        g.mark_failed();
        let failed_err = VmSlotGuard::acquire().err().unwrap();
        assert_eq!(failed_err.kind(), io::ErrorKind::Other);
        assert!(failed_err.to_string().contains("failed to destroy"), "{failed_err}");
        g.release();
        let _g2 = VmSlotGuard::acquire().expect("slot idle after reaper finishes");

        // Second retire() while reaper is still unfinished must return TimedOut,
        // Ok(()) once the reaper signals success, and Err on hv_vm_destroy failure.
        let done = Arc::new((Mutex::new(None), Condvar::new()));
        let err = HvfVm::wait_reap_done(&done, Duration::from_millis(20)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        {
            let mut f = done.0.lock().unwrap();
            *f = Some(Ok(()));
            done.1.notify_all();
        }
        HvfVm::wait_reap_done(&done, Duration::from_millis(50)).unwrap();

        let done_err = Arc::new((Mutex::new(Some(Err("hv_vm_destroy failed".to_owned()))), Condvar::new()));
        let err = HvfVm::wait_reap_done(&done_err, Duration::from_millis(50)).unwrap_err();
        assert!(err.to_string().contains("hv_vm_destroy failed"), "{err}");
        // Repeated retire() calls against a persisted destroy failure must keep
        // returning Err instead of falsely reporting Ok(()).
        let err2 = HvfVm::wait_reap_done(&done_err, Duration::from_millis(50)).unwrap_err();
        assert!(err2.to_string().contains("hv_vm_destroy failed"), "{err2}");
    }
}
