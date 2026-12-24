//! Virtio-MMIO v2 (modern) transport, split virtqueue engine, and Phase 0
//! devices (`VirtioConsole` and `VirtioBalloon` with `VIRTIO_BALLOON_F_REPORTING`).

use std::collections::{HashMap, VecDeque};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use super::ffi::GicApi;
use super::mem::{GuestMemory, ipa_in_ram};
use crate::qos::with_fast_cores;

const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976; // "virt"
const VIRTIO_MMIO_VERSION: u32 = 2;
const VIRTIO_VENDOR_KIRI: u32 = 0x4b49_5249; // "KIRI"

pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;
const VIRTIO_BALLOON_F_MUST_TELL_HOST: u64 = 1 << 0;
const VIRTIO_BALLOON_F_DEFLATE_ON_OOM: u64 = 1 << 2;
const VIRTIO_BALLOON_F_REPORTING: u64 = 1 << 5;

pub(super) const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
const VRING_DESC_F_INDIRECT: u16 = 4;

const IRQ_VRING: u32 = 1 << 0;
const IRQ_CONFIG: u32 = 1 << 1;

const VIRTIO_STATUS_DRIVER_OK: u32 = 4;

const QUEUE_MAX: u16 = 256;

#[derive(Clone, Copy)]
pub struct Desc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

#[derive(Default)]
pub struct VirtQueue {
    num: u16,
    ready: bool,
    desc_addr: u64,
    avail_addr: u64,
    used_addr: u64,
    last_avail_idx: u16,
    used_idx: u16,
}

impl VirtQueue {
    #[cfg(test)]
    pub(super) fn new_for_test(num: u16, desc_addr: u64, avail_addr: u64, used_addr: u64) -> Self {
        Self { num, ready: true, desc_addr, avail_addr, used_addr, last_avail_idx: 0, used_idx: 0 }
    }

    fn reset(&mut self) {
        *self = Self::default();
    }

    fn read_desc(&self, mem: &GuestMemory, table_addr: u64, idx: u16) -> Option<Desc> {
        let off = table_addr.checked_add((idx as u64).checked_mul(16)?)?;
        let addr = mem.read_u64(off)?;
        let len = mem.read_u32(off.checked_add(8)?)?;
        let flags = mem.read_u16(off.checked_add(12)?)?;
        let next = mem.read_u16(off.checked_add(14)?)?;
        Some(Desc { addr, len, flags, next })
    }

    pub fn pop_avail(&mut self, mem: &GuestMemory) -> Option<u16> {
        if !self.ready || self.num == 0 {
            return None;
        }
        let avail_idx = mem.read_u16(self.avail_addr.checked_add(2)?)?;
        // Acquire fence AFTER loading avail.idx and BEFORE reading ring[slot],
        // so Apple Silicon weak memory ordering cannot hoist ring/descriptor
        // loads ahead of the guest's release store to avail.idx.
        std::sync::atomic::fence(Ordering::Acquire);
        if avail_idx == self.last_avail_idx {
            return None;
        }
        let ring_slot = (self.last_avail_idx % self.num) as u64;
        let head_addr = self.avail_addr.checked_add(4)?.checked_add(ring_slot.checked_mul(2)?)?;
        let head = mem.read_u16(head_addr)?;
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
        Some(head)
    }

    pub fn collect_chain(&self, mem: &GuestMemory, head: u16) -> Vec<Desc> {
        let mut out = Vec::new();
        let mut idx = head;
        let mut steps = 0usize;
        while steps < 512 {
            let Some(d) = self.read_desc(mem, self.desc_addr, idx) else { break };
            if d.flags & VRING_DESC_F_INDIRECT != 0 {
                let count = (d.len / 16).min(512) as u16;
                let mut i = 0u16;
                while i < count && out.len() < 512 {
                    let Some(id) = self.read_desc(mem, d.addr, i) else { break };
                    out.push(id);
                    if id.flags & VRING_DESC_F_NEXT == 0 {
                        break;
                    }
                    i = id.next;
                }
                break;
            }
            out.push(d);
            if d.flags & VRING_DESC_F_NEXT == 0 {
                break;
            }
            idx = d.next;
            steps += 1;
        }
        out
    }

    pub fn push_used(&mut self, mem: &GuestMemory, head: u16, len: u32) {
        if !self.ready || self.num == 0 {
            return;
        }
        let slot = (self.used_idx % self.num) as u64;
        let Some(elem_addr) = self.used_addr.checked_add(4).and_then(|a| a.checked_add(slot.checked_mul(8)?)) else {
            return;
        };
        let Some(len_addr) = elem_addr.checked_add(4) else { return };
        let Some(idx_addr) = self.used_addr.checked_add(2) else { return };
        let _ = mem.write_u32(elem_addr, head as u32);
        let _ = mem.write_u32(len_addr, len);
        std::sync::atomic::fence(Ordering::Release);
        self.used_idx = self.used_idx.wrapping_add(1);
        let _ = mem.write_u16(idx_addr, self.used_idx);
    }
}

/// Reads guest descriptor payloads from `chain` into a single buffer, returning
/// `None` without allocating if the combined byte length overflows or exceeds
/// `max_bytes`, or if any descriptor GPA falls outside guest RAM.
pub(super) fn read_chain_bounded(
    chain: &[Desc],
    mem: &GuestMemory,
    max_bytes: usize,
    skip_write_descs: bool,
) -> Option<Vec<u8>> {
    let mut total = 0usize;
    for d in chain {
        if skip_write_descs && (d.flags & VRING_DESC_F_WRITE != 0) {
            continue;
        }
        total = total.checked_add(d.len as usize)?;
        if total > max_bytes {
            return None;
        }
    }
    let mut out = vec![0u8; total];
    let mut off = 0usize;
    for d in chain {
        if skip_write_descs && (d.flags & VRING_DESC_F_WRITE != 0) {
            continue;
        }
        let len = d.len as usize;
        if len == 0 {
            continue;
        }
        mem.read_bytes(d.addr, &mut out[off..off + len]).ok()?;
        off += len;
    }
    Some(out)
}

pub trait VirtioDevice: Send {
    fn device_id(&self) -> u32;
    fn device_features(&self) -> u64;
    fn num_queues(&self) -> usize;
    fn read_config(&self, offset: u64, size: usize) -> u64 {
        let _ = (offset, size);
        0
    }
    fn write_config(&mut self, offset: u64, size: usize, val: u64) {
        let _ = (offset, size, val);
    }
    fn reset(&mut self) {}
    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool;
}

pub trait IrqSink: Send + Sync {
    fn set_level(&self, level: bool);
}

struct GicIrqSink {
    gic: &'static GicApi,
    irq_intid: u32,
}

impl IrqSink for GicIrqSink {
    fn set_level(&self, level: bool) {
        // SAFETY: `gic` was created before vCPUs; `irq_intid` is a valid SPI.
        unsafe {
            let _ = (self.gic.set_spi)(self.irq_intid, level);
        }
    }
}

/// Interrupt status kept outside the device lock so IRQ status reads (`0x060`)
/// and acks (`0x064`) never wait for slow host I/O while keeping status updates
/// and `set_spi` level transitions race-free.
struct IrqState {
    status: Mutex<u32>,
    sink: Arc<dyn IrqSink>,
}

impl IrqState {
    fn new(sink: Arc<dyn IrqSink>) -> Self {
        Self { status: Mutex::new(0), sink }
    }

    fn read(&self) -> u32 {
        *self.status.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn raise(&self, bits: u32) {
        let mut s = self.status.lock().unwrap_or_else(|e| e.into_inner());
        *s |= bits;
        self.sink.set_level(*s != 0);
    }

    fn ack(&self, bits: u32) {
        let mut s = self.status.lock().unwrap_or_else(|e| e.into_inner());
        *s &= !bits;
        self.sink.set_level(*s != 0);
    }

    fn clear(&self) {
        let mut s = self.status.lock().unwrap_or_else(|e| e.into_inner());
        *s = 0;
        self.sink.set_level(false);
    }
}

pub struct VirtioMmio<D: VirtioDevice> {
    pub base: u64,
    pub size: u64,
    irq: Arc<IrqState>,
    mem: Arc<GuestMemory>,
    dev_features_sel: u32,
    drv_features_sel: u32,
    drv_features: u64,
    queue_sel: u32,
    queues: Vec<VirtQueue>,
    status: u32,
    config_gen: u32,
    pub dev: D,
}

impl<D: VirtioDevice> VirtioMmio<D> {
    pub fn new(base: u64, size: u64, irq_intid: u32, gic: &'static GicApi, mem: Arc<GuestMemory>, dev: D) -> Self {
        let irq = Arc::new(IrqState::new(Arc::new(GicIrqSink { gic, irq_intid })));
        Self::with_irq(base, size, irq, mem, dev)
    }

    fn with_irq(base: u64, size: u64, irq: Arc<IrqState>, mem: Arc<GuestMemory>, dev: D) -> Self {
        let nq = dev.num_queues();
        let mut queues = Vec::with_capacity(nq);
        for _ in 0..nq {
            queues.push(VirtQueue::default());
        }
        Self {
            base,
            size,
            irq,
            mem,
            dev_features_sel: 0,
            drv_features_sel: 0,
            drv_features: 0,
            queue_sel: 0,
            queues,
            status: 0,
            config_gen: 0,
            dev,
        }
    }

    pub fn is_driver_ok(&self) -> bool {
        self.status & VIRTIO_STATUS_DRIVER_OK != 0
    }

    pub fn signal_config_change(&mut self) {
        self.config_gen = self.config_gen.wrapping_add(1);
        self.irq.raise(IRQ_CONFIG);
    }

    pub fn try_deliver_rx(&mut self) {
        self.serve_queue(0);
    }

    pub fn serve_queue(&mut self, queue_idx: usize) {
        if self.handle_queue_only(queue_idx) {
            self.irq.raise(IRQ_VRING);
        }
    }

    fn handle_queue_only(&mut self, qidx: usize) -> bool {
        self.queues.get_mut(qidx).is_some_and(|q| self.dev.handle_queue(qidx, q, &self.mem))
    }

    pub fn mmio_read(&self, offset: u64, size: usize) -> u64 {
        if offset >= 0x100 {
            return self.dev.read_config(offset - 0x100, size);
        }
        match offset {
            0x000 => VIRTIO_MMIO_MAGIC as u64,
            0x004 => VIRTIO_MMIO_VERSION as u64,
            0x008 => self.dev.device_id() as u64,
            0x00c => VIRTIO_VENDOR_KIRI as u64,
            0x010 => {
                let f = self.dev.device_features();
                match self.dev_features_sel {
                    0 => f as u32 as u64,
                    1 => (f >> 32) as u32 as u64,
                    _ => 0,
                }
            }
            0x034 => {
                if (self.queue_sel as usize) < self.queues.len() {
                    QUEUE_MAX as u64
                } else {
                    0
                }
            }
            0x044 => self.queues.get(self.queue_sel as usize).map_or(0, |q| u64::from(q.ready)),
            0x060 => self.irq.read() as u64,
            0x070 => self.status as u64,
            0x0fc => self.config_gen as u64,
            _ => 0,
        }
    }

    pub fn mmio_write(&mut self, offset: u64, size: usize, val: u64) {
        if offset >= 0x100 {
            self.dev.write_config(offset - 0x100, size, val);
            return;
        }
        let v32 = val as u32;
        match offset {
            0x014 => self.dev_features_sel = v32,
            0x020 => match self.drv_features_sel {
                0 => self.drv_features = (self.drv_features & 0xffff_ffff_0000_0000) | (v32 as u64),
                1 => self.drv_features = (self.drv_features & 0x0000_0000_ffff_ffff) | ((v32 as u64) << 32),
                _ => {}
            },
            0x024 => self.drv_features_sel = v32,
            0x030 => self.queue_sel = v32,
            0x038 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.num = (v32 as u16).min(QUEUE_MAX);
                }
            }
            0x044 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.ready = v32 != 0;
                }
            }
            0x050 => self.serve_queue(v32 as usize),
            0x064 => {
                self.irq.ack(v32);
            }
            0x070 => {
                if v32 == 0 {
                    self.status = 0;
                    self.irq.clear();
                    for q in &mut self.queues {
                        q.reset();
                    }
                    self.dev.reset();
                } else {
                    self.status = v32;
                }
            }
            0x080 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.desc_addr = (q.desc_addr & 0xffff_ffff_0000_0000) | (v32 as u64);
                }
            }
            0x084 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.desc_addr = (q.desc_addr & 0x0000_0000_ffff_ffff) | ((v32 as u64) << 32);
                }
            }
            0x090 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.avail_addr = (q.avail_addr & 0xffff_ffff_0000_0000) | (v32 as u64);
                }
            }
            0x094 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.avail_addr = (q.avail_addr & 0x0000_0000_ffff_ffff) | ((v32 as u64) << 32);
                }
            }
            0x0a0 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.used_addr = (q.used_addr & 0xffff_ffff_0000_0000) | (v32 as u64);
                }
            }
            0x0a4 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.used_addr = (q.used_addr & 0x0000_0000_ffff_ffff) | ((v32 as u64) << 32);
                }
            }
            _ => {}
        }
    }
}

struct NotifyInner {
    pending_mask: u64,
    reset_gen: u64,
    stop: bool,
}

struct NotifyState {
    inner: Mutex<NotifyInner>,
    cv: Condvar,
}

/// Asynchronous Virtio-MMIO wrapper that executes `handle_queue` on a dedicated
/// device worker thread off the vCPU thread. `QUEUE_NOTIFY` (`0x050`),
/// `INTERRUPT_STATUS` (`0x060`), `INTERRUPT_ACK` (`0x064`), and `STATUS` read
/// (`0x070`) never acquire the device lock.
///
/// Lock order (strict DAG): `mmio` -> `notify.inner` -> `irq.status`.
pub struct AsyncVirtioMmio<D: VirtioDevice + 'static> {
    irq: Arc<IrqState>,
    status: AtomicU32,
    reset_gen: Arc<AtomicU64>,
    notify: Arc<NotifyState>,
    mmio: Arc<Mutex<VirtioMmio<D>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl<D: VirtioDevice + 'static> AsyncVirtioMmio<D> {
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        name: &str,
        base: u64,
        size: u64,
        irq_intid: u32,
        gic: &'static GicApi,
        mem: Arc<GuestMemory>,
        dev: D,
        fast_cores: bool,
    ) -> io::Result<Self> {
        Self::spawn_with_sink(name, base, size, Arc::new(GicIrqSink { gic, irq_intid }), mem, dev, fast_cores)
    }

    pub fn spawn_with_sink(
        name: &str,
        base: u64,
        size: u64,
        sink: Arc<dyn IrqSink>,
        mem: Arc<GuestMemory>,
        dev: D,
        fast_cores: bool,
    ) -> io::Result<Self> {
        let irq = Arc::new(IrqState::new(sink));
        let reset_gen = Arc::new(AtomicU64::new(0));
        let notify = Arc::new(NotifyState {
            inner: Mutex::new(NotifyInner { pending_mask: 0, reset_gen: 0, stop: false }),
            cv: Condvar::new(),
        });
        let mmio = Arc::new(Mutex::new(VirtioMmio::with_irq(base, size, Arc::clone(&irq), mem, dev)));

        let w_notify = Arc::clone(&notify);
        let w_mmio = Arc::clone(&mmio);
        let w_irq = Arc::clone(&irq);
        let w_reset_gen = Arc::clone(&reset_gen);
        let handle = thread::Builder::new().name(name.into()).spawn(with_fast_cores(fast_cores, move || loop {
            let (mask, epoch) = {
                let mut n = w_notify.inner.lock().unwrap_or_else(|e| e.into_inner());
                while n.pending_mask == 0 && !n.stop {
                    n = w_notify.cv.wait(n).unwrap_or_else(|e| e.into_inner());
                }
                if n.stop {
                    break;
                }
                let m = n.pending_mask;
                let e = n.reset_gen;
                n.pending_mask = 0;
                (m, e)
            };
            let mut m = w_mmio.lock().unwrap_or_else(|e| e.into_inner());
            // Discard stale notifications popped just before a device reset.
            if w_reset_gen.load(Ordering::Acquire) != epoch {
                continue;
            }
            let mut signaled = false;
            for qidx in 0..64 {
                if mask & (1u64 << qidx) != 0 && m.handle_queue_only(qidx) {
                    signaled = true;
                }
            }
            // Raise IRQ while still holding `w_mmio` (strict order `mmio -> irq`)
            // so a concurrent reset (`0x070 = 0`) can never clear the line first
            // and then observe a stale post-reset interrupt.
            if signaled {
                w_irq.raise(IRQ_VRING);
            }
        }))?;

        Ok(Self {
            irq,
            status: AtomicU32::new(0),
            reset_gen,
            notify,
            mmio,
            worker: Mutex::new(Some(handle)),
        })
    }

    pub fn mmio_read(&self, offset: u64, size: usize) -> u64 {
        match offset {
            0x060 => self.irq.read() as u64,
            0x070 => self.status.load(Ordering::Acquire) as u64,
            _ => self.mmio.lock().unwrap_or_else(|e| e.into_inner()).mmio_read(offset, size),
        }
    }

    pub fn mmio_write(&self, offset: u64, size: usize, val: u64) {
        let v32 = val as u32;
        match offset {
            0x050 => {
                if v32 < 64 {
                    let mut n = self.notify.inner.lock().unwrap_or_else(|e| e.into_inner());
                    n.pending_mask |= 1u64 << v32;
                    self.notify.cv.notify_one();
                }
            }
            0x064 => {
                self.irq.ack(v32);
            }
            0x070 => {
                let mut m = self.mmio.lock().unwrap_or_else(|e| e.into_inner());
                if v32 == 0 {
                    // Drain in-flight work (holding `mmio`), bump reset generation
                    // and clear pending notifications before resetting queues and IRQ.
                    let next_gen = self.reset_gen.fetch_add(1, Ordering::Release).wrapping_add(1);
                    {
                        let mut n = self.notify.inner.lock().unwrap_or_else(|e| e.into_inner());
                        n.pending_mask = 0;
                        n.reset_gen = next_gen;
                    }
                    m.mmio_write(offset, size, 0);
                    self.status.store(0, Ordering::Release);
                } else {
                    m.mmio_write(offset, size, val);
                    self.status.store(v32, Ordering::Release);
                }
            }
            _ => {
                self.mmio.lock().unwrap_or_else(|e| e.into_inner()).mmio_write(offset, size, val);
            }
        }
    }

    pub fn shutdown(&self) {
        let mut n = self.notify.inner.lock().unwrap_or_else(|e| e.into_inner());
        n.stop = true;
        self.notify.cv.notify_all();
    }

    pub fn join(&self) {
        self.shutdown();
        if let Some(h) = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = h.join();
        }
    }
}

impl<D: VirtioDevice + 'static> Drop for AsyncVirtioMmio<D> {
    fn drop(&mut self) {
        self.join();
    }
}

pub type OutputCallback = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// Virtio Console (`hvc0`) with optional host sink fd + callback + host-to-guest input queue.
pub struct VirtioConsole {
    rx_pending: Arc<Mutex<VecDeque<u8>>>,
    echo_stdout: bool,
    sink: Option<std::os::fd::OwnedFd>,
    on_output: Option<OutputCallback>,
    first_tx_seen: Arc<AtomicBool>,
}

impl VirtioConsole {
    pub fn new(rx_pending: Arc<Mutex<VecDeque<u8>>>, echo_stdout: bool, on_output: OutputCallback) -> Self {
        Self {
            rx_pending,
            echo_stdout,
            sink: None,
            on_output: Some(on_output),
            first_tx_seen: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_sink(rx_pending: Arc<Mutex<VecDeque<u8>>>, sink: Option<std::os::fd::OwnedFd>) -> Self {
        Self {
            rx_pending,
            echo_stdout: false,
            sink,
            on_output: None,
            first_tx_seen: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl VirtioDevice for VirtioConsole {
    fn device_id(&self) -> u32 {
        3
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1
    }

    fn num_queues(&self) -> usize {
        2
    }

    fn read_config(&self, offset: u64, size: usize) -> u64 {
        let mut cfg = [0u8; 4];
        cfg[0..2].copy_from_slice(&80u16.to_le_bytes()); // cols
        cfg[2..4].copy_from_slice(&24u16.to_le_bytes()); // rows
        read_config_bytes(&cfg, offset, size)
    }

    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool {
        let mut signaled = false;
        match queue_idx {
            // Queue 0: RX (host -> guest)
            0 => {
                let mut rx = self.rx_pending.lock().unwrap_or_else(|e| e.into_inner());
                while !rx.is_empty() {
                    let Some(head) = q.pop_avail(mem) else { break };
                    let chain = q.collect_chain(mem, head);
                    let mut written = 0u32;
                    for d in chain {
                        let cap = (d.len as usize).min(rx.len());
                        if cap == 0 {
                            break;
                        }
                        let mut buf = vec![0u8; cap];
                        for b in &mut buf {
                            *b = rx.pop_front().unwrap();
                        }
                        if mem.write_bytes(d.addr, &buf).is_ok() {
                            written += cap as u32;
                        }
                    }
                    q.push_used(mem, head, written);
                    signaled = true;
                }
            }
            // Queue 1: TX (guest -> host)
            1 => {
                const MAX_CONSOLE_TX_BYTES: usize = 64 * 1024;
                let flush = |chunk: &mut Vec<u8>| {
                    if chunk.is_empty() {
                        return;
                    }
                    self.first_tx_seen.store(true, Ordering::Relaxed);
                    if let Some(fd) = &self.sink {
                        use std::os::fd::AsRawFd;
                        // SAFETY: valid owned fd for console log capture.
                        unsafe {
                            let _ = libc::write(fd.as_raw_fd(), chunk.as_ptr().cast(), chunk.len());
                        }
                    }
                    if self.echo_stdout {
                        let _ = std::io::stdout().write_all(chunk);
                        let _ = std::io::stdout().flush();
                    }
                    if let Some(cb) = &self.on_output {
                        cb(chunk);
                    }
                    chunk.clear();
                };
                let mut chunk = Vec::new();
                while let Some(head) = q.pop_avail(mem) {
                    let chain = q.collect_chain(mem, head);
                    if let Some(data) = read_chain_bounded(&chain, mem, MAX_CONSOLE_TX_BYTES, false) {
                        if chunk.len().saturating_add(data.len()) > MAX_CONSOLE_TX_BYTES {
                            flush(&mut chunk);
                        }
                        chunk.extend_from_slice(&data);
                    }
                    q.push_used(mem, head, 0);
                    signaled = true;
                }
                flush(&mut chunk);
            }
            _ => {}
        }
        signaled
    }
}

fn read_config_bytes(cfg: &[u8], offset: u64, size: usize) -> u64 {
    let off = offset as usize;
    let mut val = 0u64;
    for i in 0..size.min(8) {
        if let Some(&b) = cfg.get(off + i) {
            val |= (b as u64) << (i * 8);
        }
    }
    val
}

/// Tracks inflated 4 KiB guest PFNs across batches in 4-bit nibbles (one per
/// 16 KiB Apple Silicon host page). As soon as all 4 sub-pages of a 16 KiB
/// host page are inflated, even across separate 256-PFN guest requests, it
/// becomes eligible for host reclaim.
#[derive(Default)]
struct BalloonPageTracker {
    /// Each chunk holds 1024 host pages (512 bytes = 2 nibbles/byte = 16 MiB).
    chunks: HashMap<u32, Box<[u8; 512]>>,
}

impl BalloonPageTracker {
    fn clear(&mut self) {
        self.chunks.clear();
    }

    fn record_inflate_in_ram(&mut self, pfns: &[u32], ram_size: usize) -> Vec<(u64, usize)> {
        let valid: Vec<u32> = pfns
            .iter()
            .copied()
            .filter(|&pfn| ipa_in_ram(u64::from(pfn) << 12, ram_size))
            .collect();
        self.record_inflate(&valid)
    }

    fn record_deflate_in_ram(&mut self, pfns: &[u32], ram_size: usize) {
        let valid: Vec<u32> = pfns
            .iter()
            .copied()
            .filter(|&pfn| ipa_in_ram(u64::from(pfn) << 12, ram_size))
            .collect();
        self.record_deflate(&valid);
    }

    fn record_inflate(&mut self, pfns: &[u32]) -> Vec<(u64, usize)> {
        let mut completed_host_pfns = Vec::new();
        for &pfn in pfns {
            let host_pfn = pfn >> 2;
            let sub_bit = 1u8 << (pfn & 3);
            let chunk_idx = host_pfn >> 10;
            let in_chunk = (host_pfn & 0x3ff) as usize;
            let byte_idx = in_chunk >> 1;
            let shift = (in_chunk & 1) * 4;
            let chunk = self.chunks.entry(chunk_idx).or_insert_with(|| Box::new([0u8; 512]));
            let prev_nibble = (chunk[byte_idx] >> shift) & 0x0f;
            let next_nibble = prev_nibble | sub_bit;
            if next_nibble != prev_nibble {
                chunk[byte_idx] = (chunk[byte_idx] & !(0x0f << shift)) | (next_nibble << shift);
                if next_nibble == 0x0f {
                    completed_host_pfns.push(host_pfn);
                }
            }
        }
        if completed_host_pfns.is_empty() {
            return Vec::new();
        }
        completed_host_pfns.sort_unstable();
        completed_host_pfns.dedup();
        completed_host_pfns
            .chunk_by(|a, b| a.checked_add(1) == Some(*b))
            .map(|run| (u64::from(run[0]) << 14, run.len() * 16384))
            .collect()
    }

    fn record_deflate(&mut self, pfns: &[u32]) {
        for &pfn in pfns {
            let host_pfn = pfn >> 2;
            let sub_bit = 1u8 << (pfn & 3);
            let chunk_idx = host_pfn >> 10;
            let in_chunk = (host_pfn & 0x3ff) as usize;
            let byte_idx = in_chunk >> 1;
            let shift = (in_chunk & 1) * 4;
            let remove_chunk = if let Some(chunk) = self.chunks.get_mut(&chunk_idx) {
                chunk[byte_idx] &= !(sub_bit << shift);
                chunk.iter().all(|&b| b == 0)
            } else {
                false
            };
            if remove_chunk {
                self.chunks.remove(&chunk_idx);
            }
        }
    }
}

/// Virtio Balloon with `VIRTIO_BALLOON_F_REPORTING` (free page reporting) and
/// traditional inflate/deflate queues.
#[derive(Default)]
pub struct VirtioBalloon {
    /// Target number of 4 KiB pages for the balloon (`num_pages` config field).
    pub num_pages: u32,
    /// Actual number of 4 KiB pages reported by the guest (`actual` config field).
    pub actual: u32,
    tracker: BalloonPageTracker,
}

impl VirtioBalloon {
    pub fn new() -> Self {
        Self { num_pages: 0, actual: 0, tracker: BalloonPageTracker::default() }
    }
}

impl VirtioDevice for VirtioBalloon {
    fn device_id(&self) -> u32 {
        5
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_BALLOON_F_MUST_TELL_HOST | VIRTIO_BALLOON_F_DEFLATE_ON_OOM | VIRTIO_BALLOON_F_REPORTING
    }

    fn num_queues(&self) -> usize {
        // 0 = inflateq, 1 = deflateq, 2 = reporting_vq (since stats & free_page_hint are disabled)
        3
    }

    fn read_config(&self, offset: u64, size: usize) -> u64 {
        let mut cfg = [0u8; 8];
        cfg[0..4].copy_from_slice(&self.num_pages.to_le_bytes());
        cfg[4..8].copy_from_slice(&self.actual.to_le_bytes());
        read_config_bytes(&cfg, offset, size)
    }

    fn write_config(&mut self, offset: u64, size: usize, val: u64) {
        let mut cfg = [0u8; 8];
        cfg[0..4].copy_from_slice(&self.num_pages.to_le_bytes());
        cfg[4..8].copy_from_slice(&self.actual.to_le_bytes());
        let off = offset as usize;
        for i in 0..size.min(8) {
            let idx = off + i;
            if (4..8).contains(&idx) {
                cfg[idx] = ((val >> (i * 8)) & 0xff) as u8;
            }
        }
        self.actual = u32::from_le_bytes(cfg[4..8].try_into().unwrap());
    }

    fn reset(&mut self) {
        self.actual = 0;
        self.tracker.clear();
    }

    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool {
        let mut signaled = false;
        match queue_idx {
            // Queue 0: traditional inflate (array of u32 4 KiB PFNs)
            0 => {
                while let Some(head) = q.pop_avail(mem) {
                    let chain = q.collect_chain(mem, head);
                    let pfns =
                        balloon_request_pfns(&chain, |addr, buf| mem.read_bytes(addr, buf).is_ok());
                    for (gpa, len) in self.tracker.record_inflate_in_ram(&pfns, mem.size()) {
                        mem.reclaim(gpa, len);
                        if mem.fatal_error().is_some() {
                            return false;
                        }
                    }
                    q.push_used(mem, head, 0);
                    signaled = true;
                }
            }
            // Queue 1: traditional deflate
            1 => {
                while let Some(head) = q.pop_avail(mem) {
                    let chain = q.collect_chain(mem, head);
                    let pfns =
                        balloon_request_pfns(&chain, |addr, buf| mem.read_bytes(addr, buf).is_ok());
                    self.tracker.record_deflate_in_ram(&pfns, mem.size());
                    q.push_used(mem, head, 0);
                    signaled = true;
                }
            }
            // Queue 2: free page reporting (scatter-gather list of free 2 MiB+ buddy blocks!)
            2 => {
                while let Some(head) = q.pop_avail(mem) {
                    let chain = q.collect_chain(mem, head);
                    for d in chain {
                        mem.reclaim(d.addr, d.len as usize);
                        if mem.fatal_error().is_some() {
                            return false;
                        }
                    }
                    q.push_used(mem, head, 0);
                    signaled = true;
                }
            }
            _ => {}
        }
        signaled
    }
}

/// Most 4 KiB PFNs read from one inflate request. Linux sends at most 256; the
/// cap bounds what a guest can make the host allocate.
const BALLOON_MAX_PFNS: usize = 4096;

/// The PFNs of one inflate request: an array of little-endian u32s that the
/// device-readable descriptors may split at any byte. A failed read ends the
/// request, so the bytes around it never form a PFN; a short tail is ignored.
fn balloon_request_pfns(chain: &[Desc], mut read: impl FnMut(u64, &mut [u8]) -> bool) -> Vec<u32> {
    let mut bytes = Vec::new();
    for d in chain {
        let start = bytes.len();
        let len = (d.len as usize).min(BALLOON_MAX_PFNS * 4 - start);
        if len == 0 || d.flags & VRING_DESC_F_WRITE != 0 {
            continue;
        }
        bytes.resize(start + len, 0);
        if !read(d.addr, &mut bytes[start..]) {
            bytes.truncate(start);
            break;
        }
        if bytes.len() == BALLOON_MAX_PFNS * 4 {
            break;
        }
    }
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect()
}

/// Joins 4 KiB PFNs into runs of (guest physical address, length in bytes).
/// Linux lists most of a request's pages in descending order, so sort first.
#[cfg(test)]
fn balloon_runs(mut pfns: Vec<u32>) -> Vec<(u64, usize)> {
    pfns.sort_unstable();
    pfns.dedup();
    pfns.chunk_by(|a, b| a.checked_add(1) == Some(*b))
        .map(|run| (u64::from(run[0]) << 12, run.len() * 4096))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Descending requests used to give back nothing: only ascending PFNs were joined.
    #[test]
    fn balloon_runs_join_a_requests_pages_in_any_order() {
        let runs = |pfns: &[u32]| balloon_runs(pfns.to_vec());
        let run = |first: u64, pages: usize| (first << 12, pages * 4096);
        // One request seen in an HVF guest: 534400 down to 534145.
        let descending: Vec<u32> = (534145..=534400).rev().collect();
        assert_eq!(runs(&descending), [run(534145, 256)]);
        assert_eq!(runs(&[8, 9, 10, 11]), [run(8, 4)]);
        assert_eq!(runs(&[2, 0, 3, 1]), [run(0, 4)]);
        assert_eq!(runs(&[13, 12, 11, 10, 3, 2, 1, 0]), [run(0, 4), run(10, 4)]);
        // A repeated page neither splits a run nor counts twice.
        assert_eq!(runs(&[0, 1, 1, 3]), [run(0, 2), run(3, 1)]);
        assert_eq!(runs(&[]), []);
        // Addresses widen before the shift, up to the last PFN.
        assert_eq!(
            runs(&[u32::MAX, u32::MAX - 1]),
            [run(u64::from(u32::MAX) - 1, 2)]
        );
    }

    /// Decodes a request of (address, length, flags) descriptors; `guest` is RAM from address 0.
    fn request_pfns(guest: &[u8], descs: &[(u64, u32, u16)]) -> Vec<u32> {
        let chain: Vec<Desc> = descs
            .iter()
            .map(|&(addr, len, flags)| Desc {
                addr,
                len,
                flags,
                next: 0,
            })
            .collect();
        balloon_request_pfns(&chain, |addr, buf| {
            let start = addr as usize;
            let Some(src) = guest.get(start..start + buf.len()) else {
                return false;
            };
            buf.copy_from_slice(src);
            true
        })
    }

    fn le(pfns: &[u32]) -> Vec<u8> {
        pfns.iter().flat_map(|p| p.to_le_bytes()).collect()
    }

    /// Decoding each descriptor on its own could name a page the guest never listed.
    #[test]
    fn balloon_request_pfns_decode_the_chain_as_one_array() {
        let pfns = [0x8000b, 0x8000a, 0x80009, 0x80030, 0x90008];
        for at in 0..=20 {
            assert_eq!(
                request_pfns(&le(&pfns), &[(0, at, 0), (at.into(), 20 - at, 0)]),
                pfns,
                "split at byte {at}"
            );
        }
        // Device-writable descriptors are skipped, and so is a short tail.
        let guest = le(&[5, 4, 9, 3, 7]);
        assert_eq!(
            request_pfns(&guest, &[(0, 8, 0), (8, 4, VRING_DESC_F_WRITE), (12, 6, 0)]),
            [5, 4, 3]
        );
        // An empty descriptor is never read, wherever it points.
        assert_eq!(
            request_pfns(&guest, &[(0, 4, 0), (1000, 0, 0), (4, 4, 0)]),
            [5, 4]
        );
        // A failed read ends the request, here halfway through the word after 5.
        assert_eq!(
            request_pfns(&guest, &[(0, 6, 0), (1000, 2, 0), (6, 6, 0)]),
            [5]
        );
    }

    /// The cap is for the whole chain, so many descriptors can't add up past it.
    #[test]
    fn balloon_request_pfns_read_at_most_the_cap_across_the_chain() {
        let d = Desc {
            addr: 0,
            len: 3000 * 4,
            flags: 0,
            next: 0,
        };
        let mut asked = Vec::new();
        let pfns = balloon_request_pfns(&[d, d, d], |_, buf| {
            asked.push(buf.len());
            true
        });
        assert_eq!(pfns.len(), BALLOON_MAX_PFNS);
        assert_eq!(asked, [3000 * 4, (BALLOON_MAX_PFNS - 3000) * 4]);
    }

    #[test]
    fn virtio_balloon_and_console_support_byte_offset_config_reads() {
        let mut balloon = VirtioBalloon::new();
        balloon.num_pages = 0x1234_5678;
        balloon.actual = 0x9abc_def0;
        assert_eq!(balloon.read_config(0, 4), 0x1234_5678);
        assert_eq!(balloon.read_config(0, 1), 0x78);
        assert_eq!(balloon.read_config(1, 1), 0x56);
        assert_eq!(balloon.read_config(2, 1), 0x34);
        assert_eq!(balloon.read_config(3, 1), 0x12);
        assert_eq!(balloon.read_config(4, 1), 0xf0);
        assert_eq!(balloon.read_config(5, 1), 0xde);
        assert_eq!(balloon.read_config(6, 2), 0x9abc);

        balloon.write_config(4, 1, 0x11);
        balloon.write_config(5, 1, 0x22);
        assert_eq!(balloon.actual, 0x9abc_2211);

        let console = VirtioConsole::with_sink(Arc::new(Mutex::new(VecDeque::new())), None);
        assert_eq!(console.read_config(0, 2), 80);
        assert_eq!(console.read_config(0, 1), 80);
        assert_eq!(console.read_config(1, 1), 0);
        assert_eq!(console.read_config(2, 2), 24);
        assert_eq!(console.read_config(2, 1), 24);
    }

    #[test]
    fn balloon_tracks_fragmented_4k_pfns_across_batches_for_16k_reclaim() {
        let mut tracker = BalloonPageTracker::default();
        // Four 4 KiB PFNs belonging to one 16 KiB host page arriving in separate batches.
        assert_eq!(tracker.record_inflate(&[0x100]), []);
        assert_eq!(tracker.record_inflate(&[0x102]), []);
        assert_eq!(tracker.record_inflate(&[0x101]), []);
        assert_eq!(tracker.record_inflate(&[0x103]), [(0x100u64 << 12, 16384)]);
        // Duplicate inflate of already-reclaimed page does not emit again.
        assert_eq!(tracker.record_inflate(&[0x103]), []);

        // Deflating one 4 KiB sub-page clears its bit so re-inflating reclaims again.
        tracker.record_deflate(&[0x101]);
        assert_eq!(tracker.record_inflate(&[0x101]), [(0x100u64 << 12, 16384)]);

        // Unaligned 256-PFN batch boundary: boundary sub-pages are saved and
        // reclaimed once the neighboring batch supplies the missing sub-pages.
        let batch1: Vec<u32> = (534145..=534400).rev().collect();
        let runs1 = tracker.record_inflate(&batch1);
        assert_eq!(runs1, [(534148u64 << 12, 63 * 16384)]);
        let runs2 = tracker.record_inflate(&[534144, 534401, 534402, 534403]);
        assert_eq!(runs2, [(534144u64 << 12, 16384), (534400u64 << 12, 16384)]);

        // Deflating all tracked pages frees chunks cleanly.
        let mut all = vec![0x100, 0x101, 0x102, 0x103, 534144, 534401, 534402, 534403];
        all.extend(534145..=534400);
        tracker.record_deflate(&all);
        assert!(tracker.chunks.is_empty());

        // Out-of-RAM PFNs are ignored and allocate zero tracker chunks.
        let ram_size = 64 << 20;
        let base_pfn = (super::super::mem::RAM_BASE >> 12) as u32;
        assert_eq!(tracker.record_inflate_in_ram(&[0, 1, 2, 3, u32::MAX - 3, u32::MAX], ram_size), []);
        assert!(tracker.chunks.is_empty());
        assert_eq!(
            tracker.record_inflate_in_ram(&[base_pfn, base_pfn + 1, base_pfn + 2, base_pfn + 3], ram_size),
            [(u64::from(base_pfn) << 12, 16384)]
        );
    }

    /// Test-first regression check (P0-4): a blocking host call in a device's
    /// `handle_queue` must not stall vCPU `QUEUE_NOTIFY`, IRQ status/ack reads
    /// or writes on the same device, unrelated devices, or teardown.
    #[test]
    fn async_virtio_mmio_does_not_block_vcpu_or_irq_and_tears_down_cleanly() {
        use std::sync::Condvar;
        use std::time::{Duration, Instant};

        struct TestIrqSink {
            level: AtomicBool,
            raises: std::sync::atomic::AtomicUsize,
        }
        impl IrqSink for TestIrqSink {
            fn set_level(&self, level: bool) {
                self.level.store(level, Ordering::SeqCst);
                if level {
                    self.raises.fetch_add(1, Ordering::SeqCst);
                }
            }
        }

        struct BlockingFakeDev {
            entered: Arc<(Mutex<bool>, Condvar)>,
            release: Arc<(Mutex<bool>, Condvar)>,
            reset_called: Arc<AtomicBool>,
        }
        impl VirtioDevice for BlockingFakeDev {
            fn device_id(&self) -> u32 {
                26
            }
            fn device_features(&self) -> u64 {
                VIRTIO_F_VERSION_1
            }
            fn num_queues(&self) -> usize {
                1
            }
            fn reset(&mut self) {
                self.reset_called.store(true, Ordering::SeqCst);
            }
            fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool {
                if queue_idx != 0 {
                    return false;
                }
                let Some(head) = q.pop_avail(mem) else {
                    return false;
                };
                {
                    let mut g = self.entered.0.lock().unwrap();
                    *g = true;
                    self.entered.1.notify_all();
                }
                {
                    let mut r = self.release.0.lock().unwrap();
                    while !*r {
                        r = self.release.1.wait(r).unwrap();
                    }
                }
                q.push_used(mem, head, 4);
                true
            }
        }

        let mem = Arc::new(GuestMemory::new_for_test(64 * 1024));
        let sink = Arc::new(TestIrqSink {
            level: AtomicBool::new(false),
            raises: std::sync::atomic::AtomicUsize::new(0),
        });
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let reset_called = Arc::new(AtomicBool::new(false));
        let dev = BlockingFakeDev {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            reset_called: Arc::clone(&reset_called),
        };
        let async_dev = AsyncVirtioMmio::spawn_with_sink(
            "test-async-virtio",
            0x0a00_0000,
            0x200,
            sink.clone() as Arc<dyn IrqSink>,
            Arc::clone(&mem),
            dev,
            false,
        )
        .unwrap();

        // Set up queue 0 in GuestMemory.
        let desc_gpa = super::super::mem::RAM_BASE + 0x1000;
        let avail_gpa = super::super::mem::RAM_BASE + 0x2000;
        let used_gpa = super::super::mem::RAM_BASE + 0x3000;
        async_dev.mmio_write(0x030, 4, 0); // QUEUE_SEL = 0
        async_dev.mmio_write(0x038, 4, 8); // QUEUE_NUM = 8
        async_dev.mmio_write(0x080, 4, desc_gpa);
        async_dev.mmio_write(0x084, 4, desc_gpa >> 32);
        async_dev.mmio_write(0x090, 4, avail_gpa);
        async_dev.mmio_write(0x094, 4, avail_gpa >> 32);
        async_dev.mmio_write(0x0a0, 4, used_gpa);
        async_dev.mmio_write(0x0a4, 4, used_gpa >> 32);
        async_dev.mmio_write(0x044, 4, 1); // QUEUE_READY = 1
        async_dev.mmio_write(0x070, 4, VIRTIO_STATUS_DRIVER_OK as u64);

        // Publish descriptor 0 in avail ring.
        mem.write_u16(avail_gpa + 4, 0).unwrap();
        mem.write_u16(avail_gpa + 2, 1).unwrap();

        // 1. QUEUE_NOTIFY must return well within 10 ms while handle_queue blocks.
        let t0 = Instant::now();
        async_dev.mmio_write(0x050, 4, 0);
        assert!(t0.elapsed() < Duration::from_millis(10), "QUEUE_NOTIFY blocked: {:?}", t0.elapsed());

        // Wait until worker is actively blocked inside handle_queue.
        {
            let mut g = entered.0.lock().unwrap();
            let (g2, res) = entered.1.wait_timeout_while(g, Duration::from_secs(1), |v| !*v).unwrap();
            g = g2;
            assert!(!res.timed_out() && *g, "worker never entered handle_queue");
        }

        // 2. While worker is blocked, IRQ status/ack and a second notify on the
        //    SAME device must all return immediately without blocking on device lock.
        let t_irq = Instant::now();
        assert_eq!(async_dev.mmio_read(0x060, 4), 0);
        async_dev.mmio_write(0x064, 4, IRQ_VRING as u64);
        async_dev.mmio_write(0x050, 4, 0);
        assert_eq!(async_dev.mmio_read(0x070, 4), VIRTIO_STATUS_DRIVER_OK as u64);
        assert!(t_irq.elapsed() < Duration::from_millis(10), "MMIO blocked while worker busy: {:?}", t_irq.elapsed());

        // 3. Unblock worker -> used ring advances and IRQ_VRING is raised, then ACK clears it.
        {
            let mut r = release.0.lock().unwrap();
            *r = true;
            release.1.notify_all();
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        while async_dev.mmio_read(0x060, 4) == 0 {
            assert!(Instant::now() < deadline, "worker did not raise IRQ_VRING after unblocking");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(async_dev.mmio_read(0x060, 4), IRQ_VRING as u64);
        assert!(sink.level.load(Ordering::SeqCst));
        assert_eq!(mem.read_u16(used_gpa + 2), Some(1));
        async_dev.mmio_write(0x064, 4, IRQ_VRING as u64);
        assert_eq!(async_dev.mmio_read(0x060, 4), 0);
        assert!(!sink.level.load(Ordering::SeqCst));

        // 4. Concurrent device reset (0x070 = 0) racing with an in-flight
        //    worker completion must drain the work, clear IRQ/status, and never
        //    observe a stale post-reset IRQ.
        *entered.0.lock().unwrap() = false;
        *release.0.lock().unwrap() = false;
        mem.write_u16(avail_gpa + 4 + 2, 1).unwrap();
        mem.write_u16(avail_gpa + 2, 2).unwrap();
        let async_dev = Arc::new(async_dev);
        async_dev.mmio_write(0x050, 4, 0);
        {
            let g = entered.0.lock().unwrap();
            let (g2, res) = entered.1.wait_timeout_while(g, Duration::from_secs(1), |v| !*v).unwrap();
            assert!(!res.timed_out() && *g2, "worker never entered handle_queue for reset test");
        }
        let reset_dev = Arc::clone(&async_dev);
        let reset_thread = thread::spawn(move || {
            reset_dev.mmio_write(0x070, 4, 0);
        });
        // Give reset thread a moment to block on `mmio`, then release worker.
        thread::sleep(Duration::from_millis(10));
        {
            let mut r = release.0.lock().unwrap();
            *r = true;
            release.1.notify_all();
        }
        reset_thread.join().unwrap();
        assert!(reset_called.load(Ordering::SeqCst));
        assert_eq!(async_dev.mmio_read(0x070, 4), 0);
        assert_eq!(async_dev.mmio_read(0x060, 4), 0, "stale IRQ must never fire after reset");
        assert!(!sink.level.load(Ordering::SeqCst), "SPI line must stay low after reset");

        // 5. Teardown while worker is actively blocked finishes cleanly once I/O releases.
        *entered.0.lock().unwrap() = false;
        *release.0.lock().unwrap() = false;
        async_dev.mmio_write(0x030, 4, 0);
        async_dev.mmio_write(0x038, 4, 8);
        async_dev.mmio_write(0x080, 4, desc_gpa);
        async_dev.mmio_write(0x084, 4, desc_gpa >> 32);
        async_dev.mmio_write(0x090, 4, avail_gpa);
        async_dev.mmio_write(0x094, 4, avail_gpa >> 32);
        async_dev.mmio_write(0x0a0, 4, used_gpa);
        async_dev.mmio_write(0x0a4, 4, used_gpa >> 32);
        async_dev.mmio_write(0x044, 4, 1);
        async_dev.mmio_write(0x070, 4, VIRTIO_STATUS_DRIVER_OK as u64);
        mem.write_u16(avail_gpa + 4, 0).unwrap();
        mem.write_u16(avail_gpa + 2, 1).unwrap();
        async_dev.mmio_write(0x050, 4, 0);
        {
            let g = entered.0.lock().unwrap();
            let (g2, res) = entered.1.wait_timeout_while(g, Duration::from_secs(1), |v| !*v).unwrap();
            assert!(!res.timed_out() && *g2, "worker never entered handle_queue for teardown test");
        }
        let rel = Arc::clone(&release);
        let unblocker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(15));
            let mut r = rel.0.lock().unwrap();
            *r = true;
            rel.1.notify_all();
        });
        let t_stop = Instant::now();
        async_dev.join();
        unblocker.join().unwrap();
        assert!(t_stop.elapsed() < Duration::from_millis(300), "teardown took {:?}", t_stop.elapsed());
    }

    /// The disk's and the shared folders' work runs on this thread.
    #[test]
    fn the_worker_runs_at_the_class_it_was_given() {
        use crate::qos::{FAST, ORDINARY, class_here};

        struct NoIrq;
        impl IrqSink for NoIrq {
            fn set_level(&self, _level: bool) {}
        }
        struct ClassDev(std::sync::mpsc::Sender<u32>);
        impl VirtioDevice for ClassDev {
            fn device_id(&self) -> u32 {
                26
            }
            fn device_features(&self) -> u64 {
                VIRTIO_F_VERSION_1
            }
            fn num_queues(&self) -> usize {
                1
            }
            fn handle_queue(&mut self, _: usize, _: &mut VirtQueue, _: &GuestMemory) -> bool {
                self.0.send(class_here()).unwrap();
                false
            }
        }

        for (fast_cores, class) in [(true, FAST), (false, ORDINARY)] {
            let (tx, rx) = std::sync::mpsc::channel();
            let mem = Arc::new(GuestMemory::new_for_test(64 * 1024));
            let dev = AsyncVirtioMmio::spawn_with_sink("test-class", 0, 0x200, Arc::new(NoIrq), mem, ClassDev(tx), fast_cores).unwrap();
            dev.mmio_write(0x050, 4, 0);
            assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(5)), Ok(class), "fast_cores {fast_cores}");
        }
    }

    #[test]
    fn virtqueue_bounds_descriptor_chains_and_checked_ring_offsets() {
        use crate::hvf::RAM_BASE;
        let mem = GuestMemory::new_for_test(64 * 1024);

        // 1. Huge single descriptor (u32::MAX) and overflowing multi-descriptor chains
        //    must be rejected before allocating any buffer.
        let huge = [Desc { addr: RAM_BASE, len: u32::MAX, flags: 0, next: 0 }];
        assert!(read_chain_bounded(&huge, &mem, 64 * 1024, false).is_none());
        let overflow_sum = vec![Desc { addr: RAM_BASE, len: u32::MAX, flags: 0, next: 0 }; 512];
        assert!(read_chain_bounded(&overflow_sum, &mem, 64 * 1024, false).is_none());

        // 2. Valid bounded chain reads accurately, and skip_write_descs ignores writable ones.
        mem.write_bytes(RAM_BASE, b"hello").unwrap();
        mem.write_bytes(RAM_BASE + 16, b"world").unwrap();
        let valid = [
            Desc { addr: RAM_BASE, len: 5, flags: 0, next: 1 },
            Desc { addr: RAM_BASE + 8, len: u32::MAX, flags: VRING_DESC_F_WRITE, next: 2 },
            Desc { addr: RAM_BASE + 16, len: 5, flags: 0, next: 0 },
        ];
        assert_eq!(read_chain_bounded(&valid, &mem, 64, true).as_deref(), Some(&b"helloworld"[..]));
        assert!(read_chain_bounded(&valid, &mem, 9, true).is_none());

        // 3. Wrapping guest ring addresses near u64::MAX must never overflow-panic.
        let mut q = VirtQueue::new_for_test(16, u64::MAX - 4, u64::MAX - 1, u64::MAX - 1);
        assert_eq!(q.pop_avail(&mem), None);
        assert!(q.collect_chain(&mem, 0).is_empty());
        q.push_used(&mem, 0, 0);
    }
}
