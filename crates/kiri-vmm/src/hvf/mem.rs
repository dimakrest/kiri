//! Guest physical memory management and live macOS host page reclaim.

use std::ffi::c_void;
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::Duration;

use super::ffi::{
    HV_ALLOCATE_DEFAULT, HV_MEMORY_EXEC, HV_MEMORY_READ, HV_MEMORY_WRITE, MADV_FREE, MADV_FREE_REUSABLE,
    hv_err, hv_return_t, hv_vm_allocate, hv_vm_deallocate, hv_vm_map, hv_vm_unmap,
};

pub const RAM_BASE: u64 = 0x8000_0000;
pub const HOST_PAGE_SIZE: usize = 16384;
pub const DEFAULT_RECLAIM_MODE: ReclaimMode = ReclaimMode::UnmapFree;
const REMAP_RETRIES: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocKind {
    Mmap,
    HvAllocate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReclaimMode {
    None,
    MadvFree,
    MadvFreeReusable,
    UnmapReusable,
    UnmapFree,
    RemapZero,
}

#[derive(Debug)]
pub struct GuestMemory {
    base_ptr: *mut u8,
    size: usize,
    alloc_kind: AllocKind,
    reclaim_mode: ReclaimMode,
    /// False only for unit-test `GuestMemory::new_for_test` allocations that
    /// have no stage-2 Hypervisor mapping.
    mapped: bool,
    /// Serializes `hv_vm_unmap` / host page reclaim / `hv_vm_map`.
    remap_lock: Mutex<()>,
    /// Held for reading while a device copies to or from guest RAM, and for writing
    /// while `free_host_pages` has a range set to no access, where a copy would crash.
    host_access: RwLock<()>,
    /// Set once if a reclaim unmap cannot be mapped back into the guest.
    fatal: OnceLock<String>,
    pub reclaimed_bytes: AtomicU64,
    pub reclaim_calls: AtomicU64,
    pub reclaim_errors: AtomicU64,
}

// SAFETY: `base_ptr` points to a fixed guest RAM allocation kept mapped for the
// lifetime of `GuestMemory`; guest vCPUs and device threads access guest RAM
// concurrently through shared-memory semantics.
unsafe impl Send for GuestMemory {}
unsafe impl Sync for GuestMemory {}

impl GuestMemory {
    pub fn new(size_bytes: usize, alloc_kind: AllocKind, reclaim_mode: ReclaimMode) -> io::Result<Self> {
        let size = (size_bytes + HOST_PAGE_SIZE - 1) & !(HOST_PAGE_SIZE - 1);
        let base_ptr = match alloc_kind {
            AllocKind::Mmap => {
                // SAFETY: anonymous private mapping, 16 KiB aligned by macOS.
                let p = unsafe {
                    libc::mmap(
                        ptr::null_mut(),
                        size,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANON,
                        -1,
                        0,
                    )
                };
                if p == libc::MAP_FAILED {
                    return Err(io::Error::last_os_error());
                }
                p.cast::<u8>()
            }
            AllocKind::HvAllocate => {
                let mut p: *mut c_void = ptr::null_mut();
                // SAFETY: valid out-pointer; size is a multiple of HOST_PAGE_SIZE.
                hv_err("hv_vm_allocate", unsafe { hv_vm_allocate(&mut p, size, HV_ALLOCATE_DEFAULT) })?;
                p.cast::<u8>()
            }
        };

        let map_res = hv_err("hv_vm_map", unsafe {
            hv_vm_map(
                base_ptr.cast::<c_void>(),
                RAM_BASE,
                size,
                HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
            )
        });
        if let Err(e) = map_res {
            unsafe {
                match alloc_kind {
                    AllocKind::Mmap => {
                        libc::munmap(base_ptr.cast::<c_void>(), size);
                    }
                    AllocKind::HvAllocate => {
                        let _ = hv_vm_deallocate(base_ptr.cast::<c_void>(), size);
                    }
                }
            }
            return Err(e);
        }

        Ok(Self {
            base_ptr,
            size,
            alloc_kind,
            reclaim_mode,
            mapped: true,
            remap_lock: Mutex::new(()),
            host_access: RwLock::new(()),
            fatal: OnceLock::new(),
            reclaimed_bytes: AtomicU64::new(0),
            reclaim_calls: AtomicU64::new(0),
            reclaim_errors: AtomicU64::new(0),
        })
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(size_bytes: usize) -> Self {
        let size = (size_bytes + HOST_PAGE_SIZE - 1) & !(HOST_PAGE_SIZE - 1);
        // SAFETY: anonymous private mapping for host-only unit tests (no hv_vm_map).
        let p = unsafe {
            libc::mmap(
                ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(p, libc::MAP_FAILED, "mmap failed in GuestMemory::new_for_test");
        Self {
            base_ptr: p.cast::<u8>(),
            size,
            alloc_kind: AllocKind::Mmap,
            reclaim_mode: ReclaimMode::None,
            mapped: false,
            remap_lock: Mutex::new(()),
            host_access: RwLock::new(()),
            fatal: OnceLock::new(),
            reclaimed_bytes: AtomicU64::new(0),
            reclaim_calls: AtomicU64::new(0),
            reclaim_errors: AtomicU64::new(0),
        }
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn base_addr(&self) -> usize {
        self.base_ptr as usize
    }

    pub fn fatal_error(&self) -> Option<&str> {
        self.fatal.get().map(String::as_str)
    }

    #[inline]
    pub fn contains_ipa(&self, ipa: u64) -> bool {
        ipa_in_ram(ipa, self.size)
    }

    /// Waits for any in-flight `hv_vm_unmap` / `hv_vm_map` reclaim window to
    /// finish before classifying a guest RAM fault on another vCPU.
    pub fn wait_for_reclaim(&self) {
        let _g = self.remap_lock.lock().unwrap_or_else(|e| e.into_inner());
    }

    #[inline]
    pub fn gpa_to_ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        let off = gpa.checked_sub(RAM_BASE)?;
        let off = usize::try_from(off).ok()?;
        let end = off.checked_add(len)?;
        if end > self.size {
            return None;
        }
        // SAFETY: `off..end` is strictly within `self.size`.
        Some(unsafe { self.base_ptr.add(off) })
    }

    pub fn write_bytes(&self, gpa: u64, data: &[u8]) -> io::Result<()> {
        let dst = self
            .gpa_to_ptr(gpa, data.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("guest write out of bounds: {gpa:#x}+{}", data.len())))?;
        let _access = self.host_access.read().unwrap_or_else(|e| e.into_inner());
        // SAFETY: bounds checked above; `data` does not overlap guest RAM.
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len()) };
        Ok(())
    }

    pub fn read_bytes(&self, gpa: u64, out: &mut [u8]) -> io::Result<()> {
        let src = self
            .gpa_to_ptr(gpa, out.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("guest read out of bounds: {gpa:#x}+{}", out.len())))?;
        let _access = self.host_access.read().unwrap_or_else(|e| e.into_inner());
        // SAFETY: bounds checked above.
        unsafe { ptr::copy_nonoverlapping(src, out.as_mut_ptr(), out.len()) };
        Ok(())
    }

    pub fn read_u16(&self, gpa: u64) -> Option<u16> {
        let mut b = [0u8; 2];
        self.read_bytes(gpa, &mut b).ok()?;
        Some(u16::from_le_bytes(b))
    }

    pub fn write_u16(&self, gpa: u64, v: u16) -> Option<()> {
        self.write_bytes(gpa, &v.to_le_bytes()).ok()
    }

    pub fn read_u32(&self, gpa: u64) -> Option<u32> {
        let mut b = [0u8; 4];
        self.read_bytes(gpa, &mut b).ok()?;
        Some(u32::from_le_bytes(b))
    }

    pub fn write_u32(&self, gpa: u64, v: u32) -> Option<()> {
        self.write_bytes(gpa, &v.to_le_bytes()).ok()
    }

    pub fn read_u64(&self, gpa: u64) -> Option<u64> {
        let mut b = [0u8; 8];
        self.read_bytes(gpa, &mut b).ok()?;
        Some(u64::from_le_bytes(b))
    }

    /// Gives the host pages of a range the guest no longer has mapped back to macOS.
    fn free_host_pages(&self, hva: *mut c_void, len: usize) -> bool {
        // Call MADV_FREE one 16 KiB host page at a time: XNU's multi-page
        // vm_object_deactivate_pages clears modified bits via the host pmap
        // and skips pages dirtied only through the guest stage-2 pmap,
        // whereas single-page calls clear the physical page's dirty bit.
        let advised = advise_free_each_page(hva as usize, len, |page_addr, page_len| {
            // SAFETY: the caller passes a page-aligned range inside guest RAM.
            unsafe { libc::madvise(page_addr as *mut c_void, page_len, MADV_FREE) == 0 }
        });
        // Pages this process wrote or read for a device stay mapped here, and phys_footprint
        // counts them until macOS needs the memory. Taking access away for a moment drops
        // those mappings.
        let _no_access = self.host_access.write().unwrap_or_else(|e| e.into_inner());
        // SAFETY: as above.
        let dropped = unsafe { libc::mprotect(hva, len, libc::PROT_NONE) == 0 };
        // SAFETY: as above.
        if unsafe { libc::mprotect(hva, len, libc::PROT_READ | libc::PROT_WRITE) } != 0 {
            let err = io::Error::last_os_error();
            let _ = self.fatal.set(format!("failed to restore access to guest memory {hva:p}+{len:#x}: {err}"));
            return false;
        }
        advised && dropped
    }

    fn map_back(&self, hva: *mut c_void, aligned_gpa: u64, aligned_len: usize, mode: &str) -> bool {
        match remap_with_retries(|| unsafe {
            hv_vm_map(hva, aligned_gpa, aligned_len, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC)
        }) {
            Ok(()) => true,
            Err(rc) => {
                let detail = hv_err("hv_vm_map", rc).unwrap_err();
                let _ = self.fatal.set(format!(
                    "failed to remap guest memory {aligned_gpa:#x}+{aligned_len:#x} during {mode} reclaim: {detail}"
                ));
                false
            }
        }
    }

    /// Reclaims a guest-reported free range `[gpa, gpa + len)` back to macOS,
    /// trimming inward to 16 KiB host page boundaries so adjacent live pages
    /// are never touched.
    pub fn reclaim(&self, gpa: u64, len: usize) {
        if self.reclaim_mode == ReclaimMode::None || len < HOST_PAGE_SIZE || self.fatal.get().is_some() {
            return;
        }
        let Some(off) = gpa.checked_sub(RAM_BASE).and_then(|o| usize::try_from(o).ok()) else {
            return;
        };
        let Some(end) = off.checked_add(len) else {
            return;
        };
        if end > self.size {
            return;
        }
        // Align inward to 16 KiB host page boundaries.
        let Some((aligned_start, aligned_len)) = align_inward(off, len, HOST_PAGE_SIZE) else {
            return;
        };
        // SAFETY: `aligned_start..aligned_end` is inside `self.size` and 16 KiB aligned.
        let hva = unsafe { self.base_ptr.add(aligned_start) }.cast::<c_void>();
        let aligned_gpa = RAM_BASE + aligned_start as u64;

        let ok = match self.reclaim_mode {
            ReclaimMode::None => true,
            ReclaimMode::MadvFree => unsafe { libc::madvise(hva, aligned_len, MADV_FREE) == 0 },
            ReclaimMode::MadvFreeReusable => unsafe { libc::madvise(hva, aligned_len, MADV_FREE_REUSABLE) == 0 },
            ReclaimMode::UnmapReusable => {
                let _g = self.remap_lock.lock().unwrap_or_else(|e| e.into_inner());
                unsafe {
                    if hv_vm_unmap(aligned_gpa, aligned_len) != 0 {
                        false
                    } else {
                        let advised = libc::madvise(hva, aligned_len, MADV_FREE_REUSABLE) == 0;
                        let mapped = self.map_back(hva, aligned_gpa, aligned_len, "unmap-reusable");
                        advised && mapped
                    }
                }
            }
            ReclaimMode::UnmapFree => {
                let _g = self.remap_lock.lock().unwrap_or_else(|e| e.into_inner());
                unsafe {
                    if hv_vm_unmap(aligned_gpa, aligned_len) != 0 {
                        false
                    } else {
                        let advised = self.free_host_pages(hva, aligned_len);
                        let mapped = self.map_back(hva, aligned_gpa, aligned_len, "unmap-free");
                        advised && mapped
                    }
                }
            }
            ReclaimMode::RemapZero => {
                if self.alloc_kind != AllocKind::Mmap {
                    false
                } else {
                    let _g = self.remap_lock.lock().unwrap_or_else(|e| e.into_inner());
                    unsafe {
                        if hv_vm_unmap(aligned_gpa, aligned_len) != 0 {
                            false
                        } else {
                            let p = libc::mmap(
                                hva,
                                aligned_len,
                                libc::PROT_READ | libc::PROT_WRITE,
                                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                                -1,
                                0,
                            );
                            if p == libc::MAP_FAILED {
                                let err = io::Error::last_os_error();
                                let _ = self.fatal.set(format!(
                                    "failed to remap host backing {aligned_gpa:#x}+{aligned_len:#x} during remap-zero reclaim: {err}"
                                ));
                                false
                            } else {
                                self.map_back(hva, aligned_gpa, aligned_len, "remap-zero")
                            }
                        }
                    }
                }
            }
        };

        if ok {
            self.reclaimed_bytes.fetch_add(aligned_len as u64, Ordering::Relaxed);
            self.reclaim_calls.fetch_add(1, Ordering::Relaxed);
        } else {
            self.reclaim_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Issues `advise` one `HOST_PAGE_SIZE` (16 KiB) page at a time across
/// `[base, base + len)` without coalescing into a multi-page call.
fn advise_free_each_page<F>(base: usize, len: usize, mut advise: F) -> bool
where
    F: FnMut(usize, usize) -> bool,
{
    let mut all_ok = true;
    for page_off in (0..len).step_by(HOST_PAGE_SIZE) {
        all_ok &= advise(base + page_off, HOST_PAGE_SIZE);
    }
    all_ok
}

/// Checks whether a guest physical address falls inside guest RAM `[RAM_BASE, RAM_BASE + size)`.
#[inline]
pub fn ipa_in_ram(ipa: u64, ram_size: usize) -> bool {
    ipa >= RAM_BASE && ipa < RAM_BASE.saturating_add(ram_size as u64)
}

/// Retries `hv_vm_map` briefly after `hv_vm_unmap` in case of a transient failure.
fn remap_with_retries<F>(mut map_fn: F) -> Result<(), hv_return_t>
where
    F: FnMut() -> hv_return_t,
{
    let mut rc = 0;
    for attempt in 0..REMAP_RETRIES {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        rc = map_fn();
        if rc == 0 {
            return Ok(());
        }
    }
    Err(rc)
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        unsafe {
            if self.mapped {
                let _ = hv_vm_unmap(RAM_BASE, self.size);
            }
            match self.alloc_kind {
                AllocKind::Mmap => {
                    libc::munmap(self.base_ptr.cast::<c_void>(), self.size);
                }
                AllocKind::HvAllocate => {
                    let _ = hv_vm_deallocate(self.base_ptr.cast::<c_void>(), self.size);
                }
            }
        }
    }
}

/// Trims `[off, off + len)` inward to multiples of `page_size` so host page
/// reclaim never touches adjacent live guest pages.
fn align_inward(off: usize, len: usize, page_size: usize) -> Option<(usize, usize)> {
    let end = off.checked_add(len)?;
    let start = (off.checked_add(page_size - 1)?) & !(page_size - 1);
    let end = end & !(page_size - 1);
    (end > start).then_some((start, end - start))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_inward_never_expands_past_guest_range() {
        // Exact 2 MiB block aligned to 16 KiB
        assert_eq!(align_inward(0x20_0000, 0x20_0000, HOST_PAGE_SIZE), Some((0x20_0000, 0x20_0000)));
        // Unaligned 4 KiB-offset 32 KiB range -> trims to the single enclosed 16 KiB page
        assert_eq!(align_inward(4096, 32768, HOST_PAGE_SIZE), Some((16384, 16384)));
        // Range smaller than one full enclosed 16 KiB host page -> None
        assert_eq!(align_inward(4096, 16384, HOST_PAGE_SIZE), None);
        assert_eq!(align_inward(0, 12288, HOST_PAGE_SIZE), None);
    }

    #[test]
    fn remap_with_retries_recovers_transient_failure_and_reports_permanent_error() {
        let mut attempts = 0usize;
        let ok = remap_with_retries(|| {
            attempts += 1;
            if attempts < 3 { super::super::ffi::HV_BUSY } else { 0 }
        });
        assert_eq!(ok, Ok(()));
        assert_eq!(attempts, 3);

        let mut fail_attempts = 0usize;
        let err = remap_with_retries(|| {
            fail_attempts += 1;
            super::super::ffi::HV_NO_RESOURCES
        });
        assert_eq!(err, Err(super::super::ffi::HV_NO_RESOURCES));
        assert_eq!(fail_attempts, REMAP_RETRIES);
    }

    #[test]
    fn advise_free_each_page_issues_one_call_per_host_page() {
        let base = 0x1_0000_0000usize;
        let mut calls = Vec::new();
        let ok = advise_free_each_page(base, HOST_PAGE_SIZE * 3, |addr, len| {
            calls.push((addr, len));
            true
        });
        assert!(ok);
        assert_eq!(
            calls,
            [
                (base, HOST_PAGE_SIZE),
                (base + HOST_PAGE_SIZE, HOST_PAGE_SIZE),
                (base + HOST_PAGE_SIZE * 2, HOST_PAGE_SIZE),
            ]
        );

        // A failure on one page still advises remaining pages and reports false.
        let mut count = 0usize;
        let partial = advise_free_each_page(base, HOST_PAGE_SIZE * 3, |_, _| {
            count += 1;
            count != 2
        });
        assert!(!partial);
        assert_eq!(count, 3);
        assert_eq!(DEFAULT_RECLAIM_MODE, ReclaimMode::UnmapFree);
    }

    fn phys_footprint() -> u64 {
        // SAFETY: `info` is a plain C struct the call fills in for this process.
        unsafe {
            let mut info: libc::rusage_info_v2 = std::mem::zeroed();
            let rc = libc::proc_pid_rusage(libc::getpid(), libc::RUSAGE_INFO_V2, (&raw mut info).cast());
            assert_eq!(rc, 0);
            info.ri_phys_footprint
        }
    }

    #[test]
    fn freed_pages_the_host_wrote_leave_the_footprint() {
        const LEN: usize = 256 << 20;
        let mem = GuestMemory::new_for_test(LEN);
        let before = phys_footprint();
        let chunk = vec![7u8; 1 << 20];
        for off in (0..LEN).step_by(chunk.len()) {
            mem.write_bytes(RAM_BASE + off as u64, &chunk).unwrap();
        }
        assert!(phys_footprint() > before + (LEN as u64) * 3 / 4, "the writes must count first");
        assert!(mem.free_host_pages(mem.base_ptr.cast(), LEN));
        let after = phys_footprint();
        assert!(after < before + (LEN as u64) / 4, "still counted after the free: {} MiB", (after - before) >> 20);
        // The range stays usable: a guest that takes it back gets readable, writable memory.
        mem.write_bytes(RAM_BASE, &[9; 8]).unwrap();
        assert_eq!(mem.read_u64(RAM_BASE), Some(0x0909_0909_0909_0909));
    }

    #[test]
    fn device_access_during_a_free_does_not_crash() {
        const LEN: usize = 2 << 20;
        let mem = GuestMemory::new_for_test(LEN);
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            for _ in 0..3 {
                s.spawn(|| {
                    let mut buf = [0u8; 4096];
                    let mut i = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        let gpa = RAM_BASE + (i * 4096) % LEN as u64;
                        mem.write_bytes(gpa, &buf).unwrap();
                        mem.read_bytes(gpa, &mut buf).unwrap();
                        i += 1;
                    }
                });
            }
            for _ in 0..2000 {
                assert!(mem.free_host_pages(mem.base_ptr.cast(), LEN));
            }
            stop.store(true, Ordering::Relaxed);
        });
    }
}
