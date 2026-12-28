//! Where the guest's memory really is: what the Mac holds of it, against what
//! the balloon gave back. For `GET /kiri/debug/memory` and the engine's log.
//!
//! The guest gives memory back in 4 KiB pages and macOS frees only whole 16 KiB
//! pages, so the balloon's size alone does not say what the Mac got.

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use super::mem::{GuestMemory, HOST_PAGE_SIZE, RAM_BASE};

/// Per 16 MiB of guest address space: four bits per host page, one for each
/// guest page the balloon holds. The key is the address over 16 MiB.
pub(super) type BalloonMap = HashMap<u32, Box<[u8; 512]>>;

/// Read from the Mac in pieces, so macOS never locks the whole RAM at once.
const PIECE: usize = 256 << 20;

/// All sizes in bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryView {
    pub ram: u64,
    /// What it costs the Mac: pages with contents, in memory or swapped out.
    /// `footprint --vmObjectDirty` shows the same. Without that option it
    /// leaves out what only the guest wrote, and `phys_footprint` counts pages
    /// twice that both the guest and Kiri touched.
    pub held: u64,
    /// The part of `held` that macOS compressed or swapped out.
    pub swapped: u64,
    /// Free to take but still there: macOS removes these when it needs them.
    pub reclaimable: u64,
    /// The balloon's size, in guest pages.
    pub balloon: u64,
    /// The part of `held` the balloon gave back in host pages it has only a
    /// part of, so macOS cannot free them.
    pub stuck: u64,
    /// The part of `held` the balloon has whole, so macOS should have freed it.
    pub missed: u64,
    /// Totals since the VM booted.
    pub returned_total: u64,
    pub return_calls: u64,
    pub return_errors: u64,
}

/// What `mincore` says about one host page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostPage {
    Absent,
    Held,
    Swapped,
    /// In memory without contents worth keeping: `MADV_FREE` pages.
    Reclaimable,
}

fn host_page(flags: u8) -> HostPage {
    let has = |f: libc::c_int| i32::from(flags) & f != 0;
    if has(libc::MINCORE_INCORE) {
        if has(libc::MINCORE_MODIFIED | libc::MINCORE_MODIFIED_OTHER) { HostPage::Held } else { HostPage::Reclaimable }
    } else if has(MINCORE_PAGED_OUT) {
        HostPage::Swapped
    } else {
        HostPage::Absent
    }
}

/// `<sys/mman.h>`; the libc crate leaves it out.
const MINCORE_PAGED_OUT: libc::c_int = 0x20;

/// Host pages in one entry of the balloon's map.
const CHUNK: usize = 1024;
const _: () = assert!(RAM_BASE % (CHUNK * HOST_PAGE_SIZE) as u64 == 0);

/// Adds up `flags`, one `mincore` byte per host page from `RAM_BASE` on.
fn count(flags: &[u8], map: &BalloonMap) -> MemoryView {
    let page = HOST_PAGE_SIZE as u64;
    let mut v = MemoryView { ram: flags.len() as u64 * page, ..Default::default() };
    for (n, flags) in flags.chunks(CHUNK).enumerate() {
        let gpa = RAM_BASE + n as u64 * CHUNK as u64 * page;
        let chunk = map.get(&((gpa >> 24) as u32));
        for (i, &f) in flags.iter().enumerate() {
            // The four guest pages of this host page.
            let bits = chunk.map_or(0, |c| (c[i >> 1] >> ((i & 1) * 4)) & 0x0f);
            let given = u64::from(bits.count_ones()) * (page / 4);
            v.balloon += given;
            match host_page(f) {
                HostPage::Absent => continue,
                HostPage::Reclaimable => {
                    v.reclaimable += page;
                    continue;
                }
                HostPage::Held => {}
                HostPage::Swapped => v.swapped += page,
            }
            v.held += page;
            if bits == 0x0f {
                v.missed += page;
            } else {
                v.stuck += given;
            }
        }
    }
    v
}

/// Reads macOS's page states and joins them with the balloon's pages, `map`
/// taken just before. A page that moves between the two readings can be counted
/// on the wrong side. Takes 80 to 140 ms for a busy VM of 4 GiB on an M4.
pub(super) fn view(mem: &GuestMemory, map: &BalloonMap) -> std::io::Result<MemoryView> {
    let mut flags = vec![0u8; mem.size() / HOST_PAGE_SIZE];
    for (i, piece) in flags.chunks_mut(PIECE / HOST_PAGE_SIZE).enumerate() {
        let at = (mem.base_addr() + i * PIECE) as *mut libc::c_void;
        // SAFETY: the range is inside guest RAM and `piece` has a byte for each of its pages.
        if unsafe { libc::mincore(at, piece.len() * HOST_PAGE_SIZE, piece.as_mut_ptr().cast()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(MemoryView {
        returned_total: mem.reclaimed_bytes.load(Ordering::Relaxed),
        return_calls: mem.reclaim_calls.load(Ordering::Relaxed),
        return_errors: mem.reclaim_errors.load(Ordering::Relaxed),
        ..count(&flags, map)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELD: u8 = 0x85;
    const FREED: u8 = 0x81;
    const NEVER: u8 = 0x80;
    const SWAPPED: u8 = 0xa0;
    const PAGE: u64 = HOST_PAGE_SIZE as u64;

    /// The balloon holds these parts (bits) of the first host pages of RAM.
    fn map(parts: &[u8]) -> BalloonMap {
        let mut chunk = Box::new([0u8; 512]);
        for (i, bits) in parts.iter().enumerate() {
            chunk[i >> 1] |= bits << ((i & 1) * 4);
        }
        BalloonMap::from([((RAM_BASE >> 24) as u32, chunk)])
    }

    #[test]
    fn a_partly_returned_host_page_is_stuck_and_a_whole_one_still_held_is_missed() {
        // Held and in use, three quarters stuck, whole but still held, whole and freed, a part never used.
        let v = count(&[HELD, HELD, HELD, FREED, NEVER], &map(&[0, 0b0111, 0b1111, 0b1111, 0b0011]));
        assert_eq!(
            v,
            MemoryView {
                ram: 5 * PAGE,
                held: 3 * PAGE,
                reclaimable: PAGE,
                balloon: 2 * PAGE + 3 * PAGE / 4 + PAGE / 2,
                stuck: 3 * PAGE / 4,
                missed: PAGE,
                ..Default::default()
            }
        );
    }

    #[test]
    fn swapped_pages_still_cost_the_mac() {
        let v = count(&[SWAPPED, SWAPPED], &map(&[0, 0b1111]));
        assert_eq!((v.held, v.swapped, v.missed), (2 * PAGE, 2 * PAGE, PAGE));
    }

    #[test]
    fn each_16_mib_uses_its_own_part_of_the_map() {
        let flags = [HELD; CHUNK + 1];
        assert_eq!(count(&flags, &map(&[0b1111])).balloon, PAGE);
        let second = BalloonMap::from([((RAM_BASE >> 24) as u32 + 1, map(&[0b1111]).into_values().next().unwrap())]);
        assert_eq!(count(&flags, &second).balloon, PAGE);
        assert_eq!(count(&flags[..CHUNK], &second).balloon, 0);
    }

    /// The real call: written memory is held, `MADV_FREE` memory is not, untouched memory is absent.
    #[test]
    fn macos_reports_written_freed_and_untouched_memory() {
        const LEN: usize = 8 << 20;
        let mem = GuestMemory::new_for_test(4 * LEN);
        mem.write_bytes(RAM_BASE, &vec![1; 2 * LEN]).unwrap();
        for off in (LEN..2 * LEN).step_by(HOST_PAGE_SIZE) {
            // SAFETY: one host page inside the test's own mapping.
            assert_eq!(unsafe { libc::madvise((mem.base_addr() + off) as *mut libc::c_void, HOST_PAGE_SIZE, libc::MADV_FREE) }, 0);
        }
        let v = view(&mem, &BalloonMap::new()).unwrap();
        assert_eq!((v.ram, v.held, v.balloon), (4 * LEN as u64, LEN as u64, 0));
        assert!(v.reclaimable <= LEN as u64, "{v:?}");
    }
}
