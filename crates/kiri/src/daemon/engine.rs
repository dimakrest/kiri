//! Containers, execs and images as the daemon tracks them.
//!
//! Container records are saved to `containers.json` on every change (except
//! `--rm` containers, which are gone by the time anyone could ask), so `docker
//! ps -a` survives a daemon restart. Every state change notifies one
//! condition variable, which is what `wait` blocks on.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use kiri_image::{Image, Store};
use kiri_proto::{Stream, run_flags};

use super::network::Networks;
use super::vmlink::{Event, LinkId, VmLink};

/// Dynamic memory: the VM boots with a ceiling, and the balloon keeps the
/// guest at what it uses plus proportional headroom, returning the rest to
/// macOS.
const MEMORY_HEADROOM_MIN: u64 = 512 << 20;
const MEMORY_HEADROOM_MAX: u64 = 2 << 30;
const MEMORY_FLOOR_IDLE: u64 = 256 << 20;
const MEMORY_FLOOR_ACTIVE_MIN: u64 = 1 << 30;
/// How much more the guest gets at once when it reports pressure.
const MEMORY_GROW: u64 = 1 << 30;
const MEMORY_SHRINK_STEP: u64 = 128 << 20;
const MEMORY_DEADBAND: u64 = 64 << 20;
/// Hold working-set peak this long after any grow, pressure event, or new peak
/// before decaying it gently.
const SHRINK_COOLDOWN: Duration = Duration::from_secs(60);
/// Ignore mild PSI stalls for this long after a shrink step: inflating the
/// balloon reclaims page cache, and that reclaim can stall a task itself, so a
/// stall right after a shrink is not evidence the guest needs the memory back.
/// A critical shortage (see [`PRESSURE_CRITICAL_AVAIL`]) or a full stall
/// (`mem_stall > 0`) still grows at once: `Event::Pressure` exists to beat the
/// 1 s stats loop to the OOM killer.
const SHRINK_SETTLE: Duration = Duration::from_secs(10);
/// `MemAvailable` under which a PSI stall grows the balloon even inside
/// `SHRINK_SETTLE` (or half the headroom, when that is larger): the guest is
/// close enough to the OOM killer that no heuristic may make it wait.
const PRESSURE_CRITICAL_AVAIL: u64 = 256 << 20;
const WS_PEAK_DECAY_INTERVAL: Duration = Duration::from_secs(5);
const WS_PEAK_DECAY_STEP: u64 = 64 << 20;
const BALLOON_LOG_STEP: u64 = 1 << 30;
const BALLOON_LOG_INTERVAL: Duration = Duration::from_secs(30);

/// Why the macOS memory balloon target sits at its current value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BalloonReason {
    Boot,
    Asleep,
    Disabled,
    MemoryKill,
    PsiStall,
    DemandGrowth,
    Ceiling,
    Cooldown,
    WsDecay,
    DeflationLag,
    Reclaim,
    LiveUsage,
    ActiveFloor,
    IdleFloor,
    MemoryMin,
}

impl BalloonReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            BalloonReason::Boot => "boot",
            BalloonReason::Asleep => "asleep",
            BalloonReason::Disabled => "disabled",
            BalloonReason::MemoryKill => "memory_kill",
            BalloonReason::PsiStall => "psi_stall",
            BalloonReason::DemandGrowth => "demand_growth",
            BalloonReason::Ceiling => "ceiling",
            BalloonReason::Cooldown => "cooldown",
            BalloonReason::WsDecay => "ws_decay",
            BalloonReason::DeflationLag => "deflation_lag",
            BalloonReason::Reclaim => "reclaim",
            BalloonReason::LiveUsage => "live_usage",
            BalloonReason::ActiveFloor => "active_floor",
            BalloonReason::IdleFloor => "idle_floor",
            BalloonReason::MemoryMin => "memory_min",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryStatus {
    pub balloon_bytes: Option<u64>,
    pub committed_bytes: Option<u64>,
    pub reason: Option<BalloonReason>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BalloonLogSnapshot {
    reason: BalloonReason,
    target: u64,
    at: std::time::Instant,
}

#[derive(Debug, Clone, Copy)]
struct BalloonStatusTracker {
    balloon_bytes: Option<u64>,
    committed_bytes: Option<u64>,
    reason: Option<BalloonReason>,
    last_log: Option<BalloonLogSnapshot>,
}

impl BalloonStatusTracker {
    fn for_boot(balloon_enabled: bool) -> Self {
        Self {
            balloon_bytes: cfg!(target_os = "macos").then_some(0),
            committed_bytes: None,
            reason: cfg!(target_os = "macos").then_some(if balloon_enabled { BalloonReason::Boot } else { BalloonReason::Disabled }),
            last_log: None,
        }
    }

    fn asleep() -> Self {
        Self {
            balloon_bytes: None,
            committed_bytes: None,
            reason: cfg!(target_os = "macos").then_some(BalloonReason::Asleep),
            last_log: None,
        }
    }

    fn snapshot(self) -> MemoryStatus {
        MemoryStatus {
            balloon_bytes: self.balloon_bytes,
            committed_bytes: self.committed_bytes,
            reason: self.reason,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BalloonLogEvent {
    reason: BalloonReason,
    prev_target: u64,
    target: u64,
    ceiling: u64,
    balloon: Option<u64>,
    used: u64,
    avail: u64,
    committed: Option<u64>,
    active_containers: usize,
}

fn should_log_balloon(prev: Option<BalloonLogSnapshot>, reason: BalloonReason, target: u64, now: std::time::Instant) -> bool {
    let Some(prev) = prev else {
        return reason != BalloonReason::Boot && reason != BalloonReason::Asleep;
    };
    if reason != prev.reason || target > prev.target {
        return true;
    }
    target != prev.target
        && (target.abs_diff(prev.target) >= BALLOON_LOG_STEP
            || now.saturating_duration_since(prev.at) >= BALLOON_LOG_INTERVAL)
}

fn emit_balloon_log(ev: BalloonLogEvent) {
    let committed_mib = ev.committed.map_or_else(|| "n/a".to_owned(), |c| (c >> 20).to_string());
    crate::diag::info!(
        "balloon target",
        reason = ev.reason.as_str(),
        target_mib = ev.target >> 20,
        prev_target_mib = ev.prev_target >> 20,
        ceiling_mib = ev.ceiling >> 20,
        balloon_mib = ev.balloon.unwrap_or(0) >> 20,
        used_mib = ev.used >> 20,
        avail_mib = ev.avail >> 20,
        committed_mib = committed_mib,
        containers = ev.active_containers,
    );
}

/// Proportional `MemAvailable` headroom `H(C) = (C / 4).clamp(512 MiB, 2 GiB)`.
fn memory_headroom(ceiling: u64) -> u64 {
    (ceiling / 4).clamp(MEMORY_HEADROOM_MIN, MEMORY_HEADROOM_MAX)
}

/// Whether a PSI stall at `avail` bytes of `MemAvailable`, with `mem_stall` the
/// guest's PSI `full avg10`, means a real shortage while the balloon shrank
/// `settling` (`SHRINK_SETTLE`) ago.
///
/// Under the headroom the balloon keeps, the guest is short. Inside the settle
/// window a stall is usually the shrink's own page-cache reclaim, so only a
/// stall that is clearly not mild counts: `MemAvailable` under
/// [`PRESSURE_CRITICAL_AVAIL`] (or half the headroom, whichever is larger), or
/// any full stall, which is the guest's own tasks waiting rather than the
/// balloon's reclaim.
fn pressure_is_shortage(ceiling: u64, avail: u64, mem_stall: u64, settling: bool) -> bool {
    let headroom = memory_headroom(ceiling);
    if avail >= headroom {
        return false;
    }
    let critical = PRESSURE_CRITICAL_AVAIL.max(headroom / 2);
    !settling || avail < critical || mem_stall > 0
}

/// Active vs idle memory floor `F(C)`, honoring optional `memory_min` (clamped
/// to `0..=ceiling`).
fn memory_floor(ceiling: u64, active_containers: usize, memory_min: u64) -> u64 {
    let base = if active_containers > 0 {
        (ceiling / 4).max(MEMORY_FLOOR_ACTIVE_MIN).min(ceiling)
    } else {
        MEMORY_FLOOR_IDLE.min(ceiling)
    };
    base.max(memory_min.min(ceiling))
}

/// Live non-available guest memory `U_live`, accounting for boot-time kernel
/// reserve, zone watermarks, uncharged kernel memory, and balloon lag.
fn live_memory_need(used: u64, mem_total: u64, mem_available: u64, balloon: Option<u64>, ceiling: u64) -> u64 {
    let reserved = if mem_total > 0 { ceiling.saturating_sub(mem_total) } else { 0 };
    let floor_need = used.saturating_add(reserved);
    match balloon {
        Some(b) if mem_total > 0 => ceiling.saturating_sub(b.saturating_add(mem_available)).max(floor_need),
        _ => floor_need,
    }
}

#[derive(Clone, Copy)]
struct BalloonPolicy {
    ceiling: u64,
    active_containers: usize,
    memory_min: u64,
}

impl BalloonPolicy {
    fn headroom(self) -> u64 {
        memory_headroom(self.ceiling)
    }

    fn floor(self) -> u64 {
        memory_floor(self.ceiling, self.active_containers, self.memory_min)
    }
}

#[derive(Clone, Copy)]
struct MemorySample {
    used: u64,
    mem_total: u64,
    mem_available: u64,
    balloon: Option<u64>,
    committed_as: Option<u64>,
    ws_peak: u64,
}

struct TargetComputation {
    next: Option<u64>,
    uncapped_want: u64,
    clamped_want: u64,
    min_target: u64,
}

fn next_memory_target_detail(sample: MemorySample, policy: BalloonPolicy, target: u64) -> TargetComputation {
    let _ = sample.committed_as;
    let ceiling = policy.ceiling;
    let headroom = policy.headroom();
    let floor = policy.floor();
    let u_live = live_memory_need(sample.used, sample.mem_total, sample.mem_available, sample.balloon, ceiling);
    let need = u_live.max(sample.ws_peak);
    let uncapped_want = need.saturating_add(headroom);
    let clamped_want = uncapped_want.clamp(floor, ceiling);
    let min_target = if sample.mem_total > 0 {
        match sample.balloon {
            Some(_) if sample.mem_available < headroom => target.min(ceiling),
            Some(_) => 0,
            None => target.min(ceiling).saturating_sub(sample.mem_available.saturating_sub(headroom)),
        }
    } else {
        0
    };
    let want = clamped_want.max(min_target);
    let next = if want < target { want.max(target.saturating_sub(MEMORY_SHRINK_STEP)) } else { want };
    TargetComputation {
        next: (next.abs_diff(target) >= MEMORY_DEADBAND).then_some(next),
        uncapped_want,
        clamped_want,
        min_target,
    }
}

/// The balloon's next target, in bytes, or None to leave it.
///
/// The guest keeps proportional `MemAvailable` headroom `H(C)` beyond
/// `need = max(U_live, ws_peak)`, covering the boot-time kernel reserve
/// (`ceiling` less `MemTotal`, mostly `struct page`), zone reclaim watermarks
/// and `lowmem_reserve`, uncharged kernel memory, container memory, and the
/// decayed working-set peak (#509, #608, #891, #1083). Unfaulted virtual
/// `Committed_AS` (Go/V8/JVM arenas, per-thread malloc arenas and stacks) sits
/// inside `MemAvailable` rather than adding a second multi-GiB floor above
/// `U_live + H(C)` (#1083).
///
/// When the guest reports its live balloon size (`balloon`), `ceiling` less
/// `balloon + mem_available` is the exact live non-available total, independent
/// of inflation or deflation lag while `mem_available` stays above zero.
/// Whenever `mem_available` is below `H(C)` (such as right after
/// `grow_memory()`, before the balloon finishes deflating, or with an older
/// agent that reports no balloon size), `target` is never shrunk. Shrinks in
/// 128 MiB steps, so the guest's caches go gradually, and grows at once.
#[cfg(test)]
fn next_memory_target(sample: MemorySample, policy: BalloonPolicy, target: u64) -> Option<u64> {
    next_memory_target_detail(sample, policy, target).next
}

/// How much memory the guest holds, in bytes, from a `Stats` sample.
fn estimate_used(stats: &kiri_proto::Stats, ceiling: u64, target: u64, host_rss: u64) -> u64 {
    if stats.mem_used_kib > 0 {
        // The agent's count: anonymous, shared and kernel memory from the
        // cgroup, which neither the page cache nor the balloon's own pages
        // get into.
        stats.mem_used_kib.saturating_mul(1024).saturating_add(host_rss)
    } else {
        // An agent from before that count: MemTotal minus MemAvailable, with
        // the balloon taken back out. Apple's balloon offers deflate-on-OOM,
        // so Linux counts its pages as used rather than shrinking MemTotal.
        // Without a live balloon reading, the balloon is guessed at
        // ceiling - target, which it only is once the guest has caught up.
        let apparent = stats.mem_total_kib.saturating_sub(stats.mem_available_kib).saturating_mul(1024);
        let balloon = stats.mem_balloon_kib.map_or_else(|| ceiling.saturating_sub(target), |k| k.saturating_mul(1024));
        apparent.saturating_sub(balloon)
    }
}

const FALLBACK_SHRINK_SETTLE_TICKS: u8 = 5;

enum PendingFallback {
    /// Waiting for an in-flight grow to show up in `MemAvailable` before the
    /// legacy (`mem_used_kib == 0`, no `mem_balloon_kib`) fallback may grow
    /// again.
    Grow { avail: u64, peak: u64 },
    /// Waiting for an in-flight shrink to show up in `MemAvailable` before the
    /// legacy fallback may shrink again.
    Shrink { avail: u64, expected_avail: u64, ticks: u8 },
}

#[derive(Default)]
struct BalloonState {
    last_target: Option<u64>,
    pending: Option<PendingFallback>,
    ws_peak: u64,
    hold_until: Option<std::time::Instant>,
    last_decay: Option<std::time::Instant>,
    last_reason: Option<BalloonReason>,
}

impl BalloonState {
    fn reset(&mut self) {
        self.last_target = None;
        self.pending = None;
        self.ws_peak = 0;
        self.hold_until = None;
        self.last_decay = None;
        self.last_reason = None;
    }

    #[cfg(test)]
    fn reason(&self) -> Option<BalloonReason> {
        self.last_reason
    }

    #[cfg(test)]
    fn next_target_at(
        &mut self,
        stats: &kiri_proto::Stats,
        used: u64,
        policy: BalloonPolicy,
        target: u64,
        pressure: bool,
        now: std::time::Instant,
    ) -> Option<u64> {
        self.next_target_with_reason(stats, used, policy, target, pressure, now).0
    }

    fn next_target_with_reason(
        &mut self,
        stats: &kiri_proto::Stats,
        used: u64,
        policy: BalloonPolicy,
        target: u64,
        pressure: bool,
        now: std::time::Instant,
    ) -> (Option<u64>, BalloonReason) {
        let ceiling = policy.ceiling;
        let headroom = policy.headroom();
        let mem_total = stats.mem_total_kib.saturating_mul(1024);
        let mem_available = stats.mem_available_kib.saturating_mul(1024);
        let balloon = stats.mem_balloon_kib.map(|k| k.saturating_mul(1024));
        let committed_as = stats.mem_committed_kib.map(|k| k.saturating_mul(1024));
        let legacy_fallback = stats.mem_used_kib == 0 && balloon.is_none() && mem_total > 0;
        let external_grow = self.last_target.is_some_and(|prev| target > prev);

        if legacy_fallback {
            // An external grow (e.g. `grow_memory()` on pressure) raised `target`
            // since the last poll: wait for deflation to show up in `MemAvailable`
            // before allowing the target-derived fallback to grow again.
            if external_grow {
                self.pending = Some(PendingFallback::Grow { avail: mem_available, peak: mem_available });
            }

            match self.pending {
                Some(PendingFallback::Grow { avail, mut peak }) => {
                    if mem_available > peak {
                        peak = mem_available;
                    }
                    let recovered = mem_available >= headroom
                        || (peak >= avail.saturating_add(MEMORY_DEADBAND)
                            && mem_available.saturating_add(MEMORY_DEADBAND) <= peak);
                    self.pending = (!recovered).then_some(PendingFallback::Grow { avail, peak });
                }
                Some(PendingFallback::Shrink { avail, expected_avail, ticks }) => {
                    let settled = mem_available < headroom
                        || mem_available <= expected_avail.saturating_add(MEMORY_DEADBAND)
                        || mem_available >= avail.saturating_add(MEMORY_DEADBAND)
                        || ticks >= FALLBACK_SHRINK_SETTLE_TICKS;
                    self.pending = (!settled).then_some(PendingFallback::Shrink {
                        avail,
                        expected_avail,
                        ticks: ticks.saturating_add(1),
                    });
                }
                None => {}
            }
        } else {
            self.pending = None;
        }

        let u_live = live_memory_need(used, mem_total, mem_available, balloon, ceiling).min(ceiling);
        let peak_cap = ceiling.saturating_sub(headroom);
        let capped_live = u_live.min(peak_cap);

        // Hold working-set peak for `SHRINK_COOLDOWN` after any grow, pressure
        // event, or new peak, then decay gently (at most 64 MiB per 5 s).
        // `ws_peak` is capped at `ceiling - headroom` so `ws_peak + headroom`
        // cannot sit above `ceiling` and delay deflation after a startup spike (#1083).
        // During legacy fallback deflation lag (`PendingFallback::Grow`),
        // `used` is temporarily inflated by `ceiling - target`, so don't raise
        // `ws_peak` from that lag reading.
        let legacy_grow_lag = legacy_fallback && matches!(self.pending, Some(PendingFallback::Grow { .. }));
        if external_grow || pressure {
            self.ws_peak = self.ws_peak.max(target.min(ceiling).saturating_sub(headroom));
            self.hold_until = Some(now + SHRINK_COOLDOWN);
            self.last_decay = None;
        }
        if !legacy_grow_lag && (capped_live > self.ws_peak || (peak_cap > 0 && u_live >= peak_cap)) {
            self.ws_peak = self.ws_peak.max(capped_live);
            self.hold_until = Some(now + SHRINK_COOLDOWN);
            self.last_decay = None;
        }
        if !legacy_grow_lag && self.ws_peak > capped_live {
            if let Some(hold_until) = self.hold_until {
                if now >= hold_until {
                    let decay_from = self.last_decay.map_or(hold_until, |t| t.max(hold_until));
                    let elapsed = now.saturating_duration_since(decay_from);
                    let steps = (elapsed.as_nanos() / WS_PEAK_DECAY_INTERVAL.as_nanos()) as u64;
                    if steps > 0 {
                        let drop = steps.saturating_mul(WS_PEAK_DECAY_STEP);
                        if self.ws_peak.saturating_sub(drop) <= capped_live {
                            self.ws_peak = capped_live;
                            self.last_decay = Some(now);
                        } else {
                            self.ws_peak -= drop;
                            let next_anchor = u32::try_from(steps)
                                .ok()
                                .and_then(|s| WS_PEAK_DECAY_INTERVAL.checked_mul(s))
                                .and_then(|d| decay_from.checked_add(d))
                                .unwrap_or(now);
                            self.last_decay = Some(next_anchor);
                        }
                    }
                }
            }
        }

        let sample = MemorySample {
            used,
            mem_total,
            mem_available,
            balloon: if legacy_fallback { None } else { balloon },
            committed_as,
            ws_peak: self.ws_peak,
        };
        let mut comp = next_memory_target_detail(sample, policy, target);
        let raw_next = comp.next;
        let next = if legacy_fallback {
            match (raw_next, &self.pending) {
                (Some(n), Some(PendingFallback::Grow { .. })) if n > target => None,
                (Some(n), Some(PendingFallback::Shrink { .. })) if n < target => None,
                (next, _) => next,
            }
        } else {
            raw_next
        };
        let legacy_held = legacy_fallback && raw_next != next;
        comp.next = next;

        if let Some(n) = next {
            if n > target {
                if capped_live.saturating_add(headroom) > target {
                    self.ws_peak = self.ws_peak.max(capped_live);
                }
                self.hold_until = Some(now + SHRINK_COOLDOWN);
                self.last_decay = None;
            }
            if legacy_fallback {
                self.pending = if n > target {
                    Some(PendingFallback::Grow { avail: mem_available, peak: mem_available })
                } else {
                    Some(PendingFallback::Shrink {
                        avail: mem_available,
                        expected_avail: mem_available.saturating_sub(target.saturating_sub(n)),
                        ticks: 0,
                    })
                };
            }
        }
        let reason = self.classify_reason(policy, target, pressure, external_grow, legacy_held, capped_live, comp, now);
        self.last_reason = Some(reason);
        self.last_target = Some(next.unwrap_or(target));
        (next, reason)
    }

    #[allow(clippy::too_many_arguments)]
    fn classify_reason(
        &self,
        policy: BalloonPolicy,
        target: u64,
        pressure: bool,
        external_grow: bool,
        legacy_held: bool,
        capped_live: u64,
        comp: TargetComputation,
        now: std::time::Instant,
    ) -> BalloonReason {
        let ceiling = policy.ceiling;
        let floor = policy.floor();
        if pressure {
            return BalloonReason::PsiStall;
        }
        if external_grow {
            return BalloonReason::DemandGrowth;
        }
        if legacy_held || (comp.clamped_want < target && comp.min_target > comp.clamped_want) {
            return BalloonReason::DeflationLag;
        }
        if comp.next.is_some_and(|n| n > target) {
            return BalloonReason::DemandGrowth;
        }
        let live_want = capped_live.saturating_add(policy.headroom()).clamp(floor, ceiling);
        let settled = comp.next.unwrap_or(target);
        let ws_holding = self.ws_peak > capped_live
            && comp.clamped_want >= live_want.saturating_add(MEMORY_DEADBAND)
            && settled >= live_want.saturating_add(MEMORY_DEADBAND);
        if comp.next.is_some_and(|n| n < target) {
            return if ws_holding && comp.clamped_want.saturating_add(MEMORY_SHRINK_STEP) >= target {
                BalloonReason::WsDecay
            } else {
                BalloonReason::Reclaim
            };
        }
        if ws_holding {
            return if self.hold_until.is_some_and(|h| now < h) {
                BalloonReason::Cooldown
            } else {
                BalloonReason::WsDecay
            };
        }
        if settled >= ceiling && comp.uncapped_want >= ceiling {
            return BalloonReason::Ceiling;
        }
        if comp.uncapped_want <= floor {
            let base_floor = memory_floor(ceiling, policy.active_containers, 0);
            return if policy.memory_min.min(ceiling) > base_floor {
                BalloonReason::MemoryMin
            } else if policy.active_containers > 0 {
                BalloonReason::ActiveFloor
            } else {
                BalloonReason::IdleFloor
            };
        }
        BalloonReason::LiveUsage
    }
}

/// What a request that needs the VM gets while Kiri is stopped (Stop in
/// the window, the tray or the menu bar): only Start ends that.
pub const STOPPED: &str = "Kiri is stopped: run `kiri start`, or press Start in the Kiri window, to run containers again";
/// What one gets while the daemon shuts down (WSL or Windows stopping it,
/// a restart, an update): not a Stop, so nothing to press; the next
/// command reaches the engine that comes up after it (#93).
pub const SHUTTING: &str = "Kiri's engine is shutting down: run the command again in a moment";

/// The file that keeps "stopped" across engine restarts.
fn stopped_marker() -> Option<std::path::PathBuf> {
    super::state_dir().ok().map(|d| d.join("stopped"))
}

/// The VM's memory ceiling: `KIRI_MEMORY_MIB`, else Settings → Resources,
/// else half the Mac's RAM up to 8 GiB.
pub fn memory_ceiling() -> u64 {
    if let Some(mib) = std::env::var("KIRI_MEMORY_MIB").ok().and_then(|v| v.parse::<u64>().ok()) {
        return mib << 20;
    }
    if let Some(mib) = resources()["memory_mib"].as_u64() {
        return (mib << 20).clamp(1 << 30, physical_memory());
    }
    (physical_memory() / 2).clamp(2 << 30, 8 << 30)
}

/// The VM's CPUs: `KIRI_CPUS`, else Settings → Resources, else 2. On
/// Linux there is no VM: containers run on the host's kernel, on every CPU
/// the engine may use, and that is the count (`docker info` NCPU).
pub fn vm_cpus() -> usize {
    let max = max_cpus();
    if cfg!(target_os = "linux") {
        return max;
    }
    std::env::var("KIRI_CPUS").ok().and_then(|v| v.parse().ok()).or_else(|| resources()["cpus"].as_u64().map(|c| c as usize)).unwrap_or(2).clamp(1, max)
}

/// The Mac's CPUs, the most the VM can have. On Linux the CPUs the engine
/// may run on, counted as dockerd counts them for NCPU (Go's
/// runtime.NumCPU: the affinity mask, not a cgroup's CPU quota).
pub fn max_cpus() -> usize {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: cpu_set_t is plain data; sched_getaffinity fills it.
        let n = unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) == 0 { libc::CPU_COUNT(&set) } else { 0 }
        };
        if n > 0 {
            return n as usize;
        }
    }
    std::thread::available_parallelism().map_or(2, std::num::NonZero::get)
}

/// What Settings → Resources saved, read at each boot: `{"cpus", "memory_mib", "disk_gb"}`.
pub fn resources_path() -> Option<std::path::PathBuf> {
    super::state_dir().ok().map(|d| d.join("vm.json"))
}

pub fn resources() -> serde_json::Value {
    resources_path().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(serde_json::Value::Null)
}

/// Parses a boolean environment flag (`1`/`on`/`true`/`yes` or `0`/`off`/`false`/`no`).
pub fn parse_bool_env(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "on" | "true" | "yes" => Some(true),
        "0" | "off" | "false" | "no" => Some(false),
        _ => None,
    }
}

/// Parses a macOS VM backend value (`"auto"`, `"vz"`, or `"hvf"`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn parse_vmm_setting(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Some("auto"),
        "vz" => Some("vz"),
        "hvf" => Some("hvf"),
        _ => None,
    }
}

/// Configured `"vmm"` backend from `vm.json`, if present.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn vm_vmm_config() -> Option<&'static str> {
    resources()["vmm"].as_str().and_then(parse_vmm_setting)
}

/// Explicit `KIRI_VMM` override from the environment, if valid.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn vmm_env() -> Option<&'static str> {
    std::env::var("KIRI_VMM").ok().as_deref().and_then(parse_vmm_setting)
}

/// Where the daemon's active VMM backend preference comes from (`"env"`, `"config"`, or `"default"`).
pub fn vmm_backend_source() -> &'static str {
    if !cfg!(target_os = "macos") {
        return "default";
    }
    if vmm_env().is_some() {
        "env"
    } else if vm_vmm_config().is_some() {
        "config"
    } else {
        "default"
    }
}

/// Configured `shared_nat` from `vm.json`, if present.
pub fn vm_shared_nat_config() -> Option<bool> {
    resources()["shared_nat"].as_bool()
}

/// Explicit `KIRI_SHARED_NAT` override from the environment, if valid.
pub fn shared_nat_env() -> Option<bool> {
    std::env::var("KIRI_SHARED_NAT").ok().and_then(|v| parse_bool_env(&v))
}

pub fn shared_nat_for(env: Option<&str>, configured: Option<bool>) -> bool {
    env.and_then(parse_bool_env).or(configured).unwrap_or(true)
}

/// Whether the macOS VM attaches `VZNATNetworkDeviceAttachment` (`KIRI_SHARED_NAT`,
/// else `vm.json`'s `shared_nat`, else `true`). Setting this to `false` avoids
/// starting macOS `InternetSharing` (#383, #350).
pub fn shared_nat() -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let env = std::env::var("KIRI_SHARED_NAT").ok();
    shared_nat_for(env.as_deref(), vm_shared_nat_config())
}

/// Configured `userspace_nat` from `vm.json`, if present (#1467).
pub fn vm_userspace_nat_config() -> Option<bool> {
    resources()["userspace_nat"].as_bool()
}

/// Explicit `KIRI_USERSPACE_NAT` override from the environment, if valid.
pub fn userspace_nat_env() -> Option<bool> {
    std::env::var("KIRI_USERSPACE_NAT").ok().and_then(|v| parse_bool_env(&v))
}

/// Resolves effective `(shared_nat, userspace_nat)` for VM boot:
/// userspace NAT (and the native HVF backend, which always runs `usernet.rs`)
/// replaces macOS shared NAT (`InternetSharing` / `vmnet`).
pub fn effective_nat_modes(shared_nat_cfg: bool, userspace_nat_cfg: bool, hvf_active: bool) -> (bool, bool) {
    let userspace = userspace_nat_cfg || hvf_active;
    let shared = shared_nat_cfg && !userspace;
    (shared, userspace)
}

/// Whether the macOS VM's network card sits behind Kiri's own userspace NAT
/// rather than shared NAT (`KIRI_USERSPACE_NAT`, else `vm.json`'s
/// `userspace_nat`, else `false`). The VM then has `eth0` without
/// InternetSharing: nothing claims the Mac's port 53, and UDP gets out as TCP
/// does (#1467). When on, it takes the place of shared NAT either way.
pub fn userspace_nat() -> bool {
    cfg!(target_os = "macos") && userspace_nat_env().or_else(vm_userspace_nat_config).unwrap_or(false)
}

/// Configured `nested_virtualization` from `vm.json`, if present (#1437).
pub fn vm_nested_virtualization_config() -> Option<bool> {
    resources()["nested_virtualization"].as_bool()
}

/// Explicit `KIRI_NESTED_VIRTUALIZATION` override from the environment, if valid.
pub fn nested_virtualization_env() -> Option<bool> {
    std::env::var("KIRI_NESTED_VIRTUALIZATION").ok().and_then(|v| parse_bool_env(&v))
}

pub fn nested_virtualization_for(env: Option<&str>, configured: Option<bool>) -> bool {
    env.and_then(parse_bool_env).or(configured).unwrap_or(false)
}

/// Whether nested virtualization (`/dev/kvm` in the macOS VM) is configured
/// (`KIRI_NESTED_VIRTUALIZATION`, else `vm.json`'s `nested_virtualization`,
/// else `false`).
pub fn nested_virtualization() -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let env = std::env::var("KIRI_NESTED_VIRTUALIZATION").ok();
    nested_virtualization_for(env.as_deref(), vm_nested_virtualization_config())
}

/// Whether this host supports nested virtualization for the VM.
pub fn nested_virtualization_supported() -> bool {
    kiri_vmm::nested_virtualization_supported()
}

/// Explanation when nested virtualization is unsupported on this host.
pub fn nested_virtualization_unsupported_reason() -> &'static str {
    kiri_vmm::nested_virtualization_unsupported_reason()
}

/// Configured `fast_cores` from `vm.json`, if present.
pub fn vm_fast_cores_config() -> Option<bool> {
    resources()["fast_cores"].as_bool()
}

/// Explicit `KIRI_FAST_CORES` override from the environment, if valid.
#[cfg(target_os = "macos")]
pub fn fast_cores_env() -> Option<bool> {
    std::env::var("KIRI_FAST_CORES").ok().and_then(|v| parse_bool_env(&v))
}

pub fn fast_cores_for(env: Option<&str>, configured: Option<bool>) -> bool {
    env.and_then(parse_bool_env).or(configured).unwrap_or(true)
}

/// Whether the hvf backend's vCPU and device threads ask macOS for the
/// performance cores (`KIRI_FAST_CORES`, else `vm.json`'s `fast_cores`, else
/// `true`). When off, macOS moves much of the VM's work to the efficiency
/// cores while other programs are busy.
pub fn fast_cores() -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let env = std::env::var("KIRI_FAST_CORES").ok();
    fast_cores_for(env.as_deref(), vm_fast_cores_config())
}

/// The most swap Settings → Resources offers, in MiB.
pub const MAX_SWAP_MIB: u64 = 16 << 10;

/// The VM's swap file on its data disk, in MiB (#326): `KIRI_SWAP_MIB`,
/// else Settings → Resources (`vm.json`'s `swap_mib`), else 1 GiB, as
/// Docker Desktop has. 0 is no swap.
pub fn vm_swap_mib() -> u64 {
    swap_mib_for(std::env::var("KIRI_SWAP_MIB").ok().as_deref(), resources()["swap_mib"].as_u64())
}

pub fn swap_mib_for(env: Option<&str>, configured: Option<u64>) -> u64 {
    env.and_then(|v| v.trim().parse().ok()).or(configured).unwrap_or(1024).min(MAX_SWAP_MIB)
}

/// Configured `balloon` from `vm.json`, if present.
pub fn vm_balloon_config() -> Option<bool> {
    resources()["balloon"].as_bool()
}

/// Configured `memory_min_mib` from `vm.json`, if present.
pub fn vm_memory_min_mib_config() -> Option<u64> {
    resources()["memory_min_mib"].as_u64()
}

/// Whether dynamic memory ballooning is enabled given `KIRI_NO_BALLOON` and
/// `vm.json`'s `balloon` setting (defaults to `true`).
pub fn balloon_enabled_for(no_balloon_env: Option<&str>, configured: Option<bool>) -> bool {
    if let Some(raw) = no_balloon_env {
        match parse_bool_env(raw) {
            Some(no_balloon) => return !no_balloon,
            None if !raw.trim().is_empty() => return false,
            None => {}
        }
    }
    configured.unwrap_or(true)
}

/// Whether the macOS VM dynamically adjusts its memory balloon
/// (`KIRI_NO_BALLOON`, else `vm.json`'s `balloon`, else `true`).
pub fn balloon_enabled() -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    match std::env::var_os("KIRI_NO_BALLOON") {
        Some(v) => match v.to_str() {
            Some(s) => balloon_enabled_for(Some(s), vm_balloon_config()),
            None => false,
        },
        None => balloon_enabled_for(None, vm_balloon_config()),
    }
}

/// Effective minimum memory floor in bytes from optional `memory_min_mib` in
/// `vm.json`, clamped to `0..=ceiling`.
pub fn memory_min_bytes_for(configured_mib: Option<u64>, ceiling: u64) -> u64 {
    configured_mib.map_or(0, |mib| mib.saturating_mul(1 << 20).min(ceiling))
}

/// Effective minimum memory floor in bytes for `ceiling`, read from `vm.json`.
pub fn memory_min_bytes(ceiling: u64) -> u64 {
    memory_min_bytes_for(vm_memory_min_mib_config(), ceiling)
}

/// The VM's persistent data disk size from `vm.json`, if valid.
pub fn vm_disk_gb_config() -> Option<u64> {
    resources()["disk_gb"]
        .as_u64()
        .filter(|&gb| crate::guest::disk::size_bytes(gb).is_ok())
}

/// The VM's effective data disk size in GiB: `KIRI_DISK_GB`, else
/// Settings → Resources (`vm.json`), else 64 GiB; never below the current
/// `data.img` size.
pub fn vm_disk_gb() -> u64 {
    let env_os = std::env::var_os("KIRI_DISK_GB");
    let env_str = env_os.as_ref().and_then(|v| v.to_str());
    crate::guest::disk::effective_gb(env_str, vm_disk_gb_config(), crate::guest::disk::current_gb())
}

pub fn physical_memory_bytes() -> u64 {
    physical_memory()
}

#[cfg(target_os = "macos")]
fn physical_memory() -> u64 {
    let mut ram: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: sysctlbyname writes a u64 into `ram`.
    unsafe { libc::sysctlbyname(c"hw.memsize".as_ptr(), (&mut ram as *mut u64).cast(), &mut len, std::ptr::null_mut(), 0) };
    ram
}

/// This process's resident memory, in bytes: on a Linux host the daemon runs
/// beside its containers, so it counts in what Kiri holds.
#[cfg(not(target_os = "macos"))]
fn self_rss() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    let pages: u64 = statm.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
    // SAFETY: sysconf takes no pointers.
    pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(0) as u64
}

#[cfg(target_os = "macos")]
fn self_rss() -> u64 {
    0
}

#[cfg(not(target_os = "macos"))]
fn physical_memory() -> u64 {
    let info = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    info.lines().find_map(|l| l.strip_prefix("MemTotal:")).and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok()).map_or(4 << 30, |k| k << 10)
}

/// Docker's restart backoff: 100 ms doubling, capped at one minute.
const RESTART_BASE: Duration = Duration::from_millis(100);
const RESTART_CAP: Duration = Duration::from_secs(60);

fn restart_backoff(attempt: u32) -> Duration {
    RESTART_BASE.saturating_mul(1 << attempt.min(10)).min(RESTART_CAP)
}

/// A VM up this long before it crashed starts the crash backoff over, as
/// Docker resets a container's restart delay after 10 s of running.
const VM_STABLE: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Start {
    User,
    Restart,
    DaemonRestart,
    /// Held by Stop, or by a VM that did not boot: Start or `retry_held`.
    Held,
    VmRecovery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Created,
    Running,
    Exited,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Created => "created",
            Status::Running => "running",
            Status::Exited => "exited",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestartPolicy {
    /// `no`, `always`, `unless-stopped` or `on-failure`.
    pub name: String,
    pub max_retries: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    pub image: String,
    pub image_id: String,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub user: String,
    pub auto_remove: bool,
    pub network_mode: String,
    pub labels: serde_json::Value,
    #[serde(default)]
    pub tty: bool,
    #[serde(default)]
    pub open_stdin: bool,
    #[serde(default)]
    pub restart: RestartPolicy,
    /// Initial terminal size (rows, cols), from `HostConfig.ConsoleSize`.
    #[serde(default)]
    pub console_size: Option<(u16, u16)>,
    /// Extra names on its network (`--network-alias`, Compose service names).
    #[serde(default)]
    pub aliases: Vec<String>,
    /// `--add-host` lines for /etc/hosts, already as `ip name`.
    #[serde(default)]
    pub extra_hosts: Vec<String>,
    /// `-p` bindings.
    #[serde(default)]
    pub ports: Vec<super::ports::Binding>,
    /// Port/protocol keys the image or `--expose` declares.
    #[serde(default, deserialize_with = "deserialize_exposed")]
    pub exposed: Vec<String>,
    /// Bind mounts as the guest takes them: `source\ttarget\tflags`, where
    /// `source` is a path inside the VM.
    #[serde(default)]
    pub mounts: Vec<String>,
    /// Layers the mounts use besides the rootfs's (CRI image volumes):
    /// kept unpacked and stored while the container exists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volume_layers: Vec<String>,
    /// For `inspect`: Docker's `Mounts` entries.
    #[serde(default)]
    pub mount_info: Vec<serde_json::Value>,
    /// For `inspect`: HostConfig's `Binds`, `Mounts` and `Tmpfs` as create
    /// gave them, and `Volumes` (Config's, with the image's VOLUME lines).
    /// Null for a container saved before they were kept (#610).
    #[serde(default)]
    pub mount_request: serde_json::Value,
    /// Named volumes it uses (kept while it exists), and the anonymous ones
    /// created for it (deleted with it on `--rm` or `rm -v`).
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub anon_volumes: Vec<String>,
    /// `--privileged`.
    #[serde(default)]
    pub privileged: bool,
    /// `--memory`, `--cpus`, `--cpu-shares`, `--pids-limit`; `docker update` changes them.
    #[serde(default)]
    pub limits: Limits,
    /// `--cap-add` / `--cap-drop` applied to Docker's default set, one bit
    /// per capability; 0 means the default set.
    #[serde(default)]
    pub caps: u64,
    /// `--cap-add`/`--cap-drop` as given, for inspect.
    #[serde(default)]
    pub cap_add: Vec<String>,
    #[serde(default)]
    pub cap_drop: Vec<String>,
    /// `--security-opt` entries as given.
    #[serde(default)]
    pub security_opt: Vec<String>,
    /// The `seccomp=<profile>` is a CRI Localhost profile, installed as
    /// runc installs one: with `SECCOMP_FILTER_FLAG_SPEC_ALLOW` only when its
    /// `flags` list it. A Docker profile, the default filter and the host
    /// boundary keep it always.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub seccomp_flags_as_listed: bool,
    /// `--read-only`.
    #[serde(default)]
    pub readonly_rootfs: bool,
    /// `--hostname`; empty means the short container id, as Docker does.
    #[serde(default)]
    pub hostname: String,
    /// `--stop-signal` (image STOPSIGNAL); SIGTERM if not set.
    #[serde(default)]
    pub stop_signal: Option<u32>,
    /// `--stop-timeout`, seconds (-1: wait for ever); the stop request's own wins.
    #[serde(default)]
    pub stop_timeout: Option<i64>,
    /// `Config.Healthcheck` merged over the image's, as inspect shows it.
    #[serde(default)]
    pub healthcheck: Option<super::health::Healthcheck>,
    /// `Config.Shell` (or the image's SHELL) for `CMD-SHELL` healthchecks.
    #[serde(default)]
    pub shell: Vec<String>,
    /// `--init` (`HostConfig.Init`): a small init as PID 1 that forwards
    /// signals and reaps zombies.
    #[serde(default)]
    pub init: Option<bool>,
    /// Networks beyond `network_mode` (`docker network connect`, Compose):
    /// name and aliases on it.
    #[serde(default)]
    pub extra_networks: Vec<ExtraNetwork>,
    /// `--log-driver` / `--log-opt`; containers from before it have the default.
    #[serde(default)]
    pub log_config: super::logfile::LogConfig,
    /// `--ip` / Compose `ipv4_address` on `network_mode`; empty for any.
    #[serde(default)]
    pub ipv4_address: String,
    /// `--ip6` / Compose `ipv6_address` on `network_mode`; empty for any.
    #[serde(default)]
    pub ipv6_address: String,
    /// `--mac-address` on `network_mode`; empty for the kernel's choice.
    #[serde(default)]
    pub mac_address: String,
    /// `network_mode` is `none` because the container has no attached network
    /// (`docker network disconnect` from its last network or from `none`
    /// itself), not because it is currently attached to the `none` network:
    /// it starts with only loopback as `--network none` does, inspect shows
    /// `{}` under `NetworkSettings.Networks`, and it can be connected to a
    /// network, which then becomes its first. Records from before it read false.
    #[serde(default)]
    pub left_all_networks: bool,
    /// `--dns`, `--dns-search`, `--dns-option`.
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub dns_search: Vec<String>,
    #[serde(default)]
    pub dns_options: Vec<String>,
    /// `--domainname`.
    #[serde(default)]
    pub domainname: String,
    /// `--link` / Compose `links`: /etc/hosts entries for these containers.
    #[serde(default)]
    pub links: Vec<Link>,
    /// HostConfig's Ulimits, Sysctls, Devices, DeviceCgroupRules and
    /// GroupAdd as given; see [`super::hostopts`].
    #[serde(default)]
    pub host_opts: serde_json::Value,
    /// A containerd task's container: which namespace and container record
    /// it runs for. Such a container is not Docker's: `docker ps`, its
    /// events and its lookups do not see it, and it is never saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Owner>,
    /// A CRI pod's container: the namespaces it shares with its pod's
    /// holder (the network one through `network_mode`
    /// `container:ctrd:<holder>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<PodJoin>,
    /// A CRI pod's holder: no program runs (`run_flags::PAUSE`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pause: bool,
    /// CRI pod sandbox ID carried in `net_opts::POD_ID` for keeper-scoped `Run`
    /// requests (Pieces 3o-1, 3b-2b, 3b-2c).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_id: Option<String>,
    /// Pinned pod network namespace path (`/run/netns/kiri-<pod-id>`) carried
    /// in `net_opts::NETNS_PATH` for node-mode pod holders (Pieces 4c, 3b-2b).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netns_path: Option<String>,
    /// `--volumes-from` as given, for inspect; the mounts it brought are in
    /// `mounts` and `mount_info` with the others.
    #[serde(default)]
    pub volumes_from: Vec<String>,
    /// `--pid`: empty for a PID namespace of its own, `host`, or
    /// `container:<full id>`.
    #[serde(default)]
    pub pid_mode: String,
    /// WSL 2 distro that created this container (`Caller::Wsl` or the engine's
    /// own WSL distro on `Caller::Host`), when created in WSL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wsl_distro: Option<String>,
    /// SELinux process and mount labels (`ProcessLabel`, `MountLabel` in inspect)
    /// assigned when the container was created on an SELinux host.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub process_label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mount_label: String,
}

/// Normalizes an ExposedPorts key (`"53"`, `"53/UDP"`, `"132/sctp"`) to
/// `"<port>/<lowercase-proto>"`, ignoring port 0 and malformed entries.
pub(super) fn normalize_exposed_key(key: &str) -> Option<String> {
    let (port, proto) = key.split_once('/').unwrap_or((key, "tcp"));
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    if port == 0 || proto.is_empty() || !proto.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(format!("{port}/{}", proto.to_ascii_lowercase()))
}

/// Older containers.json records stored only TCP port numbers.
fn deserialize_exposed<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Port {
        Key(String),
        Tcp(u16),
    }

    let mut ports: Vec<String> = Option::<Vec<Port>>::deserialize(deserializer)?
        .unwrap_or_default()
        .into_iter()
        .filter_map(|port| match port {
            Port::Key(key) => normalize_exposed_key(&key),
            Port::Tcp(0) => None,
            Port::Tcp(port) => Some(format!("{port}/tcp")),
        })
        .collect();
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// What a CRI pod's container joins of other containers' namespaces, by
/// engine id: the holder's IPC and UTS, and a PID namespace (the holder's
/// for a pod-wide one, another container's for a target one).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodJoin {
    pub ipc: Option<String>,
    pub uts: Option<String>,
    pub pid: Option<String>,
}

/// Who a containerd task's container belongs to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    pub namespace: String,
    pub id: String,
}

/// The containerd task service's view of its containers: their output and
/// their exits, which Docker's logs and events do not get.
pub trait OwnedHooks: Send + Sync {
    /// Output of a task's init (`id` its engine id) or of an exec in it
    /// (`id` the exec's).
    fn output(&self, id: &str, stream: Stream, data: &[u8]);
    fn exited(&self, engine_id: &str, owner: &Owner, code: i32, oom: bool);
    fn exec_exited(&self, exec_id: &str, owner: &Owner, code: i32);
}

/// vsock port the guest dials for containerd's API: containers that mount
/// its socket (crates/kiri-init/src/linux/peerio.rs).
pub const CONTAINERD_API_PORT: u32 = 1037;

/// Prefix of the lookup key for a task's container: `ctrd:<engine id>`.
/// Docker names cannot hold a colon, so no Docker key ever matches one.
pub const OWNED_KEY: &str = "ctrd:";

/// One `--link name:alias`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    /// The linked container's id, and its name when the link was made.
    pub id: String,
    pub name: String,
    pub alias: String,
}

/// cgroup limits as saved with a container; see [`kiri_proto::Limits`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub memory_max: u64,
    /// Docker's signed CpuQuota: a negative value removes the limit.
    pub cpu_quota: i64,
    pub cpu_period: u32,
    pub cpu_weight: u32,
    pub pids_max: u32,
    /// With a zero guest limit, inspect returns 0 after an explicit reset
    /// and null for a container created without a limit (including old records).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pids_limit_cleared: bool,
    #[serde(default)]
    pub shm_size: u64,
    /// `--cpu-shares` as asked for, which `inspect` reports back; the
    /// kernel gets `cpu_weight`. 0 when not set, or saved before 0.3.0.
    #[serde(default)]
    pub cpu_shares: u64,
    /// `--memory-swap`, as Docker's `HostConfig.MemorySwap`: memory plus
    /// swap in bytes, -1 for no swap limit, 0 for none given.
    #[serde(default)]
    pub memory_swap: i64,
    /// `--cpus` in nanoseconds (`HostConfig.NanoCpus`), 0 when CPU limits
    /// were not set via `NanoCpus` or after `--cpu-quota=-1` clears it.
    #[serde(default)]
    pub nano_cpus: i64,
}

impl Limits {
    pub fn pids_limit(&self) -> Option<u32> {
        (self.pids_max != 0 || self.pids_limit_cleared).then_some(self.pids_max)
    }

    pub fn nano_cpus(&self) -> i64 {
        self.nano_cpus
    }

    /// `HostConfig.MemorySwap` as Docker reports it: twice the memory limit
    /// when only that was given (containers saved before `memory_swap` too).
    pub fn memory_swap(&self) -> i64 {
        if self.memory_max > 0 && self.memory_swap == 0 {
            i64::try_from(self.memory_max).unwrap_or(i64::MAX).saturating_mul(2)
        } else {
            self.memory_swap
        }
    }

    /// The cgroup's `memory.swap.max`: what `memory_swap` allows beyond the
    /// memory limit. No memory limit, no swap limit, as with Docker.
    fn swap_max(&self) -> u64 {
        match self.memory_swap() {
            _ if self.memory_max == 0 => kiri_proto::NO_LIMIT,
            s if s < 0 => kiri_proto::NO_LIMIT,
            s => (s as u64).saturating_sub(self.memory_max),
        }
    }

    pub fn wire(&self) -> kiri_proto::Limits {
        let (cpu_quota, cpu_period) = if self.nano_cpus > 0 {
            ((self.nano_cpus / 10_000) as u64, 100_000)
        } else {
            // The guest represents unlimited CPU time as zero.
            (self.cpu_quota.max(0) as u64, self.cpu_period)
        };
        kiri_proto::Limits {
            memory_max: self.memory_max,
            cpu_quota,
            cpu_period,
            cpu_weight: self.cpu_weight,
            pids_max: self.pids_max,
            shm_size: self.shm_size,
            swap_max: self.swap_max(),
        }
    }
}

impl Spec {
    /// Whether `network` (a network's name) is the first network, kept in
    /// `network_mode`; the API stores the name, but `default` is bridge.
    pub fn first_network_is(&self, network: &str) -> bool {
        self.network_mode == network || (network == "bridge" && matches!(self.network_mode.as_str(), "default" | ""))
    }

    /// Leaves the first network of a container (running or stopped), as
    /// `docker network disconnect` does on Docker for any of its networks.
    /// Kiri keeps the first network apart (`network_mode`, `aliases`,
    /// `ipv4_address`, `ipv6_address`, `mac_address`) because only it gives
    /// the default route and the main address, so one of the others takes
    /// its place, with its own aliases, fixed addresses and MAC: none of the
    /// left network's settings follow, or a fixed `--ip` would be asked for
    /// on a network it does not belong to. The one picked is the first
    /// remaining network in attachment order that reaches outside (not
    /// `internal`), or the first one if every remaining network is
    /// `internal`, matching `kiri-init`'s `route_holders` (which keeps the
    /// first-plugged non-internal uplink on the default route) and
    /// `start_on_vm` (which attaches `network_mode` then `extra_networks` in
    /// order). `internal` says whether a network is internal. With no other
    /// network it is left with none, as with `--network none`.
    pub fn leave_first_network(&mut self, internal: impl Fn(&str) -> bool) {
        let next = self.extra_networks.iter().position(|x| !internal(&x.name)).or_else(|| (!self.extra_networks.is_empty()).then_some(0));
        match next {
            Some(i) => {
                let x = self.extra_networks.remove(i);
                self.join_first_network(x);
            }
            None => {
                self.network_mode = "none".into();
                self.left_all_networks = true;
                self.aliases.clear();
                self.ipv4_address.clear();
                self.ipv6_address.clear();
                self.mac_address.clear();
            }
        }
    }

    /// Makes `x` the first network, with its settings in place of the old
    /// first network's.
    fn join_first_network(&mut self, x: ExtraNetwork) {
        self.network_mode = x.name;
        self.left_all_networks = false;
        self.aliases = x.aliases;
        self.ipv4_address = x.ipv4_address;
        self.ipv6_address = x.ipv6_address;
        self.mac_address = x.mac_address;
    }

    /// The guest's `opts` lines for a start or an exec. `net_host`: it runs
    /// in the VM's (or host's) network namespace.
    pub fn guest_opts(&self, net_host: bool) -> Result<Vec<String>, Error> {
        super::hostopts::guest_lines(&self.host_opts, net_host).map_err(Error::BadRequest)
    }

    /// Whether `--sysctl net.ipv6.conf.{all,default,<ifname>}.disable_ipv6=1`
    /// turns IPv6 off on `ifname`: then it gets no IPv6 address (and no AAAA
    /// record), as with Docker.
    pub fn ipv6_disabled(&self, ifname: &str) -> bool {
        super::hostopts::ipv6_disabled(&self.host_opts, ifname)
    }

    /// The program for `--security-opt seccomp=<profile>`, compiled for this
    /// container's capabilities; empty for the default filter and for
    /// `unconfined`. `--privileged` only drops the default filter: an
    /// explicit profile still applies, as in moby's `WithSeccomp`. A profile
    /// Kiri cannot apply is an error, never the default.
    pub fn seccomp_program(&self) -> Result<Vec<u8>, Error> {
        let super::seccomp::Choice::Profile(json) = super::seccomp::choice(&self.security_opt).map_err(Error::BadRequest)? else {
            return Ok(Vec::new());
        };
        super::seccomp::compile(json, super::api::profile_caps(self.caps, self.privileged)).map_err(Error::BadRequest)
    }

    /// The guest's `opts` lines for its start: [`Self::guest_opts`], and the
    /// AppArmor profile or SELinux labels on a Linux host that confines
    /// containers (an error when the AppArmor profile it needs is not loaded).
    pub fn start_opts(&self, net_host: bool) -> Result<Vec<String>, Error> {
        let mut lines = self.guest_opts(net_host)?;
        let host = super::apparmor::host();
        if host.confines() {
            let loaded = |name: &str| super::apparmor::listed(&super::apparmor::loaded_profiles(), name);
            if let Some(p) = super::apparmor::profile_for(&self.security_opt, self.privileged, host, loaded).map_err(Error::BadRequest)? {
                lines.push(super::apparmor::guest_line(&p));
            }
        }
        if !self.process_label.is_empty() {
            lines.push(super::selinux::guest_process_line(&self.process_label));
        }
        if !self.mount_label.is_empty() {
            lines.push(super::selinux::guest_mount_line(&self.mount_label));
            if let Some(shared) = super::selinux::shared_from_mount(&self.mount_label)
                .or_else(|| super::selinux::shared_file_label().map(str::to_owned))
            {
                lines.push(super::selinux::guest_shared_line(&shared));
            }
        }
        Ok(lines)
    }

    /// The guest's `opts` lines for an exec: the container's ulimits and
    /// groups, and its AppArmor profile and SELinux process label. Never
    /// unconfined by mistake: an AppArmor profile that cannot be worked out is
    /// asked for as the default, which the guest then refuses if not loaded.
    pub fn exec_opts(&self) -> Vec<String> {
        let mut lines = self.guest_opts(false).unwrap_or_default();
        let host = super::apparmor::host();
        if host.confines() {
            match super::apparmor::profile_for(&self.security_opt, self.privileged, host, |_| true) {
                Ok(None) => {}
                Ok(Some(p)) => lines.push(super::apparmor::guest_line(&p)),
                Err(_) => lines.push(super::apparmor::guest_line(super::apparmor::DEFAULT_PROFILE)),
            }
        }
        if !self.process_label.is_empty() {
            lines.push(super::selinux::guest_process_line(&self.process_label));
        }
        lines
    }

    /// The security flags for the guest: seccomp, no-new-privileges, read-only root.
    pub fn security_flags(&self) -> u32 {
        let mut f = 0;
        if matches!(super::seccomp::choice(&self.security_opt), Ok(super::seccomp::Choice::Unconfined)) {
            f |= run_flags::NO_SECCOMP;
        }
        if self.security_opt.iter().any(|o| o == "no-new-privileges" || o == "no-new-privileges:true" || o == "no-new-privileges=true") {
            f |= run_flags::NO_NEW_PRIVS;
        }
        if self.readonly_rootfs {
            f |= run_flags::READONLY_ROOTFS;
        }
        if let Ok(super::seccomp::Choice::Profile(json)) = super::seccomp::choice(&self.security_opt)
            && self.seccomp_flags_as_listed
            && !super::seccomp::lists_spec_allow(json)
        {
            f |= run_flags::PROFILE_NO_SPEC_ALLOW;
        }
        f
    }
}

/// Every capability up to CAP_CHECKPOINT_RESTORE (40), as a privileged
/// container has them.
const ALL_CAPS: u64 = (1u64 << 41) - 1;

/// A container on a network: (id, name, ip, IPv6 ip).
pub type Member = (String, String, Option<[u8; 4]>, Option<[u8; 16]>);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraNetwork {
    pub name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    /// A fixed address on it (`IPAMConfig.IPv4Address`); empty for any.
    #[serde(default)]
    pub ipv4_address: String,
    /// A fixed IPv6 address on it (`IPAMConfig.IPv6Address`); empty for any.
    #[serde(default)]
    pub ipv6_address: String,
    #[serde(default)]
    pub mac_address: String,
}

/// Shut while a container's start is under way: from when it is marked
/// Running until the guest has answered the start, which waits until the
/// container's root is in place (a new volume filled). An exec or a copy
/// sent meanwhile waits here, then reaches a container that can be
/// entered, as it did when the guest answered nothing else meanwhile.
///
/// Every start has a gate of its own (`Container::begin_start` replaces the
/// container's gate with a new one), so a gate is shut once in its life and
/// opened once, by its start's guard. Whoever holds a gate waits for the
/// one start that was under way when it took it, never for a later start
/// of the same container: else two starts could wait for each other (A
/// took B's gate; B starts again, and its new start takes A's).
///
/// Only those wait, and they hold no lock while they do. A start waits
/// only for the gates that were already shut when it shut its own, each of
/// a start that began earlier, which itself waits only for still earlier
/// ones: no wait can be part of a cycle. The start holds its gate across
/// the waits and `VmLink::run`, which waits for nothing but the guest.
#[derive(Debug, Default)]
struct StartGate {
    shut: Mutex<bool>,
    opened: Condvar,
    /// Set by `Engine::await_start`: a stop, kill or `rm -f` found this start
    /// stuck (`START_GRACE`, `REMOVE_GRACE`), or Kiri itself is stopping.
    /// `VmLink::run` reads it.
    cancel: std::sync::atomic::AtomicBool,
    /// Why it was cancelled (`Cancel`), for the start's answer.
    cancel_by: std::sync::atomic::AtomicU8,
}

/// Why a start was cancelled (`StartGate::cancel_by`); the larger wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Cancel {
    /// A stop or kill that waited `START_GRACE` for it, or Kiri's own
    /// stop (Stop, the VM's sleep).
    Stopped = 1,
    /// `rm -f`, after `REMOVE_GRACE`.
    Removed = 2,
}

/// How long a `docker stop` or `kill` that comes while the container is
/// starting waits for that start, before it takes the start as stuck and
/// cancels it (see `Engine::await_start`). Docker's waits for as long as
/// the start takes (its start holds the container's lock throughout); a
/// healthy start here takes milliseconds, a queue of them a few seconds, and
/// a start filling a new volume is let finish the fill even when cancelled.
#[cfg(not(test))]
const START_GRACE: Duration = Duration::from_secs(10);
// Tests: wide enough apart that a slow, shared machine can't push one wait
// into the other's window (300 and 400 ms did, at 436 ms).
#[cfg(test)]
const START_GRACE: Duration = Duration::from_secs(2);
/// The same for `rm -f`, which is expected to be prompt: a stuck start it
/// cancels sooner, and that start answers with Docker's words for a start
/// a removal got to first ("marked for removal").
#[cfg(not(test))]
const REMOVE_GRACE: Duration = Duration::from_secs(2);
#[cfg(test)]
const REMOVE_GRACE: Duration = Duration::from_secs(1);

/// What a cancelled start answers (see `Cancel`), as a 409 each time.
fn cancelled_start_error(by: Option<Cancel>, id: &str) -> Option<Error> {
    match by? {
        // Docker's answer to a start that a removal got to first.
        Cancel::Removed => Some(Error::Conflict("container is marked for removal and cannot be started".into())),
        Cancel::Stopped => Some(Error::Conflict(format!("container {} was stopped before it finished starting", &id[..12.min(id.len())]))),
    }
}

impl StartGate {
    fn shut(self: &Arc<Self>) -> StartGuard {
        *self.shut.lock().unwrap_or_else(|e| e.into_inner()) = true;
        StartGuard(self.clone())
    }

    fn is_shut(&self) -> bool {
        *self.shut.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wait(&self) {
        let mut shut = self.shut.lock().unwrap_or_else(|e| e.into_inner());
        while *shut {
            shut = self.opened.wait(shut).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Waits at most `limit` for the gate to open. True when it is open.
    fn wait_for(&self, limit: Duration) -> bool {
        let deadline = std::time::Instant::now() + limit;
        let mut shut = self.shut.lock().unwrap_or_else(|e| e.into_inner());
        while *shut {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return false;
            }
            shut = self.opened.wait_timeout(shut, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        true
    }

    fn cancelled_by(&self) -> Option<Cancel> {
        match self.cancel_by.load(std::sync::atomic::Ordering::SeqCst) {
            0 => None,
            1 => Some(Cancel::Stopped),
            _ => Some(Cancel::Removed),
        }
    }
}

/// See `Engine::take_early`.
#[derive(Debug, PartialEq, Eq)]
enum Early {
    Input(Vec<u8>),
    Live { close: bool },
    Gone,
}

/// Opens the gate again when dropped, whichever way the start ends.
struct StartGuard(Arc<StartGate>);

impl Drop for StartGuard {
    fn drop(&mut self) {
        *self.0.shut.lock().unwrap_or_else(|e| e.into_inner()) = false;
        self.0.opened.notify_all();
    }
}

#[derive(Debug)]
pub struct Container {
    /// Serializes start with stop/kill/remove through guest creation.
    lifecycle: Arc<Mutex<u64>>,
    /// Orders the changes to the container's DNS names in the guest: a
    /// rename, a network joined and one left each read the names and tell
    /// the guest under it, so none is applied over another's.
    names_sync: Arc<Mutex<()>>,
    /// See `StartGate`.
    start_gate: Arc<StartGate>,
    /// Live GPU edits resolved on container start (never persisted to disk);
    /// carried into `docker exec` for groups and runtime GPU env.
    runtime_gpu: Option<super::gpu::GpuEdits>,
    /// Which link (the VM/node agent or a pod keeper) runs this container.
    link: LinkId,
    pub id: String,
    pub name: String,
    pub spec: Spec,
    pub layers: Vec<String>,
    pub created: SystemTime,
    pub status: Status,
    pub started: Option<SystemTime>,
    pub finished: Option<SystemTime>,
    pub exit_code: i32,
    /// Its last run ended with the kernel killing it for memory.
    pub oom_killed: bool,
    /// Its last run ended because the VM or the engine stopped under it, not
    /// because the app exited: Docker's exit code 255, but nothing failed.
    pub vm_stopped: bool,
    /// Set by `stop`/`kill`: no automatic restart until started again.
    pub stopped_by_user: bool,
    pub restart_count: u32,
    /// Exited, with its restart policy about to start it again.
    restart_pending: bool,
    /// How many times it has exited; `wait?condition=next-exit` waits for this to grow.
    exits: u64,
    /// Terminal size asked for before the process existed.
    size: Option<(u16, u16)>,
    /// Its address while running on a bridge network.
    pub ip: Option<[u8; 4]>,
    /// Its first process while running, as the agent's kernel numbers it
    /// (the host's on a Linux host, the VM's otherwise); 0 when not running.
    pub pid: u32,
    /// Published ports while running.
    pub forwards: Option<super::ports::Forwards>,
    /// Frozen by `docker pause`.
    pub paused: bool,
    /// Addresses on `spec.extra_networks` while running, as (network, ip).
    pub extra_ips: Vec<(String, [u8; 4])>,
    /// The interface `spec.network_mode` is plugged in as while running, as
    /// `n` for `eth{n}`: `Some(0)` at start on a bridge network, or the
    /// promoted network's number after leaving the first; `None` when stopped
    /// or after leaving all networks.
    pub first_if: Option<u32>,
    /// The interface each extra network is plugged in as while running,
    /// as (network, n) for `eth{n}`. A disconnect leaves a gap, so the
    /// number can't be worked out from the network's place in the list.
    pub extra_ifs: Vec<(String, u32)>,
    /// IPv6 addresses while running: on `network_mode`, and on extra
    /// networks as (network, ip). Only networks with IPv6 give one.
    pub ip6: Option<[u8; 16]>,
    pub extra_ip6s: Vec<(String, [u8; 16])>,
    /// True while the guest has the process. Until then, input is held here:
    /// `docker run -i` attaches and sends stdin before it starts the container.
    live: bool,
    early_input: Vec<u8>,
    early_close: bool,
    /// This run's `start` event is still to be sent: by the start once it
    /// makes the container live, or by its exit, if that came first (a
    /// start that waited for a new volume to fill can be overtaken by its
    /// exit), so `start` always comes before `die`.
    start_owed: bool,
    /// `docker logs`: its output on disk, and who follows it.
    log: Arc<Mutex<super::logfile::Log>>,
    attached: Vec<Sender<(Stream, Vec<u8>)>>,
}

impl Container {
    /// Begins a start: a new gate (see `StartGate`), shut. Under the engine
    /// lock, with the container's lifecycle lock held, which serialises the
    /// starts of one container: the old gate is open by then, its start's
    /// guard having dropped before that start returned.
    fn begin_start(&mut self) -> StartGuard {
        self.start_gate = Arc::default();
        self.start_gate.shut()
    }

    pub fn argv(&self) -> Vec<String> {
        self.spec.entrypoint.iter().chain(&self.spec.cmd).cloned().collect()
    }

    pub fn short_id(&self) -> &str {
        &self.id[..12]
    }

    fn has_attached_ip(&self, ip: [u8; 4]) -> bool {
        self.ip == Some(ip) || self.extra_ips.iter().any(|(_, a)| *a == ip)
    }
}

#[derive(Debug, Clone)]
pub struct ExecConfig {
    /// Initial terminal size (rows, cols).
    pub console_size: Option<(u16, u16)>,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub user: String,
    pub tty: bool,
    pub stdin: bool,
    /// `exec --privileged`, or any exec in a privileged container.
    pub privileged: bool,
    /// Kiri's own (the Kubernetes service watcher): no events.
    pub internal: bool,
    /// Capabilities to keep instead of the container's (a containerd
    /// exec's own set, never more than the container's).
    pub caps: Option<u64>,
    /// A failure to start is the error of `exec_start` (`run_flags::REPORT`),
    /// as containerd clients expect; Docker's exec reports it as output.
    pub report: bool,
}

#[derive(Debug)]
pub struct Exec {
    pub id: String,
    pub container_id: String,
    pub config: ExecConfig,
    pub running: bool,
    pub exit_code: Option<i32>,
    /// Its process while running; 0 otherwise.
    pub pid: u32,
    attached: Vec<Sender<(Stream, Vec<u8>)>>,
}

impl Exec {
    /// The VM stopped under it. A running exec gets an exit code (255, as its
    /// container does) before its output stream closes: docker-java
    /// (Testcontainers' `execInContainer`) inspects the exec as soon as the
    /// stream ends and fails on a finished exec with a null `ExitCode` (#551).
    /// One never started keeps none, as in Docker.
    fn end_with_vm(&mut self) {
        if self.running && self.exit_code.is_none() {
            self.exit_code = Some(255);
        }
        self.running = false;
        self.pid = 0;
        self.attached.clear();
    }
}

/// Drops unstarted exec instances registered on `container_id`, as Docker's
/// `Cleanup` unregisters `c.ExecCommands` when a container stops so an exec
/// created before `docker stop` cannot run on a later `docker start` (#1104),
/// while keeping finished execs (`exit_code.is_some()`) inspectable until the
/// container is removed (#551).
fn drop_unstarted_execs(execs: &mut HashMap<String, Exec>, container_id: &str) {
    execs.retain(|_, e| !(e.container_id == container_id && !e.running && e.exit_code.is_none()));
}

/// What `docker logs` reads: the stored part, then (with `follow`) what comes after it.
pub struct Logs {
    pub tty: bool,
    pub past: super::logfile::Snapshot,
    pub live: Option<super::logfile::LogReceiver>,
}

fn lock_log(l: &Mutex<super::logfile::Log>) -> MutexGuard<'_, super::logfile::Log> {
    l.lock().unwrap_or_else(|e| e.into_inner())
}

/// What `containers.json` holds for one container.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Saved {
    id: String,
    name: String,
    spec: Spec,
    layers: Vec<String>,
    created_ns: u64,
    status: Status,
    started_ns: Option<u64>,
    finished_ns: Option<u64>,
    exit_code: i32,
    #[serde(default)]
    oom_killed: bool,
    #[serde(default)]
    vm_stopped: bool,
    stopped_by_user: bool,
    restart_count: u32,
    #[serde(default)]
    health: Option<super::health::Health>,
}

#[cfg(test)]
impl Saved {
    fn from_container(c: &Container, health: Option<&super::health::Health>) -> Self {
        Saved {
            id: c.id.clone(),
            name: c.name.clone(),
            spec: c.spec.clone(),
            layers: c.layers.clone(),
            created_ns: ns(c.created),
            status: c.status,
            started_ns: c.started.map(ns),
            finished_ns: c.finished.map(ns),
            exit_code: c.exit_code,
            oom_killed: c.oom_killed,
            vm_stopped: c.vm_stopped,
            stopped_by_user: c.stopped_by_user,
            restart_count: c.restart_count,
            health: health.cloned(),
        }
    }
}

#[cfg(test)]
impl From<&Container> for Saved {
    fn from(c: &Container) -> Self {
        Self::from_container(c, None)
    }
}

/// Borrowed view of [`Saved`] for zero-clone serialization in [`Engine::save`].
#[derive(Serialize)]
struct SavedRef<'a> {
    id: &'a str,
    name: &'a str,
    spec: &'a Spec,
    layers: &'a [String],
    created_ns: u64,
    status: Status,
    started_ns: Option<u64>,
    finished_ns: Option<u64>,
    exit_code: i32,
    #[serde(default)]
    oom_killed: bool,
    #[serde(default)]
    vm_stopped: bool,
    stopped_by_user: bool,
    restart_count: u32,
    #[serde(default)]
    health: Option<&'a super::health::Health>,
}

impl<'a> SavedRef<'a> {
    fn from_container(c: &'a Container, health: Option<&'a super::health::Health>) -> Self {
        SavedRef {
            id: &c.id,
            name: &c.name,
            spec: &c.spec,
            layers: &c.layers,
            created_ns: ns(c.created),
            status: c.status,
            started_ns: c.started.map(ns),
            finished_ns: c.finished.map(ns),
            exit_code: c.exit_code,
            oom_killed: c.oom_killed,
            vm_stopped: c.vm_stopped,
            stopped_by_user: c.stopped_by_user,
            restart_count: c.restart_count,
            health,
        }
    }
}

impl<'a> From<&'a Container> for SavedRef<'a> {
    fn from(c: &'a Container) -> Self {
        Self::from_container(c, None)
    }
}

/// What `load` reads of `containers.json`.
struct Records {
    saved: Vec<Saved>,
    damage: Damage,
    /// The damaged file's bytes when no copy of them could be kept: the
    /// next save keeps a copy before it replaces the file.
    pending_copy: Option<Vec<u8>>,
    /// What is in `containers.json` after the read ([`fingerprint`]): what
    /// was read, or the recovered list written over the damaged one.
    on_disk: Option<(usize, u64)>,
}

/// The highest interface `free_eth` will scan to (there is never more than
/// one per network, but a damaged `containers.json` could claim any number:
/// the bound keeps a broken file from a near-u32 scan under the engine lock).
/// The caller turns running out into a Conflict, so `connect` fails, not hangs.
const MAX_ETH_IFS: u32 = 4095;

/// The lowest unused `eth{n}` interface index at or above `min`; `None` when
/// nothing in the range is free.
fn free_eth(c: &Container, min: u32) -> Option<u32> {
    (min..=MAX_ETH_IFS).find(|n| c.first_if != Some(*n) && !c.extra_ifs.iter().any(|(_, x)| x == n))
}

/// Reconstructs port bindings to target a newly promoted network IP while
/// preserving ephemeral host ports already bound for `0` entries.
fn rebind_bindings(ports: &[super::ports::Binding], bound: &[(super::ports::Binding, String, u16)]) -> Vec<super::ports::Binding> {
    ports
        .iter()
        .map(|b| {
            let host_port = if b.host_port == 0 {
                bound.iter().find(|(bb, ..)| bb == b).map_or(0, |(_, _, p)| *p)
            } else {
                b.host_port
            };
            super::ports::Binding { host_port, ..b.clone() }
        })
        .collect()
}

/// Restores the request identity after rebinding to allocated host ports.
/// The address and port reported by the listener stay as bound.
fn restore_binding_host_ports(
    requested: &[super::ports::Binding],
    effective: &[super::ports::Binding],
    bound: &mut [(super::ports::Binding, String, u16)],
) {
    for (binding, ..) in bound {
        if let Some((original, _)) = requested.iter().zip(effective).find(|(_, effective)| *effective == &*binding) {
            binding.host_port = original.host_port;
        }
    }
}

/// The host address a container's published ports without one of their own
/// bind on `net` (its `host_binding_ipv4`); None off bridge networks or when
/// every binding names its address. A bad stored value is an error, never
/// every address.
fn bridge_host_binding(net: Option<&super::network::Network>, ports: &[super::ports::Binding]) -> Result<Option<std::net::IpAddr>, String> {
    if !ports.iter().any(|b| b.host_ip.is_empty()) {
        return Ok(None);
    }
    match net {
        Some(n) if n.driver == "bridge" => n.host_binding_ip(),
        _ => Ok(None),
    }
}

/// The guest IPv4 address that host-side port forwards for a running container
/// target, or `None` when the container's network mode publishes no host forwards.
///
/// On macOS (`!host_shares_netns`), a `--network host` container runs inside the
/// Linux VM's network namespace rather than macOS's own kernel, so Mac-side `-p`
/// listeners still bind on the Mac and forward to `127.0.0.1` in the guest (#732).
/// On Linux (`host_shares_netns`), `--network host` is the daemon's own network
/// namespace, so published `PortBindings` are discarded at runtime as Docker does
/// and the container binds its ports directly without `EADDRINUSE` (#764).
/// Endpoints on `--internal` networks (`internal == true`) never publish host ports.
#[cfg(test)]
fn port_forward_target(network_mode: &str, ip: Option<[u8; 4]>, host_shares_netns: bool) -> Option<[u8; 4]> {
    port_forward_target_for(network_mode, ip, false, host_shares_netns)
}

fn port_forward_target_for(network_mode: &str, ip: Option<[u8; 4]>, internal: bool, host_shares_netns: bool) -> Option<[u8; 4]> {
    if network_mode == "none" || network_mode.starts_with("container:") {
        None
    } else if network_mode == "host" {
        (!host_shares_netns).then_some([127, 0, 0, 1])
    } else if internal {
        None
    } else {
        ip.filter(|&a| a != [0; 4])
    }
}

/// Resolved host-port forwarding target for a container: its guest IPv4 address
/// and the non-internal bridge network whose `host_binding_ipv4` applies.
#[derive(Debug)]
struct ForwardTarget {
    ip: [u8; 4],
    net: Option<super::network::Network>,
}

/// Picks the endpoint to publish host ports onto: the primary network if it is
/// non-internal (or macOS `host` mode), otherwise the first attached extra
/// non-internal bridge network in attachment order. Returns `None` when all
/// attached networks are `--internal` or the mode cannot publish host ports.
fn resolve_forwarding_target(c: &Container, nets: &Networks, host_shares_netns: bool) -> Option<ForwardTarget> {
    if c.spec.left_all_networks || c.spec.network_mode == "none" || c.spec.network_mode.starts_with("container:") {
        return None;
    }
    if c.spec.network_mode == "host" {
        return port_forward_target_for("host", None, false, host_shares_netns).map(|ip| ForwardTarget { ip, net: None });
    }
    if let Some(net) = nets.find(&c.spec.network_mode)
        && net.driver == "bridge"
        && let Some(ip) = port_forward_target_for(&c.spec.network_mode, c.ip, net.internal, host_shares_netns)
    {
        return Some(ForwardTarget { ip, net: Some(net.clone()) });
    }
    for extra in &c.spec.extra_networks {
        let Some((_, ip)) = c.extra_ips.iter().find(|(name, ip)| name == &extra.name && *ip != [0; 4]) else {
            continue;
        };
        let Some(net) = nets.find(&extra.name) else {
            continue;
        };
        if net.driver == "bridge"
            && let Some(ip) = port_forward_target_for(&extra.name, Some(*ip), net.internal, host_shares_netns)
        {
            return Some(ForwardTarget { ip, net: Some(net.clone()) });
        }
    }
    None
}

/// The non-internal bridge network expected to carry a container's published
/// ports at start, used to validate `host_binding_ipv4` before starting the VM.
fn prospective_forwarding_network(
    spec: &Spec,
    primary: Option<&super::network::Network>,
    nets: &Networks,
) -> Option<super::network::Network> {
    if spec.left_all_networks || matches!(spec.network_mode.as_str(), "host" | "none") || spec.network_mode.starts_with("container:") {
        return None;
    }
    if let Some(n) = primary.filter(|n| n.driver == "bridge" && !n.internal) {
        return Some(n.clone());
    }
    spec.extra_networks
        .iter()
        .filter_map(|x| nets.find(&x.name))
        .find(|n| n.driver == "bridge" && !n.internal)
        .cloned()
}

/// Length and hash of a file's bytes, enough to tell whether it is the one
/// this engine last read or wrote.
fn fingerprint(bytes: &[u8]) -> (usize, u64) {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut h);
    (bytes.len(), h.finish())
}

/// How to restart the engine itself on this system, for the warning: the
/// window's Stop and Quit leave it running.
fn restart_hint() -> String {
    #[cfg(target_os = "macos")]
    {
        if crate::setup::is_homebrew_service_active() {
            "`brew services restart kiri`".into()
        } else {
            format!("`launchctl kickstart -k gui/$(id -u)/{}`", crate::flavor::AGENT.get())
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        if std::path::Path::new("/run/systemd/system").exists() {
            "`sudo systemctl restart kiri`".into()
        } else if std::fs::read_to_string("/proc/sys/kernel/osrelease").is_ok_and(|r| r.to_ascii_lowercase().contains("microsoft")) {
            "`wsl -d kiri -u root kiri-start --restart` in a Windows terminal".into()
        } else {
            "stop and start `kiri daemon`".into()
        }
    }
}

/// Why the container list may be missing containers. While any of it holds,
/// nothing is deleted for not being in the list.
///
/// A list that could not be read in full says nothing about which folders
/// belong to containers that are gone: the ones cut from it are still the
/// person's. So this lasts as long as a `containers.json.corrupt-*` copy is
/// kept beside the file, not just for the start that found the damage: a
/// later clean start with a readable but short list would otherwise delete
/// the same folders. Removing the copies (after putting back what they
/// held, or deciding it is not needed) and restarting is what lets the
/// engine tidy up again. Orphaned folders cost disk; deleting them on a
/// guess could cost someone's data.
#[derive(Clone, Debug, Default)]
struct Damage {
    /// Copies of damaged lists beside the file, oldest first.
    copies: Vec<PathBuf>,
    /// Why no copy of the damaged list could be kept: saves wait for one.
    unsaved: Option<String>,
    /// Why the folder could not be listed: copies there can't be ruled out.
    unlistable: Option<String>,
}

impl Damage {
    fn any(&self) -> bool {
        !self.copies.is_empty() || self.unsaved.is_some() || self.unlistable.is_some()
    }

    /// One message for `docker info` and for what is refused because of
    /// it: what happened, where the copies are, what is kept and refused,
    /// and what ends it. True in each state; each copy named once.
    fn message(&self, records: &std::path::Path) -> Option<String> {
        if !self.any() {
            return None;
        }
        let dir = records.parent().map(|d| d.display().to_string()).unwrap_or_default();
        let mut m = Vec::new();
        if let Some(e) = &self.unsaved {
            m.push(format!("The container list in {dir} is damaged and no copy of it could be kept ({e}), so changes to containers are not saved until Kiri can write to that folder."));
        }
        let copies = self.copies.iter().map(|c| c.display().to_string()).collect::<Vec<_>>().join(", ");
        match (self.copies.len(), self.unsaved.is_some()) {
            (0, _) => {}
            (1, false) => m.push(format!("The container list was damaged; a copy is kept at {copies}.")),
            (_, false) => m.push(format!("The container list was damaged; copies are kept at {copies}.")),
            (1, true) => m.push(format!("A copy of an earlier damaged list is kept at {copies}.")),
            (_, true) => m.push(format!("Copies of earlier damaged lists are kept at {copies}.")),
        }
        if let Some(e) = &self.unlistable {
            m.push(format!("Kiri cannot list {dir} ({e}), so it cannot tell whether a damaged container list was kept there."));
        }
        if self.unsaved.is_some() || !self.copies.is_empty() {
            m.push("Containers missing from `docker ps -a` cannot be listed again, but their volumes are still there and their files and logs are kept on disk.".into());
        }
        let refuses = "Kiri deletes nothing on its own, and refuses volume, image and network prunes and removals of volumes and images without --force";
        let mut until = Vec::new();
        match self.copies.len() {
            0 => {}
            1 => until.push("the copy is removed"),
            _ => until.push("the copies are removed"),
        }
        if self.unlistable.is_some() {
            until.push("that folder can be listed");
        }
        if until.is_empty() {
            m.push(format!("{refuses} until a copy can be kept."));
        } else {
            m.push(format!("{refuses} until {} and the engine itself is restarted ({}); then it tidies up and removes the files and logs of containers not in the list.", until.join(" and "), restart_hint()));
        }
        Some(m.join(" "))
    }
}

/// The `docker info` warning for a repaired image list (#440): where the
/// damaged copy is, which images it names that the list lost, and that
/// their unpacked layers are kept until the copy is removed. `Err`: the
/// list or its folder could not be read, so lost images cannot be ruled out.
fn image_damage_message(damage: &io::Result<Option<kiri_image::store::IndexDamage>>, root: &std::path::Path) -> Option<String> {
    let d = match damage {
        Ok(None) => return None,
        Ok(Some(d)) => d,
        Err(e) => return Some(format!("Kiri cannot read the image list in {} ({e}), so it cannot tell whether images are missing from it; it keeps every unpacked layer meanwhile.", root.display())),
    };
    let copies = d.copies.iter().map(|c| c.display().to_string()).collect::<Vec<_>>().join(", ");
    let (one, kept) = if d.copies.len() == 1 { ("a copy of it is", "the copy is") } else { ("copies are", "the copies are") };
    let missing = match d.missing.len() {
        0 => "Every image it names is listed again.".to_owned(),
        n => format!("{n} image(s) it names are missing from `docker images`: {}. Pulled ones can be pulled again; built or committed ones are in the copy.", d.missing.join(", ")),
    };
    Some(format!("The image list was damaged and repaired; {one} kept at {copies}. {missing} Kiri keeps every unpacked layer until {kept} removed."))
}

/// Reads `containers.json`. One that does not parse is kept as a
/// `containers.json.corrupt-*` copy, then replaced in one rename by its
/// complete leading records, which are what is loaded: the list file is
/// never missing. A missing file is an empty list; copies beside it still
/// count as damage. Only a file that cannot be read at all is an error.
fn read_records(path: &std::path::Path) -> io::Result<Records> {
    use kiri_image::jsonfile;
    jsonfile::remove_stale_temps(path);
    let mut damage = Damage::default();
    let mut pending_copy = None;
    let mut made = None;
    let mut on_disk = None;
    let copies = jsonfile::kept_copies(path);
    let saved = match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(saved) => {
                on_disk = Some(fingerprint(&bytes));
                saved
            }
            Err(e) => {
                let saved: Vec<Saved> = jsonfile::salvage(&bytes);
                match jsonfile::keep_copy(path, &bytes) {
                    Ok(copy) => {
                        crate::diag::error!("container records unreadable: kept a copy and loaded what could be read",
                            file = path.display(), copy = copy.display(), recovered = saved.len(), error = e);
                        let written = serde_json::to_vec(&saved).map_err(io::Error::other)
                            .and_then(|json| jsonfile::replace(path, &json, jsonfile::Durable::Now).map(|()| json));
                        match written {
                            Ok(json) => on_disk = Some(fingerprint(&json)),
                            // Still the damaged bytes, which the copy holds.
                            Err(err) => {
                                on_disk = Some(fingerprint(&bytes));
                                crate::diag::error!("the recovered container records were not written; the next save writes them", file = path.display(), error = err);
                            }
                        }
                        made = Some(copy);
                    }
                    Err(err) => {
                        crate::diag::error!("container records unreadable, and no copy could be kept: loaded what could be read; the list is not saved until a copy is kept",
                            file = path.display(), recovered = saved.len(), error = e, copy_error = err);
                        damage.unsaved = Some(err.to_string());
                        pending_copy = Some(bytes);
                    }
                }
                saved
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    match copies {
        Ok(copies) => damage.copies = copies,
        Err(e) => damage.unlistable = Some(e.to_string()),
    }
    damage.copies.extend(made);
    Ok(Records { saved, damage, pending_copy, on_disk })
}

/// A container's healthcheck while it has one: its `State.Health`, and
/// whether a monitor thread is probing. `epoch` changes whenever the monitor
/// should stop, so a thread that sees a different one quits.
#[derive(Debug, Default)]
struct HealthRun {
    health: super::health::Health,
    epoch: u64,
    monitoring: bool,
}

#[derive(Default)]
struct State {
    vm_recovery_at: Option<std::time::Instant>,
    /// VM crashes in a row (none lasted VM_STABLE): the recovery delay.
    vm_crashes: u32,
    /// When the running VM booted.
    vm_booted_at: Option<std::time::Instant>,
    vm_recovery_running: bool,
    vm_recovery_generation: u64,
    containers: HashMap<String, Container>,
    execs: HashMap<String, Exec>,
    /// Exit codes of recently removed containers, for `wait?condition=removed`
    /// (that is how `docker run --rm` learns the exit status). Bounded.
    removed: VecDeque<(String, i32)>,
    /// `State.Health` of containers with a healthcheck, by id.
    health: HashMap<String, HealthRun>,
    /// Unpacked layer digests pinned by in-flight creates (from image lookup
    /// until the container is inserted into `containers`), with refcounts so
    /// concurrent `prune_layers` never deletes a layer being unpacked (#722).
    pinned_layers: HashMap<String, usize>,
    /// Layer digests durably committed (`.done`) in the active guest session
    /// (seeded from boot `LayerInventory` and updated by non-`NO_SYNC` guest
    /// unpacks, `send_layer`, and `sync_build_layers`), mapping `digest -> diff_id`.
    durable_unpacked: HashMap<String, String>,
    /// Build steps running now, by id: where their output and exit go.
    /// Not containers: `docker ps` never lists them.
    steps: HashMap<String, Sender<StepEvent>>,
}

/// Keeps layer digests in `retained_layers` until dropped (see `Engine::pin_layers`).
pub(super) struct LayerPin<'a> {
    engine: &'a Engine,
    digests: Vec<String>,
}

impl Drop for LayerPin<'_> {
    fn drop(&mut self) {
        self.engine.unpin_layer_digests(&self.digests);
    }
}

/// Owned `'static` variant of [`LayerPin`] for traits whose pin guard must
/// cross crate boundaries without borrowing `&Engine`.
pub(super) struct OwnedLayerPin {
    engine: Weak<Engine>,
    digests: Vec<String>,
}

impl Drop for OwnedLayerPin {
    fn drop(&mut self) {
        if let Some(engine) = self.engine.upgrade() {
            engine.unpin_layer_digests(&self.digests);
        }
    }
}

/// Serializes streamed guest unpacks against `Engine::prune_layers_with` (#1480).
/// Acquires `engine.layers` briefly on creation so any in-flight `RetainLayers`
/// finishes before streaming begins, then holds `active_stream_unpacks > 0` so
/// concurrent `prune_layers_with` calls defer until the pull completes (or cancels).
struct StreamUnpackGuard<'a> {
    engine: &'a Engine,
}

impl<'a> StreamUnpackGuard<'a> {
    fn new(engine: &'a Engine) -> Self {
        let _serialize = engine.layers.lock().unwrap_or_else(|e| e.into_inner());
        engine.active_stream_unpacks.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Self { engine }
    }
}

impl Drop for StreamUnpackGuard<'_> {
    fn drop(&mut self) {
        self.engine.active_stream_unpacks.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Ensures at most one concurrent streamed `LAYER_UNPACK` runs per layer digest
/// so two simultaneous pulls sharing a base layer never race `install_opts` on
/// the same guest layer directory (#1480).
struct InflightStreamDigest {
    engine: Weak<Engine>,
    digest: String,
}

impl InflightStreamDigest {
    fn try_new(engine: &Engine, digest: &str) -> Option<Self> {
        let mut set = engine.inflight_stream_digests.lock().unwrap_or_else(|e| e.into_inner());
        if !set.insert(digest.to_owned()) {
            return None;
        }
        Some(Self {
            engine: engine.me.get().cloned().unwrap_or_default(),
            digest: digest.to_owned(),
        })
    }
}

impl Drop for InflightStreamDigest {
    fn drop(&mut self) {
        if let Some(engine) = self.engine.upgrade() {
            engine
                .inflight_stream_digests
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.digest);
        }
    }
}

/// Unpacks pulled layers in the guest as they download and deduplicates shared
/// already-unpacked layers (`LayerTee::has_unpacked`) without waking a sleeping
/// macOS VM.
pub struct GuestUnpack<'a> {
    engine: &'a Engine,
    vm: Option<Arc<VmLink>>,
    diff_ids: kiri_image::store::DiffIds,
    _awake: Option<AwakeHold<'a>>,
    _stream_guard: Option<StreamUnpackGuard<'a>>,
    pins: Mutex<Vec<OwnedLayerPin>>,
    unpacked: Arc<Mutex<Vec<(String, String)>>>,
}

/// Read and write deadline on a guest layer-unpack stream so a stalled
/// guest or `virtio-vsock` queue cannot hold a worker forever.
const UNPACK_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded backlog between the HTTP reader and the background `COPY_PORT`
/// writer: TLS delivers 16 KiB records, so 512 slots hold a full 8 MiB byte
/// budget before the tee aborts and leaves the layer for first use.
const UNPACK_QUEUE_CHUNKS: usize = 512;
const UNPACK_QUEUE_BYTES: usize = 8 << 20;

fn set_unpack_timeouts(fd: std::os::fd::RawFd, timeout: Duration) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as _,
        tv_usec: timeout.subsec_micros() as _,
    };
    let len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: `tv` is valid for the call and `fd` is an owned socket descriptor.
        if unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, opt, (&tv as *const libc::timeval).cast(), len) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

impl kiri_image::registry::LayerTee for GuestUnpack<'_> {
    fn open(&self, layer: &kiri_image::Layer) -> Option<Box<dyn kiri_image::registry::LayerSink>> {
        use std::os::fd::AsRawFd;
        let vm = self.vm.as_ref()?;
        // Deduplicate concurrent streamed unpacks of the exact same digest so
        // two pulls sharing a base layer never race `install_opts` (#1480).
        let inflight = InflightStreamDigest::try_new(self.engine, &layer.digest)?;
        // Pin in `Engine::pinned_layers` BEFORE streaming so a concurrent
        // `prune_layers` cannot delete the freshly committed layer before
        // `put_image` records the image (#1480).
        let pin = self.engine.pin_layers_owned(std::slice::from_ref(&layer.digest));
        self.pins.lock().unwrap_or_else(|e| e.into_inner()).push(pin);
        let stream = vm.connect(kiri_proto::COPY_PORT).ok()?;
        set_unpack_timeouts(stream.fd.as_raw_fd(), UNPACK_IO_TIMEOUT).ok()?;
        let f = std::fs::File::from(stream.fd.try_clone().ok()?);
        let mut header = Vec::new();
        kiri_proto::encode_copy::<&str>(
            &mut header,
            kiri_proto::copy_op::LAYER_UNPACK,
            "-",
            &format!("{}\n{}", layer.digest, layer.media_type),
            kiri_proto::copy_flags::CHUNKED,
            &[],
            &[],
        );
        UnpackSink::spawn(
            Some(stream),
            f,
            header,
            layer.digest.clone(),
            self.diff_ids.clone(),
            Some(Arc::clone(vm)),
            Arc::clone(&self.unpacked),
            Some(inflight),
        )
        .ok()
        .map(|s| Box::new(s) as Box<dyn kiri_image::registry::LayerSink>)
    }

    fn has_unpacked(&self, layer: &kiri_image::Layer) -> Option<kiri_image::registry::UnpackedLayer> {
        if !self.engine.store.native_checks() {
            return None;
        }
        let host_absent = self.engine.store.blob_path(&layer.digest).is_ok_and(|p| {
            matches!(
                std::fs::metadata(&p).err().map(|e| e.kind()),
                Some(io::ErrorKind::NotFound | io::ErrorKind::NotADirectory)
            )
        });
        if !host_absent {
            return None;
        }
        let entry = self.engine.store.verified_layer_entry(&layer.digest)?;
        if entry.size != layer.size {
            return None;
        }
        let diff_id = entry.diff_id?;
        // Pin first in `Engine::pinned_layers` so a concurrent `prune_layers`
        // cannot delete the unpacked layer before `put_image` records the new tag.
        let pin = self.engine.pin_layers_owned(std::slice::from_ref(&layer.digest));
        if let Some(vm) = &self.vm
            && !vm.has_layer(&layer.digest, &diff_id).unwrap_or(false)
        {
            return None;
        }
        Some(kiri_image::registry::UnpackedLayer {
            diff_id,
            unpacked_bytes: entry.unpacked_bytes.unwrap_or(entry.size),
            pin: Box::new(pin),
        })
    }

    fn finish_pull(&self, image: &mut kiri_image::Image) {
        let Some(vm) = &self.vm else {
            return;
        };
        let mut newly = std::mem::take(&mut *self.unpacked.lock().unwrap_or_else(|e| e.into_inner()));
        // Also pick up layers that hit `store.pin_existing` on disk if already
        // durably unpacked (`.done`) in this guest instance.
        for l in &image.layers {
            if !newly.iter().any(|(d, _)| d == &l.digest)
                && let Some(diff_id) = self.engine.store.known_diff_id(&l.digest)
                && self.engine.is_layer_durable(&l.digest, &diff_id)
                && vm.has_layer(&l.digest, &diff_id).unwrap_or(false)
            {
                newly.push((l.digest.clone(), diff_id));
            }
        }
        if newly.is_empty() {
            return;
        }
        let mut updates: Vec<(String, String, u64)> = Vec::with_capacity(newly.len());
        for (digest, diff_id) in newly {
            if updates.iter().any(|(d, _, _)| d == &digest) {
                continue;
            }
            // Confirm the committed `.done` marker is still present in the guest
            // right before marking durable and evicting the host blob (#1480).
            if !vm.has_layer(&digest, &diff_id).unwrap_or(false) {
                crate::diag::warn!("skipping host blob eviction: guest layer not confirmed", layer = digest);
                continue;
            }
            let unpacked_bytes = self
                .engine
                .store
                .known_unpacked_len(&digest)
                .unwrap_or_else(|| {
                    image
                        .layers
                        .iter()
                        .find(|l| l.digest == digest)
                        .map_or(0, |l| l.size)
                });
            updates.push((digest, diff_id, unpacked_bytes));
        }
        if let Err(e) = self.engine.store.mark_layers_unpacked(&updates) {
            crate::diag::warn!("failed to record unpacked pull layers", error = e);
            return;
        }
        for (digest, diff_id, _) in &updates {
            self.engine.note_durable_unpacked(digest, diff_id);
        }
        for l in &mut image.layers {
            if let Some((_, did, bytes)) = updates.iter().find(|(d, _, _)| d == &l.digest) {
                l.diff_id = Some(did.clone());
                l.unpacked_bytes = Some(*bytes);
            }
        }
        for (digest, _, _) in &updates {
            let has_source = image.repo_digest().is_some()
                || image.layers.iter().any(|l| l.digest == *digest && l.source.is_some());
            if has_source {
                self.engine.store.evict_pulled_blob(digest);
            }
        }
    }
}

/// Whether the guest's answer to a layer unpack matches the diff_id the
/// image's config names. `present` (the guest had the layer already, and
/// unpacked nothing now) matches only when this store has itself seen the
/// blob unpack to that diff_id: the guest's word that it has the blob
/// says nothing about what the config claims.
fn unpack_matches(line: &str, diff_id: &str, known: Option<&str>) -> bool {
    match line {
        "present" => known == Some(diff_id),
        computed => computed == diff_id,
    }
}

/// One layer on its way to the guest's unpack, as `len: u32 LE | bytes`
/// chunks written on a background thread so `download_tee` never blocks on
/// `vsock` I/O. If the bounded channel fills or the writer fails, the tee
/// closes its socket and drops out while the HTTP download continues.
struct UnpackSink {
    stream: Option<kiri_vmm::VsockStream>,
    f: Option<std::fs::File>,
    tx: Option<mpsc::SyncSender<Vec<u8>>>,
    queued: Arc<std::sync::atomic::AtomicUsize>,
    writer: Option<std::thread::JoinHandle<io::Result<()>>>,
    aborted: bool,
    digest: String,
    diff_ids: kiri_image::store::DiffIds,
    vm: Option<Arc<VmLink>>,
    unpacked: Arc<Mutex<Vec<(String, String)>>>,
    _inflight: Option<InflightStreamDigest>,
}

impl UnpackSink {
    fn spawn(
        stream: Option<kiri_vmm::VsockStream>,
        f: std::fs::File,
        header: Vec<u8>,
        digest: String,
        diff_ids: kiri_image::store::DiffIds,
        vm: Option<Arc<VmLink>>,
        unpacked: Arc<Mutex<Vec<(String, String)>>>,
        _inflight: Option<InflightStreamDigest>,
    ) -> io::Result<Self> {
        use std::io::Write;
        use std::sync::atomic::Ordering;
        let mut writer_f = f.try_clone()?;
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(UNPACK_QUEUE_CHUNKS);
        let queued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let queued_w = queued.clone();
        let writer = std::thread::Builder::new()
            .name("kiri-unpack".into())
            .spawn(move || -> io::Result<()> {
                if !header.is_empty() {
                    writer_f.write_all(&header)?;
                }
                while let Ok(frame) = rx.recv() {
                    let payload_len = frame.len().saturating_sub(4);
                    let res = writer_f.write_all(&frame);
                    queued_w.fetch_sub(payload_len, Ordering::AcqRel);
                    res?;
                }
                Ok(())
            })?;
        Ok(Self {
            stream,
            f: Some(f),
            tx: Some(tx),
            queued,
            writer: Some(writer),
            aborted: false,
            digest,
            diff_ids,
            vm,
            unpacked,
            _inflight,
        })
    }

    fn abort(&mut self) {
        use std::os::fd::AsRawFd;
        self.aborted = true;
        self.tx = None;
        if let Some(f) = self.f.take() {
            // SAFETY: `f` is an owned socket descriptor still open at this point.
            unsafe { libc::shutdown(f.as_raw_fd(), libc::SHUT_RDWR) };
        }
        self.stream = None;
    }
}

impl Drop for UnpackSink {
    fn drop(&mut self) {
        if self.tx.is_some() {
            self.abort();
        }
    }
}

impl std::io::Write for UnpackSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use std::sync::atomic::Ordering;
        if buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(u32::MAX as usize);
        if self.aborted {
            return Ok(n);
        }
        let prev = self.queued.fetch_add(n, Ordering::AcqRel);
        if prev.saturating_add(n) > UNPACK_QUEUE_BYTES {
            self.queued.fetch_sub(n, Ordering::AcqRel);
            self.abort();
            return Ok(n);
        }
        let mut frame = Vec::with_capacity(4 + n);
        frame.extend_from_slice(&(n as u32).to_le_bytes());
        frame.extend_from_slice(&buf[..n]);
        let sent = self.tx.as_ref().is_some_and(|tx| tx.try_send(frame).is_ok());
        if !sent {
            self.queued.fetch_sub(n, Ordering::AcqRel);
            self.abort();
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl kiri_image::registry::LayerSink for UnpackSink {
    fn finish(mut self: Box<Self>, diff_id: &str) {
        use std::io::{BufRead, Write};
        if self.aborted {
            crate::diag::warn!("a pulled layer was not unpacked on the way; it is sent at first use", layer = self.digest, error = "stream stalled");
            return;
        }
        self.tx = None;
        let writer_res = match self.writer.take() {
            Some(h) => h.join().unwrap_or_else(|_| Err(io::Error::other("unpack writer panicked"))),
            None => Ok(()),
        };
        let result = writer_res.and_then(|()| {
            let f = self.f.as_mut().ok_or_else(|| io::Error::other("unpack stream closed"))?;
            f.write_all(&0u32.to_le_bytes())?;
            let frame = super::api::guest_frame(f)?;
            match kiri_proto::decode(&frame) {
                Ok(kiri_proto::Msg::CopyDone) => {}
                Ok(kiri_proto::Msg::Error(m)) => return Err(io::Error::other(m.to_owned())),
                other => return Err(io::Error::other(format!("unexpected answer: {other:?}"))),
            }
            let mut line = String::new();
            let mut r = io::BufReader::new(&*f);
            r.read_line(&mut line)?;
            drop(r);
            let line = line.trim_end();
            // The unpacked tar must be the one the config names.
            let known = self.diff_ids.get(&self.digest);
            let keep = unpack_matches(line, diff_id, known.as_deref());
            f.write_all(if keep { b"y" } else { b"n" })?;
            let frame = super::api::guest_frame(f)?;
            let answer = kiri_proto::decode(&frame);
            if keep && line != "present" {
                // Computed by the guest from the blob's bytes as they came.
                self.diff_ids.record(&self.digest, line);
            }
            match answer {
                Ok(kiri_proto::Msg::CopyDone) if keep => {
                    if let Some(vm) = &self.vm {
                        vm.note_unpacked_layer(&self.digest, diff_id);
                    }
                    self.unpacked
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((self.digest.clone(), diff_id.to_owned()));
                    Ok(())
                }
                Ok(kiri_proto::Msg::Error(m)) => Err(io::Error::other(m.to_owned())),
                _ if !keep && line == "present" => Err(io::Error::other(format!("the guest had the layer already; that it unpacks to {diff_id}, as the image's config says, is not known here"))),
                _ if !keep => Err(io::Error::other(format!("unpacks to {line}, the image's config says {diff_id}"))),
                other => Err(io::Error::other(format!("unexpected answer: {other:?}"))),
            }
        });
        if let Err(e) = result {
            crate::diag::warn!("a pulled layer was not unpacked on the way; it is sent at first use", layer = self.digest, error = e);
        }
    }
}

/// Where a Linux host's guest (the agent, a process of this machine) keeps
/// its containers (kiri-init's data folder).
#[cfg(target_os = "linux")]
const LINUX_GUEST_CONTAINERS: &str = "/var/lib/kiri/containers";

/// Every build step's container id starts with this.
pub const STEP_ID_PREFIX: &str = "step-";

/// What a running build step reports.
pub enum StepEvent {
    Output(Stream, Vec<u8>),
    Exited { code: i32, oom: bool },
}

/// The network a build step runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepNetwork {
    /// The default bridge, as `docker run` without `--network`.
    Bridge,
    None,
    Host,
}

/// A build step to run: argv, env, user and working directory resolved,
/// its root the layers given (blob digest, media type), top first.
pub struct StepSpec<'a> {
    pub id: &'a str,
    pub layers: &'a [(String, String)],
    pub argv: &'a [String],
    pub env: &'a [String],
    pub cwd: &'a str,
    pub user: &'a str,
    pub hostname: &'a str,
    pub network: StepNetwork,
    /// Guest mount lines (`source\ttarget\tflags`, see kiri-init
    /// `stepmounts` for a step's own flags).
    pub mounts: &'a [String],
    /// Layers the mounts read (blob digest, media type), sent to the guest
    /// with the root's.
    pub mount_layers: &'a [(String, String)],
    /// Guest host-option lines (`rlimit` only, for `--ulimit`).
    pub opts: &'a [String],
    /// `RUN --security=insecure` with its entitlement: a privileged step.
    pub privileged: bool,
}

/// Set while the daemon shuts down: exits then are not restarts.
static SHUTTING_DOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// What a request that would boot the VM is told, if anything: a Stop
/// says so, and wins; a shutdown says to try again.
fn boot_refusal(stopped: bool, shutting_down: bool) -> Option<&'static str> {
    if stopped { Some(STOPPED) } else if shutting_down { Some(SHUTTING) } else { None }
}

/// `docker stop`'s default wait, when neither the request nor the container sets one.
pub const DEFAULT_STOP_TIMEOUT: i64 = 10;

/// A stop timeout in seconds as a wait; negative means as long as it takes.
pub fn stop_wait(secs: i64) -> Duration {
    if secs < 0 { Duration::from_secs(365 * 86_400) } else { Duration::from_secs(secs as u64) }
}

/// One network's DNS names for a renamed container: (bridge, IPv4 key, IPv6,
/// whether the network has IPv4 addresses, names).
type RenamedDns = (String, [u8; 4], Option<[u8; 16]>, bool, Vec<String>);

/// The names a `DnsRename` carries: each once (the guest's DNS names are
/// lowercase), none empty, in order (the container's name first) and no
/// more than the frame takes (`kiri_proto::MAX_DNS_NAMES`).
fn rename_names(names: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    names.into_iter().filter(|n| !n.is_empty() && seen.insert(n.to_ascii_lowercase())).take(kiri_proto::MAX_DNS_NAMES).collect()
}

/// An operation's hold on the VM ([`Engine::hold_awake`]). While any hold
/// exists, the VM does not sleep as idle.
#[must_use = "the VM is held awake only while the hold is kept"]
pub struct AwakeHold<'a>(&'a Engine);

impl Drop for AwakeHold<'_> {
    fn drop(&mut self) {
        self.0.touch();
        self.0.awake_holds.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl std::fmt::Debug for AwakeHold<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AwakeHold")
    }
}

pub enum CopyTransport {
    Vm(kiri_vmm::VsockStream),
    #[cfg(test)]
    Test(std::os::fd::OwnedFd),
}

/// A guest `COPY_PORT` session together with the hold that keeps the VM awake
/// until the caller finishes streaming over it.
pub struct CopyStream<'a> {
    transport: CopyTransport,
    _awake: AwakeHold<'a>,
}

impl std::fmt::Debug for CopyStream<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CopyStream")
    }
}

impl CopyStream<'_> {
    pub fn try_clone_file(&self) -> io::Result<std::fs::File> {
        let fd = match &self.transport {
            CopyTransport::Vm(s) => s.fd.try_clone()?,
            #[cfg(test)]
            CopyTransport::Test(fd) => fd.try_clone()?,
        };
        Ok(std::fs::File::from(fd))
    }
}

#[cfg(test)]
type CreateLayerFixture = Box<dyn Fn(&Engine) -> io::Result<()> + Send + Sync>;

#[cfg(test)]
type CopyFixture = Box<dyn Fn(&Engine, u8, &str, &str, u32) -> Result<std::os::fd::OwnedFd, Error> + Send + Sync>;

#[cfg(test)]
type TrimDiskFixture = Box<dyn Fn(&Engine, Duration) -> io::Result<(u64, u64, u64)> + Send + Sync>;

#[cfg(test)]
type RemoveVolumeFixture = Box<dyn Fn(&str) -> io::Result<()> + Send + Sync>;

#[cfg(test)]
type HasLayerFixture = Box<dyn Fn(&str, &str) -> bool + Send + Sync>;

#[cfg(test)]
type PackLayerFixture = Box<dyn Fn(&str, &mut dyn io::Write) -> io::Result<u64> + Send + Sync>;

#[cfg(test)]
type NetAttachFn = Box<dyn Fn(&str, u32, &str, [u8; 4]) -> io::Result<()> + Send + Sync>;

#[cfg(test)]
type NetPublishFn = Box<dyn Fn(&str, &[super::ports::Binding], [u8; 4], Option<std::net::IpAddr>) -> io::Result<super::ports::Forwards> + Send + Sync>;

#[cfg(test)]
pub(super) struct GuestNetFixture {
    pub attach: NetAttachFn,
    pub detach: NetAttachFn,
    pub publish: NetPublishFn,
}

type AttachedNet = (super::network::Network, [u8; 4], Option<[u8; 16]>);

/// A container-scoped control link: either the VM/node agent ([`VmLink`]) or a
/// per-pod keeper ([`super::keeperlink::KeeperLink`], design.md K14, Piece 3b-2b).
#[derive(Clone)]
pub(crate) enum ContainerLink {
    Vm(Arc<VmLink>),
    #[cfg(unix)]
    Keeper(Arc<super::keeperlink::KeeperLink>),
}

#[cfg(unix)]
fn keeper_io_err(e: super::keeperlink::KeeperLinkError) -> io::Error {
    match e {
        super::keeperlink::KeeperLinkError::DeadlineExceeded => io::Error::new(io::ErrorKind::TimedOut, "keeper request deadline exceeded"),
        super::keeperlink::KeeperLinkError::Unavailable => io::Error::new(io::ErrorKind::WouldBlock, "keeper busy (outbox full)"),
        super::keeperlink::KeeperLinkError::Closed(why) => io::Error::new(io::ErrorKind::BrokenPipe, format!("keeper link closed: {why}")),
        super::keeperlink::KeeperLinkError::Remote(msg) => io::Error::other(msg),
    }
}

#[cfg(unix)]
const KEEPER_LONG_TIMEOUT: Duration = Duration::from_secs(120);
#[cfg(unix)]
const KEEPER_FAST_TIMEOUT: Duration = Duration::from_secs(30);

impl ContainerLink {
    fn as_vm(&self) -> Option<&Arc<VmLink>> {
        match self {
            ContainerLink::Vm(vm) => Some(vm),
            #[cfg(unix)]
            ContainerLink::Keeper(_) => None,
        }
    }

    fn require_vm(&self, what: &str) -> io::Result<&Arc<VmLink>> {
        self.as_vm()
            .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, format!("{what} is not supported on a pod keeper")))
    }

    fn is_disconnected(&self) -> bool {
        match self {
            ContainerLink::Vm(vm) => vm.is_disconnected(),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k.is_closed(),
        }
    }

    fn is_lost(&self) -> bool {
        match self {
            ContainerLink::Vm(vm) => vm.is_lost(),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k.is_closed(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run(
        &self,
        id: &str,
        layers: &[String],
        argv: &[String],
        env: &[String],
        cwd: &str,
        user: &str,
        hostname: &str,
        flags: u32,
        net: kiri_proto::Net<'_, String>,
        mounts: &[String],
        limits: &kiri_proto::Limits,
        caps: u64,
        opts: &[String],
        seccomp: &[u8],
        cancel: &std::sync::atomic::AtomicBool,
    ) -> io::Result<u32> {
        match self {
            ContainerLink::Vm(vm) => vm.run(id, layers, argv, env, cwd, user, hostname, flags, net, mounts, limits, caps, opts, seccomp, cancel),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => {
                let (pid, mut starting) = k
                    .run(
                        id,
                        |o| {
                            kiri_proto::encode_run(
                                o, id, layers, argv, env, cwd, user, hostname, flags, net, mounts, limits, caps, opts, seccomp,
                            );
                        },
                        KEEPER_LONG_TIMEOUT,
                    )
                    .map_err(keeper_io_err)?;
                while starting {
                    if cancel.load(std::sync::atomic::Ordering::SeqCst) {
                        let _ = k.cancel_start(id);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                    let (_, still) = k.await_start(id, KEEPER_LONG_TIMEOUT).map_err(keeper_io_err)?;
                    starting = still;
                }
                Ok(pid)
            }
        }
    }

    fn cancel_start(&self, id: &str) -> io::Result<()> {
        match self {
            ContainerLink::Vm(vm) => vm.cancel_start(id),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k.cancel_start(id).map_err(keeper_io_err),
        }
    }

    fn go(&self, id: &str) -> io::Result<()> {
        match self {
            ContainerLink::Vm(vm) => vm.go(id),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k.go(id, KEEPER_FAST_TIMEOUT).map_err(keeper_io_err),
        }
    }

    fn kill(&self, id: &str, signal: u32) -> io::Result<()> {
        match self {
            ContainerLink::Vm(vm) => vm.kill(id, signal),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k.kill(id, signal).map_err(keeper_io_err),
        }
    }

    fn remove(&self, id: &str) -> io::Result<()> {
        match self {
            ContainerLink::Vm(vm) => vm.remove(id),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k.remove(id).map_err(keeper_io_err),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn exec(
        &self,
        container_id: &str,
        exec_id: &str,
        argv: &[String],
        env: &[String],
        cwd: &str,
        user: &str,
        flags: u32,
        caps: u64,
        opts: &[String],
    ) -> io::Result<u32> {
        match self {
            ContainerLink::Vm(vm) => vm.exec(container_id, exec_id, argv, env, cwd, user, flags, caps, opts),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k
                .exec(
                    exec_id,
                    |o| kiri_proto::encode_exec(o, container_id, exec_id, argv, env, cwd, user, flags, caps, opts),
                    KEEPER_LONG_TIMEOUT,
                )
                .map_err(keeper_io_err),
        }
    }

    fn start_exec(&self, id: &str) -> io::Result<()> {
        match self {
            ContainerLink::Vm(vm) => vm.start_exec(id),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k.start_exec(id, KEEPER_FAST_TIMEOUT).map_err(keeper_io_err),
        }
    }

    fn input(&self, id: &str, data: &[u8]) -> io::Result<()> {
        match self {
            ContainerLink::Vm(vm) => vm.input(id, data),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k.input(id, data).map_err(keeper_io_err),
        }
    }

    fn close_stdin(&self, id: &str) -> io::Result<()> {
        match self {
            ContainerLink::Vm(vm) => vm.close_stdin(id),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k.close_stdin(id).map_err(keeper_io_err),
        }
    }

    fn resize(&self, id: &str, rows: u16, cols: u16) -> io::Result<()> {
        match self {
            ContainerLink::Vm(vm) => vm.resize(id, rows, cols),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k.resize(id, rows, cols).map_err(keeper_io_err),
        }
    }

    fn update(&self, id: &str, limits: kiri_proto::Limits) -> io::Result<()> {
        match self {
            ContainerLink::Vm(vm) => vm.update(id, limits),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k.update(id, limits, KEEPER_FAST_TIMEOUT).map_err(keeper_io_err),
        }
    }

    fn freeze(&self, id: &str, paused: bool) -> io::Result<()> {
        match self {
            ContainerLink::Vm(vm) => vm.freeze(id, paused),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k.freeze(id, paused, KEEPER_FAST_TIMEOUT).map_err(keeper_io_err),
        }
    }

    fn container_stats(&self, id: &str) -> io::Result<kiri_proto::ContainerStats> {
        match self {
            ContainerLink::Vm(vm) => vm.container_stats(id),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k.stats(id, KEEPER_FAST_TIMEOUT).map_err(keeper_io_err),
        }
    }

    fn top(&self, id: &str) -> io::Result<Vec<String>> {
        match self {
            ContainerLink::Vm(vm) => vm.top(id),
            #[cfg(unix)]
            ContainerLink::Keeper(k) => k.top(id, KEEPER_FAST_TIMEOUT).map_err(keeper_io_err),
        }
    }
}

pub struct Engine {
    pub volumes: Mutex<super::volumes::Volumes>,
    pub plugins: Arc<crate::plugins::Plugins>,
    /// The VM, while it is awake. It sleeps (powers off, freeing all its
    /// memory) when idle, and boots again on the next request.
    link: Mutex<Option<Arc<VmLink>>>,
    /// Non-agent links (one per pod keeper), keyed by [`LinkId`].
    /// [`LinkId::AGENT`] stays in `link` so VM sleep and recovery are unchanged.
    links: Mutex<HashMap<LinkId, ContainerLink>>,
    /// Monotonic allocator for non-zero pod-keeper [`LinkId`]s.
    next_link_id: std::sync::atomic::AtomicU64,
    /// Serialises retirement and boot without blocking access to the link.
    waking: Mutex<()>,
    #[cfg(test)]
    boot_attempts: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    create_layer_fixture: OnceLock<CreateLayerFixture>,
    #[cfg(test)]
    copy_fixture: OnceLock<CopyFixture>,
    #[cfg(test)]
    trim_disk_fixture: OnceLock<TrimDiskFixture>,
    #[cfg(test)]
    remove_volume_fixture: OnceLock<RemoveVolumeFixture>,
    #[cfg(test)]
    pub(super) has_layer_fixture: OnceLock<HasLayerFixture>,
    #[cfg(test)]
    pub(super) pack_layer_fixture: OnceLock<PackLayerFixture>,
    #[cfg(test)]
    pub(super) guest_net_fixture: OnceLock<GuestNetFixture>,
    /// Unix seconds of the last API request; drives the idle sleep.
    last_activity: std::sync::atomic::AtomicU64,
    /// Operations in progress that hold the VM awake ([`Engine::hold_awake`]).
    awake_holds: std::sync::atomic::AtomicUsize,
    /// Set while the VM is being put to sleep, so its stop is not an error.
    sleeping: std::sync::atomic::AtomicBool,
    /// Stopped from the window: the VM stays off, whatever asks for it
    /// (a build, a docker command, a share), until Start. Unlike the idle
    /// sleep, which the next request wakes. Kept across engine restarts by
    /// a file in the state dir (`stopped`).
    stopped: std::sync::atomic::AtomicBool,
    pub store: Store,
    pub networks: Mutex<Networks>,
    state: Mutex<State>,
    changed: Condvar,
    /// Serialises sending layers, so two creates of a new image don't send
    /// the same layers twice.
    layers: Mutex<()>,
    /// Number of active streamed guest-unpack sessions (`GuestUnpack` with a
    /// live VM). While non-zero, `prune_layers_with` defers `RetainLayers` so
    /// active `.tmp-*` unpacks and uncommitted layers are never swept (#1480).
    active_stream_unpacks: std::sync::atomic::AtomicUsize,
    /// Layer digests currently being streamed over `COPY_PORT` (`LAYER_UNPACK`),
    /// preventing duplicate concurrent unpacks of the same digest (#1480).
    inflight_stream_digests: Mutex<std::collections::HashSet<String>>,
    records: PathBuf,
    /// Serialises writes of `containers.json`. Taken before the engine's
    /// state lock, never while holding it.
    saving: Mutex<()>,
    /// Wakes the thread that syncs `containers.json` to disk after a save
    /// (`start_syncer`); none once `shutdown` has stopped it.
    syncer: Mutex<Option<Sender<()>>>,
    /// Syncs of `containers.json` the syncer thread has made.
    syncer_syncs: Arc<std::sync::atomic::AtomicU64>,
    /// Why the container list may be missing containers, found by `load`
    /// (or by a save that kept a copy later): what `docker info` warns
    /// about. While any of it holds nothing is deleted for not being in the
    /// list (see [`Damage`]).
    records_damage: Mutex<Damage>,
    /// Length and hash of what is on disk as `containers.json` as far as
    /// this engine knows (what it read at start, then what it wrote), kept
    /// only while the list may be damaged: a save then keeps a file it did
    /// not write as a copy before replacing it (`keep_foreign_copy`).
    on_disk: Mutex<Option<(usize, u64)>>,
    /// The damaged list's bytes while no copy of them could be kept: `save`
    /// keeps them aside first, and replaces nothing until it could.
    pending_copy: Mutex<Option<Vec<u8>>>,
    /// Monotonic counter incremented when a native build `Ports` releases its
    /// pinned blobs, so `prune_blobs` never deletes newly cached step layers
    /// against an older `cache_records` snapshot.
    forge_epoch: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    forge_state_dir: Mutex<Option<PathBuf>>,
    me: OnceLock<Weak<Engine>>,
    /// Containers that come back on Start: the ones whose restart policy
    /// would have started them when the daemon came up, held because Kiri
    /// was stopped (Start starts them) or because the VM did not boot
    /// (`retry_held` tries it again), and the ones Stop (or the VM's sleep on
    /// request) stopped, which `always` and `unless-stopped` bring back.
    held_restarts: Mutex<Vec<String>>,
    /// Taken by Stop (`sleep_now`) for its whole run and by `start_held`
    /// while it starts held containers. A Stop during a Start waits for the
    /// one container being started, then stops it with the rest, and the
    /// ones not started yet stay held; a Start during a Stop starts them
    /// once the Stop is done.
    power: Mutex<()>,
    /// Set while `sleep_now` stops containers: those exits are the engine's,
    /// not ends the restart policy answers (Start brings them back).
    parking: std::sync::atomic::AtomicBool,
    /// Memory ceiling and the balloon's current target, in bytes. The
    /// ceiling is read again at each boot, so Settings applies on restart.
    ceiling: std::sync::atomic::AtomicU64,
    /// CPUs the running VM has.
    cpus: std::sync::atomic::AtomicUsize,
    /// Data disk capacity in GiB the running VM booted with (macOS).
    disk_gb: std::sync::atomic::AtomicU64,
    /// Set on macOS when a guest operation reports `/var/lib/kiri` read-only;
    /// cleared when a fresh VM boots.
    guest_storage_ro: std::sync::atomic::AtomicBool,
    /// Swap in MiB the running VM booted with (macOS).
    swap_mib: std::sync::atomic::AtomicU64,
    /// Whether the running macOS VM booted with `VZNATNetworkDeviceAttachment`.
    shared_nat: std::sync::atomic::AtomicBool,
    /// Whether the running macOS VM booted with Kiri's native Hypervisor.framework backend.
    running_hvf: std::sync::atomic::AtomicBool,
    /// Whether the running macOS VM booted with nested virtualization (`/dev/kvm`).
    nested_virtualization: std::sync::atomic::AtomicBool,
    /// Whether the running macOS VM's threads ask for the performance cores (hvf only).
    fast_cores: std::sync::atomic::AtomicBool,
    /// Whether the running macOS VM dynamically adjusts its memory balloon
    /// (`KIRI_NO_BALLOON`, else `vm.json`'s `balloon`, else `true`).
    balloon_enabled: std::sync::atomic::AtomicBool,
    /// Optional minimum memory floor in bytes (`vm.json`'s `memory_min_mib`,
    /// clamped to `0..=ceiling`).
    memory_min: std::sync::atomic::AtomicU64,
    /// Monotonic count of guest `Event::Pressure` notifications that showed a
    /// real shortage (MemAvailable under the headroom, and not a mild stall
    /// inside the shrink's settle window) so the balloon loop refreshes its
    /// shrink cooldown even when `target == ceiling`.
    pressure_events: std::sync::atomic::AtomicU64,
    /// When the balloon last shrank (`None` before the first shrink, and again
    /// once the VM sleeps or goes away): a stall within `SHRINK_SETTLE` of it
    /// is the shrink's own reclaim, not a shortage. Monotonic, so an NTP step
    /// cannot move it.
    last_shrink: Mutex<Option<std::time::Instant>>,
    memory_target: Mutex<u64>,
    memory_status: Mutex<BalloonStatusTracker>,
    /// What the guest last used, in bytes (0 while asleep): the balloon's
    /// measure, without the pages the balloon itself holds.
    memory_used: std::sync::atomic::AtomicU64,
    /// The guest's last MemAvailable from /proc/meminfo, in KiB (0 while
    /// asleep): the figure behind a memory kill's log line.
    mem_available_kib: std::sync::atomic::AtomicU64,
    /// How starved of memory the guest is: PSI "full avg10" in hundredths
    /// of a percent (0 while asleep), and processes killed for memory since it booted.
    memory_stall: std::sync::atomic::AtomicU64,
    oom_kills: std::sync::atomic::AtomicU64,
    /// How busy the VM was over the last couple of seconds, in hundredths of a
    /// percent of all its CPUs (0 while asleep).
    cpu_permyriad: std::sync::atomic::AtomicU32,
    /// `docker events`: recent ones for `--since`, and who is listening.
    events: Mutex<Events>,
    /// containerd's events (`ctr events`): Docker's activity appears there
    /// too, in namespace `moby`.
    pub bus: Arc<super::events::Bus>,
    /// containerd's namespaced records (content, images, leases), the
    /// ingests of `Content.Write`, and the collector over them and Docker.
    pub meta: Arc<super::meta::Meta>,
    pub ingests: Arc<super::ingest::Ingests>,
    pub gc: super::gc::Gc,
    /// The op under which each container is being stopped (a restartvm, a
    /// recreate, `kiri k8s set`), so its exit is attributed to that
    /// operation instead of a memory kill. Cleared on exit, destroy, restart
    /// or VM loss.
    stopping_ops: Mutex<HashMap<String, String>>,
    /// Kubernetes LoadBalancer services published on the Mac's localhost:
    /// (port, protocol) → its forward.
    k8s_lb: Mutex<HashMap<(u16, String), super::ports::Forwards>>,
    /// The cluster's pod and service ranges routed to the node, in which VM
    /// (its link's address) and through which node address.
    k8s_routes: Mutex<Option<(usize, [u8; 4])>>,
    /// Shares of Kubernetes services and pods: the Mac port → its forward
    /// to a cluster address. They go when the cluster does.
    k8s_fwd: Mutex<HashMap<u16, super::ports::Forwards>>,
    /// Engine ids of containerd tasks' containers, and who hears about them.
    owned: Mutex<std::collections::HashSet<String>>,
    owned_hooks: OnceLock<Arc<dyn OwnedHooks>>,
    /// Each image's config Labels by config digest, for `docker images` and
    /// `system df`, so a listing does not read every config from disk.
    /// Configs are content-addressed, so an entry never goes stale; entries
    /// of images no longer stored are dropped on the next listing.
    image_labels: Mutex<HashMap<String, serde_json::Value>>,
    /// The running VM's uplink status for `/info` and `kiri diag report` (#435).
    uplink: Mutex<serde_json::Value>,
    /// Persisted and short-TTL cached volume byte sizes (`GET /kiri/volumes/sizes`
    /// and `<state_dir>/volume-sizes.json`), tracking volumes dirtied since the
    /// last guest disk measurement while leaving `GET /system/df` live.
    volume_sizes_cache: Mutex<VolumeSizesCache>,
    /// Set when guest storage deletions occur (`remove`, layer prune, volume
    /// delete, build cache prune) so the next macOS idle cycle runs `FITRIM`.
    disk_dirty: std::sync::atomic::AtomicBool,
    /// Last retained layer digest set seen on boot or live `prune_layers`.
    retained_layers_known: Mutex<Option<HashSet<String>>>,
    /// True once node-mode keeper adoption has completed (always true outside
    /// node mode). Gates `retained_layers()` and node-agent `Retain` (R6, K13).
    adoption_done: std::sync::atomic::AtomicBool,
    /// Dynamic provider of CRI pod layer digests from `cri.json` + adopted
    /// keeper inventories so `RetainLayers` always preserves pod layers (R1).
    pod_layers_fn: Mutex<Option<Box<dyn Fn() -> Vec<String> + Send + Sync>>>,
    /// Callback invoked when a pod keeper link closes so the daemon checks
    /// keeper liveness and re-attaches live keepers or cleans dead ones (K6).
    on_keeper_closed: Mutex<Option<Arc<dyn Fn(LinkId) + Send + Sync>>>,
}

struct VolumeSizesCache {
    path: PathBuf,
    generation: u64,
    measured_at: Option<std::time::Instant>,
    sizes: HashMap<String, u64>,
    dirty: HashSet<String>,
}

pub(super) struct VolumeSizesSnapshot {
    pub generation: u64,
    pub fresh_ttl: bool,
    pub sizes: HashMap<String, u64>,
    pub dirty: HashSet<String>,
}

impl VolumeSizesCache {
    fn load(root: &std::path::Path, current: &[super::volumes::Volume]) -> VolumeSizesCache {
        let path = root.join("volume-sizes.json");
        let mut sizes: HashMap<String, u64> = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_default(),
            Err(_) => HashMap::new(),
        };
        sizes.retain(|k, _| current.iter().any(|v| v.name == *k && v.options.is_empty()));
        VolumeSizesCache {
            path,
            generation: 0,
            measured_at: None,
            sizes,
            dirty: HashSet::new(),
        }
    }

    fn save(&self) {
        if let Ok(json) = serde_json::to_vec(&self.sizes) {
            let tmp = self.path.with_extension("json.tmp");
            if let Err(e) = std::fs::write(&tmp, json).and_then(|()| std::fs::rename(&tmp, &self.path)) {
                crate::diag::error!("saving volume sizes failed", error = e);
            }
        }
    }
}

/// k3s's pod and service ranges, which `kiri k8s` leaves at their defaults.
pub const K8S_RANGES: [([u8; 4], u8); 2] = [([10, 42, 0, 0], 16), ([10, 43, 0, 0], 16)];

/// Whether an address is in the cluster's pod or service range.
pub fn in_k8s_ranges(ip: [u8; 4]) -> bool {
    K8S_RANGES.iter().any(|(net, bits)| {
        let mask = u32::MAX << (32 - *bits as u32);
        u32::from_be_bytes(ip) & mask == u32::from_be_bytes(*net)
    })
}

/// Events kept for `docker events --since`.
const RECENT_EVENTS: usize = 512;
/// Events queued for a slow listener before it starts missing some.
const EVENT_QUEUE: usize = 256;

#[derive(Default)]
struct Events {
    recent: VecDeque<serde_json::Value>,
    listeners: Vec<std::sync::mpsc::SyncSender<serde_json::Value>>,
}

/// Diagnostic classification for a container exit (`Engine::classify_exit`).
#[derive(Debug, PartialEq, Eq)]
enum ExitLog {
    MemoryKill {
        name: String,
        exit_code: i32,
        mem_available_mib: u64,
        psi_full_avg10: u64,
        /// `(target_mib, ceiling_mib)` on macOS after balloon relief; `None` on
        /// Linux hosts, which have no balloon.
        balloon: Option<(u64, u64)>,
    },
    OpStop {
        kind: String,
        name: String,
        exit_code: i32,
        op: String,
    },
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Engine")
    }
}

#[derive(Debug)]
pub enum Error {
    NotFound(String),
    Conflict(String),
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

fn ns(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

/// A container the VM's crash stopped, that its restart policy brings back
/// as soon as a new VM is up (`recover_vm`).
fn recover_after_vm_loss(c: &Container) -> bool {
    c.link.is_agent() && c.vm_stopped && c.restart_pending && c.status == Status::Exited && !c.stopped_by_user && !c.spec.auto_remove
        && matches!(c.spec.restart.name.as_str(), "always" | "unless-stopped")
}

fn from_ns(n: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_nanos(n)
}

impl Engine {
    /// Boots the guest, loads saved containers and restarts the ones whose
    /// restart policy says so.
    pub fn boot(store: Store) -> io::Result<Arc<Engine>> {
        let records = store.root().join("containers.json");
        let ceiling = memory_ceiling();
        let networks = Mutex::new(Networks::load(store.root())?);
        let loaded_volumes = super::volumes::Volumes::load(store.root())?;
        let volume_sizes_cache = Mutex::new(VolumeSizesCache::load(store.root(), loaded_volumes.all()));
        let volumes = Mutex::new(loaded_volumes);
        let plugins = crate::plugins::Plugins::load(store.root().join("plugins"));
        let meta = Arc::new(super::meta::Meta::open(store.root())?);
        let ingests = super::ingest::Ingests::open(store.root())?;
        let engine = Arc::new(Engine {
            meta,
            ingests,
            gc: super::gc::Gc::default(),
            volumes,
            plugins,
            link: Mutex::new(None),
            links: Mutex::new(HashMap::new()),
            next_link_id: std::sync::atomic::AtomicU64::new(1),
            waking: Mutex::new(()),
            #[cfg(test)]
            boot_attempts: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            create_layer_fixture: OnceLock::new(),
            #[cfg(test)]
            copy_fixture: OnceLock::new(),
            #[cfg(test)]
            trim_disk_fixture: OnceLock::new(),
            #[cfg(test)]
            remove_volume_fixture: OnceLock::new(),
            #[cfg(test)]
            has_layer_fixture: OnceLock::new(),
            #[cfg(test)]
            pack_layer_fixture: OnceLock::new(),
            #[cfg(test)]
            guest_net_fixture: OnceLock::new(),
            last_activity: std::sync::atomic::AtomicU64::new(now_secs()),
            awake_holds: std::sync::atomic::AtomicUsize::new(0),
            sleeping: std::sync::atomic::AtomicBool::new(false),
            stopped: std::sync::atomic::AtomicBool::new(stopped_marker().is_some_and(|f| f.exists())),
            networks,
            store,
            state: Mutex::default(),
            changed: Condvar::new(),
            layers: Mutex::new(()),
            active_stream_unpacks: std::sync::atomic::AtomicUsize::new(0),
            inflight_stream_digests: Mutex::default(),
            records,
            saving: Mutex::new(()),
            records_damage: Mutex::new(Damage::default()),
            pending_copy: Mutex::new(None),
            on_disk: Mutex::new(None),
            syncer: Mutex::new(None),
            syncer_syncs: Arc::default(),
            forge_epoch: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            forge_state_dir: Mutex::new(None),
            me: OnceLock::new(),
            held_restarts: Mutex::new(Vec::new()),
            power: Mutex::new(()),
            parking: std::sync::atomic::AtomicBool::new(false),
            ceiling: std::sync::atomic::AtomicU64::new(ceiling),
            cpus: std::sync::atomic::AtomicUsize::new(vm_cpus()),
            disk_gb: std::sync::atomic::AtomicU64::new(vm_disk_gb()),
            guest_storage_ro: std::sync::atomic::AtomicBool::new(false),
            swap_mib: std::sync::atomic::AtomicU64::new(vm_swap_mib()),
            shared_nat: std::sync::atomic::AtomicBool::new(shared_nat()),
            running_hvf: std::sync::atomic::AtomicBool::new(kiri_vmm::hvf_active()),
            nested_virtualization: std::sync::atomic::AtomicBool::new(false),
            fast_cores: std::sync::atomic::AtomicBool::new(false),
            balloon_enabled: std::sync::atomic::AtomicBool::new(balloon_enabled()),
            memory_min: std::sync::atomic::AtomicU64::new(memory_min_bytes(ceiling)),
            pressure_events: std::sync::atomic::AtomicU64::new(0),
            last_shrink: Mutex::new(None),
            memory_target: Mutex::new(ceiling),
            memory_status: Mutex::new(BalloonStatusTracker::asleep()),
            memory_used: std::sync::atomic::AtomicU64::new(0),
            mem_available_kib: std::sync::atomic::AtomicU64::new(0),
            memory_stall: std::sync::atomic::AtomicU64::new(0),
            oom_kills: std::sync::atomic::AtomicU64::new(0),
            cpu_permyriad: std::sync::atomic::AtomicU32::new(0),
            events: Mutex::new(Events::default()),
            bus: Arc::default(),
            stopping_ops: Mutex::new(HashMap::new()),
            k8s_lb: Mutex::new(HashMap::new()),
            k8s_routes: Mutex::new(None),
            k8s_fwd: Mutex::new(HashMap::new()),
            owned: Mutex::default(),
            owned_hooks: OnceLock::new(),
            image_labels: Mutex::new(HashMap::new()),
            uplink: Mutex::new(serde_json::Value::Null),
            volume_sizes_cache,
            disk_dirty: std::sync::atomic::AtomicBool::new(false),
            retained_layers_known: Mutex::new(None),
            adoption_done: std::sync::atomic::AtomicBool::new({
                #[cfg(all(target_os = "linux", not(test)))]
                {
                    !crate::node::node_mode()
                }
                #[cfg(not(all(target_os = "linux", not(test))))]
                {
                    true
                }
            }),
            pod_layers_fn: Mutex::new(None),
            on_keeper_closed: Mutex::new(None),
        });
        let _ = engine.me.set(Arc::downgrade(&engine));
        // Keep images referenced by existing containers (or an in-flight
        // create, or a damaged container list) as untagged `sha256:...`
        // records when a tag is repointed or re-pulled (#1589).
        let retainer_engine = Arc::downgrade(&engine);
        engine.store.set_image_retainer(Arc::new(move |img| {
            let Some(e) = retainer_engine.upgrade() else {
                return false;
            };
            if e.keeps_everything() {
                return true;
            }
            let st = e.lock();
            if st.containers.values().any(|c| {
                c.spec.image_id == img.config_digest
                    && (c.layers.is_empty() || c.layers.iter().eq(img.layers.iter().rev().map(|l| &l.digest)))
            }) {
                return true;
            }
            !img.layers.is_empty() && img.layers.iter().all(|l| st.pinned_layers.contains_key(&l.digest))
        }));
        engine.plugins.set_bridge(Arc::new(crate::plugins::api::DaemonBridge(Arc::downgrade(&engine))));
        engine.start_syncer();
        engine.load()?;
        *engine.retained_layers_known.lock().unwrap_or_else(|e| e.into_inner()) =
            engine.retained_layers().map(|v| v.into_iter().collect());
        engine.start_balloon();
        engine.start_cpu_meter();
        engine.start_sleeper();
        engine.start_clock();
        engine.start_k8s_lb();
        #[cfg(target_os = "macos")]
        super::watch::start(Arc::downgrade(&engine));
        #[cfg(target_os = "linux")]
        engine.clean_left_steps();
        Ok(engine)
    }

    /// On a Linux host the guest is started only for the first container,
    /// and its start is what clears a killed engine's leftovers (its sweep,
    /// then `Retain`). Build steps a killed daemon left behind (their
    /// folders, mounts and cgroups) would then stay until a container ran:
    /// when there are any, the guest is started now, in the background.
    /// Only with the native builder in use: switched off, start-up does
    /// what it did before the builder (a step's leftovers then go with the
    /// guest's own sweep, at the first container).
    #[cfg(target_os = "linux")]
    fn clean_left_steps(self: &Arc<Self>) {
        if !self.store.native_checks() {
            return;
        }
        let left = std::fs::read_dir(LINUX_GUEST_CONTAINERS).map(|d| d.flatten().any(|e| e.file_name().to_string_lossy().starts_with(STEP_ID_PREFIX))).unwrap_or(false);
        if !left {
            return;
        }
        let me = Arc::downgrade(self);
        let _ = std::thread::Builder::new().name("kiri-clean-steps".into()).spawn(move || {
            if let Some(engine) = me.upgrade() {
                let _ = engine.vm();
            }
        });
    }

    /// Why the container list may be missing containers, for `docker info`.
    pub fn records_damage(&self) -> Vec<String> {
        self.records_damage.lock().unwrap_or_else(|e| e.into_inner()).message(&self.records).into_iter().collect()
    }

    /// Actionable error when Kiri's storage filesystem is mounted read-only
    /// (`ST_RDONLY`, `ro`, or ext4 `emergency_ro`, #768).
    pub fn storage_readonly(&self) -> Option<String> {
        #[cfg(target_os = "macos")]
        if self.guest_storage_ro.load(std::sync::atomic::Ordering::Acquire) {
            let root = self.store.root();
            return Some(super::rofs::macos_readonly_message(root, super::rofs::host_free_bytes(root)));
        }
        #[cfg(not(target_os = "macos"))]
        let _ = &self.guest_storage_ro;
        super::rofs::check_daemon_storage(Some(self.store.root()))
    }

    fn map_guest_rofs_io(&self, err: io::Error, layer_store_op: bool) -> io::Error {
        #[cfg(target_os = "macos")]
        {
            let (err, matched) = super::rofs::rewrite_macos_guest_error(self.store.root(), err, layer_store_op);
            if matched {
                self.guest_storage_ro.store(true, std::sync::atomic::Ordering::Release);
            }
            err
        }
        #[cfg(target_os = "linux")]
        {
            super::rofs::rewrite_linux_guest_error(err, layer_store_op)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = layer_store_op;
            err
        }
    }

    /// Whether Kiri's Linux volumes directory sits on ZFS (#607).
    pub fn storage_zfs(&self) -> bool {
        super::rofs::is_daemon_storage_zfs(Some(self.store.root()))
    }

    /// What the agent found wrong with a Linux host, for `docker info`
    /// (`VmLink::host_warnings`), a read-only storage filesystem, or a Mac VM
    /// uplink fallback failure.
    pub fn host_warnings(&self) -> Vec<String> {
        let mut out: Vec<String> = self.storage_readonly().into_iter().collect();
        out.extend(self.awake().map(|vm| vm.host_warnings()).unwrap_or_default());
        if let Some(w) = self.uplink.lock().unwrap_or_else(|e| e.into_inner())["warning"].as_str() {
            out.push(w.to_owned());
        }
        out
    }

    /// Publishes the build image mirror's port to a running Linux host agent.
    pub fn write_mirror_port(&self, port: u16) {
        if let Some(vm) = self.awake() {
            vm.write_mirror_port(port);
        }
    }

    /// The running VM's uplink status for `/info` and `kiri diag report`.
    pub fn uplink_info(&self) -> serde_json::Value {
        self.uplink.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Waits up to 2 s for macOS `bootpd` to lease `eth0` in the VM; if DHCP
    /// does not answer (e.g. another app bound UDP port 67), configures the
    /// VM's uplink directly from the Mac's `vmnet` bridge (#435).
    #[cfg(target_os = "macos")]
    fn ensure_uplink(&self, vm: &VmLink) {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok((ip, gw)) = vm.uplink() {
                *self.uplink.lock().unwrap_or_else(|e| e.into_inner()) = serde_json::json!({
                    "mode": "dhcp",
                    "ip": std::net::Ipv4Addr::from(ip).to_string(),
                    "gateway": std::net::Ipv4Addr::from(gw).to_string(),
                });
                return;
            }
            if vm.is_disconnected() {
                return;
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(Duration::from_millis(100)));
        }
        let udp67 = super::vmnet::udp67_holder();
        let status = match super::vmnet::discover_uplink(self.store.root())
            .and_then(|(b, ip)| vm.set_uplink(ip, b.prefix, b.gateway, b.gateway).map(|()| (b, ip)).map_err(|e| e.to_string()))
        {
            Ok((b, addr)) => {
                let (ip, gw) = (format!("{}/{}", std::net::Ipv4Addr::from(addr), b.prefix), std::net::Ipv4Addr::from(b.gateway).to_string());
                crate::diag::warn!("VM DHCP did not answer; configured VM uplink directly from Mac", bridge = b.name, ip = ip, gateway = gw, dns = gw, udp67 = udp67.as_deref().unwrap_or("none visible"));
                serde_json::json!({"mode": "static-fallback", "bridge": b.name, "ip": ip, "gateway": gw, "dns": gw, "udp67": udp67})
            }
            Err(reason) => {
                crate::diag::warn!("VM DHCP did not answer and static uplink fallback failed", error = reason, udp67 = udp67.as_deref().unwrap_or("none visible"));
                let holder = udp67.as_deref().map(|h| format!(" (UDP port 67 held by {h})")).unwrap_or_default();
                let warning = format!("VM has no IPv4 uplink: DHCP did not answer and static fallback failed: {reason}{holder}");
                serde_json::json!({"mode": "fallback-failed", "reason": reason, "udp67": udp67, "warning": warning})
            }
        };
        *self.uplink.lock().unwrap_or_else(|e| e.into_inner()) = status;
    }

    /// Why unpacked layers may belong to images the image list lost, for
    /// `docker info`.
    pub fn image_damage(&self) -> Option<String> {
        image_damage_message(&self.store.index_damage(), self.store.root())
    }

    /// Whether nothing is deleted for not being in the container list.
    fn keeps_everything(&self) -> bool {
        self.records_damage.lock().unwrap_or_else(|e| e.into_inner()).any()
    }

    /// Why something must not be removed now that is removed for being
    /// unused by every listed container (a prune, or a removal by name
    /// without force, which the window sends for "Delete"): the list may be
    /// missing containers that use it. `what` says what was not done, so
    /// the text is true for the request it answers; the rest is the
    /// `docker info` message. A forced removal is the person's call.
    pub fn refusal(&self, what: &str) -> Option<String> {
        let m = self.records_damage.lock().unwrap_or_else(|e| e.into_inner()).message(&self.records)?;
        Some(format!("{what}. {m}"))
    }

    /// The containers whose folders the guest keeps at boot, everything
    /// else on its disk being deleted; `None` when it must delete nothing
    /// (the list may be missing containers).
    /// containerd's active snapshots keep theirs too: a task's writable
    /// layer is its snapshot's.
    fn guest_keeps(&self) -> Option<Vec<String>> {
        (!self.keeps_everything()).then(|| {
            let mut keep: Vec<String> = self.lock().containers.keys().cloned().collect();
            keep.extend(self.meta.snapshot_writable_ids());
            keep
        })
    }

    /// The running VM, booting it first if it is asleep (about 0.1 s).
    pub fn vm(&self) -> io::Result<Arc<VmLink>> {
        self.vm_inner(false)
    }

    fn vm_inner(&self, recovery: bool) -> io::Result<Arc<VmLink>> {
        let waking = self.waking.lock().unwrap_or_else(|e| e.into_inner());
        let old = self.link.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(vm) = old.as_ref().filter(|vm| !vm.is_lost()) {
            return Ok(vm.clone());
        }
        if let Some(why) = self.boot_refused() {
            return Err(io::Error::other(why));
        }
        if recovery {
            let mut st = self.lock();
            if !st.containers.values().any(recover_after_vm_loss)
                || st.vm_recovery_at.is_some_and(|at| at > std::time::Instant::now()) {
                // A deferred boot is still pending recovery work.
                st.vm_recovery_generation = st.vm_recovery_generation.saturating_add(1);
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "VM recovery is backing off"));
            }
        }
        if let Some(vm) = old && let Err(e) = vm.retire() {
            let mut st = self.lock();
            let delay = restart_backoff(st.vm_crashes.saturating_sub(1));
            st.vm_recovery_at = st.containers.values().any(recover_after_vm_loss).then(|| std::time::Instant::now() + delay);
            drop(st);
            self.recover_vm();
            return Err(e);
        }
        // Retained old links are inert; successful retirement has released
        // their VM and completed cleanup before the replacement opens disk.
        *self.link.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(why) = self.boot_refused() {
            return Err(io::Error::other(why));
        }
        if recovery && !self.lock().containers.values().any(recover_after_vm_loss) {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "VM recovery was canceled"));
        }
        kiri_vmm::set_vmm_config(vm_vmm_config());
        let active_hvf = kiri_vmm::hvf_active();
        let (ceiling, cpus, disk_cfg, shared_nat_cfg, balloon, swap) = (memory_ceiling(), vm_cpus(), vm_disk_gb_config(), shared_nat(), balloon_enabled(), vm_swap_mib());
        // Kiri's userspace NAT (and the native HVF backend) replaces shared NAT (InternetSharing).
        let (shared_nat, userspace_nat) = effective_nat_modes(shared_nat_cfg, userspace_nat(), active_hvf);
        let want_nested = nested_virtualization();
        let active_nested = if want_nested && !nested_virtualization_supported() {
            crate::diag::warn!(
                "nested virtualization requested but not supported on this Mac; booting without /dev/kvm",
                reason = nested_virtualization_unsupported_reason()
            );
            false
        } else {
            want_nested
        };
        let fast_cores = active_hvf && fast_cores();
        let memory_min = memory_min_bytes(ceiling);
        self.ceiling.store(ceiling, std::sync::atomic::Ordering::Relaxed);
        self.cpus.store(cpus, std::sync::atomic::Ordering::Relaxed);
        self.swap_mib.store(swap, std::sync::atomic::Ordering::Relaxed);
        self.shared_nat.store(shared_nat, std::sync::atomic::Ordering::Relaxed);
        self.running_hvf.store(active_hvf, std::sync::atomic::Ordering::Relaxed);
        self.nested_virtualization.store(active_nested, std::sync::atomic::Ordering::Relaxed);
        self.fast_cores.store(fast_cores, std::sync::atomic::Ordering::Relaxed);
        self.balloon_enabled.store(balloon, std::sync::atomic::Ordering::Relaxed);
        self.memory_min.store(memory_min, std::sync::atomic::Ordering::Relaxed);
        super::ports::set_shared_nat_active(Some(shared_nat));
        super::ports::set_userspace_nat_active(Some(userspace_nat));
        super::ports::set_internal_subnets(self.lock_networks().internal_subnets());
        let t0 = std::time::Instant::now();
        #[cfg(test)]
        self.boot_attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let guest = crate::guest::Guest::boot(&crate::guest::BootOptions {
            data_disk: true,
            console_log: crate::diag::console::path().ok(),
            memory_mib: Some(ceiling >> 20),
            cpus: Some(cpus),
            disk_gb: disk_cfg,
            shared_nat: Some(shared_nat),
            userspace_nat: Some(userspace_nat),
            swap_mib: Some(swap),
            nested_virtualization: Some(active_nested),
            vmm: Some(if active_hvf { "hvf" } else { "vz" }),
            fast_cores: Some(fast_cores),
            ..Default::default()
        })
        .map_err(|e| {
            let e = self.map_guest_rofs_io(e, false);
            match self.storage_readonly() {
                Some(ro) => io::Error::new(e.kind(), ro),
                None => e,
            }
        })
        .inspect_err(|e| {
            super::ports::set_shared_nat_active(None);
            super::ports::set_userspace_nat_active(None);
            crate::diag::error!("VM did not boot", error = e);
        })?;
        self.guest_storage_ro.store(false, std::sync::atomic::Ordering::Release);
        self.disk_gb.store(crate::guest::disk::current_gb(), std::sync::atomic::Ordering::Relaxed);
        let (vm, conn, hello) = guest.into_parts();
        let me = self.me.get().cloned().unwrap_or_default();
        let vm = Arc::new(VmLink::new(vm, conn, hello.store_id, move |link, ev| {
            if let Some(engine) = me.upgrade() {
                engine.on_event(link, ev);
            }
        })?);
        // host.docker.internal: the guest dials back for each connection.
        vm.listen(super::ports::HOST_BOUND_PORT, Box::new(super::ports::serve_host_bound))?;
        // And for each client address sending UDP there.
        vm.listen(super::ports::HOST_UDP_PORT, Box::new(super::ports::serve_host_udp))?;
        if !super::ports::host_loopback() {
            crate::diag::info!("containers don't reach this Mac's loopback through host.docker.internal (KIRI_HOST_LOOPBACK=off)");
        }
        // Outbound container TCP and ICMP echo to VPN tunnel routes or under host egress.
        vm.listen(kiri_proto::EGRESS_TCP_PORT, Box::new(super::ports::serve_egress))?;
        if cfg!(target_os = "macos") {
            vm.listen(kiri_proto::EGRESS_ICMP_PORT, Box::new(super::ports::serve_egress_icmp))?;
        }
        // SSH agent forwarding, for containers that mount /run/host-services/ssh-auth.sock.
        vm.listen(super::ports::SSH_AGENT_PORT, Box::new(super::ports::serve_ssh_agent))?;
        // Per-container Apple Silicon GPU socket channel (`--gpus`, #356).
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        vm.listen(super::ports::GPU_BRIDGE_PORT, Box::new(super::ports::serve_gpu_bridge))?;
        // A build step's `RUN --mount=type=ssh`: relayed to the agent the
        // build's client hands over (buildssh.rs).
        vm.listen(super::buildssh::BUILD_SSH_PORT, Box::new(super::buildssh::serve_step))?;
        // The engine's API, for containers that mount /var/run/docker.sock
        // (a Linux host's containers mount the daemon's socket itself).
        if cfg!(target_os = "macos") {
            let engine = self.me.get().cloned().unwrap_or_default();
            vm.listen(super::ports::ENGINE_API_PORT, Box::new(move |s| super::ports::serve_engine_api(s, engine.clone())))?;
            // containerd's API, for containers that mount its socket.
            vm.listen(CONTAINERD_API_PORT, Box::new(super::containerd::adopt_engine_client))?;
        }
        // Container lookups the VM's gateway resolver fails, asked of the
        // Mac's own (VM only: a Linux host's agent asks the host's itself).
        if cfg!(target_os = "macos") {
            vm.listen(kiri_proto::DNS_RELAY_PORT, Box::new(super::dns::serve_relay))?;
        }
        // The VM's own NAT subnet, which the host egress dialer must refuse
        // (VM only). Without a lease yet the default subnet still covers it,
        // and publishing a port learns it again. Skipped when shared NAT is
        // disabled (no `VZNATNetworkDeviceAttachment` / `eth0`).
        if cfg!(target_os = "macos") && shared_nat {
            match vm.uplink() {
                Ok((_ip, gateway)) => super::ports::set_vm_subnet(gateway, super::ports::VM_UPLINK_PREFIX),
                Err(e) => crate::diag::debug!("VM uplink not known yet", error = e),
            }
        }
        super::ports::sync_egress_routes(&vm);
        // Everything else on the guest's disk belongs to containers that are
        // gone, unless the container list was damaged: then a container
        // missing from it may still be someone's, and so may the layers only
        // it uses (its image may have been removed since).
        let keep = if self.adoption_done.load(std::sync::atomic::Ordering::Acquire) {
            self.guest_keeps()
        } else {
            None
        };
        match &keep {
            Some(keep) => vm.retain(keep)?,
            None if !self.adoption_done.load(std::sync::atomic::Ordering::Acquire) => {
                crate::diag::debug!("deferring node-agent Retain until keeper adoption finishes");
            }
            None => crate::diag::warn!("kept every container's files and layers: the container list was damaged"),
        }
        // Reconcile host `images.json` against the guest's `.store-id` and
        // committed `LayerInventory` BEFORE `retain_layers` so lost guest disks
        // drop unrecoverable images first and retained-layer pruning stays accurate.
        let inv = vm.layer_inventory()?;
        vm.seed_inventory(&inv);
        let _ = self.reconcile_boot_inventory(vm.store_id(), &inv)?;
        // And every unpacked layer no image or container uses. Skipped if
        // the image list can't be read, rather than deleting everything, and
        // while a damaged copy of it is kept: images cut from the list may
        // still be someone's (#440).
        let retained = self.retained_layers();
        if let Some(layers) = &retained {
            vm.retain_layers(layers)?;
            if self.record_retained_layers(layers) > 0 {
                self.mark_disk_dirty();
            }
        }
        *self.memory_target.lock().unwrap_or_else(|e| e.into_inner()) = ceiling;
        *self.memory_status.lock().unwrap_or_else(|e| e.into_inner()) = BalloonStatusTracker::for_boot(balloon);
        self.sleeping.store(false, std::sync::atomic::Ordering::SeqCst);
        {
            let mut st = self.lock();
            st.vm_booted_at = Some(std::time::Instant::now());
            st.durable_unpacked.clear();
            seed_durable_unpacked_map(&mut st.durable_unpacked, &inv, retained.as_deref());
        }
        #[cfg(target_os = "macos")]
        if shared_nat || userspace_nat {
            self.ensure_uplink(&vm);
            if userspace_nat {
                self.uplink.lock().unwrap_or_else(|e| e.into_inner())["nat"] = serde_json::json!("userspace");
            }
        } else {
            *self.uplink.lock().unwrap_or_else(|e| e.into_inner()) = serde_json::json!({"mode": "host-egress"});
        }
        *self.link.lock().unwrap_or_else(|e| e.into_inner()) = Some(vm.clone());
        #[cfg(target_os = "linux")]
        {
            let host_mem_mib = physical_memory() >> 20;
            if crate::node::node_mode() {
                crate::diag::info!("node agent ready", ms = t0.elapsed().as_millis(), cpus = cpus, memory_mib = host_mem_mib);
            } else {
                crate::diag::info!("host agent ready", ms = t0.elapsed().as_millis(), cpus = cpus, memory_mib = host_mem_mib);
            }
        }
        #[cfg(not(target_os = "linux"))]
        crate::diag::info!("VM booted", ms = t0.elapsed().as_millis(), cpus = cpus, memory_mib = ceiling >> 20, shared_nat = shared_nat);
        drop(waking);
        self.recover_vm();
        Ok(vm)
    }

    /// Reconciles `Store` image state against the guest's persistent `.store-id`
    /// and committed `LayerInventory`, logging warnings and emitting `"untag"`
    /// then `"delete"` events for images whose evicted layers vanished.
    fn reconcile_boot_inventory(
        &self,
        guest_store_id: &str,
        inv: &[(String, String, u64)],
    ) -> io::Result<kiri_image::store::ReconcileReport> {
        let report = self.store.reconcile_guest_layers_report(guest_store_id, inv)?;
        if report.store_id_changed {
            crate::diag::warn!(
                "guest layer store ID changed (data.img or /var/lib/kiri wiped or replaced); reconciling images",
                guest_store_id = guest_store_id,
                previous_store_id = report.previous_store_id.as_deref().unwrap_or(""),
                removed = report.removed.len()
            );
        } else if !report.removed.is_empty() {
            crate::diag::warn!(
                "removed images whose unpacked guest layers were missing at boot",
                removed = report.removed.len()
            );
        }
        if !report.removed.is_empty() {
            for img in &report.removed {
                self.emit_image("untag", &img.config_digest, &img.name);
            }
            let remaining_configs: HashSet<String> = self
                .store
                .images()
                .unwrap_or_default()
                .into_iter()
                .map(|img| img.config_digest)
                .collect();
            let mut deleted_configs = HashSet::new();
            for img in &report.removed {
                if !remaining_configs.contains(&img.config_digest)
                    && deleted_configs.insert(img.config_digest.clone())
                {
                    self.emit_image("delete", &img.config_digest, &img.name);
                }
            }
        }
        Ok(report)
    }

    /// The VM if it is awake; never boots it.
    fn awake(&self) -> Option<Arc<VmLink>> {
        self.link.lock().unwrap_or_else(|e| e.into_inner()).as_ref().filter(|vm| !vm.is_disconnected()).cloned()
    }

    /// Allocates a fresh non-zero [`LinkId`] for a pod keeper.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn alloc_link_id(&self) -> LinkId {
        LinkId(self.next_link_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
    }

    /// Registers a pod keeper link under `id` so container-scoped calls route to it.
    #[cfg(unix)]
    pub fn register_keeper_link(&self, id: LinkId, link: Arc<super::keeperlink::KeeperLink>) {
        debug_assert!(!id.is_agent());
        self.links.lock().unwrap_or_else(|e| e.into_inner()).insert(id, ContainerLink::Keeper(link));
    }

    /// Unregisters a pod keeper link when its pod stops.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn unregister_link(&self, id: LinkId) {
        if !id.is_agent() {
            self.links.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
        }
    }

    /// Registers a provider returning every CRI pod container's layer digests
    /// (from `cri.json` and adopted keeper inventories, design.md K2 / R1).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn set_pod_layers_fn(&self, f: Box<dyn Fn() -> Vec<String> + Send + Sync>) {
        *self.pod_layers_fn.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
    }

    /// Registers the handler invoked when a pod keeper link closes (Piece 3c-2c, K6).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn set_keeper_closed_fn(&self, f: Arc<dyn Fn(LinkId) + Send + Sync>) {
        *self.on_keeper_closed.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
    }

    /// Marks node-mode keeper adoption complete, opening the `Retain` /
    /// `RetainLayers` gate (Piece 3r-2, K13 / R6) and running deferred retention
    /// if the node agent already booted early.
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub fn finish_adoption(&self) {
        self.adoption_done.store(true, std::sync::atomic::Ordering::Release);
        if let Some(vm) = self.awake() {
            if let Some(keep) = self.guest_keeps() {
                let _ = vm.retain(&keep);
            }
            if let Some(layers) = self.retained_layers() {
                if vm.retain_layers(&layers).is_ok() && self.record_retained_layers(&layers) > 0 {
                    self.mark_disk_dirty();
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn set_adoption_done(&self, done: bool) {
        self.adoption_done.store(done, std::sync::atomic::Ordering::Release);
    }

    /// Translates unsolicited [`super::keeperlink::KeeperEvent`]s from keeper
    /// `link_id` into engine events. On `Closed`, delegates to the registered
    /// liveness-check / re-attach handler (Piece 3c-2c, K6) rather than blindly
    /// marking containers exited.
    #[cfg(unix)]
    pub fn dispatch_keeper_event(&self, link_id: LinkId, ev: super::keeperlink::KeeperEvent<'_>) {
        match ev {
            super::keeperlink::KeeperEvent::Output { id, stream, data } => {
                self.on_event(link_id, Event::Output { id, stream, data });
            }
            super::keeperlink::KeeperEvent::Exited { id, code, oom } => {
                self.on_event(link_id, Event::Exited { id, code, oom });
            }
            super::keeperlink::KeeperEvent::InputConsumed { .. } => {}
            super::keeperlink::KeeperEvent::Closed => {
                // During node-mode SIGTERM detach, closing keeper links is
                // intentional; containers stay running in their keepers and
                // must NOT be marked exited in cri.json.
                if SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                let handler = self.on_keeper_closed.lock().unwrap_or_else(|e| e.into_inner()).clone();
                if let Some(cb) = handler {
                    // Run on a dedicated short-lived thread so the KeeperLink I/O
                    // thread never blocks on reconnect / cleanup.
                    let _ = std::thread::Builder::new().name("kiri-klink-closed".into()).spawn(move || {
                        cb(link_id);
                    });
                } else {
                    self.on_event(link_id, Event::Lost);
                }
            }
        }
    }

    /// The link stored under `id`, even if already disconnected (for `is_lost`).
    fn raw_link(&self, id: LinkId) -> Option<ContainerLink> {
        if id.is_agent() {
            self.link.lock().unwrap_or_else(|e| e.into_inner()).clone().map(ContainerLink::Vm)
        } else {
            self.links.lock().unwrap_or_else(|e| e.into_inner()).get(&id).cloned()
        }
    }

    /// The link for `id`: boots the agent VM for [`LinkId::AGENT`], or returns
    /// the registered pod-keeper link.
    fn link_of(&self, id: LinkId) -> io::Result<ContainerLink> {
        if id.is_agent() {
            return self.vm().map(ContainerLink::Vm);
        }
        self.links
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .filter(|l| !l.is_lost())
            .cloned()
            .ok_or_else(|| io::Error::other("the pod keeper stopped"))
    }

    /// The link for `id` if it is up; never boots the agent VM.
    fn awake_link_of(&self, id: LinkId) -> Option<ContainerLink> {
        if id.is_agent() {
            return self.awake().map(ContainerLink::Vm);
        }
        self.links
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .filter(|l| !l.is_disconnected())
            .cloned()
    }

    fn container_link_id(&self, id: &str) -> LinkId {
        self.lock().containers.get(id).map_or(LinkId::AGENT, |c| c.link)
    }

    fn proc_link_id(&self, id: &str) -> LinkId {
        let st = self.lock();
        if let Some(c) = st.containers.get(id) {
            return c.link;
        }
        st.execs
            .get(id)
            .and_then(|e| st.containers.get(&e.container_id))
            .map_or(LinkId::AGENT, |c| c.link)
    }

    fn container_link(&self, id: &str) -> io::Result<ContainerLink> {
        self.link_of(self.container_link_id(id))
    }

    fn awake_container_link(&self, id: &str) -> Option<ContainerLink> {
        self.awake_link_of(self.container_link_id(id))
    }

    fn proc_link(&self, id: &str) -> io::Result<ContainerLink> {
        self.link_of(self.proc_link_id(id))
    }

    fn stop_running_per_link(&self, how: Stopping) -> Vec<String> {
        let mut by_link: HashMap<LinkId, Vec<String>> = HashMap::new();
        for (link, id) in self.each_all(|c| (c.status == Status::Running).then(|| (c.link, c.id.clone()))) {
            by_link.entry(link).or_default().push(id);
        }
        let mut left = Vec::new();
        for (link, ids) in by_link {
            if let Some(vm) = self.awake_link_of(link) {
                left.extend(self.stop_together(&vm, &ids, how));
            }
        }
        left
    }

    fn vm_restart_candidates(&self) -> Vec<String> {
        let st = self.lock();
        let mut ids: Vec<String> = st.containers.values().filter(|c| recover_after_vm_loss(c)).map(|c| c.id.clone()).collect();
        ids.sort_by_key(|id| st.containers.get(id).is_some_and(joins_others));
        ids
    }

    fn recover_vm(&self) {
        let Some(me) = self.me.get().and_then(Weak::upgrade) else { return };
        let mut st = self.lock();
        if self.is_stopped() || SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst)
            || !st.containers.values().any(recover_after_vm_loss)
        {
            return;
        }
        st.vm_recovery_generation = st.vm_recovery_generation.saturating_add(1);
        if st.vm_recovery_running {
            return;
        }
        st.vm_recovery_running = true;
        drop(st);
        // vm() also serves start requests. Recover on another thread so
        // it cannot recursively start the caller's own container.
        let worker = std::thread::Builder::new().name("kiri-vm-recovery".into()).spawn(move || me.run_vm_recovery());
        if let Err(e) = worker {
            self.lock().vm_recovery_running = false;
            crate::diag::error!("VM recovery worker did not start", error = e);
        }
    }

    fn run_vm_recovery(&self) {
        // VMs that did not boot in a row: each waits twice as long, from
        // 1.6 s to a minute, as retry_held does when the daemon comes up.
        let mut boot_failures = 0u32;
        loop {
            let mut st = self.lock();
            if self.is_stopped() || SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst)
                || !st.containers.values().any(recover_after_vm_loss)
            {
                st.vm_recovery_running = false;
                return;
            }
            let delay = st.vm_recovery_at.map_or(Duration::ZERO, |at| at.saturating_duration_since(std::time::Instant::now()));
            if !delay.is_zero() {
                drop(self.changed.wait_timeout(st, delay).unwrap_or_else(|e| e.into_inner()));
                continue;
            }
            let generation = st.vm_recovery_generation;
            drop(st);
            let mut failed = false;
            for id in self.vm_restart_candidates() {
                if self.lock().vm_recovery_generation != generation {
                    break;
                }
                if SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst) || self.is_stopped() {
                    break;
                }
                // As start_held: a Stop meanwhile waits for this one start,
                // then stops it with the rest, and holds what is left.
                let started = {
                    let _power = self.power.lock().unwrap_or_else(|e| e.into_inner());
                    self.start_inner(&id, Start::VmRecovery)
                };
                if let Err(e) = started {
                    failed = true;
                    if !matches!(&e, Error::Io(e) if e.kind() == io::ErrorKind::WouldBlock) {
                        crate::diag::warn!("container did not restart after VM stop", id = &id[..12], error = format!("{e:?}"));
                    }
                    if self.awake().is_none() {
                        break;
                    }
                }
            }
            let mut st = self.lock();
            // A new loss or a successful request-driven boot leaves this
            // worker a retry (the generation moved on).
            if failed && st.vm_recovery_generation == generation {
                if self.awake().is_none() {
                    // No VM came up: try again later, not only on the next
                    // request, or `always` containers stay down.
                    boot_failures = boot_failures.saturating_add(1);
                    st.vm_recovery_at = Some(std::time::Instant::now() + restart_backoff(boot_failures.saturating_add(3)));
                    continue;
                }
                st.vm_recovery_running = false;
                return;
            }
            if !failed {
                boot_failures = 0;
            }
        }
    }

    pub fn touch(&self) {
        self.last_activity.store(now_secs(), std::sync::atomic::Ordering::Relaxed);
    }

    /// Holds the VM awake during work that can outlast the idle timeout
    /// without a running container, exec or build step (for example, a
    /// native build between steps or a create waiting on the first layer
    /// unpack). Dropping the hold counts as activity.
    pub fn hold_awake(&self) -> AwakeHold<'_> {
        self.awake_holds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.touch();
        AwakeHold(self)
    }

    /// What keeps the VM awake however long it has been quiet: an explicit
    /// hold, a build step or an attached USB device.
    fn awake_needed(&self, st: &State) -> bool {
        self.awake_holds.load(std::sync::atomic::Ordering::SeqCst) > 0 || !st.steps.is_empty() || usb_attached()
    }

    /// Powers the VM off after `KIRI_IDLE_SECS` (default 60; 0 = never)
    /// with no running containers or execs and no API requests. A VM that
    /// boots in a tenth of a second can afford to sleep, and sleeping is the
    /// one thing that gives all its memory back to macOS: Apple's balloon
    /// device takes pages from the guest but does not release them.
    /// Runs a command in a running container and collects its output.
    pub fn exec_capture(&self, key: &str, argv: &[&str]) -> Result<(i32, String), Error> {
        let config = ExecConfig {
            console_size: None,
            argv: argv.iter().map(|a| (*a).to_owned()).collect(),
            env: Vec::new(),
            cwd: "/".into(),
            user: String::new(),
            tty: false,
            stdin: false,
            privileged: false,
            internal: true,
            caps: None,
            report: false,
        };
        let id = self.exec_create(key, config)?;
        let (_, rx) = match self.exec_start(&id) {
            Ok(v) => v,
            Err(e) => {
                self.forget_exec(&id);
                return Err(e);
            }
        };
        let mut out = Vec::new();
        for (_, data) in rx {
            out.extend_from_slice(&data);
        }
        let code = self.with_exec(&id, |e| e.exit_code.unwrap_or(-1)).unwrap_or(-1);
        self.forget_exec(&id);
        Ok((code, String::from_utf8_lossy(&out).into_owned()))
    }

    /// `kiri k8s`: every LoadBalancer service gets its port on the Mac's
    /// localhost, as OrbStack and Docker Desktop do. k3s's service load
    /// balancer already serves the port on the node, so a forward to the
    /// node container is all it takes. Reconciled once on cluster start and
    /// then driven by a single `kubectl get svc -A --watch-only` stream so an
    /// idle cluster never spawns periodic `/bin/k3s` processes (#989).
    fn start_k8s_lb(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        // `kiri k8s set --lan on` puts them on every interface; a change rebinds them.
        let mut bound_on = String::new();
        let _ = std::thread::Builder::new().name("kiri-k8s-lb".into()).spawn(move || loop {
            std::thread::sleep(Duration::from_secs(3));
            let Some(engine) = me.upgrade() else { return };
            let node = engine.lock().containers.values().find(|c| c.status == Status::Running && is_k8s_node(c)).map(|c| (c.id.clone(), c.ip));
            let Some((id, Some(ip))) = node else {
                engine.clear_k8s_lb();
                continue;
            };
            if !engine.reconcile_k8s_lb(&id, ip, &mut bound_on) {
                continue;
            }
            let watch_cfg = ExecConfig {
                console_size: None,
                argv: ["kubectl", "get", "svc", "-A", "--watch-only", "--no-headers"].map(String::from).to_vec(),
                env: Vec::new(),
                cwd: "/".into(),
                user: String::new(),
                tty: false,
                stdin: false,
                privileged: false,
                internal: true,
                caps: None,
                report: false,
            };
            let Ok(watch_id) = engine.exec_create(&id, watch_cfg) else { continue };
            let Ok((_, rx)) = engine.exec_start(&watch_id) else {
                engine.lock().execs.remove(&watch_id);
                continue;
            };
            loop {
                match rx.recv_timeout(Duration::from_secs(5)) {
                    Ok(_) => {
                        // Coalesce bursts of service updates into a single reconciliation.
                        while rx.recv_timeout(Duration::from_millis(150)).is_ok() {}
                        let Some(engine) = me.upgrade() else { return };
                        let still_up = engine.lock().containers.get(&id).is_some_and(|c| c.status == Status::Running && c.ip == Some(ip));
                        if !still_up {
                            engine.clear_k8s_lb();
                            break;
                        }
                        let _ = engine.reconcile_k8s_lb(&id, ip, &mut bound_on);
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        let Some(engine) = me.upgrade() else { return };
                        let still_up = engine.lock().containers.get(&id).is_some_and(|c| c.status == Status::Running && c.ip == Some(ip));
                        if !still_up {
                            engine.clear_k8s_lb();
                            break;
                        }
                        let want_ip = if crate::k8s::config().lan { "0.0.0.0" } else { "127.0.0.1" };
                        if bound_on != want_ip {
                            let _ = engine.reconcile_k8s_lb(&id, ip, &mut bound_on);
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            if let Some(engine) = me.upgrade() {
                engine.lock().execs.remove(&watch_id);
            } else {
                return;
            }
        });
    }

    fn clear_k8s_lb(&self) {
        self.k8s_lb.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.k8s_fwd.lock().unwrap_or_else(|e| e.into_inner()).clear();
        if let Some((_, via)) = self.k8s_routes.lock().unwrap_or_else(|e| e.into_inner()).take()
            && let Some(vm) = self.awake()
        {
            for (net, bits) in K8S_RANGES {
                let _ = vm.route(net, bits, via, false);
            }
        }
    }

    fn reconcile_k8s_lb(&self, id: &str, ip: [u8; 4], bound_on: &mut String) -> bool {
        self.route_k8s(ip);
        let query = r#"jsonpath={range .items[?(@.spec.type=="LoadBalancer")]}{range .spec.ports[*]}{.port}/{.protocol} {end}{end}"#;
        let Ok((0, out)) = self.exec_capture(id, &["timeout", "-s", "KILL", "20", "kubectl", "get", "svc", "-A", "-o", query]) else {
            return false;
        };
        let wanted: Vec<(u16, String)> = out
            .split_whitespace()
            .filter_map(|p| {
                let (port, proto) = p.split_once('/')?;
                Some((port.parse().ok()?, proto.to_ascii_lowercase()))
            })
            .collect();
        let Some(vm) = self.awake() else { return false };
        let host_ip = if crate::k8s::config().lan { "0.0.0.0" } else { "127.0.0.1" };
        let mut lb = self.k8s_lb.lock().unwrap_or_else(|e| e.into_inner());
        if vm.is_disconnected() {
            return false;
        }
        if bound_on != host_ip {
            lb.clear();
            *bound_on = host_ip.to_owned();
        }
        lb.retain(|k, _| wanted.contains(k));
        for (port, proto) in wanted {
            if lb.contains_key(&(port, proto.clone())) {
                continue;
            }
            let b = super::ports::Binding { container_port: port, proto: proto.clone(), host_ip: host_ip.into(), host_port: port };
            match super::ports::start(vm.clone(), &format!("lb-{port}-{proto}"), &[b], ip, None) {
                Ok(fw) => {
                    crate::diag::info!("Kubernetes service published", at = format!("{host_ip}:{port}/{proto}"));
                    lb.insert((port, proto), fw);
                }
                Err(e) => crate::diag::warn!("Kubernetes service port not published", port = format!("{port}/{proto}"), error = e),
            }
        }
        true
    }

    /// Routes the cluster's pod and service ranges to the node, so the
    /// relay can reach a ClusterIP or a pod as it reaches a container: the
    /// node's kube-proxy takes it from there. Again after the VM wakes (a new
    /// VM has none) or the node's address changes.
    fn route_k8s(&self, node: [u8; 4]) {
        let Some(vm) = self.awake() else { return };
        let key = (Arc::as_ptr(&vm) as usize, node);
        let mut routes = self.k8s_routes.lock().unwrap_or_else(|e| e.into_inner());
        if *routes == Some(key) {
            return;
        }
        match K8S_RANGES.iter().try_for_each(|(net, bits)| vm.route(*net, *bits, node, true)) {
            Ok(()) => *routes = Some(key),
            // An older guest can't; shares of services just can't connect.
            Err(e) => {
                if routes.is_none() {
                    crate::diag::warn!("Kubernetes ranges not routed; sharing a service needs a newer guest", error = e);
                }
                *routes = Some((0, node));
            }
        }
    }

    /// Kiri's own: a port on the Mac's loopback that reaches `ip:port` in
    /// the cluster (a service's ClusterIP or a pod), for sharing it.
    pub fn k8s_forward(&self, ip: [u8; 4], port: u16) -> Result<u16, Error> {
        if !in_k8s_ranges(ip) || port == 0 {
            return Err(Error::BadRequest("not an address in the Kubernetes cluster".into()));
        }
        let node = self.lock().containers.values().find(|c| c.status == Status::Running && is_k8s_node(c)).and_then(|c| c.ip);
        let Some(node) = node else { return Err(Error::Conflict("Kubernetes isn't running".into())) };
        self.route_k8s(node);
        let vm = self.vm()?;
        let b = super::ports::Binding { container_port: port, proto: "tcp".into(), host_ip: "127.0.0.1".into(), host_port: 0 };
        let fw = super::ports::start(vm.clone(), &format!("k8s-share-{port}"), &[b], ip, None)?;
        let mac = fw.bound.first().map(|(_, _, p)| *p).unwrap_or(0);
        crate::diag::info!("Kubernetes address forwarded for sharing", to = format!("{}:{port}", std::net::Ipv4Addr::from(ip)), at = format!("127.0.0.1:{mac}"));
        let mut forwards = self.k8s_fwd.lock().unwrap_or_else(|e| e.into_inner());
        if vm.is_disconnected() {
            drop(forwards);
            return Err(Error::Io(io::Error::other("the VM stopped")));
        }
        forwards.insert(mac, fw);
        Ok(mac)
    }

    /// Closes a forward `k8s_forward` opened.
    pub fn k8s_unforward(&self, mac: u16) {
        self.k8s_fwd.lock().unwrap_or_else(|e| e.into_inner()).remove(&mac);
    }

    fn start_sleeper(self: &Arc<Self>) {
        // Idle sleep is disabled in Kubernetes node mode (design.md K12, Piece 3s-1).
        #[cfg(target_os = "linux")]
        if crate::node::node_mode() {
            return;
        }
        let idle: u64 = std::env::var("KIRI_IDLE_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(60);
        if idle == 0 {
            return;
        }
        let builder_idle: u64 = std::env::var("KIRI_BUILDER_IDLE_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
        let me = Arc::downgrade(self);
        let _ = std::thread::Builder::new().name("kiri-sleeper".into()).spawn(move || loop {
            std::thread::sleep(Duration::from_secs(5));
            let Some(engine) = me.upgrade() else { return };
            let quiet_for = now_secs().saturating_sub(engine.last_activity.load(std::sync::atomic::Ordering::Relaxed));
            // BuildKit containers (buildx's docker-container driver) run until
            // paused, which keeps the VM's state without using CPU. Between
            // builds they are paused; the next build resumes them.
            let idle_builders: Vec<String> = {
                let st = engine.lock();
                let building = st.execs.values().any(|e| e.running);
                let running: Vec<&Container> = st.containers.values().filter(|c| c.status == Status::Running).collect();
                if !building && quiet_for >= builder_idle && !running.is_empty() && running.iter().all(|c| is_builder(c)) {
                    running.iter().filter(|c| !c.paused).map(|c| c.id.clone()).collect()
                } else {
                    Vec::new()
                }
            };
            for id in &idle_builders {
                if engine.pause_idle_builder(id).is_ok() {
                    crate::diag::info!("paused an idle BuildKit container; the next build resumes it", id = &id[..12]);
                }
            }
            // A paused BuildKit container is no reason to stay awake.
            let (busy, parked) = {
                let st = engine.lock();
                let parked: Vec<String> = st.containers.values().filter(|c| c.status == Status::Running && c.paused && is_builder(c)).map(|c| c.id.clone()).collect();
                let busy = st.containers.values().any(|c| c.status == Status::Running && !(c.paused && is_builder(c))) || st.execs.values().any(|e| e.running) || engine.awake_needed(&st);
                (busy, parked)
            };
            let quiet = quiet_for >= idle;
            if busy || !quiet {
                continue;
            }
            // Paused, they would keep the VM up for good: stopped before it
            // sleeps, as they were before pausing; the next build starts them.
            for id in &parked {
                if let Err(e) = engine.stop(id, Duration::from_secs(10)) {
                    crate::diag::warn!("paused BuildKit container did not stop", id = &id[..12], error = format!("{e:?}"));
                }
            }
            #[cfg(target_os = "macos")]
            if engine.is_disk_dirty() {
                super::storage::auto_reclaim_on_idle(&engine);
                if now_secs().saturating_sub(engine.last_activity.load(std::sync::atomic::Ordering::Relaxed)) < idle {
                    continue;
                }
            }
            if engine.sleep_if_idle() {
                crate::diag::info!("VM asleep: idle; the next request wakes it", idle_s = idle);
            }
        });
    }

    /// Powers the VM off if nothing runs in it. True if it went to sleep.
    fn sleep_if_idle(&self) -> bool {
        let _waking = self.waking.lock().unwrap_or_else(|e| e.into_inner());
        // Check under the lock: a request may have woken it.
        let idle = {
            let st = self.lock();
            !st.containers.values().any(|c| c.status == Status::Running) && !self.awake_needed(&st)
        };
        // Not `link.take().filter(..)`: that takes the VM first and drops it
        // when busy, which powers it off under whatever just started.
        if !idle {
            return false;
        }
        let Some(vm) = self.link.lock().unwrap_or_else(|e| e.into_inner()).clone() else { return false };
        if self.volume_list().iter().any(|v| v.options.is_empty())
            && let Some(lines) = vm.usage(Duration::from_secs(15))
        {
            self.cache_volume_sizes(None, super::ops::parse_volume_usage(&lines));
        }
        self.sleeping.store(true, std::sync::atomic::Ordering::SeqCst);
        self.memory_used.store(0, std::sync::atomic::Ordering::Relaxed);
        self.mem_available_kib.store(0, std::sync::atomic::Ordering::Relaxed);
        self.memory_stall.store(0, std::sync::atomic::Ordering::Relaxed);
        *self.last_shrink.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.memory_status.lock().unwrap_or_else(|e| e.into_inner()) = BalloonStatusTracker::asleep();
        vm.shutdown();
        // Let the guest flush its disk and power off before the VM is dropped.
        if let Err(e) = vm.retire() {
            self.sleeping.store(false, std::sync::atomic::Ordering::SeqCst);
            crate::diag::warn!("the VM did not finish stopping", error = e);
            return false;
        }
        *self.link.lock().unwrap_or_else(|e| e.into_inner()) = None;
        true
    }

    /// The window's Stop: Kiri off until Start. Marked stopped first, so
    /// nothing that comes in meanwhile boots it again; then every container
    /// stops and the VM powers off.
    pub fn stop_all(&self) -> Result<(), Error> {
        self.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(f) = stopped_marker() {
            let _ = std::fs::write(f, b"");
        }
        crate::diag::info!("Kiri stopped: the VM stays off until Start");
        self.sleep_now()
    }

    /// Start: no longer stopped (the VM boots on the next request, or now
    /// for `/kiri/wake`).
    pub fn unstop(&self) {
        if self.stopped.swap(false, std::sync::atomic::Ordering::SeqCst) {
            crate::diag::info!("Kiri started");
        }
        if let Some(f) = stopped_marker() {
            let _ = std::fs::remove_file(f);
        }
        // Pick up any pool change saved while Kiri was stopped before containers restart.
        self.lock_networks().refresh_default_bridge();
        // What the daemon would have restarted when it came up, had Kiri
        // not been stopped then. Off this thread: the caller boots the VM.
        if let Some(me) = self.me.get().and_then(Weak::upgrade) {
            std::thread::spawn(move || me.start_held());
        }
    }

    /// Settings → Storage, before the data folder is copied: every container
    /// stopped and the VM off, as for a Stop, but without the file that
    /// keeps a Stop across restarts; nothing boots the VM again until
    /// `resume_after_move`. The container list is written and synced, so
    /// the copy has it as it stands. Returns the containers that were
    /// running, and whether Kiri was stopped already.
    pub fn park_for_move(&self) -> Result<(Vec<String>, bool), Error> {
        let running = self.each(|c| (c.status == Status::Running).then(|| c.id.clone()));
        let was_stopped = self.stopped.swap(true, std::sync::atomic::Ordering::SeqCst);
        if let Err(e) = self.sleep_now() {
            self.resume_after_move(was_stopped, running);
            return Err(e);
        }
        self.save();
        self.sync_records();
        Ok((running, was_stopped))
    }

    /// A move that did not finish: Kiri carries on where it was, and the
    /// containers that were running start again, held ones first (in the
    /// order that starts joined containers after the ones they join).
    pub fn resume_after_move(&self, was_stopped: bool, running: Vec<String>) {
        if was_stopped {
            return;
        }
        self.stopped.store(false, std::sync::atomic::Ordering::SeqCst);
        let mut ids = std::mem::take(&mut *self.held_restarts.lock().unwrap_or_else(|e| e.into_inner()));
        for id in running {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        if let Some(me) = self.me.get().and_then(Weak::upgrade) {
            std::thread::spawn(move || me.start_again(&ids));
        }
    }

    /// Starts `ids` that aren't running: after a move, the containers that
    /// ran before it (a restart policy may have started some already).
    pub fn start_again(&self, ids: &[String]) {
        for id in ids {
            let running = self.lock().containers.get(id).is_some_and(|c| c.status == Status::Running);
            if running {
                continue;
            }
            if let Err(e) = self.start(id) {
                crate::diag::warn!("container did not start again after the move", id = &id[..id.len().min(12)], error = format!("{e:?}"));
            }
        }
    }

    /// Starts the held containers (`held_restarts`), one at a time, each
    /// taken from the list as it starts: Start, or `retry_held` once the VM
    /// boots. A Stop meanwhile ends it: the rest stay held for the next
    /// Start, and the one being started is stopped with the others.
    fn start_held(&self) {
        let _power = self.power.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if self.is_stopped() || SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            let id = {
                let mut held = self.held_restarts.lock().unwrap_or_else(|e| e.into_inner());
                if held.is_empty() {
                    return;
                }
                held.remove(0)
            };
            if let Err(e) = self.start_inner(&id, Start::Held) {
                // Stopped before it reached the VM: still held, as if not taken.
                let rehold = self.is_stopped() && {
                    let mut st = self.lock();
                    let c = st.containers.get_mut(&id).filter(|c| c.status != Status::Running);
                    c.map(|c| c.restart_pending = true).is_some()
                };
                if rehold {
                    self.held_restarts.lock().unwrap_or_else(|e| e.into_inner()).insert(0, id);
                    return;
                }
                crate::diag::warn!("container did not restart", id = &id[..12], error = format!("{e:?}"));
            }
        }
    }

    /// The VM did not boot when the daemon came up, and containers wait for
    /// it. Tries again after 10 s, then twice as long each time, up to every
    /// 5 minutes: what launchd and systemd did by starting a daemon that
    /// exited, without the exits. Ends when the containers have started, when
    /// Start took them, or when Kiri is stopped (then Start starts them).
    fn retry_held(&self) {
        let Some(me) = self.me.get().and_then(Weak::upgrade) else { return };
        std::thread::spawn(move || {
            let mut delay = Duration::from_secs(10);
            loop {
                std::thread::sleep(delay);
                let none = me.held_restarts.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
                if none || me.is_stopped() || SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                if me.vm().is_ok() {
                    return me.start_held();
                }
                delay = (delay * 2).min(Duration::from_secs(300));
            }
        });
    }

    /// Kiri is stopped, parking the VM or shutting down: every one of
    /// them is set before the running containers are signalled.
    fn halting(&self) -> bool {
        self.is_stopped() || self.parking.load(std::sync::atomic::Ordering::SeqCst) || SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Why the VM may not boot now: Kiri stopped (STOPPED), or the daemon
    /// shutting down (SHUTTING). Only a Stop says to press Start.
    fn boot_refused(&self) -> Option<&'static str> {
        boot_refusal(self.is_stopped(), SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// Stop every container, then let the VM sleep (it wakes on the next
    /// request). The window's Stop is stop_all; restarting the VM is this,
    /// then Start. Neither is a stop by the user, as stopping Docker's daemon
    /// isn't: the containers that `always` and `unless-stopped` keep running
    /// are held, and Start (`unstop`) brings them back; a `docker stop` of
    /// one meanwhile cancels that, as it cancels any pending restart.
    pub fn sleep_now(&self) -> Result<(), Error> {
        // After a Start's restarts that are under way: what they started is
        // stopped here too.
        let _power = self.power.lock().unwrap_or_else(|e| e.into_inner());
        let mut held = std::mem::take(&mut *self.held_restarts.lock().unwrap_or_else(|e| e.into_inner()));
        {
            let mut st = self.lock();
            for c in st.containers.values_mut() {
                if (c.status == Status::Running || c.restart_pending) && comes_back(c) {
                    c.restart_pending = true;
                    if !held.contains(&c.id) {
                        held.push(c.id.clone());
                    }
                }
            }
            held.sort_by_key(|id| st.containers.get(id).is_some_and(joins_others));
        }
        *self.held_restarts.lock().unwrap_or_else(|e| e.into_inner()) = held;
        // All at once, as for a daemon shutdown, each with its own stop
        // signal and timeout: seven `sleep 1d`s take one timeout, not seven.
        self.parking.store(true, std::sync::atomic::Ordering::SeqCst);
        let left = self.stop_running_per_link(Stopping::Engine);
        self.parking.store(false, std::sync::atomic::Ordering::SeqCst);
        if let Some(id) = left.first() {
            return Err(Error::Io(io::Error::other(format!("cannot stop container: {}: it did not exit after SIGKILL", &id[..12]))));
        }
        // Passed-through USB devices go back to the Mac, as containers stop.
        detach_usb();
        // Every container is stopped now: move the default bridge into the
        // configured pool so `kiri engine restart` and Stop -> Start apply it.
        self.lock_networks().refresh_default_bridge();
        if self.sleep_if_idle() {
            #[cfg(target_os = "linux")]
            if crate::node::node_mode() {
                crate::diag::info!("node agent stopped on request");
            } else {
                crate::diag::info!("VM stopped on request");
            }
            #[cfg(not(target_os = "linux"))]
            crate::diag::info!("VM stopped on request");
        }
        Ok(())
    }

    fn ceiling(&self) -> u64 {
        self.ceiling.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// CPUs the VM has (or will boot with).
    pub fn cpus(&self) -> usize {
        self.cpus.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Data disk capacity in GiB the VM has (or will boot with).
    pub fn disk_gb(&self) -> u64 {
        self.disk_gb.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Swap in MiB the VM has (or will boot with).
    pub fn swap_mib(&self) -> u64 {
        self.swap_mib.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether the running macOS VM booted with `VZNATNetworkDeviceAttachment`.
    #[allow(dead_code)]
    pub fn shared_nat(&self) -> bool {
        self.shared_nat.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether the running macOS VM booted with nested virtualization (`/dev/kvm`).
    pub fn nested_virtualization(&self) -> bool {
        self.nested_virtualization.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether the running macOS VM's threads ask for the performance cores (hvf only).
    #[cfg(target_os = "macos")]
    pub fn fast_cores(&self) -> bool {
        self.fast_cores.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The Mac folders and files that running containers bind-mount, as
    /// the Mac keeps them (the guest sees them under /mnt/mac). Excludes the
    /// `kiri-k8s` node container (`dev.kiri.k8s`), which mounts `/Users` and
    /// `/Volumes` whole for pod `hostPath` access and would otherwise attach a
    /// 50 ms `FSEvents` stream across the entire Mac filesystem (#989).
    #[cfg(target_os = "macos")]
    pub fn mac_bind_sources(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .lock()
            .containers
            .values()
            .filter(|c| watches_host_binds(c))
            .flat_map(|c| c.spec.mounts.iter())
            .filter_map(|m| crate::guest::mac_host_path(m.split('\t').next()?))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// True when any running container (such as `kiri-k8s`) bind-mounts paths
    /// under `/mnt/mac` while excluded from FSEvents watching. While true, the
    /// global `/mnt/mac` 15 s cache lease must stay off so unwatched mounts
    /// remain on Apple's 1 s TTL (#1441).
    #[cfg(target_os = "macos")]
    pub fn has_unwatched_mac_binds(&self) -> bool {
        self.lock()
            .containers
            .values()
            .filter(|c| c.status == Status::Running && !watches_host_binds(c))
            .any(|c| c.spec.mounts.iter().any(|m| m.split('\t').next().is_some_and(|s| crate::guest::mac_host_path(s).is_some())))
    }

    /// Active published port bindings across all running containers, for
    /// `kiri-win`'s Windows UDP and host-IP port forwarder (`/kiri/win-ports`).
    pub fn published_ports(&self) -> Vec<super::ports::PublishedPort> {
        let st = self.lock();
        let mut out = Vec::new();
        for c in st.containers.values() {
            if c.status != Status::Running {
                continue;
            }
            let Some(fw) = &c.forwards else { continue };
            for (b, host_ip, host_port) in &fw.bound {
                out.push(super::ports::PublishedPort {
                    proto: b.proto.clone(),
                    host_ip: host_ip.clone(),
                    host_port: *host_port,
                });
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// The WSL drive bind sources (`/mnt/<drive>` or `/mnt/<drive>/...`) of
    /// running containers, under `automount_root` (e.g. `/mnt/`). Excludes the
    /// `kiri-k8s` node container (`dev.kiri.k8s`), which mounts `/mnt` whole.
    pub fn wsl_bind_sources(&self, automount_root: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .lock()
            .containers
            .values()
            .filter(|c| watches_host_binds(c))
            .flat_map(|c| c.spec.mounts.iter())
            .filter_map(|m| {
                let src = m.split('\t').next()?;
                super::binds::is_wsl_drive_path(src, automount_root, true).then(|| src.to_owned())
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Forwards host file-change lines (`OP\tPATH`) to the running agent
    /// without waking a sleeping or stopped VM/agent.
    pub fn send_fs_events(&self, lines: &[String]) {
        if lines.is_empty() {
            return;
        }
        if let Some(vm) = self.awake() {
            for chunk in lines.chunks(512) {
                let _ = vm.fs_events(chunk);
            }
        }
    }

    /// The VM's link while it runs, without waking it.
    pub fn awake_link(&self) -> Option<Arc<VmLink>> {
        self.awake()
    }

    /// Snapshot of persisted + cached volume disk usage, TTL freshness, dirty
    /// set, and generation counter.
    pub(super) fn volume_sizes_snapshot(&self, ttl: Duration) -> VolumeSizesSnapshot {
        let c = self.volume_sizes_cache.lock().unwrap_or_else(|e| e.into_inner());
        VolumeSizesSnapshot {
            generation: c.generation,
            fresh_ttl: c.measured_at.is_some_and(|at| at.elapsed() < ttl),
            sizes: c.sizes.clone(),
            dirty: c.dirty.clone(),
        }
    }

    /// Stores freshly measured volume sizes and persists `<state_dir>/volume-sizes.json`.
    /// When `expected_gen` is `Some(g)`, skips writing if invalidated since `g`.
    pub(super) fn cache_volume_sizes(&self, expected_gen: Option<u64>, du_volumes: HashMap<String, u64>) {
        let volumes = self.volume_list();
        let mut c = self.volume_sizes_cache.lock().unwrap_or_else(|e| e.into_inner());
        if expected_gen.is_some_and(|g| g != c.generation) {
            return;
        }
        let mut next = HashMap::with_capacity(volumes.len());
        for v in &volumes {
            if v.options.is_empty() {
                next.insert(v.name.clone(), du_volumes.get(&v.name).copied().unwrap_or(0));
            }
        }
        c.measured_at = Some(std::time::Instant::now());
        c.sizes = next;
        c.dirty.clear();
        c.save();
    }

    /// Initializes a newly created local volume's persisted size to `0` (unless
    /// already measured) while bumping generation so an earlier in-flight scan
    /// cannot clobber it.
    fn record_new_volume(&self, v: &super::volumes::Volume) {
        let mut c = self.volume_sizes_cache.lock().unwrap_or_else(|e| e.into_inner());
        c.generation = c.generation.wrapping_add(1);
        c.measured_at = None;
        c.dirty.remove(&v.name);
        if v.options.is_empty() {
            c.sizes.entry(v.name.clone()).or_insert(0);
            c.save();
        }
    }

    /// Removes a deleted volume from the persisted size map and bumps generation.
    fn forget_volume_size(&self, name: &str) {
        let mut c = self.volume_sizes_cache.lock().unwrap_or_else(|e| e.into_inner());
        c.generation = c.generation.wrapping_add(1);
        c.measured_at = None;
        c.dirty.remove(name);
        if c.sizes.remove(name).is_some() {
            c.save();
        }
    }

    /// Marks mounted local volumes dirty when a container using them starts,
    /// exits, is removed, or receives `docker cp` writes.
    pub(super) fn mark_volumes_dirty<'a>(&self, names: impl IntoIterator<Item = &'a String>) {
        let names: Vec<String> = names.into_iter().cloned().collect();
        if names.is_empty() {
            return;
        }
        let local_set: HashSet<String> = self
            .volume_list()
            .into_iter()
            .filter(|v| v.options.is_empty())
            .map(|v| v.name)
            .collect();
        let mut c = self.volume_sizes_cache.lock().unwrap_or_else(|e| e.into_inner());
        let mut any = false;
        for name in names {
            if local_set.contains(&name) {
                c.dirty.insert(name);
                any = true;
            }
        }
        if any {
            c.generation = c.generation.wrapping_add(1);
            c.measured_at = None;
        }
    }

    #[cfg(test)]
    pub(super) fn set_volume_sizes_cache_at(&self, at: std::time::Instant, du_volumes: HashMap<String, u64>) {
        let volumes = self.volume_list();
        let mut c = self.volume_sizes_cache.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = HashMap::with_capacity(volumes.len());
        for v in &volumes {
            if v.options.is_empty() {
                next.insert(v.name.clone(), du_volumes.get(&v.name).copied().unwrap_or(0));
            }
        }
        c.measured_at = Some(at);
        c.sizes = next;
        c.dirty.clear();
        c.save();
    }

    #[cfg(test)]
    pub(super) fn set_running_paused_for_test(&self, id: &str, paused: bool) {
        let mut st = self.lock();
        if let Some(c) = st.containers.get_mut(id) {
            c.status = Status::Running;
            c.paused = paused;
        }
    }

    #[cfg(test)]
    pub(super) fn exec_count_for_test(&self) -> usize {
        self.lock().execs.len()
    }

    /// Queries `(in_use, capacity)` of the guest data disk while the VM is
    /// awake without waking a sleeping VM.
    #[cfg(target_os = "macos")]
    pub fn disk_usage_if_awake(&self) -> Option<(u64, u64)> {
        self.awake()?.disk_usage().ok()
    }

    /// Marks that guest storage deletions occurred so the next macOS idle cycle
    /// can run an online `FITRIM` pass without waking a sleeping VM.
    pub(crate) fn mark_disk_dirty(&self) {
        self.disk_dirty.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Returns whether guest deletions are pending an idle `FITRIM` pass.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn is_disk_dirty(&self) -> bool {
        self.disk_dirty.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Atomically takes and clears the pending idle-reclaim flag.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn take_disk_dirty(&self) -> bool {
        self.disk_dirty.swap(false, std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether idle auto-reclaim must defer because containers, execs, holds,
    /// or stop/shutdown transitions are active.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn idle_reclaim_blocked(&self) -> bool {
        if self.halting() || self.sleeping.load(std::sync::atomic::Ordering::SeqCst) {
            return true;
        }
        let st = self.lock();
        st.containers.values().any(|c| c.status == Status::Running)
            || st.execs.values().any(|e| e.running)
            || self.awake_needed(&st)
    }

    /// Whether the VM is currently awake (or a test trim fixture is active).
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn has_awake_vm(&self) -> bool {
        #[cfg(test)]
        if self.trim_disk_fixture.get().is_some() {
            return true;
        }
        self.awake_link().is_some()
    }

    /// Runs `TrimDisk` with a bounded RPC timeout only when the VM is already
    /// awake, without taking `hold_awake()` or calling `touch()`.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn try_trim_disk_awake(&self, timeout: Duration) -> Option<io::Result<(u64, u64, u64)>> {
        #[cfg(test)]
        if let Some(fixture) = self.trim_disk_fixture.get() {
            return Some(fixture(self, timeout));
        }
        let vm = self.awake_link()?;
        Some(vm.trim_disk_timeout(timeout).map_err(|e| self.map_guest_rofs_io(e, false)))
    }

    /// Wakes the VM if asleep and runs an online `FITRIM` on the guest data
    /// disk without stopping containers. Returns `(trimmed, in_use, capacity)`.
    #[cfg(target_os = "macos")]
    pub fn trim_disk(&self) -> io::Result<(u64, u64, u64)> {
        let _awake = self.hold_awake();
        self.vm()?.trim_disk().map_err(|e| self.map_guest_rofs_io(e, false))
    }

    /// Whether the VM is running right now.
    pub fn is_awake(&self) -> bool {
        self.awake().is_some()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Restores saved containers. Ones that were running when the daemon
    /// stopped are recorded as exited, as Docker does without live restore.
    fn load(&self) -> io::Result<()> {
        let records = read_records(&self.records)?;
        let keep_everything = records.damage.any();
        *self.records_damage.lock().unwrap_or_else(|e| e.into_inner()) = records.damage;
        *self.pending_copy.lock().unwrap_or_else(|e| e.into_inner()) = records.pending_copy;
        *self.on_disk.lock().unwrap_or_else(|e| e.into_inner()) = records.on_disk.filter(|_| keep_everything);
        let saved = records.saved;
        let now = SystemTime::now();
        let mut restart = Vec::new();
        {
            let mut st = self.lock();
            for s in saved {
                let was_running = s.status == Status::Running;
                let mut c = Container {
                    lifecycle: Arc::new(Mutex::new(0)),
                    names_sync: Arc::default(),
                    start_gate: Arc::default(),
                    runtime_gpu: None,
                    link: LinkId::AGENT,
                    id: s.id.clone(),
                    name: s.name,
                    layers: s.layers,
                    created: from_ns(s.created_ns),
                    status: if was_running { Status::Exited } else { s.status },
                    started: s.started_ns.map(from_ns),
                    finished: if was_running { Some(now) } else { s.finished_ns.map(from_ns) },
                    exit_code: if was_running { 255 } else { s.exit_code },
                    oom_killed: !was_running && s.oom_killed,
                    vm_stopped: was_running || s.vm_stopped,
                    stopped_by_user: s.stopped_by_user,
                    restart_count: s.restart_count,
                    restart_pending: false,
                    exits: 0,
                    size: None,
                ip: None,
                pid: 0,
                forwards: None,
                live: false,
                early_input: Vec::new(),
                early_close: false,
                start_owed: false,
                paused: false,
                extra_ips: Vec::new(),
                first_if: None,
                extra_ifs: Vec::new(),
                ip6: None,
                extra_ip6s: Vec::new(),
                    log: Arc::new(Mutex::new(super::logfile::Log::new(super::logfile::dir(self.store.root(), &s.id), &s.spec.log_config))),
                    attached: Vec::new(),
                    spec: s.spec,
                };
                if let Some(mut health) = s.health {
                    // Its monitor stopped with the daemon; Docker reports that as unhealthy.
                    if was_running {
                        health.status = super::health::UNHEALTHY.into();
                    }
                    st.health.insert(c.id.clone(), HealthRun { health, epoch: 0, monitoring: false });
                }
                super::selinux::reserve_container_labels(&c.spec.process_label, &c.spec.mount_label);
                if comes_back(&c) {
                    // Pending until it starts, also while held: a stop in the meantime cancels it.
                    c.restart_pending = true;
                    restart.push(c.id.clone());
                }
                st.containers.insert(s.id, c);
            }
            // Logs of containers that are gone (`--rm` ones are never saved).
            // Not while the list may be missing some (`keep_everything`).
            if keep_everything {
                crate::diag::warn!("kept every container's logs: the container list was damaged");
            } else if let Ok(dirs) = std::fs::read_dir(self.store.root().join("containers")) {
                for d in dirs.flatten() {
                    if !d.file_name().to_str().is_some_and(|n| st.containers.contains_key(n)) {
                        let _ = std::fs::remove_dir_all(d.path());
                    }
                }
            }
            // Containers that join another's network or link to others start
            // after those, as Docker orders them.
            restart.sort_by_key(|id| st.containers.get(id).is_some_and(joins_others));
            drop(st);
            // Boot now only when containers restart; otherwise the engine
            // starts asleep (Ready · Sleeping) and the first request boots
            // the VM in about 0.1 s. Every boot tells the guest which
            // stopped containers to keep (vm()).
            if self.is_stopped() {
                // Stopped (the window's Stop, kept across restarts): the
                // daemon still comes up, so Start has something to talk to
                // and launchd has nothing to start again and again.
                *self.held_restarts.lock().unwrap_or_else(|e| e.into_inner()) = std::mem::take(&mut restart);
            } else if !restart.is_empty() && self.vm().is_err() {
                // vm() has said why. The daemon stays up, since exiting only
                // had launchd start one that failed the same way every 10 s;
                // the containers wait and the VM is tried again (retry_held).
                crate::diag::warn!("the VM did not boot: the containers that restart wait while it is tried again", containers = restart.len());
                *self.held_restarts.lock().unwrap_or_else(|e| e.into_inner()) = std::mem::take(&mut restart);
                self.retry_held();
            }
        }
        for id in restart {
            if let Err(e) = self.start_inner(&id, Start::DaemonRestart) {
                crate::diag::warn!("container did not restart", id = &id[..12], error = format!("{e:?}"));
            }
        }
        Ok(())
    }

    /// Writes `containers.json`. `--rm` containers are left out.
    fn save(&self) {
        // Taken before the snapshot, so saves land in the order their
        // snapshots were taken: two saves racing could otherwise write an
        // older snapshot last and undo a newer one.
        let _one_writer = self.saving.lock().unwrap_or_else(|e| e.into_inner());
        if !self.keep_damaged_copy() {
            return;
        }
        let watching = self.keeps_everything();
        if watching && !self.keep_foreign_copy() {
            return;
        }
        let json = {
            let st = self.lock();
            let saved: Vec<SavedRef<'_>> = st
                .containers
                .values()
                .filter(|c| !c.spec.auto_remove && c.spec.owner.is_none())
                .map(|c| SavedRef::from_container(c, st.health.get(&c.id).map(|h| &h.health)))
                .collect();
            serde_json::to_vec(&saved)
        };
        let Ok(json) = json else { return };
        if let Err(e) = kiri_image::jsonfile::replace(&self.records, &json, kiri_image::jsonfile::Durable::Later) {
            crate::diag::error!("saving containers failed", error = e);
            return;
        }
        if watching {
            *self.on_disk.lock().unwrap_or_else(|e| e.into_inner()) = Some(fingerprint(&json));
        }
        // The file is complete and current now; making it durable (an fsync,
        // about 5 ms on a Mac's disk) is left to the syncer, so container
        // starts and stops never wait for the disk.
        let syncer = self.syncer.lock().unwrap_or_else(|e| e.into_inner());
        if syncer.as_ref().is_none_or(|tx| tx.send(()).is_err()) {
            drop(syncer);
            self.sync_records();
        }
    }

    /// Before a save replaces a damaged list no copy of which could be kept
    /// at the start, keeps it now. False while it still cannot: the save
    /// then writes nothing, as replacing the file would lose the list.
    /// Called with the save lock held.
    fn keep_damaged_copy(&self) -> bool {
        let mut pending = self.pending_copy.lock().unwrap_or_else(|e| e.into_inner());
        let Some(bytes) = pending.as_ref() else { return true };
        match kiri_image::jsonfile::keep_copy(&self.records, bytes) {
            Ok(copy) => {
                crate::diag::warn!("kept a copy of the damaged container records", copy = copy.display());
                let mut damage = self.records_damage.lock().unwrap_or_else(|e| e.into_inner());
                damage.unsaved = None;
                damage.copies.push(copy);
                *self.on_disk.lock().unwrap_or_else(|e| e.into_inner()) = Some(fingerprint(bytes));
                *pending = None;
                true
            }
            Err(e) => {
                self.records_damage.lock().unwrap_or_else(|e| e.into_inner()).unsaved = Some(e.to_string());
                crate::diag::error!("container records not saved: the damaged list they would replace could not be kept aside", file = self.records.display(), error = e);
                false
            }
        }
    }

    /// While the list may be damaged, a `containers.json` this engine did
    /// not write (a person put a list back while it ran) is kept as a copy
    /// before the save replaces it, so its content is never lost and the
    /// next start still keeps everything. Called with the save lock held.
    /// False when it could not be kept: the save then writes nothing.
    fn keep_foreign_copy(&self) -> bool {
        let Ok(bytes) = std::fs::read(&self.records) else { return true };
        let on_disk = self.on_disk.lock().unwrap_or_else(|e| e.into_inner());
        if *on_disk == Some(fingerprint(&bytes)) {
            return true;
        }
        match kiri_image::jsonfile::keep_copy(&self.records, &bytes) {
            Ok(copy) => {
                crate::diag::warn!("the container list was changed outside Kiri: kept it as a copy before saving", copy = copy.display());
                self.records_damage.lock().unwrap_or_else(|e| e.into_inner()).copies.push(copy);
                true
            }
            Err(e) => {
                crate::diag::error!("container records not saved: the list was changed outside Kiri and no copy of it could be kept", file = self.records.display(), error = e);
                false
            }
        }
    }

    /// Syncs `containers.json` to disk.
    fn sync_records(&self) {
        if let Err(e) = kiri_image::jsonfile::sync(&self.records) {
            crate::diag::error!("syncing containers to disk failed", error = e);
        }
    }

    /// The thread that syncs `containers.json` after saves. It waits for a
    /// quiet moment, `SYNC_QUIET` with no save, but no longer than
    /// `SYNC_AT_MOST` while saves keep coming: on a Mac's disk a save made
    /// while a sync runs waits for it, so syncing between saves of a burst
    /// would slow every one of them. One sync covers every save made before
    /// it starts. It ends when `shutdown` drops the sender (or the engine
    /// goes), and `shutdown` then syncs one last time itself.
    fn start_syncer(&self) {
        const SYNC_QUIET: Duration = Duration::from_millis(100);
        const SYNC_AT_MOST: Duration = Duration::from_secs(1);
        let (tx, rx) = mpsc::channel::<()>();
        let path = self.records.clone();
        let syncs = self.syncer_syncs.clone();
        let spawned = std::thread::Builder::new().name("kiri-sync".into()).spawn(move || {
            while rx.recv().is_ok() {
                let first = std::time::Instant::now();
                loop {
                    let left = SYNC_AT_MOST.saturating_sub(first.elapsed());
                    if left.is_zero() || !matches!(rx.recv_timeout(SYNC_QUIET.min(left)), Ok(())) {
                        break;
                    }
                }
                if let Err(e) = kiri_image::jsonfile::sync(&path) {
                    crate::diag::error!("syncing containers to disk failed", error = e);
                }
                syncs.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        });
        // Without the thread, save() syncs on the caller's thread.
        if spawned.is_ok() {
            *self.syncer.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        }
    }

    fn on_event(&self, link: LinkId, ev: Event<'_>) {
        match ev {
            Event::Output { id, stream, data } => {
                let mut st = self.lock();
                if st.containers.get(id).is_some_and(|c| c.spec.owner.is_some()) {
                    drop(st);
                    if let Some(h) = self.owned_hooks.get() {
                        h.output(id, stream, data);
                    }
                    return;
                }
                if let Some(c) = st.containers.get_mut(id) {
                    c.attached.retain(|tx| tx.send((stream, data.to_vec())).is_ok());
                    // Written outside the engine's lock; holding the log's
                    // keeps the order `docker logs -f` sees.
                    let log = c.log.clone();
                    let mut log = lock_log(&log);
                    drop(st);
                    log.append(stream, ns(SystemTime::now()), data);
                } else if let Some(cid) = st.execs.get(id).map(|e| e.container_id.clone()) {
                    let owned = st.containers.get(&cid).is_some_and(|c| c.spec.owner.is_some());
                    if owned {
                        drop(st);
                        if let Some(h) = self.owned_hooks.get() {
                            h.output(id, stream, data);
                        }
                        return;
                    }
                    if let Some(e) = st.execs.get_mut(id) {
                        e.attached.retain(|tx| tx.send((stream, data.to_vec())).is_ok());
                    }
                } else if let Some(tx) = st.steps.get(id) {
                    let _ = tx.send(StepEvent::Output(stream, data.to_vec()));
                }
            }
            Event::Exited { id, code, oom } => {
                // Drop and unpublish `c.forwards` outside `self.state` BEFORE
                // transitioning `c.status` to `Exited` or notifying
                // `self.changed`, so a rapid `docker restart` / `stop && start`
                // never binds against still-open sockets or has its new DNAT
                // rules wiped by a delayed `Forwards::drop` -> `Unpublish`
                // (#649). Loop in case a concurrent `start`/`connect`/
                // `set_ports` installed forwards while the lock was released.
                let (restart_in, persist, exited_name, actor, start_owed, remove, anon, removed_log, removed_layers, touched_volumes) = loop {
                    let mut st = self.lock();
                    if let Some(tx) = st.steps.remove(id) {
                        let _ = tx.send(StepEvent::Exited { code, oom });
                        return;
                    }
                    if let Some(e) = st.execs.get_mut(id) {
                        e.running = false;
                        e.exit_code = Some(code);
                        e.pid = 0;
                        e.attached.clear();
                        let (container, exec_id, internal) = (e.container_id.clone(), e.id.clone(), e.config.internal);
                        let owner = st.containers.get(&container).and_then(|c| c.spec.owner.clone());
                        drop(st);
                        self.changed.notify_all();
                        if let (Some(owner), Some(h)) = (owner, self.owned_hooks.get()) {
                            h.exec_exited(&exec_id, &owner, code);
                            return;
                        }
                        if !internal {
                            self.emit_container("exec_die", &container, &[("execID", exec_id), ("exitCode", code.to_string())]);
                        }
                        return;
                    }
                    if let Some(closed_ports) = st.containers.get_mut(id).and_then(|c| c.forwards.take()) {
                        drop(st);
                        // Closing listeners joins their threads: never under the lock.
                        drop(closed_ports);
                        continue;
                    }
                    let mut restart_in = None;
                    let mut persist = false;
                    let mut exited_name = None;
                    let actor = st.containers.get(id).map(|c| (c.spec.image.clone(), container_attrs(c), c.pid, c.spec.owner.clone()));
                    // Exited before its start made it live: its `start` first.
                    let start_owed = st.containers.get_mut(id).is_some_and(|c| std::mem::take(&mut c.start_owed));
                    // Docker stops a container's healthcheck when it exits.
                    if let Some(h) = st.health.get_mut(id) {
                        close_monitor(h);
                    }
                    let mut touched_volumes = Vec::new();
                    let remove = match st.containers.get_mut(id) {
                        Some(c) => {
                            touched_volumes = c.spec.volumes.iter().chain(&c.spec.anon_volumes).cloned().collect();
                            c.status = Status::Exited;
                            c.exit_code = code;
                            c.pid = 0;
                            c.oom_killed = oom;
                            // Stopped by the daemon's shutdown, not by the app.
                            c.vm_stopped = SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst);
                            exited_name = Some(c.name.clone());
                            c.exits += 1;
                            c.live = false;
                            c.early_input.clear();
                            c.early_close = false;
                            if let Some(ip) = c.ip.take() {
                                self.release_ip(&c.spec.network_mode, ip);
                            }
                            for (net, ip) in std::mem::take(&mut c.extra_ips) {
                                self.release_ip(&net, ip);
                            }
                            c.first_if = None;
                            c.extra_ifs.clear();
                            self.release_ip6s(c);
                            c.paused = false;
                            c.finished = Some(SystemTime::now());
                            // Dropping the senders ends every attach stream.
                            c.attached.clear();
                            lock_log(&c.log).end_follow();
                            persist = !c.spec.auto_remove;
                            let p = &c.spec.restart;
                            let wants = match p.name.as_str() {
                                "always" | "unless-stopped" => !c.stopped_by_user,
                                "on-failure" => code != 0 && !c.stopped_by_user && (p.max_retries == 0 || c.restart_count < p.max_retries),
                                _ => false,
                            };
                            // Not for the engine's own stop (Stop, the VM's sleep on
                            // request): Start brings those back.
                            let engine_stop = SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst) || self.parking.load(std::sync::atomic::Ordering::SeqCst) || self.is_stopped();
                            if wants && !c.spec.auto_remove && !engine_stop {
                                let backoff = restart_backoff(c.restart_count);
                                c.restart_count = c.restart_count.saturating_add(1);
                                c.restart_pending = true;
                                restart_in = Some(backoff);
                            }
                            c.spec.auto_remove
                        }
                        None => false,
                    };
                    let mut anon = Vec::new();
                    let mut removed_log = None;
                    let mut removed_layers = Vec::new();
                    if remove {
                        if let Some(c) = st.containers.remove(id) {
                            super::selinux::release_container_labels(&c.spec.process_label, &c.spec.mount_label);
                            anon = c.spec.anon_volumes;
                            removed_log = Some(c.log);
                            removed_layers = c.layers;
                        }
                        st.execs.retain(|_, e| e.container_id != id);
                        note_removed(&mut st, id, code);
                    } else if actor.is_some() {
                        drop_unstarted_execs(&mut st.execs, id);
                    }
                    drop(st);
                    break (restart_in, persist, exited_name, actor, start_owed, remove, anon, removed_log, removed_layers, touched_volumes);
                };
                // Relieve the balloon and log the exit outside `self.state` so
                // neither `memory_target`, `link` nor `stopping_ops` is ever
                // nested under it, and before the exit is reported to waiters.
                if let Some(name) = exited_name {
                    self.log_exit(id, &name, code, oom);
                } else {
                    self.clear_stopping_op(id);
                }
                let owner = actor.as_ref().and_then(|a| a.3.clone());
                if let (Some(owner), Some(h)) = (&owner, self.owned_hooks.get()) {
                    h.exited(id, owner, code, oom);
                }
                if let Some((image, attrs, pid, _)) = actor.filter(|_| owner.is_none()) {
                    if start_owed {
                        self.emit_container_with("start", id, &image, attrs.clone(), &[], pid);
                    }
                    if oom {
                        self.emit_container_with("oom", id, &image, attrs.clone(), &[], pid);
                    }
                    self.emit_container_with("die", id, &image, attrs.clone(), &[("exitCode", code.to_string())], pid);
                    if remove {
                        self.mark_disk_dirty();
                        self.emit_container_with("destroy", id, &image, attrs, &[], 0);
                    }
                }
                if let Some(log) = removed_log {
                    lock_log(&log).remove();
                }
                // `--rm` takes the container's anonymous volumes with it: gone
                // from the list now, their data off this thread (the VM's
                // reader), since that asks the VM, and vm() waits for this
                // reader when the VM was just lost.
                let forgotten: Vec<String> = self.unshared(anon).into_iter().filter(|v| self.forget_volume(v)).collect();
                self.mark_volumes_dirty(&touched_volumes);
                if !forgotten.is_empty() && let Some(me) = self.me.get().and_then(Weak::upgrade) {
                    let _ = std::thread::Builder::new().name("kiri-volume-rm".into()).spawn(move || {
                        if let Ok(vm) = me.vm() {
                            let mut removed_any = false;
                            for v in forgotten {
                                if vm.remove_volume(&v).is_ok() {
                                    removed_any = true;
                                }
                            }
                            if removed_any {
                                me.mark_disk_dirty();
                            }
                        }
                    });
                }
                // If this `--rm` container was the last holder of layers from
                // an overwritten image, prune them off the reader thread (#722).
                if !removed_layers.is_empty()
                    && self.has_unlisted_layer(&removed_layers)
                    && let Some(me) = self.me.get().and_then(Weak::upgrade)
                {
                    let _ = std::thread::Builder::new().name("kiri-layer-gc".into()).spawn(move || {
                        me.prune_layers();
                        let _ = me.prune_blobs();
                    });
                }
                self.changed.notify_all();
                if persist {
                    self.save();
                }
                if let (Some(delay), Some(me)) = (restart_in, self.me.get().and_then(Weak::upgrade)) {
                    let id = id.to_owned();
                    let _ = std::thread::Builder::new().name("kiri-restart".into()).spawn(move || {
                        std::thread::sleep(delay);
                        // Only if nobody stopped or removed it in the meantime.
                        // start_inner checks again, under its lock, that the
                        // restart is still pending: a stop between here and
                        // there cancels it.
                        let still_wanted = !me.is_stopped() && me.lock().containers.get(&id).is_some_and(|c| c.status == Status::Exited && !c.stopped_by_user);
                        if still_wanted {
                            match me.start_inner(&id, Start::Restart) {
                                // Kiri is stopping: still pending, Start brings it back.
                                Err(Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => {}
                                Err(e) => crate::diag::warn!("container did not restart", id = &id[..12], error = format!("{e:?}")),
                                Ok(()) => {}
                            }
                        }
                    });
                }
            }
            Event::Pressure { mem_available_kib, mem_stall } => {
                if link.is_agent() {
                    self.mem_available_kib.store(mem_available_kib, std::sync::atomic::Ordering::Relaxed);
                    self.memory_stall.store(mem_stall, std::sync::atomic::Ordering::Relaxed);
                    // The PSI trigger (`some 50ms/500ms`) also fires while a
                    // container's own limit or the balloon's shrink reclaims page
                    // cache, with plenty of memory free. Growing then pins the
                    // target at the ceiling and restarts the cooldown every
                    // 30-60 s, so the balloon never settles (#1319). Only a stall
                    // with MemAvailable under the headroom the balloon keeps, and
                    // that is not the balloon's own reclaim, means the guest is
                    // short.
                    let avail = mem_available_kib.saturating_mul(1024);
                    if pressure_is_shortage(self.ceiling(), avail, mem_stall, self.settling_after_shrink()) {
                        self.pressure_events.fetch_add(1, std::sync::atomic::Ordering::Release);
                        self.grow_memory();
                    }
                }
            }
            Event::Lost => {
                let is_agent = link.is_agent();
                let loss_reason = if is_agent {
                    self.link.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|vm| vm.loss_reason())
                } else {
                    self.links.lock().unwrap_or_else(|e| e.into_inner()).remove(&link);
                    None
                };
                let end = if is_agent {
                    vm_end(self.sleeping.load(std::sync::atomic::Ordering::SeqCst), SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst))
                } else {
                    VmEnd::Crashed
                };
                let crashed = end == VmEnd::Crashed;
                let mut st = self.lock();
                let s = &mut *st;
                if is_agent {
                    // A step waiting on the VM hears it went: its channel closes.
                    s.steps.clear();
                }
                let mut closed = Vec::new();
                let mut owned_lost = Vec::new();
                let mut affected = HashSet::new();
                let mut auto_remove_ids = Vec::new();
                let mut auto_removed_events = Vec::new();
                let mut save = false;
                for c in s.containers.values_mut().filter(|c| c.link == link) {
                    affected.insert(c.id.clone());
                    if !c.spec.auto_remove && c.spec.owner.is_none() {
                        save = true;
                    }
                    if let Some(o) = c.spec.owner.as_ref().filter(|_| c.status == Status::Running) {
                        owned_lost.push((c.id.clone(), o.clone()));
                    }
                    closed.extend(c.forwards.take());
                    if let Some(ip) = c.ip.take() {
                        self.release_ip(&c.spec.network_mode, ip);
                    }
                    for (net, ip) in std::mem::take(&mut c.extra_ips) {
                        self.release_ip(&net, ip);
                    }
                    c.first_if = None;
                    c.extra_ifs.clear();
                    self.release_ip6s(c);
                    c.paused = false;
                    let pid = c.pid;
                    c.pid = 0;
                    if c.status == Status::Running {
                        let start_owed = std::mem::take(&mut c.start_owed);
                        c.status = Status::Exited;
                        c.exits += 1;
                        c.live = false;
                        c.early_input.clear();
                        c.early_close = false;
                        c.exit_code = 255;
                        c.vm_stopped = true;
                        c.finished = Some(SystemTime::now());
                        c.attached.clear();
                        lock_log(&c.log).end_follow();
                        if c.spec.auto_remove {
                            // `--rm` containers must be removed on agent/VM loss just
                            // like on `Event::Exited`, or `docker run --rm`'s
                            // `POST /wait?condition=removed` hangs forever (#1444).
                            auto_remove_ids.push(c.id.clone());
                            if c.spec.owner.is_none() {
                                auto_removed_events.push((c.id.clone(), c.spec.image.clone(), container_attrs(c), pid, start_owed));
                            }
                        } else if is_agent && crashed && comes_back(c) {
                            // A crash, not a stop: what the restart policy keeps
                            // running comes back once a new VM is up. A `docker
                            // stop` meanwhile takes this away (mark_stopped).
                            c.restart_pending = true;
                        }
                    }
                    if is_agent && crashed && recover_after_vm_loss(c) {
                        c.restart_count = c.restart_count.saturating_add(1);
                    }
                }
                let mut removed_logs = Vec::new();
                let mut removed_anon = Vec::new();
                let mut touched_volumes = Vec::new();
                for id in &auto_remove_ids {
                    if let Some(c) = s.containers.remove(id) {
                        super::selinux::release_container_labels(&c.spec.process_label, &c.spec.mount_label);
                        touched_volumes.extend(c.spec.volumes);
                        touched_volumes.extend(c.spec.anon_volumes.iter().cloned());
                        removed_anon.extend(c.spec.anon_volumes);
                        removed_logs.push(c.log);
                    }
                    s.execs.retain(|_, e| e.container_id != *id);
                    note_removed(s, id, 255);
                }
                if is_agent {
                    if crashed {
                        if s.vm_booted_at.is_some_and(|at| at.elapsed() >= VM_STABLE) {
                            s.vm_crashes = 0;
                        }
                        s.vm_crashes = s.vm_crashes.saturating_add(1);
                    }
                    s.vm_booted_at = None;
                    s.durable_unpacked.clear();
                    let delay = restart_backoff(s.vm_crashes.saturating_sub(1));
                    s.vm_recovery_at = s.containers.values().any(recover_after_vm_loss).then(|| std::time::Instant::now() + delay);
                }
                let containers = &s.containers;
                let on_lost = |cid: &str| affected.contains(cid) || (is_agent && !containers.contains_key(cid));
                s.execs.retain(|_, e| !on_lost(&e.container_id) || e.running || e.exit_code.is_some());
                for e in s.execs.values_mut() {
                    if on_lost(&e.container_id) {
                        e.end_with_vm();
                    }
                }
                for (cid, h) in &mut s.health {
                    if affected.contains(cid) {
                        close_monitor(h);
                    }
                }
                let surviving_other: HashSet<String> = if is_agent {
                    s.containers.values().filter(|c| !c.link.is_agent()).map(|c| c.id.clone()).collect()
                } else {
                    HashSet::new()
                };
                drop(st);
                drop(closed);
                for (id, image, attrs, pid, start_owed) in auto_removed_events {
                    if start_owed {
                        self.emit_container_with("start", &id, &image, attrs.clone(), &[], pid);
                    }
                    self.emit_container_with("die", &id, &image, attrs.clone(), &[("exitCode", "255".to_owned())], pid);
                    self.emit_container_with("destroy", &id, &image, attrs, &[], 0);
                }
                for log in removed_logs {
                    lock_log(&log).remove();
                }
                if !removed_anon.is_empty() {
                    for v in self.unshared(removed_anon) {
                        self.forget_volume(&v);
                    }
                }
                if !touched_volumes.is_empty() {
                    self.mark_volumes_dirty(&touched_volumes);
                }
                if !auto_remove_ids.is_empty() {
                    self.mark_disk_dirty();
                }
                if let Some(h) = self.owned_hooks.get() {
                    for (id, o) in &owned_lost {
                        h.exited(id, o, 255, false);
                    }
                }
                {
                    let mut ops = self.stopping_ops.lock().unwrap_or_else(|e| e.into_inner());
                    if is_agent {
                        ops.retain(|id, _| surviving_other.contains(id));
                    } else {
                        for id in &affected {
                            ops.remove(id);
                        }
                    }
                }
                if is_agent {
                    self.k8s_lb.lock().unwrap_or_else(|e| e.into_inner()).clear();
                    self.k8s_fwd.lock().unwrap_or_else(|e| e.into_inner()).clear();
                    self.k8s_routes.lock().unwrap_or_else(|e| e.into_inner()).take();
                    *self.uplink.lock().unwrap_or_else(|e| e.into_inner()) = serde_json::Value::Null;
                    self.memory_used.store(0, std::sync::atomic::Ordering::Relaxed);
                    self.mem_available_kib.store(0, std::sync::atomic::Ordering::Relaxed);
                    self.memory_stall.store(0, std::sync::atomic::Ordering::Relaxed);
                    *self.last_shrink.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    *self.memory_status.lock().unwrap_or_else(|e| e.into_inner()) = BalloonStatusTracker::asleep();
                    super::ports::set_shared_nat_active(None);
                    super::ports::set_userspace_nat_active(None);
                }
                self.changed.notify_all();
                if is_agent {
                    match end {
                        // sleep_if_idle says why it slept.
                        VmEnd::Slept => {}
                        // The daemon's own shutdown (`systemctl stop kiri`, quitting Kiri): asked for.
                        VmEnd::ShutDown => {
                            self.save();
                            #[cfg(target_os = "linux")]
                            if crate::node::node_mode() {
                                crate::diag::info!("the node agent stopped");
                            } else {
                                crate::diag::info!("the host agent stopped");
                            }
                            #[cfg(not(target_os = "linux"))]
                            crate::diag::info!("the VM stopped");
                        }
                        VmEnd::Crashed => {
                            self.save();
                            let reason = loss_reason.as_deref().unwrap_or("unknown");
                            #[cfg(target_os = "linux")]
                            if crate::node::node_mode() {
                                crate::diag::error!(
                                    "the node agent stopped unexpectedly",
                                    reason = reason,
                                    console = crate::diag::console::path().map(|p| p.display().to_string()).unwrap_or_default()
                                );
                            } else {
                                crate::diag::error!(
                                    "the host agent stopped unexpectedly",
                                    reason = reason,
                                    console = crate::diag::console::path().map(|p| p.display().to_string()).unwrap_or_default()
                                );
                            }
                            #[cfg(not(target_os = "linux"))]
                            crate::diag::error!(
                                "the VM stopped unexpectedly",
                                reason = reason,
                                console = crate::diag::console::path().map(|p| p.display().to_string()).unwrap_or_default()
                            );
                            // vm() releases this dead link after the reader has
                            // finished exit accounting. Never wait for it here.
                            self.recover_vm();
                        }
                    }
                } else {
                    if save {
                        self.save();
                    }
                    crate::diag::warn!("a pod keeper stopped", link = link.0, containers = affected.len());
                }
            }
        }
    }

    fn active_containers(&self) -> usize {
        self.lock().containers.values().filter(|c| c.status == Status::Running).count()
    }

    fn balloon_enabled(&self) -> bool {
        self.balloon_enabled.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn memory_min(&self) -> u64 {
        self.memory_min.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn update_balloon_log(&self, mut ev: BalloonLogEvent, now: std::time::Instant) -> Option<BalloonLogEvent> {
        let mut status = self.memory_status.lock().unwrap_or_else(|e| e.into_inner());
        if ev.balloon.is_some() {
            status.balloon_bytes = ev.balloon;
        } else {
            ev.balloon = Some(status.balloon_bytes.unwrap_or_else(|| ev.ceiling.saturating_sub(ev.target)));
        }
        if ev.committed.is_some() {
            status.committed_bytes = ev.committed;
        } else {
            ev.committed = status.committed_bytes;
        }
        status.reason = Some(ev.reason);
        if should_log_balloon(status.last_log, ev.reason, ev.target, now) {
            status.last_log = Some(BalloonLogSnapshot { reason: ev.reason, target: ev.target, at: now });
            Some(ev)
        } else {
            None
        }
    }

    /// Updates memory telemetry from a guest `Stats` sample and, when
    /// `apply_balloon` is true, computes and applies the next balloon target.
    #[allow(clippy::too_many_arguments)]
    fn record_balloon_stats(
        &self,
        balloon_state: &mut BalloonState,
        stats: &kiri_proto::Stats,
        active_containers: usize,
        pressure: bool,
        apply_balloon: bool,
        now: std::time::Instant,
        set_target: impl FnOnce(u64),
    ) {
        let ceiling = self.ceiling();
        let avail = stats.mem_available_kib.saturating_mul(1024);
        let live_balloon = stats.mem_balloon_kib.map(|k| k.saturating_mul(1024));
        let committed = stats.mem_committed_kib.map(|k| k.saturating_mul(1024));
        let (used, shrunk, log_event) = {
            let mut target = self.memory_target.lock().unwrap_or_else(|e| e.into_inner());
            let prev_target = *target;
            let used = estimate_used(stats, ceiling, prev_target, if cfg!(target_os = "macos") { 0 } else { self_rss() });
            self.memory_used.store(used, std::sync::atomic::Ordering::Relaxed);
            self.mem_available_kib.store(stats.mem_available_kib, std::sync::atomic::Ordering::Relaxed);
            self.memory_stall.store(stats.mem_stall, std::sync::atomic::Ordering::Relaxed);
            self.oom_kills.store(stats.oom_kills, std::sync::atomic::Ordering::Relaxed);
            if !apply_balloon {
                balloon_state.reset();
                let log_event = if cfg!(target_os = "macos") {
                    self.update_balloon_log(
                        BalloonLogEvent {
                            reason: BalloonReason::Disabled,
                            prev_target,
                            target: prev_target,
                            ceiling,
                            balloon: Some(live_balloon.unwrap_or(0)),
                            used,
                            avail,
                            committed,
                            active_containers,
                        },
                        now,
                    )
                } else {
                    let mut status = self.memory_status.lock().unwrap_or_else(|e| e.into_inner());
                    status.balloon_bytes = None;
                    status.committed_bytes = committed;
                    status.reason = None;
                    None
                };
                (used, false, log_event)
            } else {
                let policy = BalloonPolicy { ceiling, active_containers, memory_min: self.memory_min() };
                let (next, reason) = balloon_state.next_target_with_reason(stats, used, policy, prev_target, pressure, now);
                let mut shrunk = false;
                if let Some(next) = next {
                    *target = next;
                    set_target(next);
                    shrunk = next < prev_target;
                }
                let final_target = *target;
                let balloon_bytes = live_balloon.unwrap_or_else(|| ceiling.saturating_sub(final_target));
                let log_event = self.update_balloon_log(
                    BalloonLogEvent {
                        reason,
                        prev_target,
                        target: final_target,
                        ceiling,
                        balloon: Some(balloon_bytes),
                        used,
                        avail,
                        committed,
                        active_containers,
                    },
                    now,
                );
                (used, shrunk, log_event)
            }
        };
        let _ = used;
        if shrunk {
            *self.last_shrink.lock().unwrap_or_else(|e| e.into_inner()) = Some(now);
        }
        if let Some(ev) = log_event {
            emit_balloon_log(ev);
        }
    }

    /// Every second: read what the guest holds and, on the Mac (unless
    /// ballooning is disabled via `vm.json`'s `"balloon": false` or
    /// `KIRI_NO_BALLOON`), give it what it needs plus proportional headroom
    /// through the balloon, returning the rest to macOS. Even when ballooning
    /// is disabled, stats polling keeps updating `memory_used`,
    /// `mem_available_kib`, `memory_stall` and `oom_kills`. Pressure events
    /// grow it at once in between. On a Linux host there is no balloon and
    /// nothing to give back: the reading is all, and it takes in this process
    /// too, which runs beside the containers there.
    fn start_balloon(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        let _ = std::thread::Builder::new().name("kiri-balloon".into()).spawn(move || {
            let mut balloon_state = BalloonState::default();
            let mut last_pressure = 0u64;
            loop {
                std::thread::sleep(Duration::from_secs(1));
                let Some(engine) = me.upgrade() else { return };
                let Some(vm) = engine.awake() else {
                    balloon_state.reset();
                    last_pressure = engine.pressure_events.load(std::sync::atomic::Ordering::Acquire);
                    continue;
                };
                let Ok(stats) = vm.stats() else { continue };
                // Count running containers outside `memory_target` to preserve lock ordering.
                let active_containers = engine.active_containers();
                let cur_pressure = engine.pressure_events.load(std::sync::atomic::Ordering::Acquire);
                let pressure = cur_pressure != last_pressure;
                last_pressure = cur_pressure;
                let apply_balloon = cfg!(target_os = "macos") && engine.balloon_enabled();
                engine.record_balloon_stats(&mut balloon_state, &stats, active_containers, pressure, apply_balloon, std::time::Instant::now(), |next| {
                    vm.set_memory_target(next);
                });
            }
        });
    }

    /// Whether the balloon shrank so recently that a PSI stall is more likely
    /// the shrink's own reclaim than a shortage (`SHRINK_SETTLE`).
    fn settling_after_shrink(&self) -> bool {
        self.last_shrink
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|at| at.elapsed() < SHRINK_SETTLE)
    }

    fn grow_memory(&self) {
        if !cfg!(target_os = "macos") || !self.balloon_enabled() {
            return;
        }
        // Take `link` and `active_containers` before `memory_target`, matching `start_balloon`.
        let vm = self.awake();
        let active_containers = self.active_containers();
        let ceiling = self.ceiling();
        let used = self.memory_used();
        let avail = self.mem_available_kib.load(std::sync::atomic::Ordering::Relaxed).saturating_mul(1024);
        let now = std::time::Instant::now();
        let log_event = {
            let mut target = self.memory_target.lock().unwrap_or_else(|e| e.into_inner());
            let prev = *target;
            let next = prev.saturating_add(MEMORY_GROW).min(ceiling);
            if next != prev {
                *target = next;
                if let Some(vm) = vm {
                    vm.set_memory_target(next);
                }
            }
            self.update_balloon_log(
                BalloonLogEvent {
                    reason: BalloonReason::PsiStall,
                    prev_target: prev,
                    target: next,
                    ceiling,
                    balloon: None,
                    used,
                    avail,
                    committed: None,
                    active_containers,
                },
                now,
            )
        };
        if let Some(ev) = log_event {
            emit_balloon_log(ev);
        }
    }

    /// Before a container is reported stopped for memory, give the guest
    /// every byte it can have: deflate the balloon so the target equals the
    /// ceiling, and log the relief (old and new target). A memory stop is
    /// only reported once the log shows target == ceiling. The Mac is the
    /// only place with a balloon to deflate; a Linux host never claims one.
    fn relieve_memory(&self) {
        if !cfg!(target_os = "macos") {
            return;
        }
        let ceiling = self.ceiling();
        let vm = self.awake();
        let old = {
            let mut target = self.memory_target.lock().unwrap_or_else(|e| e.into_inner());
            let old = *target;
            if old == ceiling {
                return;
            }
            *target = ceiling;
            if let Some(vm) = vm {
                vm.set_memory_target(ceiling);
            }
            let mut status = self.memory_status.lock().unwrap_or_else(|e| e.into_inner());
            status.balloon_bytes = Some(0);
            status.reason = Some(BalloonReason::MemoryKill);
            status.last_log = Some(BalloonLogSnapshot {
                reason: BalloonReason::MemoryKill,
                target: ceiling,
                at: std::time::Instant::now(),
            });
            old
        };
        crate::diag::info!("balloon relieved for a memory kill", target_mib_old = old >> 20, target_mib = ceiling >> 20);
    }

    /// Classifies a container exit for diagnostic logging, consuming any
    /// tracked stopping op and relieving the balloon first on a macOS memory
    /// kill. Must not be called while holding `self.state`.
    fn classify_exit(&self, id: &str, name: &str, code: i32, oom: bool) -> Option<ExitLog> {
        let stopping_op = self.stopping_ops.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
        if oom {
            // Deflate first: a memory stop is only reported once the target
            // equals the ceiling, so the guest had every byte it could have.
            self.relieve_memory();
            let mem_available_mib = self.mem_available_kib.load(std::sync::atomic::Ordering::Relaxed) >> 10;
            let psi_full_avg10 = self.memory_stall.load(std::sync::atomic::Ordering::Relaxed);
            let balloon = cfg!(target_os = "macos").then(|| {
                let ceiling_mib = self.ceiling() >> 20;
                (ceiling_mib, ceiling_mib)
            });
            Some(ExitLog::MemoryKill { name: name.to_owned(), exit_code: code, mem_available_mib, psi_full_avg10, balloon })
        } else if let Some(op) = stopping_op {
            // A stop Kiri issued under an operation (a restartvm, a recreate,
            // `kiri k8s set`): logged as that operation, not as a memory kill.
            let kind = op.split('-').next().filter(|k| !k.is_empty()).unwrap_or("op").to_owned();
            Some(ExitLog::OpStop { kind, name: name.to_owned(), exit_code: code, op })
        } else {
            None
        }
    }

    fn log_exit(&self, id: &str, name: &str, code: i32, oom: bool) {
        match self.classify_exit(id, name, code, oom) {
            Some(ExitLog::MemoryKill { name, exit_code, mem_available_mib, psi_full_avg10, balloon: Some((target_mib, ceiling_mib)) }) => {
                crate::diag::warn!(
                    "container killed for memory",
                    name = name,
                    exit_code = exit_code,
                    mem_available_mib = mem_available_mib,
                    target_mib = target_mib,
                    ceiling_mib = ceiling_mib,
                    balloon_mib = 0,
                    psi_full_avg10 = psi_full_avg10,
                    killed_by = "kernel",
                );
            }
            Some(ExitLog::MemoryKill { name, exit_code, mem_available_mib, psi_full_avg10, balloon: None }) => {
                crate::diag::warn!(
                    "container killed for memory",
                    name = name,
                    exit_code = exit_code,
                    mem_available_mib = mem_available_mib,
                    psi_full_avg10 = psi_full_avg10,
                    killed_by = "kernel",
                );
            }
            Some(ExitLog::OpStop { kind, name, exit_code, op }) => {
                crate::diag::info!(format!("container stopped by {kind}"), name = name, exit_code = exit_code, killed_by = "kiri", op = op);
            }
            None => {}
        }
    }

    /// (ceiling, current target) in bytes. On a Linux host there is no VM
    /// of Kiri's to bound: both are the machine's memory (in WSL, the memory
    /// .wslconfig gives it), so the window shows use against what is there.
    pub fn memory(&self) -> (u64, u64) {
        if cfg!(target_os = "macos") {
            (self.ceiling(), *self.memory_target.lock().unwrap_or_else(|e| e.into_inner()))
        } else {
            let ram = physical_memory();
            (ram, ram)
        }
    }

    /// What Kiri's Linux holds now, in bytes; 0 while asleep.
    pub fn memory_used(&self) -> u64 {
        self.memory_used.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The guest's last `MemAvailable` in bytes; 0 while asleep.
    pub fn memory_available_bytes(&self) -> u64 {
        self.mem_available_kib.load(std::sync::atomic::Ordering::Relaxed).saturating_mul(1024)
    }

    /// Last recorded balloon size, guest `Committed_AS`, and balloon target reason.
    pub fn memory_status(&self) -> MemoryStatus {
        self.memory_status.lock().unwrap_or_else(|e| e.into_inner()).snapshot()
    }

    /// The share of the last 10 s the guest spent stalled on memory, in
    /// percent, and the processes it has killed for memory since it booted.
    pub fn memory_trouble(&self) -> (f64, u64) {
        let stall = self.memory_stall.load(std::sync::atomic::Ordering::Relaxed) as f64 / 100.0;
        (stall, self.oom_kills.load(std::sync::atomic::Ordering::Relaxed))
    }

    fn sync_vmm_if_asleep_with(&self, apply: impl FnOnce()) -> bool {
        if !cfg!(target_os = "macos") {
            return false;
        }
        let Ok(_g) = self.waking.try_lock() else {
            return false;
        };
        if self.is_awake() {
            return false;
        }
        apply();
        true
    }

    /// Refreshes `kiri_vmm`'s `"vmm"` preference from `vm.json` whenever the VM
    /// is asleep (and no boot/retirement holds `waking`) so `/info`, capability
    /// probes, and image pull platform checks immediately reflect
    /// `kiri vm set --vmm` without racing an in-progress boot or overwriting a
    /// live VM's active backend.
    pub fn sync_vmm_if_asleep(&self) {
        self.sync_vmm_if_asleep_with(|| kiri_vmm::set_vmm_config(vm_vmm_config()));
    }

    /// Running VM backend when awake or booting, or live configured backend when asleep.
    pub fn vmm_backend(&self) -> &'static str {
        if !cfg!(target_os = "macos") {
            return kiri_vmm::vmm_backend();
        }
        if self.is_awake() {
            return if self.running_hvf.load(std::sync::atomic::Ordering::Relaxed) { "hvf" } else { "vz" };
        }
        let Ok(_g) = self.waking.try_lock() else {
            return if self.running_hvf.load(std::sync::atomic::Ordering::Relaxed) { "hvf" } else { "vz" };
        };
        if self.is_awake() {
            if self.running_hvf.load(std::sync::atomic::Ordering::Relaxed) { "hvf" } else { "vz" }
        } else {
            kiri_vmm::set_vmm_config(vm_vmm_config());
            kiri_vmm::vmm_backend()
        }
    }

    /// How busy the VM is, in percent of all its CPUs; 0 while asleep.
    pub fn cpu_percent(&self) -> f64 {
        f64::from(self.cpu_permyriad.load(std::sync::atomic::Ordering::Relaxed)) / 100.0
    }

    /// Keeps the VM's clock on the Mac's. The guest is told the time at
    /// boot, but its clock stops while the Mac sleeps, so after each sleep it
    /// fell further behind: an hour behind after a few nights, and apt
    /// refused Debian's signatures as made in the future. Sent again within
    /// a few seconds of a wake (the wall clock moved on further than the
    /// monotonic one, which stops in sleep too), and once a minute anyway;
    /// the agent only steps its clock when it is off.
    fn start_clock(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        let _ = std::thread::Builder::new().name("kiri-clock".into()).spawn(move || {
            let (mut wall, mut mono) = (SystemTime::now(), std::time::Instant::now());
            let mut sent = std::time::Instant::now();
            loop {
                std::thread::sleep(Duration::from_secs(5));
                let Some(engine) = me.upgrade() else { return };
                let (w, m) = (SystemTime::now(), std::time::Instant::now());
                let slept = w.duration_since(wall).unwrap_or_default().saturating_sub(m.duration_since(mono)) > Duration::from_secs(2);
                (wall, mono) = (w, m);
                if !slept && sent.elapsed() < Duration::from_secs(60) {
                    continue;
                }
                if let Some(vm) = engine.awake()
                    && vm.set_time().is_ok()
                {
                    sent = m;
                }
            }
        });
    }

    /// Reads the VM's CPU time every two seconds, for `cpu_percent`.
    fn start_cpu_meter(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        let _ = std::thread::Builder::new().name("kiri-cpu".into()).spawn(move || {
            let mut last: Option<(u64, std::time::Instant)> = None;
            loop {
                std::thread::sleep(Duration::from_secs(2));
                let Some(engine) = me.upgrade() else { return };
                let now = engine.awake().and_then(|_| super::vmcpu::cpu_ns()).map(|ns| (ns, std::time::Instant::now()));
                let permyriad = match (last, now) {
                    (Some((a, t0)), Some((b, t1))) if b >= a => {
                        let wall = t1.duration_since(t0).as_nanos() as f64 * engine.cpus().max(1) as f64;
                        ((b - a) as f64 / wall * 10000.0).round().clamp(0.0, 10000.0) as u32
                    }
                    _ => 0,
                };
                engine.cpu_permyriad.store(permyriad, std::sync::atomic::Ordering::Relaxed);
                last = now;
            }
        });
    }

    /// Finds an image by the name a client used.
    pub fn image(&self, name: &str) -> io::Result<Option<Image>> {
        Ok(image_named(self.store.images()?, name))
    }

    /// Finds an image by the name a client used, holding every blob it
    /// references ([`kiri_image::Store::hold_image`]) before releasing the
    /// index lock so a concurrent tag replacement or removal cannot delete
    /// them before the caller reads the config or sends layers.
    pub fn image_pinned(&self, name: &str) -> io::Result<Option<(Image, Vec<kiri_image::store::Pin>)>> {
        self.pinned(|images| image_named(images.to_vec(), name))
    }

    /// [`Engine::image_pinned`] for image inspect, which also takes an
    /// unambiguous ID prefix of any length ([`image_inspected`]).
    pub fn inspect_image_pinned(&self, name: &str) -> io::Result<Option<(Image, Vec<kiri_image::store::Pin>)>> {
        self.pinned(|images| image_inspected(images, name))
    }

    fn pinned(&self, find: impl FnOnce(&[Image]) -> Option<Image>) -> io::Result<Option<(Image, Vec<kiri_image::store::Pin>)>> {
        self.store.with_images(|images| {
            let image = find(images)?;
            let pins = self.store.hold_image(&image);
            Some((image, pins))
        })
    }

    /// As [`Engine::image_pinned`], and atomically pins all layer digests in
    /// [`Engine::retained_layers`] while holding `INDEX_LOCK` so concurrent
    /// `docker rmi` -> `prune_layers` cannot delete guest-only evicted layers.
    pub(super) fn image_pinned_with_layers(
        &self,
        name: &str,
    ) -> io::Result<Option<(Image, Vec<kiri_image::store::Pin>, LayerPin<'_>)>> {
        self.image_pinned_with_layers_for_platform(name, None)
    }

    pub(super) fn image_pinned_for_platform(
        &self,
        name: &str,
        platform: Option<&(String, String, Option<String>)>,
    ) -> io::Result<Option<(Image, Vec<kiri_image::store::Pin>)>> {
        self.pinned(|images| image_named_for_platform(images, name, platform))
    }

    pub(super) fn image_pinned_with_layers_for_platform(
        &self,
        name: &str,
        platform: Option<&(String, String, Option<String>)>,
    ) -> io::Result<Option<(Image, Vec<kiri_image::store::Pin>, LayerPin<'_>)>> {
        self.store.with_images(|images| {
            let image = image_named_for_platform(images, name, platform)?;
            let pins = self.store.hold_image(&image);
            let layer_pin = self.pin_layers(image.layers.iter().map(|l| l.digest.as_str()));
            Some((image, pins, layer_pin))
        })
    }

    /// The config Labels of each of `images`, which must be the whole image
    /// list (`store.images()`): a config is read from disk only the first
    /// time it is seen, and entries for images not in the list are dropped.
    /// An image without labels has `{}`, as Docker's image list and
    /// `system df` rows show it (image inspect shows `null`).
    pub fn image_labels(&self, images: &[Image]) -> Vec<serde_json::Value> {
        let mut cache = self.image_labels.lock().unwrap_or_else(|e| e.into_inner());
        // Rebuilt from the list each time, which drops removed images.
        let mut old = std::mem::take(&mut *cache);
        images
            .iter()
            .map(|i| {
                let digest = &i.config_digest;
                if let Some(labels) = cache.get(digest) {
                    return labels.clone();
                }
                let labels = match old.remove(digest) {
                    Some(labels) => labels,
                    None => {
                        // Not kept when the config could not be read, so a
                        // passing read error does not stick.
                        let Some(cfg) = self.store.read_config(digest).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()) else {
                            return serde_json::json!({});
                        };
                        match super::api::image_labels_from(&cfg) {
                            serde_json::Value::Null => serde_json::json!({}),
                            labels => labels,
                        }
                    }
                };
                cache.insert(digest.clone(), labels.clone());
                labels
            })
            .collect()
    }

    /// The IDs of the images that `docker ps --filter ancestor=` values name.
    pub fn ancestor_ids(&self, values: &[String]) -> io::Result<Vec<String>> {
        Ok(ancestor_ids(&self.store.images()?, values))
    }

    fn pin_layer_digests(&self, digests: &[String]) {
        if digests.is_empty() {
            return;
        }
        let mut st = self.lock();
        for d in digests {
            *st.pinned_layers.entry(d.clone()).or_insert(0) += 1;
        }
    }

    fn unpin_layer_digests(&self, digests: &[String]) {
        if digests.is_empty() {
            return;
        }
        let mut st = self.lock();
        for d in digests {
            if let Some(n) = st.pinned_layers.get_mut(d) {
                *n -= 1;
                if *n == 0 {
                    st.pinned_layers.remove(d);
                }
            }
        }
    }

    /// Keeps `digests` in `retained_layers` until the returned guard drops,
    /// so a concurrent `prune_layers` cannot delete layers while a container
    /// is being created from them (#722).
    pub(super) fn pin_layers<'a, 'b>(&'a self, digests: impl IntoIterator<Item = &'b str>) -> LayerPin<'a> {
        let digests: Vec<String> = digests.into_iter().map(str::to_owned).collect();
        self.pin_layer_digests(&digests);
        LayerPin { engine: self, digests }
    }

    pub(super) fn pin_layers_owned(&self, digests: &[String]) -> OwnedLayerPin {
        let owned = digests.to_vec();
        self.pin_layer_digests(&owned);
        OwnedLayerPin {
            engine: self.me.get().cloned().unwrap_or_default(),
            digests: owned,
        }
    }

    /// Every layer digest the guest must keep (every image's, every running
    /// and stopped container's, and every in-flight create's). `None` when
    /// either list is damaged or unreadable: then nothing is deleted (#440).
    pub(super) fn retained_layers(&self) -> Option<Vec<String>> {
        // Gate every RetainLayers (boot and prune_layers) until node-mode keeper
        // adoption finishes (design.md K13, R6, Piece 3r-2).
        if !self.adoption_done.load(std::sync::atomic::Ordering::Acquire) {
            return None;
        }
        if self.keeps_everything() {
            return None;
        }
        let image_damage = self.store.index_damage();
        if !matches!(image_damage, Ok(None)) {
            crate::diag::warn!(
                "kept every unpacked layer: the image list was damaged",
                detail = image_damage_message(&image_damage, self.store.root()).unwrap_or_default()
            );
            return None;
        }
        let images = match self.store.images() {
            Ok(images) => images,
            Err(e) => {
                crate::diag::warn!("kept every unpacked layer: images unreadable", error = e);
                return None;
            }
        };
        let mut layers: std::collections::BTreeSet<String> = images
            .iter()
            .flat_map(|i| i.layers.iter().map(|l| l.digest.clone()))
            .collect();
        let st = self.lock();
        layers.extend(st.containers.values().flat_map(|c| c.layers.iter().chain(&c.spec.volume_layers).cloned()));
        layers.extend(st.pinned_layers.keys().cloned());
        drop(st);
        // And containerd's snapshots'.
        layers.extend(self.meta.snapshot_layers());
        // And CRI pods' layers from cri.json + adopted keeper inventories (K2, R1).
        if let Some(ref provider) = *self.pod_layers_fn.lock().unwrap_or_else(|e| e.into_inner()) {
            layers.extend(provider());
        }
        Some(layers.into_iter().collect())
    }

    /// Whether any digest in `layers` is no longer listed by any image in the
    /// store: removing a container that held it may now free the unpacked layer.
    fn has_unlisted_layer(&self, layers: &[String]) -> bool {
        let Ok(images) = self.store.images() else { return false };
        layers.iter().any(|d| !images.iter().any(|i| i.layers.iter().any(|l| &l.digest == d)))
    }

    /// Whether `config_digest` is no longer listed by any image in the store.
    fn has_unlisted_config(&self, config_digest: &str) -> bool {
        if config_digest.is_empty() {
            return false;
        }
        let Ok(images) = self.store.images() else { return false };
        !images.iter().any(|i| i.config_digest == config_digest)
    }

    /// Advances the forge build-handoff epoch before `Ports` releases build pins.
    pub(super) fn bump_forge_epoch(&self) {
        self.forge_epoch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// True if any container, in-flight `create`, or containerd/CRI namespace
    /// (content record, image target, or snapshot layer) references `digest`.
    /// Must never acquire `Store` locks (`INDEX_LOCK` or `BLOB_LOCK`) while
    /// holding `self.lock()` so `still_needed` inside `BLOB_LOCK` stays deadlock-free.
    fn uses_blob(&self, digest: &str) -> bool {
        let used_by_engine = {
            let st = self.lock();
            st.pinned_layers.contains_key(digest)
                || st
                    .containers
                    .values()
                    .any(|c| c.spec.image_id == digest || c.layers.iter().any(|l| l == digest))
        };
        if used_by_engine {
            return true;
        }
        self.meta.spaces().values().any(|s| {
            s.content.contains_key(digest)
                || s.images.values().any(|i| i.target.digest == digest)
                || s.snapshots.values().any(|n| n.layer.as_deref() == Some(digest))
        })
    }

    /// Deletes unreferenced host blobs (`blobs/sha256/`), orphaned `layer-tars/`,
    /// and stale `tmp/` / `ingest/` files left by exited writers, returning
    /// `(deleted_blobs, bytes_reclaimed)`.
    pub fn prune_blobs(&self) -> (usize, u64) {
        #[cfg(not(test))]
        let sd = super::state_dir().ok();
        #[cfg(test)]
        let sd = self.forge_state_dir.lock().unwrap_or_else(|e| e.into_inner()).clone();
        self.prune_blobs_with(sd.as_deref())
    }

    /// As [`Engine::prune_blobs`], checking `forge_state_dir` (when provided) for
    /// `kiri-forge` step-cache digests and retrying if a concurrent build
    /// releases pins mid-pass.
    pub(super) fn prune_blobs_with(&self, forge_state_dir: Option<&Path>) -> (usize, u64) {
        self.prune_blobs_inner(forge_state_dir, crate::forge_mgr::cache_records)
    }

    fn prune_blobs_inner(
        &self,
        forge_state_dir: Option<&Path>,
        read_cache: impl Fn(&Path) -> io::Result<(Vec<serde_json::Value>, Vec<String>)>,
    ) -> (usize, u64) {
        const MAX_ATTEMPTS: usize = 3;
        let (mut total_deleted, mut total_reclaimed) = (0usize, 0u64);
        for attempt in 0..MAX_ATTEMPTS {
            if self.keeps_everything() {
                crate::diag::warn!("kept every host blob: the container list was damaged");
                break;
            }
            if !self.adoption_done.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            let _gc_read = self.gc.read();
            let epoch0 = self.forge_epoch.load(std::sync::atomic::Ordering::SeqCst);
            let mut keep: Vec<String> = {
                let st = self.lock();
                let mut out: Vec<String> = st
                    .containers
                    .values()
                    .flat_map(|c| c.layers.iter().cloned().chain(std::iter::once(c.spec.image_id.clone())))
                    .collect();
                out.extend(st.pinned_layers.keys().cloned());
                out
            };
            // Preserve every blob referenced by any containerd / CRI namespace
            // (`k8s.io`, `default`, etc.): content records, image targets, and
            // snapshot layers live in `self.meta`, not Docker's `images.json`.
            for space in self.meta.spaces().values() {
                keep.extend(space.content.keys().cloned());
                keep.extend(space.images.values().map(|i| i.target.digest.clone()));
                keep.extend(space.snapshots.values().filter_map(|n| n.layer.clone()));
            }
            if let Some(sd) = forge_state_dir {
                // Skip spawning `kiri-forge worker` when `build/steps` exists on disk
                // but nothing exists outside `images.json` + container/pin digests.
                if sd.join("build/steps").exists() && !crate::forge_mgr::worker_running(sd) {
                    match self.store.has_prune_candidates(&keep) {
                        Ok(false) => break,
                        Ok(true) => {}
                        Err(e) => {
                            crate::diag::warn!("kept every host blob: store pre-check failed", error = e);
                            break;
                        }
                    }
                }
                match read_cache(sd) {
                    Ok((entries, retired)) => {
                        for e in entries {
                            if let Some(layer) = e["layer"].as_str() {
                                keep.push(layer.to_owned());
                            }
                        }
                        keep.extend(retired);
                    }
                    Err(e) => {
                        crate::diag::warn!("kept every host blob: build cache list unavailable", error = e);
                        break;
                    }
                }
            }
            if self.forge_epoch.load(std::sync::atomic::Ordering::SeqCst) != epoch0 {
                if attempt + 1 < MAX_ATTEMPTS {
                    continue;
                }
                crate::diag::warn!("kept remaining host blobs after concurrent build activity");
                break;
            }
            let retry_epoch = std::sync::atomic::AtomicBool::new(false);
            let still_needed = |digest: &str| -> bool {
                if self.keeps_everything() {
                    return true;
                }
                if self.forge_epoch.load(std::sync::atomic::Ordering::SeqCst) != epoch0 {
                    retry_epoch.store(true, std::sync::atomic::Ordering::Relaxed);
                    return true;
                }
                if self.uses_blob(digest) {
                    return true;
                }
                self.store
                    .blob_path(digest)
                    .ok()
                    .and_then(|p| std::fs::metadata(p).ok())
                    .and_then(|m| m.modified().ok())
                    .is_some_and(|t| self.gc.too_new(t))
            };
            match self.store.prune_unreferenced_blobs_with(&keep, &still_needed) {
                Ok((deleted, reclaimed)) => {
                    total_deleted = total_deleted.saturating_add(deleted);
                    total_reclaimed = total_reclaimed.saturating_add(reclaimed);
                    if !retry_epoch.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                }
                Err(e) => {
                    crate::diag::warn!("unreferenced host blobs left behind", error = e);
                    break;
                }
            }
        }
        let (evicted_tars, evicted_tar_bytes) = self.store.evict_layer_tars(self.store.layer_tar_cap_bytes());
        total_reclaimed = total_reclaimed.saturating_add(evicted_tar_bytes);
        if total_deleted > 0 || total_reclaimed > 0 || evicted_tars > 0 {
            crate::diag::info!(
                "pruned unreferenced host blobs",
                deleted = total_deleted,
                evicted_tars = evicted_tars,
                bytes = total_reclaimed
            );
        }
        (total_deleted, total_reclaimed)
    }

    /// Records `keep` as the latest retained layer set and returns how many
    /// previously retained digests were dropped.
    fn record_retained_layers(&self, keep: &[String]) -> usize {
        let next: HashSet<String> = keep.iter().cloned().collect();
        let mut known = self.retained_layers_known.lock().unwrap_or_else(|e| e.into_inner());
        let dropped = match known.as_ref() {
            Some(prev) => prev.iter().filter(|d| !next.contains(*d)).count(),
            None => 0,
        };
        *known = Some(next);
        dropped
    }

    fn note_ensured_layer(&self, digest: &str) {
        let mut known = self.retained_layers_known.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(set) = known.as_mut() {
            set.insert(digest.to_owned());
        }
    }

    /// Deletes unpacked layers in the guest that no image, container or
    /// in-flight create uses any more (#722). Does not boot a sleeping VM:
    /// the next boot runs the same pass (`vm_inner`). Waits for the guest
    /// (`ping`), so an immediate `docker system df` or listing of
    /// `/var/lib/kiri/layers` sees the space freed.
    pub fn prune_layers(&self) {
        if !self.is_awake() {
            return;
        }
        let _awake = self.hold_awake();
        let Some(vm) = self.awake() else { return };
        let mut evicted = 0usize;
        match self.prune_layers_with(|keep| {
            evicted = vm.retain_layers(keep)?;
            vm.ping()
        }) {
            Ok(dropped) if dropped > 0 || evicted > 0 => self.mark_disk_dirty(),
            Ok(_) => {}
            Err(e) => crate::diag::warn!("unpacked layers left for the next boot", error = e),
        }
    }

    /// Runs a live `retain_layers` pass serialized with `ensure_layers`.
    /// Returns the number of previously retained layer digests dropped.
    fn prune_layers_with(&self, send: impl FnOnce(&[String]) -> io::Result<()>) -> io::Result<usize> {
        let _one_at_a_time = self.layers.lock().unwrap_or_else(|e| e.into_inner());
        if self.active_stream_unpacks.load(std::sync::atomic::Ordering::Acquire) > 0 {
            return Ok(0);
        }
        let Some(keep) = self.retained_layers() else { return Ok(0) };
        send(&keep)?;
        let keep_set: std::collections::HashSet<&str> = keep.iter().map(String::as_str).collect();
        self.lock().durable_unpacked.retain(|d, _| keep_set.contains(d.as_str()));
        Ok(self.record_retained_layers(&keep))
    }

    pub(super) fn note_durable_unpacked(&self, digest: &str, diff_id: &str) {
        if !digest.is_empty() && !diff_id.is_empty() {
            self.lock().durable_unpacked.insert(digest.to_owned(), diff_id.to_owned());
        }
    }

    /// Whether `digest` was durably `.done`-unpacked in the active VM session
    /// with matching `diff_id`.
    pub(super) fn has_durable_guest_unpack(&self, digest: &str, expected_diff_id: &str) -> bool {
        !expected_diff_id.is_empty()
            && self
                .lock()
                .durable_unpacked
                .get(digest)
                .is_some_and(|d| d == expected_diff_id)
    }

    /// Whether `digest` is confirmed durably committed (`.done`) in the guest
    /// via the active session's `.done` tracker or a verified `images.json` entry.
    pub(super) fn is_layer_durable(&self, digest: &str, expected_diff_id: &str) -> bool {
        !expected_diff_id.is_empty()
            && (self.has_durable_guest_unpack(digest, expected_diff_id)
                || self
                    .store
                    .verified_layer_entry(digest)
                    .is_some_and(|e| e.diff_id.as_deref() == Some(expected_diff_id)))
    }

    #[cfg(test)]
    pub(super) fn seed_durable_unpacked_for_test(&self, inv: &[(String, String, u64)], retained: Option<&[String]>) {
        seed_durable_unpacked_map(&mut self.lock().durable_unpacked, inv, retained);
    }

    /// Sends the guest every layer of these `(digest, expected_diff_id, size_hint)`
    /// it doesn't already have durably unpacked with the matching `diff_id` (or
    /// any present copy for `NO_SYNC` build steps when `require_durable == false`).
    /// Records durably unpacked `(digest, diff_id, unpacked_bytes)` in `images.json`
    /// and evicts unpinned host copies for digests marked in `images.json`;
    /// returns the subset of updates that were marked in `images.json`.
    fn ensure_layers<'a>(
        &self,
        vm: &VmLink,
        layers: impl Iterator<Item = (&'a str, &'a str, Option<u64>)>,
        require_durable: bool,
    ) -> io::Result<Vec<(String, String, u64)>> {
        self.ensure_layers_with(
            |d, w| vm.has_layer(d, w).map_err(|e| self.map_guest_rofs_io(e, true)),
            |d, w, p| vm.send_layer(d, w, p).map_err(|e| self.map_guest_rofs_io(e, true)),
            layers,
            require_durable,
        )
    }

    fn ensure_layers_with<'a>(
        &self,
        mut has_layer: impl FnMut(&str, &str) -> io::Result<bool>,
        mut send_layer: impl FnMut(&str, &str, &std::path::Path) -> io::Result<(String, u64)>,
        layers: impl Iterator<Item = (&'a str, &'a str, Option<u64>)>,
        require_durable: bool,
    ) -> io::Result<Vec<(String, String, u64)>> {
        let _one_at_a_time = self.layers.lock().unwrap_or_else(|e| e.into_inner());
        let mut unpacked: Vec<(String, String, u64)> = Vec::new();
        for (digest, expected_diff_id, layer_size) in layers {
            {
                let _blob_pin = self.store.pin(digest);
                let durable_confirmed = self.is_layer_durable(digest, expected_diff_id);
                let guest_has = has_layer(digest, expected_diff_id)?;
                if !guest_has || (require_durable && !durable_confirmed) {
                    // Checked first: a blob changed on disk since it was
                    // verified is hashed again, and a damaged one is never sent.
                    let (got_diff_id, unpacked_bytes) =
                        send_layer(digest, expected_diff_id, &self.store.verified_blob_path(digest)?)?;
                    if !got_diff_id.is_empty() {
                        self.note_durable_unpacked(digest, &got_diff_id);
                        unpacked.push((digest.to_owned(), got_diff_id, unpacked_bytes));
                    }
                } else if durable_confirmed
                    && !expected_diff_id.is_empty()
                    && self.store.blob_path(digest).is_ok_and(|p| p.is_file())
                {
                    let unpacked_bytes = self
                        .store
                        .known_unpacked_len(digest)
                        .or(layer_size)
                        .or_else(|| {
                            self.store
                                .verified_layer_entry(digest)
                                .map(|e| e.unpacked_bytes.unwrap_or(e.size))
                        })
                        .or_else(|| {
                            self.store
                                .blob_path(digest)
                                .ok()
                                .and_then(|p| std::fs::metadata(&p).ok().map(|m| m.len()))
                        })
                        .unwrap_or(0);
                    unpacked.push((digest.to_owned(), expected_diff_id.to_owned(), unpacked_bytes));
                }
            }
            self.note_ensured_layer(digest);
        }
        if !unpacked.is_empty() {
            let marked = self.store.mark_layers_unpacked_matching(&unpacked)?;
            unpacked.retain(|(d, _, _)| {
                kiri_image::store::digest_hex(d)
                    .ok()
                    .is_some_and(|h| marked.contains(&format!("sha256:{}", h.to_ascii_lowercase())))
            });
            for (d, _, _) in &unpacked {
                self.store.evict_refetchable_blob(d);
            }
        }
        Ok(unpacked)
    }

    /// Evicts any host compressed layer blobs of `image` that are already
    /// durably marked unpacked in `images.json` and can be re-fetched from a
    /// registry (preserving locally loaded/built layers so `docker save` keeps
    /// their exact `rootfs.diff_ids` and config digest, #1478).
    pub(super) fn evict_image_blobs(&self, image: &Image) {
        for l in &image.layers {
            if self.store.verified_layer_entry(&l.digest).is_some() {
                self.store.evict_refetchable_blob(&l.digest);
            }
        }
    }

    /// Whether `digest` is durably unpacked in the guest VM with verified
    /// `expected_diff_id`.
    pub(super) fn has_unpacked_layer(&self, digest: &str, expected_diff_id: &str) -> bool {
        #[cfg(test)]
        if let Some(fixture) = self.has_layer_fixture.get() {
            return fixture(digest, expected_diff_id);
        }
        self.vm()
            .ok()
            .is_some_and(|vm| vm.has_layer(digest, expected_diff_id).unwrap_or(false))
    }

    /// Streams an uncompressed OCI tar for evicted layer `digest` from the
    /// guest VM (`PackLayer`), returning bytes written.
    pub(crate) fn pack_layer(&self, digest: &str, out: &mut dyn io::Write) -> io::Result<u64> {
        #[cfg(test)]
        if let Some(fixture) = self.pack_layer_fixture.get() {
            return fixture(digest, out);
        }
        let _awake = self.hold_awake();
        self.vm()?.pack_layer(digest, out)
    }

    /// Ensures a container's layers are durably `.done`-unpacked in the guest
    /// with their verified `diff_id`s before it starts again or is copied from.
    fn restore_layers(&self, vm: &VmLink, layers: &[String]) -> Result<(), Error> {
        let mut missing: Vec<(&str, String)> = Vec::new();
        for digest in layers {
            let expected = match self.store.known_diff_id(digest) {
                Some(d) => Some(d),
                None if self.store.blob_path(digest).is_ok_and(|p| p.is_file()) => Some(self.store.diff_id(digest).map_err(io::Error::from)?),
                None => None,
            };
            let want = expected.as_deref().unwrap_or("");
            let durable_ok = want.is_empty() || self.is_layer_durable(digest, want);
            if !vm.has_layer(digest, want)? || !durable_ok {
                let Some(want) = expected else {
                    return Err(Error::Conflict(format!(
                        "layer {digest} is gone from the engine and no image has it any more: remove this container and create it again"
                    )));
                };
                missing.push((digest.as_str(), want));
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        let mut pins = Vec::with_capacity(missing.len());
        for (digest, _) in &missing {
            pins.push(self.store.pin(digest));
            if !self.store.blob_path(digest)?.is_file() {
                return Err(Error::Conflict(format!(
                    "layer {digest} is gone from the engine and no image has it any more: remove this container and create it again"
                )));
            }
        }
        let unpacked = self.ensure_layers(vm, missing.iter().map(|(d, w)| (*d, w.as_str(), None)), true)?;
        drop(pins);
        for (d, _, _) in &unpacked {
            self.store.evict_refetchable_blob(d);
        }
        Ok(())
    }

    fn prepare_create_layers(&self, image: &Image) -> io::Result<()> {
        let diff_ids = self.store.checked_diff_ids(image)?;
        #[cfg(test)]
        if let Some(fixture) = self.create_layer_fixture.get() {
            return fixture(self);
        }
        let vm = self.vm()?;
        self.ensure_layers(
            &vm,
            image
                .layers
                .iter()
                .zip(&diff_ids)
                .map(|(l, d)| (l.digest.as_str(), d.as_str(), Some(l.size))),
            true,
        )?;
        Ok(())
    }

    /// Records a container and makes sure its layers are in the guest, so
    /// `start` has nothing left to do but run it.
    pub fn create(&self, name: Option<String>, mut spec: Spec, image: &Image) -> Result<String, Error> {
        let _pin = self.pin_layers(image.layers.iter().map(|l| l.digest.as_str()));
        let _blob_pins = self.store.hold_image(image);
        if !image.layers.is_empty() {
            // Take the hold before obtaining the VM link so idle retirement
            // cannot start while create is waiting for the guest to unpack.
            let _awake = self.hold_awake();
            self.prepare_create_layers(image)?;
        }
        let id = random_hex(32);
        let persist = !spec.auto_remove;
        let (log_dir, log_config) = (super::logfile::dir(self.store.root(), &id), spec.log_config.clone());
        let mut st = self.lock();
        let name = match name.filter(|n| !n.is_empty()) {
            Some(n) => {
                let n = n.trim_start_matches('/').to_owned();
                if !valid_container_name(&n) {
                    return Err(Error::BadRequest(format!("Invalid container name ({n}), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed")));
                }
                if let Some(c) = st.containers.values().find(|c| c.name == n) {
                    return Err(name_in_use(&n, &c.id));
                }
                n
            }
            None => loop {
                let n = super::names::random();
                if !st.containers.values().any(|c| c.name == n) {
                    break n;
                }
            },
        };
        if spec.process_label.is_empty() && spec.mount_label.is_empty() {
            let ipc_mode = spec.host_opts["IpcMode"].as_str().unwrap_or("");
            let unconfined_by_mode = spec.privileged || ipc_mode == "host" || spec.pid_mode == "host";
            let label_opts = super::selinux::parse_label_opts(&spec.security_opt).map_err(Error::BadRequest)?;
            if let Some(donor_id) = ipc_mode.strip_prefix("container:")
                && !label_opts.disabled
                && !label_opts.has_process_override()
                && label_opts.filetype.is_none()
                && !unconfined_by_mode
                && let Some(donor) = st.containers.get(donor_id)
                && (!donor.spec.process_label.is_empty() || !donor.spec.mount_label.is_empty())
            {
                spec.process_label = donor.spec.process_label.clone();
                spec.mount_label = donor.spec.mount_label.clone();
                super::selinux::reserve_container_labels(&spec.process_label, &spec.mount_label);
            } else {
                let (proc_lbl, mnt_lbl) = super::selinux::labels_for(&spec.security_opt, unconfined_by_mode).map_err(Error::BadRequest)?;
                spec.process_label = proc_lbl.unwrap_or_default();
                spec.mount_label = mnt_lbl.unwrap_or_default();
            }
        } else {
            super::selinux::reserve_container_labels(&spec.process_label, &spec.mount_label);
        }
        st.containers.insert(
            id.clone(),
            Container {
                lifecycle: Arc::new(Mutex::new(0)),
                names_sync: Arc::default(),
                start_gate: Arc::default(),
                runtime_gpu: None,
                link: LinkId::AGENT,
                id: id.clone(),
                name,
                layers: image.layers.iter().rev().map(|l| l.digest.clone()).collect(),
                spec,
                created: SystemTime::now(),
                status: Status::Created,
                started: None,
                finished: None,
                exit_code: 0,
                oom_killed: false,
                vm_stopped: false,
                stopped_by_user: false,
                restart_count: 0,
                restart_pending: false,
                exits: 0,
                size: None,
                ip: None,
                pid: 0,
                forwards: None,
                live: false,
                early_input: Vec::new(),
                early_close: false,
                start_owed: false,
                paused: false,
                extra_ips: Vec::new(),
                first_if: None,
                extra_ifs: Vec::new(),
                ip6: None,
                extra_ip6s: Vec::new(),
                log: Arc::new(Mutex::new(super::logfile::Log::new(log_dir, &log_config))),
                attached: Vec::new(),
            },
        );
        drop(st);
        if persist {
            self.save();
        }
        drop(_blob_pins);
        self.evict_image_blobs(image);
        self.emit_container("create", &id, &[]);
        Ok(id)
    }

    /// Makes sure the guest has these layers (blob digests, as containerd's
    /// snapshots name them), sending the ones it lacks. Each is checked
    /// against the diffID Kiri computes from the stored blob, as an image's
    /// layers are; returns those diffIDs, in the order given.
    pub fn ensure_layers_of(&self, digests: &[String]) -> Result<Vec<String>, Error> {
        if digests.is_empty() {
            return Ok(Vec::new());
        }
        let mut pins = Vec::with_capacity(digests.len());
        let mut diff_ids = Vec::with_capacity(digests.len());
        for d in digests {
            pins.push(self.store.pin(d));
            let diff_id = match self.store.known_diff_id(d) {
                Some(x) => x,
                None => self.store.diff_id(d).map_err(io::Error::from)?,
            };
            diff_ids.push(diff_id);
        }
        let vm = self.vm()?;
        self.ensure_layers(&vm, digests.iter().zip(&diff_ids).map(|(d, w)| (d.as_str(), w.as_str(), None)), true)?;
        Ok(diff_ids)
    }

    /// Records a containerd task's container on [`LinkId::AGENT`].
    pub fn create_owned(&self, id: &str, spec: Spec, layers: Vec<String>) -> Result<(), Error> {
        self.create_owned_on_link(id, spec, layers, LinkId::AGENT)
    }

    /// Records a containerd/CRI task's container on a specific [`LinkId`]
    /// (`LinkId::AGENT` outside node mode, or the pod's keeper link in node
    /// mode; Pieces 3b-2b, 3b-2c).
    pub fn create_owned_on_link(&self, id: &str, mut spec: Spec, layers: Vec<String>, link: LinkId) -> Result<(), Error> {
        if spec.owner.is_none() || id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::BadRequest("not a task's container".into()));
        }
        let mut st = self.lock();
        if st.containers.contains_key(id) {
            return Err(Error::Conflict(format!("{id} is in use")));
        }
        // Apply SELinux labels on enforcing hosts (matching `Engine::create`)
        // so CRI pods/containers and containerd tasks are confined instead of
        // running unlabeled (H5). On non-SELinux hosts `labels_for` is a no-op.
        // Containers in the same CRI pod inherit the pod holder's MCS label so
        // they can share `:Z` / `selinux_relabel` pod volumes without AVC denials.
        if spec.process_label.is_empty() && spec.mount_label.is_empty() {
            let donor_raw = spec
                .pod_id
                .as_deref()
                .or_else(|| spec.pod.as_ref().and_then(|p| p.uts.as_deref()));
            let donor = donor_raw.and_then(|pid| {
                st.containers
                    .get(pid)
                    .or_else(|| st.containers.get(&format!("{OWNED_KEY}{pid}")))
                    .filter(|c| c.id != id)
            });
            let donor_labels = donor.map(|d| (d.spec.process_label.as_str(), d.spec.mount_label.as_str()));
            let (proc_lbl, mnt_lbl) = resolve_owned_selinux_labels(&spec, donor_labels, super::selinux::host())
                .map_err(Error::BadRequest)?;
            spec.process_label = proc_lbl;
            spec.mount_label = mnt_lbl;
        } else {
            super::selinux::reserve_container_labels(&spec.process_label, &spec.mount_label);
        }
        let log_dir = super::logfile::dir(self.store.root(), id);
        let log = Arc::new(Mutex::new(super::logfile::Log::new(log_dir, &super::logfile::LogConfig { kind: "none".into(), ..Default::default() })));
        st.containers.insert(
            id.to_owned(),
            Container {
                lifecycle: Arc::new(Mutex::new(0)),
                names_sync: Arc::default(),
                start_gate: Arc::default(),
                runtime_gpu: None,
                link,
                id: id.to_owned(),
                name: format!("{OWNED_KEY}{id}"),
                layers,
                spec,
                created: SystemTime::now(),
                status: Status::Created,
                started: None,
                finished: None,
                exit_code: 0,
                oom_killed: false,
                vm_stopped: false,
                stopped_by_user: false,
                restart_count: 0,
                restart_pending: false,
                exits: 0,
                size: None,
                ip: None,
                pid: 0,
                forwards: None,
                live: false,
                early_input: Vec::new(),
                early_close: false,
                start_owed: false,
                paused: false,
                extra_ips: Vec::new(),
                first_if: None,
                extra_ifs: Vec::new(),
                ip6: None,
                extra_ip6s: Vec::new(),
                log,
                attached: Vec::new(),
            },
        );
        self.owned.lock().unwrap_or_else(|e| e.into_inner()).insert(id.to_owned());
        Ok(())
    }

    /// Rebuilds an owned engine container entry for an adopted CRI holder or
    /// container after a node-mode daemon restart (design.md K13, Piece 3r-2).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn adopt_owned(
        &self,
        id: &str,
        spec: Spec,
        layers: Vec<String>,
        link: LinkId,
        pid: u32,
        running: bool,
        paused: bool,
    ) -> Result<(), Error> {
        if spec.owner.is_none() || id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::BadRequest("not a task's container".into()));
        }
        let mut st = self.lock();
        let log_dir = super::logfile::dir(self.store.root(), id);
        let log = Arc::new(Mutex::new(super::logfile::Log::new(
            log_dir,
            &super::logfile::LogConfig { kind: "none".into(), ..Default::default() },
        )));
        let now = SystemTime::now();
        st.containers.insert(
            id.to_owned(),
            Container {
                lifecycle: Arc::new(Mutex::new(0)),
                names_sync: Arc::default(),
                start_gate: Arc::default(),
                runtime_gpu: None,
                link,
                id: id.to_owned(),
                name: format!("{OWNED_KEY}{id}"),
                layers,
                spec,
                created: now,
                status: if running { Status::Running } else { Status::Created },
                started: running.then_some(now),
                finished: None,
                exit_code: 0,
                oom_killed: false,
                vm_stopped: false,
                stopped_by_user: false,
                restart_count: 0,
                restart_pending: false,
                exits: 0,
                size: None,
                ip: None,
                pid,
                forwards: None,
                live: running,
                early_input: Vec::new(),
                early_close: false,
                start_owed: false,
                paused,
                extra_ips: Vec::new(),
                first_if: None,
                extra_ifs: Vec::new(),
                ip6: None,
                extra_ip6s: Vec::new(),
                log,
                attached: Vec::new(),
            },
        );
        self.owned.lock().unwrap_or_else(|e| e.into_inner()).insert(id.to_owned());
        Ok(())
    }

    /// Starts a task's container held: its process exists, stopped just
    /// before exec, until [`Engine::go`]. Returns its pid.
    pub fn start_owned(&self, id: &str) -> Result<u32, Error> {
        let key = format!("{OWNED_KEY}{id}");
        self.start_inner(&key, Start::User)?;
        self.with(&key, |c| c.pid)
    }

    /// Lets a held task's process exec.
    pub fn go(&self, id: &str) -> Result<(), Error> {
        Ok(self.container_link(id)?.go(id)?)
    }

    /// Asks the node agent to spawn a per-pod keeper for `pod_id` (Piece 3k-4).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn spawn_keeper(&self, pod_id: &str, cgroup_parent: &str) -> Result<(u32, u64), Error> {
        Ok(self.vm()?.spawn_keeper(pod_id, cgroup_parent)?)
    }

    /// Forgets a task's container that is not running. Its writable layer
    /// stays: it belongs to the snapshot.
    /// Marks an owned container as exited in the engine (used when its pod
    /// keeper dies or is torn down without emitting an `Exited` frame) so
    /// subsequent `forget_owned` and `RemovePodSandbox` succeed immediately.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn mark_owned_dead(&self, id: &str, exit_code: i32) {
        let mut st = self.lock();
        if let Some(c) = st.containers.get_mut(id)
            && c.spec.owner.is_some()
            && c.status == Status::Running
        {
            c.status = Status::Exited;
            c.exit_code = exit_code;
            c.finished = Some(SystemTime::now());
            c.pid = 0;
            drop(st);
            self.changed.notify_all();
        }
    }

    pub fn forget_owned(&self, id: &str) -> Result<(), Error> {
        let mut st = self.lock();
        match st.containers.get(id) {
            Some(c) if c.spec.owner.is_none() => return Err(Error::NotFound(format!("No such container: {id}"))),
            Some(c) if c.status == Status::Running => return Err(Error::Conflict("task is running".into())),
            Some(_) => {}
            None => return Ok(()),
        }
        let anon = st.containers.remove(id).map(|c| c.spec.anon_volumes).unwrap_or_default();
        st.execs.retain(|_, e| e.container_id != id);
        drop(st);
        self.owned.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
        self.changed.notify_all();
        // Only a CRI container's image VOLUMEs: they go with its task.
        for v in anon {
            self.delete_volume_data(&v);
        }
        Ok(())
    }

    /// Deletes a snapshot's writable layer in the guest, if the VM is
    /// awake; a sleeping one drops it at its next boot (`retain`).
    pub fn remove_writable(&self, id: &str) {
        if let Some(vm) = self.awake_container_link(id) {
            let _ = vm.remove(id);
        }
    }

    /// Where the task service hears about its containers' output and exits.
    pub fn set_owned_hooks(&self, hooks: Arc<dyn OwnedHooks>) {
        let _ = self.owned_hooks.set(hooks);
    }

    /// Resolves an id, an id prefix or a name to the full id.
    pub fn resolve(&self, key: &str) -> Result<String, Error> {
        let st = self.lock();
        resolve(&st, key)
    }

    /// The lock that orders a container's DNS name changes (see `names_sync`).
    fn names_sync(&self, id: &str) -> Option<Arc<Mutex<()>>> {
        self.lock().containers.get(id).map(|c| c.names_sync.clone())
    }

    fn lifecycle(&self, key: &str) -> Result<Arc<Mutex<u64>>, Error> {
        let st = self.lock();
        let id = resolve(&st, key)?;
        Ok(st.containers[&id].lifecycle.clone())
    }

    /// `docker start`: also clears a previous `stop`, as Docker does.
    pub fn start(&self, key: &str) -> Result<(), Error> {
        self.start_inner(key, Start::User)
    }

    fn start_inner(&self, key: &str, reason: Start) -> Result<(), Error> {
        let lifecycle = self.lifecycle(key)?;
        let _starting = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        let generation = *_starting;
        let link = {
            let st = self.lock();
            let id = resolve(&st, key)?;
            let c = &st.containers[&id];
            // A start by the restart policy only while it is still pending:
            // nothing to boot a VM for otherwise.
            if c.status == Status::Running || (reason == Start::VmRecovery && !recover_after_vm_loss(c))
                || (reason == Start::Restart && c.stopped_by_user)
                || (reason != Start::User && !c.restart_pending)
            {
                return Ok(());
            }
            if c.argv().is_empty() {
                return Err(Error::BadRequest("no command specified".into()));
            }
            // Checked again in start_on_vm, under the lock Stop's holds take.
            if reason != Start::User && (self.is_stopped() || self.parking.load(std::sync::atomic::Ordering::SeqCst)) {
                return Err(Error::Io(io::Error::new(io::ErrorKind::WouldBlock, STOPPED)));
            }
            c.link
        };
        drop(_starting);
        let _awake = self.hold_awake();
        // Retirement and boot own no container lock. A manual action can
        // invalidate this attempt while the previous VM is stopping.
        let prepared = if link.is_agent() {
            self.vm_inner(reason == Start::VmRecovery).map(ContainerLink::Vm)
        } else {
            self.link_of(link)
        };
        let starting = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        if *starting != generation {
            // Removed meanwhile: "No such container", as on Docker.
            self.resolve(key)?;
            return Err(Error::Conflict("container start was canceled".into()));
        }
        let vm = match prepared {
            Ok(vm) => vm,
            Err(e) => {
                if reason != Start::VmRecovery {
                    let (id, spec) = self.with(key, |c| (c.id.clone(), c.spec.clone()))?;
                    self.fail_start(&id, &spec, &e);
                }
                return Err(Error::Io(e));
            }
        };
        self.start_on_vm(key, reason, vm, starting)
    }

    /// `starting` is the container's lifecycle lock, held by start_inner:
    /// this attempt keeps it until the guest has the process, so a stop,
    /// kill or remove acts on it only then, and lets go before handing
    /// over input sent ahead of the start (see below).
    fn start_on_vm(&self, key: &str, reason: Start, vm: ContainerLink, starting: MutexGuard<'_, u64>) -> Result<(), Error> {
        let mut starting = Some(starting);
        let (id, layers, argv, mut spec, size, gate) = {
            let mut st = self.lock();
            let id = resolve(&st, key)?;
            // Under the same lock as Lost: either this claim belongs to
            // the live VM, or Lost will observe it as Running and end it.
            if vm.is_disconnected() {
                let spec = st.containers[&id].spec.clone();
                drop(st);
                let _ = vm.is_lost();
                if reason != Start::VmRecovery {
                    self.fail_start(&id, &spec, &"the VM stopped");
                }
                return Err(Error::Io(io::Error::other("the VM stopped")));
            }
            // Kiri stopped or stopping (Stop, the VM's sleep on request): the
            // restart policy waits for Start, still pending, so Stop holds it.
            if reason != Start::User && (self.is_stopped() || self.parking.load(std::sync::atomic::Ordering::SeqCst)) {
                return Err(Error::Io(io::Error::new(io::ErrorKind::WouldBlock, STOPPED)));
            }
            let c = st.containers.get_mut(&id).expect("resolved");
            if (reason == Start::VmRecovery && !recover_after_vm_loss(c)) || (reason == Start::Restart && c.stopped_by_user) {
                return Ok(());
            }
            match c.status {
                Status::Running => return Ok(()),
                Status::Exited if c.spec.auto_remove => return Err(Error::Conflict("container is being removed".into())),
                _ => {}
            }
            // A start by the restart policy: only while it is still pending.
            // A `stop` takes that away (mark_stopped) and answered as if it
            // ended the container, so it must not start after all.
            if reason != Start::User && !std::mem::take(&mut c.restart_pending) {
                return Ok(());
            }
            let argv = c.argv();
            if argv.is_empty() {
                return Err(Error::BadRequest("no command specified".into()));
            }
            c.status = Status::Running;
            c.restart_pending = false;
            c.started = Some(SystemTime::now());
            c.finished = None;
            c.oom_killed = false;
            c.vm_stopped = false;
            // `docker run --rm` without -d: its client is reading the output
            // and the log goes with the container, so it stays in memory.
            if c.spec.auto_remove && !c.attached.is_empty() {
                lock_log(&c.log).keep_in_memory();
            }
            if reason == Start::User {
                c.stopped_by_user = false;
                c.restart_count = 0;
            }
            // Shut under the same lock that marks it Running: an exec or
            // copy that sees Running also finds the gate shut.
            let gate = c.begin_start();
            // This run's exit, once reported, counts one more.
            let exits = c.exits;
            c.start_owed = true;
            let out = (id.clone(), c.layers.clone(), argv, c.spec.clone(), c.size.or(c.spec.console_size), (gate, exits));
            drop_unstarted_execs(&mut st.execs, &id);
            // A volume is filled from the image by the first start that
            // finds it empty, while that start is under way. Collected
            // here, under the lock that shut the gate just above, and only
            // of gates shut already by other containers: every wait below
            // is for a start that began earlier than this one, and each of
            // those gates belongs to that one start alone (see `StartGate`),
            // so no two starts can wait for each other. (A container that
            // shares nothing with an earlier start has no wait at all.)
            let earlier = shared_volume_gates(&st, &id, &out.3);
            let halted = self.halting();
            (out.0, out.1, out.2, out.3, out.4, (out.5.0, out.5.1, earlier, halted))
        };
        self.clear_stopping_op(&id);
        self.mark_volumes_dirty(spec.volumes.iter().chain(&spec.anon_volumes));
        let (gate, exits, earlier, halted_at_claim) = gate;
        // A bind source that is a link is followed again at every start, as
        // Docker does: re-pointing it between runs (a `current` release
        // link) mounts the new target; stale pre-fix mounts are refused here.
        spec.mounts = match super::api::revalidate_and_refresh_mounts(self, &spec.mounts, &spec.mount_info, !spec.mount_label.is_empty(), spec.owner.is_some()) {
            Ok(m) => m,
            Err(e) => {
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
        };
        // Resolve GPU DeviceRequests / CDI devices live on every start so host
        // driver upgrades and revoked CDI specs take effect immediately, and
        // runtime GPU env never leaks into `Config.Env` or `docker commit`.
        let gpu_edits = match super::gpu::resolve_request_for_host(&spec.host_opts, spec.privileged) {
            Ok(edits) => edits,
            Err(e) => {
                let e = Error::BadRequest(e);
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
        };
        if !gpu_edits.is_empty() {
            spec.mounts.extend(gpu_edits.mounts.iter().cloned());
            super::gpu::merge_env(&mut spec.env, &gpu_edits);
        }
        if let Some(c) = self.lock().containers.get_mut(&id) {
            c.runtime_gpu = (!gpu_edits.is_empty()).then(|| gpu_edits.clone());
        }
        super::api::refresh_ssh_agent_mounts(&spec.mount_info);
        #[cfg(target_os = "macos")]
        if spec.mounts.iter().any(|m| m.starts_with("/mnt/mac/")) {
            super::watch::notify();
        }
        let mut hostname = if spec.hostname.is_empty() { id[..12].to_owned() } else { spec.hostname.clone() };
        let mut domainname = spec.domainname.clone();
        // `--network container:<id>`: that container's namespace, hostname
        // and /etc files, as with Docker.
        let mut joined_mode = None;
        let joined = match spec.network_mode.strip_prefix("container:") {
            Some(target) => match self.network_container(&id, target) {
                Ok((target, h, d, mode)) => {
                    (hostname, domainname) = (h, d);
                    joined_mode = Some(mode);
                    Some(target)
                }
                Err(e) => {
                    self.fail_start(&id, &spec, &e);
                    return Err(e);
                }
            },
            None => None,
        };
        // `--pid container:<id>`: that container's PID namespace; it has to
        // be running, as with Docker.
        let pid_joined = match spec.pid_mode.strip_prefix("container:").map(|t| self.pid_container(&id, t)) {
            Some(Ok(target)) => Some(target),
            Some(Err(e)) => {
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
            None => None,
        };
        // `--ipc container:<id>`: that container's IPC namespace and /dev/shm;
        // it has to be running and shareable, as with Docker.
        let ipc_joined = match spec.host_opts["IpcMode"].as_str().and_then(|m| m.strip_prefix("container:")).map(|t| self.ipc_container(&id, t)) {
            Some(Ok(target)) => Some(target),
            Some(Err(e)) => {
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
            None => None,
        };
        let mut flags = 0;
        if spec.pid_mode == "host" {
            flags |= run_flags::PID_HOST;
        }
        // The network's subnet, checked against the host's once more before
        // its first container (#489). A node-mode pod holder with a pinned
        // netns (`spec.netns_path`) skips Kiri's bridge and IPAM entirely.
        let net = if spec.netns_path.is_some() {
            None
        } else {
            let mut nets = self.lock_networks();
            match nets.settle(&spec.network_mode) {
                Ok(()) => nets.find(&spec.network_mode).cloned(),
                Err(e) => {
                    drop(nets);
                    let e = Error::Conflict(e);
                    self.fail_start(&id, &spec, &e);
                    return Err(e);
                }
            }
        };
        self.sync_internal_subnets();
        let links = match net.as_ref().map(|n| self.link_hosts(&id, &spec, n)).transpose() {
            Ok(l) => l.unwrap_or_default(),
            Err(e) => {
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
        };
        let prospective_net = {
            let nets = self.lock_networks();
            prospective_forwarding_network(&spec, net.as_ref(), &nets)
        };
        if let Err(e) = bridge_host_binding(prospective_net.as_ref(), &spec.ports) {
            let e = Error::BadRequest(e);
            self.fail_start(&id, &spec, &e);
            return Err(e);
        }
        let mut dns_names: Vec<String> = Vec::new();
        let mut net6_opts: Vec<String> = Vec::new();
        let (bridge, ip, prefix, gateway) = match net.as_ref().map(|n| n.driver.as_str()) {
            Some("host") => {
                flags |= run_flags::NET_HOST;
                // Pass the default bridge's gateway and prefix so the VM's
                // agent can bring up kiri0 on demand for host-network DNS
                // before any bridged container starts, while keeping `bridge`
                // empty so this container is not treated as bridged.
                let (prefix, gateway) = self.lock_networks().find("bridge").map_or((0, [0; 4]), |b| (b.prefix, b.gateway));
                (String::new(), [0; 4], prefix, gateway)
            }
            Some("bridge") => {
                let n = net.as_ref().expect("matched");
                let ip = match super::network::parse_ip(&spec.ipv4_address) {
                    Some(want) => self.lock_networks().reserve(&n.name, want).map(|()| want).map_err(Error::Conflict),
                    None => {
                        let avoid = self.wanted_addresses(&n.name);
                        self.lock_networks().allocate_avoiding(&n.name, &avoid).ok_or_else(|| Error::Conflict(format!("no free address left on network {}", n.name)))
                    }
                };
                let ip = match ip {
                    Ok(ip) => ip,
                    Err(e) => {
                        self.fail_start(&id, &spec, &e);
                        return Err(e);
                    }
                };
                let ip6 = if spec.ipv6_disabled("eth0") { Ok(None) } else { self.allocate_ip6(n, &spec.ipv6_address) };
                match ip6 {
                    Ok(ip6) => {
                        if let Some(c) = self.lock().containers.get_mut(&id) {
                            c.ip6 = ip6;
                        }
                        if let (Some(a), Some(v)) = (ip6, &n.v6) {
                            net6_opts.push(format!("{}={}/{}", kiri_proto::net_opts::IP6, super::network::ip6_str(a), v.prefix));
                            net6_opts.push(format!("{}={}", kiri_proto::net_opts::GW6, super::network::ip6_str(v.gateway)));
                        }
                        if n.internal {
                            net6_opts.push(format!("{}=1", kiri_proto::net_opts::INTERNAL));
                        }
                        if n.no_ipv4 {
                            net6_opts.push(format!("{}=1", kiri_proto::net_opts::NO_IPV4));
                        }
                        if n.no_gateway4() {
                            net6_opts.push(format!("{}=1", kiri_proto::net_opts::NO_GATEWAY4));
                        }
                        if n.icc_disabled() {
                            net6_opts.push(format!("{}=1", kiri_proto::net_opts::NO_ICC));
                        }
                        net6_opts.push(format!("{}={}", kiri_proto::net_opts::NETWORK, n.name));
                    }
                    Err(e) => {
                        self.lock_networks().release(&n.name, ip);
                        self.fail_start(&id, &spec, &e);
                        return Err(e);
                    }
                }
                // User-defined networks resolve container names, as Docker's do;
                // the default bridge does not.
                if !n.builtin() {
                    flags |= run_flags::DNS_GATEWAY;
                    let name = self.lock().containers.get(&id).map(|c| c.name.clone()).unwrap_or_default();
                    dns_names.push(name);
                    dns_names.extend(spec.aliases.iter().cloned());
                    dns_names.push(hostname.clone());
                } else {
                    // On the default bridge and connected to a user network
                    // before it started (k3d's load balancer): its other
                    // networks are plugged in only once it runs, so the
                    // embedded DNS is its resolver from the start, and answers
                    // their names from the start, as on Docker, not after the
                    // program has looked them up (#449). Its own name is not
                    // registered on the bridge.
                    let user = self.user_network_bridges(&spec);
                    if !user.is_empty() {
                        flags |= run_flags::DNS_GATEWAY;
                        net6_opts.extend(user.iter().map(|b| format!("{}={b}", kiri_proto::net_opts::DNS_BRIDGE)));
                    }
                }
                (n.bridge.clone(), ip, n.prefix, n.gateway)
            }
            Some(_) => {
                flags |= run_flags::NET_NONE;
                (String::new(), [0; 4], 0, [0; 4])
            }
            None if joined.is_some() || spec.netns_path.is_some() => (String::new(), [0; 4], 0, [0; 4]),
            None => {
                let e = Error::NotFound(format!("network {} not found", spec.network_mode));
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
        };
        if ip != [0; 4] {
            if let Some(c) = self.lock().containers.get_mut(&id) {
                c.ip = Some(ip);
                c.first_if = Some(0);
            }
        }
        // A restarted container keeps its writable layer, so only --rm deletes it.
        if spec.auto_remove {
            flags |= run_flags::REMOVE;
        }
        if spec.tty {
            flags |= run_flags::TTY;
        }
        if spec.open_stdin {
            flags |= run_flags::STDIN;
        }
        if spec.privileged {
            flags |= run_flags::PRIVILEGED;
        }
        if spec.init == Some(true) {
            flags |= run_flags::INIT;
        }
        if spec.pause {
            flags |= run_flags::PAUSE;
        } else if spec.owner.is_some() {
            flags |= run_flags::HOLD;
        }
        flags |= spec.security_flags();
        let attach_extra_nets = !spec.extra_networks.is_empty()
            && flags & (run_flags::NET_HOST | run_flags::NET_NONE) == 0
            && joined.is_none();
        if attach_extra_nets {
            flags |= run_flags::HOLD_EXEC;
        }
        // Every container can reach the Mac (or Windows host on WSL 2), as with
        // Docker Desktop and OrbStack. --add-host and links come first:
        // /etc/hosts takes the first match, so `--add-host host.docker.internal:IP`
        // overrides Kiri's, as on Docker.
        let mut hosts = spec.extra_hosts.clone();
        hosts.extend(links);
        let host_ip = if crate::hostrelay::wsl_host_active() {
            crate::hostrelay::WSL_HOST_ADDR_STR
        } else {
            super::ports::HOST_ADDR
        };
        hosts.push(format!("{host_ip}\thost.docker.internal host.kiri.internal"));
        hosts.push(format!("{host_ip}\tgateway.docker.internal"));
        let mut opts = net_opts(&spec, joined.as_deref(), &domainname);
        opts.extend(net6_opts);
        opts.extend(pid_joined.map(|t| format!("{}={t}", kiri_proto::net_opts::PIDNS)));
        if let Some(ref pod_id) = spec.pod_id {
            opts.push(format!("{}={pod_id}", kiri_proto::net_opts::POD_ID));
        }
        if let Some(ref netns_path) = spec.netns_path {
            opts.push(format!("{}={netns_path}", kiri_proto::net_opts::NETNS_PATH));
        }
        // A CRI pod's container: its holder's namespaces (or a target's PID one).
        if let Some(pod) = &spec.pod {
            for (key, target) in [(kiri_proto::net_opts::IPCNS, &pod.ipc), (kiri_proto::net_opts::UTSNS, &pod.uts), (kiri_proto::net_opts::PIDNS, &pod.pid)] {
                if let Some(t) = target
                    && !opts.iter().any(|o| o.strip_prefix(key).is_some_and(|r| r.starts_with('=')))
                {
                    opts.push(format!("{key}={t}"));
                }
            }
        }
        // Joining a host-network container is the host's namespace too: its
        // net.* sysctls would change the whole VM (or Linux host).
        let joined_host = joined_mode.is_some_and(|m| self.lock_networks().find(&m).is_some_and(|n| n.driver == "host"));
        let mut host_opts = match spec.start_opts(flags & run_flags::NET_HOST != 0 || joined_host) {
            Ok(o) => o,
            Err(e) => {
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
        };
        if !gpu_edits.is_empty() {
            match gpu_edits.guest_opt_lines() {
                Ok(lines) => host_opts.extend(lines),
                Err(e) => {
                    let e = Error::BadRequest(e);
                    self.fail_start(&id, &spec, &e);
                    return Err(e);
                }
            }
        }
        if let Some(target) = ipc_joined {
            host_opts.retain(|l| !l.starts_with("ipc\tcontainer\t"));
            host_opts.push(format!("ipc\tcontainer\t{target}"));
        }
        let container_name = self.lock().containers.get(&id).map(|c| c.name.clone()).unwrap_or_default();
        if let Some(opt) = k8s_timer_slack_opt(&container_name, &spec) {
            host_opts.push(opt);
        }
        if let Some(opt) = k8s_rootfs_rshared_opt(&container_name, &spec) {
            host_opts.push(opt);
        }
        if let Some(opt) = machine_devsync_opt(&container_name, &spec) {
            host_opts.push(opt);
        }
        if let Some(agent_vm) = vm.as_vm()
            && let Err(e) = self.restore_layers(agent_vm, &layers)
        {
            self.fail_start(&id, &spec, &e);
            return Err(e);
        }
        let seccomp = match spec.seccomp_program() {
            Ok(p) => p,
            Err(e) => {
                self.fail_start(&id, &spec, &e);
                return Err(e);
            }
        };
        // Waits for the fill of a volume this container shares with a start
        // still under way, as it did when the guest's one thread did the
        // fill: else it would run on a half-filled volume. No lock is held.
        // If that start failed, its gate is open too and this one finds the
        // volume still empty and fills it; if that container was removed,
        // its gate (an Arc kept here) was opened by its start's guard all
        // the same.
        for g in &earlier {
            g.wait();
        }
        // The guest knows nothing of this container while it waits, so a
        // stop signal sent meanwhile (Kiri's Stop, the VM's sleep, the
        // daemon's shutdown: each sets its flag before it signals) was
        // dropped there. Looked at again under the lock Stop reads the
        // containers with: running it now would leave it running after Stop.
        // It ends as a start that failed, which Stop sees as no longer Running.
        if !earlier.is_empty()
            && let Some(e) = self.refuse_waited_start(&id, &spec, reason, halted_at_claim, || vm.is_disconnected())
        {
            return Err(e);
        }
        let cancelled = || gate.0.cancel.load(std::sync::atomic::Ordering::SeqCst);
        // Pieces 3g-2 & 3g-3: under the Linux systemd cgroup driver, create a
        // transient delegated scope `kiri-<id>.scope` in the pod's slice (CRI)
        // or `kiri.slice` (Docker / containerd-API) via D-Bus StartTransientUnit
        // with a short-lived helper process, pass its exact path to kiri-init
        // for CLONE_INTO_CGROUP, then reap the helper on success (or stop the
        // scope on failure so a failed clone leaves no scope).
        #[cfg(target_os = "linux")]
        let scope_guard = if crate::daemon::cgroups::systemd_driver_active() && !cancelled() {
            let raw_parent = spec.host_opts["CgroupParent"].as_str().unwrap_or("");
            let is_cri_pod = spec.pod_id.is_some()
                || spec.owner.as_ref().is_some_and(|o| o.namespace == super::cri::NS);
            let slice = crate::daemon::cgroups::slice_for_container(raw_parent, is_cri_pod);
            let unit = crate::daemon::cgroups::scope_unit_name(&id);
            match crate::daemon::cgroups::ScopeGuard::create(&unit, &slice) {
                Ok(sg) => {
                    host_opts.retain(|l| !l.starts_with("cgroup_parent\t"));
                    host_opts.push(format!("cgroup_parent\t{}", sg.cgroup_path()));
                    Some(sg)
                }
                Err(e) => {
                    let err = Error::Io(e);
                    self.fail_start(&id, &spec, &err);
                    return Err(err);
                }
            }
        } else {
            None
        };
        #[cfg(target_os = "macos")]
        if let Some(agent_vm) = vm.as_vm() {
            let watched = self.lock().containers.get(&id).is_some_and(watches_host_binds);
            super::watch::prepare_start(agent_vm, &spec.mounts, watched);
        }
        let run_once = || {
            let net_args = kiri_proto::Net { bridge: &bridge, ip, prefix, gateway, extra_hosts: &hosts, dns_names: &dns_names, opts: &opts };
            vm.run(&id, &layers, &argv, &spec.env, &spec.cwd, &spec.user, &hostname, flags, net_args, &spec.mounts, &spec.limits.wire(), spec.caps, &host_opts, &seccomp, &gate.0.cancel)
        };
        let mut started = if cancelled() {
            Err(io::Error::other("cancelled before it reached the guest"))
        } else {
            run_once()
        };
        // `VmLink::layers` avoids redundant `LayerQuery` round-trips on hot starts;
        // if an unpacked layer was deleted on the guest's disk while the VM stayed
        // up (`start-restores-layer`), evict its cached digests, re-query/re-send
        // the missing layer(s), and retry once.
        if let Err(ref e) = started
            && !cancelled()
            && is_missing_unpacked_layer_error(&e.to_string())
        {
            let restore_res = if let Some(agent_vm) = vm.as_vm() {
                agent_vm.forget_layers(&layers);
                self.restore_layers(agent_vm, &layers)
            } else {
                self.vm().map_err(Error::Io).and_then(|agent_vm| {
                    agent_vm.forget_layers(&layers);
                    self.restore_layers(&agent_vm, &layers)
                })
            };
            if let Err(restore_err) = restore_res {
                self.fail_start(&id, &spec, &restore_err);
                return Err(restore_err);
            }
            started = if cancelled() {
                Err(io::Error::other("cancelled before it reached the guest"))
            } else {
                run_once()
            };
        }
        #[cfg(target_os = "linux")]
        if let Some(sg) = scope_guard {
            if started.is_ok() {
                sg.commit(spec.limits.pids_max);
            } else {
                drop(sg);
            }
        }
        if let Ok(pid) = started
            && let Some(c) = self.lock().containers.get_mut(&id).filter(|c| c.status == Status::Running)
        {
            c.pid = pid;
        }
        // A failed start is cleaned up before the gate opens, as on every
        // earlier failure above: an exec or a copy waiting on it then finds
        // the container as the failure left it, not half-way there.
        if let Err(e) = started {
            let e = self.map_guest_rofs_io(e, false);
            crate::diag::warn!("container did not start", id = &id[..12], image = spec.image, error = e);
            let msg = kiri_proto::fmt_err_chain(&e);
            let oci_refused = msg.starts_with("unable to start container process: ");
            let user_refused = msg.starts_with("unable to find user ") || msg.starts_with("unable to find group ");
            match gate.0.cancelled_by() {
                // Docker refuses a start that a removal got to first before
                // the start touches the container: its exit code stays 0,
                // which is what a waiter on the removed container gets.
                Some(Cancel::Removed) => self.fail_start_code(&id, &spec, 0),
                // A stuck start that a stop or kill ended: its first process
                // was killed, as the stop or kill would have killed it.
                Some(Cancel::Stopped) => self.fail_start_code(&id, &spec, 128 + libc::SIGKILL),
                None => {
                    self.fail_start(&id, &spec, &e);
                    if (oci_refused || user_refused) && exits == 0 && !spec.auto_remove {
                        let mut st = self.lock();
                        if let Some(c) = st.containers.get_mut(&id).filter(|c| c.status == Status::Exited && c.exits == 1) {
                            c.status = Status::Created;
                            c.exits = 0;
                            c.started = None;
                            c.finished = None;
                        }
                        drop(st);
                        self.save();
                    }
                }
            }
            if let Some(cancelled_err) = cancelled_start_error(gate.0.cancelled_by(), &id) {
                return Err(cancelled_err);
            }
            if oci_refused {
                return Err(Error::BadRequest(msg));
            }
            return Err(Error::Io(e));
        }
        if attach_extra_nets && let Some(agent_vm) = vm.as_vm() {
            for (i, extra) in spec.extra_networks.iter().enumerate() {
                let n = i as u32 + 1;
                let sync = self.names_sync(&id);
                let _order = sync.as_ref().map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
                match self.attach_network(Some(agent_vm), &id, n, extra, false) {
                    Ok((net, ip, ip6)) => {
                        if let Some(c) = self.lock().containers.get_mut(&id) {
                            c.extra_ips.push((net.name.clone(), ip));
                            c.extra_ifs.push((net.name.clone(), n));
                            if let Some(a) = ip6 {
                                c.extra_ip6s.push((net.name, a));
                            }
                        }
                    }
                    Err(e) => crate::diag::warn!("container not attached to a network", id = &id[..12], network = extra.name, error = format!("{e:?}")),
                }
            }
            if let Err(e) = vm.start_exec(&id) {
                crate::diag::warn!("container start_exec failed", id = &id[..12], error = e);
            }
        }
        // Before anything below, which may itself exec (a health probe),
        // and after the pid and all configured networks are in place: order
        // port publishing against operations waiting on the start gate.
        let sync = self.names_sync(&id);
        let order = sync.as_ref().map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
        drop(gate);
        if let (true, Some((rows, cols))) = (spec.tty, size) {
            let _ = vm.resize(&id, rows, cols);
        }
        // A container that left all its networks or lives only on `--internal`
        // networks keeps its `-p` bindings but has no open endpoint for them,
        // as on Docker, where it publishes none. On a Linux host, `--network
        // host` is the daemon's own network namespace, so published ports are
        // discarded at start as on Docker and the container binds them itself
        // (#764); on macOS it runs in the VM's network namespace, so the Mac
        // still forwards to 127.0.0.1 there.
        if spec.netns_path.is_none()
            && let Some(agent_vm) = vm.as_vm()
            && let Err(e) = self.publish_started_ports(Some(agent_vm), &id, &spec.ports)
        {
            // Docker refuses to run a container whose ports clash:
            // no `start` for it.
            if let Some(c) = self.lock().containers.get_mut(&id) {
                c.start_owed = false;
            }
            let _ = vm.kill(&id, libc::SIGKILL as u32);
            return Err(e);
        }
        drop(order);
        if vm.is_disconnected() {
            self.fail_start(&id, &spec, &"the VM stopped");
            return Err(Error::Io(io::Error::other("the VM stopped")));
        }
        // The guest has the process now: deliver input that arrived early.
        // It is drained before the container goes live, so input still
        // arriving meanwhile (and its CloseStdin) queues behind it rather
        // than overtaking it.
        loop {
            let (early, close) = match self.take_early(&id, exits) {
                Early::Input(early) => (early, false),
                Early::Live { close } => (Vec::new(), close),
                // Exited already (its exit overtook the end of a start that
                // waited for its root): not live, and no `start` after its
                // `die`.
                Early::Gone => return Ok(()),
            };
            if early.is_empty() {
                if close {
                    let _ = vm.close_stdin(&id);
                }
                break;
            }
            // The guest takes no more of this than the program reads, which
            // may be never: a stop or kill must not wait behind it for the
            // container's lock. The process is there to signal now, and its
            // exit ends this hand-over (its window closes) and the loop.
            drop(starting.take());
            let _ = vm.input(&id, &early);
        }
        self.health_start(&id);
        if !spec.auto_remove {
            self.save();
        }
        Ok(())
    }

    /// The next step in making a started container live (see
    /// `start_on_vm`), under the lock: input that arrived early to deliver
    /// first, or live now (and whether its stdin closed early), its `start`
    /// sent, or nothing, when this run (`exits`: its count of exits when it
    /// started) has already exited. Its exit is reported apart from the
    /// start, and with a start that waits for a new volume to fill it can
    /// come first: the container is then not made live again, which would
    /// send the next run's early input straight to a guest that has no
    /// process for it; what was early for this run goes with it, and its
    /// exit sent the `start` before its `die`.
    fn take_early(&self, id: &str, exits: u64) -> Early {
        let mut st = self.lock();
        let Some(c) = st.containers.get_mut(id) else { return Early::Gone };
        if c.status != Status::Running || c.exits != exits {
            c.early_input.clear();
            c.early_close = false;
            return Early::Gone;
        }
        let early = std::mem::take(&mut c.early_input);
        if !early.is_empty() {
            drop(st);
            self.changed.notify_all();
            return Early::Input(early);
        }
        c.live = true;
        if std::mem::take(&mut c.start_owed) {
            // Under the lock, so its exit, reported under it too, sends its
            // `die` only after this.
            let (image, attrs, pid) = (c.spec.image.clone(), container_attrs(c), c.pid);
            self.emit_container_with("start", id, &image, attrs, &[], pid);
        }
        let close = std::mem::take(&mut c.early_close);
        drop(st);
        self.changed.notify_all();
        Early::Live { close }
    }

    /// Sends an event to every listener and keeps it for `--since`.
    pub fn emit(&self, typ: &str, action: &str, actor: &str, attributes: serde_json::Map<String, serde_json::Value>, legacy: Option<(&str, &str)>) {
        log_event(typ, action, actor, &attributes);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let mut ev = serde_json::json!({
            "Type": typ,
            "Action": action,
            "Actor": {"ID": actor, "Attributes": attributes},
            "scope": "local",
            "time": now.as_secs(),
            "timeNano": now.as_nanos() as u64,
        });
        // Old clients read `status`, `id` and `from` on container events.
        if let Some((id, from)) = legacy {
            ev["status"] = action.into();
            ev["id"] = id.into();
            ev["from"] = from.into();
        }
        if let Some(pe) = match (typ, action) {
            ("container", "create") => Some("container.created"),
            ("container", "start") => Some("container.started"),
            ("container", "stop" | "die") => Some("container.stopped"),
            ("container", "destroy") => Some("container.removed"),
            ("image", "pull") => Some("image.pulled"),
            ("image", "delete") => Some("image.removed"),
            _ => None,
        } {
            self.plugins.notify_event(pe, serde_json::json!({ "id": actor, "attributes": ev["Actor"]["Attributes"] }));
        }
        let mut e = self.events.lock().unwrap_or_else(|e| e.into_inner());
        e.recent.push_back(ev.clone());
        while e.recent.len() > RECENT_EVENTS {
            e.recent.pop_front();
        }
        e.listeners.retain(|tx| !matches!(tx.try_send(ev.clone()), Err(std::sync::mpsc::TrySendError::Disconnected(_))));
    }

    /// Kept events, and a receiver for the ones to come.
    pub fn subscribe(&self) -> (Vec<serde_json::Value>, Receiver<serde_json::Value>) {
        let (tx, rx) = std::sync::mpsc::sync_channel(EVENT_QUEUE);
        let mut e = self.events.lock().unwrap_or_else(|e| e.into_inner());
        e.listeners.push(tx);
        (e.recent.iter().cloned().collect(), rx)
    }

    /// A container event, with its name, image and labels as attributes.
    pub fn emit_container(&self, action: &str, id: &str, extra: &[(&str, String)]) {
        let exec = extra.iter().find(|(k, _)| *k == "execID").map(|(_, v)| v.as_str());
        let found = {
            let st = self.lock();
            // The process the event is about, for containerd's task events.
            let pid = |c: &Container| exec.map_or(c.pid, |e| st.execs.get(e).map_or(0, |e| e.pid));
            // A containerd task's container has its own events (tasks.rs).
            st.containers.get(id).filter(|c| c.spec.owner.is_none()).map(|c| (c.spec.image.clone(), container_attrs(c), pid(c)))
        };
        let Some((image, attrs, pid)) = found else { return };
        self.emit_container_with(action, id, &image, attrs, extra, pid);
    }

    fn emit_container_with(&self, action: &str, id: &str, image: &str, mut attrs: serde_json::Map<String, serde_json::Value>, extra: &[(&str, String)], pid: u32) {
        // A task's container: the task service sends containerd's events.
        if self.owned.lock().unwrap_or_else(|e| e.into_inner()).contains(id) {
            return;
        }
        for (k, v) in extra {
            attrs.insert((*k).to_owned(), v.clone().into());
        }
        self.bus.docker_container(action, id, image, &attrs, pid);
        // Docker has no `oom` event of its own here: its `die` says so.
        if action != "oom" {
            self.emit("container", action, id, attrs, Some((id, image)));
        }
    }

    /// An image event, as Docker sends one: `pull`, `tag`, `untag`,
    /// `delete`, `load`. Open windows refresh their image list on it.
    pub fn emit_image(&self, action: &str, id: &str, name: &str) {
        let mut attrs = serde_json::Map::new();
        attrs.insert("name".into(), name.into());
        self.bus.docker_image(action, name);
        self.emit("image", action, id, attrs, None);
    }

    /// A volume event: `create` or `destroy`.
    fn emit_volume(&self, action: &str, name: &str) {
        let mut attrs = serde_json::Map::new();
        attrs.insert("driver".into(), "local".into());
        self.emit("volume", action, name, attrs, None);
    }

    fn emit_network(&self, action: &str, net: &super::network::Network, container: &str) {
        let mut attrs = serde_json::Map::new();
        attrs.insert("container".into(), container.into());
        attrs.insert("name".into(), net.name.clone().into());
        attrs.insert("type".into(), net.driver.clone().into());
        self.emit("network", action, &net.id, attrs, None);
    }

    fn emit_network_lifecycle(&self, action: &str, net: &super::network::Network) {
        let mut attrs = serde_json::Map::new();
        attrs.insert("name".into(), net.name.clone().into());
        attrs.insert("type".into(), net.driver.clone().into());
        self.emit("network", action, &net.id, attrs, None);
    }

    /// The guest bridges of the container's other networks that are
    /// user-defined, whose names its embedded DNS resolves.
    fn user_network_bridges(&self, spec: &Spec) -> Vec<String> {
        let nets = self.lock_networks();
        spec.extra_networks.iter().filter_map(|x| nets.find(&x.name).filter(|n| n.driver == "bridge" && !n.builtin() && !n.bridge.is_empty()).map(|n| n.bridge.clone())).collect()
    }

    /// Fixed addresses containers not running ask for on a network: an
    /// automatic address passes over them, so they are free when those start.
    fn wanted_addresses(&self, network: &str) -> Vec<[u8; 4]> {
        let st = self.lock();
        let mut out = Vec::new();
        for c in st.containers.values().filter(|c| c.status != Status::Running) {
            if c.spec.network_mode == network {
                out.extend(super::network::parse_ip(&c.spec.ipv4_address));
            }
            out.extend(c.spec.extra_networks.iter().filter(|x| x.name == network).filter_map(|x| super::network::parse_ip(&x.ipv4_address)));
        }
        out
    }

    /// For `--network container:<target>`: the target's id, hostname and
    /// domain name. It has to be running, as with Docker.
    /// Also the network mode the namespace finally belongs to (following
    /// `container:` chains), so the caller can tell a host-network one.
    fn network_container(&self, id: &str, target: &str) -> Result<(String, String, String, String), Error> {
        let st = self.lock();
        let target = resolve(&st, target)?;
        if target == id {
            return Err(Error::BadRequest("cannot join own network".into()));
        }
        let c = st.containers.get(&target).expect("resolved");
        if c.status != Status::Running {
            return Err(Error::Conflict(format!("cannot join network of a non running container: {target}")));
        }
        let hostname = if c.spec.hostname.is_empty() { c.short_id().to_owned() } else { c.spec.hostname.clone() };
        let mut mode = c.spec.network_mode.clone();
        for _ in 0..8 {
            let Some(next) = mode.strip_prefix("container:").and_then(|t| resolve(&st, t).ok()).and_then(|t| st.containers.get(&t)) else { break };
            mode = next.spec.network_mode.clone();
        }
        Ok((target, hostname, c.spec.domainname.clone(), mode))
    }

    /// For `--pid container:<target>`: the target's id. It has to be
    /// running, as with Docker.
    fn pid_container(&self, id: &str, target: &str) -> Result<String, Error> {
        let st = self.lock();
        let target = resolve(&st, target)?;
        if target == id {
            return Err(Error::BadRequest("cannot join own PID namespace".into()));
        }
        if st.containers.get(&target).is_none_or(|c| c.status != Status::Running) {
            return Err(Error::Conflict(format!("cannot join PID of a non running container: {target}")));
        }
        Ok(target)
    }

    /// For `--ipc container:<target>`: the target's id. It has to be running
    /// and created with `IpcMode: "shareable"`, as with Docker.
    fn ipc_container(&self, id: &str, target: &str) -> Result<String, Error> {
        let st = self.lock();
        let target = resolve(&st, target)?;
        if target == id {
            return Err(Error::BadRequest("cannot join own IPC".into()));
        }
        let Some(c) = st.containers.get(&target).filter(|c| c.status == Status::Running) else {
            return Err(Error::Conflict(format!("cannot join IPC of a non running container: {target}")));
        };
        if c.spec.host_opts["IpcMode"].as_str() != Some("shareable") {
            return Err(Error::BadRequest(format!("container {target}: non-shareable IPC (hint: use IpcMode:shareable for the donor container)")));
        }
        Ok(target)
    }

    /// `--link` lines for /etc/hosts, as Docker writes them: `ip alias
    /// hostname name`. Linked containers must be running; on the default
    /// bridge (which has no DNS) they must be on it too. The lines are fixed
    /// at start: a linked container that restarts with another address is
    /// not followed (Docker rewrites them; restart this one).
    fn link_hosts(&self, id: &str, spec: &Spec, net: &super::network::Network) -> Result<Vec<String>, Error> {
        let st = self.lock();
        let me = st.containers.get(id).map(|c| c.name.clone()).unwrap_or_default();
        let mut out = Vec::new();
        for l in &spec.links {
            let c = st.containers.get(&l.id).ok_or_else(|| Error::NotFound(format!("could not get container for {}", l.name)))?;
            if c.status != Status::Running {
                return Err(Error::Conflict(format!("Cannot link to a non running container: /{} AS /{me}/{}", c.name, l.alias)));
            }
            let ip = if c.spec.network_mode == net.name { c.ip } else { c.extra_ips.iter().find(|(n, _)| *n == net.name).map(|(_, ip)| *ip) };
            let Some(ip) = ip else {
                if net.name == "bridge" {
                    return Err(Error::BadRequest(format!("Cannot link to /{}, as it does not belong to the default network", c.name)));
                }
                continue;
            };
            let hostname = if c.spec.hostname.is_empty() { c.short_id() } else { c.spec.hostname.as_str() };
            // A user network's DNS already answers the container's own names
            // (Compose's `links: [db]`) and follows it across restarts; a
            // fixed line would not.
            if net.name != "bridge" {
                let aliases: &[String] = if c.spec.network_mode == net.name { &c.spec.aliases } else { c.spec.extra_networks.iter().find(|x| x.name == net.name).map_or(&[], |x| &x.aliases) };
                if l.alias == c.name || l.alias == hostname || aliases.contains(&l.alias) {
                    continue;
                }
            }
            let mut names = format!("{} {hostname}", l.alias);
            if l.alias != c.name {
                names.push(' ');
                names.push_str(&c.name);
            }
            out.push(format!("{}\t{names}", super::network::ip_str(ip)));
        }
        Ok(out)
    }

    /// The look after a start's wait (see the call): `Some(error)` when the
    /// start must end instead of running, already failed (`fail_start`).
    /// `vm_gone` is read under the engine lock. A start by the restart
    /// policy or recovery took `restart_pending` at its claim; refused
    /// because Kiri began to stop, it puts it back under that same lock, so
    /// Stop's hold keeps the container (Exited, pending) whether its loop
    /// ran before or after this, and Start brings it back, as the same error
    /// at the top of `start_on_vm` leaves it. Not when the VM is gone
    /// (recovery and Lost own that) and not for `--rm` (`comes_back`).
    fn refuse_waited_start(&self, id: &str, spec: &Spec, reason: Start, halted_at_claim: bool, vm_gone: impl FnOnce() -> bool) -> Option<Error> {
        let (gone, refuse) = {
            let mut st = self.lock();
            let gone = vm_gone();
            let refuse = refuse_after_wait(halted_at_claim, self.halting(), gone);
            if refuse && !gone && reason != Start::User
                && let Some(c) = st.containers.get_mut(id)
            {
                c.restart_pending = true;
            }
            (gone, refuse)
        };
        if !refuse {
            return None;
        }
        let e = if gone { Error::Io(io::Error::other("the VM stopped")) } else { Error::Io(io::Error::new(io::ErrorKind::WouldBlock, STOPPED)) };
        self.fail_start(id, spec, &e);
        Some(e)
    }

    /// Records a start that never reached the guest as an immediate exit,
    /// with the exit code Docker gives that failure (see `start_exit_code`).
    /// A start the VM's crash ended keeps the crash's exit (255).
    fn fail_start(&self, id: &str, spec: &Spec, err: &dyn std::fmt::Debug) {
        self.fail_start_code(id, spec, start_exit_code(&format!("{err:?}")));
    }

    /// `fail_start` with the exit code given.
    fn fail_start_code(&self, id: &str, spec: &Spec, code: i32) {
        if let Some(vm) = self.raw_link(self.container_link_id(id)) {
            let _ = vm.is_lost();
        }
        let mut st = self.lock();
        // Lost may have run before this start finished allocating addresses.
        // Reclaim those even when preserving the crash's exit accounting.
        if let Some(c) = st.containers.get_mut(id) {
            // A start that failed sends no `start`.
            c.start_owed = false;
            if let Some(ip) = c.ip.take() {
                self.release_ip(&c.spec.network_mode, ip);
            }
            for (net, ip) in std::mem::take(&mut c.extra_ips) {
                self.release_ip(&net, ip);
            }
            c.first_if = None;
            c.extra_ifs.clear();
            self.release_ip6s(c);
        }
        if !spec.auto_remove && st.containers.get(id).is_some_and(|c| c.vm_stopped) {
            return;
        }
        let actor = st.containers.get(id).map(|c| (c.spec.image.clone(), container_attrs(c)));
        if let Some(c) = st.containers.get_mut(id) {
            c.status = Status::Exited;
            c.exits += 1;
            c.live = false;
            c.early_input.clear();
            c.early_close = false;
            c.exit_code = code;
            c.finished = Some(SystemTime::now());
            c.attached.clear();
            lock_log(&c.log).end_follow();
        }
        if let Some(h) = st.health.get_mut(id) {
            close_monitor(h);
        }
        // `--rm`: Docker removes a container whose start failed, and an
        // attached `docker run --rm` waits for exactly that (condition
        // "removed") before it reports the error; without it, it hung.
        let removed = if spec.auto_remove { st.containers.remove(id) } else { None };
        if removed.is_some() {
            st.execs.retain(|_, e| e.container_id != id);
            note_removed(&mut st, id, code);
        } else {
            drop_unstarted_execs(&mut st.execs, id);
        }
        drop(st);
        self.changed.notify_all();
        if let Some(c) = removed {
            super::selinux::release_container_labels(&c.spec.process_label, &c.spec.mount_label);
            if let Some(vm) = self.awake_link_of(c.link)
                && vm.remove(id).is_ok()
            {
                self.mark_disk_dirty();
            }
            lock_log(&c.log).remove();
            for v in self.unshared(c.spec.anon_volumes) {
                self.delete_volume_data(&v);
            }
            if let Some((image, attrs)) = actor {
                self.emit_container_with("destroy", id, &image, attrs, &[], 0);
            }
        }
        if !spec.auto_remove {
            self.save();
        }
    }

    pub fn lock_net(&self) -> MutexGuard<'_, Networks> {
        self.lock_networks()
    }

    fn lock_networks(&self) -> MutexGuard<'_, Networks> {
        self.networks.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn release_ip(&self, network: &str, ip: [u8; 4]) {
        let mut nets = self.lock_networks();
        let name = nets.find(network).map(|n| n.name.clone());
        if let Some(name) = name {
            nets.release(&name, ip);
        }
    }

    /// Gives back a stopped container's IPv6 addresses.
    fn release_ip6s(&self, c: &mut Container) {
        let mut nets = self.lock_networks();
        if let Some(ip) = c.ip6.take() {
            if let Some(name) = nets.find(&c.spec.network_mode).map(|n| n.name.clone()) {
                nets.release6(&name, ip);
            }
        }
        for (net, ip) in std::mem::take(&mut c.extra_ip6s) {
            nets.release6(&net, ip);
        }
    }

    /// Fixed IPv6 addresses containers not running ask for on a network.
    fn wanted_addresses6(&self, network: &str) -> Vec<[u8; 16]> {
        let st = self.lock();
        let mut out = Vec::new();
        for c in st.containers.values().filter(|c| c.status != Status::Running) {
            if c.spec.network_mode == network {
                out.extend(super::network::parse_ip6(&c.spec.ipv6_address));
            }
            out.extend(c.spec.extra_networks.iter().filter(|x| x.name == network).filter_map(|x| super::network::parse_ip6(&x.ipv6_address)));
        }
        out
    }

    /// The container's IPv6 address on `n` if it has IPv6: the one asked
    /// for (`want`), or the next free one.
    fn allocate_ip6(&self, n: &super::network::Network, want: &str) -> Result<Option<[u8; 16]>, Error> {
        if n.v6.is_none() && want.is_empty() {
            return Ok(None);
        }
        let avoid = self.wanted_addresses6(&n.name);
        self.lock_networks().allocate6(&n.name, super::network::parse_ip6(want), &avoid).map_err(Error::Conflict)
    }

    /// Where `<host>` (a `*.kiri.localhost` or `*.kiri.local` name) should go:
    /// deterministic 3-tier resolution ordered by `(c.created, &c.id)` so a
    /// container's `dev.kiri.domain` label can never shadow another container's
    /// name/ID or Compose `<service>.<project>`, nor blackhole routing via an
    /// unroutable `--network none` container.
    pub fn route(&self, host: &str) -> Option<super::domains::Target> {
        let host = super::domains::parse_host_name(host)?;
        let name = host.strip_suffix(".kiri.localhost").or_else(|| host.strip_suffix(".kiri.local"))?.to_owned();
        if !valid_domain_name(&name) {
            return None;
        }
        let st = self.lock();
        let mut running: Vec<&Container> = st.containers.values().filter(|c| c.status == Status::Running).collect();
        running.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        fn label_of<'a>(c: &'a Container, k: &str) -> &'a str {
            c.spec.labels.get(k).and_then(|v| v.as_str()).unwrap_or("")
        }

        // Tier 1: container name or >= 12-char container ID prefix.
        let tier1 = running
            .iter()
            .copied()
            .find(|c| c.name.eq_ignore_ascii_case(&name) || (name.len() >= 12 && c.id.starts_with(&name)));
        // Tier 2: Compose `<service>.<project>` when both labels are non-empty.
        let tier2 = || {
            running.iter().copied().find(|c| {
                let s = label_of(c, "com.docker.compose.service");
                let p = label_of(c, "com.docker.compose.project");
                !s.is_empty() && !p.is_empty() && format!("{s}.{p}").eq_ignore_ascii_case(&name)
            })
        };
        // Tier 3: routable container (`--network host` or assigned IP) matching `dev.kiri.domain`.
        let tier3 = || {
            running.iter().copied().find(|c| {
                (c.spec.network_mode == "host" || c.ip.is_some())
                    && label_of(c, DOMAIN_LABEL)
                        .split(',')
                        .map(own_name)
                        .any(|d| !d.is_empty() && d.eq_ignore_ascii_case(&name))
            })
        };

        let c = tier1.or_else(tier2).or_else(tier3)?;
        let ip = if c.spec.network_mode == "host" { [127, 0, 0, 1] } else { c.ip? };
        Some(super::domains::Target {
            ip,
            id: c.id.clone(),
            label: c.spec.labels.get("dev.kiri.http.port").and_then(|v| v.as_str()).and_then(|p| p.parse().ok()),
            published: c.spec.ports.iter().filter(|b| b.proto != "udp").map(|b| b.container_port).collect(),
            exposed: c.spec.exposed.iter().filter_map(|key| key.strip_suffix("/tcp")?.parse().ok()).collect(),
        })
    }

    #[cfg(test)]
    pub(super) fn mark_running_for_test(&self, id: &str, ip: [u8; 4]) {
        let mut st = self.lock();
        let c = st.containers.get_mut(id).unwrap();
        c.status = Status::Running;
        c.ip = Some(ip);
        c.first_if = Some(0);
    }

    /// Checks whether a `/proc/<pid>/cgroup` snapshot belongs to one of this
    /// engine's currently running containers under a root-owned `kiri/<id>`
    /// cgroup directory (#127). Prevents unprivileged host `unshare -Um` +
    /// `newuidmap` processes from impersonating containers on `docker.container.sock`.
    #[cfg(target_os = "linux")]
    pub fn has_running_container_cgroup(&self, cgroup_text: &str) -> bool {
        use std::os::unix::fs::MetadataExt;
        for line in cgroup_text.lines() {
            let Some((_, rest)) = line.split_once(':') else { continue };
            let Some((_, rel_path)) = rest.split_once(':') else { continue };
            if !rel_path.starts_with('/') {
                continue;
            }
            let segs: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
            for i in 1..segs.len() {
                let id = segs[i];
                if segs[i - 1] != "kiri" || id.len() != 64 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    continue;
                }
                let is_running = self.lock().containers.get(id).is_some_and(|c| c.status == Status::Running);
                if !is_running {
                    continue;
                }
                let prefix = format!("/sys/fs/cgroup/{}", segs[..=i].join("/"));
                let parent = format!("/sys/fs/cgroup/{}", segs[..i].join("/"));
                if std::fs::symlink_metadata(&prefix).is_ok_and(|m| m.is_dir() && m.uid() == 0)
                    && std::fs::symlink_metadata(&parent).is_ok_and(|m| m.is_dir() && m.uid() == 0)
                {
                    return true;
                }
            }
        }
        false
    }

    /// For the Finder view (macOS).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn fs_stat(&self, id: &str, path: &str) -> io::Result<super::vmlink::FileInfo> {
        self.container_link(id)?.require_vm("fs_stat")?.fs_stat(id, path)
    }

    /// For the Finder view (macOS).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn fs_list(&self, id: &str, path: &str) -> io::Result<Vec<super::vmlink::FileInfo>> {
        self.container_link(id)?.require_vm("fs_list")?.fs_list(id, path)
    }

    /// For the Finder view (macOS).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn fs_read(&self, id: &str, path: &str, offset: u64, len: u32) -> io::Result<Vec<u8>> {
        self.container_link(id)?.require_vm("fs_read")?.fs_read(id, path, offset, len)
    }

    /// For the Finder view (macOS).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn fs_read_link(&self, id: &str, path: &str) -> io::Result<Vec<u8>> {
        self.container_link(id)?.require_vm("fs_read_link")?.fs_read_link(id, path)
    }

    /// A stream into the guest relay towards `ip:port`.
    pub fn relay_to(&self, ip: [u8; 4], port: u16) -> io::Result<kiri_vmm::VsockStream> {
        let vm = self.vm()?;
        super::ports::open_relay(&vm, ip, port)
    }

    /// Waits for a start of the container (see `StartGate`) and gives its
    /// id, or the not-found error when it is gone by then: a `--rm`
    /// container whose start failed, or that exited, while the call waited.
    fn resolve_after_start(&self, key: &str) -> Result<String, Error> {
        let id = self.resolve(key)?;
        self.wait_for_start(&id);
        // Again by its id; a task's container only answers to its task key.
        if key.starts_with(OWNED_KEY) {
            return resolve(&self.lock(), &format!("{OWNED_KEY}{id}"));
        }
        resolve(&self.lock(), &id)
    }

    /// Waits for a start of this container still under way (see
    /// `StartGate`). Holds no lock while it waits.
    fn wait_for_start(&self, id: &str) {
        let gate = self.lock().containers.get(id).map(|c| c.start_gate.clone());
        if let Some(gate) = gate {
            gate.wait();
        }
    }

    fn open_copy_transport(&self, op: u8, id: &str, path: &str, flags: u32, layers: &[String], mounts: &[String]) -> Result<CopyTransport, Error> {
        #[cfg(test)]
        if let Some(fixture) = self.copy_fixture.get() {
            return fixture(self, op, id, path, flags).map(CopyTransport::Test);
        }
        let vm = self.vm()?;
        self.restore_layers(&vm, layers)?;
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut out = Vec::new();
        kiri_proto::encode_copy(&mut out, op, id, path, flags, layers, mounts);
        std::io::Write::write_all(&mut std::fs::File::from(stream.fd.try_clone()?), &out)?;
        Ok(CopyTransport::Vm(stream))
    }

    /// Opens a `docker cp` session with the guest for a container, running
    /// or not: the request frame is sent, the caller does the rest while the
    /// returned [`CopyStream`] keeps the VM awake.
    pub fn copy(&self, key: &str, op: u8, path: &str, flags: u32) -> Result<CopyStream<'_>, Error> {
        let use_mounts = matches!(op, kiri_proto::copy_op::IN | kiri_proto::copy_op::OUT | kiri_proto::copy_op::STAT);
        let (self_gate, shared_gates) = {
            let st = self.lock();
            let id = resolve(&st, key)?;
            let c = st.containers.get(&id).expect("resolved");
            let shared = if use_mounts { shared_volume_gates(&st, &id, &c.spec) } else { Vec::new() };
            (c.start_gate.clone(), shared)
        };
        self_gate.wait();
        for gate in shared_gates {
            gate.wait();
        }
        // Looked up after the wait: a `--rm` start that failed meanwhile has
        // removed the container, and a copy must not then write into a
        // folder made again for a container that no longer exists.
        let (id, layers, spec) = {
            let st = self.lock();
            let id = resolve(&st, key)?;
            let c = st.containers.get(&id).expect("resolved");
            (id, c.layers.clone(), c.spec.clone())
        };
        let (mounts, flags) = copy_mounts_and_flags(self, &spec, op, flags)?;
        let awake = self.hold_awake();
        let transport = self.open_copy_transport(op, &id, path, flags, &layers, &mounts)?;
        if op == kiri_proto::copy_op::IN {
            self.mark_volumes_dirty(spec.volumes.iter().chain(&spec.anon_volumes));
        }
        Ok(CopyStream { transport, _awake: awake })
    }

    /// Runs a build step to its end and returns its exit code, its output
    /// passed to `output` as it comes. A container on the normal runtime
    /// (the same start as `docker run`, Docker's default capabilities and
    /// seccomp filter, hostname `buildkitsandbox`), but not in the container
    /// list. Its writable layer stays until [`Engine::step_remove`], for
    /// [`Engine::step_layer`].
    pub fn step_run(&self, step: &StepSpec<'_>, cancelled: &dyn Fn() -> bool, output: &mut dyn FnMut(Stream, &[u8])) -> Result<(i32, bool), Error> {
        let vm = self.vm()?;
        self.ensure_layers(
            &vm,
            step.layers
                .iter()
                .chain(step.mount_layers)
                .map(|(d, m)| (d.as_str(), m.as_str(), None)),
            false,
        )?;
        // stdin is a pipe closed at once, as BuildKit gives a RUN (a fifo
        // that reads end of file), not /dev/null.
        let mut flags = run_flags::STEP | run_flags::STDIN;
        if step.privileged {
            // BuildKit's insecure mode: every capability, no seccomp filter,
            // the host's devices, /sys and the cgroups writable, as runc's
            // privileged spec, which is what `docker run --privileged` gets.
            flags |= run_flags::PRIVILEGED;
        }
        let mut lease = None;
        let (bridge, ip, prefix, gateway) = match step.network {
            StepNetwork::Host => {
                flags |= run_flags::NET_HOST;
                (String::new(), [0; 4], 0, [0; 4])
            }
            StepNetwork::None => {
                flags |= run_flags::NET_NONE;
                (String::new(), [0; 4], 0, [0; 4])
            }
            StepNetwork::Bridge => {
                let n = {
                    let mut nets = self.lock_networks();
                    nets.settle("bridge").map_err(Error::Conflict)?;
                    nets.find("bridge").cloned().ok_or_else(|| Error::NotFound("network bridge not found".into()))?
                };
                let avoid = self.wanted_addresses(&n.name);
                let ip = self.lock_networks().allocate_avoiding(&n.name, &avoid).ok_or_else(|| Error::Conflict(format!("no free address left on network {}", n.name)))?;
                lease = Some((n.name.clone(), ip));
                (n.bridge.clone(), ip, n.prefix, n.gateway)
            }
        };
        let opts: Vec<String> = lease.iter().map(|(n, _)| format!("{}={n}", kiri_proto::net_opts::NETWORK)).collect();
        let hosts = super::buildports::step_extra_hosts(crate::hostrelay::wsl_host_active());
        let net = kiri_proto::Net { bridge: &bridge, ip, prefix, gateway, extra_hosts: &hosts, dns_names: &[], opts: &opts };
        let env = super::buildports::step_env_with_proxy(step.env, super::proxy::container_env());
        let layers: Vec<String> = step.layers.iter().map(|(d, _)| d.clone()).collect();
        let (tx, rx) = mpsc::channel();
        self.lock().steps.insert(step.id.to_owned(), tx);
        // A step fills no volume, so its start is never held back
        // (`Engine::cancel_start` is for containers): nothing sets this.
        let no_cancel = std::sync::atomic::AtomicBool::new(false);
        let started = vm.run(step.id, &layers, step.argv, &env, step.cwd, step.user, step.hostname, flags, net, step.mounts, &kiri_proto::Limits::default(), 0, step.opts, &[], &no_cancel);
        let result = match started {
            Err(e) => {
                self.lock().steps.remove(step.id);
                Err(Error::Io(self.map_guest_rofs_io(e, false)))
            }
            Ok(_) => {
                // A cancelled build kills the step (its init, so the whole
                // pid namespace goes) and waits for its exit, as BuildKit
                // kills a step's process on cancel; a step that does not
                // exit within 10 s of the kill is left to the VM.
                let mut killed: Option<std::time::Instant> = None;
                loop {
                    if std::mem::take(&mut flags) != 0 {
                        let _ = vm.close_stdin(step.id);
                    }
                    match rx.recv_timeout(std::time::Duration::from_millis(100)) {
                        Ok(StepEvent::Output(stream, data)) => output(stream, &data),
                        Ok(StepEvent::Exited { code, oom }) => break Ok((code, oom)),
                        Err(mpsc::RecvTimeoutError::Timeout) => match killed {
                            None if cancelled() => {
                                let _ = vm.kill(step.id, libc::SIGKILL as u32);
                                killed = Some(std::time::Instant::now());
                            }
                            Some(t) if t.elapsed() > std::time::Duration::from_secs(10) => {
                                self.lock().steps.remove(step.id);
                                break Err(Error::Io(io::Error::other("the cancelled step did not exit")));
                            }
                            _ => {}
                        },
                        Err(mpsc::RecvTimeoutError::Disconnected) => break Err(Error::Io(io::Error::other("the VM stopped while the step ran"))),
                    }
                }
            }
        };
        if let Some((net, ip)) = lease {
            self.release_ip(&net, ip);
        }
        result
    }

    /// Opens the stream of a finished step's layer (`copy_op::STEP_LAYER`);
    /// `mount_targets` are where the step had mounts, one per line.
    pub fn step_layer(&self, id: &str, layers: &[String], mount_targets: &str) -> Result<kiri_vmm::VsockStream, Error> {
        let _awake = self.hold_awake();
        let vm = self.vm()?;
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut out = Vec::new();
        kiri_proto::encode_copy(&mut out, kiri_proto::copy_op::STEP_LAYER, id, mount_targets, 0, layers, &[]);
        std::io::Write::write_all(&mut std::fs::File::from(stream.fd.try_clone()?), &out)?;
        Ok(stream)
    }

    /// Keeps a finished step's writable folder in the guest as the unpacked
    /// layer `digest` (`copy_op::STEP_ADOPT`), so the next step on it needs
    /// no copy of the layer from the host. Its tar is in the store already.
    #[allow(dead_code)]
    pub fn step_adopt(&self, id: &str, digest: &str) -> Result<(), Error> {
        self.step_adopt_opts(id, digest, true)
    }

    pub fn step_adopt_opts(&self, id: &str, digest: &str, sync: bool) -> Result<(), Error> {
        let _awake = self.hold_awake();
        let vm = self.vm()?;
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let flags = if sync { 0 } else { kiri_proto::copy_flags::NO_SYNC };
        let mut out = Vec::new();
        kiri_proto::encode_copy::<&str>(&mut out, kiri_proto::copy_op::STEP_ADOPT, id, digest, flags, &[], &[]);
        let mut f = std::fs::File::from(stream.fd.try_clone()?);
        std::io::Write::write_all(&mut f, &out)?;
        let frame = super::api::guest_frame(&mut f)?;
        match kiri_proto::decode(&frame) {
            Ok(kiri_proto::Msg::CopyDone) => Ok(()),
            Ok(kiri_proto::Msg::Error(m)) => Err(Error::Io(self.map_guest_rofs_io(io::Error::other(m.to_owned()), true))),
            other => Err(Error::Io(io::Error::other(format!("unexpected answer from the guest: {other:?}")))),
        }
    }

    /// Adopts a finished step's `upper` folder directly into `layers/<digest>`
    /// (`copy_op::STEP_ADOPT_EPHEMERAL`), validating `.wh.` / overlay xattrs,
    /// cleaning runtime mount stubs, and returning encoded `folder_times`
    /// without reading file bodies or streaming a tar.
    pub fn step_adopt_ephemeral(&self, id: &str, digest: &str, layers: &[String], mount_targets: &str) -> Result<kiri_vmm::VsockStream, Error> {
        let _awake = self.hold_awake();
        let vm = self.vm()?;
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut out = Vec::new();
        kiri_proto::encode_copy(&mut out, kiri_proto::copy_op::STEP_ADOPT_EPHEMERAL, id, &format!("{digest}\n{mount_targets}"), 0, layers, &[]);
        std::io::Write::write_all(&mut std::fs::File::from(stream.fd.try_clone()?), &out)?;
        Ok(stream)
    }

    /// Opens a containerd client's FIFO or log file inside its own
    /// container (`container` running, `pid` its process there): the guest
    /// does the open, confined to that root, as that process's ids
    /// (crates/kiri-init/src/linux/peerio.rs). The stream then carries the
    /// file's bytes. `flags`: `kiri_proto::peer_open`.
    pub fn peer_open(&self, container: &str, pid: u32, path: &str, flags: u32) -> Result<kiri_vmm::VsockStream, Error> {
        let _link = self
            .lock()
            .containers
            .get(container)
            .filter(|c| c.status == Status::Running)
            .map(|c| c.link)
            .ok_or_else(|| Error::NotFound(format!("the client's container {} is not running", &container[..container.len().min(12)])))?;
        let vm = self.vm()?;
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut out = Vec::new();
        kiri_proto::encode_copy(&mut out, kiri_proto::copy_op::PEER_OPEN, container, path, flags, &[pid.to_string()], &[]);
        let mut f = std::fs::File::from(stream.fd.try_clone()?);
        std::io::Write::write_all(&mut f, &out)?;
        let frame = super::api::guest_frame(&mut f)?;
        match kiri_proto::decode(&frame) {
            Ok(kiri_proto::Msg::CopyDone) => Ok(stream),
            Ok(kiri_proto::Msg::Error(m)) => Err(Error::BadRequest(m.to_owned())),
            other => Err(Error::Io(io::Error::other(format!("unexpected reply: {other:?}")))),
        }
    }

    /// Commits staged build layers (`+digest`) with one `syncfs` barrier and/or
    /// deletes ephemeral builder layers (`-digest`). Returns `Ok(true)` only when
    /// `SYNC_LAYERS` ran on a live guest and committed with `CopyDone`.
    pub fn sync_build_layers(&self, ops: &[String]) -> Result<bool, Error> {
        if ops.is_empty() || !self.is_awake() {
            return Ok(false);
        }
        let _awake = self.hold_awake();
        let Some(vm) = self.awake() else {
            return Ok(false);
        };
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut out = Vec::new();
        kiri_proto::encode_copy(&mut out, kiri_proto::copy_op::SYNC_LAYERS, "-", "", 0, ops, &[]);
        let mut f = std::fs::File::from(stream.fd.try_clone()?);
        std::io::Write::write_all(&mut f, &out)?;
        let frame = super::api::guest_frame(&mut f)?;
        match kiri_proto::decode(&frame) {
            Ok(kiri_proto::Msg::CopyDone) => Ok(true),
            Ok(kiri_proto::Msg::Error(m)) => Err(Error::Io(self.map_guest_rofs_io(io::Error::other(m.to_owned()), true))),
            other => Err(Error::Io(io::Error::other(format!("unexpected answer from the guest: {other:?}")))),
        }
    }

    /// Ensures `layers` `(digest, expected_diff_id)` are unpacked in the guest
    /// layer store so Linux `mount_view` can stack them directly.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn ensure_build_layers<'a>(&self, layers: impl Iterator<Item = (&'a str, &'a str)>) -> Result<(), Error> {
        let _awake = self.hold_awake();
        let vm = self.vm()?;
        self.ensure_layers(&vm, layers.map(|(d, w)| (d, w, None)), true)?;
        Ok(())
    }

    /// Unpacks a build-created tar layer into the guest layer store via
    /// `COPY_PORT` (`LAYER_UNPACK` + `NO_SYNC`) without stalling `agent::serve_loop`
    /// or calling `syncfs`.
    pub fn unpack_build_tar(&self, digest: &str, blob_path: &std::path::Path) -> Result<(), Error> {
        let _awake = self.hold_awake();
        let vm = self.vm()?;
        if vm.has_layer(digest, digest).map_err(|e| self.map_guest_rofs_io(e, true))? {
            return Ok(());
        }
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut out = Vec::new();
        kiri_proto::encode_copy::<&str>(
            &mut out,
            kiri_proto::copy_op::LAYER_UNPACK,
            "-",
            &format!("{digest}\napplication/vnd.oci.image.layer.v1.tar"),
            kiri_proto::copy_flags::CHUNKED | kiri_proto::copy_flags::NO_SYNC,
            &[],
            &[],
        );
        let mut f = std::fs::File::from(stream.fd.try_clone()?);
        std::io::Write::write_all(&mut f, &out)?;
        let mut blob = std::fs::File::open(blob_path)?;
        super::api::send_chunks(&mut blob, &mut f)?;
        let frame = super::api::guest_frame(&mut f)?;
        match kiri_proto::decode(&frame) {
            Ok(kiri_proto::Msg::CopyDone) => {}
            Ok(kiri_proto::Msg::Error(m)) => return Err(Error::Io(self.map_guest_rofs_io(io::Error::other(m.to_owned()), true))),
            other => return Err(Error::Io(io::Error::other(format!("unexpected answer from the guest: {other:?}")))),
        }
        let mut line = Vec::with_capacity(80);
        loop {
            let mut b = [0u8; 1];
            std::io::Read::read_exact(&mut f, &mut b)?;
            if b[0] == b'\n' {
                break;
            }
            line.push(b[0]);
            if line.len() > 128 {
                return Err(Error::Io(io::Error::other("guest diff_id line too long")));
            }
        }
        let got = String::from_utf8_lossy(&line);
        let ok = got.trim() == digest;
        std::io::Write::write_all(&mut f, if ok { b"y" } else { b"n" })?;
        let frame2 = super::api::guest_frame(&mut f)?;
        match kiri_proto::decode(&frame2) {
            Ok(kiri_proto::Msg::CopyDone) if ok => Ok(()),
            Ok(kiri_proto::Msg::Error(m)) => Err(Error::Io(self.map_guest_rofs_io(io::Error::other(m.to_owned()), true))),
            _ => Err(Error::Io(io::Error::other(format!("layer {digest} unpacked as {got}")))),
        }
    }

    /// Makes the guest's unpacked layer `new` from its layer `base`
    /// (`copy_op::LAYER_DELTA`): every file of `base` not in `removed` is
    /// hard-linked, then `delta` (every folder entry and every new or
    /// changed entry of `new`'s tar, in tar order) is unpacked over it. Only
    /// the delta's bytes cross to the guest. The layer's full tar must be in
    /// the store as well, for push, save and a guest that lost the layer.
    // The large-context COPY (take_copy_layer_from) is its caller; until it
    // lands only the guest side is used, by its own test.
    #[allow(dead_code)]
    pub fn layer_delta(&self, base: &str, new: &str, removed: &[String], delta: &mut dyn io::Read) -> Result<(), Error> {
        self.layer_delta_opts(base, new, removed, delta, true)
    }

    pub fn layer_delta_opts(&self, base: &str, new: &str, removed: &[String], delta: &mut dyn io::Read, sync: bool) -> Result<(), Error> {
        let _awake = self.hold_awake();
        let vm = self.vm()?;
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut flags = kiri_proto::copy_flags::CHUNKED;
        if !sync {
            flags |= kiri_proto::copy_flags::NO_SYNC;
        }
        let mut out = Vec::new();
        kiri_proto::encode_copy(&mut out, kiri_proto::copy_op::LAYER_DELTA, "-", &format!("{base}\n{new}"), flags, removed, &[]);
        let mut f = std::fs::File::from(stream.fd.try_clone()?);
        std::io::Write::write_all(&mut f, &out)?;
        super::api::send_chunks(delta, &mut f)?;
        let frame = super::api::guest_frame(&mut f)?;
        match kiri_proto::decode(&frame) {
            Ok(kiri_proto::Msg::CopyDone) => Ok(()),
            Ok(kiri_proto::Msg::Error(m)) => Err(Error::Io(self.map_guest_rofs_io(io::Error::other(m.to_owned()), true))),
            other => Err(Error::Io(io::Error::other(format!("unexpected answer from the guest: {other:?}")))),
        }
    }

    /// What a pull gives each layer's blob to, so the guest unpacks the
    /// layer while it downloads (`copy_op::LAYER_UNPACK`); None when there
    /// is no VM up to take them (a `docker pull` does not wake it: the
    /// layers are sent at first use then, as before).
    ///
    /// Only for the native builder ([`kiri_image::Store::use_native_checks`]):
    /// with it switched off a pull does what it did before the builder,
    /// with no guest involved.
    pub fn layer_tee(&self) -> Option<GuestUnpack<'_>> {
        if !self.store.native_checks() || !self.is_awake() {
            return None;
        }
        let awake = self.hold_awake();
        let vm = self.awake()?;
        let stream_guard = StreamUnpackGuard::new(self);
        Some(GuestUnpack {
            engine: self,
            vm: Some(vm),
            diff_ids: self.store.diff_ids(),
            _awake: Some(awake),
            _stream_guard: Some(stream_guard),
            pins: Mutex::default(),
            unpacked: Arc::default(),
        })
    }

    /// Pull tee that streams unpacks into the guest when `stream_unpack` is true
    /// and the VM is already awake, while still checking already-unpacked
    /// shared layers (`has_unpacked`) even when the VM is asleep on macOS.
    pub fn pull_tee(&self, stream_unpack: bool) -> Option<GuestUnpack<'_>> {
        if !self.store.native_checks() {
            return None;
        }
        let (awake, vm) = if stream_unpack && self.is_awake() {
            let awake = self.hold_awake();
            match self.awake() {
                Some(vm) => (Some(awake), Some(vm)),
                None => (None, None),
            }
        } else {
            (None, None)
        };
        let stream_guard = vm.as_ref().map(|_| StreamUnpackGuard::new(self));
        Some(GuestUnpack {
            engine: self,
            vm,
            diff_ids: self.store.diff_ids(),
            _awake: awake,
            _stream_guard: stream_guard,
            pins: Mutex::default(),
            unpacked: Arc::default(),
        })
    }

    /// Sends the guest the layer (blob digest, expected diff_id) if it lacks
    /// it, then sets these xattrs on its unpacked copy (`copy_op::LAYER_XATTRS`,
    /// lines `path\tname\thex`): what a COPY's files carry beyond what the
    /// layer tar keeps, for the later steps that see the layer in place.
    pub fn layer_xattrs(&self, digest: &str, expected_diff_id: &str, lines: &[String]) -> Result<(), Error> {
        let _awake = self.hold_awake();
        let vm = self.vm()?;
        self.ensure_layers(&vm, std::iter::once((digest, expected_diff_id, None)), false)?;
        let stream = vm.connect(kiri_proto::COPY_PORT)?;
        let mut out = Vec::new();
        kiri_proto::encode_copy(&mut out, kiri_proto::copy_op::LAYER_XATTRS, "-", digest, 0, lines, &[]);
        let mut f = std::fs::File::from(stream.fd.try_clone()?);
        std::io::Write::write_all(&mut f, &out)?;
        let frame = super::api::guest_frame(&mut f)?;
        match kiri_proto::decode(&frame) {
            Ok(kiri_proto::Msg::CopyDone) => Ok(()),
            Ok(kiri_proto::Msg::Error(m)) => Err(Error::Io(self.map_guest_rofs_io(io::Error::other(m.to_owned()), true))),
            other => Err(Error::Io(io::Error::other(format!("unexpected answer from the guest: {other:?}")))),
        }
    }

    /// Deletes a step's files in the guest.
    pub fn step_remove(&self, id: &str) {
        if let Some(vm) = self.awake() {
            let _ = vm.remove(id);
        }
    }

    /// Running containers for the router's index page: where each answers,
    /// and its Compose project. Earliest `(created, id)` wins a
    /// domain two containers claim, as `route` resolves it.
    pub fn index(&self) -> Vec<super::domains::IndexEntry> {
        let suffix = if super::dns::installed() { "kiri.local" } else { "kiri.localhost" };
        let mut v = self.each(|c| {
            if c.status != Status::Running || (c.spec.network_mode != "host" && c.ip.is_none()) {
                return None;
            }
            let label = |k: &str| c.spec.labels.get(k).and_then(|v| v.as_str()).unwrap_or("").to_owned();
            let (project, service) = (label("com.docker.compose.project"), label("com.docker.compose.service"));
            let compose = valid_domain_name(&project) && valid_domain_name(&service);
            let chosen = c
                .spec
                .labels
                .get(DOMAIN_LABEL)
                .and_then(|v| v.as_str())
                .and_then(|raw| raw.split(',').map(own_name).find(|d| !d.is_empty()));
            let base = if compose && chosen.is_none() {
                format!("{}.{}", service.to_ascii_lowercase(), project.to_ascii_lowercase())
            } else {
                chosen.or_else(|| valid_domain_name(&c.name).then(|| c.name.to_ascii_lowercase()))?
            };
            Some((
                c.created,
                c.id.clone(),
                super::domains::IndexEntry {
                    domain: format!("{base}.{suffix}"),
                    name: c.name.clone(),
                    project: compose.then_some(project),
                    service: compose.then_some(service),
                },
            ))
        });
        v.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        let mut seen = std::collections::HashSet::new();
        let mut out: Vec<_> = v.into_iter().filter(|(_, _, e)| seen.insert(e.domain.clone())).map(|(_, _, e)| e).collect();
        out.sort_by(|a, b| a.domain.cmp(&b.domain));
        out
    }

    /// Containers attached to a network.
    pub fn network_members(&self, network: &str) -> Vec<Member> {
        let canonical = self.lock_networks().find(network).map(|n| n.name.clone()).unwrap_or_default();
        self.each(|c| {
            let theirs = self.lock_networks().find(&c.spec.network_mode).map(|n| n.name.clone()).unwrap_or_default();
            if !c.spec.left_all_networks && theirs == canonical {
                return Some((c.id.clone(), c.name.clone(), c.ip, c.ip6));
            }
            c.spec.extra_networks.iter().any(|x| x.name == canonical).then(|| {
                let ip = c.extra_ips.iter().find(|(n, _)| *n == canonical).map(|(_, ip)| *ip);
                let ip6 = c.extra_ip6s.iter().find(|(n, _)| *n == canonical).map(|(_, ip)| *ip);
                (c.id.clone(), c.name.clone(), ip, ip6)
            })
        })
    }

    fn sync_internal_subnets(&self) {
        let subnets = self.lock_networks().internal_subnets();
        if self.awake().is_some() {
            super::ports::set_internal_subnets(subnets);
        }
    }

    pub fn network_create(&self, name: &str, settings: super::network::Settings) -> Result<super::network::Network, String> {
        let n = self.lock_networks().create(name, settings)?;
        self.sync_internal_subnets();
        self.emit_network_lifecycle("create", &n);
        Ok(n)
    }

    /// `DELETE /networks/{id}`: the network goes, and with it its bridge in
    /// the guest (addresses, routes, DNS, the IPv6 NAT rule), if the VM is up.
    pub fn network_remove(&self, key: &str) -> Result<(), String> {
        let n = self.lock_networks().find(key).cloned();
        self.lock_networks().remove(key)?;
        self.sync_internal_subnets();
        if let Some(ref n) = n {
            self.emit_network_lifecycle("destroy", n);
        }
        if let Some(n) = n.filter(|n| !n.bridge.is_empty()) {
            if let Some(vm) = self.awake() {
                let _ = vm.remove_bridge(&n.bridge);
            }
        }
        Ok(())
    }

    /// Subscribes to a container's output; returns its full id, whether it
    /// runs on a terminal (raw stream, no multiplexing), its exit generation
    /// at attach time (so stdin from this attach stops if that run exits),
    /// and the output receiver.
    pub fn attach(&self, key: &str) -> Result<(String, bool, u64, Receiver<(Stream, Vec<u8>)>), Error> {
        let mut st = self.lock();
        let id = resolve(&st, key)?;
        let (tx, rx) = mpsc::channel();
        let c = st.containers.get_mut(&id).expect("resolved");
        if c.status != Status::Exited || !c.spec.auto_remove {
            c.attached.push(tx);
        }
        Ok((id, c.spec.tty, c.exits, rx))
    }

    /// Output so far, plus a live subscription if `follow` and still
    /// running; `None` with `--log-driver none`, which cannot be read.
    pub fn logs(&self, key: &str, follow: bool) -> Result<Option<Logs>, Error> {
        let st = self.lock();
        let id = resolve(&st, key)?;
        let c = st.containers.get(&id).expect("resolved");
        if !c.spec.log_config.readable() {
            return Ok(None);
        }
        let (tty, running) = (c.spec.tty, c.status != Status::Exited);
        // Under the engine's lock, so an exit can't end followers between
        // the status check and joining them.
        let log = c.log.clone();
        let mut log = lock_log(&log);
        drop(st);
        let (past, live) = log.snapshot(follow && running).map_err(|_| {
            Error::Conflict(format!("too many concurrent log followers for container {id} (limit {})", super::logfile::MAX_FOLLOWERS))
        })?;
        Ok(Some(Logs { tty, past, live }))
    }

    /// Where a container's log is, for inspect's `LogPath`.
    pub fn log_path(c: &Container) -> String {
        lock_log(&c.log).path()
    }

    pub fn input(&self, id: &str, data: &[u8]) -> io::Result<()> {
        self.input_for(id, data, None)
    }

    /// Sends stdin bytes to a container (or buffers them as early input while
    /// `!c.live`). When `attached_exits` is `Some(n)`, the write belongs to an
    /// `attach` taken at exit generation `n`: it buffers for a `Created` or
    /// `Exited` container that is about to start (`c.exits == n`, #1399), and
    /// returns `BrokenPipe` if that run has since exited (`c.exits != n`) so a
    /// finished run's stdin never leaks into a later start. Early buffering is
    /// bounded to 8 MiB with Condvar backpressure so large streams such as
    /// `stdin-200mb` block until `take_early` drains them instead of breaking
    /// the pipe or growing unboundedly.
    pub fn input_for(&self, id: &str, data: &[u8], attached_exits: Option<u64>) -> io::Result<()> {
        const MAX_EARLY_INPUT: usize = 8 * 1024 * 1024;
        let mut off = 0;
        while off < data.len() {
            let live_rest = {
                let mut st = self.lock();
                loop {
                    let Some(c) = st.containers.get_mut(id) else {
                        if off > 0 {
                            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "container removed"));
                        }
                        break None;
                    };
                    if let Some(exits) = attached_exits
                        && c.exits != exits
                    {
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "container has exited"));
                    }
                    if c.live {
                        break Some(&data[off..]);
                    }
                    if attached_exits.is_none() && c.status == Status::Exited {
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "container has exited"));
                    }
                    let avail = MAX_EARLY_INPUT.saturating_sub(c.early_input.len());
                    if avail > 0 {
                        let take = avail.min(data.len() - off);
                        c.early_input.extend_from_slice(&data[off..off + take]);
                        off += take;
                        break None;
                    }
                    st = self.changed.wait(st).unwrap_or_else(|e| e.into_inner());
                }
            };
            if let Some(rest) = live_rest {
                return self.proc_link(id)?.input(id, rest);
            }
            if off == 0 {
                // Not a container ID (for example an exec ID): send straight to its link.
                return self.proc_link(id)?.input(id, data);
            }
        }
        Ok(())
    }

    pub fn close_stdin(&self, id: &str) -> io::Result<()> {
        self.close_stdin_for(id, None)
    }

    pub fn close_stdin_for(&self, id: &str, attached_exits: Option<u64>) -> io::Result<()> {
        {
            let mut st = self.lock();
            if let Some(c) = st.containers.get_mut(id) {
                if let Some(exits) = attached_exits
                    && c.exits != exits
                {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "container has exited"));
                }
                if !c.live {
                    c.early_close = true;
                    return Ok(());
                }
            }
        }
        self.proc_link(id)?.close_stdin(id)
    }

    /// Resizes a container's (or exec's) terminal; remembered for a container
    /// that has not started yet.
    pub fn resize(&self, key: &str, rows: u16, cols: u16) -> Result<(), Error> {
        let mut st = self.lock();
        if let Some(e) = st.execs.get(key) {
            let link = st.containers.get(&e.container_id).map_or(LinkId::AGENT, |c| c.link);
            drop(st);
            return Ok(self.link_of(link)?.resize(key, rows, cols)?);
        }
        let id = resolve(&st, key)?;
        let c = st.containers.get_mut(&id).expect("resolved");
        c.size = Some((rows, cols));
        let (running, link) = (c.status == Status::Running, c.link);
        drop(st);
        if running {
            self.link_of(link)?.resize(&id, rows, cols)?;
        }
        Ok(())
    }

    /// Blocks until the condition holds. Returns the exit code.
    /// `condition`: `not-running` (default), `next-exit` or `removed`.
    pub fn wait(&self, key: &str, condition: &str) -> Result<i32, Error> {
        let mut st = self.lock();
        let id = resolve(&st, key)?;
        let exits_before = st.containers.get(&id).map_or(0, |c| c.exits);
        loop {
            match st.containers.get(&id) {
                None => {
                    // Its first exit is the real one: ids are never reused.
                    let code = st.removed.iter().find(|(r, _)| *r == id).map_or(0, |(_, c)| *c);
                    return Ok(code);
                }
                Some(c) => match condition {
                    "removed" => {}
                    "next-exit" if c.exits > exits_before => return Ok(c.exit_code),
                    "next-exit" => {}
                    _ if c.status != Status::Running => return Ok(c.exit_code),
                    _ => {}
                },
            }
            st = self.changed.wait(st).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// SIGTERM, then SIGKILL after `timeout` if it is still running.
    fn release_attached_ips(&self, net_name: &str, ip: Option<[u8; 4]>, ip6: Option<[u8; 16]>) {
        if let Some(ip) = ip {
            self.release_ip(net_name, ip);
        }
        if let Some(a) = ip6 {
            self.lock_networks().release6(net_name, a);
        }
    }

    fn container_link_or_test(&self, id: &str, what: &str) -> Result<Option<Arc<VmLink>>, Error> {
        #[cfg(test)]
        if self.guest_net_fixture.get().is_some() {
            return Ok(None);
        }
        let link = self.container_link(id)?;
        Ok(Some(link.require_vm(what)?.clone()))
    }

    fn awake_container_link_or_test(&self, id: &str) -> Option<Option<Arc<VmLink>>> {
        #[cfg(test)]
        if self.guest_net_fixture.get().is_some() {
            return Some(None);
        }
        self.awake_container_link(id).and_then(|l| l.as_vm().cloned()).map(Some)
    }

    fn is_vm_disconnected(&self, vm: Option<&Arc<VmLink>>) -> bool {
        #[cfg(test)]
        if self.guest_net_fixture.get().is_some() {
            return false;
        }
        vm.is_none_or(|v| v.is_disconnected())
    }

    /// Which of our Docker-visible containers holds `(port, proto, ip)` on the
    /// host, for a friendly "in use by container ..." bind error. Best effort:
    /// the holder can be gone by the time we look, so `None` keeps Docker's
    /// plain words. Internal containerd/CRI tasks (`spec.owner.is_some()`) are
    /// skipped so Docker errors never leak internal `ctrd:` identifiers.
    fn port_holder(&self, port: u16, proto: &str, ip: &str, exclude: &str) -> Option<String> {
        let name = {
            let st = self.lock();
            st.containers
                .values()
                .find(|c| {
                    c.id.as_str() != exclude
                        && c.spec.owner.is_none()
                        && c.forwards.as_ref().is_some_and(|fw| fw.holds_port(port, proto, ip))
                })
                .map(|c| c.name.clone())
        };
        name.map(|n| format!("container \"{n}\""))
    }

    fn start_container_ports(
        &self,
        vm: Option<&Arc<VmLink>>,
        id: &str,
        ports: &[super::ports::Binding],
        target_ip: [u8; 4],
        default_ip: Option<std::net::IpAddr>,
    ) -> io::Result<super::ports::Forwards> {
        #[cfg(test)]
        if let Some(fixture) = self.guest_net_fixture.get() {
            return (fixture.publish)(id, ports, target_ip, default_ip);
        }
        let vm = vm.ok_or_else(|| io::Error::other("the VM stopped"))?;
        super::ports::start_with_holder(vm.clone(), id, ports, target_ip, default_ip, &|port, proto, ip| self.port_holder(port, proto, ip, id))
    }

    fn detach_guest_net(&self, vm: Option<&Arc<VmLink>>, id: &str, n: u32, bridge: &str, ip: [u8; 4]) -> io::Result<()> {
        #[cfg(test)]
        if let Some(fixture) = self.guest_net_fixture.get() {
            return (fixture.detach)(id, n, bridge, ip);
        }
        let Some(vm) = vm else {
            return Ok(());
        };
        vm.net_detach(id, n, bridge, ip)
    }

    fn publish_started_ports(&self, vm: Option<&Arc<VmLink>>, id: &str, ports: &[super::ports::Binding]) -> Result<(), Error> {
        if ports.is_empty() {
            return Ok(());
        }
        let target = {
            let st = self.lock();
            let nets = self.lock_networks();
            st.containers
                .get(id)
                .and_then(|c| resolve_forwarding_target(c, &nets, cfg!(target_os = "linux")))
        };
        let Some(target) = target else {
            return Ok(());
        };
        let host_binding = bridge_host_binding(target.net.as_ref(), ports).map_err(|e| {
            crate::diag::warn!("ports not published; container stopped", id = &id[..12], error = &e);
            Error::BadRequest(e)
        })?;
        match self.start_container_ports(vm, id, ports, target.ip, host_binding) {
            Ok(fw) => {
                let mut st = self.lock();
                if let Some(c) = st.containers.get_mut(id).filter(|c| c.status == Status::Running && !self.is_vm_disconnected(vm)) {
                    c.forwards = Some(fw);
                } else {
                    drop(st);
                    drop(fw);
                }
                Ok(())
            }
            Err(e) => {
                crate::diag::warn!("ports not published; container stopped", id = &id[..12], error = e);
                Err(Error::Conflict(e.to_string()))
            }
        }
    }

    /// Allocates addresses and plugs a running container into `extra` as
    /// `eth{n}`. Caller must hold `names_sync` for `id`. Does not mutate
    /// container state; returns `(net, ip, ip6)` so the caller can commit them
    /// or roll back if the container exited or ports could not be bound.
    fn attach_network(&self, vm: Option<&Arc<VmLink>>, id: &str, n: u32, extra: &ExtraNetwork, is_first: bool) -> Result<AttachedNet, Error> {
        let net = {
            let mut nets = self.lock_networks();
            nets.settle(&extra.name).map_err(Error::Conflict)?;
            nets.find(&extra.name).cloned().ok_or_else(|| Error::NotFound(format!("network {} not found", extra.name)))?
        };
        self.sync_internal_subnets();
        if net.driver != "bridge" {
            return Err(Error::BadRequest(format!("only bridge networks can be connected, not {}", net.driver)));
        }
        let ip = match super::network::parse_ip(&extra.ipv4_address) {
            Some(want) => self.lock_networks().reserve(&net.name, want).map(|()| want).map_err(Error::Conflict)?,
            None => {
                let avoid = self.wanted_addresses(&net.name);
                self.lock_networks().allocate_avoiding(&net.name, &avoid).ok_or_else(|| Error::Conflict(format!("no free address left on network {}", net.name)))?
            }
        };
        let (off6, names) = {
            let st = self.lock();
            let Some(c) = st.containers.get(id).filter(|c| c.status == Status::Running) else {
                drop(st);
                self.release_ip(&net.name, ip);
                return Err(Error::Conflict(format!("Container {} is not running", &id[..12])));
            };
            let off6 = c.spec.ipv6_disabled(&format!("eth{n}"));
            let names = if net.builtin() {
                Vec::new()
            } else {
                let host = if is_first && !c.spec.hostname.is_empty() { c.spec.hostname.clone() } else { c.short_id().to_owned() };
                let mut v = vec![c.name.clone(), host];
                v.extend(extra.aliases.iter().cloned());
                v
            };
            (off6, names)
        };
        let ip6 = match if off6 { Ok(None) } else { self.allocate_ip6(&net, &extra.ipv6_address) } {
            Ok(a) => a,
            Err(e) => {
                self.release_ip(&net.name, ip);
                return Err(e);
            }
        };
        let mut opts: Vec<String> = if extra.mac_address.is_empty() { Vec::new() } else { vec![format!("{}={}", kiri_proto::net_opts::MAC, extra.mac_address)] };
        if let (Some(a), Some(v)) = (ip6, &net.v6) {
            opts.push(format!("{}={}/{}", kiri_proto::net_opts::IP6, super::network::ip6_str(a), v.prefix));
            opts.push(format!("{}={}", kiri_proto::net_opts::GW6, super::network::ip6_str(v.gateway)));
        }
        if net.internal {
            opts.push(format!("{}=1", kiri_proto::net_opts::INTERNAL));
        }
        if net.no_ipv4 {
            opts.push(format!("{}=1", kiri_proto::net_opts::NO_IPV4));
        }
        if net.no_gateway4() {
            opts.push(format!("{}=1", kiri_proto::net_opts::NO_GATEWAY4));
        }
        if net.icc_disabled() {
            opts.push(format!("{}=1", kiri_proto::net_opts::NO_ICC));
        }
        opts.push(format!("{}={}", kiri_proto::net_opts::NETWORK, net.name));
        let attached = {
            #[cfg(test)]
            if let Some(fixture) = self.guest_net_fixture.get() {
                (fixture.attach)(id, n, &net.bridge, ip)
            } else {
                vm.ok_or_else(|| io::Error::other("the VM stopped"))
                    .and_then(|v| v.net_attach(id, n, &net.bridge, ip, net.prefix, net.gateway, &names, &opts))
            }
            #[cfg(not(test))]
            vm.ok_or_else(|| io::Error::other("the VM stopped"))
                .and_then(|v| v.net_attach(id, n, &net.bridge, ip, net.prefix, net.gateway, &names, &opts))
        };
        if let Err(e) = attached {
            self.release_attached_ips(&net.name, Some(ip), ip6);
            return Err(Error::Io(e));
        }
        Ok((net, ip, ip6))
    }

    /// `docker network connect`.
    pub fn connect(&self, network: &str, key: &str, aliases: Vec<String>, ipv4_address: String, ipv6_address: String, mac_address: String) -> Result<(), Error> {
        // After the start, as when the guest answered nothing else during
        // it, so this and the start's own networks are numbered in turn.
        let id = self.resolve_after_start(key)?;
        // Serializes name reads/updates and runtime attachment with disconnect
        // and rename so neither overwrites the other's DNS names or state.
        let sync = self.names_sync(&id);
        let _order = sync.as_ref().map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
        let net = self.lock_networks().find(network).cloned().ok_or_else(|| Error::NotFound(format!("network {network} not found")))?;
        if !matches!(net.driver.as_str(), "bridge" | "null") {
            return Err(Error::BadRequest(format!("only bridge networks can be connected, not {}", net.driver)));
        }
        if net.driver == "null" && (!ipv4_address.is_empty() || !ipv6_address.is_empty() || !mac_address.is_empty()) {
            return Err(Error::BadRequest("user specified IP or MAC address is not supported on none network".into()));
        }
        if let Some(ip) = super::network::parse_ip(&ipv4_address) {
            net.check_static(ip).map_err(Error::BadRequest)?;
        }
        if let Some(ip) = super::network::parse_ip6(&ipv6_address) {
            net.check_static6(ip).map_err(Error::BadRequest)?;
        }
        let extra = ExtraNetwork { name: net.name.clone(), aliases, ipv4_address, ipv6_address, mac_address };
        let (n, was_left_all, ports) = {
            let mut st = self.lock();
            let c = st.containers.get_mut(&id).ok_or_else(|| gone(&id))?;
            if (!c.spec.left_all_networks && c.spec.first_network_is(&net.name)) || c.spec.extra_networks.iter().any(|x| x.name == net.name) {
                // Docker refuses this only for a running container. For any
                // other it is a success that changes nothing, which
                // Testcontainers relies on.
                if c.status != Status::Running {
                    return Ok(());
                }
                return Err(Error::Conflict(format!("endpoint with name {} already exists in network {}", c.name, net.name)));
            }
            let was_left_all = c.spec.left_all_networks;
            if !was_left_all && matches!(c.spec.network_mode.as_str(), "host" | "none") {
                return Err(Error::BadRequest(format!("container cannot be connected to {} while on {}", net.name, c.spec.network_mode)));
            }
            if !was_left_all && c.spec.network_mode.starts_with("container:") {
                return Err(Error::BadRequest("container sharing network namespace with another container or host cannot be connected to any other network".into()));
            }
            if net.driver == "null" {
                if !was_left_all {
                    return Err(Error::BadRequest("container cannot be connected to multiple networks with one of the networks in private (none) mode".into()));
                }
                c.spec.join_first_network(ExtraNetwork { name: net.name.clone(), ..Default::default() });
                drop(st);
                self.save();
                self.emit_network("connect", &net, &id);
                return Ok(());
            }
            if c.status != Status::Running {
                if was_left_all {
                    c.spec.join_first_network(extra);
                } else {
                    c.spec.extra_networks.push(extra);
                }
                drop(st);
                self.save();
                self.emit_network("connect", &net, &id);
                return Ok(());
            }
            let min = if was_left_all { 0 } else { 1 };
            let Some(n) = free_eth(c, min) else {
                return Err(Error::Conflict(format!("container {} has no free interface number left to attach network {}", c.name, net.name)));
            };
            // Publish onto the newly connected non-internal network if the
            // container previously had no open endpoint (either it left all
            // networks or all prior networks were `--internal`).
            let needs_publish = !net.internal
                && !c.spec.ports.is_empty()
                && c.forwards.is_none()
                && (was_left_all || {
                    let nets = self.lock_networks();
                    resolve_forwarding_target(c, &nets, cfg!(target_os = "linux")).is_none()
                });
            let ports = if needs_publish { c.spec.ports.clone() } else { Vec::new() };
            (n, was_left_all, ports)
        };
        let vm = self.container_link_or_test(&id, "network connect")?;
        let (attached_net, ip, ip6) = self.attach_network(vm.as_ref(), &id, n, &extra, was_left_all)?;
        let fw = if !ports.is_empty() && !attached_net.internal {
            let started = bridge_host_binding(Some(&attached_net), &ports)
                .map_err(Error::BadRequest)
                .and_then(|d| self.start_container_ports(vm.as_ref(), &id, &ports, ip, d).map_err(|e| Error::Conflict(e.to_string())));
            match started {
                Ok(fw) => Some(fw),
                Err(e) => {
                    let _ = self.detach_guest_net(vm.as_ref(), &id, n, &attached_net.bridge, ip);
                    self.release_attached_ips(&attached_net.name, Some(ip), ip6);
                    return Err(e);
                }
            }
        } else {
            None
        };
        {
            let mut st = self.lock();
            if let Some(c) = st.containers.get_mut(&id).filter(|c| c.status == Status::Running && !self.is_vm_disconnected(vm.as_ref())) {
                if was_left_all {
                    c.spec.join_first_network(extra);
                    c.ip = Some(ip);
                    c.ip6 = ip6;
                    c.first_if = Some(n);
                    c.forwards = fw;
                } else {
                    c.spec.extra_networks.push(extra);
                    c.extra_ips.push((attached_net.name.clone(), ip));
                    c.extra_ifs.push((attached_net.name.clone(), n));
                    if let Some(a) = ip6 {
                        c.extra_ip6s.push((attached_net.name.clone(), a));
                    }
                    if fw.is_some() {
                        c.forwards = fw;
                    }
                }
            } else {
                drop(st);
                drop(fw);
                if !self.is_vm_disconnected(vm.as_ref()) {
                    let _ = self.detach_guest_net(vm.as_ref(), &id, n, &attached_net.bridge, ip);
                }
                self.release_attached_ips(&attached_net.name, Some(ip), ip6);
                return Err(Error::Conflict(format!("Container {} is not running", &id[..12])));
            }
        }
        self.save();
        self.emit_network("connect", &attached_net, &id);
        Ok(())
    }

    /// `docker network disconnect`.
    pub fn disconnect(&self, network: &str, key: &str) -> Result<(), Error> {
        // As for connect.
        let id = self.resolve_after_start(key)?;
        // A rename sees the network gone, or is done before it goes: never
        // names put back on an address the container has left.
        let sync = self.names_sync(&id);
        let _order = sync.as_ref().map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
        let net = self.lock_networks().find(network).cloned().ok_or_else(|| Error::NotFound(format!("network {network} not found")))?;
        struct Detached {
            n: Option<u32>,
            ip: Option<[u8; 4]>,
            ip6: Option<[u8; 16]>,
            old_fw: Option<super::ports::Forwards>,
            rebind_ports: Vec<super::ports::Binding>,
            rebind_default: Result<Option<std::net::IpAddr>, String>,
            new_target: Option<[u8; 4]>,
            running: bool,
        }
        let work = {
            let mut st = self.lock();
            let c = st.containers.get_mut(&id).ok_or_else(|| gone(&id))?;
            if c.spec.left_all_networks {
                return Err(Error::NotFound(format!("container {} is not connected to network {}", &id[..12], net.name)));
            }
            if c.spec.first_network_is(&net.name) && net.name == "host" {
                return Err(Error::BadRequest("container cannot be disconnected from host network".into()));
            }
            let was_first = c.spec.first_network_is(&net.name);
            let (n, ip, ip6) = if was_first {
                let ip = c.ip.take();
                let ip6 = c.ip6.take();
                let n = c.first_if.take();
                let nets = self.lock_networks();
                c.spec.leave_first_network(|name| nets.find(name).is_some_and(|n| n.internal));
                drop(nets);
                if !c.spec.left_all_networks {
                    let promoted = c.spec.network_mode.clone();
                    if let Some(i) = c.extra_ips.iter().position(|(x, _)| *x == promoted) {
                        c.ip = Some(c.extra_ips.remove(i).1);
                    }
                    if let Some(i) = c.extra_ip6s.iter().position(|(x, _)| *x == promoted) {
                        c.ip6 = Some(c.extra_ip6s.remove(i).1);
                    }
                    if let Some(i) = c.extra_ifs.iter().position(|(x, _)| *x == promoted) {
                        c.first_if = Some(c.extra_ifs.remove(i).1);
                    }
                }
                (n, ip, ip6)
            } else {
                let Some(pos) = c.spec.extra_networks.iter().position(|x| x.name == net.name) else {
                    return Err(Error::NotFound(format!("container {} is not connected to network {}", &id[..12], net.name)));
                };
                c.spec.extra_networks.remove(pos);
                let ip = c.extra_ips.iter().position(|(x, _)| *x == net.name).map(|i| c.extra_ips.remove(i).1);
                let ip6 = c.extra_ip6s.iter().position(|(x, _)| *x == net.name).map(|i| c.extra_ip6s.remove(i).1);
                let n = c.extra_ifs.iter().position(|(x, _)| *x == net.name).map(|i| c.extra_ifs.remove(i).1);
                (n, ip, ip6)
            };
            let detached_fw = c.forwards.as_ref().is_some_and(|fw| {
                ip.is_some_and(|a| fw.target_ip == a) || (was_first && fw.target_ip == [0; 4])
            });
            let old_fw = if detached_fw { c.forwards.take() } else { None };
            let running = c.status == Status::Running;
            let next_target = if old_fw.is_some() && running && !c.spec.ports.is_empty() {
                let nets = self.lock_networks();
                resolve_forwarding_target(c, &nets, cfg!(target_os = "linux"))
            } else {
                None
            };
            let (new_target, rebind_ports, rebind_default) = match (&old_fw, next_target) {
                (Some(fw), Some(target)) => {
                    let rebind_ports = rebind_bindings(&c.spec.ports, &fw.bound);
                    let rebind_default = bridge_host_binding(target.net.as_ref(), &rebind_ports);
                    (Some(target.ip), rebind_ports, rebind_default)
                }
                _ => (None, Vec::new(), Ok(None)),
            };
            Detached { n, ip, ip6, old_fw, rebind_ports, rebind_default, new_target, running }
        };
        // Closing listeners joins their threads: never under self.lock().
        drop(work.old_fw);
        let unplugged = match (self.awake_container_link_or_test(&id), work.n, work.ip) {
            (Some(vm), Some(n), Some(ip)) => self.detach_guest_net(vm.as_ref(), &id, n, &net.bridge, ip),
            _ => Ok(()),
        };
        self.release_attached_ips(&net.name, work.ip, work.ip6);
        if unplugged.is_ok()
            && work.running
            && !work.rebind_ports.is_empty()
            && let (Some(vm), Some(target)) = (self.awake_container_link_or_test(&id), work.new_target)
        {
            match work.rebind_default.map_err(io::Error::other).and_then(|d| self.start_container_ports(vm.as_ref(), &id, &work.rebind_ports, target, d)) {
                Ok(mut fw) => {
                    let mut st = self.lock();
                    if let Some(c) = st.containers.get_mut(&id).filter(|c| c.status == Status::Running && c.has_attached_ip(target) && !self.is_vm_disconnected(vm.as_ref())) {
                        restore_binding_host_ports(&c.spec.ports, &work.rebind_ports, &mut fw.bound);
                        c.forwards = Some(fw);
                    } else {
                        drop(st);
                        drop(fw);
                    }
                }
                Err(e) => crate::diag::warn!("published ports could not be moved after network disconnect", id = &id[..12], error = e),
            }
        }
        self.save();
        self.emit_network("disconnect", &net, &id);
        unplugged?;
        Ok(())
    }

    /// `docker pause` / `docker unpause`.
    pub fn pause(&self, key: &str, paused: bool) -> Result<(), Error> {
        // A container still filling a new volume is not frozen: its start
        // waits for the fill, which a frozen child never finishes, and a
        // `docker commit` (which pauses first) would wait for that start
        // forever, and stop, kill and rm behind it. So pause and unpause
        // wait for the start, as exec and copy do.
        let id = self.resolve_after_start(key)?;
        let link = {
            let st = self.lock();
            let c = st.containers.get(&id).ok_or_else(|| gone(&id))?;
            if c.status != Status::Running {
                return Err(Error::Conflict(format!("Container {} is not running", &id[..12])));
            }
            if c.paused == paused {
                return Err(Error::Conflict(format!("Container {} is {}paused", &id[..12], if paused { "already " } else { "not " })));
            }
            c.link
        };
        self.link_of(link)?.freeze(&id, paused)?;
        if let Some(c) = self.lock().containers.get_mut(&id) {
            c.paused = paused;
        }
        // Docker probes only running, unpaused containers.
        if paused {
            if let Some(h) = self.lock().health.get_mut(&id) {
                close_monitor(h);
            }
        } else {
            self.health_resume(&id);
        }
        self.changed.notify_all();
        self.emit_container(if paused { "pause" } else { "unpause" }, &id, &[]);
        Ok(())
    }

    /// `docker update`: new limits now, and at every later start.
    pub fn update(&self, key: &str, limits: Limits, restart: Option<RestartPolicy>) -> Result<(), Error> {
        // New limits reach the container once its start is done, as when
        // the guest answered nothing else during a start: a memory limit
        // cut while a new volume fills could end the fill half way.
        let id = self.resolve_after_start(key)?;
        let (running, link) = {
            let st = self.lock();
            let c = st.containers.get(&id).ok_or_else(|| gone(&id))?;
            if c.spec.auto_remove && restart.as_ref().is_some_and(|r| r.name != "no") {
                return Err(Error::Conflict(format!(
                    "Cannot update container {id}: Restart policy cannot be updated because AutoRemove is enabled for the container"
                )));
            }
            (c.status == Status::Running, c.link)
        };
        if running {
            if let Err(e) = self.link_of(link)?.update(&id, limits.wire()) {
                if self.is_running(&id) || !e.to_string().contains("is not running") {
                    return Err(e.into());
                }
            }
        }
        {
            let mut st = self.lock();
            let c = st.containers.get_mut(&id).ok_or_else(|| gone(&id))?;
            c.spec.limits = limits;
            if let Some(r) = restart {
                c.spec.restart = r;
            }
        }
        self.save();
        self.emit_container("update", &id, &[]);
        Ok(())
    }

    /// One `docker stats` sample of a running container.
    pub fn stats(&self, key: &str) -> Result<(String, String, kiri_proto::ContainerStats), Error> {
        let id = self.resolve(key)?;
        let name = self.lock().containers.get(&id).map(|c| c.name.clone()).unwrap_or_default();
        if !self.is_running(&id) {
            return Err(Error::Conflict(format!("Container {} is not running", &id[..12])));
        }
        Ok((id.clone(), name, self.container_link(&id)?.container_stats(&id)?))
    }

    /// `docker top`.
    pub fn top(&self, key: &str) -> Result<Vec<String>, Error> {
        let id = self.resolve(key)?;
        if !self.is_running(&id) {
            return Err(Error::Conflict(format!("Container {} is not running", &id[..12])));
        }
        Ok(self.container_link(&id)?.top(&id)?)
    }

    /// Kiri's own: the TCP ports a running container listens on, split into
    /// those a published port would reach and those it would not.
    pub fn listening(&self, key: &str) -> Result<(Vec<u16>, Vec<u16>), Error> {
        let id = self.resolve(key)?;
        if !self.is_running(&id) {
            return Err(Error::Conflict(format!("Container {} is not running", &id[..12])));
        }
        let mode = self.lock().containers.get(&id).map(|c| c.spec.network_mode.clone()).unwrap_or_default();
        let lines = self.container_link(&id)?.require_vm("listening")?.listening(&id)?;
        let (reach, local) = super::ports::listening(&lines, mode == "host");
        // With no network of its own to forward into (none, another container's,
        // or host networking on Linux where the container is already in the
        // host's network namespace), nothing can be published.
        if mode == "none" || mode.starts_with("container:") || (cfg!(target_os = "linux") && mode == "host") {
            return Ok((Vec::new(), [reach, local].concat()));
        }
        Ok((reach, local))
    }

    /// `docker rename`.
    /// Kiri's own: new published ports for a container. A running one keeps
    /// running: its ports are relays on the Mac, so only they are replaced.
    /// If the new ones cannot be bound, try to restore the old listeners.
    pub fn set_ports(&self, key: &str, ports: Vec<super::ports::Binding>) -> Result<(), Error> {
        let id = self.resolve_after_start(key)?;
        let sync = self.names_sync(&id).ok_or_else(|| gone(&id))?;
        let _order = sync.lock().unwrap_or_else(|e| e.into_inner());
        let (old_ports, mut old_fw, forwarding) = {
            let mut st = self.lock();
            let c = st.containers.get_mut(&id).ok_or_else(|| gone(&id))?;
            if c.spec.network_mode == "none" && !ports.is_empty() {
                return Err(Error::BadRequest("a container with --network none cannot publish ports".into()));
            }
            if c.spec.network_mode.starts_with("container:") && !ports.is_empty() {
                return Err(Error::BadRequest("conflicting options: port publishing and the container type network mode".into()));
            }
            let forwarding = if c.status == Status::Running && !ports.is_empty() {
                let nets = self.lock_networks();
                if let Some(target) = resolve_forwarding_target(c, &nets, cfg!(target_os = "linux")) {
                    let new_default = bridge_host_binding(target.net.as_ref(), &ports).map_err(Error::BadRequest)?;
                    let old_default = bridge_host_binding(target.net.as_ref(), &c.spec.ports);
                    Some((target.ip, new_default, old_default))
                } else {
                    None
                }
            } else {
                None
            };
            let old = std::mem::replace(&mut c.spec.ports, ports.clone());
            (old, c.forwards.take(), forwarding)
        };
        let old_bound = old_fw.as_mut().map(|fw| std::mem::take(&mut fw.bound)).unwrap_or_default();
        // Closing listeners joins their threads: never under the lock.
        drop(old_fw);
        if let Some((target, new_default, old_default)) = forwarding {
            let vm = self.container_link_or_test(&id, "set_ports")?;
            match self.start_container_ports(vm.as_ref(), &id, &ports, target, new_default) {
                Ok(fw) => {
                    let mut st = self.lock();
                    let stale = if let Some(c) = st.containers.get_mut(&id).filter(|c| c.status == Status::Running && !self.is_vm_disconnected(vm.as_ref())) {
                        c.forwards.replace(fw)
                    } else {
                        Some(fw)
                    };
                    drop(st);
                    drop(stale);
                }
                Err(e) => {
                    crate::diag::warn!("new ports not published", id = &id[..12], error = e);
                    let back = match old_default {
                        Ok(default) if !old_ports.is_empty() => {
                            let rebind_ports = rebind_bindings(&old_ports, &old_bound);
                            match self.start_container_ports(vm.as_ref(), &id, &rebind_ports, target, default) {
                                Ok(mut fw) => {
                                    restore_binding_host_ports(&old_ports, &rebind_ports, &mut fw.bound);
                                    Some(fw)
                                }
                                Err(e) => {
                                    crate::diag::warn!("could not rebind old published ports", id = &id[..12], error = e);
                                    None
                                }
                            }
                        }
                        Ok(_) => None,
                        Err(e) => {
                            crate::diag::warn!("could not restore old published ports with invalid bridge host default", id = &id[..12], error = e);
                            None
                        }
                    };
                    let mut st = self.lock();
                    let stale = if let Some(c) = st.containers.get_mut(&id) {
                        c.spec.ports = old_ports;
                        if c.status == Status::Running && !self.is_vm_disconnected(vm.as_ref()) {
                            std::mem::replace(&mut c.forwards, back)
                        } else {
                            back
                        }
                    } else {
                        back
                    };
                    drop(st);
                    drop(stale);
                    return Err(Error::Conflict(e.to_string()));
                }
            }
        }
        self.save();
        self.emit_container("update", &id, &[]);
        Ok(())
    }

    /// Kiri's own: a container's environment. Takes effect at its next start;
    /// says whether it is running now, so the caller can restart it.
    pub fn set_env(&self, key: &str, env: Vec<String>) -> Result<bool, Error> {
        let id = self.resolve(key)?;
        let running = {
            let mut st = self.lock();
            let c = st.containers.get_mut(&id).ok_or_else(|| gone(&id))?;
            c.spec.env = env;
            c.status == Status::Running
        };
        self.save();
        self.emit_container("update", &id, &[]);
        Ok(running)
    }

    pub fn rename(&self, key: &str, new: &str) -> Result<(), Error> {
        let new = new.trim_start_matches('/');
        if !valid_container_name(new) {
            return Err(Error::BadRequest(format!("Invalid container name ({new}), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed")));
        }
        // After a start under way: its names are registered in the guest
        // only once it is done, so a rename in between would be undone by it.
        let key = self.resolve_after_start(key)?;
        // A start reads the name and sets the pid under the container's
        // lifecycle lock, as a stop+start does: held from the name change to
        // the guest being told, so a start that comes meanwhile registers the
        // new name, and one under way is done (its pid set) when the names
        // are read below. Taken before `names_sync`, in the order a start's
        // `attach_extra` takes them.
        let lifecycle = self.lifecycle(&key)?;
        let _life = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        // One change of this container's guest names at a time (a network
        // joined or left, another rename), each told to the guest in the
        // order it was made.
        let sync = self.names_sync(&key).ok_or_else(|| gone(&key))?;
        let _order = sync.lock().unwrap_or_else(|e| e.into_inner());
        let id = {
            let mut st = self.lock();
            let id = resolve(&st, &key)?;
            if let Some(c) = st.containers.values().find(|c| c.name == new && c.id != id) {
                return Err(name_in_use(new, &c.id));
            }
            let c = st.containers.get_mut(&id).expect("resolved");
            if c.name == new {
                return Err(Error::Conflict(format!("Renaming a container with the same name as its current name")));
            }
            c.name = new.to_owned();
            id
        };
        self.save();
        // The guest's DNS names are registered when a container starts. A
        // rename has to replace them too, or the new name never resolves and
        // the old one keeps answering to the same address.
        let updates = self.dns_names_after_rename(&id);
        // No update for a stopped container, and never a VM woken for one.
        if !updates.is_empty()
            && let Some(vm) = self.awake_container_link(&id).and_then(|l| l.as_vm().cloned())
        {
            for (bridge, ip, ip6, v4, names) in updates {
                if let Err(e) = vm.dns_rename(&id, &bridge, ip, ip6, v4, &names) {
                    crate::diag::warn!("the guest's DNS names were not renamed", id = &id[..12], network = bridge, error = e);
                }
            }
        }
        self.emit_container("rename", &id, &[]);
        Ok(())
    }

    /// The DNS names a running container should answer to after a rename,
    /// one set per attached user network: (bridge, IPv4, IPv6, names). The
    /// same names it was given there: at start on its first network (name,
    /// aliases, hostname), on `attach_extra` for the others (name, short ID,
    /// aliases). The default bridge has no embedded DNS and is left out.
    fn dns_names_after_rename(&self, id: &str) -> Vec<RenamedDns> {
        let st = self.lock();
        let Some(c) = st.containers.get(id) else { return Vec::new() };
        if c.pid == 0 {
            return Vec::new();
        }
        let networks = self.lock_networks();
        let mut out = Vec::new();
        if let Some(ip) = c.ip
            && let Some(n) = networks.find(&c.spec.network_mode)
            && !n.builtin()
        {
            let hostname = if c.spec.hostname.is_empty() { c.short_id() } else { c.spec.hostname.as_str() };
            let mut names = vec![c.name.clone(), hostname.to_owned()];
            names.extend(c.spec.aliases.iter().cloned());
            out.push((n.bridge.clone(), ip, c.ip6, !n.no_ipv4, rename_names(names)));
        }
        for (network, ip) in &c.extra_ips {
            let Some(n) = networks.find(network).filter(|n| !n.builtin()) else { continue };
            let ip6 = c.extra_ip6s.iter().find(|(name, _)| name == network).map(|(_, ip)| *ip);
            let mut names = vec![c.name.clone(), c.short_id().to_owned()];
            names.extend(c.spec.extra_networks.iter().find(|x| &x.name == network).into_iter().flat_map(|x| x.aliases.iter().cloned()));
            out.push((n.bridge.clone(), *ip, ip6, !n.no_ipv4, rename_names(names)));
        }
        out
    }

    /// Pauses an idle BuildKit container, and resumes it at once if an exec
    /// started in it meanwhile: exec_start marks its exec running before it
    /// looks for the pause, so one of the two sees the other.
    pub fn pause_idle_builder(&self, id: &str) -> Result<(), Error> {
        self.pause(id, true)?;
        if self.running_execs(id) > 0 {
            self.pause(id, false)?;
            return Err(Error::Conflict("an exec started in it".into()));
        }
        Ok(())
    }

    /// Whether a container is frozen.
    pub fn is_paused(&self, id: &str) -> bool {
        self.lock().containers.get(id).is_some_and(|c| c.paused)
    }

    /// `docker stop`. False when there was nothing to stop: the container
    /// was not running and its restart policy was not about to start it.
    pub fn stop(&self, key: &str, timeout: Duration) -> Result<bool, Error> {
        self.stop_as(key, timeout, true)
    }

    /// `docker stop` (`by_user`), or the engine's own stop of a container
    /// (Stop, the VM's sleep on request), which is not recorded as the
    /// user's: `unless-stopped` brings it back on Start.
    fn stop_as(&self, key: &str, timeout: Duration, by_user: bool) -> Result<bool, Error> {
        let ended_start = if by_user {
            self.await_start(key, START_GRACE, Cancel::Stopped)
        } else {
            // Kiri stopping, or its VM going to sleep: not held up by a
            // start, as before.
            self.cancel_start(key, Cancel::Stopped)
        };
        let lifecycle = self.lifecycle(key)?;
        let mut stopping = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        let id = self.resolve(key)?;
        *stopping = stopping.wrapping_add(1);
        self.thaw_for_signal(&id);
        let cancelled = by_user && self.mark_stopped(&id);
        if !self.is_running(&id) {
            // A start this stop ended is something it stopped: 204, not
            // "already stopped" (304).
            return Ok(cancelled || ended_start);
        }
        self.note_stopping_op(&[id.as_str()]);
        self.emit_container("kill", &id, &[("signal", (libc::SIGTERM).to_string())]);
        let sig = self.lock().containers.get(&id).and_then(|c| c.spec.stop_signal).unwrap_or(libc::SIGTERM as u32);
        if let Some(vm) = self.awake_container_link(&id)
            && let Err(e) = vm.kill(&id, sig)
        {
            self.clear_stopping_op(&id);
            return Err(e.into());
        }
        let deadline = std::time::Instant::now() + timeout;
        let mut st = self.lock();
        while st.containers.get(&id).is_some_and(|c| c.status == Status::Running) {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                drop(st);
                // Never boots a VM: a lost one has already ended it.
                if let Some(vm) = self.awake_container_link(&id) {
                    vm.kill(&id, libc::SIGKILL as u32)?;
                }
                // Docker's stop response means the process has exited, even
                // with t=0. Wait for its exit (or auto-removal) to be recorded,
                // as long as `kill` does: the exit may never be reported.
                let killed = std::time::Instant::now() + Duration::from_secs(10);
                let mut exited = self.lock();
                while exited.containers.get(&id).is_some_and(|c| c.status == Status::Running) {
                    let left = killed.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() {
                        return Err(Error::Io(io::Error::other(format!("cannot stop container: {}: it did not exit after SIGKILL", &id[..12]))));
                    }
                    exited = self.changed.wait_timeout(exited, left).unwrap_or_else(|e| e.into_inner()).0;
                }
                drop(exited);
                self.emit_container("stop", &id, &[]);
                return Ok(true);
            }
            st = self.changed.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        drop(st);
        self.emit_container("stop", &id, &[]);
        Ok(true)
    }

    /// A frozen process cannot handle a signal; Docker thaws it first.
    fn thaw_for_signal(&self, id: &str) {
        if self.is_paused(id) {
            if let Some(vm) = self.awake_container_link(id) {
                if vm.freeze(id, false).is_ok() {
                    if let Some(c) = self.lock().containers.get_mut(id) {
                        c.paused = false;
                    }
                    self.health_resume(id);
                    self.changed.notify_all();
                }
            }
        }
    }

    /// A `docker stop`, `kill` or `rm -f` that comes while the container is
    /// starting waits for that start, as Docker's does (its start holds the
    /// container's lock throughout, and its stop, kill and removal take it):
    /// the start answers as it would have (204 once the process runs), and
    /// the signal then reaches the process. Before, a kill sent now found no
    /// process in the guest and was dropped; then (#621) the three cancelled
    /// the start, which answered 409 where Docker answers 204, after inspect
    /// had already shown the container running.
    ///
    /// A start that has not finished after `limit` is taken as stuck (its
    /// first process never got its root in place) and cancelled
    /// (`cancel_gate`): it holds the container's lifecycle lock until the
    /// guest says the root is in place, so without this the stop, kill or
    /// removal would queue behind it for good. True when it was cancelled.
    fn await_start(&self, key: &str, limit: Duration, by: Cancel) -> bool {
        let (id, gate) = {
            let st = self.lock();
            let Ok(id) = resolve(&st, key) else { return false };
            let gate = st.containers[&id].start_gate.clone();
            (id, gate)
        };
        if gate.wait_for(limit) {
            return false;
        }
        crate::diag::warn!("start not finished; cancelled", id = &id[..12], by = format!("{by:?}"), waited_ms = limit.as_millis());
        self.cancel_gate(&id, &gate, by)
    }

    /// Kiri's own stop of a container whose start is still under way: the
    /// start is cancelled at once (see `cancel_gate`). True when a start was
    /// under way.
    fn cancel_start(&self, key: &str, by: Cancel) -> bool {
        self.await_start(key, Duration::ZERO, by)
    }

    /// Cancels the start that shut `gate`, if it is still under way. That
    /// start holds the container's lifecycle lock until the guest says its
    /// root is in place, which a child stuck before then never does; so
    /// before waiting for that lock, the start is told
    /// (`StartGate::cancel`, which its wait reads) and so is the guest
    /// (`Msg::CancelStart`): a child still making its root is killed, the
    /// start fails, and the lock is free. A child filling a volume is left
    /// to finish (a slow fill is no reason to fail), then killed; a child
    /// whose root is in place is not touched, and its start goes on.
    fn cancel_gate(&self, id: &str, gate: &StartGate, by: Cancel) -> bool {
        if !gate.is_shut() {
            return false;
        }
        gate.cancel_by.fetch_max(by as u8, std::sync::atomic::Ordering::SeqCst);
        gate.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
        // Never boots a VM: a start under way has one.
        if let Some(vm) = self.awake_container_link(id) {
            let _ = vm.cancel_start(id);
        }
        true
    }

    pub fn kill(&self, key: &str, signal: u32) -> Result<(), Error> {
        let cancelled = self.await_start(key, START_GRACE, Cancel::Stopped);
        let lifecycle = self.lifecycle(key)?;
        let mut killing = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        let id = self.resolve(key)?;
        self.thaw_for_signal(&id);
        if !self.is_running(&id) {
            if (signal == libc::SIGKILL as u32 || signal == libc::SIGTERM as u32)
                && self.with(&id, recover_after_vm_loss)?
            {
                *killing = killing.wrapping_add(1);
                self.mark_stopped(&id);
                self.save();
                return Ok(());
            }
            if cancelled {
                // Its start was under way, and ended because of this kill.
                return Ok(());
            }
            return Err(Error::Conflict(format!("Container {} is not running", &id[..12])));
        }
        if signal == libc::SIGKILL as u32 || signal == libc::SIGTERM as u32 {
            *killing = killing.wrapping_add(1);
            self.mark_stopped(&id);
        }
        self.note_stopping_op(&[id.as_str()]);
        self.emit_container("kill", &id, &[("signal", signal.to_string())]);
        if let Some(vm) = self.awake_container_link(&id)
            && let Err(e) = vm.kill(&id, signal)
        {
            self.clear_stopping_op(&id);
            return Err(e.into());
        }
        // Like Docker: a SIGKILL returns only once the exit is recorded, so
        // an immediate inspect, start or rm sees the container stopped.
        if signal == libc::SIGKILL as u32 {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let mut st = self.lock();
            while st.containers.get(&id).is_some_and(|c| c.status == Status::Running) {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                st = self.changed.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0;
            }
        }
        Ok(())
    }

    pub fn remove(&self, key: &str, force: bool, with_volumes: bool) -> Result<(), Error> {
        if force {
            self.await_start(key, REMOVE_GRACE, Cancel::Removed);
        }
        let lifecycle = self.lifecycle(key)?;
        let mut removing = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        let id = self.resolve(key)?;
        if self.is_running(&id) {
            if !force {
                return Err(Error::Conflict(format!(
                    "cannot remove container \"{}\": container is running: stop the container before removing or force remove",
                    &id[..12]
                )));
            }
            self.mark_stopped(&id);
            self.note_stopping_op(&[id.as_str()]);
            if let Some(vm) = self.awake_container_link(&id)
                && let Err(e) = vm.kill(&id, libc::SIGKILL as u32)
            {
                self.clear_stopping_op(&id);
                return Err(e.into());
            }
            let mut st = self.lock();
            while st.containers.get(&id).is_some_and(|c| c.status == Status::Running) {
                st = self.changed.wait_timeout(st, Duration::from_secs(5)).unwrap_or_else(|e| e.into_inner()).0;
            }
        }
        *removing = removing.wrapping_add(1);
        self.emit_container("destroy", &id, &[]);
        let mut st = self.lock();
        let mut removed = st.containers.remove(&id);
        // A `--rm` container that exited while the kill above waited has
        // removed itself and noted its code (137 when this kill ended it);
        // noting it again, with no record to read, told its waiters 0.
        if let Some(c) = &removed {
            super::selinux::release_container_labels(&c.spec.process_label, &c.spec.mount_label);
            note_removed(&mut st, &id, c.exit_code);
        }
        st.execs.retain(|_, e| e.container_id != id);
        drop(st);
        // Closing listeners joins their threads: never under the lock, and
        // before waking waiters or returning to callers that may rebind ports.
        drop(removed.as_mut().and_then(|c| c.forwards.take()));
        self.clear_stopping_op(&id);
        self.changed.notify_all();
        let anon = self.unshared(removed.as_ref().map(|c| c.spec.anon_volumes.clone()).unwrap_or_default());
        if let Some(c) = &removed {
            lock_log(&c.log).remove();
        }
        if removed.as_ref().is_some_and(|c| !c.spec.auto_remove) {
            self.save();
        }
        // Its writable layer is on the guest's disk, whether it ran in this
        // boot, the one before a crash, or never started. Removal must not
        // boot a replacement or wait for a retiring VM: while none is awake,
        // retain() prunes the layer on the next boot.
        // The container is already gone: a link that broke a moment ago
        // doesn't make rm fail, retain() takes the layer on the next boot.
        if let Some(c) = &removed {
            self.mark_disk_dirty();
            if let Some(vm) = self.awake_link_of(c.link)
                && let Err(e) = vm.remove(&id)
            {
                crate::diag::warn!("writable layer left for the next boot", id = id, error = e);
            }
        }
        if let Some(c) = &removed {
            let unlisted_layers = !c.layers.is_empty() && self.has_unlisted_layer(&c.layers);
            if unlisted_layers {
                self.prune_layers();
            }
            if unlisted_layers || self.has_unlisted_config(&c.spec.image_id) {
                let _ = self.prune_blobs();
            }
        }
        if with_volumes {
            for v in anon {
                self.delete_volume_data(&v);
            }
        }
        if let Some(c) = &removed {
            self.mark_volumes_dirty(c.spec.volumes.iter().chain(&c.spec.anon_volumes));
        }
        Ok(())
    }

    fn lock_volumes(&self) -> MutexGuard<'_, super::volumes::Volumes> {
        self.volumes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records a volume (creating it if needed). Its directory appears in
    /// the guest on first use.
    pub fn volume_ensure(&self, name: &str, labels: serde_json::Value, anonymous: bool) -> Result<super::volumes::Volume, Error> {
        let new = self.volume_get(name).is_none();
        let v = self.lock_volumes().ensure(name, labels, anonymous).map_err(Error::BadRequest)?;
        if new {
            self.record_new_volume(&v);
            self.emit_volume("create", name);
        }
        Ok(v)
    }

    /// [`Engine::volume_ensure`] with the local driver's options, which a
    /// new volume keeps (an existing one keeps its own).
    pub fn volume_ensure_with(&self, name: &str, labels: serde_json::Value, options: std::collections::BTreeMap<String, String>) -> Result<super::volumes::Volume, Error> {
        self.volume_ensure_with_distro(name, labels, options, None)
    }

    pub fn volume_ensure_with_distro(
        &self,
        name: &str,
        labels: serde_json::Value,
        options: std::collections::BTreeMap<String, String>,
        wsl_distro: Option<String>,
    ) -> Result<super::volumes::Volume, Error> {
        let new = self.volume_get(name).is_none();
        let v = self.lock_volumes().ensure_with_distro(name, labels, false, options, wsl_distro).map_err(Error::BadRequest)?;
        if new {
            self.record_new_volume(&v);
            self.emit_volume("create", name);
        }
        Ok(v)
    }

    /// Containers using a volume, by name.
    pub fn volume_users(&self, name: &str) -> Vec<String> {
        self.each(|c| (c.spec.volumes.iter().chain(&c.spec.anon_volumes).any(|v| v == name)).then(|| c.name.clone()))
    }

    pub fn volume_list(&self) -> Vec<super::volumes::Volume> {
        self.lock_volumes().all().to_vec()
    }

    pub fn volume_get(&self, name: &str) -> Option<super::volumes::Volume> {
        self.lock_volumes().get(name).cloned()
    }

    pub fn volume_remove(&self, name: &str, force: bool) -> Result<(), Error> {
        if self.volume_get(name).is_none() {
            // Docker Engine returns 204 No Content for `DELETE /volumes/{name}?force=1`
            // when the volume does not exist, and 404 Not Found without `force`.
            if force {
                return Ok(());
            }
            return Err(Error::NotFound(format!("get {name}: no such volume")));
        }
        // A volume a container uses is refused even with `force`, as in Docker:
        // `force` only ignores a missing volume and the damaged-list refusal below.
        let mut users = self.volume_users(name);
        if !users.is_empty() {
            users.sort();
            return Err(Error::Conflict(format!("remove {name}: volume is in use - [{}]", users.join(", "))));
        }
        if !force && let Some(why) = self.refusal(&format!("Volume {name} was not removed, because the container list may be missing a container that uses it; `docker volume rm --force` removes it anyway")) {
            return Err(Error::Conflict(why));
        }
        self.delete_volume_data(name);
        Ok(())
    }

    /// Forgets a volume and deletes its data in the guest.
    /// The anonymous volumes of a removed container that no other container
    /// uses: one made with `--volumes-from` keeps them, as in Docker.
    fn unshared(&self, anon: Vec<String>) -> Vec<String> {
        if anon.is_empty() {
            return anon;
        }
        anon.into_iter().filter(|v| self.volume_users(v).is_empty()).collect()
    }

    fn delete_volume_data(&self, name: &str) {
        if self.forget_volume(name) {
            #[cfg(test)]
            if let Some(fixture) = self.remove_volume_fixture.get() {
                if fixture(name).is_ok() {
                    self.mark_disk_dirty();
                }
                return;
            }
            if let Ok(vm) = self.vm()
                && vm.remove_volume(name).is_ok()
            {
                self.mark_disk_dirty();
            }
        }
    }

    /// Drops the volume's record and says so; its data stays on the guest's
    /// disk for the caller to remove. False if there was no such volume.
    fn forget_volume(&self, name: &str) -> bool {
        let forgot = self.lock_volumes().forget(name);
        if forgot {
            self.forget_volume_size(name);
            self.emit_volume("destroy", name);
        }
        forgot
    }

    /// `docker exec` step one: record what to run.
    pub fn exec_create(&self, key: &str, config: ExecConfig) -> Result<String, Error> {
        let mut st = self.lock();
        let container_id = resolve(&st, key)?;
        if st.containers.get(&container_id).is_none_or(|c| c.status != Status::Running) {
            return Err(Error::Conflict(format!("container {} is not running", &container_id[..12])));
        }
        // A paused BuildKit container is only idle: the exec resumes it. If the
        // idle pause comes back before the exec starts, exec_start resumes it.
        let builder = st.containers.get(&container_id).is_some_and(|c| c.paused && is_builder(c));
        if builder {
            drop(st);
            match self.pause(&container_id, false) {
                Ok(()) | Err(Error::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
            st = self.lock();
        }
        if !builder && st.containers.get(&container_id).is_some_and(|c| c.paused) {
            return Err(Error::Conflict(format!("Container {} is paused, unpause the container before exec", &container_id[..12])));
        }
        if config.argv.is_empty() {
            return Err(Error::BadRequest("no exec command specified".into()));
        }
        // Docker looks up the user when the exec is made, so `docker exec -u
        // nosuchuser` fails with Docker's words, not at its start (#1121):
        // the CLI's start upgrades the connection and keeps no error's text.
        // While the container's `start_gate` is still shut (filling a new
        // volume, #311), skip waiting here so `exec_create` returns immediately
        // and `exec_start` enters `wait_for_start` before a concurrent
        // `docker pause` freezes the container; the guest's `exec_status` pipe
        // still checks the user before `execve`.
        let ready_for_lookup = st.containers.get(&container_id).is_some_and(|c| !c.start_gate.is_shut());
        if !config.internal && needs_user_lookup(&config.user) && ready_for_lookup {
            drop(st);
            let read = |path: &str| self.read_container_file(&container_id, path);
            if let Some(why) = unknown_exec_user(&config.user, read) {
                return Err(Error::BadRequest(why));
            }
            st = self.lock();
            match st.containers.get(&container_id) {
                None => return Err(gone(&container_id)),
                Some(c) if c.status != Status::Running => {
                    return Err(Error::Conflict(format!("container {} is not running", &container_id[..12])));
                }
                Some(c) if c.paused && !is_builder(c) => {
                    return Err(Error::Conflict(format!("Container {} is paused, unpause the container before exec", &container_id[..12])));
                }
                _ => {}
            }
        }
        let id = random_hex(32);
        let cmd = config.argv.join(" ");
        let internal = config.internal;
        st.execs.insert(id.clone(), Exec { id: id.clone(), container_id: container_id.clone(), config, running: false, exit_code: None, pid: 0, attached: Vec::new() });
        drop(st);
        if !internal {
            self.emit_container(&format!("exec_create: {cmd}"), &container_id, &[("execID", id.clone())]);
        }
        Ok(id)
    }

    /// A whole small file from a running container's root, its mounts
    /// included, as an exec sees it: `Some("")` when it is not there, None
    /// when it could not be read (the exec's own start then looks).
    fn read_container_file(&self, container_id: &str, path: &str) -> Option<String> {
        let vm = self.awake_container_link(container_id)?.as_vm()?.clone();
        let mut text = Vec::new();
        // The guest gives at most 512 KiB a read; a passwd file of 4 MiB is
        // more than any image has.
        loop {
            if text.len() >= 4 << 20 {
                return None;
            }
            match vm.fs_read(container_id, path, text.len() as u64, 512 << 10) {
                Ok(d) if d.is_empty() => break,
                Ok(d) => text.extend_from_slice(&d),
                Err(e) if e.to_string().contains("No such file or directory") => break,
                Err(_) => return None,
            }
        }
        Some(String::from_utf8_lossy(&text).into_owned())
    }

    /// `docker exec` step two: start it. Output arrives on the receiver
    /// until the process exits.
    pub fn exec_start(&self, exec_id: &str) -> Result<(bool, Receiver<(Stream, Vec<u8>)>), Error> {
        self.exec_start_timeout(exec_id, Duration::from_secs(2))
    }

    fn exec_start_timeout(&self, exec_id: &str, pause_wait: Duration) -> Result<(bool, Receiver<(Stream, Vec<u8>)>), Error> {
        let (tx, rx) = mpsc::channel();
        let mut exec_security: (u32, u64, Vec<String>);
        let (container_id, config, env) = {
            let mut st = self.lock();
            let (already_ran, container_id) = {
                let e = st.execs.get(exec_id).ok_or_else(|| Error::NotFound(format!("No such exec instance: {exec_id}")))?;
                (e.running || e.exit_code.is_some(), e.container_id.clone())
            };
            match st.containers.get(&container_id) {
                None => {
                    st.execs.remove(exec_id);
                    return Err(Error::NotFound(format!("No such exec instance: {exec_id}")));
                }
                Some(c) if c.status != Status::Running => {
                    if !already_ran {
                        st.execs.remove(exec_id);
                        return Err(Error::NotFound(format!("No such exec instance: {exec_id}")));
                    }
                    return Err(Error::Conflict(format!("container {} is not running", &container_id[..12])));
                }
                Some(c) if c.paused && !is_builder(c) => {
                    return Err(Error::Conflict(format!("Container {} is paused, unpause the container before exec", &container_id[..12])));
                }
                _ if already_ran => return Err(Error::Conflict("exec has already run".into())),
                _ => {}
            }
            let e = st.execs.get_mut(exec_id).expect("checked above");
            e.running = true;
            // Subscribe before the process exists, so no output is missed.
            e.attached.push(tx);
            let config = e.config.clone();
            // A privileged container's set is every capability (its spec
            // keeps none: the flag gives them all).
            let (security, caps) = st
                .containers
                .get(&container_id)
                .map(|c| (c.spec.security_flags() & !run_flags::READONLY_ROOTFS, if c.spec.privileged { ALL_CAPS } else { c.spec.caps }))
                .unwrap_or_default();
            // Execs get the container's ulimits, groups and AppArmor profile, as with runc.
            let opts = st.containers.get(&container_id).map(|c| c.spec.exec_opts()).unwrap_or_default();
            exec_security = (security, caps, opts);
            let env = st.containers.get(&container_id).map(|c| c.spec.env.clone()).unwrap_or_default();
            (container_id, config, env)
        };
        // Paused by the idle watch since the exec was made: started frozen, it
        // would hang. Marked running first, so pause_idle_builder sees it if
        // it pauses after this look.
        if self.lock().containers.get(&container_id).is_some_and(|c| c.paused && is_builder(c))
            && let Err(e) = self.pause(&container_id, false)
            && !matches!(e, Error::Conflict(_))
        {
            crate::diag::warn!("BuildKit container not resumed for an exec", error = format!("{e:?}"));
        }
        let mut flags = 0;
        if config.tty {
            flags |= run_flags::TTY;
        }
        if config.stdin {
            flags |= run_flags::STDIN;
        }
        if config.privileged {
            flags |= run_flags::PRIVILEGED;
        }
        flags |= exec_security.0;
        if config.report {
            flags |= run_flags::REPORT;
        }
        // An exec's own capabilities, only ever fewer than the container's.
        let caps = match config.caps {
            None => exec_security.1,
            Some(c) => {
                let base = if exec_security.1 == 0 { super::api::default_caps_mask() } else { exec_security.1 };
                match c & base & !(1u64 << 63) {
                    0 => 1u64 << 63,
                    k => k,
                }
            }
        };
        let console = config.console_size;
        self.wait_for_start(&container_id);
        if self.lock().containers.get(&container_id).is_some_and(|c| c.paused && is_builder(c))
            && let Err(e) = self.pause(&container_id, false)
            && !matches!(e, Error::Conflict(_))
        {
            crate::diag::warn!("BuildKit container not resumed for an exec", error = format!("{e:?}"));
        }
        // `exec_start` already verified `!c.paused` before `wait_for_start`. If
        // a concurrent `docker pause` (sent during a volume fill, `start-stall`)
        // froze the container while `exec_start` waited for `start_gate`, wait
        // for `unpause` (or stop) rather than cloning into a frozen cgroup (#948)
        // or failing the TCP upgrade with 409 (#311).
        let runtime_gpu = {
            let deadline = std::time::Instant::now() + pause_wait;
            let mut st = self.lock();
            loop {
                match st.containers.get(&container_id) {
                    None => {
                        st.execs.remove(exec_id);
                        drop(st);
                        self.changed.notify_all();
                        return Err(Error::NotFound(format!("No such exec instance: {exec_id}")));
                    }
                    Some(c) if c.status != Status::Running => {
                        st.execs.remove(exec_id);
                        drop(st);
                        self.changed.notify_all();
                        return Err(Error::NotFound(format!("No such exec instance: {exec_id}")));
                    }
                    Some(c) if c.paused && !is_builder(c) => {
                        let left = deadline.saturating_duration_since(std::time::Instant::now());
                        if left.is_zero() {
                            if let Some(x) = st.execs.get_mut(exec_id) {
                                x.running = false;
                                x.attached.clear();
                            }
                            let short = &container_id[..container_id.len().min(12)];
                            let err = Error::Conflict(format!("Container {short} is paused, unpause the container before exec"));
                            drop(st);
                            self.changed.notify_all();
                            return Err(err);
                        }
                        st = self.changed.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0;
                    }
                    Some(c) => break c.runtime_gpu.clone(),
                }
            }
        };
        let mut env = env;
        if let Some(ref gpu) = runtime_gpu {
            exec_security.2.extend(gpu.exec_group_lines());
            super::gpu::merge_env(&mut env, gpu);
        }
        for e in &config.env {
            let key = e.split('=').next().unwrap_or_default();
            env.retain(|x| x.split('=').next() != Some(key));
            env.push(e.clone());
        }
        let started = self.container_link(&container_id).and_then(|vm| {
            vm.exec(&container_id, exec_id, &config.argv, &env, &config.cwd, &config.user, flags, caps, &exec_security.2)
        });
        if let Ok(pid) = started {
            if let Some(x) = self.lock().execs.get_mut(exec_id).filter(|x| x.exit_code.is_none()) {
                x.pid = pid;
            }
        }
        if let Err(e) = started {
            let code = start_exit_code(&format!("{e:?}"));
            let mut st = self.lock();
            if let Some(x) = st.execs.get_mut(exec_id) {
                x.running = false;
                x.exit_code = Some(code);
                x.attached.clear();
            }
            drop(st);
            self.changed.notify_all();
            return Err(exec_start_error(e));
        }
        if let (true, Some((rows, cols))) = (config.tty, console)
            && let Ok(vm) = self.container_link(&container_id)
        {
            let _ = vm.resize(exec_id, rows, cols);
        }
        if !config.internal {
            self.emit_container(&format!("exec_start: {}", config.argv.join(" ")), &container_id, &[("execID", exec_id.to_owned())]);
        }
        Ok((config.tty, rx))
    }

    /// Sets an exec's initial terminal size, given at start.
    pub fn exec_console(&self, exec_id: &str, size: (u16, u16)) {
        if let Some(e) = self.lock().execs.get_mut(exec_id) {
            e.config.console_size = Some(size);
        }
    }

    pub fn with_exec<T>(&self, exec_id: &str, f: impl FnOnce(&Exec) -> T) -> Result<T, Error> {
        let st = self.lock();
        st.execs.get(exec_id).map(f).ok_or_else(|| Error::NotFound(format!("No such exec instance: {exec_id}")))
    }

    /// Execs running in a container now (buildx's `buildctl dial-stdio`
    /// while it builds, for one): the managed builder isn't idle while any are.
    pub fn running_execs(&self, container_id: &str) -> usize {
        self.lock().execs.values().filter(|e| e.container_id == container_id && e.running).count()
    }

    /// Signals a running exec.
    pub fn kill_exec(&self, exec_id: &str, signal: u32) -> Result<(), Error> {
        let (running, container_id) = self.with_exec(exec_id, |e| (e.running, e.container_id.clone()))?;
        if !running {
            return Err(Error::Conflict("exec is not running".into()));
        }
        Ok(self.container_link(&container_id)?.kill(exec_id, signal)?)
    }

    /// Non-exited user exec instances on `container_id`, for `ExecIDs` in
    /// `GET /containers/{id}/json` (#1104).
    pub fn exec_ids(&self, container_id: &str) -> Vec<String> {
        let mut ids: Vec<String> = self
            .lock()
            .execs
            .values()
            .filter(|e| e.container_id == container_id && !e.config.internal && e.exit_code.is_none())
            .map(|e| e.id.clone())
            .collect();
        ids.sort();
        ids
    }

    /// Drops a finished exec's record: Kiri's own, which nobody inspects.
    pub fn forget_exec(&self, exec_id: &str) {
        self.lock().execs.remove(exec_id);
    }

    fn is_running(&self, id: &str) -> bool {
        self.lock().containers.get(id).is_some_and(|c| c.status == Status::Running)
    }

    /// Remembers the op under which these containers are being stopped, so
    /// their exits are attributed to that operation (a restartvm, a recreate,
    /// `kiri k8s set`) rather than a memory kill. Clears any earlier op when
    /// stopped outside an op, so a stale entry cannot misattribute a later
    /// exit.
    fn note_stopping_op(&self, ids: &[&str]) {
        let mut ops = self.stopping_ops.lock().unwrap_or_else(|e| e.into_inner());
        match crate::diag::op() {
            Some(op) => {
                for id in ids {
                    ops.insert((*id).to_owned(), op.clone());
                }
            }
            None => {
                for id in ids {
                    ops.remove(*id);
                }
            }
        }
    }

    fn clear_stopping_op(&self, id: &str) {
        self.stopping_ops.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
    }

    /// Records a stop asked for by the user. True when that cancelled a
    /// restart its policy had pending.
    fn mark_stopped(&self, id: &str) -> bool {
        let (persist, cancelled) = {
            let mut st = self.lock();
            match st.containers.get_mut(id) {
                Some(c) => {
                    c.stopped_by_user = true;
                    (!c.spec.auto_remove, std::mem::take(&mut c.restart_pending))
                }
                None => (false, false),
            }
        };
        self.changed.notify_all();
        if persist {
            self.save();
        }
        cancelled
    }

    /// Runs `f` over every container, under the lock.
    /// Docker's containers (not containerd tasks').
    pub fn each<T>(&self, mut f: impl FnMut(&Container) -> Option<T>) -> Vec<T> {
        self.lock().containers.values().filter(|c| c.spec.owner.is_none()).filter_map(&mut f).collect()
    }

    /// Every container, containerd tasks' too.
    fn each_all<T>(&self, mut f: impl FnMut(&Container) -> Option<T>) -> Vec<T> {
        self.lock().containers.values().filter_map(&mut f).collect()
    }

    /// Runs `f` on the container with exactly this id, Docker's or a
    /// containerd task's.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn with_id<T>(&self, id: &str, f: impl FnOnce(&Container) -> T) -> Result<T, Error> {
        self.lock().containers.get(id).map(f).ok_or_else(|| Error::NotFound(format!("No such container: {id}")))
    }

    /// Runs `f` over Docker's containers (not containerd tasks') alongside
    /// the current networks slice, locking container state before networks.
    pub fn each_with_networks<T>(&self, mut f: impl FnMut(&Container, &[super::network::Network]) -> Option<T>) -> Vec<T> {
        let s = self.lock();
        let net = self.lock_net();
        let networks = net.all();
        s.containers.values().filter(|c| c.spec.owner.is_none()).filter_map(|c| f(c, networks)).collect()
    }

    pub fn with<T>(&self, key: &str, f: impl FnOnce(&Container) -> T) -> Result<T, Error> {
        let st = self.lock();
        let id = resolve(&st, key)?;
        Ok(f(st.containers.get(&id).expect("resolved")))
    }

    pub fn guest_memory(&self) -> Option<(u64, u64)> {
        self.awake()?.stats().ok().map(|s| (s.mem_total_kib * 1024, s.mem_available_kib * 1024))
    }

    /// Resident memory of the guest agent, in bytes.
    pub fn agent_rss(&self) -> Option<u64> {
        self.awake()?.stats().ok().map(|s| s.agent_rss_kib * 1024)
    }

    /// Stops everything for a daemon shutdown, as Docker does: each running
    /// container gets its stop signal and its own stop timeout, then
    /// SIGKILL. They are not stopped by the user, so restart policies bring
    /// them back when the daemon next starts.
    pub fn shutdown(&self) {
        crate::diag::info!("VM stopping for shutdown");
        self.plugins.shutdown();
        SHUTTING_DOWN.store(true, std::sync::atomic::Ordering::SeqCst);
        // A boot under way finishes first, so its VM is stopped below too;
        // none starts after this (vm_inner checks SHUTTING_DOWN under it).
        drop(self.waking.lock().unwrap_or_else(|e| e.into_inner()));
        self.save();
        for log in self.each(|c| Some(c.log.clone())) {
            lock_log(&log).flush();
        }
        let _ = self.stop_running_per_link(Stopping::Shutdown);
        if let Some(vm) = self.awake() {
            vm.shutdown();
            if !vm.wait_stopped(Duration::from_secs(10)) {
                crate::diag::warn!("the VM did not power off in 10 s; stopped it");
            }
        }
        // The syncer stops; the last saves are synced here, and any save
        // after this syncs on its own thread.
        self.syncer.lock().unwrap_or_else(|e| e.into_inner()).take();
        let _one_writer = self.saving.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_records();
    }

    /// Node-mode clean daemon stop (`systemctl stop`/`restart`, design.md K12,
    /// Piece 3s-1): saves state, stops only the node agent's containers (Docker
    /// and containerd-API tasks) and shuts down the node agent, then closes all
    /// pod keeper links WITHOUT sending `Shutdown` so keepers enter detached
    /// mode and pods keep running undisturbed.
    #[cfg(target_os = "linux")]
    pub fn detach(&self) {
        crate::diag::info!("node-mode daemon detaching from pod keepers");
        SHUTTING_DOWN.store(true, std::sync::atomic::Ordering::SeqCst);
        drop(self.waking.lock().unwrap_or_else(|e| e.into_inner()));
        // Clear closed-link handler so closing keeper links during detach never
        // triggers reconnect or dead-keeper cleanup.
        *self.on_keeper_closed.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.save();
        for log in self.each(|c| Some(c.log.clone())) {
            lock_log(&log).flush();
        }
        // Stop ONLY node-agent containers (`LinkId::AGENT`); leave all keeper pods running.
        let agent_ids: Vec<String> = self.each_all(|c| (c.status == Status::Running && c.link.is_agent()).then(|| c.id.clone()));
        if !agent_ids.is_empty()
            && let Some(vm) = self.awake()
        {
            let _ = self.stop_together(&ContainerLink::Vm(vm), &agent_ids, Stopping::Shutdown);
        }
        if let Some(vm) = self.awake() {
            vm.shutdown();
            if !vm.wait_stopped(Duration::from_secs(10)) {
                crate::diag::warn!("the node agent did not exit in 10 s; stopped it");
            }
        }
        // Close all keeper links cleanly so keepers transition to detached mode.
        let keeper_links: Vec<ContainerLink> = self.links.lock().unwrap_or_else(|e| e.into_inner()).drain().map(|(_, l)| l).collect();
        for link in keeper_links {
            if let ContainerLink::Keeper(k) = link {
                k.close();
            }
        }
        self.syncer.lock().unwrap_or_else(|e| e.into_inner()).take();
        let _one_writer = self.saving.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_records();
    }
}

/// The `--dns` servers a container uses, as with Docker.
const MAX_DNS_SERVERS: usize = 3;

/// A Docker event in Kiri's log: containers and images coming and going,
/// with name, image and exit code; never labels (they can hold anything).
/// A BuildKit container's exec is a build session (`docker build`).
/// The `key=value` network settings the guest takes with `Run`.
fn net_opts(spec: &Spec, joined: Option<&str>, domainname: &str) -> Vec<String> {
    use kiri_proto::net_opts as k;
    let mut opts = Vec::new();
    if let Some(target) = joined {
        opts.push(format!("{}={target}", k::NETNS));
    }
    if !spec.mac_address.is_empty() {
        opts.push(format!("{}={}", k::MAC, spec.mac_address));
    }
    // The embedded DNS asks the first three IPv4 `--dns` servers, as Docker
    // does: later IPv4 ones are left out. IPv6 ones (for resolv.conf, which
    // the embedded DNS doesn't ask) don't take an IPv4 server's place, and
    // are bounded to three as well.
    let is_v4 = |d: &&String| d.parse::<std::net::Ipv4Addr>().is_ok();
    let v4 = spec.dns.iter().filter(is_v4).count();
    let other = spec.dns.len() - v4;
    if v4 > MAX_DNS_SERVERS || other > MAX_DNS_SERVERS {
        crate::diag::warn!("more than three IPv4 or other --dns servers: only the first three of each are used", given = spec.dns.len());
    }
    let (mut kept4, mut kept_other) = (0, 0);
    for d in &spec.dns {
        let kept = if is_v4(&d) { &mut kept4 } else { &mut kept_other };
        if *kept == MAX_DNS_SERVERS {
            continue;
        }
        *kept += 1;
        opts.push(format!("{}={d}", k::NAMESERVER));
    }
    opts.extend(spec.dns_search.iter().map(|d| format!("{}={d}", k::SEARCH)));
    opts.extend(spec.dns_options.iter().map(|d| format!("{}={d}", k::OPTION)));
    if !domainname.is_empty() {
        opts.push(format!("{}={domainname}", k::DOMAINNAME));
    }
    opts
}

fn event_level(typ: &str, action: &str, name: &str, exit_code: &str) -> crate::diag::Level {
    match (typ, action) {
        ("container", "die") => {
            if exit_code == "0" {
                crate::diag::Level::Info
            } else {
                crate::diag::Level::Warn
            }
        }
        ("container", "exec_die") if name.starts_with("buildx_buildkit_") => {
            if exit_code == "0" {
                crate::diag::Level::Debug
            } else {
                crate::diag::Level::Warn
            }
        }
        ("container", "create" | "start" | "stop" | "destroy" | "kill" | "rename" | "commit") | ("image", _) => {
            crate::diag::Level::Info
        }
        _ => crate::diag::Level::Debug,
    }
}

fn log_event(typ: &str, action: &str, actor: &str, attrs: &serde_json::Map<String, serde_json::Value>) {
    let attr = |k: &str| attrs.get(k).and_then(|v| v.as_str()).unwrap_or("").to_owned();
    let id: String = actor.strip_prefix("sha256:").unwrap_or(actor).chars().take(12).collect();
    let (name, image) = (attr("name"), attr("image"));
    let code = attr("exitCode");
    let level = event_level(typ, action, &name, &code);
    match (typ, action) {
        ("container", "die") => {
            crate::diag::event!(level, "container exited", id = id, name = name, image = image, exit_code = code);
        }
        ("container", "exec_die") if name.starts_with("buildx_buildkit_") => {
            crate::diag::event!(level, "build session ended", builder = name, exit_code = code);
        }
        ("container", "create" | "start" | "stop" | "destroy" | "kill" | "rename" | "commit") => {
            crate::diag::event!(level, format!("container {action}"), id = id, name = name, image = image);
        }
        ("image", _) => crate::diag::event!(level, format!("image {action}"), id = id, name = name),
        _ => crate::diag::event!(level, format!("{typ} {action}"), id = id, name = name),
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// How the VM came to an end, for what the log says about it.
#[derive(Debug, PartialEq, Eq)]
enum VmEnd {
    /// Put to sleep: idle, Stop, or a restart of the VM.
    Slept,
    /// Stopped with the daemon, which was asked to stop.
    ShutDown,
    /// Nobody asked: an error.
    Crashed,
}

fn vm_end(sleeping: bool, shutting_down: bool) -> VmEnd {
    if sleeping {
        VmEnd::Slept
    } else if shutting_down {
        VmEnd::ShutDown
    } else {
        VmEnd::Crashed
    }
}

/// Whether the container's restart policy starts it when the daemon comes
/// up, or on Start after Stop: `always`, and `unless-stopped` unless the
/// user stopped it (`docker stop`), as Docker's daemon does.
fn comes_back(c: &Container) -> bool {
    let policy = c.spec.restart.name.as_str();
    (policy == "always" || (policy == "unless-stopped" && !c.stopped_by_user)) && !c.spec.auto_remove
}

/// Containers that join another's network or PID namespace, or link to
/// others, start after those, as Docker orders them.
fn joins_others(c: &Container) -> bool {
    c.spec.network_mode.starts_with("container:") || c.spec.pid_mode.starts_with("container:") || !c.spec.links.is_empty()
}

/// What a container event carries: labels, then name and image.
fn container_attrs(c: &Container) -> serde_json::Map<String, serde_json::Value> {
    let mut attrs = c.spec.labels.as_object().cloned().unwrap_or_default();
    attrs.insert("name".into(), c.name.clone().into());
    attrs.insert("image".into(), c.spec.image.clone().into());
    attrs
}

/// The exit code Docker records for a container that never started: 127
/// when the command (or a file it needs) is missing, or a mount puts a
/// directory on a file; 126 when it may not be run; and 128 for anything
/// else, such as a network that could not be set up.
fn start_exit_code(err: &str) -> i32 {
    let err = err.to_lowercase();
    if ["executable file not found", "no such file or directory", "system cannot find the file specified", "not a directory"].iter().any(|m| err.contains(m)) {
        127
    } else if err.contains("permission denied") {
        126
    } else {
        128
    }
}

/// Whether `user` (`name`, `uid`, `name:group`, `uid:gid`) contains a
/// non-numeric user or group name that must be looked up in `/etc/passwd`
/// or `/etc/group`.
fn needs_user_lookup(user: &str) -> bool {
    let (u, g) = user.split_once(':').map_or((user, None), |(u, g)| (u, Some(g)));
    (!u.is_empty() && u.parse::<u32>().is_err())
        || g.is_some_and(|g| !g.is_empty() && g.parse::<u32>().is_err())
}

/// Docker's error for an exec whose user (`name`, `uid`, `name:group`,
/// `uid:gid`) names no entry in the container's /etc/passwd or /etc/group,
/// as moby/sys/user words it. `read` gives a file's text, `Some("")` when
/// it is missing; None (it could not be read) skips the look.
fn unknown_exec_user(user: &str, read: impl Fn(&str) -> Option<String>) -> Option<String> {
    let (u, g) = user.split_once(':').map_or((user, None), |(u, g)| (u, Some(g)));
    let listed = |text: &str, name: &str| {
        text.lines().any(|l| {
            if l.trim_start().starts_with('#') {
                return false;
            }
            let mut f = l.split(':');
            f.next() == Some(name) && f.nth(1).and_then(|id| id.parse::<u32>().ok()).is_some()
        })
    };
    if !u.is_empty() && u.parse::<u32>().is_err() && !listed(&read("/etc/passwd")?, u) {
        return Some(format!("unable to find user {u}: no matching entries in passwd file"));
    }
    match g {
        Some(g) if !g.is_empty() && g.parse::<u32>().is_err() && !listed(&read("/etc/group")?, g) => {
            Some(format!("unable to find group {g}: no matching entries in group file"))
        }
        _ => None,
    }
}

/// The error for an exec the guest would not start. A user or group that
/// names no entry is the request's fault, as Docker refuses the exec with
/// it (moby's `ContainerExecCreate`: an invalid parameter); the guest gives
/// it in Docker's words alone.
fn exec_start_error(e: io::Error) -> Error {
    let why = e.to_string();
    if why.starts_with("unable to find user ")
        || why.starts_with("unable to find group ")
        || why.starts_with("unable to start container process: ")
    {
        Error::BadRequest(why)
    } else {
        Error::Io(e)
    }
}

fn note_removed(st: &mut State, id: &str, code: i32) {
    // A removed container's monitor sees its record gone and quits.
    st.health.remove(id);
    st.removed.push_back((id.to_owned(), code));
    while st.removed.len() > 1024 {
        st.removed.pop_front();
    }
}

/// A BuildKit daemon that buildx runs for its docker-container driver.
pub fn is_builder(c: &Container) -> bool {
    c.name.starts_with("buildx_buildkit_")
}

/// Every volume (named, anonymous or `--mount`) a spec uses.
fn volume_names(spec: &Spec) -> Vec<&str> {
    let mut v: Vec<&str> = spec.volumes.iter().chain(&spec.anon_volumes).map(String::as_str).collect();
    v.extend(spec.mount_info.iter().filter(|m| m["Type"] == "volume").filter_map(|m| m["Name"].as_str()));
    v
}

/// The start gates already shut of other containers that share a volume
/// with `spec` (of container `id`). Bind and tmpfs mounts are not volumes.
fn shared_volume_gates(st: &State, id: &str, spec: &Spec) -> Vec<Arc<StartGate>> {
    let mine = volume_names(spec);
    if mine.is_empty() {
        return Vec::new();
    }
    st.containers
        .values()
        .filter(|c| c.id != id && c.start_gate.is_shut() && volume_names(&c.spec).iter().any(|v| mine.contains(v)))
        .map(|c| c.start_gate.clone())
        .collect()
}

/// Whether a start that waited for other starts must not run its container
/// after all: Kiri began to stop meanwhile (not already when the start was
/// claimed: Stop's signals reach the guest only for containers it knows,
/// which this one was not), or the VM is gone.
fn refuse_after_wait(halted_at_claim: bool, halting: bool, vm_gone: bool) -> bool {
    (halting && !halted_at_claim) || vm_gone
}

/// The error for a container removed while a call waited for its start.
fn gone(id: &str) -> Error {
    Error::NotFound(format!("No such container: {id}"))
}

fn resolve(st: &State, key: &str) -> Result<String, Error> {
    // A task's container, by `ctrd:<engine id>` only.
    if let Some(id) = key.strip_prefix(OWNED_KEY) {
        return match st.containers.get(id) {
            Some(c) if c.spec.owner.is_some() => Ok(id.to_owned()),
            _ => Err(Error::NotFound(format!("No such task: {id}"))),
        };
    }
    let key = key.trim_start_matches('/');
    if st.containers.get(key).is_some_and(|c| c.spec.owner.is_none()) {
        return Ok(key.to_owned());
    }
    if let Some(c) = st.containers.values().find(|c| c.name == key && c.spec.owner.is_none()) {
        return Ok(c.id.clone());
    }
    let mut matches = st.containers.values().filter(|c| c.spec.owner.is_none()).map(|c| &c.id).filter(|id| !key.is_empty() && id.starts_with(key));
    match (matches.next(), matches.next()) {
        (Some(id), None) => Ok(id.clone()),
        (Some(_), Some(_)) => Err(Error::NotFound(format!("multiple containers match {key}"))),
        _ => Err(Error::NotFound(format!("No such container: {key}"))),
    }
}

pub fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    random_fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Fills `b` from the system's generator (getrandom, getentropy,
/// ProcessPrng: no descriptor needed, so a daemon out of descriptors still
/// gets random bytes). Never a guessable fallback: these are streaming
/// tokens and ids, so a generator that fails stops the caller.
pub fn random_fill(b: &mut [u8]) {
    rustls::crypto::ring::default_provider().secure_random.fill(b).expect("the system's random generator failed");
}

/// The label a container chooses its local names with.
pub const DOMAIN_LABEL: &str = "dev.kiri.domain";

/// `api.myapp`, from any of `api.myapp`, `api.myapp.kiri.local` or
/// `api.myapp.kiri.localhost`; "" when it is not a plain host name
/// (weburl::plain_name), so a hostile label names nothing.
fn own_name(d: &str) -> String {
    crate::weburl::chosen_domain(d)
}

fn valid_domain_name(d: &str) -> bool {
    crate::weburl::plain_name(d)
}

/// Docker's container-name rule: `[a-zA-Z0-9][a-zA-Z0-9_.-]*`. A name is a
/// DNS label on user networks and part of `<name>.kiri.localhost`, so it
/// must not carry spaces, slashes or control characters, nor start with a
/// dot, dash or underscore.
fn valid_container_name(n: &str) -> bool {
    n.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric()) && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// Docker's words for a name another container has, on create and rename,
/// naming that container. Clients match on them: Testcontainers retries its
/// shared reaper's create only when the message says "already in use by",
/// so without it parallel test packages fail on a reaper another one made.
fn name_in_use(name: &str, holder: &str) -> Error {
    Error::Conflict(format!(
        "Conflict. The container name \"/{name}\" is already in use by container \"{holder}\". You have to remove (or rename) that container to be able to reuse that name."
    ))
}

/// Seeds `durable_unpacked` from committed boot `LayerInventory` entries
/// `(hex, diff_id, unpacked_bytes)` that survived `retained` pruning.
fn seed_durable_unpacked_map(
    target: &mut HashMap<String, String>,
    inv: &[(String, String, u64)],
    retained: Option<&[String]>,
) {
    let keep_set: Option<std::collections::HashSet<&str>> =
        retained.map(|v| v.iter().map(String::as_str).collect());
    for (hex, diff_id, _) in inv {
        if diff_id.is_empty() {
            continue;
        }
        let raw_hex = hex.strip_prefix("sha256:").unwrap_or(hex.as_str());
        if raw_hex.len() != 64 || !raw_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let norm_diff = diff_id.to_ascii_lowercase();
        if !kiri_image::diffid::is_lowercase_sha256(&norm_diff) {
            continue;
        }
        let digest = format!("sha256:{}", raw_hex.to_ascii_lowercase());
        if keep_set.as_ref().is_none_or(|k| k.contains(digest.as_str())) {
            target.insert(digest, norm_diff);
        }
    }
}

/// Whether `i` is the image `name` names exactly: a name, an ID, or
/// `name@digest` and `name:tag@digest` by the platform manifest's digest or
/// the index's it was pulled by.
fn image_is(i: &Image, name: &str, short: &str, reference: Option<&kiri_image::Reference>) -> bool {
    i.name == short || i.name == name || reference.is_some_and(|r| i.matches(r)) || i.config_digest == name
}

/// The image `name` means: an exact name, reference or ID, or an ID prefix
/// of 12 or more hex digits, whichever image comes first. Push, removal,
/// tag, save and create resolve through this.
fn image_named_for_platform(
    images: &[Image],
    name: &str,
    platform: Option<&(String, String, Option<String>)>,
) -> Option<Image> {
    match platform {
        None => image_named(images.to_vec(), name),
        Some(wanted) => {
            let matching: Vec<Image> = images
                .iter()
                .filter(|i| kiri_image::Platform::matches_spec(&i.platform, wanted))
                .cloned()
                .collect();
            image_named(matching, name)
        }
    }
}

fn image_named(images: Vec<Image>, name: &str) -> Option<Image> {
    // Digest-addressed lookups must never match a spoofed `i.name` tag:
    // - `sha256:<hex>` resolves strictly by image config/manifest/index digest.
    // - `repo@sha256:<hex>` resolves strictly via `Image::matches` (verified digest).
    if name.starts_with("sha256:") {
        return images
            .into_iter()
            .find(|i| i.config_digest == name || i.digest == name || i.index_digest.as_deref() == Some(name));
    }
    let reference = kiri_image::Reference::parse(name).ok();
    if name.contains("@sha256:") {
        return images
            .into_iter()
            .find(|i| reference.as_ref().is_some_and(|r| i.matches(r)));
    }
    let short = reference.as_ref().map(|r| r.short()).unwrap_or_else(|| name.to_owned());
    images.into_iter().find(|i| {
        image_is(i, name, &short, reference.as_ref())
            || i.config_digest.strip_prefix("sha256:").is_some_and(|h| name.len() >= 12 && h.starts_with(name))
    })
}

/// The image `name` means to image inspect and the `ancestor` filter, as
/// Docker resolves it: a full ID (64 hex digits, with or without
/// `sha256:`) first, then a name or reference, then an ID prefix of any
/// length, with or without `sha256:`. A prefix that more than one ID
/// shares names no image; tags of one ID are one image (#442).
fn image_inspected(images: &[Image], name: &str) -> Option<Image> {
    let reference = kiri_image::Reference::parse(name).ok();
    let short = reference.as_ref().map(|r| r.short()).unwrap_or_else(|| name.to_owned());
    let hex = name.strip_prefix("sha256:").unwrap_or(name);
    let is_hex = !hex.is_empty() && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let id = |i: &&Image| is_hex && i.config_digest.strip_prefix("sha256:").is_some_and(|h| h.starts_with(hex));
    let full = images.iter().find(id).filter(|_| hex.len() == 64);
    if let Some(i) = full.or_else(|| images.iter().find(|i| image_is(i, name, &short, reference.as_ref()))) {
        return Some(i.clone());
    }
    let mut hits = images.iter().filter(id);
    let first = hits.next()?;
    if hits.any(|i| i.config_digest != first.config_digest) {
        return None;
    }
    Some(first.clone())
}

/// The image each `ancestor` filter value names, resolved as
/// [`image_inspected`] does: a name (`alpine` is `alpine:latest`, not
/// every tag of it), a reference, or an ID or unambiguous ID prefix. A
/// value that names no image adds nothing, so it matches no container, as
/// in Docker (#442).
fn ancestor_ids(images: &[Image], values: &[String]) -> Vec<String> {
    values.iter().filter_map(|v| image_inspected(images, v)).map(|i| i.config_digest).collect()
}

#[cfg(test)]
mod domain_label_tests {
    /// `dev.kiri.domain` names a container only when it is a plain host
    /// name: anything else is no name, so it neither routes nor shows on
    /// the router's list.
    #[test]
    fn only_a_plain_name_is_a_chosen_domain() {
        assert_eq!(super::own_name("api.myapp"), "api.myapp");
        assert_eq!(super::own_name("API.myapp.kiri.localhost"), "api.myapp");
        assert_eq!(super::own_name("web.kiri.local"), "web");
        for hostile in ["outside.example/#", "x@outside.example", "<b>x</b>", "web .x", "web\tx", "-web", "web.", "a..b", "bücher"] {
            assert_eq!(super::own_name(hostile), "", "{hostile:?}");
        }
    }
}

#[cfg(test)]
mod refusal_tests {
    /// A daemon shutting down (WSL or Windows stopping it, a restart) is
    /// not a Stop: it says to try again, never to press Start (#93). A
    /// Stop says what ends it, from the command line too.
    #[test]
    fn only_a_stop_says_to_start() {
        assert_eq!(super::boot_refusal(false, false), None);
        let shutting = super::boot_refusal(false, true).unwrap();
        assert!(!shutting.contains("Start") && !shutting.contains("stopped"), "{shutting}");
        assert!(shutting.contains("again"), "{shutting}");
        assert_eq!(super::boot_refusal(true, false), Some(super::STOPPED));
        assert_eq!(super::boot_refusal(true, true), Some(super::STOPPED));
        assert!(super::STOPPED.starts_with("Kiri is stopped") && super::STOPPED.contains("`kiri start`"), "{}", super::STOPPED);
    }
}

#[cfg(test)]
mod image_lookup_tests {
    use kiri_image::{Image, RunConfig};

    const INDEX: &str = "sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5";
    const ARM64: &str = "sha256:6a3345f517a7df05185c648f83d18d464f2a94ea4a69eaee39b7e1de02611e59";

    fn image(name: &str, index: Option<&str>) -> Image {
        Image { mirror: None,
            name: name.into(),
            digest: ARM64.into(),
            index_digest: index.map(str::to_owned),
            config_digest: format!("sha256:{}", "c".repeat(64)),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: RunConfig::default(),
        }
    }

    fn found(images: &[Image], name: &str) -> bool {
        super::image_named(images.to_vec(), name).is_some()
    }

    #[test]
    fn a_pull_by_index_digest_is_found_by_either_digest() {
        // What `kind create cluster` pulls, then creates the node from.
        let pulled = [image(&format!("kindest/node@{INDEX}"), Some(INDEX))];
        for name in [
            format!("kindest/node@{INDEX}"),
            format!("kindest/node:v1.37.0@{INDEX}"),
            format!("docker.io/kindest/node:v1.37.0@{INDEX}"),
            format!("kindest/node@{ARM64}"),
            format!("kindest/node:v1.37.0@{ARM64}"),
        ] {
            assert!(found(&pulled, &name), "{name}");
        }
        assert_eq!(pulled[0].repo_digest(), Some(format!("kindest/node@{INDEX}")));
    }

    #[test]
    fn a_digest_only_finds_images_of_its_repository() {
        let pulled = [image("kindest/node:v1.37.0", Some(INDEX))];
        assert!(found(&pulled, &format!("kindest/node@{INDEX}")));
        assert!(found(&pulled, "kindest/node:v1.37.0"));
        assert!(!found(&pulled, &format!("kindest/haproxy@{INDEX}")));
        assert!(!found(&pulled, &format!("ghcr.io/kindest/node@{INDEX}")));
        assert!(!found(&pulled, &format!("kindest/node@sha256:{}", "b".repeat(64))));
        assert!(!found(&pulled, "kindest/node:v1.36.0"));
    }

    #[test]
    fn an_image_without_an_index_shows_its_manifest_digest() {
        let pulled = image("alpine:latest", None);
        assert_eq!(pulled.repo_digest(), Some(format!("alpine@{ARM64}")));
        assert!(found(&[pulled], &format!("alpine:3@{ARM64}")));
    }

    #[test]
    fn the_ancestor_filter_names_one_image_like_docker() {
        // #442: `alpine` is `alpine:latest`, not every tag of alpine.
        let with_id = |name: &str, c: char| Image { config_digest: format!("sha256:{}", c.to_string().repeat(64)), ..image(name, None) };
        let images = [with_id("alpine:latest", 'a'), with_id("alpine:3.21", 'b'), with_id("web:1", 'c')];
        let ids = |v: &str| super::ancestor_ids(&images, &[v.to_owned()]);
        let latest = vec![format!("sha256:{}", "a".repeat(64))];
        for v in ["alpine", "alpine:latest", "library/alpine", "docker.io/library/alpine:latest", "aaaa", "sha256:aaaaaaaaaaaa", &latest[0]] {
            assert_eq!(ids(v), latest, "{v}");
        }
        assert_eq!(ids("alpine:3.21"), vec![format!("sha256:{}", "b".repeat(64))]);
        // Not a pattern, and nothing for a name no image has.
        for v in ["alp*", "alpine:*", "nosuchimage", "AAAA", ""] {
            assert!(ids(v).is_empty(), "{v}");
        }
        // Values OR together.
        assert_eq!(super::ancestor_ids(&images, &["web:1".into(), "alpine:3.21".into()]).len(), 2);
    }

    #[test]
    fn an_id_prefix_of_any_length_names_one_image_and_a_name_wins() {
        // Image inspect and `ancestor` resolve a full ID first, then a name,
        // then an ID prefix of any length, with or without `sha256:`; a
        // prefix two IDs share names none. Every other lookup keeps the
        // 12-digit, first-match rule.
        let id = |hex: &str| format!("sha256:{hex}{}", "0".repeat(64 - hex.len()));
        let with_id = |name: &str, hex: &str| Image { config_digest: id(hex), ..image(name, None) };
        let full = "f".repeat(64);
        // Images whose ID matches come before the tag that must win.
        let images = [
            with_id("other:latest", "beef01"),
            with_id("dozen:latest", "abcdef012345"),
            with_id("app:latest", "1234abcd5678"),
            with_id("app:v1", "1234abcd5678"),
            with_id("one:latest", "77aa11"),
            with_id("two:latest", "77aa22"),
            with_id("beef:latest", "99"),
            with_id("abcdef012345:latest", "55"),
            with_id(&format!("{full}:latest"), "66"),
            with_id("ffff:latest", &full),
        ];
        let inspected = |v: &str| super::image_inspected(&images, v).map(|i| i.config_digest);
        let legacy = |v: &str| super::image_named(images.to_vec(), v).map(|i| i.config_digest);
        let app = Some(id("1234abcd5678"));
        for v in ["1234abcd", "sha256:1234abcd", "1234abcd5678", "sha256:1234abcd5678", "12", &id("1234abcd5678"), "app", "app:v1"] {
            assert_eq!(inspected(v), app, "{v}");
        }
        assert_eq!(inspected("77aa1"), Some(id("77aa11")));
        for v in ["77aa", "sha256:77aa", "7", "nosuchimage", "0123", "sha256:", "", "1234ABCD"] {
            assert_eq!(inspected(v), None, "{v}");
        }
        // A tag wins over the ID prefix it also spells, at 12 digits too.
        assert_eq!(inspected("beef"), Some(id("99")));
        assert_eq!(inspected("sha256:beef"), Some(id("beef01")));
        assert_eq!(inspected("abcdef012345"), Some(id("55")));
        // A full ID wins over a name that spells it.
        assert_eq!(inspected(&full), Some(id(&full)));
        assert_eq!(inspected(&format!("sha256:{full}")), Some(id(&full)));
        let ids = |v: &str| super::ancestor_ids(&images, &[v.to_owned()]);
        assert!(ids("77aa").is_empty());
        assert_eq!(ids("beef"), vec![id("99")]);
        assert_eq!(ids("1234"), vec![id("1234abcd5678")]);
        assert_eq!(ids("sha256:1234abcd"), vec![id("1234abcd5678")]);

        // Removal, push, tag, save and create keep the old resolver.
        for v in ["1234abcd", "sha256:1234abcd", "12", "sha256:1234abcd5678", "77aa1"] {
            assert_eq!(legacy(v), None, "{v}");
        }
        assert_eq!(legacy("app:v1"), app);
        assert_eq!(legacy("beef"), Some(id("99")));
        assert_eq!(legacy("1234abcd5678"), app);
        // First match wins there, as before: the ID comes before the tag.
        assert_eq!(legacy("abcdef012345"), Some(id("abcdef012345")));
    }
}

#[cfg(test)]
mod name_in_use_tests {
    #[test]
    fn a_taken_name_says_which_container_has_it_as_docker_does() {
        let id = "4f1c".repeat(16);
        let super::Error::Conflict(m) = super::name_in_use("reaper_1", &id) else { panic!("not a conflict") };
        assert_eq!(
            m,
            format!("Conflict. The container name \"/reaper_1\" is already in use by container \"{id}\". You have to remove (or rename) that container to be able to reuse that name.")
        );
        // What Testcontainers for Go matches before it retries its reaper.
        assert!(m.contains("The container name \"/reaper_1\" is already in use by "));
    }
}

#[cfg(test)]
mod memory_target_tests {
    use std::time::{Duration, Instant};

    use super::{
        balloon_enabled_for, boot_without_vm, fast_cores_for, swap_mib_for, MAX_SWAP_MIB, estimate_used, memory_floor, memory_headroom,
        memory_min_bytes_for, next_memory_target, should_log_balloon, BalloonLogSnapshot, BalloonPolicy, BalloonReason,
        BalloonState, Event, LinkId, MemorySample, BALLOON_LOG_INTERVAL, BALLOON_LOG_STEP, MEMORY_DEADBAND, MEMORY_FLOOR_ACTIVE_MIN,
        MEMORY_FLOOR_IDLE, MEMORY_GROW, MEMORY_HEADROOM_MAX, MEMORY_HEADROOM_MIN, MEMORY_SHRINK_STEP, PRESSURE_CRITICAL_AVAIL,
        SHRINK_COOLDOWN, WS_PEAK_DECAY_INTERVAL, WS_PEAK_DECAY_STEP,
    };

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    /// An 8 GiB VM's guest, idle (#509): the MemTotal it reports, and
    /// what its cgroups hold.
    const CEILING: u64 = 8 * GIB;
    const MEM_TOTAL: u64 = 8_211_244 * 1024;
    const USED: u64 = 100 * MIB;

    fn idle_policy(ceiling: u64) -> BalloonPolicy {
        BalloonPolicy { ceiling, active_containers: 0, memory_min: 0 }
    }

    fn active_policy(ceiling: u64) -> BalloonPolicy {
        BalloonPolicy { ceiling, active_containers: 1, memory_min: 0 }
    }

    fn sample(used: u64, mem_total: u64, mem_available: u64, balloon: Option<u64>) -> MemorySample {
        MemorySample { used, mem_total, mem_available, balloon, committed_as: None, ws_peak: 0 }
    }

    /// Runs the balloon loop from `target` until it stops moving (older agent
    /// without a balloon reading, idle VM).
    fn settle(used: u64, mem_total: u64, mut target: u64) -> u64 {
        let policy = idle_policy(CEILING);
        loop {
            let balloon = CEILING.saturating_sub(target);
            let mem_available = mem_total.saturating_sub(balloon).saturating_sub(used);
            let Some(next) = next_memory_target(sample(used, mem_total, mem_available, None), policy, target) else {
                return target;
            };
            target = next;
        }
    }

    /// Runs the balloon loop against a simulated guest where `unavailable`
    /// bytes of `mem_total` are held by processes, uncharged kernel memory
    /// and zone reserves (`wmark_low + lowmem_reserve`), and `balloon` tracks
    /// `ceiling - target`.
    fn settle_guest_with(policy: BalloonPolicy, mem_total: u64, used: u64, unavailable: u64, committed_as: Option<u64>) -> u64 {
        let mut target = policy.ceiling;
        loop {
            let balloon = policy.ceiling - target;
            let mem_available = mem_total.saturating_sub(balloon).saturating_sub(unavailable);
            let s = MemorySample { used, mem_total, mem_available, balloon: Some(balloon), committed_as, ws_peak: 0 };
            let Some(next) = next_memory_target(s, policy, target) else {
                return target;
            };
            target = next;
        }
    }

    fn stats_sample(
        mem_total: u64,
        mem_available: u64,
        mem_used: u64,
        balloon: Option<u64>,
        committed_as: Option<u64>,
    ) -> kiri_proto::Stats {
        kiri_proto::Stats {
            uptime_ns: 0,
            mem_total_kib: mem_total / 1024,
            mem_available_kib: mem_available / 1024,
            agent_rss_kib: 0,
            mem_used_kib: mem_used / 1024,
            mem_stall: 0,
            oom_kills: 0,
            mem_balloon_kib: balloon.map(|b| b / 1024),
            mem_committed_kib: committed_as.map(|c| c / 1024),
        }
    }

    /// The guest keeps its proportional headroom above what it holds and what
    /// its kernel took at boot, so it isn't left below its reclaim watermarks.
    #[test]
    fn the_guest_keeps_its_headroom_beyond_its_kernels_reserve() {
        let target = settle(USED, MEM_TOTAL, CEILING);
        let reserved = CEILING - MEM_TOTAL;
        let headroom = memory_headroom(CEILING);
        assert_eq!(headroom, 2 * GIB);
        assert!(reserved > 150 * MIB, "an 8 GiB guest's kernel keeps about 173 MiB");
        assert_eq!(target, USED + reserved + headroom);
        // Settled: nothing left to move.
        assert_eq!(next_memory_target(sample(USED, MEM_TOTAL, headroom, None), idle_policy(CEILING), target), None);
    }

    /// On a larger VM (24 GiB), zone watermarks, lowmem_reserve (~153 MiB)
    /// and uncharged kernel memory (~110 MiB) are accounted for via the guest's
    /// live balloon and MemAvailable, settling with at least H(C) of MemAvailable.
    #[test]
    fn large_vm_keeps_mem_available_headroom_beyond_zone_reserves() {
        let ceiling = 24 * GIB;
        let mem_total = 24_656_160 * 1024;
        let used = 200 * MIB;
        let headroom = memory_headroom(ceiling);
        assert_eq!(headroom, 2 * GIB);
        // cgroup-held memory + zone watermarks & lowmem_reserve (~153 MiB)
        // + uncharged kernel memory & active file cache (~115 MiB).
        let unavailable = used + 268 * MIB;
        let policy = idle_policy(ceiling);
        let target = settle_guest_with(policy, mem_total, used, unavailable, None);
        let balloon = ceiling - target;
        let mem_available = mem_total.saturating_sub(balloon).saturating_sub(unavailable);
        assert!(mem_available >= headroom, "MemAvailable settled at {} MiB", mem_available / MIB);
        assert!(mem_available < headroom + MEMORY_DEADBAND, "kept too much headroom: {} MiB", mem_available / MIB);
        assert_eq!(next_memory_target(sample(used, mem_total, mem_available, Some(balloon)), policy, target), None);
    }

    /// When the guest's balloon lags behind `ceiling - target` while
    /// `MemAvailable` stays above headroom (during shrink or non-clamped
    /// deflation), `balloon + mem_available` stays constant and the next
    /// target does not overshoot or oscillate.
    #[test]
    fn target_is_invariant_to_balloon_lag() {
        let ceiling = 24 * GIB;
        let mem_total = 24_656_160 * 1024;
        let unavailable = 300 * MIB;
        let target = 6 * GIB;
        let policy = idle_policy(ceiling);
        let caught_up_balloon = ceiling - target;
        let caught_up_avail = mem_total - caught_up_balloon - unavailable;
        let shrink_lag_balloon = caught_up_balloon - 180 * MIB;
        let shrink_lag_avail = mem_total - shrink_lag_balloon - unavailable;
        let deflate_lag_balloon = caught_up_balloon + 180 * MIB;
        let deflate_lag_avail = mem_total - deflate_lag_balloon - unavailable;
        let expected = next_memory_target(sample(100 * MIB, mem_total, caught_up_avail, Some(caught_up_balloon)), policy, target);
        assert_eq!(expected, Some(target - MEMORY_SHRINK_STEP));
        assert_eq!(expected, next_memory_target(sample(100 * MIB, mem_total, shrink_lag_avail, Some(shrink_lag_balloon)), policy, target));
        assert_eq!(expected, next_memory_target(sample(100 * MIB, mem_total, deflate_lag_avail, Some(deflate_lag_balloon)), policy, target));
    }

    /// Cold page cache is counted in MemAvailable by Linux, so the balloon
    /// still reclaims it (in 128 MiB steps) rather than hoarding gigabytes
    /// after a large read.
    #[test]
    fn cold_page_cache_is_reclaimed() {
        let ceiling = 24 * GIB;
        let mem_total = 24_656_160 * 1024;
        let target = 8 * GIB;
        let balloon = ceiling - target;
        // 300 MiB committed + multi-GiB clean page cache (counted in MemAvailable).
        let mem_available = mem_total - balloon - 300 * MIB;
        assert_eq!(
            next_memory_target(sample(20 * MIB, mem_total, mem_available, Some(balloon)), idle_policy(ceiling), target),
            Some(target - MEMORY_SHRINK_STEP),
        );
    }

    /// If MemAvailable drops to zero under pressure, the target grows at once.
    #[test]
    fn zero_mem_available_under_pressure_grows_target() {
        let ceiling = 24 * GIB;
        let mem_total = 24_656_160 * 1024;
        let target = 2 * GIB;
        let balloon = ceiling - target;
        assert_eq!(
            next_memory_target(sample(200 * MIB, mem_total, 0, Some(balloon)), idle_policy(ceiling), target),
            Some(target + memory_headroom(ceiling)),
        );
    }

    #[test]
    fn it_shrinks_in_steps_and_grows_at_once() {
        let policy = idle_policy(CEILING);
        assert_eq!(
            next_memory_target(sample(USED, MEM_TOTAL, MEM_TOTAL - USED, None), policy, CEILING),
            Some(CEILING - MEMORY_SHRINK_STEP),
        );
        assert_eq!(MEMORY_SHRINK_STEP, 128 * MIB);
        let target = settle(USED, MEM_TOTAL, CEILING);
        let more = USED + GIB;
        assert_eq!(
            next_memory_target(sample(more, MEM_TOTAL, 0, None), policy, target),
            Some(more + (CEILING - MEM_TOTAL) + memory_headroom(CEILING)),
        );
    }

    #[test]
    fn small_changes_leave_it_alone() {
        let target = settle(USED, MEM_TOTAL, CEILING);
        let headroom = memory_headroom(CEILING);
        assert_eq!(next_memory_target(sample(USED + 32 * MIB, MEM_TOTAL, headroom - 32 * MIB, None), idle_policy(CEILING), target), None);
    }

    /// No MemTotal (an agent that sent none): no reserve to add.
    #[test]
    fn without_a_mem_total_only_the_headroom_is_added() {
        let expected = USED + memory_headroom(CEILING);
        assert_eq!(next_memory_target(sample(USED, 0, 0, None), idle_policy(CEILING), 0), Some(expected));
        let settled = settle(USED, 0, CEILING);
        assert!(settled >= expected && settled.abs_diff(expected) < MEMORY_DEADBAND);
    }

    #[test]
    fn it_stays_between_the_floor_and_the_ceiling() {
        // Proportional headroom H(C) = (C / 4).clamp(512 MiB, 2 GiB).
        assert_eq!(memory_headroom(GIB), MEMORY_HEADROOM_MIN);
        assert_eq!(memory_headroom(2 * GIB), 512 * MIB);
        assert_eq!(memory_headroom(4 * GIB), GIB);
        assert_eq!(memory_headroom(8 * GIB), 2 * GIB);
        assert_eq!(memory_headroom(12 * GIB), MEMORY_HEADROOM_MAX);
        assert_eq!(memory_headroom(24 * GIB), MEMORY_HEADROOM_MAX);

        assert_eq!(settle(0, CEILING, CEILING), memory_headroom(CEILING));
        assert_eq!(settle(CEILING, MEM_TOTAL, CEILING / 2), CEILING);
        assert_eq!(
            next_memory_target(
                MemorySample {
                    used: u64::MAX,
                    mem_total: u64::MAX,
                    mem_available: u64::MAX,
                    balloon: Some(u64::MAX),
                    committed_as: Some(u64::MAX),
                    ws_peak: u64::MAX,
                },
                active_policy(CEILING),
                CEILING / 2,
            ),
            Some(CEILING),
        );
    }

    /// Right after a pressure growth, the balloon is still deflating
    /// (`balloon > ceiling - target`) while `MemAvailable` is clamped at zero
    /// (or still below `H(C)`). The poll loop must hold `target` steady
    /// instead of shrinking it back down and fighting the deflation.
    #[test]
    fn deflation_lag_after_growth_does_not_shrink_target() {
        let ceiling = 24 * GIB;
        let mem_total = 24_656_160 * 1024;
        let headroom = memory_headroom(ceiling);
        let policy = idle_policy(ceiling);
        let old_target = GIB;
        // Target sits above `old_target + H(C)` so `want < target` while deflating.
        let target = old_target + headroom + 512 * MIB;
        let unstarted_balloon = ceiling - old_target;
        assert_eq!(next_memory_target(sample(200 * MIB, mem_total, 0, Some(unstarted_balloon)), policy, target), None);
        // Partial deflation that has not yet restored H(C) still holds.
        let partial_balloon = unstarted_balloon - GIB;
        assert_eq!(next_memory_target(sample(200 * MIB, mem_total, GIB, Some(partial_balloon)), policy, target), None);
        // Real demand beyond `target` can still grow immediately.
        assert!(next_memory_target(sample(2 * GIB, mem_total, 0, Some(unstarted_balloon)), policy, target).is_some_and(|n| n > target));
        // Once deflation restores ample MemAvailable >= H(C), normal shrinking resumes.
        let caught_up_balloon = ceiling - target;
        let caught_up_avail = mem_total - caught_up_balloon - 300 * MIB;
        assert!(caught_up_avail >= headroom);
        assert_eq!(
            next_memory_target(sample(200 * MIB, mem_total, caught_up_avail, Some(caught_up_balloon)), policy, target),
            Some(target - MEMORY_SHRINK_STEP),
        );
    }

    /// An older agent that omits `Balloon` still reports `MemTotal` and
    /// `MemAvailable`. Even when zone reserves and uncharged kernel memory
    /// are significant, the balloon must not shrink past `H(C)` of
    /// `MemAvailable` or undo a pressure growth.
    #[test]
    fn missing_balloon_reading_preserves_mem_available_headroom() {
        let ceiling = 24 * GIB;
        let mem_total: u64 = 24_656_160 * 1024;
        let headroom = memory_headroom(ceiling);
        let policy = idle_policy(ceiling);
        let used = 200 * MIB;
        let unavailable = used + 268 * MIB;
        let mut target = ceiling;
        loop {
            let balloon = ceiling - target;
            let mem_available = mem_total.saturating_sub(balloon).saturating_sub(unavailable);
            let Some(next) = next_memory_target(sample(used, mem_total, mem_available, None), policy, target) else {
                break;
            };
            target = next;
        }
        let mem_available = mem_total.saturating_sub(ceiling - target).saturating_sub(unavailable);
        assert!(mem_available >= headroom, "MemAvailable settled at {} MiB", mem_available / MIB);
        assert!(mem_available < headroom + MEMORY_DEADBAND, "kept too much headroom: {} MiB", mem_available / MIB);
        // After a pressure growth with MemAvailable still at 0, do not shrink.
        assert_eq!(next_memory_target(sample(used, mem_total, 0, None), policy, target + MEMORY_GROW), None);
    }

    /// A ceiling below floor/headroom (e.g. a small KIRI_MEMORY_MIB) must
    /// clamp cleanly instead of panicking in `u64::clamp`.
    #[test]
    fn ceiling_below_floor_does_not_panic() {
        let small_ceiling = 128 * MIB;
        let small_total = 120 * MIB;
        for policy in [
            idle_policy(small_ceiling),
            active_policy(small_ceiling),
            BalloonPolicy { ceiling: small_ceiling, active_containers: 1, memory_min: u64::MAX },
        ] {
            assert_eq!(next_memory_target(sample(32 * MIB, small_total, 64 * MIB, Some(0)), policy, small_ceiling), None);
            assert_eq!(next_memory_target(sample(32 * MIB, small_total, 64 * MIB, None), policy, 0), Some(small_ceiling));
        }
        assert_eq!(next_memory_target(sample(0, 0, 0, None), idle_policy(0), 0), None);
        assert_eq!(next_memory_target(sample(0, 0, 0, None), active_policy(0), 0), None);
    }

    /// An older agent reporting neither `mem_used_kib` nor `mem_balloon_kib`
    /// derives `used` from `ceiling - target`. Under deflation lag (either
    /// after a fallback grow or after `grow_memory()`), repeated polls with
    /// `MemAvailable == 0` must not ratchet `target` toward `ceiling`, and
    /// under shrink lag it must not overshoot downward before inflation lands.
    #[test]
    fn legacy_fallback_does_not_ratchet_or_overshoot_under_lag() {
        let ceiling = 24 * GIB;
        let mem_total_kib = 24_656_160;
        let headroom = memory_headroom(ceiling);
        let policy = idle_policy(ceiling);
        let t0 = Instant::now();
        let legacy_stats = |mem_available_kib| kiri_proto::Stats {
            uptime_ns: 0,
            mem_total_kib,
            mem_available_kib,
            agent_rss_kib: 0,
            mem_used_kib: 0,
            mem_stall: 0,
            oom_kills: 0,
            mem_balloon_kib: None,
            mem_committed_kib: None,
        };

        // 1. Deflation lag after a fallback grow: grows once, then holds while
        //    MemAvailable stays 0 (or climbs partway during deflation).
        let mut state = BalloonState::default();
        let mut target = GIB;
        let st = legacy_stats(0);
        let used = estimate_used(&st, ceiling, target, 0);
        let first = state.next_target_at(&st, used, policy, target, false, t0);
        assert_eq!(first, Some(GIB + headroom));
        target = first.unwrap();
        for sec in 1..=20 {
            let used = estimate_used(&st, ceiling, target, 0);
            assert_eq!(state.next_target_at(&st, used, policy, target, false, t0 + Duration::from_secs(sec)), None);
        }
        // Partial deflation still below headroom does not double-grow.
        let partial = legacy_stats(GIB / 1024);
        let used = estimate_used(&partial, ceiling, target, 0);
        assert_eq!(state.next_target_at(&partial, used, policy, target, false, t0 + Duration::from_secs(21)), None);
        // Deflation recovers ample headroom, but target holds through SHRINK_COOLDOWN.
        let recovered = legacy_stats((3 * GIB) / 1024);
        let used = estimate_used(&recovered, ceiling, target, 0);
        assert_eq!(state.next_target_at(&recovered, used, policy, target, false, t0 + Duration::from_secs(22)), None);
        // After SHRINK_COOLDOWN + decay interval, gentle shrinking resumes.
        let used = estimate_used(&recovered, ceiling, target, 0);
        assert_eq!(
            state.next_target_at(&recovered, used, policy, target, false, t0 + SHRINK_COOLDOWN + WS_PEAK_DECAY_INTERVAL),
            Some(target - WS_PEAK_DECAY_STEP),
        );

        // 2. Deflation lag right after an external `grow_memory()` bump:
        //    zero additional fallback grows while MemAvailable remains 0.
        let mut state = BalloonState::default();
        let settled = legacy_stats(headroom / 1024);
        let base_target = 3 * GIB;
        let used = estimate_used(&settled, ceiling, base_target, 0);
        assert_eq!(state.next_target_at(&settled, used, policy, base_target, false, t0), None);
        let grown = base_target + MEMORY_GROW;
        for sec in 1..=10 {
            let used = estimate_used(&st, ceiling, grown, 0);
            assert_eq!(state.next_target_at(&st, used, policy, grown, sec == 1, t0 + Duration::from_secs(sec)), None);
        }

        // 3. Shrink lag: balloon has not inflated yet after a 128 MiB step,
        //    so MemAvailable stays at H + 128 MiB. Must hold until inflation
        //    lands instead of stepping past equilibrium into MemAvailable == 0.
        let mut state = BalloonState::default();
        let reserved = ceiling - mem_total_kib * 1024;
        let unavailable = 300 * MIB;
        let eq_target = reserved + unavailable + headroom;
        let start = eq_target + MEMORY_SHRINK_STEP;
        let high_avail = legacy_stats((headroom + MEMORY_SHRINK_STEP) / 1024);
        let used = estimate_used(&high_avail, ceiling, start, 0);
        let shrunk = state.next_target_at(&high_avail, used, policy, start, false, t0);
        assert_eq!(shrunk, Some(eq_target));
        // Two lagging polls before the balloon finishes inflating: no overshoot.
        for sec in 1..=2 {
            let used = estimate_used(&high_avail, ceiling, eq_target, 0);
            assert_eq!(state.next_target_at(&high_avail, used, policy, eq_target, false, t0 + Duration::from_secs(sec)), None);
        }
        // Once inflation catches up, MemAvailable settles at headroom.
        let used = estimate_used(&settled, ceiling, eq_target, 0);
        assert_eq!(state.next_target_at(&settled, used, policy, eq_target, false, t0 + Duration::from_secs(3)), None);
    }

    /// Regression for #891: on an 8 GiB VM running SQL Server (~1.05 GiB anon,
    /// ~0.35 GiB kernel/watermarks, ~2.0 GiB Committed_AS), the balloon must
    /// keep MemAvailable >= 2 GiB (avoiding SQL Server Error 701) while still
    /// returning >= 3.5 GiB to macOS.
    #[test]
    fn sql_server_8gib_keeps_mem_available_above_2gib() {
        let policy = active_policy(CEILING);
        let reserved = CEILING - MEM_TOTAL;
        let used = 1075 * MIB; // ~1.05 GiB AnonPages
        let unavailable = 1434 * MIB; // ~1.40 GiB (anon + kernel/watermarks)
        let committed = 2 * GIB;

        let mut state = BalloonState::default();
        let mut target = CEILING;
        let t0 = Instant::now();
        for sec in 0..180u64 {
            let balloon = CEILING - target;
            let mem_available = MEM_TOTAL.saturating_sub(balloon).saturating_sub(unavailable);
            let st = stats_sample(MEM_TOTAL, mem_available, used, Some(balloon), Some(committed));
            let est_used = estimate_used(&st, CEILING, target, 0);
            if let Some(next) = state.next_target_at(&st, est_used, policy, target, false, t0 + Duration::from_secs(sec)) {
                target = next;
            }
        }
        let balloon = CEILING - target;
        let mem_available = MEM_TOTAL.saturating_sub(balloon).saturating_sub(unavailable);
        let expected_want = unavailable + reserved + memory_headroom(CEILING);
        assert!(
            target.abs_diff(expected_want) < MEMORY_DEADBAND,
            "target settled at {} MiB, expected ~{} MiB",
            target / MIB,
            expected_want / MIB,
        );
        assert!(mem_available >= 2 * GIB, "SQL Server needs >= 2 GiB MemAvailable, got {} MiB", mem_available / MIB);
        assert!(balloon >= 3500 * MIB, "expected >= 3.5 GiB returned to macOS, got {} MiB", balloon / MIB);

        // Even with an older agent omitting Committed_AS, proportional H(8 GiB) = 2 GiB
        // still keeps MemAvailable >= 2 GiB.
        let target_no_commit = settle_guest_with(policy, MEM_TOTAL, used, unavailable, None);
        let avail_no_commit = MEM_TOTAL.saturating_sub(CEILING - target_no_commit).saturating_sub(unavailable);
        assert!(avail_no_commit >= 2 * GIB, "without Committed_AS, MemAvailable settled at {} MiB", avail_no_commit / MIB);
    }

    /// Unfaulted virtual `Committed_AS` (Go/V8/JVM arenas, per-thread malloc
    /// arenas and stacks) sits inside `MemAvailable` rather than inflating
    /// `target` above `U_live + H(C)` (#1083).
    #[test]
    fn sparse_committed_as_is_clamped_and_does_not_pin_ram() {
        for (ceiling, mem_total, used, unavailable) in [
            (4 * GIB, 4 * GIB - 96 * MIB, 256 * MIB, 356 * MIB),
            (8 * GIB, MEM_TOTAL, 256 * MIB, 356 * MIB),
            (8 * GIB, MEM_TOTAL, 4 * GIB, 4 * GIB + 256 * MIB),
            (12 * GIB, 12 * GIB - 208 * MIB, 6656 * MIB, 6912 * MIB),
            (12 * GIB, 12 * GIB - 208 * MIB, 8396 * MIB, 8652 * MIB),
            (24 * GIB, 24_656_160 * 1024, 256 * MIB, 356 * MIB),
        ] {
            let policy = active_policy(ceiling);
            let reserved = ceiling - mem_total;
            let expected_want = (unavailable + reserved + memory_headroom(ceiling)).clamp(policy.floor(), ceiling);
            for huge_commit in [25 * GIB, 100 * GIB, u64::MAX] {
                let target = settle_guest_with(policy, mem_total, used, unavailable, Some(huge_commit));
                assert!(
                    target.abs_diff(expected_want) < MEMORY_DEADBAND,
                    "ceiling {} GiB, used {} MiB: target {} MiB vs expected ~{} MiB",
                    ceiling / GIB,
                    used / MIB,
                    target / MIB,
                    expected_want / MIB,
                );
                assert!(target < ceiling, "ceiling {} GiB, used {} MiB must not pin 100% of RAM", ceiling / GIB, used / MIB);
            }
        }
    }

    /// Regression for #1083: on a 12 GiB VM running a multi-service Compose
    /// stack with large virtual `Committed_AS`, `KiriMemoryTarget` must deflate
    /// from the 12 GiB ceiling down to `U_live + 2 GiB` within 5 minutes of
    /// calm (both after a warm restart at ~6.5 GiB used and after a cold-compile
    /// spike up to the ceiling settling at ~8.2 GiB used), without thrashing,
    /// and must expand immediately on a renewed load spike.
    #[test]
    fn compose_stack_12gib_deflates_to_used_plus_headroom_and_regrows_on_spike() {
        let ceiling = 12 * GIB;
        let reserved = 208 * MIB;
        let mem_total = ceiling - reserved;
        let policy = BalloonPolicy { ceiling, active_containers: 35, memory_min: 0 };
        let headroom = memory_headroom(ceiling);
        assert_eq!(headroom, 2 * GIB);
        let huge_commit = Some(28 * GIB);

        // 1. Warm restart: ~6.5 GiB used, no spike above steady state.
        let warm_used = 6656 * MIB;
        let warm_unavail = warm_used + 200 * MIB;
        let mut state = BalloonState::default();
        let mut target = ceiling;
        let t0 = Instant::now();
        for sec in 0..120u64 {
            let balloon = ceiling - target;
            let avail = mem_total.saturating_sub(balloon).saturating_sub(warm_unavail);
            let st = stats_sample(mem_total, avail, warm_used, Some(balloon), huge_commit);
            if let Some(next) = state.next_target_at(&st, warm_used, policy, target, false, t0 + Duration::from_secs(sec)) {
                assert!(next < target, "warm deflation must be monotonic");
                target = next;
            }
        }
        let expected_warm = warm_unavail + reserved + headroom;
        assert!(
            target.abs_diff(expected_warm) < MEMORY_DEADBAND,
            "warm stack settled at {} MiB, expected ~{} MiB",
            target / MIB,
            expected_warm / MIB,
        );
        assert!(ceiling - target >= 3 * GIB, "expected >= 3 GiB reclaimed on warm stack, got {} MiB", (ceiling - target) / MIB);

        // 2. Cold-compile spike into `[ceiling - headroom, ceiling]` (u_live = 11.7 GiB
        //    for 30 s), then settling to ~8.2 GiB used for 5 minutes.
        let mut state = BalloonState::default();
        let mut target = ceiling;
        let spike_used = 11_400 * MIB;
        let spike_unavail = 11_700 * MIB;
        for sec in 0..30u64 {
            let avail = mem_total.saturating_sub(spike_unavail);
            let st = stats_sample(mem_total, avail, spike_used, Some(0), huge_commit);
            assert_eq!(state.next_target_at(&st, spike_used, policy, target, sec == 10, t0 + Duration::from_secs(sec)), None);
        }
        let calm_start = 30u64;
        let calm_used = 8396 * MIB; // ~8.2 GiB
        let calm_unavail = calm_used + 200 * MIB;
        // Holds ceiling through the 60 s cooldown after the last ceiling-band sample (t=29s).
        for sec in calm_start..(29 + 60) {
            let balloon = ceiling - target;
            let avail = mem_total.saturating_sub(balloon).saturating_sub(calm_unavail);
            let st = stats_sample(mem_total, avail, calm_used, Some(balloon), huge_commit);
            assert_eq!(
                state.next_target_at(&st, calm_used, policy, target, false, t0 + Duration::from_secs(sec)),
                None,
                "must hold ceiling during 60 s cooldown at t={sec}s",
            );
        }
        // Starts stepping down right at cooldown + 5 s (t=94s), proving ws_peak
        // was capped at ceiling - headroom rather than stalling above ceiling.
        let first_decay_sec = 29 + 60 + 5;
        {
            let balloon = ceiling - target;
            let avail = mem_total.saturating_sub(balloon).saturating_sub(calm_unavail);
            let st = stats_sample(mem_total, avail, calm_used, Some(balloon), huge_commit);
            let shrunk = state
                .next_target_at(&st, calm_used, policy, target, false, t0 + Duration::from_secs(first_decay_sec))
                .expect("must start stepping down right after 60 s cooldown + 5 s");
            assert_eq!(ceiling - shrunk, WS_PEAK_DECAY_STEP);
            target = shrunk;
        }
        // Continue to 5 minutes idle after compilation ended (t = calm_start + 300s):
        // monotonic deflation, zero grow reversals, settled at calm_unavail + reserved + headroom.
        for sec in (first_decay_sec + 1)..=(calm_start + 300) {
            let balloon = ceiling - target;
            let avail = mem_total.saturating_sub(balloon).saturating_sub(calm_unavail);
            let st = stats_sample(mem_total, avail, calm_used, Some(balloon), huge_commit);
            if let Some(next) = state.next_target_at(&st, calm_used, policy, target, false, t0 + Duration::from_secs(sec)) {
                assert!(next < target, "calm deflation must never thrash upward at t={sec}s");
                target = next;
            }
        }
        let expected_calm = calm_unavail + reserved + headroom;
        assert!(
            target.abs_diff(expected_calm) < MEMORY_DEADBAND,
            "cold-then-idle stack settled at {} MiB, expected ~{} MiB",
            target / MIB,
            expected_calm / MIB,
        );
        let calm_avail = mem_total.saturating_sub(ceiling - target).saturating_sub(calm_unavail);
        assert!(calm_avail >= headroom, "MemAvailable must stay >= 2 GiB, got {} MiB", calm_avail / MIB);

        // 3. Renewed load spike expands back to ceiling in a single poll.
        let balloon = ceiling - target;
        let spike2_avail = mem_total.saturating_sub(balloon).saturating_sub(spike_unavail);
        let st_spike2 = stats_sample(mem_total, spike2_avail, spike_used, Some(balloon), huge_commit);
        let regrown = state.next_target_at(&st_spike2, spike_used, policy, target, false, t0 + Duration::from_secs(calm_start + 301));
        assert_eq!(regrown, Some(ceiling));
    }

    /// Working-set peak `ws_peak` is held for `SHRINK_COOLDOWN` (60 s) after
    /// a new peak, grow, or `Event::Pressure`, and decays gently (<= 64 MiB
    /// per 5 s) afterward.
    #[test]
    fn working_set_peak_holds_for_shrink_cooldown_then_decays_gently() {
        let policy = active_policy(CEILING);
        let headroom = memory_headroom(CEILING);
        let reserved = CEILING - MEM_TOTAL;
        let mut state = BalloonState::default();
        let t0 = Instant::now();

        // 1. Spike working set: grows immediately and starts 60 s cooldown.
        let mut target = 5 * GIB;
        let spike_used = 4 * GIB;
        let spike_unavail = spike_used + 200 * MIB;
        let spike_balloon = CEILING - target;
        let spike_avail = MEM_TOTAL.saturating_sub(spike_balloon).saturating_sub(spike_unavail);
        assert!(spike_avail > 0);
        let spike_stats = stats_sample(MEM_TOTAL, spike_avail, spike_used, Some(spike_balloon), Some(spike_used));
        let grown = state.next_target_at(&spike_stats, spike_used, policy, target, false, t0).expect("must grow on spike");
        let expected_peak_target = spike_unavail + reserved + headroom;
        assert_eq!(grown, expected_peak_target);
        target = grown;

        // Workload drops sharply to 1 GiB while MemAvailable is plentiful.
        let low_used = GIB;
        let low_unavail = GIB + 100 * MIB;
        let poll_low = |state: &mut BalloonState, target: u64, pressure: bool, at: Instant| {
            let balloon = CEILING - target;
            let avail = MEM_TOTAL.saturating_sub(balloon).saturating_sub(low_unavail);
            let st = stats_sample(MEM_TOTAL, avail, low_used, Some(balloon), Some(low_used));
            state.next_target_at(&st, low_used, policy, target, pressure, at)
        };

        // Must NOT shrink at all during the 60 s cooldown.
        for sec in 1..=60 {
            assert_eq!(poll_low(&mut state, target, false, t0 + Duration::from_secs(sec)), None, "shrunk early at t={sec}s");
        }
        // Less than 5 s after cooldown ends: still no decay step yet.
        for sec in 61..=64 {
            assert_eq!(poll_low(&mut state, target, false, t0 + Duration::from_secs(sec)), None, "decayed early at t={sec}s");
        }
        // At 65 s (5 s after cooldown): decays by exactly 64 MiB (<= 64 MiB per 5 s).
        let after_first_decay = poll_low(&mut state, target, false, t0 + SHRINK_COOLDOWN + WS_PEAK_DECAY_INTERVAL)
            .expect("should begin gentle decay after cooldown + 5 s");
        assert_eq!(target - after_first_decay, WS_PEAK_DECAY_STEP);
        target = after_first_decay;

        // At 70 s: another 64 MiB step.
        let after_second_decay = poll_low(&mut state, target, false, t0 + SHRINK_COOLDOWN + 2 * WS_PEAK_DECAY_INTERVAL)
            .expect("second gentle decay step");
        assert_eq!(target - after_second_decay, WS_PEAK_DECAY_STEP);
        target = after_second_decay;

        // 2. External `grow_memory()` + `Event::Pressure` resets 60 s cooldown.
        let t_press = t0 + Duration::from_secs(72);
        target = (target + MEMORY_GROW).min(CEILING);
        assert_eq!(poll_low(&mut state, target, true, t_press), None);
        for sec in 1..=60 {
            assert_eq!(poll_low(&mut state, target, false, t_press + Duration::from_secs(sec)), None, "shrunk early after pressure at +{sec}s");
        }
        let decayed_after_pressure = poll_low(&mut state, target, false, t_press + SHRINK_COOLDOWN + WS_PEAK_DECAY_INTERVAL)
            .expect("should resume gentle decay after pressure cooldown");
        assert!(target - decayed_after_pressure <= WS_PEAK_DECAY_STEP);

        // 3. `Event::Pressure` when `target` is already at ceiling (no external
        //    target change) still holds ceiling for 60 s before decaying.
        let mut ceil_state = BalloonState::default();
        let mut ceil_target = CEILING;
        let t_ceil = Instant::now();
        assert_eq!(poll_low(&mut ceil_state, ceil_target, true, t_ceil), None);
        for sec in 1..=60 {
            assert_eq!(poll_low(&mut ceil_state, ceil_target, false, t_ceil + Duration::from_secs(sec)), None);
        }
        ceil_target = poll_low(&mut ceil_state, ceil_target, false, t_ceil + SHRINK_COOLDOWN + WS_PEAK_DECAY_INTERVAL)
            .expect("should gently decay from ceiling after 60 s pressure cooldown");
        assert_eq!(CEILING - ceil_target, WS_PEAK_DECAY_STEP);
    }

    /// Regression for #1319: a PSI stall only grows the balloon and restarts
    /// the cooldown when MemAvailable is under the headroom, and a stall
    /// inside `SHRINK_SETTLE` of a shrink step only counts when it is not mild
    /// (under the critical floor, half the headroom, or a full stall). The
    /// trigger also fires while a container's own limit or the shrink's own
    /// reclaim stalls a task, and growing then pins the target at the ceiling
    /// every 30-60 s.
    #[test]
    fn pressure_grows_only_when_mem_available_is_under_headroom_and_not_right_after_shrink() {
        use std::sync::atomic::Ordering;

        let dir = std::env::temp_dir().join(format!("kiri-balloon-pressure-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = boot_without_vm(&dir);
        let ceiling = 8 * GIB;
        engine.ceiling.store(ceiling, Ordering::Relaxed);
        *engine.memory_target.lock().unwrap_or_else(|e| e.into_inner()) = ceiling / 2;
        let target = || *engine.memory_target.lock().unwrap_or_else(|e| e.into_inner());
        let grows = || engine.pressure_events.load(Ordering::Acquire);
        let headroom = memory_headroom(ceiling);
        // Under the headroom, but well clear of the critical floor, so only
        // the settle window can hold it back.
        let mild = headroom - (256 * MIB);
        assert!(mild > PRESSURE_CRITICAL_AVAIL.max(headroom / 2));

        // Plenty available (the reported stack: ~4 GiB free on a 12 GiB
        // ceiling): no grow, no pressure tick.
        engine.on_event(LinkId::AGENT, Event::Pressure { mem_available_kib: (headroom + GIB) >> 10, mem_stall: 0 });
        assert_eq!(grows(), 0);
        assert_eq!(target(), ceiling / 2);

        // Not settling: a shortage under the headroom grows at once.
        engine.on_event(LinkId::AGENT, Event::Pressure { mem_available_kib: mild >> 10, mem_stall: 0 });
        assert_eq!(grows(), 1);

        // Right after a shrink step a mild stall is the shrink's own reclaim.
        *engine.last_shrink.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        engine.on_event(LinkId::AGENT, Event::Pressure { mem_available_kib: mild >> 10, mem_stall: 0 });
        assert_eq!(grows(), 1);
        if cfg!(target_os = "macos") {
            assert_eq!(target(), ceiling / 2 + MEMORY_GROW);
        }

        // A critical shortage grows even inside the settle window: with 128 KiB
        // left the OOM killer is a heartbeat away, and `Event::Pressure` exists
        // to beat the 1 s stats loop to it.
        engine.on_event(LinkId::AGENT, Event::Pressure { mem_available_kib: 128, mem_stall: 0 });
        assert_eq!(grows(), 2);

        // So does any full stall: the guest's own tasks are waiting, which the
        // balloon's shrink does not do.
        engine.on_event(LinkId::AGENT, Event::Pressure { mem_available_kib: mild >> 10, mem_stall: 2500 });
        assert_eq!(grows(), 3);

        // Once the settle window has passed, a mild stall counts again.
        *engine.last_shrink.lock().unwrap_or_else(|e| e.into_inner()) = None;
        engine.on_event(LinkId::AGENT, Event::Pressure { mem_available_kib: mild >> 10, mem_stall: 0 });
        assert_eq!(grows(), 4);
        if cfg!(target_os = "macos") {
            assert_eq!(target(), (ceiling / 2 + 4 * MEMORY_GROW).min(ceiling));
        }

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The settle-window exemption itself, without an `Engine`: under the
    /// headroom, a mild stall waits out `SHRINK_SETTLE`, a stall under the
    /// critical floor grows now, and so does any full stall.
    #[test]
    fn pressure_is_shortage_exempts_critical_shortages_from_the_shrink_settle() {
        let ceiling = 8 * GIB;
        let headroom = memory_headroom(ceiling);
        // `PRESSURE_CRITICAL_AVAIL` on a small ceiling, half the headroom on a
        // large one.
        assert_eq!(PRESSURE_CRITICAL_AVAIL.max(headroom / 2), headroom / 2);
        assert_eq!(PRESSURE_CRITICAL_AVAIL.max(memory_headroom(1 * GIB) / 2), PRESSURE_CRITICAL_AVAIL);

        // Plenty available is never a shortage, settling or not.
        assert!(!super::pressure_is_shortage(ceiling, headroom, 0, false));
        assert!(!super::pressure_is_shortage(ceiling, headroom + GIB, 0, false));

        // Under the headroom and not settling: short.
        assert!(super::pressure_is_shortage(ceiling, headroom - 1, 0, false));
        // Under the headroom but mild, settling: the shrink's own reclaim.
        assert!(!super::pressure_is_shortage(ceiling, headroom / 2 + 1, 0, true));
        // Below the critical floor, settling: short anyway.
        assert!(super::pressure_is_shortage(ceiling, headroom / 2 - 1, 0, true));
        // Exactly at a small ceiling's 256 MiB floor is still mild; a byte
        // under it is not.
        assert!(!super::pressure_is_shortage(1 * GIB, PRESSURE_CRITICAL_AVAIL, 0, true));
        assert!(super::pressure_is_shortage(1 * GIB, PRESSURE_CRITICAL_AVAIL - 1, 0, true));
        // A full stall, settling or not: short.
        assert!(super::pressure_is_shortage(ceiling, headroom / 2 + 1, 1, true));
    }

    /// Idle VMs (0 active containers) use the 256 MiB idle floor instead of
    /// the active container floor `(C / 4).max(1 GiB).min(C)`, and optional
    /// `memory_min_mib` in `vm.json` is honored and clamped to `0..=ceiling`.
    #[test]
    fn idle_zero_containers_uses_256mib_floor_and_honors_memory_min_mib() {
        assert_eq!(memory_floor(2 * GIB, 0, 0), MEMORY_FLOOR_IDLE);
        assert_eq!(memory_floor(2 * GIB, 1, 0), MEMORY_FLOOR_ACTIVE_MIN);
        assert_eq!(memory_floor(4 * GIB, 1, 0), GIB);
        assert_eq!(memory_floor(8 * GIB, 1, 0), 2 * GIB);
        assert_eq!(memory_floor(24 * GIB, 1, 0), 6 * GIB);
        assert_eq!(memory_floor(24 * GIB, 0, 0), MEMORY_FLOOR_IDLE);

        // 2 GiB VM: active floor holds 1 GiB; 0-container idle settles below 1 GiB.
        let two_gib = 2 * GIB;
        let two_gib_total = two_gib - 64 * MIB;
        let active_2g = settle_guest_with(active_policy(two_gib), two_gib_total, 64 * MIB, 128 * MIB, None);
        let idle_2g = settle_guest_with(idle_policy(two_gib), two_gib_total, 64 * MIB, 128 * MIB, None);
        assert_eq!(active_2g, GIB);
        assert!(idle_2g < GIB, "0-container 2 GiB VM should shrink below active 1 GiB floor, got {} MiB", idle_2g / MIB);

        // 24 GiB VM: active floor holds 6 GiB; 0-container idle shrinks well below 6 GiB.
        let ceiling_24g = 24 * GIB;
        let total_24g = 24_656_160 * 1024;
        let active_24g = settle_guest_with(active_policy(ceiling_24g), total_24g, 200 * MIB, 468 * MIB, None);
        let idle_24g = settle_guest_with(idle_policy(ceiling_24g), total_24g, 200 * MIB, 468 * MIB, None);
        assert_eq!(active_24g, 6 * GIB);
        assert!(idle_24g < 3 * GIB + 128 * MIB, "0-container 24 GiB VM should settle near ~3 GiB, got {} MiB", idle_24g / MIB);

        // Transitioning 0 -> 1 -> 0 containers on 24 GiB raises target to 6 GiB
        // while active and allows returning toward idle floor once stopped.
        let mut state = BalloonState::default();
        let t0 = Instant::now();
        let st_idle = stats_sample(total_24g, total_24g - (ceiling_24g - idle_24g) - 468 * MIB, 200 * MIB, Some(ceiling_24g - idle_24g), None);
        let raised = state.next_target_at(&st_idle, 200 * MIB, active_policy(ceiling_24g), idle_24g, false, t0);
        assert_eq!(raised, Some(6 * GIB));
        let st_after_exit = stats_sample(total_24g, total_24g - (ceiling_24g - 6 * GIB) - 468 * MIB, 200 * MIB, Some(ceiling_24g - 6 * GIB), None);
        let shrinking = state.next_target_at(&st_after_exit, 200 * MIB, idle_policy(ceiling_24g), 6 * GIB, false, t0 + Duration::from_secs(1));
        assert_eq!(shrinking, Some(6 * GIB - MEMORY_SHRINK_STEP));

        // Optional `memory_min_mib` in vm.json clamped to `0..=ceiling`.
        assert_eq!(memory_min_bytes_for(None, CEILING), 0);
        assert_eq!(memory_min_bytes_for(Some(0), CEILING), 0);
        assert_eq!(memory_min_bytes_for(Some(4096), CEILING), 4 * GIB);
        assert_eq!(memory_min_bytes_for(Some(16_384), CEILING), CEILING);
        assert_eq!(memory_min_bytes_for(Some(u64::MAX), CEILING), CEILING);

        let pinned_4g = BalloonPolicy { ceiling: CEILING, active_containers: 0, memory_min: memory_min_bytes_for(Some(4096), CEILING) };
        assert_eq!(settle_guest_with(pinned_4g, MEM_TOTAL, USED, 200 * MIB, None), 4 * GIB);
        let clamped_ceiling = BalloonPolicy { ceiling: CEILING, active_containers: 0, memory_min: memory_min_bytes_for(Some(16_384), CEILING) };
        assert_eq!(settle_guest_with(clamped_ceiling, MEM_TOTAL, USED, 200 * MIB, None), CEILING);
    }

    /// The VM's swap (#326): `KIRI_SWAP_MIB`, else `vm.json`, else 1 GiB
    /// as in Docker Desktop, never above the most Settings offers.
    #[test]
    fn swap_is_the_environment_then_the_setting_then_one_gib() {
        assert_eq!(swap_mib_for(None, None), 1024);
        assert_eq!(swap_mib_for(None, Some(0)), 0);
        assert_eq!(swap_mib_for(None, Some(4096)), 4096);
        assert_eq!(swap_mib_for(Some("512"), Some(4096)), 512);
        assert_eq!(swap_mib_for(Some(" 0 "), None), 0);
        assert_eq!(swap_mib_for(Some("lots"), Some(2048)), 2048, "an unreadable variable is ignored");
        assert_eq!(swap_mib_for(None, Some(1 << 30)), MAX_SWAP_MIB);
    }

    #[test]
    fn fast_cores_are_on_unless_turned_off() {
        assert!(fast_cores_for(None, None));
        assert!(!fast_cores_for(None, Some(false)));
        assert!(!fast_cores_for(Some("off"), Some(true)));
        assert!(fast_cores_for(Some("on"), Some(false)));
        assert!(!fast_cores_for(Some("bogus"), Some(false)));
        assert!(fast_cores_for(Some("bogus"), None));
    }

    /// `"balloon": false` in `vm.json` and `KIRI_NO_BALLOON=1` disable
    /// `vm.set_memory_target(...)` while keeping `vm.stats()` telemetry
    /// (`memory_used`, `mem_available_kib`, `memory_stall`, `oom_kills`) live.
    #[test]
    fn balloon_disabled_still_updates_stats_and_skips_target_updates() {
        // Config & environment precedence.
        assert!(balloon_enabled_for(None, None));
        assert!(balloon_enabled_for(None, Some(true)));
        assert!(!balloon_enabled_for(None, Some(false)));
        assert!(!balloon_enabled_for(Some("1"), None));
        assert!(!balloon_enabled_for(Some("1"), Some(true)));
        assert!(!balloon_enabled_for(Some("true"), Some(true)));
        assert!(balloon_enabled_for(Some("0"), Some(false)));
        assert!(balloon_enabled_for(Some("false"), Some(false)));
        assert!(balloon_enabled_for(Some(""), None));
        assert!(!balloon_enabled_for(Some(""), Some(false)));

        let dir = std::env::temp_dir().join(format!("kiri-balloon-disabled-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = boot_without_vm(&dir);
        let ceiling = CEILING;
        engine.ceiling.store(ceiling, std::sync::atomic::Ordering::Relaxed);
        *engine.memory_target.lock().unwrap_or_else(|e| e.into_inner()) = ceiling;

        let stats = kiri_proto::Stats {
            uptime_ns: 42,
            mem_total_kib: MEM_TOTAL / 1024,
            mem_available_kib: (MEM_TOTAL - 300 * MIB) / 1024,
            agent_rss_kib: 1024,
            mem_used_kib: (200 * MIB) / 1024,
            mem_stall: 125,
            oom_kills: 3,
            mem_balloon_kib: Some(0),
            mem_committed_kib: Some((256 * MIB) / 1024),
        };

        // Balloon disabled: telemetry updates, target stays at ceiling, callback skipped.
        let mut state = BalloonState::default();
        let mut applied = Vec::new();
        engine.record_balloon_stats(&mut state, &stats, 0, false, false, Instant::now(), |next| applied.push(next));
        assert!(applied.is_empty(), "balloon: false must skip set_memory_target");
        assert_eq!(*engine.memory_target.lock().unwrap_or_else(|e| e.into_inner()), ceiling);
        assert!(engine.memory_used() >= 200 * MIB);
        assert_eq!(engine.mem_available_kib.load(std::sync::atomic::Ordering::Relaxed), stats.mem_available_kib);
        assert_eq!(engine.memory_trouble(), (1.25, 3));

        // Balloon enabled: same stats shrink target by 128 MiB and invoke callback.
        engine.record_balloon_stats(&mut state, &stats, 0, false, true, Instant::now(), |next| applied.push(next));
        assert_eq!(applied, vec![ceiling - MEMORY_SHRINK_STEP]);
        assert_eq!(*engine.memory_target.lock().unwrap_or_else(|e| e.into_inner()), ceiling - MEMORY_SHRINK_STEP);

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regression for #1210: on a 6 GiB VM (`memory_mib = 6144`, `swap_mib = 3072`)
    /// with 15 idle containers, high virtual `Committed_AS`, ~2.1 GiB `AnonPages`,
    /// ~2.0 GiB `Cached`, ~3.0 GiB `MemAvailable` and 0.00 PSI, the balloon must
    /// deflate the host target below the ceiling (both straight from boot and
    /// after a startup pressure spike decays) while preserving H(6 GiB) = 1.5 GiB
    /// of `MemAvailable` headroom.
    #[test]
    fn fifteen_idle_containers_6gib_with_high_committed_as_and_zero_psi_shrinks_balloon() {
        let ceiling = 6144 * MIB;
        let mem_total = 6_148_012 * 1024;
        let reserved = ceiling - mem_total;
        let headroom = memory_headroom(ceiling);
        assert_eq!(headroom, 1536 * MIB);

        let policy = BalloonPolicy { ceiling, active_containers: 15, memory_min: 0 };
        let anon_used = 2_193_964 * 1024; // ~2142 MiB AnonPages from #1210
        // MemAvailable = 3,123,424 KiB with 0 balloon -> non-available portion of MemTotal.
        let unavailable = mem_total - 3_123_424 * 1024;
        let high_committed = Some(10 * GIB);

        // 1. Steady 15 idle containers starting at ceiling: shrinks down to U_live + H(6 GiB).
        let mut state = BalloonState::default();
        let mut target = ceiling;
        let t0 = Instant::now();
        for sec in 0..60u64 {
            let balloon = ceiling - target;
            let avail = mem_total.saturating_sub(balloon).saturating_sub(unavailable);
            let st = stats_sample(mem_total, avail, anon_used, Some(balloon), high_committed);
            let est_used = estimate_used(&st, ceiling, target, 0);
            let (next, _reason) = state.next_target_with_reason(&st, est_used, policy, target, false, t0 + Duration::from_secs(sec));
            if let Some(n) = next {
                assert!(n < target, "idle 15-container target must shrink monotonically at t={sec}s");
                target = n;
            }
        }
        let expected = unavailable + reserved + headroom;
        assert!(
            target.abs_diff(expected) < MEMORY_DEADBAND,
            "target settled at {} MiB, expected ~{} MiB",
            target / MIB,
            expected / MIB,
        );
        assert!(ceiling - target >= 1400 * MIB, "expected >= 1.4 GiB ballooned, got {} MiB", (ceiling - target) / MIB);
        let settled_balloon = ceiling - target;
        let settled_avail = mem_total.saturating_sub(settled_balloon).saturating_sub(unavailable);
        assert!(settled_avail >= headroom, "MemAvailable fell below H(6 GiB): {} MiB", settled_avail / MIB);

        // Next idle poll reports LiveUsage reason with zero movement, and a small
        // deadband wobble in usage during reclaim must not flap to WsDecay/Cooldown.
        let st_settled = stats_sample(mem_total, settled_avail, anon_used, Some(settled_balloon), high_committed);
        let (next, reason) = state.next_target_with_reason(&st_settled, anon_used, policy, target, false, t0 + Duration::from_secs(61));
        assert_eq!(next, None);
        assert_eq!(reason, BalloonReason::LiveUsage);

        let wobble_used = anon_used.saturating_sub(12 * MIB);
        let st_wobble = stats_sample(mem_total, settled_avail + 12 * MIB, wobble_used, Some(settled_balloon), high_committed);
        let (wobble_next, wobble_reason) = state.next_target_with_reason(&st_wobble, wobble_used, policy, target, false, t0 + Duration::from_secs(62));
        assert_eq!(wobble_next, None);
        assert_eq!(wobble_reason, BalloonReason::LiveUsage);

        // 2. Startup spike + Event::Pressure pinning at ceiling, then idle for 30 minutes
        //    with 0.00 PSI: holds 60 s cooldown, decays gently via WsDecay, and settles
        //    near expected rather than staying pinned at 6144 MiB.
        let mut spike_state = BalloonState::default();
        let mut spike_target = ceiling;
        let st_boot_pressure = stats_sample(mem_total, mem_total - unavailable, anon_used, Some(0), high_committed);
        let (n0, r0) = spike_state.next_target_with_reason(&st_boot_pressure, anon_used, policy, spike_target, true, t0);
        assert_eq!(n0, None);
        assert_eq!(r0, BalloonReason::PsiStall);

        let mut saw_ws_decay = false;
        for sec in 1..1800u64 {
            let balloon = ceiling - spike_target;
            let avail = mem_total.saturating_sub(balloon).saturating_sub(unavailable);
            let st = stats_sample(mem_total, avail, anon_used, Some(balloon), high_committed);
            let (next, reason) = spike_state.next_target_with_reason(&st, anon_used, policy, spike_target, false, t0 + Duration::from_secs(sec));
            if sec < 60 {
                assert_eq!(next, None, "must hold ceiling during 60 s cooldown at t={sec}s");
                assert_eq!(reason, BalloonReason::Cooldown);
            }
            if reason == BalloonReason::WsDecay {
                saw_ws_decay = true;
            }
            if let Some(n) = next {
                assert!(n < spike_target, "post-cooldown deflation must never thrash upward at t={sec}s");
                spike_target = n;
            }
        }
        assert!(saw_ws_decay, "expected WsDecay phase after cooldown");
        assert!(
            spike_target.abs_diff(expected) < MEMORY_DEADBAND,
            "post-spike 30m idle target settled at {} MiB, expected ~{} MiB",
            spike_target / MIB,
            expected / MIB,
        );
        assert_eq!(spike_state.reason(), Some(BalloonReason::LiveUsage));
    }

    /// Regression for #988, #1083, and #1210 OOM-protection invariants:
    /// PSI stalls grow immediately and refresh cooldown; active demand growth
    /// and deflation lag never shrink into OOM; `memory_min_mib`, active floor,
    /// and idle floor are enforced and labelled accurately.
    #[test]
    fn balloon_oom_protection_invariants_hold_across_pressure_growth_and_floors() {
        let ceiling = 6144 * MIB;
        let mem_total = 6_148_012 * 1024;
        let reserved = ceiling - mem_total;
        let headroom = memory_headroom(ceiling);
        let policy = BalloonPolicy { ceiling, active_containers: 15, memory_min: 0 };
        let t0 = Instant::now();

        // 1. Pressure spike from settled target grows immediately and holds cooldown.
        let mut state = BalloonState::default();
        let shrunk_target = 3500 * MIB;
        let grown = shrunk_target + MEMORY_GROW;
        let low_avail = 128 * MIB;
        let st_press = stats_sample(mem_total, low_avail, 2000 * MIB, Some(ceiling - shrunk_target), Some(8 * GIB));
        let (next, reason) = state.next_target_with_reason(&st_press, 2000 * MIB, policy, grown, true, t0);
        assert!(next.is_some_and(|n| n > grown), "high demand after grow must continue growing to ceiling");
        assert_eq!(reason, BalloonReason::PsiStall);

        // While balloon is still deflating (MemAvailable < headroom), target never shrinks.
        let calm_used = 1500 * MIB;
        let lag_balloon = ceiling - 2500 * MIB;
        let st_lag = stats_sample(mem_total, 256 * MIB, calm_used, Some(lag_balloon), Some(8 * GIB));
        let mut lag_state = BalloonState::default();
        let (lag_next, lag_reason) = lag_state.next_target_with_reason(&st_lag, calm_used, policy, 4500 * MIB, false, t0);
        assert_eq!(lag_next, None, "must never shrink while MemAvailable < headroom");
        assert_eq!(lag_reason, BalloonReason::DeflationLag);

        // 2. Active demand pushing U_live + H(C) >= ceiling pins at ceiling with Ceiling reason.
        let heavy_used = 4800 * MIB;
        let heavy_unavail = heavy_used + 200 * MIB;
        let st_heavy = stats_sample(mem_total, mem_total - heavy_unavail, heavy_used, Some(0), Some(12 * GIB));
        let mut ceil_state = BalloonState::default();
        let (ceil_next, ceil_reason) = ceil_state.next_target_with_reason(&st_heavy, heavy_used, policy, ceiling, false, t0);
        assert_eq!(ceil_next, None);
        assert_eq!(ceil_reason, BalloonReason::Ceiling);

        // Growing from shrunk target due to live demand uses DemandGrowth.
        let st_grow = stats_sample(mem_total, mem_total.saturating_sub(ceiling - 3 * GIB).saturating_sub(heavy_unavail), heavy_used, Some(ceiling - 3 * GIB), Some(12 * GIB));
        let mut grow_state = BalloonState::default();
        let (grow_next, grow_reason) = grow_state.next_target_with_reason(&st_grow, heavy_used, policy, 3 * GIB, false, t0);
        assert_eq!(grow_next, Some(ceiling));
        assert_eq!(grow_reason, BalloonReason::DemandGrowth);

        // 3. Active floor (on >= 12 GiB VMs where C/4 > 2 GiB headroom), 0-container
        //    release below active floor, and configured memory_min_mib report accurate reasons.
        let small_used = 128 * MIB;
        let small_unavail = 200 * MIB;
        let ceiling_12g = 12 * GIB;
        let total_12g = ceiling_12g - 208 * MIB;
        let active_policy_12g = BalloonPolicy { ceiling: ceiling_12g, active_containers: 15, memory_min: 0 };
        let active_floor_12g = memory_floor(ceiling_12g, 15, 0);
        assert_eq!(active_floor_12g, 3 * GIB);
        let st_active_floor = stats_sample(total_12g, total_12g - (ceiling_12g - active_floor_12g) - small_unavail, small_used, Some(ceiling_12g - active_floor_12g), None);
        let mut af_state = BalloonState::default();
        assert_eq!(
            af_state.next_target_with_reason(&st_active_floor, small_used, active_policy_12g, active_floor_12g, false, t0),
            (None, BalloonReason::ActiveFloor),
        );

        let idle_policy_12g = BalloonPolicy { ceiling: ceiling_12g, active_containers: 0, memory_min: 0 };
        let mut if_state = BalloonState::default();
        let (idle_next, idle_reason) = if_state.next_target_with_reason(&st_active_floor, small_used, idle_policy_12g, active_floor_12g, false, t0);
        assert_eq!(idle_next, Some(active_floor_12g - MEMORY_SHRINK_STEP));
        assert_eq!(idle_reason, BalloonReason::Reclaim);

        let min_4g = 4096 * MIB;
        let min_policy = BalloonPolicy { ceiling, active_containers: 15, memory_min: min_4g };
        let st_min = stats_sample(mem_total, mem_total - (ceiling - min_4g) - small_unavail, small_used, Some(ceiling - min_4g), None);
        let mut min_state = BalloonState::default();
        assert_eq!(
            min_state.next_target_with_reason(&st_min, small_used, min_policy, min_4g, false, t0),
            (None, BalloonReason::MemoryMin),
        );
        let _ = (reserved, headroom);
    }

    /// Regression for #1210: balloon telemetry updates (`balloon_bytes`,
    /// `committed_bytes`, `reason`) and change-driven/rate-limited logging do
    /// not spam logs across steady idle intervals.
    #[test]
    fn balloon_diagnostic_logging_tracks_reasons_without_spam() {
        let t0 = Instant::now();
        // Boot never logs; initial transition logs once.
        assert!(!should_log_balloon(None, BalloonReason::Boot, 6 * GIB, t0));
        assert!(should_log_balloon(None, BalloonReason::Reclaim, 6 * GIB - MEMORY_SHRINK_STEP, t0));

        // Same reason and target never re-logs over 30+ minutes of idle ticks.
        let settled = Some(BalloonLogSnapshot { reason: BalloonReason::LiveUsage, target: 4608 * MIB, at: t0 });
        for mins in 1..=60u64 {
            assert!(!should_log_balloon(settled, BalloonReason::LiveUsage, 4608 * MIB, t0 + Duration::from_secs(mins * 60)));
        }

        // Reason transition logs immediately.
        assert!(should_log_balloon(settled, BalloonReason::PsiStall, 4608 * MIB, t0 + Duration::from_secs(1)));

        // Repeated at-ceiling PsiStall ticks with unchanged target do not spam.
        let at_stall = Some(BalloonLogSnapshot { reason: BalloonReason::PsiStall, target: 6 * GIB, at: t0 });
        assert!(!should_log_balloon(at_stall, BalloonReason::PsiStall, 6 * GIB, t0 + Duration::from_secs(5)));

        // Target growth logs immediately even with same reason.
        let growing = Some(BalloonLogSnapshot { reason: BalloonReason::DemandGrowth, target: 4 * GIB, at: t0 });
        assert!(should_log_balloon(growing, BalloonReason::DemandGrowth, 5 * GIB, t0 + Duration::from_secs(1)));

        // Stepping down under the same reason rate-limits logs to >= 1 GiB step or >= 30 s.
        let reclaiming = Some(BalloonLogSnapshot { reason: BalloonReason::Reclaim, target: 6 * GIB, at: t0 });
        assert!(!should_log_balloon(reclaiming, BalloonReason::Reclaim, 6 * GIB - MEMORY_SHRINK_STEP, t0 + Duration::from_secs(1)));
        assert!(should_log_balloon(reclaiming, BalloonReason::Reclaim, 6 * GIB - BALLOON_LOG_STEP, t0 + Duration::from_secs(8)));
        assert!(should_log_balloon(reclaiming, BalloonReason::Reclaim, 6 * GIB - MEMORY_SHRINK_STEP, t0 + BALLOON_LOG_INTERVAL));

        // Engine integration: record_balloon_stats populates memory_status() and memory_available_bytes().
        let dir = std::env::temp_dir().join(format!("kiri-balloon-telemetry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = boot_without_vm(&dir);
        let ceiling = 6144 * MIB;
        let mem_total = 6_148_012 * 1024;
        engine.ceiling.store(ceiling, std::sync::atomic::Ordering::Relaxed);
        *engine.memory_target.lock().unwrap_or_else(|e| e.into_inner()) = ceiling;

        let mut state = BalloonState::default();
        let st = stats_sample(mem_total, 3_123_424 * 1024, 2_193_964 * 1024, Some(0), Some(10 * GIB));
        let mut applied = Vec::new();
        engine.record_balloon_stats(&mut state, &st, 15, false, true, t0, |n| applied.push(n));
        assert_eq!(applied, vec![ceiling - MEMORY_SHRINK_STEP]);
        assert!(
            engine.last_shrink.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            "a shrink step arms the settle window"
        );
        let status = engine.memory_status();
        assert_eq!(status.reason, Some(BalloonReason::Reclaim));
        assert_eq!(status.balloon_bytes, Some(0));
        assert_eq!(status.committed_bytes, Some(10 * GIB));
        assert_eq!(engine.memory_available_bytes(), 3_123_424 * 1024);

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod k8s_range_tests {
    #[test]
    fn only_the_clusters_pod_and_service_ranges_can_be_forwarded() {
        assert!(super::in_k8s_ranges([10, 43, 42, 10]));
        assert!(super::in_k8s_ranges([10, 42, 0, 17]));
        assert!(!super::in_k8s_ranges([10, 44, 0, 1]));
        assert!(!super::in_k8s_ranges([172, 17, 0, 4]));
        assert!(!super::in_k8s_ranges([127, 0, 0, 1]));
        assert!(!super::in_k8s_ranges([192, 168, 64, 1]));
    }
}

/// Docker's `CloseMonitorChannel`: the monitor stops, and a container whose
/// monitor has stopped reads as unhealthy.
fn close_monitor(h: &mut HealthRun) {
    if h.monitoring {
        h.monitoring = false;
        h.epoch += 1;
        h.health.status = super::health::UNHEALTHY.into();
    }
}

/// Mounts and flags carried on a guest `Copy` frame. Archive ops (`IN`, `OUT`,
/// `STAT`) carry the container's mounts (revalidated and with refreshed bind
/// sources) and `READONLY_ROOTFS` for `IN`; `EXPORT`, `DIFF`, `COMMIT` and
/// `UPPER` operate on the container's rootfs/layer alone, without mounts.
fn copy_mounts_and_flags(engine: &Engine, spec: &Spec, op: u8, flags: u32) -> Result<(Vec<String>, u32), Error> {
    if !matches!(op, kiri_proto::copy_op::IN | kiri_proto::copy_op::OUT | kiri_proto::copy_op::STAT) {
        return Ok((Vec::new(), flags));
    }
    let mounts = super::api::revalidate_and_refresh_mounts(engine, &spec.mounts, &spec.mount_info, !spec.mount_label.is_empty(), spec.owner.is_some())?;
    let flags = if op == kiri_proto::copy_op::IN && spec.readonly_rootfs {
        flags | kiri_proto::copy_flags::READONLY_ROOTFS
    } else {
        flags
    };
    Ok((mounts, flags))
}

pub(super) fn error_text(e: &Error) -> String {
    match e {
        Error::NotFound(m) | Error::Conflict(m) | Error::BadRequest(m) | Error::Unauthorized(m) | Error::Forbidden(m) => m.clone(),
        Error::Io(e) => kiri_proto::fmt_err_chain(e),
    }
}

/// The longest a daemon shutdown waits for one container, whatever its
/// `--stop-timeout` says.
const SHUTDOWN_WAIT_CAP: Duration = Duration::from_secs(120);

/// Who stops every container: the daemon shutting down (each wait capped,
/// no events), or Kiri's Stop (`docker stop`'s waits and events).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stopping {
    Shutdown,
    Engine,
}

impl Engine {
    /// How long `docker stop` waits when the request does not say: the
    /// container's `--stop-timeout`, else 10 s.
    pub fn stop_timeout(&self, key: &str) -> Duration {
        stop_wait(self.with(key, |c| c.spec.stop_timeout).ok().flatten().unwrap_or(DEFAULT_STOP_TIMEOUT))
    }

    /// Daemon shutdown and Kiri's Stop: every running container gets its
    /// stop signal and its own stop timeout, as `docker stop` would, then
    /// SIGKILL, all at once. Returns the ones still running after SIGKILL.
    fn stop_together(&self, vm: &ContainerLink, ids: &[String], how: Stopping) -> Vec<String> {
        let engine = how == Stopping::Engine;
        let t0 = std::time::Instant::now();
        let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        self.note_stopping_op(&id_refs);
        // (id, when to SIGKILL it, when it was SIGKILLed)
        let mut pending: Vec<(String, std::time::Instant, Option<std::time::Instant>)> = Vec::new();
        for id in ids {
            let Some((sig, secs)) = self.lock().containers.get(id).map(|c| (c.spec.stop_signal.unwrap_or(libc::SIGTERM as u32), c.spec.stop_timeout.unwrap_or(DEFAULT_STOP_TIMEOUT)))
            else {
                continue;
            };
            self.thaw_for_signal(id);
            if engine {
                self.emit_container("kill", id, &[("signal", sig.to_string())]);
            }
            let _ = vm.kill(id, sig);
            let wait = if engine { stop_wait(secs) } else { stop_wait(secs).min(SHUTDOWN_WAIT_CAP) };
            pending.push((id.clone(), t0 + wait, None));
        }
        // A SIGKILLed container's exit is quick; don't hang on one that
        // isn't. Kiri's Stop waits as long as `docker stop` does.
        let grace = if engine { Duration::from_secs(10) } else { Duration::from_secs(2) };
        let mut exited = Vec::new();
        let mut st = self.lock();
        loop {
            let now = std::time::Instant::now();
            pending.retain(|(id, _, _)| {
                let running = st.containers.get(id).is_some_and(|c| c.status == Status::Running);
                if !running {
                    exited.push(id.clone());
                }
                running
            });
            for (id, deadline, killed) in &mut pending {
                if *deadline <= now && killed.is_none() {
                    let _ = vm.kill(id, libc::SIGKILL as u32);
                    *killed = Some(now);
                }
            }
            if pending.iter().all(|(_, _, k)| k.is_some_and(|k| now.duration_since(k) > grace)) {
                break;
            }
            let next = pending.iter().filter(|(_, _, k)| k.is_none()).map(|(_, d, _)| d.saturating_duration_since(now)).min().unwrap_or(Duration::from_millis(100));
            st = self.changed.wait_timeout(st, next.clamp(Duration::from_millis(10), Duration::from_millis(250))).unwrap_or_else(|e| e.into_inner()).0;
        }
        drop(st);
        if engine {
            for id in &exited {
                self.emit_container("stop", id, &[]);
            }
        }
        pending.into_iter().map(|(id, _, _)| id).collect()
    }

    /// `State.Health` of a container with a healthcheck.
    pub fn health(&self, id: &str) -> Option<super::health::Health> {
        self.lock().health.get(id).map(|h| h.health.clone())
    }

    /// Health status by container id, for `docker ps`.
    pub fn health_statuses(&self) -> HashMap<String, super::health::Health> {
        self.lock().health.iter().map(|(id, h)| (id.clone(), h.health.clone())).collect()
    }

    /// Docker's `initHealthMonitor` at every start: status back to
    /// starting, failing streak 0, the log kept, and a monitor probing.
    fn health_start(&self, id: &str) {
        {
            let mut st = self.lock();
            let wanted = st.containers.get(id).is_some_and(|c| c.spec.healthcheck.as_ref().and_then(|h| h.probe(&c.spec.shell)).is_some());
            if !wanted {
                return;
            }
            let run = st.health.entry(id.to_owned()).or_default();
            close_monitor(run);
            run.health.status = super::health::STARTING.into();
            run.health.failing_streak = 0;
        }
        self.health_resume(id);
    }

    /// Docker's `updateHealthMonitor`: a monitor while the container runs
    /// unpaused (after `unpause`, its status stays until the next probe).
    fn health_resume(&self, id: &str) {
        let Some(me) = self.me.get().and_then(Weak::upgrade) else { return };
        let epoch = {
            let mut st = self.lock();
            let wanted = st
                .containers
                .get(id)
                .is_some_and(|c| c.status == Status::Running && !c.paused && c.spec.healthcheck.as_ref().and_then(|h| h.probe(&c.spec.shell)).is_some());
            let Some(run) = st.health.get_mut(id) else { return };
            if !wanted || run.monitoring {
                return;
            }
            run.monitoring = true;
            run.epoch += 1;
            run.epoch
        };
        let id = id.to_owned();
        let spawned = std::thread::Builder::new().name("kiri-health".into()).spawn(move || me.monitor(&id, epoch));
        if let Err(e) = spawned {
            crate::diag::error!("healthcheck not started", error = e);
        }
    }

    /// Probes a container every interval until its monitor is stopped
    /// (exit, pause, removal: `epoch` moves on).
    fn monitor(&self, id: &str, epoch: u64) {
        let current = |st: &State| st.health.get(id).is_some_and(|h| h.epoch == epoch);
        loop {
            let (check, argv, cwd, user, started, wait) = {
                let st = self.lock();
                let (Some(c), Some(run)) = (st.containers.get(id), st.health.get(id)) else { return };
                if run.epoch != epoch {
                    return;
                }
                let Some(check) = c.spec.healthcheck.clone() else { return };
                let Some(argv) = check.probe(&c.spec.shell) else { return };
                let started = c.started.unwrap_or_else(SystemTime::now);
                let since = started.elapsed().unwrap_or_default();
                let wait = run.health.next_wait(since, &check);
                (check, argv, c.spec.cwd.clone(), c.spec.user.clone(), started, wait)
            };
            let deadline = std::time::Instant::now() + wait;
            {
                let mut st = self.lock();
                loop {
                    if !current(&st) {
                        return;
                    }
                    let left = deadline.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    st = self.changed.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0;
                }
            }
            let start = SystemTime::now();
            let (exit_code, output) = self.probe(id, argv, cwd, user, check.timeout());
            let end = SystemTime::now();
            let changed = {
                let mut st = self.lock();
                let auto_remove = st.containers.get(id).is_some_and(|c| c.spec.auto_remove);
                let Some(run) = st.health.get_mut(id).filter(|h| h.epoch == epoch) else { return };
                // Stopped meanwhile: Docker drops the result.
                let before = run.health.status.clone();
                let since = start.duration_since(started).unwrap_or_default();
                let probe = super::health::Probe { start: super::time::rfc3339(start), end: super::time::rfc3339(end), exit_code, output };
                run.health.record(probe, since, &check);
                (run.health.status != before).then(|| (run.health.status.clone(), auto_remove))
            };
            if let Some((status, auto_remove)) = changed {
                self.changed.notify_all();
                self.emit_container(&format!("health_status: {status}"), id, &[]);
                if !auto_remove {
                    self.save();
                }
            }
        }
    }

    /// One healthcheck probe: an exec in the container, as Docker runs it
    /// (the container's user and working directory, no terminal). Returns
    /// the exit code (-1 when it could not run or timed out) and output.
    fn probe(&self, id: &str, argv: Vec<String>, cwd: String, user: String, timeout: Duration) -> (i64, String) {
        use super::health::{OUTPUT_LIMIT, cap_output, go_duration};
        let config = ExecConfig { console_size: None, argv, env: Vec::new(), cwd, user, tty: false, stdin: false, privileged: false, internal: false, caps: None, report: false };
        let exec_id = match self.exec_create(id, config) {
            Ok(e) => e,
            Err(e) => return (-1, error_text(&e)),
        };
        let rx = match self.exec_start(&exec_id) {
            Ok((_, rx)) => rx,
            Err(e) => {
                self.lock().execs.remove(&exec_id);
                return (-1, error_text(&e));
            }
        };
        let deadline = std::time::Instant::now() + timeout;
        let mut out = Vec::new();
        let mut timed_out = false;
        loop {
            match rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
                Ok((_, data)) => {
                    // One byte past the limit is enough to know it was cut.
                    let room = (OUTPUT_LIMIT + 1).saturating_sub(out.len());
                    out.extend_from_slice(&data[..data.len().min(room)]);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    timed_out = true;
                    break;
                }
            }
        }
        if timed_out {
            // Not left running: probes would pile up in a stuck container.
            if let Some(vm) = self.awake_container_link(id) {
                let _ = vm.kill(&exec_id, libc::SIGKILL as u32);
            }
            let until = std::time::Instant::now() + Duration::from_secs(5);
            while rx.recv_timeout(until.saturating_duration_since(std::time::Instant::now())).is_ok() {}
        }
        let code = self.with_exec(&exec_id, |e| e.exit_code).ok().flatten();
        self.lock().execs.remove(&exec_id);
        if timed_out {
            return (-1, format!("Health check exceeded timeout ({})", go_duration(timeout)));
        }
        (code.map_or(-1, i64::from), cap_output(&out))
    }
}

#[cfg(test)]
mod vm_recovery_tests {
    use super::*;

    /// Run only in an isolated HOME and KIRI_DATA_DIR containing an Alpine
    /// image and no containers, with a signed test binary and guest assets.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires an isolated store, signed binary and a real VM"]
    fn vm_loss_live_recovers_without_a_request() {
        assert_eq!(std::env::var("KIRI_LIVE_VM_RECOVERY").as_deref(), Ok("1"));
        let root = PathBuf::from(std::env::var_os("KIRI_DATA_DIR").expect("isolated KIRI_DATA_DIR"));
        let records = root.join("containers.json");
        if records.exists() {
            let saved: Vec<Saved> = serde_json::from_slice(&std::fs::read(records).unwrap()).unwrap();
            assert!(saved.is_empty(), "the live test requires an empty container store");
        }
        let store = Store::open(&root).unwrap();
        let image = store.images().unwrap().into_iter().find(|i| i.name == "alpine:latest").expect("pull alpine:latest into the isolated store first");
        let engine = Engine::boot(store).unwrap();
        let mut ids = Vec::new();
        for (name, policy) in [(crate::k8s::NAME, "always"), ("live-unless", "unless-stopped"), ("live-no", "no"), ("live-stopped", "unless-stopped"), ("live-failure", "on-failure")] {
            let spec: Spec = serde_json::from_value(serde_json::json!({
                "image": image.name, "image_id": image.digest, "entrypoint": [], "cmd": ["sleep", "600"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false,
                "privileged": name == crate::k8s::NAME,
                "network_mode": if name == crate::k8s::NAME { "bridge" } else { "none" },
                "labels": if name == crate::k8s::NAME { serde_json::json!({"dev.kiri.k8s": "true"}) } else { serde_json::json!({}) },
                "restart": {"name": policy, "max_retries": 0}
            })).unwrap();
            let id = engine.create(Some(name.into()), spec, &image).unwrap();
            engine.start(&id).unwrap();
            ids.push(id);
        }
        engine.stop(&ids[3], Duration::ZERO).unwrap();
        for count in 1..=2 {
            let shared = engine.k8s_forward([10, 42, 0, 2], 8080).unwrap();
            let vm = engine.awake().unwrap();
            assert!(!vm.wait_stopped(Duration::ZERO), "force-stop this test's VM");
            drop(vm);
            let until = std::time::Instant::now() + Duration::from_secs(10);
            let mut st = engine.lock();
            while !ids[..2].iter().all(|id| st.containers[id].status == Status::Running && st.containers[id].restart_count == count) {
                let left = until.saturating_duration_since(std::time::Instant::now());
                assert!(!left.is_zero(), "policy containers stayed down without a new VM request");
                st = engine.changed.wait_timeout(st, left.min(Duration::from_millis(100))).unwrap().0;
            }
            for id in &ids[2..] {
                assert_eq!(st.containers[id].status, Status::Exited);
                assert_eq!(st.containers[id].restart_count, 0);
            }
            assert!(engine.k8s_fwd.lock().unwrap().is_empty(), "VM loss must release old Kubernetes shares");
            let _rebound = std::net::TcpListener::bind(("127.0.0.1", shared)).expect("the old share's listening socket must be released");
            println!("PASS: actual VM loss {count} recovered without a boot request; RestartCount={count}; excluded policies stayed down");
        }
        // A layer blob missing on the host fails that send alone: nothing
        // was sent yet, so the VM and its containers carry on.
        {
            let vm = engine.awake().unwrap();
            let missing = root.join("retirement-missing.blob");
            assert!(vm.send_layer("sha256:0000000000000000000000000000000000000000000000000000000000000000", "", &missing).is_err());
            assert!(!vm.is_disconnected(), "a missing blob must not cost the VM");
            assert!(vm.stats().is_ok(), "the link still answers after a missing blob");
            println!("PASS: missing layer blob fails before the header; the VM carries on");
        }
        for (fault, count) in [("truncated", 3)] {
            let mut canceled = Vec::new();
            for action in ["stop", "kill", "remove"] {
                let mut spec = engine.with(&ids[1], |c| c.spec.clone()).unwrap();
                spec.restart.name = "always".into();
                let id = engine.create(Some(format!("retire-{fault}-{action}")), spec, &image).unwrap();
                engine.start(&id).unwrap();
                canceled.push(id);
            }
            let old = engine.awake().unwrap();
            let held = old.hold_retirement();
            let attempts = engine.boot_attempts.load(std::sync::atomic::Ordering::SeqCst);
            let blob = root.join(format!("retirement-{fault}.blob"));
            if fault == "truncated" {
                std::fs::write(&blob, b"").unwrap();
            }
            assert!(old.interrupted_layer(&blob).is_err());
            let _ = old.is_lost();
            let requested_engine = engine.clone();
            let (sent, received) = std::sync::mpsc::channel();
            let request = std::thread::spawn(move || sent.send(requested_engine.vm()).unwrap());
            assert!(received.recv_timeout(Duration::from_millis(200)).is_err(), "fallback must wait for retirement");
            assert_eq!(engine.boot_attempts.load(std::sync::atomic::Ordering::SeqCst), attempts, "neither recovery nor fallback may open replacement storage before retirement");
            let stopping = std::time::Instant::now();
            engine.stop(&canceled[0], Duration::ZERO).unwrap();
            engine.kill(&canceled[1], libc::SIGKILL as u32).unwrap();
            engine.remove(&canceled[2], false, false).unwrap();
            assert!(stopping.elapsed() < Duration::from_secs(2), "retirement must not hold container lifecycle locks");
            drop(held);
            let replacement = received.recv_timeout(Duration::from_secs(15)).unwrap().unwrap();
            request.join().unwrap();
            let until = std::time::Instant::now() + Duration::from_secs(15);
            let mut st = engine.lock();
            while !ids[..2].iter().all(|id| st.containers[id].status == Status::Running && st.containers[id].restart_count == count) {
                let left = until.saturating_duration_since(std::time::Instant::now());
                assert!(!left.is_zero(), "retirement must allow recovery after confirmed stop");
                st = engine.changed.wait_timeout(st, left.min(Duration::from_millis(100))).unwrap().0;
            }
            assert!(st.containers[&canceled[0]].stopped_by_user);
            assert_eq!(st.containers[&canceled[0]].status, Status::Exited);
            assert_eq!(st.containers[&canceled[1]].status, Status::Exited);
            assert!(!st.containers.contains_key(&canceled[2]));
            drop(st);
            old.retire().unwrap();
            drop(old);
            assert!(replacement.stats().is_ok(), "late destruction of the old generation must not affect its successor");
            if blob.exists() { std::fs::remove_file(blob).unwrap(); }
            println!("PASS: {fault} layer after header; no replacement before retirement; retained old handle inert; stop/kill/remove cancel");
        }
        {
            // Ten crashes in a row, the last VM just booted: the next waits a minute.
            let mut st = engine.lock();
            st.vm_crashes = 10;
            st.vm_booted_at = Some(std::time::Instant::now());
        }
        let vm = engine.awake().unwrap();
        assert!(!vm.wait_stopped(Duration::ZERO));
        let lost_vm = vm;
        let until = std::time::Instant::now() + Duration::from_secs(5);
        let mut st = engine.lock();
        while ids[..2].iter().any(|id| st.containers[id].status == Status::Running) {
            let left = until.saturating_duration_since(std::time::Instant::now());
            assert!(!left.is_zero(), "the lost VM must finish exit accounting");
            st = engine.changed.wait_timeout(st, left).unwrap().0;
        }
        assert!(st.vm_recovery_at.unwrap() > std::time::Instant::now() + Duration::from_secs(50));
        let spec = st.containers[&ids[0]].spec.clone();
        drop(st);
        let lifecycle = engine.lifecycle(&ids[0]).unwrap();
        let held = lifecycle.lock().unwrap();
        assert!(engine.start_on_vm(&ids[0], Start::VmRecovery, ContainerLink::Vm(lost_vm), held).is_err(), "a start borrowing the old VM cannot claim Running after Lost");
        assert_eq!(engine.with(&ids[0], |c| (c.status, c.vm_stopped, c.exit_code)).unwrap(), (Status::Exited, true, 255));
        engine.fail_start(&ids[0], &spec, &"the VM stopped");
        assert_eq!(engine.with(&ids[0], |c| c.exit_code).unwrap(), 255, "a late start failure must preserve VM-loss accounting");
        assert!(!engine.is_awake(), "a disconnected VM must not be reported as awake");
        assert!(matches!(engine.start_inner(&ids[1], Start::VmRecovery), Err(Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock), "a remaining candidate must not reboot during backoff");
        let stopping = std::time::Instant::now();
        for id in &ids[..2] {
            engine.stop(id, Duration::ZERO).unwrap();
        }
        assert!(stopping.elapsed() < Duration::from_secs(2), "backoff must not hold a lifecycle lock");
        let mut st = engine.lock();
        while st.vm_recovery_running {
            let left = until.saturating_duration_since(std::time::Instant::now());
            assert!(!left.is_zero(), "stopping the candidates cancels the recovery worker");
            st = engine.changed.wait_timeout(st, left.min(Duration::from_millis(100))).unwrap().0;
        }
        drop(st);
        assert!(!engine.is_awake(), "no eligible containers means the VM stays down");
        println!("PASS: a crash loop backs off for 60 s; manual stops cancel recovery without waiting for the delay");
        engine.shutdown();
    }

    /// A start whose child never says its root is in place holds the
    /// container's lifecycle lock for as long as it waits. `kill` and
    /// `stop` wait `START_GRACE` for it, `rm -f` `REMOVE_GRACE`
    /// (`await_start`), then cancel it, instead of queueing behind it for
    /// good. The start here is modelled as `VmLink::run`'s wait: it ends,
    /// failed, once it sees the cancel.
    #[test]
    fn rm_kill_and_stop_cancel_a_start_that_never_finishes() {
        let dir = std::env::temp_dir().join(format!("kiri-cancel-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::boot(Store::open(&dir).unwrap()).unwrap();
        // No real VM: the start below stands in for the guest's answers.
        engine.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        let image = Image { mirror: None,
            name: "test:local".into(), digest: "sha256:test".into(), index_digest: None, config_digest: "sha256:test".into(),
            layers: Vec::new(), size: 0, platform: "linux/arm64".into(), created: String::new(), pulled_at: 0, config: Default::default(),
        };
        for op in ["rm -f", "kill", "kill TERM", "stop"] {
            let spec: Spec = serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            })).unwrap();
            let id = engine.create(Some(format!("stuck-{}", op.replace(' ', ""))), spec.clone(), &image).unwrap();
            let (why, reason) = std::sync::mpsc::channel();
            // Claimed as start_on_vm claims it: Running, gate shut, the
            // lifecycle lock held across the wait.
            let lifecycle = engine.lifecycle(&id).unwrap();
            let (held, holding) = std::sync::mpsc::channel();
            let start = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || {
                    let _starting = lifecycle.lock().unwrap();
                    let (gate, guard) = {
                        let mut st = engine.lock();
                        let c = st.containers.get_mut(&id).unwrap();
                        c.status = Status::Running;
                        let guard = c.begin_start();
                        (c.start_gate.clone(), guard)
                    };
                    held.send(()).unwrap();
                    // The guest never says the root is in place; only a
                    // cancel ends the wait, as a failed start.
                    let deadline = std::time::Instant::now() + Duration::from_secs(10);
                    while !gate.cancel.load(std::sync::atomic::Ordering::SeqCst) {
                        assert!(std::time::Instant::now() < deadline, "{op}: never cancelled");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    why.send(gate.cancelled_by()).unwrap();
                    engine.fail_start(&id, &spec, &"cancelled");
                    drop(guard);
                })
            };
            holding.recv().unwrap();
            let t = std::time::Instant::now();
            let (done, finished) = std::sync::mpsc::channel();
            let worker = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || {
                    let r = match op {
                        "rm -f" => engine.remove(&id, true, false),
                        "kill" => engine.kill(&id, libc::SIGKILL as u32),
                        "kill TERM" => engine.kill(&id, libc::SIGTERM as u32),
                        // The stop ended the start: 204, not 304.
                        _ => engine.stop(&id, Duration::from_secs(1)).and_then(|stopped| if stopped { Ok(()) } else { Err(Error::Conflict("answered 304".into())) }),
                    };
                    done.send(r.map_err(|e| format!("{e:?}"))).unwrap();
                })
            };
            let got = finished.recv_timeout(START_GRACE * 3);
            let took = t.elapsed();
            start.join().unwrap();
            worker.join().unwrap();
            assert_eq!(got, Ok(Ok(())), "{op} of a container whose start never finishes");
            match op {
                "rm -f" => {
                    assert!(took >= REMOVE_GRACE && took < START_GRACE, "rm -f waits for the start, briefly: {took:?}");
                    assert_eq!(reason.recv().unwrap(), Some(Cancel::Removed));
                }
                _ => {
                    assert!(took >= START_GRACE, "{op} waits for the start first: {took:?}");
                    assert_eq!(reason.recv().unwrap(), Some(Cancel::Stopped), "{op}");
                }
            }
            let st = engine.lock();
            match op {
                "rm -f" => assert!(!st.containers.contains_key(&id), "removed"),
                _ => assert_eq!(st.containers[&id].status, Status::Exited, "{op}: no longer running"),
            }
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A `kill` (any signal), `stop` or `rm -f` that comes while a healthy
    /// start is under way waits for it, as Docker's does: the start is not
    /// cancelled (it answers 204), and the signal goes to the process once
    /// the guest has it. Before, the kill was dropped (no process yet), then
    /// (#621) all three cancelled the start, which answered 409. The start is modelled:
    /// the guest has the process after 150 ms (gate opened, pid set), and
    /// the process exits once a stop or kill reaches it.
    #[test]
    fn a_stop_or_kill_during_a_healthy_start_waits_for_it() {
        let dir = std::env::temp_dir().join(format!("kiri-signal-during-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::boot(Store::open(&dir).unwrap()).unwrap();
        // No real VM: the threads below stand in for the guest.
        engine.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        let image = Image { mirror: None,
            name: "test:local".into(), digest: "sha256:test".into(), index_digest: None, config_digest: "sha256:test".into(),
            layers: Vec::new(), size: 0, platform: "linux/arm64".into(), created: String::new(), pulled_at: 0, config: Default::default(),
        };
        let start_takes = Duration::from_millis(150);
        assert!(start_takes < REMOVE_GRACE && REMOVE_GRACE < START_GRACE);
        for op in ["kill", "kill TERM", "kill USR1", "stop", "rm -f"] {
            let spec: Spec = serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            })).unwrap();
            let id = engine.create(Some(format!("healthy-{}", op.replace(' ', ""))), spec, &image).unwrap();
            let lifecycle = engine.lifecycle(&id).unwrap();
            let (held, holding) = std::sync::mpsc::channel();
            let start = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || {
                    let starting = lifecycle.lock().unwrap();
                    let (gate, guard) = {
                        let mut st = engine.lock();
                        let c = st.containers.get_mut(&id).unwrap();
                        c.status = Status::Running;
                        let guard = c.begin_start();
                        (c.start_gate.clone(), guard)
                    };
                    held.send(()).unwrap();
                    std::thread::sleep(start_takes);
                    let cancelled = gate.cancel.load(std::sync::atomic::Ordering::SeqCst);
                    // The guest has the process: the pid is set, the gate
                    // opens, the lifecycle lock goes.
                    engine.lock().containers.get_mut(&id).unwrap().pid = 42;
                    let started_at = std::time::Instant::now();
                    drop(guard);
                    drop(starting);
                    (cancelled, started_at)
                })
            };
            holding.recv().unwrap();
            // The process: it exits once a stop or a kill that ends it is
            // recorded (both mark the container stopped by the user).
            let exits = op != "kill USR1";
            let process = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || {
                    let deadline = std::time::Instant::now() + if exits { Duration::from_secs(5) } else { Duration::from_millis(500) };
                    let mut st = engine.lock();
                    while !st.containers[&id].stopped_by_user {
                        let left = deadline.saturating_duration_since(std::time::Instant::now());
                        if left.is_zero() {
                            return;
                        }
                        st = engine.changed.wait_timeout(st, left).unwrap().0;
                    }
                    let c = st.containers.get_mut(&id).unwrap();
                    c.status = Status::Exited;
                    c.exit_code = 137;
                    c.exits += 1;
                    drop(st);
                    engine.changed.notify_all();
                })
            };
            let r = match op {
                "kill" => engine.kill(&id, libc::SIGKILL as u32),
                "kill TERM" => engine.kill(&id, libc::SIGTERM as u32),
                "kill USR1" => engine.kill(&id, libc::SIGUSR1 as u32),
                "rm -f" => engine.remove(&id, true, false),
                _ => engine.stop(&id, Duration::from_secs(1)).map(drop),
            };
            let answered = std::time::Instant::now();
            let (cancelled, started_at) = start.join().unwrap();
            process.join().unwrap();
            assert!(r.is_ok(), "{op}: {r:?}");
            assert!(!cancelled, "{op} must not cancel a start that finishes");
            assert!(answered >= started_at, "{op} answered before the start finished");
            let st = engine.lock();
            if op == "rm -f" {
                assert!(!st.containers.contains_key(&id), "removed once it had started");
                continue;
            }
            let c = &st.containers[&id];
            match exits {
                true => assert_eq!((c.status, c.exit_code), (Status::Exited, 137), "{op}: delivered once the process existed"),
                false => assert_eq!(c.status, Status::Running, "{op}: a signal that does not end it"),
            }
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What a cancelled start answers: Docker's own words for a start that
    /// a removal got to first; a 409 for a stuck start that a stop or kill
    /// ended; nothing special for a start that was not cancelled.
    #[test]
    fn a_cancelled_start_answers_as_docker_does() {
        let id = "0123456789abcdef0123";
        let msg = |by| match cancelled_start_error(by, id) {
            Some(Error::Conflict(m)) => Some(m),
            other => other.map(|e| format!("not a 409: {e:?}")),
        };
        assert_eq!(msg(Some(Cancel::Removed)).as_deref(), Some("container is marked for removal and cannot be started"));
        assert_eq!(msg(Some(Cancel::Stopped)).as_deref(), Some("container 0123456789ab was stopped before it finished starting"));
        assert_eq!(msg(None), None);
        // A removal and a stop both cancelling: the removal's answer.
        let gate = StartGate::default();
        gate.cancel_by.fetch_max(Cancel::Stopped as u8, std::sync::atomic::Ordering::SeqCst);
        gate.cancel_by.fetch_max(Cancel::Removed as u8, std::sync::atomic::Ordering::SeqCst);
        gate.cancel_by.fetch_max(Cancel::Stopped as u8, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(gate.cancelled_by(), Some(Cancel::Removed));
    }

    #[test]
    fn a_policy_start_waits_while_kiri_stops() {
        let dir = std::env::temp_dir().join(format!("kiri-vm-parking-{}", std::process::id()));
        let engine = Engine::boot(Store::open(&dir).unwrap()).unwrap();
        let image = Image { mirror: None,
            name: "test:local".into(), digest: "sha256:test".into(), index_digest: None, config_digest: "sha256:test".into(),
            layers: Vec::new(), size: 0, platform: "linux/arm64".into(), created: String::new(), pulled_at: 0, config: Default::default(),
        };
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "always", "max_retries": 0}
        })).unwrap();
        let id = engine.create(Some("parked".into()), spec, &image).unwrap();
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Exited;
            c.vm_stopped = true;
            c.restart_pending = true;
        }
        // Stopping (the VM being put to sleep by Stop), then stopped: no
        // policy start boots a VM or takes the pending restart.
        for (parking, stopped) in [(true, false), (false, true)] {
            engine.parking.store(parking, std::sync::atomic::Ordering::SeqCst);
            engine.stopped.store(stopped, std::sync::atomic::Ordering::SeqCst);
            for reason in [Start::Restart, Start::Held, Start::DaemonRestart, Start::VmRecovery] {
                let r = engine.start_inner(&id, reason);
                assert!(matches!(r, Err(Error::Io(ref e)) if e.kind() == io::ErrorKind::WouldBlock), "{r:?}");
            }
        }
        engine.stopped.store(false, std::sync::atomic::Ordering::SeqCst);
        let st = engine.lock();
        assert_eq!(st.containers[&id].status, Status::Exited, "nothing starts while Kiri stops");
        assert!(st.containers[&id].restart_pending, "the restart stays pending, for Start to bring back");
        drop(st);
        engine.parking.store(false, std::sync::atomic::Ordering::SeqCst);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn vm_loss_recovers_running_policies_but_preserves_user_stops() {
        let dir = std::env::temp_dir().join(format!("kiri-vm-recovery-{}", std::process::id()));
        let store = Store::open(&dir).unwrap();
        let engine = Engine::boot(store).unwrap();
        // Prevent any real VM boot: this test supplies the guest events.
        engine.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        let image = Image { mirror: None,
            name: "test:local".into(), digest: "sha256:test".into(), index_digest: None, config_digest: "sha256:test".into(),
            layers: Vec::new(), size: 0, platform: "linux/arm64".into(), created: String::new(), pulled_at: 0, config: Default::default(),
        };
        let cases = [
            ("always-live", "always", Status::Running, false),
            ("unless-live", "unless-stopped", Status::Running, false),
            ("always-stopped", "always", Status::Exited, true),
            ("unless-stopped", "unless-stopped", Status::Exited, true),
            ("always-created", "always", Status::Created, false),
            ("unless-created", "unless-stopped", Status::Created, false),
            ("no-live", "no", Status::Running, false),
            ("failure-live", "on-failure", Status::Running, false),
        ];
        let mut ids = HashMap::new();
        for (name, policy, status, stopped_by_user) in cases {
            let spec: Spec = serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
                "restart": {"name": policy, "max_retries": 0}
            })).unwrap();
            let id = engine.create(Some(name.into()), spec, &image).unwrap();
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = status;
            c.stopped_by_user = stopped_by_user;
            c.started = (status != Status::Created).then(SystemTime::now);
            ids.insert(name, id);
        }
        let lost_at = std::time::Instant::now();
        *engine.k8s_routes.lock().unwrap() = Some((1, [10, 99, 0, 2]));
        engine.on_event(LinkId::AGENT, Event::Lost);
        let accounted_at = std::time::Instant::now();
        assert!(engine.k8s_routes.lock().unwrap().is_none(), "the replacement VM must install fresh Kubernetes routes");
        // A VM preparation wait must not own a container's lifecycle.
        // The stopped engine prevents this synthetic test booting a VM.
        let link = engine.link.lock().unwrap();
        let starting_engine = engine.clone();
        let starting_id = ids["always-live"].clone();
        let start = std::thread::spawn(move || starting_engine.start(&starting_id));
        std::thread::sleep(Duration::from_millis(50));
        let stopping_engine = engine.clone();
        let stopping_id = ids["always-live"].clone();
        let (sent, received) = std::sync::mpsc::channel();
        let stop = std::thread::spawn(move || sent.send(stopping_engine.stop(&stopping_id, Duration::ZERO)).unwrap());
        let canceled_during_preparation = received.recv_timeout(Duration::from_millis(200)).is_ok();
        drop(link);
        let started = start.join().unwrap();
        stop.join().unwrap();
        assert!(canceled_during_preparation, "stop must finish while VM preparation is blocked");
        assert!(matches!(started, Err(Error::Conflict(_))), "a newer manual stop invalidates the prepared user start");
        // Undo that stop, back to what the crash left: not the user's, pending.
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&ids["always-live"]).unwrap();
            c.stopped_by_user = false;
            c.restart_pending = true;
        }
        // A start can finish reserving its address after Lost has already
        // reclaimed the previous run. Its failure must reclaim that too.
        let ipam = super::super::network::parse_ipam(&serde_json::json!({"Config": [{"Subnet": "10.99.0.0/24"}]})).unwrap();
        let net = engine.lock_networks().create("late-start", super::super::network::Settings { ipam, ..Default::default() }).unwrap();
        let mut late_ip = net.subnet;
        late_ip[3] = 42;
        engine.lock_networks().reserve("late-start", late_ip).unwrap();
        let late_spec = {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&ids["always-live"]).unwrap();
            c.spec.network_mode = "late-start".into();
            c.ip = Some(late_ip);
            c.spec.clone()
        };
        engine.fail_start(&ids["always-live"], &late_spec, &"the VM stopped");
        assert_eq!(engine.with(&ids["always-live"], |c| c.exit_code).unwrap(), 255);
        engine.lock_networks().reserve("late-start", late_ip).expect("failed recovery must release a late fixed-IP reservation");
        engine.lock_networks().release("late-start", late_ip);
        let retry_at = engine.lock().vm_recovery_at.expect("a VM loss schedules recovery with backoff");
        assert!(retry_at >= lost_at + RESTART_BASE);
        assert!(retry_at <= accounted_at + RESTART_BASE);
        let mut wanted = engine.vm_restart_candidates();
        wanted.sort();
        let mut expected = vec![ids["always-live"].clone(), ids["unless-live"].clone()];
        expected.sort();
        assert_eq!(wanted, expected);
        let saved: Vec<Saved> = serde_json::from_slice(&std::fs::read(&engine.records).unwrap()).unwrap();
        let live = saved.iter().find(|c| c.name == "always-live").unwrap();
        assert_eq!(live.status, Status::Exited);
        assert_eq!(live.exit_code, 255);
        assert!(live.vm_stopped);
        assert_eq!(live.restart_count, 1, "a VM recovery counts as a restart");
        assert_eq!(saved.iter().find(|c| c.name == "unless-live").unwrap().restart_count, 1);
        for name in ["always-stopped", "unless-stopped", "always-created", "unless-created", "no-live", "failure-live"] {
            assert_eq!(saved.iter().find(|c| c.name == name).unwrap().restart_count, 0, "{name} must not restart");
        }
        // A replacement VM can die before any container has started.
        let before = std::time::Instant::now();
        engine.on_event(LinkId::AGENT, Event::Lost);
        let after = std::time::Instant::now();
        {
            let st = engine.lock();
            assert_eq!(st.containers[&ids["always-live"]].restart_count, 2);
            let at = st.vm_recovery_at.unwrap();
            assert!(at >= before + Duration::from_millis(200) && at <= after + Duration::from_millis(200));
        }
        // A successful request-driven boot while the worker is still
        // unwinding a failure must leave a retry for that worker to see.
        let generation = {
            let mut st = engine.lock();
            st.vm_recovery_running = true;
            st.vm_recovery_generation
        };
        engine.stopped.store(false, std::sync::atomic::Ordering::SeqCst);
        engine.recover_vm();
        engine.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        {
            let mut st = engine.lock();
            assert!(st.vm_recovery_generation > generation, "a boot racing an active recovery must not lose its retry");
            st.vm_recovery_running = false;
        }
        // Crashes in a row back off, doubling to a minute; a VM that ran
        // VM_STABLE first starts over. RestartCount counts every one.
        let stable = std::time::Instant::now().checked_sub(VM_STABLE + Duration::from_secs(1));
        for (previous, booted, delay) in [(1, None, Duration::from_millis(200)), (2, None, Duration::from_millis(400)), (10, None, Duration::from_secs(60)), (u32::MAX, None, Duration::from_secs(60)), (10, stable, RESTART_BASE)] {
            {
                let mut st = engine.lock();
                st.vm_crashes = previous;
                st.vm_booted_at = booted;
                for name in ["always-live", "unless-live"] {
                    let c = st.containers.get_mut(&ids[name]).unwrap();
                    c.status = Status::Running;
                    c.restart_count = previous;
                }
            }
            let before = std::time::Instant::now();
            engine.on_event(LinkId::AGENT, Event::Lost);
            let after = std::time::Instant::now();
            let st = engine.lock();
            let at = st.vm_recovery_at.unwrap();
            assert!(at >= before + delay && at <= after + delay);
            assert_eq!(st.containers[&ids["always-live"]].restart_count, previous.saturating_add(1));
        }
        // A stop that arrives between the crash and the next boot wins.
        let lifecycle = engine.lifecycle(&ids["unless-live"]).unwrap();
        let starting = lifecycle.lock().unwrap();
        let stop_engine = engine.clone();
        let stop_id = ids["unless-live"].clone();
        let (sent, received) = std::sync::mpsc::channel();
        let stop = std::thread::spawn(move || {
            sent.send(stop_engine.stop(&stop_id, Duration::ZERO)).unwrap();
        });
        assert!(received.recv_timeout(Duration::from_millis(50)).is_err(), "stop must wait for an in-flight start");
        drop(starting);
        received.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
        stop.join().unwrap();
        assert_eq!(engine.vm_restart_candidates(), vec![ids["always-live"].clone()]);
        engine.start_inner(&ids["unless-live"], Start::VmRecovery).unwrap();
        engine.start_inner(&ids["unless-live"], Start::Restart).unwrap();
        assert_eq!(engine.lock().containers[&ids["unless-live"]].status, Status::Exited);
        assert!(engine.lock().containers[&ids["unless-live"]].stopped_by_user);
        assert!(matches!(engine.kill(&ids["always-live"], libc::SIGUSR1 as u32), Err(Error::Conflict(_))));
        engine.kill(&ids["always-live"], libc::SIGTERM as u32).expect("a terminal kill cancels a pending VM recovery");
        engine.on_event(LinkId::AGENT, Event::Lost);
        assert!(engine.vm_restart_candidates().is_empty());
        assert!(engine.lock().vm_recovery_at.is_none(), "no eligible containers means no automatic boot");
        let mut spec = engine.lock().containers[&ids["always-live"]].spec.clone();
        spec.auto_remove = true;
        spec.restart.name = "no".into();
        let failed = engine.create(Some("failed-auto-remove".into()), spec, &image).unwrap();
        let waiting = engine.clone();
        let waiting_id = failed.clone();
        let (sent, received) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || sent.send(waiting.wait(&waiting_id, "removed")).unwrap());
        assert!(matches!(engine.start(&failed), Err(Error::Io(_))));
        assert!(engine.resolve(&failed).is_err(), "a failed boot must remove a --rm container and wake its waiter");
        assert!(matches!(received.recv_timeout(Duration::from_secs(2)).unwrap(), Ok(128) | Err(Error::NotFound(_))));
        waiter.join().unwrap();
        drop(engine);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Losing one link ends only the containers running on that link and
    /// releases only their IPs, execs, and owned-exit hooks; containers on
    /// other links stay Running with their IPs and execs intact.
    #[test]
    fn losing_one_link_marks_only_its_containers_exited_and_releases_only_their_ips() {
        let dir = std::env::temp_dir().join(format!("kiri-link-lost-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();
        let engine = Engine::boot(store).unwrap();
        engine.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        let ipam = super::super::network::parse_ipam(&serde_json::json!({"Config": [{"Subnet": "10.98.0.0/24"}]})).unwrap();
        let net = engine.lock_networks().create("link-net", super::super::network::Settings { ipam, ..Default::default() }).unwrap();
        let (mut ip_a, mut ip_b) = (net.subnet, net.subnet);
        ip_a[3] = 10;
        ip_b[3] = 11;
        engine.lock_networks().reserve("link-net", ip_a).unwrap();
        engine.lock_networks().reserve("link-net", ip_b).unwrap();

        let image = Image {
            mirror: None,
            name: "test:local".into(),
            digest: "sha256:test".into(),
            index_digest: None,
            config_digest: "sha256:test".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        let make_spec = || -> Spec {
            serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "link-net", "labels": {}
            }))
            .unwrap()
        };
        let id_a = engine.create(Some("on-agent".into()), make_spec(), &image).unwrap();
        let id_b = engine.create(Some("on-keeper".into()), make_spec(), &image).unwrap();
        {
            let mut st = engine.lock();
            for (id, link, pid, ip) in [(&id_a, LinkId::AGENT, 101, ip_a), (&id_b, LinkId(1), 202, ip_b)] {
                let c = st.containers.get_mut(id).unwrap();
                c.link = link;
                c.status = Status::Running;
                c.pid = pid;
                c.ip = Some(ip);
                c.started = Some(SystemTime::now());
            }
            for (eid, cid) in [("exec-a", &id_a), ("exec-b", &id_b)] {
                st.execs.insert(
                    eid.into(),
                    Exec {
                        id: eid.into(),
                        container_id: cid.clone(),
                        config: ExecConfig {
                            console_size: None,
                            argv: vec!["sh".into()],
                            env: Vec::new(),
                            cwd: "/".into(),
                            user: String::new(),
                            tty: false,
                            stdin: false,
                            privileged: false,
                            internal: false,
                            caps: None,
                            report: false,
                        },
                        running: true,
                        exit_code: None,
                        pid: 999,
                        attached: Vec::new(),
                    },
                );
            }
        }
        *engine.k8s_routes.lock().unwrap() = Some((1, [10, 98, 0, 2]));

        // Losing keeper LinkId(1) ends only id_b and releases only ip_b.
        engine.on_event(LinkId(1), Event::Lost);
        {
            let st = engine.lock();
            let a = &st.containers[&id_a];
            let b = &st.containers[&id_b];
            assert_eq!(b.status, Status::Exited, "container on lost link must exit");
            assert_eq!(b.exit_code, 255);
            assert_eq!(b.pid, 0);
            assert!(b.ip.is_none());
            assert_eq!(a.status, Status::Running, "container on another link must stay running");
            assert_eq!(a.pid, 101);
            assert_eq!(a.ip, Some(ip_a));
            assert!(st.execs["exec-a"].running, "exec on surviving link must stay running");
            assert!(!st.execs["exec-b"].running, "exec on lost link must end");
            assert_eq!(st.vm_crashes, 0, "losing a non-agent link must not count as a VM crash");
        }
        assert!(engine.k8s_routes.lock().unwrap().is_some(), "losing a non-agent link must not clear agent k8s routes");
        engine.lock_networks().reserve("link-net", ip_b).expect("lost link's IP must be released");
        engine.lock_networks().release("link-net", ip_b);
        assert!(engine.lock_networks().reserve("link-net", ip_a).is_err(), "surviving link's IP must stay reserved");

        // Now losing LinkId::AGENT ends id_a, releases ip_a, and clears agent state.
        engine.on_event(LinkId::AGENT, Event::Lost);
        {
            let st = engine.lock();
            assert_eq!(st.containers[&id_a].status, Status::Exited);
            assert_eq!(st.containers[&id_a].exit_code, 255);
            assert!(st.containers[&id_a].ip.is_none());
            assert!(!st.execs["exec-a"].running);
            assert_eq!(st.vm_crashes, 1);
        }
        assert!(engine.k8s_routes.lock().unwrap().is_none());
        engine.lock_networks().reserve("link-net", ip_a).expect("agent's IP must be released when agent link is lost");
        engine.lock_networks().release("link-net", ip_a);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Regression test for #1444: when the agent/VM stops unexpectedly while
    /// an attached `docker run --rm` container is running, `Event::Lost` must
    /// remove the `auto_remove` container and wake `wait(condition="removed")`
    /// with exit code 255 instead of hanging forever, while keeping non-`--rm`
    /// containers as `Status::Exited`.
    #[test]
    fn lost_vm_removes_auto_remove_containers_and_wakes_wait_removed() {
        let dir = std::env::temp_dir().join(format!("kiri-test-lost-rm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();
        let engine = Engine::boot(store).unwrap();
        engine.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        let image = Image {
            mirror: None,
            name: "test:local".into(),
            digest: "sha256:test".into(),
            index_digest: None,
            config_digest: "sha256:test".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        let make_spec = |auto_remove: bool| -> Spec {
            serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "300"],
                "env": [], "cwd": "/", "user": "", "auto_remove": auto_remove, "network_mode": "default", "labels": {}
            }))
            .unwrap()
        };
        let id_rm = engine.create(Some("rm-running".into()), make_spec(true), &image).unwrap();
        let id_keep = engine.create(Some("keep-running".into()), make_spec(false), &image).unwrap();
        let (_aid, _tty, _exits, attach_rx) = engine.attach(&id_rm).unwrap();
        {
            let mut st = engine.lock();
            for id in [&id_rm, &id_keep] {
                let c = st.containers.get_mut(id).unwrap();
                c.status = Status::Running;
                c.pid = 42;
                c.started = Some(SystemTime::now());
            }
        }

        let eng_wait = engine.clone();
        let wait_id = id_rm.clone();
        let waiter = std::thread::spawn(move || eng_wait.wait(&wait_id, "removed"));
        std::thread::sleep(Duration::from_millis(20));

        engine.on_event(LinkId::AGENT, Event::Lost);

        // Attached stream closes immediately on Event::Lost.
        assert!(attach_rx.recv_timeout(Duration::from_secs(2)).is_err(), "attach channel must close on VM loss");
        // wait(condition="removed") wakes with exit code 255 instead of hanging forever.
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done_tx.send(waiter.join().unwrap());
        });
        let code = done_rx.recv_timeout(Duration::from_secs(2)).expect("wait(removed) must not hang on VM loss").unwrap();
        assert_eq!(code, 255);
        {
            let st = engine.lock();
            assert!(!st.containers.contains_key(&id_rm), "auto_remove container must be removed on Event::Lost");
            assert_eq!(st.containers[&id_keep].status, Status::Exited);
            assert_eq!(st.containers[&id_keep].exit_code, 255);
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn container_scoped_calls_route_by_link_without_waking_agent() {
        struct RecordingHooks(Mutex<Vec<(String, Owner, i32)>>);
        impl OwnedHooks for RecordingHooks {
            fn output(&self, _: &str, _: Stream, _: &[u8]) {}
            fn exited(&self, id: &str, owner: &Owner, code: i32, _: bool) {
                self.0.lock().unwrap().push((id.to_owned(), owner.clone(), code));
            }
            fn exec_exited(&self, _: &str, _: &Owner, _: i32) {}
        }

        let dir = std::env::temp_dir().join(format!("kiri-link-route-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();
        let engine = Engine::boot(store).unwrap();
        let hooks = Arc::new(RecordingHooks(Mutex::new(Vec::new())));
        engine.set_owned_hooks(hooks.clone());

        let make_owned = |owner_id: &str| -> Spec {
            let mut spec: Spec = serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {}
            }))
            .unwrap();
            spec.owner = Some(Owner { namespace: "k8s.io".into(), id: owner_id.into() });
            spec
        };
        let id_agent = "a".repeat(64);
        let id_keeper = "b".repeat(64);
        engine.create_owned(&id_agent, make_owned("owner-a"), Vec::new()).unwrap();
        engine.create_owned(&id_keeper, make_owned("owner-b"), Vec::new()).unwrap();
        {
            let mut st = engine.lock();
            for (id, link) in [(&id_agent, LinkId::AGENT), (&id_keeper, LinkId(7))] {
                let c = st.containers.get_mut(id).unwrap();
                c.link = link;
                c.status = Status::Running;
                c.live = true;
                c.pid = 42;
            }
            st.execs.insert(
                "exec-keeper".into(),
                Exec {
                    id: "exec-keeper".into(),
                    container_id: id_keeper.clone(),
                    config: ExecConfig {
                        console_size: None,
                        argv: vec!["sh".into()],
                        env: Vec::new(),
                        cwd: "/".into(),
                        user: String::new(),
                        tty: false,
                        stdin: false,
                        privileged: false,
                        internal: false,
                        caps: None,
                        report: false,
                    },
                    running: true,
                    exit_code: None,
                    pid: 43,
                    attached: Vec::new(),
                },
            );
        }

        // Calls for id_keeper and its exec route to LinkId(7), failing because
        // no keeper is registered there, without attempting to boot the agent VM.
        let keeper_key = format!("{OWNED_KEY}{id_keeper}");
        for res in [
            engine.go(&id_keeper).map_err(|e| format!("{e:?}")),
            engine.input(&id_keeper, b"hi").map_err(|e| format!("{e:?}")),
            engine.close_stdin(&id_keeper).map_err(|e| format!("{e:?}")),
            engine.input("exec-keeper", b"hi").map_err(|e| format!("{e:?}")),
            engine.close_stdin("exec-keeper").map_err(|e| format!("{e:?}")),
            engine.resize("exec-keeper", 24, 80).map_err(|e| format!("{e:?}")),
            engine.kill_exec("exec-keeper", 9).map_err(|e| format!("{e:?}")),
            engine.stats(&keeper_key).map(|_| ()).map_err(|e| format!("{e:?}")),
            engine.top(&keeper_key).map(|_| ()).map_err(|e| format!("{e:?}")),
        ] {
            let err = res.expect_err("unregistered keeper link must fail");
            assert!(err.contains("pod keeper stopped"), "unexpected error: {err}");
        }
        assert_eq!(engine.boot_attempts.load(std::sync::atomic::Ordering::SeqCst), 0, "keeper calls must not boot the agent VM");

        // Losing LinkId(7) notifies owned_hooks only for id_keeper.
        engine.on_event(LinkId(7), Event::Lost);
        let exited = hooks.0.lock().unwrap().clone();
        assert_eq!(exited, vec![(id_keeper.clone(), Owner { namespace: "k8s.io".into(), id: "owner-b".into() }, 255)]);

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod net_opts_tests {
    #[test]
    fn dns_mac_and_joined_namespace_reach_the_guest() {
        let spec: super::Spec = serde_json::from_value(serde_json::json!({
            "image": "alpine", "image_id": "sha256:x", "entrypoint": [], "cmd": ["sh"], "env": [], "cwd": "", "user": "",
            "auto_remove": false, "network_mode": "bridge", "labels": {},
            "mac_address": "02:42:ac:11:00:09", "dns": ["8.8.8.8", "1.1.1.1"], "dns_search": ["corp.example"], "dns_options": ["ndots:2"],
        }))
        .unwrap();
        assert_eq!(
            super::net_opts(&spec, Some("abc"), "example.com"),
            ["netns=abc", "mac=02:42:ac:11:00:09", "nameserver=8.8.8.8", "nameserver=1.1.1.1", "search=corp.example", "option=ndots:2", "domainname=example.com"]
        );
        // Records saved before these settings existed still load.
        let old: super::Spec = serde_json::from_value(serde_json::json!({
            "image": "alpine", "image_id": "sha256:x", "entrypoint": [], "cmd": ["sh"], "env": [], "cwd": "", "user": "",
            "auto_remove": false, "network_mode": "bridge", "labels": {},
        }))
        .unwrap();
        assert!(super::net_opts(&old, None, "").is_empty());
    }

    /// The cap on `--dns` servers counts IPv4 ones: IPv6 servers ahead of
    /// them don't push an IPv4 server out, and a fourth IPv4 one is left out.
    #[test]
    fn the_first_three_ipv4_dns_servers_are_kept() {
        let spec: super::Spec = serde_json::from_value(serde_json::json!({
            "image": "alpine", "image_id": "sha256:x", "entrypoint": [], "cmd": ["sh"], "env": [], "cwd": "", "user": "",
            "auto_remove": false, "network_mode": "bridge", "labels": {},
            "dns": ["2001:db8::1", "2001:db8::2", "2001:db8::3", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"],
        }))
        .unwrap();
        assert_eq!(
            super::net_opts(&spec, None, ""),
            [
                "nameserver=2001:db8::1",
                "nameserver=2001:db8::2",
                "nameserver=2001:db8::3",
                "nameserver=10.0.0.1",
                "nameserver=10.0.0.2",
                "nameserver=10.0.0.3"
            ]
        );
    }

    /// IPv6 `--dns` entries are bounded to three as well.
    #[test]
    fn at_most_three_ipv6_dns_servers_are_kept() {
        let spec: super::Spec = serde_json::from_value(serde_json::json!({
            "image": "alpine", "image_id": "sha256:x", "entrypoint": [], "cmd": ["sh"], "env": [], "cwd": "", "user": "",
            "auto_remove": false, "network_mode": "bridge", "labels": {},
            "dns": ["2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4", "10.0.0.1"],
        }))
        .unwrap();
        assert_eq!(
            super::net_opts(&spec, None, ""),
            ["nameserver=2001:db8::1", "nameserver=2001:db8::2", "nameserver=2001:db8::3", "nameserver=10.0.0.1"]
        );
    }
}

/// A passed-through USB device keeps the VM awake: sleeping would unplug it.
#[cfg(target_os = "macos")]
fn usb_attached() -> bool {
    super::usb::any_attached()
}

#[cfg(not(target_os = "macos"))]
fn usb_attached() -> bool {
    false
}

#[cfg(target_os = "macos")]
fn detach_usb() {
    super::usb::detach_all();
}

#[cfg(not(target_os = "macos"))]
fn detach_usb() {}

#[cfg(test)]
mod vm_end_tests {
    use super::{VmEnd, vm_end};

    /// A stop that was asked for (the daemon's shutdown, `systemctl stop
    /// kiri`) is no error; only a VM that ended on its own is.
    #[test]
    fn only_an_unrequested_vm_end_is_an_error() {
        assert_eq!(vm_end(false, true), VmEnd::ShutDown);
        assert_eq!(vm_end(true, false), VmEnd::Slept);
        assert_eq!(vm_end(true, true), VmEnd::Slept);
        assert_eq!(vm_end(false, false), VmEnd::Crashed);
    }
}

#[cfg(test)]
mod start_exit_tests {
    #[test]
    fn a_failed_start_gets_dockers_exit_code() {
        let io = |m: &str| format!("{:?}", super::Error::Io(std::io::Error::other(m.to_owned())));
        assert_eq!(super::start_exit_code(&io("dns: No such file or directory (os error 2)")), 127);
        assert_eq!(super::start_exit_code(&io("exec: \"nope\": executable file not found in $PATH")), 127);
        assert_eq!(super::start_exit_code(&io("mount etc/hosts: mount /proc/self/fd/28: Not a directory (os error 20)")), 127);
        assert_eq!(super::start_exit_code(&io("exec /app: Permission denied (os error 13)")), 126);
        assert_eq!(super::start_exit_code(&format!("{:?}", super::Error::Conflict("no free address left on network n".into()))), 128);
        assert_eq!(super::start_exit_code(&format!("{:?}", super::Error::NotFound("network x not found".into()))), 128);
    }

    /// An exec whose user names no entry is refused as Docker refuses it,
    /// with a 400 (#1121); any other failure to start stays a 500.
    #[test]
    fn an_exec_with_an_unknown_user_is_a_bad_request() {
        let err = |m: &str| super::exec_start_error(std::io::Error::other(m.to_owned()));
        assert!(matches!(err("unable to find user nosuchuser: no matching entries in passwd file"), super::Error::BadRequest(m) if m == "unable to find user nosuchuser: no matching entries in passwd file"));
        assert!(matches!(err("unable to find group g: no matching entries in group file"), super::Error::BadRequest(_)));
        assert!(matches!(err("unable to start container process: exec: \"nope\": executable file not found in $PATH"), super::Error::BadRequest(_)));
        assert!(matches!(err("exec in c1: container c1 is not running"), super::Error::Io(_)));
    }

    /// `docker exec -u` is refused when the exec is made, as Docker refuses
    /// it, for a name /etc/passwd or /etc/group does not list (#1121).
    #[test]
    fn an_exec_user_is_looked_up_as_docker_looks() {
        let files = |path: &str| {
            Some(match path {
                "/etc/passwd" => "#commented:x:1001:1001::/:/bin/sh\nbadid:x:notnum:0::/:/bin/sh\nroot:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n".to_owned(),
                "/etc/group" => "#commented:x:1001:\nnogroup:x:65534:\nroot:x:0:\n".to_owned(),
                _ => String::new(),
            })
        };
        assert_eq!(super::unknown_exec_user("nosuchuser", files).as_deref(), Some("unable to find user nosuchuser: no matching entries in passwd file"));
        assert_eq!(super::unknown_exec_user("#commented", files).as_deref(), Some("unable to find user #commented: no matching entries in passwd file"));
        assert_eq!(super::unknown_exec_user("badid", files).as_deref(), Some("unable to find user badid: no matching entries in passwd file"));
        assert_eq!(super::unknown_exec_user("nobody:nosuchgroup", files).as_deref(), Some("unable to find group nosuchgroup: no matching entries in group file"));
        assert!(!super::needs_user_lookup(""));
        assert!(!super::needs_user_lookup("1000:1000"));
        assert!(super::needs_user_lookup("nobody"));
        assert!(super::needs_user_lookup("1000:nogroup"));
        for ok in ["nobody", "1000", "1000:1000", "nobody:nogroup", "root:0", "0:nogroup"] {
            assert_eq!(super::unknown_exec_user(ok, files), None, "{ok}");
        }
        // No /etc/passwd at all: a name is unknown, a uid still runs.
        let empty = |_: &str| Some(String::new());
        assert!(super::unknown_exec_user("www-data", empty).is_some());
        assert_eq!(super::unknown_exec_user("33", empty), None);
        // Could not be read: left to the exec's start.
        assert_eq!(super::unknown_exec_user("nosuchuser", |_: &str| None), None);
    }
}

/// An engine that never boots a VM, for tests outside this file.
#[cfg(test)]
pub fn boot_without_vm(root: &std::path::Path) -> Arc<Engine> {
    let engine = Engine::boot(Store::open(root).unwrap()).unwrap();
    engine.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
    engine
}

#[cfg(test)]
impl Engine {
    pub(super) fn set_status(&self, id: &str, status: Status) {
        self.lock().containers.get_mut(id).unwrap().status = status;
    }

    pub(super) fn mark_running_with_ports_for_test(
        &self,
        id: &str,
        ip: [u8; 4],
        bound: Vec<(super::ports::Binding, String, u16)>,
    ) {
        let mut st = self.lock();
        let c = st.containers.get_mut(id).unwrap();
        c.status = Status::Running;
        c.ip = Some(ip);
        c.first_if = Some(0);
        c.forwards = Some(super::ports::Forwards::test_dummy(bound, None, || {}));
    }

    pub(super) fn exit_for_test(&self, id: &str, code: i32) {
        self.on_event(LinkId::AGENT, Event::Exited { id, code, oom: false });
    }

    pub(super) fn skip_prepare_layers_for_test(&self) {
        let _ = self.create_layer_fixture.set(Box::new(|_| Ok(())));
    }

    pub(super) fn set_unstopped_for_test(&self) {
        self.stopped.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    pub(super) fn set_trim_disk_fixture_for_test(&self, f: TrimDiskFixture) {
        let _ = self.trim_disk_fixture.set(f);
    }

    pub(super) fn set_idle_activity_for_test(&self, age_secs: u64) -> u64 {
        let ts = now_secs().saturating_sub(age_secs);
        self.last_activity.store(ts, std::sync::atomic::Ordering::Relaxed);
        ts
    }

    pub(super) fn last_activity_for_test(&self) -> u64 {
        self.last_activity.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(test)]
mod records_tests {
    use super::*;
    use std::path::Path;

    fn image() -> Image {
        Image { mirror: None,
            name: "test:local".into(), digest: "sha256:test".into(), index_digest: None, config_digest: "sha256:test".into(),
            layers: Vec::new(), size: 0, platform: "linux/arm64".into(), created: String::new(), pulled_at: 0, config: Default::default(),
        }
    }

    fn boot(root: &Path) -> Arc<Engine> {
        let engine = Engine::boot(Store::open(root).unwrap()).unwrap();
        // Nothing here may boot a real VM.
        engine.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        engine
    }

    fn listed(engine: &Engine) -> Vec<String> {
        let mut ids: Vec<String> = engine.lock().containers.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// A store with three stopped containers, each with a log folder, and a
    /// log folder no record names. Returns the root, the ids in the file's
    /// order and the good file's bytes.
    fn fixture(name: &str) -> (PathBuf, Vec<String>, Vec<u8>) {
        let root = std::env::temp_dir().join(format!("kiri-records-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let engine = boot(&root);
        for n in ["c1", "c2", "c3"] {
            let spec: Spec = serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["true"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
                "restart": {"name": "no", "max_retries": 0}
            })).unwrap();
            let id = engine.create(Some(n.into()), spec, &image()).unwrap();
            engine.lock().containers.get_mut(&id).unwrap().status = Status::Exited;
        }
        engine.save();
        drop(engine);
        let bytes = std::fs::read(root.join("containers.json")).unwrap();
        let saved: Vec<serde_json::Value> = serde_json::from_slice(&bytes).unwrap();
        let ids: Vec<String> = saved.iter().map(|s| s["id"].as_str().unwrap().to_owned()).collect();
        for id in ids.iter().map(String::as_str).chain(["orphan"]) {
            let d = super::super::logfile::dir(&root, id);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("log"), "line-one\n").unwrap();
        }
        (root, ids, bytes)
    }

    fn logs_kept(root: &Path, ids: &[String]) -> bool {
        ids.iter().map(String::as_str).chain(["orphan"]).all(|id| super::super::logfile::dir(root, id).join("log").exists())
    }

    /// Where each record ends in a file written by `save`: `[r1,r2,r3]`.
    fn record_ends(bytes: &[u8]) -> Vec<usize> {
        let saved: Vec<serde_json::Value> = serde_json::from_slice(bytes).unwrap();
        let mut at = 1;
        saved.iter().map(|r| { at += serde_json::to_vec(r).unwrap().len() + 1; at - 1 }).collect()
    }

    #[test]
    fn a_good_file_round_trips_and_tidies_up() {
        let (root, ids, _) = fixture("good");
        let engine = boot(&root);
        let mut want = ids.clone();
        want.sort();
        assert_eq!(listed(&engine), want);
        let mut names: Vec<String> = ids.iter().map(|id| engine.lock().containers[id].name.clone()).collect();
        names.sort();
        assert_eq!(names, ["c1", "c2", "c3"]);
        assert!(ids.iter().all(|id| engine.lock().containers[id].status == Status::Exited));
        assert!(!engine.keeps_everything());
        assert!(engine.records_damage().is_empty());
        assert!(kiri_image::jsonfile::kept_copies(&engine.records).unwrap().is_empty());
        // A log folder no record names is a container that is gone.
        assert!(!super::super::logfile::dir(&root, "orphan").exists());
        assert!(ids.iter().all(|id| super::super::logfile::dir(&root, id).exists()));
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    fn names_on_disk(root: &Path) -> Vec<String> {
        let saved: Vec<serde_json::Value> = serde_json::from_slice(&std::fs::read(root.join("containers.json")).unwrap()).unwrap();
        let mut names: Vec<String> = saved.iter().map(|s| s["name"].as_str().unwrap().to_owned()).collect();
        names.sort();
        names
    }

    /// One message, true in each state, listing the copies once, never
    /// advising to put a list back, and saying how the engine itself is
    /// restarted here.
    /// A repaired image list is shown in `docker info` with its copy and the
    /// images it lost (#440).
    #[test]
    fn a_repaired_image_list_is_a_warning() {
        use kiri_image::store::IndexDamage;
        let root = std::path::Path::new("/s");
        assert_eq!(image_damage_message(&Ok(None), root), None);
        let one = Ok(Some(IndexDamage { copies: vec!["/s/images.json.corrupt-1-0".into()], missing: vec!["local/img:1".into(), "web:2".into()] }));
        let m = image_damage_message(&one, root).unwrap();
        for want in ["image list was damaged", "a copy of it is kept at /s/images.json.corrupt-1-0", "2 image(s)", "local/img:1, web:2", "keeps every unpacked layer until the copy is removed"] {
            assert!(m.contains(want), "{want:?} in {m}");
        }
        let back = Ok(Some(IndexDamage { copies: vec!["/s/a".into(), "/s/b".into()], missing: Vec::new() }));
        let m = image_damage_message(&back, root).unwrap();
        assert!(m.contains("copies are kept at /s/a, /s/b") && m.contains("listed again") && m.contains("until the copies are removed"), "{m}");
        let unlistable = Err(io::Error::other("denied"));
        assert!(image_damage_message(&unlistable, root).unwrap().contains("cannot read the image list in /s (denied)"));
    }

    #[test]
    fn the_warning_says_what_happened_and_what_ends_it() {
        let records = Path::new("/s/containers.json");
        let restart = restart_hint();
        assert_eq!(Damage::default().message(records), None);
        let refused = "refuses volume, image and network prunes and removals of volumes and images without --force";
        let copies = Damage { copies: vec!["/s/containers.json.corrupt-1-0".into(), "/s/containers.json.corrupt-2-0".into()], ..Default::default() };
        let m = copies.message(records).unwrap();
        for want in ["copies are kept at /s/containers.json.corrupt-1-0, /s/containers.json.corrupt-2-0", "cannot be listed again", "their volumes are still there", "files and logs are kept on disk", refused, "until the copies are removed and the engine itself is restarted", &restart, "removes the files and logs of containers not in the list"] {
            assert!(m.contains(want), "{want:?} in {m}");
        }
        assert_eq!(m.matches("corrupt-1-0").count(), 1, "each copy once: {m}");
        assert!(!m.contains("back"), "no advice to put a list back: {m}");
        let unsaved = Damage { unsaved: Some("Permission denied".into()), ..Default::default() };
        let m = unsaved.message(records).unwrap();
        assert!(m.contains("changes to containers are not saved until Kiri can write to that folder") && m.contains("Permission denied") && m.contains("until a copy can be kept") && !m.contains("tidies up"), "{m}");
        let unlistable = Damage { unlistable: Some("Permission denied".into()), ..Default::default() };
        let m = unlistable.message(records).unwrap();
        assert!(m.contains("cannot list /s") && m.contains("until that folder can be listed and the engine itself is restarted") && !m.contains("cannot be listed again"), "{m}");
        if cfg!(target_os = "macos") {
            assert!(restart.contains("launchctl kickstart -k"), "{restart}");
        }
    }

    /// Damage, start, a person moves another list
    /// onto containers.json while the engine runs, a save happens, the
    /// engine starts again. The person's file is kept as a copy, everything
    /// is still kept, and nothing is swept.
    #[test]
    fn a_list_put_back_while_the_engine_runs_is_kept_as_a_copy() {
        let (root, ids, good) = fixture("putback");
        let file = root.join("containers.json");
        std::fs::write(&file, &good[..good.len() / 2]).unwrap();
        let engine = boot(&root);
        assert!(engine.keeps_everything());
        assert_eq!(kiri_image::jsonfile::kept_copies(&file).unwrap().len(), 1);
        // Put back by hand: written beside it, moved over it.
        let theirs = root.join("theirs.json");
        std::fs::write(&theirs, &good).unwrap();
        std::fs::rename(&theirs, &file).unwrap();
        engine.save();
        let copies = kiri_image::jsonfile::kept_copies(&file).unwrap();
        assert_eq!(copies.len(), 2, "the file put back is kept as a copy");
        assert!(copies.iter().any(|c| std::fs::read(c).unwrap() == good), "with its content");
        // A save of the engine's own file keeps nothing more.
        engine.save();
        assert_eq!(kiri_image::jsonfile::kept_copies(&file).unwrap().len(), 2);
        drop(engine);
        let engine = boot(&root);
        assert!(engine.keeps_everything());
        assert!(logs_kept(&root, &ids), "nothing swept at the next start");
        assert_eq!(engine.guest_keeps(), None);
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn the_guest_deletes_nothing_while_the_list_is_damaged() {
        let (root, ids, good) = fixture("guest");
        let engine = boot(&root);
        let mut keep = engine.guest_keeps().expect("a good list: the guest tidies up");
        keep.sort();
        let mut want = ids.clone();
        want.sort();
        assert_eq!(keep, want);
        drop(engine);
        std::fs::write(root.join("containers.json"), &good[..good.len() / 2]).unwrap();
        let engine = boot(&root);
        assert_eq!(engine.guest_keeps(), None, "a damaged list: the guest keeps every folder and layer");
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn stale_temporary_files_go_at_start() {
        let (root, _, _) = fixture("temps");
        let stale = root.join("containers.json.4242.7.tmp");
        std::fs::write(&stale, b"[").unwrap();
        let engine = boot(&root);
        assert!(!stale.exists());
        assert!(!engine.keeps_everything());
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// No list file, but copies beside it: an empty list with everything
    /// kept, never the copies' containers (an old copy would bring back
    /// containers removed long ago).
    #[test]
    fn with_no_list_but_a_copy_nothing_is_loaded_and_nothing_deleted() {
        let (root, ids, good) = fixture("copyonly");
        let file = root.join("containers.json");
        std::fs::write(root.join("containers.json.corrupt-100-0"), &good).unwrap();
        std::fs::remove_file(&file).unwrap();
        let engine = boot(&root);
        assert!(listed(&engine).is_empty(), "the copy is not loaded");
        assert!(engine.keeps_everything());
        assert!(logs_kept(&root, &ids));
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// Damage found at this start keeps everything even when the folder
    /// cannot be listed (mode 0300: entries can be made and renamed, not
    /// read), and a folder that cannot be listed counts as damage itself.
    #[cfg(unix)]
    #[test]
    fn an_unlistable_folder_still_keeps_everything() {
        use std::os::unix::fs::PermissionsExt;
        let (root, ids, good) = fixture("unlistable");
        let file = root.join("containers.json");
        let mode = |m: u32| std::fs::set_permissions(&root, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o300);
        if std::fs::read_dir(&root).is_ok() {
            mode(0o755);
            eprintln!("skipped: permissions do not apply to this user");
            return;
        }
        // (b) a good list, but no way to look for copies: damage.
        let engine = boot(&root);
        assert!(engine.keeps_everything(), "an unlistable folder counts as damage");
        drop(engine);
        // (a) a damaged list moved aside at this very start.
        std::fs::write(&file, &good[..10]).unwrap();
        let engine = boot(&root);
        assert!(engine.keeps_everything());
        assert!(engine.records_damage().iter().any(|w| w.contains("containers.json.corrupt-")), "{:?}", engine.records_damage());
        drop(engine);
        mode(0o755);
        assert!(logs_kept(&root, &ids));
        let _ = std::fs::remove_dir_all(root);
    }

    /// A folder that refuses changes at the first start (mode 0500): the
    /// damaged list can be neither moved nor copied. Nothing replaces it
    /// until a copy is kept; once the folder takes changes again, the next
    /// save keeps the copy first, then writes the list.
    #[cfg(unix)]
    #[test]
    fn a_damaged_list_is_never_replaced_before_a_copy_is_kept() {
        use std::os::unix::fs::PermissionsExt;
        let (root, ids, good) = fixture("readonly");
        let ends = record_ends(&good);
        let file = root.join("containers.json");
        let damaged = good[..ends[0] + 5].to_vec();
        std::fs::write(&file, &damaged).unwrap();
        let mode = |m: u32| std::fs::set_permissions(&root, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o500);
        if std::fs::write(root.join("probe"), b"").is_ok() {
            mode(0o755);
            eprintln!("skipped: permissions do not apply to this user");
            return;
        }
        let engine = boot(&root);
        assert_eq!(listed(&engine), vec![ids[0].clone()], "the readable record is loaded");
        assert!(engine.keeps_everything());
        engine.lock().containers.get_mut(&ids[0]).unwrap().name = "renamed".into();
        engine.save();
        assert_eq!(std::fs::read(&file).unwrap(), damaged, "no save replaces the only copy");
        mode(0o755);
        engine.save();
        let copies = kiri_image::jsonfile::kept_copies(&file).unwrap();
        assert_eq!(copies.len(), 1);
        assert_eq!(std::fs::read(&copies[0]).unwrap(), damaged, "the copy holds the damaged list");
        assert_eq!(names_on_disk(&root), ["renamed"], "then the list is written");
        assert!(engine.records_damage().iter().any(|w| w.contains(&*copies[0].to_string_lossy())));
        assert!(logs_kept(&root, &ids));
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// The list on disk is current as soon as save returns, with the sync
    /// left to the syncer thread, and also once that thread is gone (as
    /// after shutdown, which is not called here: it ends every engine in
    /// the process).
    #[test]
    fn saves_are_current_at_once_with_or_without_the_syncer() {
        let (root, ids, _) = fixture("syncer");
        let engine = boot(&root);
        let names = || -> Vec<String> {
            let saved: Vec<serde_json::Value> = serde_json::from_slice(&std::fs::read(root.join("containers.json")).unwrap()).unwrap();
            saved.iter().map(|s| s["name"].as_str().unwrap().to_owned()).collect()
        };
        assert!(engine.syncer.lock().unwrap().is_some(), "the syncer runs");
        engine.lock().containers.get_mut(&ids[0]).unwrap().name = "renamed".into();
        engine.save();
        assert!(names().contains(&"renamed".to_owned()));
        engine.syncer.lock().unwrap().take();
        engine.lock().containers.get_mut(&ids[0]).unwrap().name = "after".into();
        engine.save();
        assert!(names().contains(&"after".to_owned()));
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_damaged_file_is_kept_recovered_and_deletes_nothing() {
        let (root, ids, good) = fixture("damaged");
        let ends = record_ends(&good);
        let file = root.join("containers.json");
        // (bytes, how many records can still be read)
        let cases: Vec<(Vec<u8>, usize)> = vec![
            (Vec::new(), 0),
            (good[..10].to_vec(), 0),
            (good[..ends[0]].to_vec(), 1),
            (good[..ends[0] + 7].to_vec(), 1),
            (good[..ends[1] + 1].to_vec(), 2),
            (good[..good.len() / 2].to_vec(), ends.iter().filter(|e| **e <= good.len() / 2).count()),
            (good[..good.len() - 1].to_vec(), 3),
            (b"\0\0\0garbage".to_vec(), 0),
        ];
        for (bytes, recovered) in cases {
            std::fs::write(&file, &bytes).unwrap();
            let engine = boot(&root);
            let copies = kiri_image::jsonfile::kept_copies(&file).unwrap();
            assert_eq!(copies.len(), 1, "one copy kept");
            assert_eq!(std::fs::read(&copies[0]).unwrap(), bytes, "the copy holds the damaged bytes");
            let mut want = ids[..recovered].to_vec();
            want.sort();
            assert_eq!(listed(&engine), want, "cut at {}: the complete leading records are loaded", bytes.len());
            assert!(engine.keeps_everything());
            let damage = engine.records_damage();
            assert!(damage.iter().any(|w| w.contains(&*copies[0].to_string_lossy())), "{damage:?}");
            assert!(logs_kept(&root, &ids), "no log folder is deleted");
            // What was recovered is written back, readable.
            let rewritten: Vec<serde_json::Value> = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            assert_eq!(rewritten.len(), recovered);
            drop(engine);

            // The next start reads a good, shorter list: still nothing goes,
            // since the copy says containers may be missing from it.
            let engine = boot(&root);
            assert!(engine.keeps_everything());
            assert!(logs_kept(&root, &ids), "no log folder is deleted at the next clean start");
            drop(engine);
            std::fs::remove_file(&copies[0]).unwrap();
        }
        // With the copies removed, the engine tidies up again.
        std::fs::write(&file, &good).unwrap();
        let engine = boot(&root);
        assert!(!engine.keeps_everything());
        assert!(!super::super::logfile::dir(&root, "orphan").exists());
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod image_labels_cache_tests {
    use super::*;

    fn put(store: &Store, name: &str, labels: serde_json::Value) -> String {
        let cfg = serde_json::json!({"created": "2026-11-16T00:00:00Z", "architecture": "arm64", "os": "linux", "config": {"Labels": labels}});
        let mut w = store.ingest().unwrap();
        io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (digest, _) = w.finish().unwrap();
        store.put_image(kiri_image::archive::from_config(name.into(), &digest, &cfg, Vec::new())).unwrap();
        digest
    }

    /// A listing reads each image's config once; later ones use what was
    /// read, a removed image's entry goes, and a new image is read.
    #[test]
    fn image_labels_are_read_once_and_follow_the_image_list() {
        let root = std::env::temp_dir().join(format!("kiri-label-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = Store::open(&root).unwrap();
        let a = put(&store, "demo:a", serde_json::json!({"k": "a"}));
        put(&store, "demo:b", serde_json::json!({}));
        let engine = Engine::boot(store).unwrap();
        let labels = |e: &Engine| e.image_labels(&e.store.images().unwrap());
        assert_eq!(labels(&engine), vec![serde_json::json!({"k": "a"}), serde_json::json!({})]);

        // Read from memory now: gone from disk, the labels are still there.
        std::fs::remove_file(engine.store.blob_path(&a).unwrap()).unwrap();
        assert_eq!(labels(&engine)[0], serde_json::json!({"k": "a"}));

        engine.store.remove_image("demo:a").unwrap();
        let c = put(&engine.store, "demo:c", serde_json::json!({"k": "c"}));
        assert_eq!(labels(&engine), vec![serde_json::json!({}), serde_json::json!({"k": "c"})]);
        let cache = engine.image_labels.lock().unwrap();
        assert!(!cache.contains_key(&a), "a removed image's labels are dropped");
        assert!(cache.contains_key(&c));
        drop(cache);
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod save_speed_tests {
    use super::*;
    use std::sync::atomic::Ordering;

    /// Many saves back to back from several threads (a compose up, a burst
    /// of exits) never wait for the disk: no save syncs the file itself
    /// (an fsync, 5 ms or more on a Mac's disk, so a save that waits for one
    /// is many times slower than the write), and the syncer thread syncs
    /// once per quiet moment, at most once a second during the burst, not
    /// once per save. Counted, not timed, so neither a busy machine nor a
    /// disk where syncing is free (tmpfs) changes the answer.
    #[test]
    fn back_to_back_saves_leave_syncing_to_the_syncer() {
        let root = std::env::temp_dir().join(format!("kiri-save-speed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let engine = Engine::boot(Store::open(&root).unwrap()).unwrap();
        engine.stopped.store(true, Ordering::SeqCst);
        let image = Image { mirror: None,
            name: "test:local".into(), digest: "sha256:test".into(), index_digest: None, config_digest: "sha256:test".into(),
            layers: Vec::new(), size: 0, platform: "linux/arm64".into(), created: String::new(), pulled_at: 0, config: Default::default(),
        };
        for i in 0..20 {
            let spec: Spec = serde_json::from_value(serde_json::json!({
                "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["true"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
                "restart": {"name": "no", "max_retries": 0}
            })).unwrap();
            engine.create(Some(format!("speed{i}")), spec, &image).unwrap();
        }
        // The creates' own sync, once it has happened: the burst starts quiet.
        let quiet = |n: u64| {
            let t = std::time::Instant::now();
            while engine.syncer_syncs.load(Ordering::SeqCst) == n && t.elapsed() < Duration::from_secs(30) {
                std::thread::sleep(Duration::from_millis(10));
            }
            engine.syncer_syncs.load(Ordering::SeqCst)
        };
        let before = quiet(0);
        let (threads, each) = (8, 100);
        let t = std::time::Instant::now();
        let (inline, saved): (Vec<u64>, Vec<Vec<std::time::Instant>>) = std::thread::scope(|s| {
            let saving: Vec<_> = (0..threads)
                .map(|_| {
                    s.spawn(|| {
                        let start = kiri_image::jsonfile::syncs_here();
                        let saved = (0..each).map(|_| {
                            engine.save();
                            std::time::Instant::now()
                        });
                        let saved = saved.collect();
                        (kiri_image::jsonfile::syncs_here() - start, saved)
                    })
                })
                .collect();
            saving.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let took = t.elapsed();
        let during = engine.syncer_syncs.load(Ordering::SeqCst) - before;
        eprintln!("{} saves from {threads} threads in {took:?}: synced by the saves {inline:?}, by the syncer {during}", threads * each);
        assert!(inline.iter().all(|&n| n == 0), "saves synced the file themselves: {inline:?} syncs per thread");
        // At most one a second while saves keep coming (`SYNC_AT_MOST`), and one
        // for each gap a busy machine leaves between them: `SYNC_QUIET` is
        // 100 ms, halved as these times are only near the saves' own.
        let mut saved = saved.concat();
        saved.push(t);
        saved.sort();
        let gaps = saved.windows(2).filter(|w| w[1] - w[0] >= Duration::from_millis(50)).count() as u64;
        assert!(during <= took.as_secs() + gaps + 2, "the syncer synced {during} times during {} saves in {took:?} with {gaps} gaps", threads * each);
        // And the last save is made durable soon after the burst.
        assert!(quiet(before + during) > before + during, "the syncer never synced after the burst");
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod start_gate_tests {
    use super::StartGate;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[test]
    fn an_exec_during_a_start_waits_for_it_and_no_longer() {
        let gate = Arc::new(StartGate::default());
        // Open: no wait at all.
        let t = Instant::now();
        gate.wait();
        assert!(t.elapsed() < Duration::from_secs(5));
        // Shut by a start: a waiter goes on only once the start is done,
        // however it ended (the guard opens it when dropped).
        let guard = gate.shut();
        let waiter = {
            let gate = gate.clone();
            std::thread::spawn(move || {
                let t = Instant::now();
                gate.wait();
                t.elapsed()
            })
        };
        std::thread::sleep(Duration::from_millis(100));
        assert!(!waiter.is_finished(), "an exec waits while the start is under way");
        drop(guard);
        let waited = waiter.join().unwrap();
        assert!(waited < Duration::from_secs(5), "waited {waited:?}");
        let t = Instant::now();
        gate.wait();
        assert!(t.elapsed() < Duration::from_secs(5), "open again");
    }
}

#[cfg(test)]
mod start_wait_tests {
    use super::*;

    /// An engine that never boots a VM, with one container that reads as
    /// Running, as during its start.
    fn engine(name: &str) -> (Arc<Engine>, String, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kiri-start-wait-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::boot(Store::open(&dir).unwrap()).unwrap();
        engine.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        let image = Image { mirror: None,
            name: "test:local".into(), digest: "sha256:test".into(), index_digest: None, config_digest: "sha256:test".into(),
            layers: Vec::new(), size: 0, platform: "linux/arm64".into(), created: String::new(), pulled_at: 0, config: Default::default(),
        };
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        })).unwrap();
        let id = engine.create(Some(name.into()), spec, &image).unwrap();
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Running;
        (engine, id, dir)
    }

    /// Nothing the engine owns may hold it: each one kept alive keeps its
    /// background threads, and a test run of hundreds ran macOS out of them.
    #[test]
    fn a_dropped_engine_is_freed() {
        let (engine, _, dir) = engine("freed");
        let weak = Arc::downgrade(&engine);
        drop(engine);
        // A background thread may hold it for a moment.
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while weak.strong_count() > 0 && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(weak.strong_count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A task's container is found again after its start by its task key
    /// (pause, update): its bare id is Docker's, which does not show it.
    #[test]
    fn a_task_container_is_resolved_after_its_start_by_its_task_key() {
        let (engine, first, dir) = engine("owned-after-start");
        let mut spec = engine.lock().containers[&first].spec.clone();
        spec.owner = Some(Owner { namespace: "k8s.io".into(), id: "pod".into() });
        let id = "c".repeat(64);
        engine.create_owned(&id, spec, Vec::new()).unwrap();
        assert_eq!(engine.resolve_after_start(&format!("{OWNED_KEY}{id}")).unwrap(), id);
        assert!(engine.resolve_after_start(&id).is_err(), "Docker's names do not reach it");
        assert_eq!(engine.resolve_after_start(&first).unwrap(), first);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `--pid container:` needs a running target other than itself, as
    /// with Docker, and such a container starts after the others.
    #[test]
    fn pid_container_must_be_another_running_one() {
        let (engine, target, dir) = engine("pid-target");
        assert_eq!(engine.pid_container("me", "pid-target").unwrap(), target);
        assert!(matches!(engine.pid_container(&target, &target), Err(Error::BadRequest(m)) if m == "cannot join own PID namespace"));
        assert!(matches!(engine.pid_container("me", "nosuch"), Err(Error::NotFound(_))));
        let mut st = engine.lock();
        let c = st.containers.get_mut(&target).unwrap();
        assert!(!joins_others(c));
        c.spec.pid_mode = "container:x".into();
        assert!(joins_others(c), "starts after the one it joins");
        c.status = Status::Exited;
        drop(st);
        assert!(matches!(engine.pid_container("me", &target), Err(Error::Conflict(m)) if m == format!("cannot join PID of a non running container: {target}")));
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn shut(engine: &Engine, id: &str) -> StartGuard {
        engine.lock().containers.get_mut(id).unwrap().begin_start()
    }

    /// `docker pause` (and the pause `docker commit` makes first) during a
    /// start waits for it: a child frozen while it fills a new volume never
    /// finishes, and the start, the commit and every stop behind them would
    /// wait forever.
    #[test]
    fn a_pause_during_a_start_waits_for_it() {
        let (engine, id, dir) = engine("pause");
        for paused in [true, false] {
            let guard = shut(&engine, &id);
            let pausing = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || engine.pause(&id, paused))
            };
            std::thread::sleep(Duration::from_millis(150));
            assert!(!pausing.is_finished(), "pause({paused}) went ahead during a start");
            drop(guard);
            // No VM here: it fails then, but only once the start is done.
            let _ = pausing.join().unwrap();
        }
        for (what, call) in [
            ("update", Box::new(|e: &Engine, id: &str| e.update(id, Limits::default(), None).map(|_| ())) as Box<dyn Fn(&Engine, &str) -> Result<(), Error> + Send>),
            ("connect", Box::new(|e: &Engine, id: &str| e.connect("bridge", id, Vec::new(), String::new(), String::new(), String::new()))),
            ("disconnect", Box::new(|e: &Engine, id: &str| e.disconnect("bridge", id))),
        ] {
            let guard = shut(&engine, &id);
            let calling = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || call(&engine, &id))
            };
            std::thread::sleep(Duration::from_millis(150));
            assert!(!calling.is_finished(), "{what} went ahead during a start");
            drop(guard);
            let _ = calling.join().unwrap();
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A copy sent while a start is under way looks the container up once
    /// the start is done: a `--rm` one whose start failed meanwhile is gone,
    /// and the copy must fail rather than write into a folder made again
    /// for a container that no longer exists.
    #[test]
    fn a_copy_during_a_start_looks_again_once_it_is_done() {
        let (engine, id, dir) = engine("copy");
        let guard = shut(&engine, &id);
        let copying = {
            let (engine, id) = (engine.clone(), id.clone());
            std::thread::spawn(move || engine.copy(&id, kiri_proto::copy_op::IN, "/", 0).map(|_| ()))
        };
        std::thread::sleep(Duration::from_millis(150));
        assert!(!copying.is_finished(), "a copy went ahead during a start");
        // The start fails and takes the `--rm` container with it.
        engine.lock().containers.remove(&id);
        drop(guard);
        let r = copying.join().unwrap();
        assert!(matches!(r, Err(Error::NotFound(_))), "{r:?}");
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn copy_mounts_and_flags_scope_mounts_and_readonly_rootfs() {
        let (engine, id, dir) = engine("copy-mounts");
        let mut s = engine.lock().containers[&id].spec.clone();
        s.mounts = vec![
            "/var/lib/kiri/volumes/pg/_data\t/var/lib/postgresql/data\tcreate,copyup".into(),
            "tmpfs\t/tmp\ttmpfs,noexec,nosuid,nodev".into(),
        ];
        s.readonly_rootfs = true;
        let (mounts, flags) = copy_mounts_and_flags(&engine, &s, kiri_proto::copy_op::IN, kiri_proto::copy_flags::CHUNKED).unwrap();
        assert_eq!(mounts, s.mounts);
        assert_eq!(flags, kiri_proto::copy_flags::CHUNKED | kiri_proto::copy_flags::READONLY_ROOTFS);
        for op in [kiri_proto::copy_op::OUT, kiri_proto::copy_op::STAT] {
            let (mounts, flags) = copy_mounts_and_flags(&engine, &s, op, 0).unwrap();
            assert_eq!(mounts, s.mounts);
            assert_eq!(flags, 0);
        }
        for op in [kiri_proto::copy_op::EXPORT, kiri_proto::copy_op::DIFF, kiri_proto::copy_op::COMMIT, kiri_proto::copy_op::UPPER] {
            let (mounts, flags) = copy_mounts_and_flags(&engine, &s, op, 0).unwrap();
            assert!(mounts.is_empty(), "op {op} must not mount volumes/binds");
            assert_eq!(flags, 0);
        }
        // Forged mount lines in stored specs fail copy_mounts_and_flags on archive ops.
        let mut bad = s.clone();
        bad.mounts = vec!["/var/lib/kiri/volumes/pg/_data\t/data\tcreate\text4\t/dev/vda\t0\t".into()];
        assert!(copy_mounts_and_flags(&engine, &bad, kiri_proto::copy_op::OUT, 0).is_err());
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The exit of a container whose start waited for its root can be
    /// reported before the start ends: it is then not made live (the next
    /// run's early input would go straight to a guest with no process for
    /// it), and its `start` still comes before its `die`, once.
    #[test]
    fn an_exit_that_overtakes_its_start() {
        let (engine, id, dir) = engine("overtaken");
        let (_, events) = engine.subscribe();
        let actions = || events.try_iter().filter(|e| e["Actor"]["ID"] == id.as_str()).map(|e| e["Action"].as_str().unwrap_or("").to_owned()).collect::<Vec<_>>();
        // In order: live, and its `start` sent.
        engine.lock().containers.get_mut(&id).unwrap().start_owed = true;
        assert_eq!(engine.take_early(&id, 0), Early::Live { close: false });
        assert!(engine.lock().containers[&id].live);
        assert_eq!(actions(), ["start"]);
        // Its exit first, then the end of the start: no second `start`.
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.live = false;
            c.start_owed = true;
            c.early_input = b"early".to_vec();
            c.early_close = true;
        }
        let exits = engine.lock().containers[&id].exits;
        engine.on_event(LinkId::AGENT, Event::Exited { id: &id, code: 0, oom: false });
        assert_eq!(engine.take_early(&id, exits), Early::Gone);
        let st = engine.lock();
        let c = &st.containers[&id];
        assert!(!c.live, "an exited run is not made live again");
        assert!(c.early_input.is_empty() && !c.early_close, "its early input went with it");
        drop(st);
        assert_eq!(actions(), ["start", "die"]);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `docker start -ai` on an already-exited container opens `/attach` and
    /// streams stdin before `POST /start` runs. Early stdin and EOF from an
    /// attach taken at the current exit generation must be buffered for the
    /// upcoming start (#1399), while writes from an older exit generation
    /// return BrokenPipe so finished runs cannot leak input into later starts.
    #[test]
    fn attach_on_exited_container_buffers_early_stdin_and_rejects_stale_run() {
        let (engine, id, dir) = engine("restart-stdin");
        let (_, _, gen0, _rx0) = engine.attach(&id).unwrap();
        assert_eq!(gen0, 0);
        // Simulate first run completing.
        engine.on_event(LinkId::AGENT, Event::Exited { id: &id, code: 0, oom: false });
        // A stale attach from gen0 gets BrokenPipe and cannot leak into run 2.
        let err = engine.input_for(&id, b"stale", Some(gen0)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe, "stale attach must not write into next run");
        let err = engine.close_stdin_for(&id, Some(gen0)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe, "stale attach must not close next run stdin");
        let err = engine.input(&id, b"unattached").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe, "unscoped input on exited container still fails");

        // Fresh attach on the exited container (as `docker start -ai` does)
        // buffers stdin + EOF at exit generation 1 until `take_early` drains them.
        let (attached_id, _tty, gen1, _rx1) = engine.attach(&id).unwrap();
        assert_eq!(attached_id, id);
        assert_eq!(gen1, 1);
        engine.input_for(&id, b"echo OK\n", Some(gen1)).unwrap();
        engine.close_stdin_for(&id, Some(gen1)).unwrap();
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            assert_eq!(c.early_input, b"echo OK\n");
            assert!(c.early_close);
            c.status = Status::Running;
        }
        assert_eq!(engine.take_early(&id, gen1), Early::Input(b"echo OK\n".to_vec()));
        assert_eq!(engine.take_early(&id, gen1), Early::Live { close: true });

        // Exiting again clears any unconsumed early input and rejects writes from gen1.
        engine.on_event(LinkId::AGENT, Event::Exited { id: &id, code: 0, oom: false });
        let err = engine.input_for(&id, b"late", Some(gen1)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert!(engine.lock().containers[&id].early_input.is_empty());
        assert!(!engine.lock().containers[&id].early_close);

        // Streams larger than the 8 MiB early buffer apply backpressure until
        // `take_early` drains them instead of breaking the pipe (`stdin-200mb`).
        let (_, _, gen2, _rx2) = engine.attach(&id).unwrap();
        let big = vec![b'x'; 8 * 1024 * 1024 + 64 * 1024];
        let writer = std::thread::spawn({
            let engine = engine.clone();
            let id = id.clone();
            move || {
                engine.input_for(&id, &big, Some(gen2)).unwrap();
                engine.close_stdin_for(&id, Some(gen2)).unwrap();
            }
        });
        // Wait until the early buffer fills to the 8 MiB cap.
        for _ in 0..200 {
            if engine.lock().containers[&id].early_input.len() == 8 * 1024 * 1024 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(engine.lock().containers[&id].early_input.len(), 8 * 1024 * 1024);
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Running;
        let first = match engine.take_early(&id, gen2) {
            Early::Input(v) => v.len(),
            other => panic!("expected first drained chunk, got {other:?}"),
        };
        assert_eq!(first, 8 * 1024 * 1024);
        writer.join().unwrap();
        let second = match engine.take_early(&id, gen2) {
            Early::Input(v) => v.len(),
            other => panic!("expected tail chunk, got {other:?}"),
        };
        assert_eq!(second, 64 * 1024);
        assert_eq!(engine.take_early(&id, gen2), Early::Live { close: true });

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// An exec's output stream ends only once its exit code is recorded: on
    /// its exit, and when the VM stops under it. docker-java inspects the exec
    /// as soon as the stream closes and needs `ExitCode` then (#551).
    #[test]
    fn an_exec_has_its_exit_code_when_its_stream_ends() {
        let (engine, id, dir) = engine("exec-exit");
        let exec = |argv: &str| engine.exec_create(&id, ExecConfig { console_size: None, argv: vec![argv.into()], env: Vec::new(), cwd: "/".into(), user: String::new(), tty: false, stdin: false, privileged: false, internal: true, caps: None, report: false }).unwrap();
        let attach = |exec_id: &str| {
            let (tx, rx) = mpsc::channel();
            let mut st = engine.lock();
            let e = st.execs.get_mut(exec_id).unwrap();
            e.running = true;
            e.attached.push(tx);
            rx
        };
        let state = |exec_id: &str| engine.with_exec(exec_id, |e| (e.running, e.exit_code)).unwrap();
        let (exited, lost, never) = (exec("exited"), exec("lost"), exec("never"));
        assert_eq!(state(&never), (false, None), "an exec not started has no exit code, as in Docker");
        let rx = attach(&exited);
        engine.on_event(LinkId::AGENT, Event::Exited { id: &exited, code: 3, oom: false });
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected)), "its stream ended");
        assert_eq!(state(&exited), (false, Some(3)));
        let rx = attach(&lost);
        engine.on_event(LinkId::AGENT, Event::Lost);
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected)), "its stream ended with the VM");
        assert_eq!(state(&lost), (false, Some(255)));
        assert_eq!(state(&exited), (false, Some(3)), "a finished exec keeps its own code");
        assert!(matches!(engine.with_exec(&never, |_| ()), Err(Error::NotFound(_))), "an unstarted exec goes away when its container stops");
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A container removed while a call waited for its start (a `--rm` one
    /// whose start failed, or that exited before the start returned) is
    /// not found by that call. It must not abort the daemon.
    #[test]
    fn a_container_removed_while_a_call_waited_for_its_start_is_not_found() {
        for what in ["pause", "update", "connect", "disconnect"] {
            let (engine, id, dir) = engine(&format!("removed-{what}"));
            let guard = shut(&engine, &id);
            let calling = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || match what {
                    "pause" => engine.pause(&id, true),
                    "update" => engine.update(&id, Limits::default(), None),
                    "connect" => engine.connect("bridge", &id, Vec::new(), String::new(), String::new(), String::new()),
                    _ => engine.disconnect("bridge", &id),
                })
            };
            std::thread::sleep(Duration::from_millis(150));
            assert!(!calling.is_finished(), "{what} went ahead during a start");
            engine.lock().containers.remove(&id);
            drop(guard);
            let r = calling.join().unwrap_or_else(|_| panic!("{what} panicked"));
            assert!(matches!(r, Err(Error::NotFound(_))), "{what}: {r:?}");
            drop(engine);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn failed_guest_update_preserves_container_limits_and_persisted_state() {
        let (engine, id, dir) = engine("update-guest-fail");
        let orig_limits = Limits {
            cpu_quota: 30_000,
            cpu_period: 60_000,
            ..Default::default()
        };
        let orig_restart = RestartPolicy { name: "no".into(), max_retries: 0 };
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Exited;
            c.spec.limits = orig_limits;
            c.spec.restart = orig_restart.clone();
        }
        engine.save();
        let saved_bytes = std::fs::read(dir.join("containers.json")).unwrap();
        engine.set_status(&id, Status::Running);
        let (_, events) = engine.subscribe();

        let new_limits = Limits {
            nano_cpus: 1_000_000_000,
            ..Default::default()
        };
        let new_restart = RestartPolicy { name: "always".into(), max_retries: 0 };

        // `engine` is running without a VM (`stopped == true`), so `vm()?.update(...)` fails.
        let err = engine.update(&id, new_limits, Some(new_restart.clone())).unwrap_err();
        assert!(matches!(err, Error::Io(_)), "expected Io error from failed guest update, got {err:?}");
        assert_eq!(engine.with(&id, |c| (c.spec.limits, c.spec.restart.clone())).unwrap(), (orig_limits, orig_restart.clone()));
        assert!(events.try_iter().all(|e| e["Action"] != "update"), "failed update must not emit an update event");

        // `containers.json` on disk is byte-for-byte untouched and reloads with the original limits.
        assert_eq!(std::fs::read(dir.join("containers.json")).unwrap(), saved_bytes);
        let reloaded = boot_without_vm(&dir);
        assert_eq!(reloaded.with(&id, |c| (c.spec.limits, c.spec.restart.clone())).unwrap(), (orig_limits, orig_restart));
        drop(reloaded);

        // Once stopped, `update` needs no guest call and persists cleanly.
        engine.set_status(&id, Status::Exited);
        engine.update(&id, new_limits, Some(new_restart.clone())).unwrap();
        let reloaded = boot_without_vm(&dir);
        assert_eq!(reloaded.with(&id, |c| (c.spec.limits, c.spec.restart.clone())).unwrap(), (new_limits, new_restart));
        drop(reloaded);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `docker rm -f` of a running `--rm` container: its exit, reported while
    /// the rm waits for the kill, removes it and notes its code. The rm must
    /// not note a second one (0, with no container left to read), or a
    /// `docker run --rm` waiting on it exits 0, not 137. A code the container
    /// exited with by itself as the kill landed (3) is kept the same way; a
    /// container without `--rm` is removed by the rm, with its code.
    #[test]
    fn a_force_remove_keeps_the_exit_code_of_a_container_that_removed_itself() {
        for (auto_remove, code) in [(true, 137), (true, 3), (false, 137)] {
            let (engine, id, dir) = engine(&format!("rm-code-{auto_remove}-{code}"));
            engine.lock().containers.get_mut(&id).unwrap().spec.auto_remove = auto_remove;
            let waiters: Vec<_> = ["removed", "next-exit", "not-running"]
                .into_iter()
                .map(|cond| {
                    let (engine, id) = (engine.clone(), id.clone());
                    (cond, std::thread::spawn(move || engine.wait(&id, cond)))
                })
                .collect();
            let removing = {
                let (engine, id) = (engine.clone(), id.clone());
                std::thread::spawn(move || engine.remove(&id, true, false))
            };
            // The rm now waits for the exit of what it killed.
            std::thread::sleep(Duration::from_millis(150));
            assert!(!removing.is_finished(), "the rm did not wait for the exit");
            engine.on_event(LinkId::AGENT, Event::Exited { id: &id, code, oom: false });
            let r = removing.join().unwrap();
            assert!(r.is_ok(), "rm -f: {r:?}");
            let notes: Vec<i32> = engine.lock().removed.iter().filter(|(r, _)| *r == id).map(|(_, c)| *c).collect();
            assert_eq!(notes, [code], "--rm {auto_remove}: one removal, with its real exit code");
            for (cond, w) in waiters {
                assert_eq!(w.join().unwrap().unwrap(), code, "wait {cond}, --rm {auto_remove}");
            }
            drop(engine);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// A second container made with a volume (named or anonymous) that a
    /// start under way also uses waits for that start before it reaches the
    /// guest; one sharing no volume, or only a bind or tmpfs mount, does not.
    #[test]
    fn a_start_sharing_a_volume_waits_for_the_earlier_one() {
        let (engine, first, dir) = engine("shared-volume");
        let spec = |v: serde_json::Value| -> Spec {
            let mut s = engine.lock().containers[&first].spec.clone();
            s.volumes = v["named"].as_array().into_iter().flatten().map(|x| x.as_str().unwrap().to_owned()).collect();
            s.anon_volumes = v["anon"].as_array().into_iter().flatten().map(|x| x.as_str().unwrap().to_owned()).collect();
            s.mount_info = v["info"].as_array().cloned().unwrap_or_default();
            s
        };
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&first).unwrap();
            c.spec.volumes = vec!["data".into()];
            c.spec.anon_volumes = vec!["anon1".into()];
        }
        let guard = shut(&engine, &first);
        let gates = |spec: &Spec| shared_volume_gates(&engine.lock(), "other", spec);
        // Named, anonymous and `--mount` volumes are all found.
        for s in [spec(serde_json::json!({"anon": ["anon1"]})), spec(serde_json::json!({"info": [{"Type": "volume", "Name": "data"}]}))] {
            assert_eq!(gates(&s).len(), 1);
        }
        let found = gates(&spec(serde_json::json!({"named": ["data"]})));
        assert_eq!(found.len(), 1);
        let waiting = {
            let g = found[0].clone();
            std::thread::spawn(move || g.wait())
        };
        std::thread::sleep(Duration::from_millis(100));
        assert!(!waiting.is_finished(), "a start sharing a volume goes ahead during the fill");
        drop(guard);
        waiting.join().unwrap();
        let guard = shut(&engine, &first);
        // No volume shared: nothing to wait for.
        assert!(gates(&spec(serde_json::json!({"named": ["other"]}))).is_empty());
        assert!(gates(&spec(serde_json::json!({}))).is_empty());
        // A bind or tmpfs mount is not a volume, even at the same place.
        assert!(gates(&spec(serde_json::json!({"info": [{"Type": "bind", "Name": "data", "Source": "data"}, {"Type": "tmpfs", "Destination": "/data"}]}))).is_empty());
        // The container itself is not collected, and an open gate is not.
        let own = spec(serde_json::json!({"named": ["data"]}));
        assert!(shared_volume_gates(&engine.lock(), &first, &own).is_empty());
        drop(guard);
        assert!(gates(&spec(serde_json::json!({"named": ["data"]}))).is_empty());
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What `start_on_vm` does under the engine lock for container `id`:
    /// begin its start, then collect the shut gates of others sharing a volume.
    fn begin(engine: &Engine, id: &str) -> (StartGuard, Vec<Arc<StartGate>>) {
        let mut st = engine.lock();
        let guard = st.containers.get_mut(id).unwrap().begin_start();
        let spec = st.containers[id].spec.clone();
        let earlier = shared_volume_gates(&st, id, &spec);
        (guard, earlier)
    }

    /// C fills v1 for a long time; B uses v2; A uses both.
    fn three(name: &str) -> (Arc<Engine>, [String; 3], PathBuf) {
        let (engine, c, dir) = engine(name);
        let image = Image { mirror: None,
            name: "test:local".into(), digest: "sha256:test".into(), index_digest: None, config_digest: "sha256:test".into(),
            layers: Vec::new(), size: 0, platform: "linux/arm64".into(), created: String::new(), pulled_at: 0, config: Default::default(),
        };
        let base = engine.lock().containers[&c].spec.clone();
        let with = |vols: &[&str]| {
            let mut s = base.clone();
            s.volumes = vols.iter().map(|v| (*v).to_owned()).collect();
            s
        };
        engine.lock().containers.get_mut(&c).unwrap().spec = with(&["v1"]);
        let b = engine.create(Some(format!("{name}-b")), with(&["v2"]), &image).unwrap();
        let a = engine.create(Some(format!("{name}-a")), with(&["v1", "v2"]), &image).unwrap();
        (engine, [c, b, a], dir)
    }

    /// A waits for C's fill and for B's first start; B's first start ends
    /// and B starts again (restart policy, `docker restart`) while A still
    /// waits: B's second start waits for A, which began before it. Each
    /// start has a gate of its own, so A is not held by B's second start,
    /// and both end once C's fill is done. Waits are bounded: a hang shows
    /// as a failed assertion, not a stuck test.
    #[test]
    fn a_restarted_container_and_one_waiting_for_it_do_not_wait_for_each_other() {
        let (engine, [c, b, a], dir) = three("restart-cycle");
        let (guard_c, earlier_c) = begin(&engine, &c);
        assert!(earlier_c.is_empty());
        let (guard_b1, earlier_b1) = begin(&engine, &b);
        assert!(earlier_b1.is_empty(), "B shares nothing with C");
        let gate_c = engine.lock().containers[&c].start_gate.clone();
        let (guard_a, mut earlier_a) = begin(&engine, &a);
        assert_eq!(earlier_a.len(), 2, "A waits for C and for B");
        // The map's order is arbitrary: C's first, as in the hang.
        earlier_a.sort_by_key(|g| !Arc::ptr_eq(g, &gate_c));
        let start_a = std::thread::spawn(move || {
            for g in &earlier_a {
                g.wait();
            }
            drop(guard_a);
        });
        std::thread::sleep(Duration::from_millis(100));
        drop(guard_b1);
        let (guard_b2, earlier_b2) = begin(&engine, &b);
        assert_eq!(earlier_b2.len(), 1, "B's second start waits for A, which began before it");
        let start_b2 = std::thread::spawn(move || {
            for g in &earlier_b2 {
                g.wait();
            }
            drop(guard_b2);
        });
        std::thread::sleep(Duration::from_millis(100));
        drop(guard_c);
        let t0 = std::time::Instant::now();
        while !(start_a.is_finished() && start_b2.is_finished()) && t0.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let (a_done, b_done) = (start_a.is_finished(), start_b2.is_finished());
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
        assert!(a_done && b_done, "after C's fill ended: A's start finished: {a_done}, B's second start finished: {b_done}");
    }

    /// A gate opened by an older start stays open when the container starts
    /// again: waiters that took it are not held by the new start.
    #[test]
    fn a_new_start_does_not_shut_the_gate_an_older_start_opened() {
        let (engine, id, dir) = engine("own-gate");
        let guard = shut(&engine, &id);
        let old = engine.lock().containers[&id].start_gate.clone();
        drop(guard);
        let guard = shut(&engine, &id);
        assert!(!old.is_shut() && engine.lock().containers[&id].start_gate.is_shut());
        drop(guard);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A start that waited ends instead of running when Kiri began to stop
    /// meanwhile or the VM went; not when it was stopping already at the
    /// claim (its signals did not reach it, as before), and not when it had
    /// nothing to wait for (the caller does not look).
    #[test]
    fn a_start_that_waited_does_not_run_after_a_stop() {
        // (halted at claim, halting now, vm gone) -> refuse
        assert!(refuse_after_wait(false, true, false), "Kiri began to stop while it waited");
        assert!(refuse_after_wait(false, false, true), "the VM went");
        assert!(refuse_after_wait(true, true, true));
        assert!(!refuse_after_wait(false, false, false));
        assert!(!refuse_after_wait(true, true, false), "stopping before the claim: as it was");
        assert!(!refuse_after_wait(true, false, false));
        // The flags it reads.
        let (engine, _id, dir) = engine("halting");
        engine.stopped.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!engine.halting());
        engine.parking.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(engine.halting());
        engine.parking.store(false, std::sync::atomic::Ordering::SeqCst);
        engine.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(engine.halting());
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A start by the restart policy that waited and is refused because Kiri
    /// began to stop stays pending, so Stop's hold keeps it and Start
    /// brings it back; a user start is not made pending; nothing is refused
    /// when Kiri was stopping at the claim, or is not stopping.
    #[test]
    fn a_refused_policy_start_stays_pending_for_stop_to_hold() {
        let (engine, id, dir) = engine("refused");
        let spec = {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.spec.restart.name = "always".into();
            c.spec.clone()
        };
        // As after the claim: Running, pending taken, gate shut.
        let claimed = |engine: &Engine, pending: bool| {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Running;
            c.restart_pending = pending;
        };
        let holds = |engine: &Engine| {
            let st = engine.lock();
            let c = &st.containers[&id];
            (c.status == Status::Running || c.restart_pending) && comes_back(c)
        };
        // (1) Kiri began to stop during the wait (the engine's stopped flag is set).
        for reason in [Start::Restart, Start::DaemonRestart, Start::Held] {
            claimed(&engine, false);
            let guard = shut(&engine, &id);
            let e = engine.refuse_waited_start(&id, &spec, reason, false, || false);
            drop(guard);
            assert!(matches!(&e, Some(Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock), "refused");
            let st = engine.lock();
            let c = &st.containers[&id];
            assert!(c.status != Status::Running && c.restart_pending, "still pending, not running");
            drop(st);
            assert!(holds(&engine), "Stop holds it");
        }
        // (2) A user start is not made pending.
        claimed(&engine, false);
        assert!(engine.refuse_waited_start(&id, &spec, Start::User, false, || false).is_some());
        assert!(!engine.lock().containers[&id].restart_pending);
        // The VM gone: not put back (recovery's own path).
        claimed(&engine, false);
        assert!(engine.refuse_waited_start(&id, &spec, Start::Restart, false, || true).is_some());
        assert!(!engine.lock().containers[&id].restart_pending);
        // (3) Stopping at the claim: as it was. Not stopping: not refused.
        claimed(&engine, false);
        assert!(engine.refuse_waited_start(&id, &spec, Start::Restart, true, || false).is_none());
        assert!(engine.lock().containers[&id].status == Status::Running);
        engine.stopped.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(engine.refuse_waited_start(&id, &spec, Start::Restart, false, || false).is_none());
        assert!(engine.lock().containers[&id].status == Status::Running);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod leave_first_network_tests {
    use super::*;
    use super::super::network::{parse_ipam, Settings};

    /// An engine that never boots a VM, with one created (not running)
    /// container on the default bridge, and user networks `names`
    /// (`internal` ones as such), each on its own /24.
    fn engine(name: &str, nets: &[(&str, bool)]) -> (Arc<Engine>, String, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kiri-leave-first-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::boot(Store::open(&dir).unwrap()).unwrap();
        engine.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        for (i, (net, internal)) in nets.iter().enumerate() {
            let ipam = parse_ipam(&serde_json::json!({"Config": [{"Subnet": format!("10.98.{i}.0/24")}]})).unwrap();
            engine.lock_networks().create(net, Settings { ipam, internal: *internal, ..Default::default() }).unwrap();
        }
        let image = Image { mirror: None,
            name: "test:local".into(), digest: "sha256:test".into(), index_digest: None, config_digest: "sha256:test".into(),
            layers: Vec::new(), size: 0, platform: "linux/arm64".into(), created: String::new(), pulled_at: 0, config: Default::default(),
        };
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "30"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "bridge", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        })).unwrap();
        let id = engine.create(Some("probe".into()), spec, &image).unwrap();
        (engine, id, dir)
    }

    fn spec(engine: &Engine, id: &str) -> Spec {
        engine.lock().containers[id].spec.clone()
    }

    fn connect(engine: &Engine, net: &str, id: &str, aliases: &[&str], ip: &str) {
        engine.connect(net, id, aliases.iter().map(|a| (*a).to_owned()).collect(), ip.into(), String::new(), String::new()).unwrap();
    }

    fn done(engine: Arc<Engine>, dir: PathBuf) {
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The names a rename puts in the guest: the container's own, its
    /// aliases on each network, whether a network has IPv4 addresses, and
    /// nothing for a stopped container or the default bridge.
    #[test]
    fn a_rename_names_each_network_with_its_aliases_and_address_kind() {
        let (engine, id, dir) = engine("rename", &[("front", false), ("back6", false)]);
        connect(&engine, "front", &id, &["web"], "");
        connect(&engine, "back6", &id, &["api"], "");
        // Stopped: nothing to tell the guest.
        engine.rename(&id, "first").unwrap();
        assert!(engine.dns_names_after_rename(&id).is_empty());
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.pid = 4242;
            c.status = Status::Running;
            c.ip = None;
            c.extra_ips = vec![("front".to_owned(), [10, 98, 0, 5]), ("back6".to_owned(), [10, 98, 1, 5])];
            c.extra_ip6s = vec![("back6".to_owned(), [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5])];
        }
        engine.lock_networks().find_mut("back6").unwrap().no_ipv4 = true;
        engine.rename(&id, "second").unwrap();
        let mut sent = engine.dns_names_after_rename(&id);
        sent.sort_by(|a, b| a.0.cmp(&b.0));
        let short = engine.lock().containers[&id].short_id().to_owned();
        let bridge_of = |n: &str| engine.lock_networks().find(n).unwrap().bridge.clone();
        assert_eq!(sent.len(), 2);
        let front = sent.iter().find(|u| u.0 == bridge_of("front")).unwrap();
        assert_eq!((front.1, front.3, front.4.clone()), ([10, 98, 0, 5], true, vec!["second".to_owned(), short.clone(), "web".to_owned()]));
        let back = sent.iter().find(|u| u.0 == bridge_of("back6")).unwrap();
        assert_eq!((back.1, back.2.is_some(), back.3, back.4.clone()), ([10, 98, 1, 5], true, false, vec!["second".to_owned(), short, "api".to_owned()]));
        done(engine, dir);
    }

    /// On its first network a rename names the container as its start did:
    /// its name, aliases and hostname (its short ID when it has none). The
    /// default bridge has no embedded DNS and gets nothing.
    #[test]
    fn a_rename_names_the_first_network_with_aliases_and_hostname() {
        let (engine, id, dir) = engine("rename-first", &[("front", false)]);
        let short = engine.lock().containers[&id].short_id().to_owned();
        let bridge = engine.lock_networks().find("front").unwrap().bridge.clone();
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.pid = 4242;
            c.status = Status::Running;
            c.ip = Some([10, 98, 0, 7]);
            c.spec.network_mode = "front".into();
            c.spec.aliases = vec!["db".into()];
        }
        engine.rename(&id, "first").unwrap();
        assert_eq!(engine.dns_names_after_rename(&id), [(bridge.clone(), [10, 98, 0, 7], None, true, vec!["first".to_owned(), short, "db".to_owned()])]);
        engine.lock().containers.get_mut(&id).unwrap().spec.hostname = "box".into();
        engine.rename(&id, "second").unwrap();
        assert_eq!(engine.dns_names_after_rename(&id), [(bridge, [10, 98, 0, 7], None, true, vec!["second".to_owned(), "box".to_owned(), "db".to_owned()])]);
        engine.lock().containers.get_mut(&id).unwrap().spec.network_mode = "bridge".into();
        assert!(engine.dns_names_after_rename(&id).is_empty(), "nothing for the default bridge");
        done(engine, dir);
    }

    /// The names sent with a rename are each there once, and never more than
    /// the guest takes in one frame: the container's own name stays first.
    #[test]
    fn a_renames_names_are_deduplicated_and_bounded() {
        let mut names = vec!["web".to_owned(), "abc123".to_owned(), "WEB".to_owned(), String::new()];
        names.extend((0..400).map(|i| format!("alias{}", i % 300)));
        let sent = super::rename_names(names);
        assert_eq!(sent.len(), kiri_proto::MAX_DNS_NAMES);
        assert_eq!(sent[..3], ["web", "abc123", "alias0"]);
        let unique: std::collections::HashSet<_> = sent.iter().map(|n| n.to_ascii_lowercase()).collect();
        assert_eq!(unique.len(), sent.len());
        let (engine, id, dir) = engine("rename-many", &[("front", false)]);
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.pid = 4242;
            c.status = Status::Running;
            c.ip = Some([10, 98, 0, 8]);
            c.spec.network_mode = "front".into();
            c.spec.aliases = (0..300).map(|i| format!("a{i}")).collect();
        }
        engine.rename(&id, "many").unwrap();
        let sent = engine.dns_names_after_rename(&id);
        assert_eq!(sent[0].4.len(), kiri_proto::MAX_DNS_NAMES);
        assert_eq!(sent[0].4[0], "many");
        let short = engine.lock().containers[&id].short_id().to_owned();
        assert_eq!(sent[0].4[1], short, "the hostname survives the cap");
        // The frame the guest gets decodes.
        let mut buf = Vec::new();
        kiri_proto::encode_dns_rename(&mut buf, &id, &sent[0].0, sent[0].1, sent[0].2, sent[0].3, &sent[0].4);
        assert!(kiri_proto::decode(&buf).is_ok());
        done(engine, dir);
    }

    /// A rename waits for the container's lifecycle lock, which a start holds
    /// from reading the name until its pid is set (and a stop, kill or
    /// remove holds too): a start never registers the name a rename replaced.
    #[test]
    fn a_rename_waits_for_a_start_or_stop_under_way() {
        let (engine, id, dir) = engine("order-life", &[]);
        let lifecycle = engine.lifecycle(&id).unwrap();
        let held = lifecycle.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let (e2, id2) = (engine.clone(), id.clone());
        let t = std::thread::spawn(move || {
            e2.rename(&id2, "later").unwrap();
            tx.send(()).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "renamed while a start held the lifecycle");
        assert_eq!(engine.lock().containers[&id].name, "probe");
        drop(held);
        rx.recv_timeout(Duration::from_secs(5)).expect("renamed once the start was done");
        t.join().unwrap();
        assert_eq!(engine.lock().containers[&id].name, "later");
        done(engine, dir);
    }

    /// A rename waits for a change of the same container's guest names under
    /// way (a network joined or left), and for a start: it is never told to
    /// the guest in the middle of one, or over it.
    #[test]
    fn a_rename_waits_for_the_names_change_under_way() {
        let (engine, id, dir) = engine("order", &[]);
        let sync = engine.names_sync(&id).unwrap();
        let held = sync.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let (e2, id2) = (engine.clone(), id.clone());
        let t = std::thread::spawn(move || {
            e2.rename(&id2, "later").unwrap();
            tx.send(()).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "renamed while a names change held the order");
        assert_eq!(engine.lock().containers[&id].name, "probe");
        drop(held);
        rx.recv_timeout(Duration::from_secs(5)).expect("renamed once the change was done");
        t.join().unwrap();
        assert_eq!(engine.lock().containers[&id].name, "later");
        done(engine, dir);
    }

    /// A container name starts with a letter or digit, as Docker's does.
    #[test]
    fn a_container_name_starts_with_a_letter_or_digit() {
        for ok in ["a", "db", "0db", "my_db-1.x", "DB"] {
            assert!(valid_container_name(ok), "{ok}");
        }
        for bad in ["", ".db", "-db", "_db", "d b", "d/b", "dé"] {
            assert!(!valid_container_name(bad), "{bad}");
        }
        let (engine, id, dir) = engine("badname", &[]);
        assert!(matches!(engine.rename(&id, "_x"), Err(Error::BadRequest(_))));
        done(engine, dir);
    }

    /// The .NET Aspire sequence: created on bridge, connected to a session
    /// network, disconnected from bridge. The session network becomes its
    /// first, with its own aliases, and the record on disk agrees.
    #[test]
    fn leaving_the_first_network_makes_the_other_one_first() {
        let (engine, id, dir) = engine("one", &[("probe-net", false)]);
        connect(&engine, "probe-net", &id, &["web"], "");
        let (_, events) = engine.subscribe();
        engine.disconnect("bridge", &id).unwrap();
        let s = spec(&engine, &id);
        assert_eq!(s.network_mode, "probe-net");
        assert_eq!(s.aliases, ["web"]);
        assert!(s.extra_networks.is_empty(), "{:?}", s.extra_networks);
        assert!(!s.left_all_networks);
        let sent: Vec<_> = events.try_iter().filter(|e| e["Type"] == "network").map(|e| (e["Action"].as_str().unwrap().to_owned(), e["Actor"]["Attributes"]["name"].as_str().unwrap().to_owned())).collect();
        assert_eq!(sent, [("disconnect".to_owned(), "bridge".to_owned())]);
        let saved: Vec<Saved> = serde_json::from_slice(&std::fs::read(&engine.records).unwrap()).unwrap();
        assert_eq!(saved.iter().find(|c| c.id == id).unwrap().spec.network_mode, "probe-net");
        // It is no longer on bridge.
        assert!(matches!(engine.disconnect("bridge", &id), Err(Error::NotFound(_))));
        done(engine, dir);
    }

    /// With two others, the next first is the first network in attachment order
    /// that reaches outside (not `internal`), falling back to the first
    /// attached internal network when none reaches outside. The others stay as
    /// extra networks with their settings.
    #[test]
    fn with_two_others_the_first_attached_that_reaches_outside_takes_its_place() {
        let (engine, id, dir) = engine("two", &[("alpha", true), ("zeta", false), ("beta", false)]);
        connect(&engine, "alpha", &id, &["a"], "");
        connect(&engine, "zeta", &id, &["z"], "10.98.1.7");
        connect(&engine, "beta", &id, &["b"], "10.98.2.9");
        engine.disconnect("bridge", &id).unwrap();
        let s = spec(&engine, &id);
        assert_eq!(s.network_mode, "zeta", "alpha is internal; zeta was attached before beta");
        assert_eq!((s.aliases.as_slice(), s.ipv4_address.as_str()), (&["z".to_owned()][..], "10.98.1.7"));
        assert_eq!(s.extra_networks.iter().map(|x| (x.name.as_str(), x.ipv4_address.as_str())).collect::<Vec<_>>(), [("alpha", ""), ("beta", "10.98.2.9")]);
        // Leaving that one too: beta reaches outside, alpha does not.
        engine.disconnect("zeta", &id).unwrap();
        assert_eq!(spec(&engine, &id).network_mode, "beta");
        engine.disconnect("beta", &id).unwrap();
        assert_eq!(spec(&engine, &id).network_mode, "alpha", "an internal network when it is the only one left");
        done(engine, dir);
    }

    /// Leaving the only network leaves none, as `--network none`: inspect
    /// shows no networks, a start gives it no network, and it can be
    /// connected again, to what then becomes its first network.
    #[test]
    fn leaving_the_only_network_leaves_none_and_it_can_join_again() {
        let (engine, id, dir) = engine("only", &[("probe-net", false)]);
        engine.disconnect("bridge", &id).unwrap();
        let s = spec(&engine, &id);
        assert_eq!(s.network_mode, "none");
        assert!(s.left_all_networks && s.extra_networks.is_empty());
        assert!(matches!(engine.disconnect("bridge", &id), Err(Error::NotFound(_))));
        assert!(matches!(engine.disconnect("none", &id), Err(Error::NotFound(_))), "it is on no network, not on none");
        connect(&engine, "probe-net", &id, &["web"], "10.98.0.5");
        let s = spec(&engine, &id);
        assert_eq!((s.network_mode.as_str(), s.ipv4_address.as_str(), s.aliases.as_slice()), ("probe-net", "10.98.0.5", &["web".to_owned()][..]));
        assert!(!s.left_all_networks && s.extra_networks.is_empty());
        // And back on the bridge it left, as an extra network.
        connect(&engine, "bridge", &id, &[], "");
        let s = spec(&engine, &id);
        assert_eq!(s.network_mode, "probe-net");
        assert_eq!(s.extra_networks.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["bridge"]);
        done(engine, dir);
    }

    /// Connecting a container that is not running to a network it is already
    /// on succeeds and changes nothing, as with Docker: Testcontainers does
    /// so for its `exposeHostPorts`. A running or paused one is still refused.
    #[test]
    fn connecting_a_stopped_container_to_its_network_again_changes_nothing() {
        let (engine, id, dir) = engine("connect-stopped-again", &[("probe-net", false)]);
        connect(&engine, "probe-net", &id, &["web"], "10.98.0.10");
        let again_bridge = || engine.connect("bridge", &id, Vec::new(), String::new(), String::new(), String::new());
        let again_custom = || engine.connect("probe-net", &id, vec!["other".into()], "10.98.0.20".into(), String::new(), String::new());
        let (_, events) = engine.subscribe();
        for status in [Status::Created, Status::Exited] {
            engine.lock().containers.get_mut(&id).unwrap().status = status;
            again_bridge().unwrap();
            again_custom().unwrap();
            let s = spec(&engine, &id);
            assert_eq!(s.network_mode, "bridge");
            assert!(s.aliases.is_empty(), "{:?}", s.aliases);
            assert_eq!(
                s.extra_networks
                    .iter()
                    .map(|x| (x.name.as_str(), x.aliases.as_slice(), x.ipv4_address.as_str()))
                    .collect::<Vec<_>>(),
                [("probe-net", &["web".to_owned()][..], "10.98.0.10")]
            );
        }
        assert_eq!(events.try_iter().filter(|e| e["Type"] == "network").count(), 0);
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Running;
        assert!(matches!(again_bridge(), Err(Error::Conflict(_))));
        assert!(matches!(again_custom(), Err(Error::Conflict(_))));
        engine.lock().containers.get_mut(&id).unwrap().paused = true;
        assert!(matches!(again_custom(), Err(Error::Conflict(_))));
        engine.lock().containers.get_mut(&id).unwrap().paused = false;
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Exited;
        done(engine, dir);
    }

    /// `--network none` refuses connecting another network while still on
    /// `none`, allows `docker network disconnect none` (removing `none` so it
    /// can join `bridge`, a custom network, or `none` again), and `--network
    /// host` still refuses both disconnect and connect (#1084).
    #[test]
    fn a_none_container_can_disconnect_from_none_and_join_a_network() {
        let (engine, id, dir) = engine("none", &[("probe-net", false)]);
        // While on bridge, connecting `none` is refused.
        assert!(matches!(engine.connect("none", &id, Vec::new(), String::new(), String::new(), String::new()), Err(Error::BadRequest(_))));
        // `--network host` still cannot be disconnected or connected.
        engine.lock().containers.get_mut(&id).unwrap().spec.network_mode = "host".into();
        assert!(matches!(engine.disconnect("host", &id), Err(Error::BadRequest(_))));
        assert!(matches!(engine.connect("probe-net", &id, Vec::new(), String::new(), String::new(), String::new()), Err(Error::BadRequest(_))));

        // `--network none`: cannot connect while on `none`, can disconnect `none`.
        engine.lock().containers.get_mut(&id).unwrap().spec.network_mode = "none".into();
        assert!(matches!(engine.connect("probe-net", &id, Vec::new(), String::new(), String::new(), String::new()), Err(Error::BadRequest(_))));
        assert!(matches!(engine.connect("bridge", &id, Vec::new(), String::new(), String::new(), String::new()), Err(Error::BadRequest(_))));
        // It is on `none` already: nothing to do, as with Docker.
        engine.connect("none", &id, Vec::new(), String::new(), String::new(), String::new()).unwrap();

        engine.disconnect("none", &id).unwrap();
        let s = spec(&engine, &id);
        assert_eq!(s.network_mode, "none");
        assert!(s.left_all_networks);
        // Disconnecting `none` a second time fails with NotFound.
        assert!(matches!(engine.disconnect("none", &id), Err(Error::NotFound(_))));

        // With 0 networks attached, `connect none` re-attaches `none` (and blocks other connects again),
        // unless a static IP/MAC is requested on `none`.
        assert!(matches!(engine.connect("none", &id, Vec::new(), "10.98.0.5".into(), String::new(), String::new()), Err(Error::BadRequest(_))));
        engine.connect("none", &id, Vec::new(), String::new(), String::new(), String::new()).unwrap();
        assert!(!spec(&engine, &id).left_all_networks);
        assert!(matches!(engine.connect("probe-net", &id, Vec::new(), String::new(), String::new(), String::new()), Err(Error::BadRequest(_))));

        // Disconnect `none` again (including when running) and connect a custom network + bridge.
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Running;
        engine.disconnect("none", &id).unwrap();
        assert!(spec(&engine, &id).left_all_networks);
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Created;
        connect(&engine, "probe-net", &id, &["app"], "10.98.0.9");
        let s = spec(&engine, &id);
        assert_eq!((s.network_mode.as_str(), s.ipv4_address.as_str(), s.aliases.as_slice()), ("probe-net", "10.98.0.9", &["app".to_owned()][..]));
        assert!(!s.left_all_networks && s.extra_networks.is_empty());
        connect(&engine, "bridge", &id, &[], "");
        assert_eq!(spec(&engine, &id).extra_networks.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["bridge"]);
        done(engine, dir);
    }

    #[test]
    fn ipc_container_requires_a_running_shareable_donor() {
        let (engine, donor, dir) = engine("ipc-donor", &[]);
        let image = kiri_image::Image {
            mirror: None,
            name: "test:1".into(),
            digest: "sha256:0123".into(),
            index_digest: None,
            config_digest: "sha256:0123".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        let child_spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:1", "image_id": "sha256:0123", "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        }))
        .unwrap();
        let child = engine.create(Some("ipc-child".into()), child_spec, &image).unwrap();

        // Joining own IPC is refused.
        assert!(matches!(engine.ipc_container(&child, &child), Err(Error::BadRequest(m)) if m == "cannot join own IPC"));
        // Stopped donor is a 409 Conflict.
        assert!(matches!(engine.ipc_container(&child, &donor), Err(Error::Conflict(m)) if m.starts_with("cannot join IPC of a non running container:")));
        // Running private donor is refused with Docker's shareable hint.
        engine.lock().containers.get_mut(&donor).unwrap().status = Status::Running;
        assert!(matches!(engine.ipc_container(&child, &donor), Err(Error::BadRequest(m)) if m.contains("non-shareable IPC")));
        // Running shareable donor resolves to its full ID by name or short ID.
        engine.lock().containers.get_mut(&donor).unwrap().spec.host_opts = serde_json::json!({"IpcMode": "shareable"});
        assert_eq!(engine.ipc_container(&child, "probe").unwrap(), donor);
        assert_eq!(engine.ipc_container(&child, &donor[..12]).unwrap(), donor);
        done(engine, dir);
    }

    /// A fixed `--ip`, `--ip6` and `--mac-address` belong to the network
    /// they were given for: none of them follows the container to the
    /// next one, the address is no longer kept free for it, and an address
    /// a run left behind goes back to the pool, so the network can go.
    #[test]
    fn a_fixed_address_on_the_left_network_is_released_and_not_carried_over() {
        let (engine, id, dir) = engine("fixed", &[("left", false), ("kept", false)]);
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.spec.network_mode = "left".into();
            c.spec.ipv4_address = "10.98.0.50".into();
            c.spec.ipv6_address = "fd00::50".into();
            c.spec.mac_address = "02:42:0a:62:00:32".into();
            c.spec.aliases = vec!["old".into()];
            // As if a run had not handed it back.
            c.ip = Some([10, 98, 0, 50]);
        }
        engine.lock_networks().reserve("left", [10, 98, 0, 50]).unwrap();
        assert_eq!(engine.wanted_addresses("left"), [[10, 98, 0, 50]]);
        connect(&engine, "kept", &id, &[], "");
        engine.disconnect("left", &id).unwrap();
        let s = spec(&engine, &id);
        assert_eq!(s.network_mode, "kept");
        assert_eq!((s.ipv4_address.as_str(), s.ipv6_address.as_str(), s.mac_address.as_str()), ("", "", ""));
        assert!(s.aliases.is_empty());
        assert!(engine.wanted_addresses("left").is_empty());
        assert!(engine.wanted_addresses("kept").is_empty());
        assert_eq!(engine.lock().containers[&id].ip, None);
        engine.lock_networks().reserve("left", [10, 98, 0, 50]).expect("the address went back to the pool");
        engine.lock_networks().release("left", [10, 98, 0, 50]);
        engine.lock_networks().remove("left").expect("the left network can be removed");
        done(engine, dir);
    }

    /// Reconnecting to the network it left puts it back as an extra
    /// network: the one that took its place stays first.
    #[test]
    fn reconnecting_to_the_left_network() {
        let (engine, id, dir) = engine("again", &[("probe-net", false)]);
        connect(&engine, "probe-net", &id, &[], "");
        engine.disconnect("bridge", &id).unwrap();
        connect(&engine, "bridge", &id, &[], "");
        let s = spec(&engine, &id);
        assert_eq!(s.network_mode, "probe-net");
        assert_eq!(s.extra_networks.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["bridge"]);
        // Again, while it is not running: nothing to do, as with Docker.
        connect(&engine, "bridge", &id, &[], "");
        assert_eq!(spec(&engine, &id).extra_networks.len(), 1);
        done(engine, dir);
    }

    /// Disconnecting the first network on a running container removes it,
    /// promotes the surviving secondary network's runtime attachment (`ip`,
    /// `ip6`, `first_if`), and releases the left network's address.
    #[test]
    fn running_disconnect_from_first_network_promotes_secondary() {
        let (engine, id, dir) = engine("running-promote", &[("probe-net", false)]);
        let bridge_ip = engine.lock_networks().allocate_avoiding("bridge", &[]).unwrap();
        let probe_ip = engine.lock_networks().reserve("probe-net", [10, 98, 0, 20]).map(|()| [10, 98, 0, 20]).unwrap();
        connect(&engine, "probe-net", &id, &["web"], "");
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Running;
            c.ip = Some(bridge_ip);
            c.first_if = Some(0);
            c.extra_ips.push(("probe-net".into(), probe_ip));
            c.extra_ifs.push(("probe-net".into(), 1));
        }
        engine.disconnect("bridge", &id).unwrap();
        {
            let st = engine.lock();
            let c = &st.containers[&id];
            assert_eq!(c.spec.network_mode, "probe-net");
            assert_eq!(c.spec.aliases, ["web"]);
            assert!(!c.spec.left_all_networks);
            assert!(c.spec.extra_networks.is_empty());
            assert_eq!(c.ip, Some(probe_ip));
            assert_eq!(c.first_if, Some(1));
            assert!(c.extra_ips.is_empty());
            assert!(c.extra_ifs.is_empty());
            assert_eq!(super::free_eth(c, 0), Some(0), "eth0 was freed");
            assert_eq!(super::free_eth(c, 1), Some(2), "eth1 stays in use by probe-net");
        }
        assert_eq!(engine.lock_networks().allocate_avoiding("bridge", &[]), Some(bridge_ip), "left IP returned to pool");
        engine.lock_networks().release("bridge", bridge_ip);
        // Leaving the promoted last network leaves no network at all.
        engine.disconnect("probe-net", &id).unwrap();
        {
            let st = engine.lock();
            let c = &st.containers[&id];
            assert!(c.spec.left_all_networks);
            assert_eq!(c.spec.network_mode, "none");
            assert_eq!(c.ip, None);
            assert_eq!(c.first_if, None);
            assert_eq!(super::free_eth(c, 0), Some(0));
        }
        engine.lock_networks().reserve("probe-net", probe_ip).expect("promoted IP returned to pool");
        engine.lock_networks().release("probe-net", probe_ip);
        done(engine, dir);
    }

    /// Every interface number taken (as a damaged `containers.json` could
    /// claim): connecting reports a Conflict instead of scanning (or hanging,
    /// before the bound) for a free one under the engine lock.
    #[test]
    fn connecting_with_every_interface_taken_is_a_conflict_not_a_hang() {
        let (engine, id, dir) = engine("eths-exhaust", &[("x", false)]);
        connect(&engine, "x", &id, &["web"], "");
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Running;
            c.first_if = Some(0);
            c.extra_ifs = (1..=MAX_ETH_IFS).map(|n| (format!("n{n}"), n)).collect();
            assert_eq!(super::free_eth(c, 0), None);
            assert_eq!(super::free_eth(c, 1), None);
        }
        let ipam = parse_ipam(&serde_json::json!({"Config": [{"Subnet": "10.98.9.0/24"}]})).unwrap();
        engine.lock_networks().create("y", Settings { ipam, ..Default::default() }).unwrap();
        let e = engine.connect("y", &id, Vec::new(), String::new(), String::new(), String::new()).unwrap_err();
        let Error::Conflict(m) = &e else { panic!("a Conflict was expected, got {e:?}") };
        assert!(m.contains("no free interface number"), "got {e:?}");
        done(engine, dir);
    }

    /// With three external networks attached in order (`a` on eth0, `zeta` on
    /// eth1, `beta` on eth2), disconnecting `a` promotes `zeta` (eth1, its IP
    /// and gateway) rather than sorting `beta` ahead of `zeta`, matching
    /// `kiri-init`'s `route_holders` and a subsequent `stop`/`start`.
    #[test]
    fn running_disconnect_with_three_networks_promotes_first_attached_ip_gateway_and_interface() {
        let (engine, id, dir) = engine("three-promote", &[("a", false), ("zeta", false), ("beta", false)]);
        let a_ip = [10, 98, 0, 10];
        let zeta_ip = [10, 98, 1, 20];
        let beta_ip = [10, 98, 2, 30];
        engine.lock_networks().reserve("a", a_ip).unwrap();
        engine.lock_networks().reserve("zeta", zeta_ip).unwrap();
        engine.lock_networks().reserve("beta", beta_ip).unwrap();
        connect(&engine, "a", &id, &["a-alias"], "");
        engine.disconnect("bridge", &id).unwrap();
        connect(&engine, "zeta", &id, &["z-alias"], "");
        connect(&engine, "beta", &id, &["b-alias"], "");
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Running;
            c.ip = Some(a_ip);
            c.first_if = Some(0);
            c.extra_ips = vec![("zeta".into(), zeta_ip), ("beta".into(), beta_ip)];
            c.extra_ifs = vec![("zeta".into(), 1), ("beta".into(), 2)];
        }
        engine.disconnect("a", &id).unwrap();
        {
            let st = engine.lock();
            let c = &st.containers[&id];
            assert_eq!(c.spec.network_mode, "zeta");
            assert_eq!(c.spec.aliases, ["z-alias"]);
            assert_eq!(c.ip, Some(zeta_ip));
            assert_eq!(c.first_if, Some(1), "eth1 matches kiri-init's promoted route holder");
            assert_eq!(c.spec.extra_networks.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["beta"]);
            assert_eq!(c.extra_ips, [("beta".to_owned(), beta_ip)]);
            assert_eq!(c.extra_ifs, [("beta".to_owned(), 2)]);
        }
        assert_eq!(engine.lock_networks().find("zeta").unwrap().gateway, [10, 98, 1, 1]);

        engine.disconnect("zeta", &id).unwrap();
        {
            let st = engine.lock();
            let c = &st.containers[&id];
            assert_eq!(c.spec.network_mode, "beta");
            assert_eq!(c.spec.aliases, ["b-alias"]);
            assert_eq!(c.ip, Some(beta_ip));
            assert_eq!(c.first_if, Some(2));
            assert!(c.spec.extra_networks.is_empty());
            assert!(c.extra_ips.is_empty());
            assert!(c.extra_ifs.is_empty());
        }
        assert_eq!(engine.lock_networks().find("beta").unwrap().gateway, [10, 98, 2, 1]);
        done(engine, dir);
    }

    #[test]
    fn rebind_bindings_preserves_ephemeral_host_ports() {
        let bindings = vec![
            super::super::ports::Binding { container_port: 80, proto: "tcp".into(), host_ip: String::new(), host_port: 0 },
            super::super::ports::Binding { container_port: 443, proto: "tcp".into(), host_ip: "127.0.0.1".into(), host_port: 8443 },
        ];
        let bound = vec![
            (bindings[0].clone(), "0.0.0.0".into(), 49152),
            (bindings[0].clone(), "::".into(), 49152),
            (bindings[1].clone(), "127.0.0.1".into(), 8443),
        ];
        let rebound = super::rebind_bindings(&bindings, &bound);
        assert_eq!(rebound.len(), 2);
        assert_eq!(rebound[0].host_port, 49152);
        assert_eq!(rebound[1].host_port, 8443);
    }

    #[test]
    fn rebind_bindings_keeps_fixed_and_ephemeral_ports_across_repeat_moves() {
        let dynamic = super::super::ports::Binding { container_port: 80, proto: "tcp".into(), host_ip: String::new(), host_port: 0 };
        let fixed = super::super::ports::Binding { host_port: 8080, ..dynamic.clone() };
        let spec = [fixed.clone(), dynamic.clone()];
        let initial = [(fixed.clone(), "127.0.0.1".into(), 8080), (dynamic.clone(), "127.0.0.1".into(), 49152)];
        let first = super::rebind_bindings(&spec, &initial);
        assert_eq!(first[0], fixed);
        assert_eq!(first[1].host_port, 49152);
        assert_eq!(first[1].host_ip, "", "the network default still applies");

        let mut promoted = [(first[0].clone(), "127.0.0.2".into(), 8080), (first[1].clone(), "127.0.0.2".into(), 49152)];
        super::restore_binding_host_ports(&spec, &first, &mut promoted);
        assert_eq!(promoted, [(fixed, String::from("127.0.0.2"), 8080), (dynamic, String::from("127.0.0.2"), 49152)]);
        assert_eq!(super::rebind_bindings(&spec, &promoted), first);
    }

    #[test]
    fn bridge_host_binding_is_read_only_when_a_binding_needs_it() {
        let b = |ip: &str| super::super::ports::Binding { container_port: 80, proto: "tcp".into(), host_ip: ip.into(), host_port: 8080 };
        let mut net: super::super::network::Network = serde_json::from_value(serde_json::json!({
            "id": "x", "name": "lo", "driver": "bridge", "bridge": "kiri1", "subnet": [10, 9, 0, 0], "prefix": 24, "gateway": [10, 9, 0, 1], "created_ns": 0,
            "options": {super::super::network::HOST_BINDING_OPT: "127.0.0.1"}
        }))
        .unwrap();
        let lo = Some("127.0.0.1".parse().unwrap());
        assert_eq!(super::bridge_host_binding(Some(&net), &[b("")]), Ok(lo));
        assert_eq!(super::bridge_host_binding(Some(&net), &[b("0.0.0.0")]), Ok(None));
        assert_eq!(super::bridge_host_binding(None, &[b("")]), Ok(None));
        net.options[super::super::network::HOST_BINDING_OPT] = "".into();
        assert_eq!(super::bridge_host_binding(Some(&net), &[b("")]), Ok(None), "empty host_binding_ipv4 is unset");
        net.options[super::super::network::HOST_BINDING_OPT] = "nope".into();
        assert!(super::bridge_host_binding(Some(&net), &[b("")]).is_err());
        assert_eq!(super::bridge_host_binding(Some(&net), &[b("10.0.0.1")]), Ok(None), "unused, so not in the way");
        net.driver = "host".into();
        assert_eq!(super::bridge_host_binding(Some(&net), &[b("")]), Ok(None));
    }

    #[test]
    fn port_forward_target_skips_host_network_only_on_linux() {
        // On Linux (host_shares_netns = true), --network host shares the daemon's
        // own network namespace, so published PortBindings are not bound by the
        // host relay (#764); on macOS (host_shares_netns = false), --network host
        // runs inside the Linux VM's netns so the Mac relay forwards to 127.0.0.1 (#732).
        assert_eq!(super::port_forward_target("host", None, true), None);
        assert_eq!(super::port_forward_target("host", Some([0; 4]), true), None);
        assert_eq!(super::port_forward_target("host", None, false), Some([127, 0, 0, 1]));
        assert_eq!(super::port_forward_target("host", Some([0; 4]), false), Some([127, 0, 0, 1]));

        // Bridge and user networks forward to their assigned IPv4 on both platforms.
        for linux in [false, true] {
            assert_eq!(super::port_forward_target("bridge", Some([172, 17, 0, 2]), linux), Some([172, 17, 0, 2]));
            assert_eq!(super::port_forward_target("app-net", Some([10, 88, 0, 3]), linux), Some([10, 88, 0, 3]));
            assert_eq!(super::port_forward_target("bridge", None, linux), None);
            assert_eq!(super::port_forward_target("bridge", Some([0; 4]), linux), None);
            assert_eq!(super::port_forward_target("none", Some([172, 17, 0, 2]), linux), None);
            assert_eq!(super::port_forward_target("container:abc", Some([172, 17, 0, 2]), linux), None);
        }
    }

    /// Records saved before a container could leave all its networks load,
    /// as on a network.
    #[test]
    fn old_records_load() {
        let s: Spec = serde_json::from_value(serde_json::json!({
            "image": "alpine", "image_id": "sha256:x", "entrypoint": [], "cmd": ["sh"], "env": [], "cwd": "", "user": "",
            "auto_remove": false, "network_mode": "bridge", "labels": {},
        }))
        .unwrap();
        assert!(!s.left_all_networks);
    }
}

#[cfg(test)]
mod internal_port_isolation_tests {
    use super::*;
    use super::super::network::{parse_ipam, Settings, HOST_BINDING_OPT};
    use super::super::ports::{Binding, Forwards};
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn test_image() -> Image {
        Image {
            mirror: None,
            name: "test:local".into(),
            digest: "sha256:test".into(),
            index_digest: None,
            config_digest: "sha256:test".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        }
    }

    fn setup_engine(
        name: &str,
        nets: &[(&str, bool, Option<&str>)],
        primary_net: &str,
        ports: Vec<Binding>,
    ) -> (Arc<Engine>, String, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kiri-internal-ports-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = boot_without_vm(&dir);
        for (i, (net_name, internal, host_bind)) in nets.iter().enumerate() {
            let ipam = parse_ipam(&serde_json::json!({"Config": [{"Subnet": format!("10.97.{i}.0/24")}]})).unwrap();
            let options = match host_bind {
                Some(ip) => serde_json::json!({ HOST_BINDING_OPT: ip }),
                None => serde_json::json!({}),
            };
            engine
                .lock_networks()
                .create(net_name, Settings { ipam, internal: *internal, options, ..Default::default() })
                .unwrap();
        }
        let mut spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "30"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": primary_net, "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        }))
        .unwrap();
        spec.ports = ports;
        let id = engine.create(Some("probe".into()), spec, &test_image()).unwrap();
        (engine, id, dir)
    }

    fn http_binding(host_port: u16) -> Binding {
        Binding { container_port: 80, proto: "tcp".into(), host_ip: String::new(), host_port }
    }

    #[test]
    fn internal_only_endpoints_never_resolve_host_port_forwards() {
        let (engine, id, dir) = setup_engine(
            "resolve",
            &[("int-a", true, None), ("open-b", false, Some("127.0.0.1")), ("open-c", false, None)],
            "int-a",
            vec![http_binding(8080)],
        );
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Running;
            c.ip = Some([10, 97, 0, 2]);
            c.first_if = Some(0);
        }
        {
            let st = engine.lock();
            let nets = engine.lock_networks();
            let c = &st.containers[&id];
            let primary = nets.find("int-a");
            assert!(resolve_forwarding_target(c, &nets, false).is_none());
            assert!(resolve_forwarding_target(c, &nets, true).is_none());
            assert!(prospective_forwarding_network(&c.spec, primary, &nets).is_none());
        }

        // Attaching open-b routes host forwarding onto open-b rather than primary int-a.
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.spec.extra_networks.push(ExtraNetwork { name: "open-b".into(), ..Default::default() });
            c.extra_ips.push(("open-b".into(), [10, 97, 1, 2]));
            c.extra_ifs.push(("open-b".into(), 1));
        }
        {
            let st = engine.lock();
            let nets = engine.lock_networks();
            let c = &st.containers[&id];
            let primary = nets.find("int-a");
            let ft = resolve_forwarding_target(c, &nets, false).expect("open extra network publishes ports");
            assert_eq!(ft.ip, [10, 97, 1, 2]);
            assert_eq!(ft.net.as_ref().map(|n| n.name.as_str()), Some("open-b"));
            assert_eq!(
                prospective_forwarding_network(&c.spec, primary, &nets).as_ref().map(|n| n.name.as_str()),
                Some("open-b")
            );
        }

        // Open container still resolves normally on macOS & Linux.
        let (open_eng, open_id, open_dir) = setup_engine("resolve-open", &[("open-only", false, None)], "open-only", vec![http_binding(8081)]);
        {
            let mut st = open_eng.lock();
            let c = st.containers.get_mut(&open_id).unwrap();
            c.status = Status::Running;
            c.ip = Some([10, 97, 0, 2]);
            c.first_if = Some(0);
            let nets = open_eng.lock_networks();
            for linux in [false, true] {
                let ft = resolve_forwarding_target(c, &nets, linux).unwrap();
                assert_eq!(ft.ip, [10, 97, 0, 2]);
                assert_eq!(ft.net.as_ref().map(|n| n.name.as_str()), Some("open-only"));
            }
            // host mode behaves identically to port_forward_target.
            c.spec.network_mode = "host".into();
            assert_eq!(resolve_forwarding_target(c, &nets, false).map(|t| t.ip), Some([127, 0, 0, 1]));
            assert!(resolve_forwarding_target(c, &nets, true).is_none());
        }
        drop(open_eng);
        let _ = std::fs::remove_dir_all(open_dir);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn internal_only_container_start_and_set_ports_skip_host_publishing() {
        let (engine, id, dir) = setup_engine(
            "start-skip",
            &[("int-net", true, None), ("int-two", true, None)],
            "int-net",
            vec![http_binding(18080)],
        );
        let publish_calls = Arc::new(AtomicUsize::new(0));
        let publish_calls_c = publish_calls.clone();
        let attach_calls = Arc::new(AtomicUsize::new(0));
        let attach_calls_c = attach_calls.clone();
        engine
            .guest_net_fixture
            .set(GuestNetFixture {
                attach: Box::new(move |_, _, _, _| {
                    attach_calls_c.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }),
                detach: Box::new(|_, _, _, _| Ok(())),
                publish: Box::new(move |_, _, _, _| {
                    publish_calls_c.fetch_add(1, Ordering::SeqCst);
                    panic!("--internal container must never invoke host port publisher");
                }),
            })
            .ok()
            .unwrap();

        let int_ip = engine.lock_networks().allocate_avoiding("int-net", &[]).unwrap();
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Running;
            c.ip = Some(int_ip);
            c.first_if = Some(0);
        }

        // Start's port publisher must succeed without binding host ports or setting c.forwards.
        engine.publish_started_ports(None, &id, &[http_binding(18080)]).unwrap();
        assert_eq!(publish_calls.load(Ordering::SeqCst), 0);
        assert!(engine.lock().containers[&id].forwards.is_none());
        assert_eq!(engine.lock().containers[&id].spec.ports, vec![http_binding(18080)]);

        // Connecting a second --internal network must also keep ports unpublished.
        engine.connect("int-two", &id, Vec::new(), String::new(), String::new(), String::new()).unwrap();
        assert_eq!(attach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(publish_calls.load(Ordering::SeqCst), 0);
        assert!(engine.lock().containers[&id].forwards.is_none());

        // `kiri set-ports` updates stored bindings while staying unpublished while only on --internal networks.
        engine.set_ports(&id, vec![http_binding(18081)]).unwrap();
        assert_eq!(publish_calls.load(Ordering::SeqCst), 0);
        assert!(engine.lock().containers[&id].forwards.is_none());
        assert_eq!(engine.lock().containers[&id].spec.ports, vec![http_binding(18081)]);

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn connect_open_to_internal_container_publishes_and_rolls_back_on_conflict() {
        let (engine, id, dir) = setup_engine(
            "connect-open",
            &[("int-net", true, None), ("open-net", false, Some("127.0.0.1"))],
            "int-net",
            vec![http_binding(0)],
        );
        let fail_publish = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let fail_publish_c = fail_publish.clone();
        let attach_calls = Arc::new(AtomicUsize::new(0));
        let attach_calls_c = attach_calls.clone();
        let detach_calls = Arc::new(AtomicUsize::new(0));
        let detach_calls_c = detach_calls.clone();
        let dropped_count = Arc::new(AtomicUsize::new(0));
        let dropped_count_c = dropped_count.clone();
        let seen_targets = Arc::new(Mutex::new(Vec::<([u8; 4], Option<IpAddr>)>::new()));
        let seen_targets_c = seen_targets.clone();

        engine
            .guest_net_fixture
            .set(GuestNetFixture {
                attach: Box::new(move |_, _, _, _| {
                    attach_calls_c.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }),
                detach: Box::new(move |_, _, _, _| {
                    detach_calls_c.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }),
                publish: Box::new(move |_, ports, target_ip, default_ip| {
                    seen_targets_c.lock().unwrap().push((target_ip, default_ip));
                    if fail_publish_c.load(Ordering::SeqCst) {
                        return Err(io::Error::new(io::ErrorKind::AddrInUse, "port is already allocated"));
                    }
                    let listener = TcpListener::bind("127.0.0.1:0")?;
                    let bound_port = listener.local_addr()?.port();
                    let bound = ports.iter().map(|b| (b.clone(), "127.0.0.1".into(), bound_port)).collect();
                    let drops = dropped_count_c.clone();
                    Ok(Forwards::test_dummy_for(target_ip, bound, Some(listener), move || {
                        drops.fetch_add(1, Ordering::SeqCst);
                    }))
                }),
            })
            .ok()
            .unwrap();

        let int_ip = engine.lock_networks().allocate_avoiding("int-net", &[]).unwrap();
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Running;
            c.ip = Some(int_ip);
            c.first_if = Some(0);
        }

        // 1. Port conflict rolls back guest attachment and IP allocation.
        let err = engine.connect("open-net", &id, Vec::new(), "10.97.1.44".into(), String::new(), String::new()).unwrap_err();
        assert!(matches!(err, Error::Conflict(_)), "got {err:?}");
        assert_eq!(attach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(detach_calls.load(Ordering::SeqCst), 1);
        assert!(engine.lock().containers[&id].extra_ips.is_empty());
        assert!(engine.lock().containers[&id].forwards.is_none());
        engine.lock_networks().reserve("open-net", [10, 97, 1, 44]).expect("rolled back IP returns to pool");
        engine.lock_networks().release("open-net", [10, 97, 1, 44]);

        // 2. When the port is free, connect binds the host port routing onto open-net's IP.
        fail_publish.store(false, Ordering::SeqCst);
        engine.connect("open-net", &id, Vec::new(), "10.97.1.44".into(), String::new(), String::new()).unwrap();
        let bound_port = {
            let st = engine.lock();
            let c = &st.containers[&id];
            let fw = c.forwards.as_ref().expect("connect on open network published ports");
            assert_eq!(fw.target_ip, [10, 97, 1, 44]);
            fw.bound[0].2
        };
        assert_eq!(
            *seen_targets.lock().unwrap(),
            vec![
                ([10, 97, 1, 44], Some(IpAddr::V4(Ipv4Addr::LOCALHOST))),
                ([10, 97, 1, 44], Some(IpAddr::V4(Ipv4Addr::LOCALHOST))),
            ]
        );
        assert_eq!(
            TcpListener::bind(("127.0.0.1", bound_port)).unwrap_err().kind(),
            io::ErrorKind::AddrInUse,
            "published host port must stay bound while open-net is attached"
        );

        // Disconnecting open-net leaves only int-net: tears down listener rather than rebinding to int-net.
        engine.disconnect("open-net", &id).unwrap();
        assert!(engine.lock().containers[&id].forwards.is_none());
        assert_eq!(dropped_count.load(Ordering::SeqCst), 1);
        assert_eq!(seen_targets.lock().unwrap().len(), 2, "must not rebind onto internal int-net");
        bind_loopback_with_retry(bound_port).expect("host port released once last open network disconnected");

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn open_plus_internal_disconnect_tears_down_host_ports_and_does_not_rebind() {
        // Primary open + extra internal -> disconnect primary open tears down host listener instead of rebinding to promoted internal network.
        let (engine, id, dir) = setup_engine(
            "open-primary-disconnect",
            &[("open-net", false, None), ("int-net", true, None), ("int-two", true, None)],
            "open-net",
            vec![http_binding(0)],
        );
        let publish_calls = Arc::new(AtomicUsize::new(0));
        let publish_calls_c = publish_calls.clone();
        let dropped = Arc::new(AtomicUsize::new(0));
        let dropped_c = dropped.clone();
        engine
            .guest_net_fixture
            .set(GuestNetFixture {
                attach: Box::new(|_, _, _, _| Ok(())),
                detach: Box::new(|_, _, _, _| Ok(())),
                publish: Box::new(move |_, ports, target_ip, _| {
                    publish_calls_c.fetch_add(1, Ordering::SeqCst);
                    let listener = TcpListener::bind("127.0.0.1:0")?;
                    let bound_port = listener.local_addr()?.port();
                    let bound = ports.iter().map(|b| (b.clone(), "127.0.0.1".into(), bound_port)).collect();
                    let d = dropped_c.clone();
                    Ok(Forwards::test_dummy_for(target_ip, bound, Some(listener), move || {
                        d.fetch_add(1, Ordering::SeqCst);
                    }))
                }),
            })
            .ok()
            .unwrap();

        let open_ip = engine.lock_networks().allocate_avoiding("open-net", &[]).unwrap();
        let int_ip = engine.lock_networks().allocate_avoiding("int-net", &[]).unwrap();
        let int2_ip = engine.lock_networks().allocate_avoiding("int-two", &[]).unwrap();
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Running;
            c.ip = Some(open_ip);
            c.first_if = Some(0);
            c.spec.extra_networks.push(ExtraNetwork { name: "int-net".into(), ..Default::default() });
            c.spec.extra_networks.push(ExtraNetwork { name: "int-two".into(), ..Default::default() });
            c.extra_ips = vec![("int-net".into(), int_ip), ("int-two".into(), int2_ip)];
            c.extra_ifs = vec![("int-net".into(), 1), ("int-two".into(), 2)];
        }
        engine.publish_started_ports(None, &id, &[http_binding(0)]).unwrap();
        let bound_port = {
            let st = engine.lock();
            let fw = st.containers[&id].forwards.as_ref().unwrap();
            assert_eq!(fw.target_ip, open_ip);
            fw.bound[0].2
        };

        // Disconnecting an extra internal network leaves open forwarding untouched.
        engine.disconnect("int-two", &id).unwrap();
        assert_eq!(engine.lock().containers[&id].forwards.as_ref().unwrap().target_ip, open_ip);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);

        // Disconnecting the primary open network promotes int-net and tears down host port bindings cleanly.
        engine.disconnect("open-net", &id).unwrap();
        {
            let st = engine.lock();
            let c = &st.containers[&id];
            assert_eq!(c.spec.network_mode, "int-net");
            assert_eq!(c.ip, Some(int_ip));
            assert!(c.forwards.is_none(), "forwards must be torn down instead of moving to int-net");
        }
        assert_eq!(publish_calls.load(Ordering::SeqCst), 1, "must not rebind onto internal int-net");
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        bind_loopback_with_retry(bound_port).expect("listener must be unbound on host");

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Binds `127.0.0.1:<port>`, retrying briefly on `AddrInUse` when `port != 0`
    /// because an unrelated parallel test using `libc::fork()` without `exec`
    /// can momentarily hold a duplicate of a just-closed listener fd.
    fn bind_loopback_with_retry(port: u16) -> io::Result<TcpListener> {
        let mut last = TcpListener::bind(("127.0.0.1", port));
        if port == 0 {
            return last;
        }
        for _ in 0..25 {
            if last.is_ok() {
                return last;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
            last = TcpListener::bind(("127.0.0.1", port));
        }
        last
    }

    #[test]
    fn disconnect_open_rebinds_to_remaining_open_network_skipping_internal() {
        let (engine, id, dir) = setup_engine(
            "rebind-skip-internal",
            &[("open-one", false, None), ("int-net", true, None), ("open-two", false, Some("127.0.0.1"))],
            "open-one",
            vec![http_binding(0)],
        );
        let recorded = Arc::new(Mutex::new(Vec::<([u8; 4], u16, Option<IpAddr>)>::new()));
        let recorded_c = recorded.clone();
        engine
            .guest_net_fixture
            .set(GuestNetFixture {
                attach: Box::new(|_, _, _, _| Ok(())),
                detach: Box::new(|_, _, _, _| Ok(())),
                publish: Box::new(move |_, ports, target_ip, default_ip| {
                    let listener = bind_loopback_with_retry(ports[0].host_port)?;
                    let bound_port = listener.local_addr()?.port();
                    recorded_c.lock().unwrap().push((target_ip, bound_port, default_ip));
                    let bound = ports.iter().map(|b| (b.clone(), "127.0.0.1".into(), bound_port)).collect();
                    Ok(Forwards::test_dummy_for(target_ip, bound, Some(listener), || {}))
                }),
            })
            .ok()
            .unwrap();

        let ip1 = engine.lock_networks().allocate_avoiding("open-one", &[]).unwrap();
        let int_ip = engine.lock_networks().allocate_avoiding("int-net", &[]).unwrap();
        let ip2 = engine.lock_networks().allocate_avoiding("open-two", &[]).unwrap();
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Running;
            c.ip = Some(ip1);
            c.first_if = Some(0);
            c.spec.extra_networks.push(ExtraNetwork { name: "int-net".into(), ..Default::default() });
            c.spec.extra_networks.push(ExtraNetwork { name: "open-two".into(), ..Default::default() });
            c.extra_ips = vec![("int-net".into(), int_ip), ("open-two".into(), ip2)];
            c.extra_ifs = vec![("int-net".into(), 1), ("open-two".into(), 2)];
        }
        engine.publish_started_ports(None, &id, &[http_binding(0)]).unwrap();
        let port = engine.lock().containers[&id].forwards.as_ref().unwrap().bound[0].2;

        // Disconnecting open-one promotes open-two (skipping int-net) and moves the listener preserving the ephemeral port.
        engine.disconnect("open-one", &id).unwrap();
        {
            let st = engine.lock();
            let c = &st.containers[&id];
            assert_eq!(c.spec.network_mode, "open-two");
            assert_eq!(c.ip, Some(ip2));
            let fw = c.forwards.as_ref().unwrap();
            assert_eq!(fw.target_ip, ip2);
            assert_eq!(fw.bound[0].2, port);
        }
        assert_eq!(
            *recorded.lock().unwrap(),
            vec![(ip1, port, None), (ip2, port, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))]
        );

        // `kiri set-ports` on open-two + int-net updates ports onto open-two, then clears them.
        engine.set_ports(&id, vec![Binding { container_port: 8080, proto: "tcp".into(), host_ip: String::new(), host_port: 0 }]).unwrap();
        {
            let st = engine.lock();
            let fw = st.containers[&id].forwards.as_ref().unwrap();
            assert_eq!(fw.target_ip, ip2);
            assert_eq!(fw.bound[0].0.container_port, 8080);
        }
        engine.set_ports(&id, Vec::new()).unwrap();
        assert!(engine.lock().containers[&id].forwards.is_none());

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn internal_primary_with_open_extra_routes_ports_only_to_open_and_survives_internal_disconnect() {
        let (engine, id, dir) = setup_engine(
            "int-primary-open-extra",
            &[("int-net", true, None), ("open-net", false, Some("127.0.0.1"))],
            "int-net",
            vec![http_binding(0)],
        );
        let publish_calls = Arc::new(AtomicUsize::new(0));
        let publish_calls_c = publish_calls.clone();
        let dropped = Arc::new(AtomicUsize::new(0));
        let dropped_c = dropped.clone();
        engine
            .guest_net_fixture
            .set(GuestNetFixture {
                attach: Box::new(|_, _, _, _| Ok(())),
                detach: Box::new(|_, _, _, _| Ok(())),
                publish: Box::new(move |_, ports, target_ip, default_ip| {
                    publish_calls_c.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(default_ip, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
                    let listener = TcpListener::bind("127.0.0.1:0")?;
                    let bound_port = listener.local_addr()?.port();
                    let bound = ports.iter().map(|b| (b.clone(), "127.0.0.1".into(), bound_port)).collect();
                    let d = dropped_c.clone();
                    Ok(Forwards::test_dummy_for(target_ip, bound, Some(listener), move || {
                        d.fetch_add(1, Ordering::SeqCst);
                    }))
                }),
            })
            .ok()
            .unwrap();

        let int_ip = engine.lock_networks().allocate_avoiding("int-net", &[]).unwrap();
        let open_ip = engine.lock_networks().allocate_avoiding("open-net", &[]).unwrap();
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Running;
            c.ip = Some(int_ip);
            c.first_if = Some(0);
            c.spec.extra_networks.push(ExtraNetwork { name: "open-net".into(), ..Default::default() });
            c.extra_ips = vec![("open-net".into(), open_ip)];
            c.extra_ifs = vec![("open-net".into(), 1)];
        }
        engine.publish_started_ports(None, &id, &[http_binding(0)]).unwrap();
        let bound_port = {
            let st = engine.lock();
            let fw = st.containers[&id].forwards.as_ref().unwrap();
            assert_eq!(fw.target_ip, open_ip, "must publish onto open-net even when primary is --internal");
            fw.bound[0].2
        };

        // Leaving primary int-net promotes open-net without dropping or rebinding active host ports.
        engine.disconnect("int-net", &id).unwrap();
        assert_eq!(engine.lock().containers[&id].spec.network_mode, "open-net");
        assert_eq!(engine.lock().containers[&id].forwards.as_ref().unwrap().target_ip, open_ip);
        assert_eq!(publish_calls.load(Ordering::SeqCst), 1);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);

        // Now leaving open-net tears down the host listener.
        engine.disconnect("open-net", &id).unwrap();
        assert!(engine.lock().containers[&id].forwards.is_none());
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        bind_loopback_with_retry(bound_port).expect("host port unbound after open-net disconnect");

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod layer_gc_tests {
    use super::*;

    fn hex_digest(c: &str) -> String {
        format!("sha256:{}", c.repeat(64))
    }

    fn test_image(name: &str, cfg: &str, layers: &[&str]) -> Image {
        Image {
            mirror: None,
            name: name.into(),
            digest: hex_digest(cfg),
            index_digest: None,
            config_digest: hex_digest(cfg),
            layers: layers
                .iter()
                .map(|d| kiri_image::Layer::new((*d).into(), 1024, "application/vnd.oci.image.layer.v1.tar".into()))
                .collect(),
            size: layers.len() as u64 * 1024,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        }
    }

    fn insert_container(engine: &Engine, id: &str, image_id: &str, layers: Vec<String>, status: Status) {
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "demo:1", "image_id": image_id, "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
        }))
        .unwrap();
        let mut st = engine.lock();
        st.containers.insert(
            id.into(),
            Container {
                lifecycle: Arc::new(Mutex::new(0)),
                names_sync: Arc::default(),
                start_gate: Arc::default(),
                runtime_gpu: None,
                link: LinkId::AGENT,
                id: id.into(),
                name: format!("c-{id}"),
                layers,
                spec,
                created: SystemTime::now(),
                status,
                started: None,
                finished: None,
                exit_code: 0,
                oom_killed: false,
                vm_stopped: false,
                stopped_by_user: false,
                restart_count: 0,
                restart_pending: false,
                exits: 0,
                size: None,
                ip: None,
                pid: 0,
                forwards: None,
                live: false,
                early_input: Vec::new(),
                early_close: false,
                start_owed: false,
                paused: false,
                extra_ips: Vec::new(),
                first_if: None,
                extra_ifs: Vec::new(),
                ip6: None,
                extra_ip6s: Vec::new(),
                log: Arc::new(Mutex::new(super::super::logfile::Log::new(
                    super::super::logfile::dir(engine.store.root(), id),
                    &Default::default(),
                ))),
                attached: Vec::new(),
            },
        );
    }

    /// Live layer GC keeps layers referenced by remaining images, running
    /// containers, stopped containers and in-flight creates, while dropping
    /// layers only a removed or overwritten image used (#722).
    #[test]
    fn retained_layers_keeps_images_containers_and_in_flight_pins() {
        let root = std::env::temp_dir().join(format!("kiri-layer-gc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let engine = boot_without_vm(&root);

        let (shared, only_a, only_b, stopped_l, running_l, inflight_l) =
            (hex_digest("1"), hex_digest("2"), hex_digest("3"), hex_digest("4"), hex_digest("5"), hex_digest("6"));
        engine.store.put_image(test_image("a:1", "a", &[&shared, &only_a])).unwrap();
        engine.store.put_image(test_image("b:1", "b", &[&shared, &only_b])).unwrap();
        insert_container(&engine, "stopped1", &hex_digest("c"), vec![stopped_l.clone()], Status::Exited);
        insert_container(&engine, "running1", &hex_digest("d"), vec![running_l.clone()], Status::Running);

        // Removing a:1 drops only_a, while shared stays for b:1 and container layers stay.
        engine.store.remove_image("a:1").unwrap();
        let mut sent = Vec::new();
        engine.prune_layers_with(|keep| {
            sent = keep.to_vec();
            Ok(())
        }).unwrap();
        let mut want = vec![shared.clone(), only_b.clone(), stopped_l.clone(), running_l.clone()];
        want.sort();
        assert_eq!(sent, want);

        // An in-flight create pins its layers across prune_layers even if the
        // image disappears before the container is inserted, and overlapping
        // pins are reference-counted.
        let p1 = engine.pin_layers([inflight_l.as_str()]);
        let p2 = engine.pin_layers([inflight_l.as_str()]);
        assert!(engine.retained_layers().unwrap().contains(&inflight_l));
        drop(p1);
        assert!(engine.retained_layers().unwrap().contains(&inflight_l), "second pin still holds it");
        drop(p2);
        assert!(!engine.retained_layers().unwrap().contains(&inflight_l), "gone once last pin drops");

        // has_unlisted_layer detects when removing a container frees a layer
        // whose image was already overwritten or removed, and stays false for
        // layers still in store.images().
        assert!(!engine.has_unlisted_layer(&[shared.clone(), only_b.clone()]));
        assert!(engine.has_unlisted_layer(&[shared.clone(), stopped_l.clone()]));

        // Removing the stopped container drops stopped_l from the retained set.
        engine.remove("stopped1", false, false).unwrap();
        assert!(!engine.retained_layers().unwrap().contains(&stopped_l));
        assert!(engine.retained_layers().unwrap().contains(&running_l));

        // Overwriting b:1 drops only_b immediately from the retained set.
        let fresh = hex_digest("7");
        engine.store.put_image(test_image("b:1", "e", &[&shared, &fresh])).unwrap();
        let kept = engine.retained_layers().unwrap();
        assert!(!kept.contains(&only_b));
        assert!(kept.contains(&shared) && kept.contains(&fresh) && kept.contains(&running_l));

        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Neither live GC nor boot-time GC deletes any layer while either
    /// `containers.json` or `images.json` has a `.corrupt-*` copy (#440, #722).
    #[test]
    fn prune_layers_skips_when_records_or_images_are_damaged() {
        let root = std::env::temp_dir().join(format!("kiri-layer-gc-damaged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("containers.json.corrupt-1-0"), b"[").unwrap();
        let engine = boot_without_vm(&root);
        assert!(engine.retained_layers().is_none(), "damaged containers.json must keep every layer");
        let mut called = false;
        engine.prune_layers_with(|_| {
            called = true;
            Ok(())
        }).unwrap();
        assert!(!called);
        drop(engine);
        let _ = std::fs::remove_dir_all(&root);

        let root2 = std::env::temp_dir().join(format!("kiri-layer-gc-imgdmg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root2);
        std::fs::create_dir_all(&root2).unwrap();
        std::fs::write(root2.join("images.json.corrupt-1-0"), b"[").unwrap();
        let engine2 = boot_without_vm(&root2);
        assert!(engine2.retained_layers().is_none(), "damaged images.json must keep every layer");
        let mut called2 = false;
        engine2.prune_layers_with(|_| {
            called2 = true;
            Ok(())
        }).unwrap();
        assert!(!called2);
        drop(engine2);
        let _ = std::fs::remove_dir_all(&root2);
    }

    #[test]
    fn prune_blobs_keeps_containers_pins_forge_cache_and_skips_damaged_lists() {
        use std::io::Write as _;

        let root = std::env::temp_dir().join(format!("kiri-blob-gc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let engine = boot_without_vm(&root);
        let forge_dir = root.join("forge-state");
        std::fs::create_dir_all(&forge_dir).unwrap();

        let put = |data: &[u8]| -> (String, u64) {
            let mut w = engine.store.ingest().unwrap();
            w.write_all(data).unwrap();
            w.finish().unwrap()
        };

        let (kept_layer, kept_size) = put(b"kept-image-layer");
        let (container_layer, container_layer_size) = put(b"stopped-container-layer");
        let (container_cfg, container_cfg_size) = put(b"stopped-container-config");
        let (pin_layer, pin_size) = put(b"create-pin-layer");
        let (store_pin_blob, store_pin_size) = put(b"store-pin-blob");
        let (forge_active, forge_active_size) = put(b"forge-active-cache");
        let (forge_retired, forge_retired_size) = put(b"forge-retired-cache");
        let (orphan_blob, orphan_size) = put(b"orphan-blob-data");
        let (handoff_blob, handoff_size) = put(b"concurrent-forge-handoff");

        engine.store.put_image(test_image("kept:1", "k", &[&kept_layer])).unwrap();
        insert_container(
            &engine,
            "c1",
            &container_cfg,
            vec![container_layer.clone()],
            Status::Exited,
        );
        let _create_pin = engine.pin_layers([pin_layer.as_str()]);
        let store_pin = engine.store.pin(&store_pin_blob);

        let fake_cache = |_sd: &Path| {
            Ok((
                vec![serde_json::json!({"key": "k1", "layer": forge_active})],
                vec![forge_retired.clone()],
            ))
        };

        // Failure to read forge cache records aborts safely without deleting blobs.
        let (del_err, bytes_err) = engine.prune_blobs_inner(Some(&forge_dir), |_| {
            Err(io::Error::other("cache_records unavailable"))
        });
        assert_eq!((del_err, bytes_err), (0, 0));
        assert!(engine.store.has_blob(&orphan_blob, orphan_size));

        // If forge_epoch changes during cache read / pre-prune, prune_blobs_inner retries.
        let epoch_calls = std::sync::atomic::AtomicUsize::new(0);
        let (del_retry, _) = engine.prune_blobs_inner(Some(&forge_dir), |_sd| {
            let call = epoch_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if call == 0 {
                engine.bump_forge_epoch();
                return Ok((Vec::new(), Vec::new()));
            }
            Ok((
                vec![
                    serde_json::json!({"key": "k1", "layer": forge_active}),
                    serde_json::json!({"key": "k2", "layer": handoff_blob}),
                ],
                vec![forge_retired.clone()],
            ))
        });
        assert_eq!(epoch_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(del_retry, 1, "only orphan deleted; handoff_blob was retained after retry");
        assert!(!engine.store.has_blob(&orphan_blob, orphan_size));
        assert!(engine.store.has_blob(&handoff_blob, handoff_size));
        assert!(engine.store.has_blob(&kept_layer, kept_size));
        assert!(engine.store.has_blob(&container_layer, container_layer_size));
        assert!(engine.store.has_blob(&container_cfg, container_cfg_size));
        assert!(engine.store.has_blob(&pin_layer, pin_size));
        assert!(engine.store.has_blob(&store_pin_blob, store_pin_size));
        assert!(engine.store.has_blob(&forge_active, forge_active_size));
        assert!(engine.store.has_blob(&forge_retired, forge_retired_size));

        // Persist c1, then verify damaged containers.json / images.json protect all blobs.
        let (orphan2, orphan2_size) = put(b"orphan-while-damaged");
        engine.save();
        drop(store_pin);
        drop(_create_pin);
        drop(engine);

        std::fs::write(root.join("containers.json.corrupt-1-0"), b"[").unwrap();
        let engine_dmg = boot_without_vm(&root);
        assert_eq!(engine_dmg.prune_blobs_inner(Some(&forge_dir), fake_cache), (0, 0));
        assert!(engine_dmg.store.has_blob(&orphan2, orphan2_size));
        drop(engine_dmg);
        let _ = std::fs::remove_file(root.join("containers.json.corrupt-1-0"));

        std::fs::write(root.join("images.json.corrupt-1-0"), b"[").unwrap();
        let engine_img_dmg = boot_without_vm(&root);
        assert_eq!(engine_img_dmg.prune_blobs_inner(Some(&forge_dir), fake_cache), (0, 0));
        assert!(engine_img_dmg.store.has_blob(&orphan2, orphan2_size));
        drop(engine_img_dmg);
        let _ = std::fs::remove_file(root.join("images.json.corrupt-1-0"));

        // Re-boot clean engine, then remove c1 -> container and leftover blobs free.
        let engine = boot_without_vm(&root);
        engine.remove("c1", false, false).unwrap();
        assert!(!engine.store.has_blob(&container_layer, container_layer_size));
        assert!(!engine.store.has_blob(&container_cfg, container_cfg_size));
        assert!(!engine.store.has_blob(&store_pin_blob, store_pin_size));
        assert!(!engine.store.has_blob(&orphan2, orphan2_size));
        assert!(engine.store.has_blob(&kept_layer, kept_size));

        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn prune_blobs_evicts_layer_tars_over_cap_and_preserves_blobs() {
        use std::io::Write as _;

        let root = std::env::temp_dir().join(format!("kiri-prune-tars-{}", super::random_hex(8)));
        let _ = std::fs::remove_dir_all(&root);
        let engine = boot_without_vm(&root);
        let put = |data: &[u8]| -> (String, u64) {
            let mut w = engine.store.ingest().unwrap();
            w.write_all(data).unwrap();
            w.finish().unwrap()
        };
        let (l1, s1) = put(b"layer-tar-one");
        let (l2, s2) = put(b"layer-tar-two");
        engine.store.put_image(test_image("kept:1", "k", &[&l1, &l2])).unwrap();

        let (t1, p1) = engine.store.layer_tar(&l1, &l1, &mut |w| w.write_all(b"layer-tar-one")).unwrap();
        drop(p1);
        std::thread::sleep(std::time::Duration::from_millis(25));
        let (t2, p2) = engine.store.layer_tar(&l2, &l2, &mut |w| w.write_all(b"layer-tar-two")).unwrap();
        let tar1_sz = std::fs::metadata(&t1).unwrap().len();
        let tar2_sz = std::fs::metadata(&t2).unwrap().len();

        // While p2 is pinned, prune_blobs with cap = 0 evicts only unpinned t1 while keeping blobs.
        engine.store.set_layer_tar_cap_bytes(0);
        let (deleted_blobs, reclaimed) = engine.prune_blobs();
        assert_eq!(deleted_blobs, 0);
        assert_eq!(reclaimed, tar1_sz);
        assert!(!t1.exists());
        assert!(t2.exists());
        assert!(engine.store.has_blob(&l1, s1));
        assert!(engine.store.has_blob(&l2, s2));

        // Dropping p2 allows the next prune_blobs pass to evict t2 as well.
        drop(p2);
        assert_eq!(engine.prune_blobs(), (0, tar2_sz));
        assert!(!t2.exists());
        assert!(engine.store.has_blob(&l2, s2));

        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod cpu_tests {
    /// The CPUs `Cpus_allowed_list` of /proc/self/status lists.
    fn allowed() -> usize {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let list = status.lines().find_map(|l| l.strip_prefix("Cpus_allowed_list:")).unwrap().trim().to_owned();
        list.split(',')
            .map(|r| match r.split_once('-') {
                Some((a, b)) => b.parse::<usize>().unwrap() - a.parse::<usize>().unwrap() + 1,
                None => 1,
            })
            .sum()
    }

    /// On Linux there is no VM: `docker info`'s NCPU is the CPUs the engine
    /// may run on, as dockerd counts them (Go's runtime.NumCPU, the affinity
    /// mask), not the Mac VM's default of 2.
    #[test]
    fn on_linux_the_engine_has_the_cpus_it_may_run_on() {
        assert_eq!(super::vm_cpus(), allowed());
    }
}

#[cfg(test)]
mod exit_log_tests {
    use super::*;

    fn engine_with_container(name: &str) -> (Arc<Engine>, String, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kiri-exit-log-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = boot_without_vm(&dir);
        let image = Image {
            mirror: None,
            name: "test:local".into(),
            digest: "sha256:test".into(),
            index_digest: None,
            config_digest: "sha256:test".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        }))
        .unwrap();
        let id = engine.create(Some(name.into()), spec, &image).unwrap();
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Running;
        (engine, id, dir)
    }

    #[test]
    fn kernel_oom_logs_memory_readings_relieves_balloon_and_clears_stopping_op() {
        let (engine, id, dir) = engine_with_container("oom");
        let ceiling = engine.ceiling();
        let shrunk = ceiling / 2;
        *engine.memory_target.lock().unwrap_or_else(|e| e.into_inner()) = shrunk;
        // Pressure carries MemAvailable (KiB) and PSI full avg10.
        engine.on_event(LinkId::AGENT, Event::Pressure { mem_available_kib: 64 * 1024, mem_stall: 842 });
        assert_eq!(engine.mem_available_kib.load(std::sync::atomic::Ordering::Relaxed), 64 * 1024);
        assert_eq!(engine.memory_stall.load(std::sync::atomic::Ordering::Relaxed), 842);
        // Set target below ceiling again so we directly verify `relieve_memory` on OOM.
        *engine.memory_target.lock().unwrap_or_else(|e| e.into_inner()) = shrunk;
        // Even if a stopping op was recorded earlier, kernel OOM wins and still
        // consumes the stale op entry.
        {
            let _op = crate::diag::enter_op("restartvm-1234".into());
            engine.note_stopping_op(&[id.as_str()]);
        }
        let expected_balloon = cfg!(target_os = "macos").then_some((ceiling >> 20, ceiling >> 20));
        assert_eq!(
            engine.classify_exit(&id, "oom", 137, true),
            Some(ExitLog::MemoryKill {
                name: "oom".into(),
                exit_code: 137,
                mem_available_mib: 64,
                psi_full_avg10: 842,
                balloon: expected_balloon,
            })
        );
        let after_target = *engine.memory_target.lock().unwrap_or_else(|e| e.into_inner());
        if cfg!(target_os = "macos") {
            assert_eq!(after_target, ceiling, "macOS must deflate balloon to ceiling before reporting a memory kill");
        } else {
            assert_eq!(after_target, shrunk, "non-macOS hosts have no balloon to touch");
        }
        assert!(engine.stopping_ops.lock().unwrap_or_else(|e| e.into_inner()).is_empty(), "OOM exit cleared stopping_ops");
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn op_stop_attributes_to_op_while_ordinary_sigkill_is_not_misattributed() {
        let (engine, id, dir) = engine_with_container("ops");
        // Kiri-initiated stops under `restartvm-...` and `k8s-...` attribute to that op.
        for (op, expected_kind) in [("restartvm-a1b2", "restartvm"), ("k8s-c3d4", "k8s"), ("k8sset-e5f6", "k8sset")] {
            {
                let _guard = crate::diag::enter_op(op.into());
                engine.note_stopping_op(&[id.as_str()]);
            }
            assert_eq!(
                engine.classify_exit(&id, "ops", 137, false),
                Some(ExitLog::OpStop { kind: expected_kind.into(), name: "ops".into(), exit_code: 137, op: op.into() })
            );
            assert!(engine.stopping_ops.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
        }
        // Ordinary SIGKILL (exit 137, oom_killed = false, no op): neither OOM nor op stop.
        assert_eq!(engine.classify_exit(&id, "ops", 137, false), None);

        // A stale op from an earlier stop is cleared when a later stop arrives with no op.
        {
            let _guard = crate::diag::enter_op("restartvm-9999".into());
            engine.note_stopping_op(&[id.as_str()]);
        }
        assert!(engine.stopping_ops.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id));
        engine.note_stopping_op(&[id.as_str()]);
        assert_eq!(engine.classify_exit(&id, "ops", 137, false), None);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stopping_ops_are_cleaned_up_on_exit_destroy_and_vm_loss() {
        // 1. Real kill under an op + Event::Exited cleans up stopping_ops.
        let (engine, id, dir) = engine_with_container("cleanup-exit");
        {
            let _op = crate::diag::enter_op("k8sset-1111".into());
            engine.kill(&id, libc::SIGTERM as u32).unwrap();
        }
        assert_eq!(engine.stopping_ops.lock().unwrap_or_else(|e| e.into_inner()).get(&id).map(String::as_str), Some("k8sset-1111"));
        engine.on_event(LinkId::AGENT, Event::Exited { id: &id, code: 143, oom: false });
        assert!(engine.stopping_ops.lock().unwrap_or_else(|e| e.into_inner()).is_empty());

        // 2. Destroying a stopped container with a stale op cleans it up.
        {
            let _op = crate::diag::enter_op("restartvm-2222".into());
            engine.note_stopping_op(&[id.as_str()]);
        }
        assert!(engine.stopping_ops.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&id));
        engine.remove(&id, false, false).unwrap();
        assert!(engine.stopping_ops.lock().unwrap_or_else(|e| e.into_inner()).is_empty());

        // 3. VM loss clears every tracked op.
        {
            let _op = crate::diag::enter_op("restartvm-3333".into());
            engine.note_stopping_op(&["orphan-a", "orphan-b"]);
        }
        assert_eq!(engine.stopping_ops.lock().unwrap_or_else(|e| e.into_inner()).len(), 2);
        engine.on_event(LinkId::AGENT, Event::Lost);
        assert!(engine.stopping_ops.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod awake_hold_tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn quiet_for(engine: &Engine) -> u64 {
        now_secs().saturating_sub(engine.last_activity.load(Ordering::Relaxed))
    }

    /// A native build holds the VM awake from its request to its answer,
    /// whatever it is doing (no container, exec or step running, no request
    /// for minutes, as with `kiri build -q`); the hold's end counts as
    /// activity, and with no hold left nothing keeps it awake.
    #[test]
    fn a_native_build_keeps_the_vm_awake_until_it_ends() {
        let root = std::env::temp_dir().join(format!("kiri-awake-hold-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let engine = boot_without_vm(&root);
        // Quiet for longer than any idle time.
        engine.last_activity.store(0, Ordering::Relaxed);
        assert!(!engine.awake_needed(&engine.lock()), "nothing runs");
        let a = engine.hold_awake();
        let b = engine.hold_awake();
        engine.last_activity.store(0, Ordering::Relaxed);
        assert!(engine.awake_needed(&engine.lock()), "two builds");
        drop(a);
        engine.last_activity.store(0, Ordering::Relaxed);
        assert!(engine.awake_needed(&engine.lock()), "one build left");
        drop(b);
        assert!(!engine.awake_needed(&engine.lock()), "no build left");
        assert!(quiet_for(&engine) <= 1, "the end of a build is activity: the idle time starts there");
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn create_keeps_the_vm_awake_until_layer_preparation_finishes() {
        use std::io::Write as _;
        use std::sync::atomic::AtomicUsize;

        let root = std::env::temp_dir().join(format!("kiri-create-awake-{}", random_hex(8)));
        let engine = boot_without_vm(&root);
        let (layer, diff_id, _pin) = engine.store.ingest_layer_pinned(&[0; 1024][..]).unwrap();
        let config = serde_json::json!({
            "architecture": kiri_image::Platform::host_linux().architecture,
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": [diff_id]}
        });
        let mut writer = engine.store.ingest().unwrap();
        writer
            .write_all(&serde_json::to_vec(&config).unwrap())
            .unwrap();
        let (digest, _) = writer.finish().unwrap();
        let name = "test:local";
        engine
            .store
            .put_image(kiri_image::archive::from_config(
                name.into(),
                &digest,
                &config,
                vec![layer],
            ))
            .unwrap();

        let held_checks = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&held_checks);
        let calls = AtomicUsize::new(0);
        engine
            .create_layer_fixture
            .set(Box::new(move |engine| {
                // The guest still owes a result. Simulate a quiet period longer
                // than the idle timeout and sample the sleeper's decision here.
                engine.last_activity.store(0, Ordering::Relaxed);
                if engine.awake_needed(&engine.lock()) {
                    seen.fetch_add(1, Ordering::Relaxed);
                }
                if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                    Ok(())
                } else {
                    Err(io::Error::other("guest could not unpack the layer"))
                }
            }))
            .ok()
            .unwrap();

        let body = serde_json::json!({"Image": name, "Cmd": ["true"], "HostConfig": {"NetworkMode": "none"}});
        let req = super::super::http::Request::internal(
            "POST",
            "/containers/create",
            &[],
            serde_json::to_vec(&body).unwrap(),
        );
        let created = super::super::api::create(&req, &engine);
        let awake_after_success = engine.awake_needed(&engine.lock());
        let failed = super::super::api::create(&req, &engine);
        let awake_after_error = engine.awake_needed(&engine.lock());
        let quiet = quiet_for(&engine);
        drop(engine);
        std::fs::remove_dir_all(root).unwrap();

        assert!(created.is_ok(), "{created:?}");
        assert!(
            matches!(failed, Err(Error::Io(err)) if err.to_string() == "guest could not unpack the layer")
        );
        assert_eq!(
            held_checks.load(Ordering::Relaxed),
            2,
            "both in-flight creates must prevent idle sleep"
        );
        assert!(
            !awake_after_success && !awake_after_error,
            "create must release the hold on both exits"
        );
        assert!(quiet <= 1, "the end of create starts the idle interval");
    }

    /// The hold goes on every way out of a build, a panic too: it is a
    /// guard, not a pair of calls.
    #[test]
    fn a_build_that_panics_lets_the_vm_sleep() {
        let root = std::env::temp_dir().join(format!("kiri-awake-panic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let engine = boot_without_vm(&root);
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _hold = engine.hold_awake();
            assert!(engine.awake_needed(&engine.lock()));
            panic!("inline unwind");
        }));
        assert!(caught.is_err());
        assert!(!engine.awake_needed(&engine.lock()), "catch_unwind released the hold");

        let e = Arc::clone(&engine);
        let r = std::thread::spawn(move || {
            let _hold = e.hold_awake();
            assert!(e.awake_needed(&e.lock()));
            panic!("a build that panics");
        })
        .join();
        assert!(r.is_err());
        assert!(!engine.awake_needed(&engine.lock()), "the hold went with the panic");
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn sibling_copy_export_commit_and_upper_streams_keep_vm_awake_until_closed() {
        use std::io::{BufReader, Read as _, Write as _};
        use std::os::unix::net::UnixStream;
        use std::sync::atomic::AtomicUsize;

        let root = std::env::temp_dir().join(format!("kiri-sibling-awake-{}", random_hex(8)));
        let engine = boot_without_vm(&root);
        let empty_tar = [0u8; 1024];
        let (layer, diff_id, _pin) = engine.store.ingest_layer_pinned(&empty_tar[..]).unwrap();
        let config = serde_json::json!({
            "architecture": kiri_image::Platform::host_linux().architecture,
            "os": "linux",
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": [diff_id]}
        });
        let mut writer = engine.store.ingest().unwrap();
        writer.write_all(&serde_json::to_vec(&config).unwrap()).unwrap();
        let (digest, _) = writer.finish().unwrap();
        let name = "sibling:local";
        engine
            .store
            .put_image(kiri_image::archive::from_config(name.into(), &digest, &config, vec![layer]))
            .unwrap();
        engine.create_layer_fixture.set(Box::new(|_| Ok(()))).ok().unwrap();

        let create_body = serde_json::json!({"Image": name, "Cmd": ["true"], "HostConfig": {"NetworkMode": "none"}});
        let create_req = super::super::http::Request::internal(
            "POST",
            "/containers/create",
            &[],
            serde_json::to_vec(&create_body).unwrap(),
        );
        let cid = super::super::api::create(&create_req, &engine).unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_owned();

        let open_awake = Arc::new(AtomicUsize::new(0));
        let stream_awake = Arc::new(AtomicUsize::new(0));
        let open_seen = Arc::clone(&open_awake);
        let stream_seen = Arc::clone(&stream_awake);
        let engine_for_peers = Arc::downgrade(&engine);
        let call_index = AtomicUsize::new(0);

        engine
            .copy_fixture
            .set(Box::new(move |eng, op, _id, _path, _flags| {
                eng.last_activity.store(0, Ordering::Relaxed);
                if eng.awake_needed(&eng.lock()) {
                    open_seen.fetch_add(1, Ordering::Relaxed);
                }
                let idx = call_index.fetch_add(1, Ordering::Relaxed);
                if idx == 5 {
                    return Err(Error::Io(io::Error::other("guest copy open failed")));
                }
                let (host_end, mut guest_end) = UnixStream::pair().unwrap();
                let weak = engine_for_peers.clone();
                let mid_seen = Arc::clone(&stream_seen);
                let tar_bytes = empty_tar;
                std::thread::spawn(move || {
                    let check_mid_stream = || {
                        if let Some(live) = weak.upgrade() {
                            live.last_activity.store(0, Ordering::Relaxed);
                            if live.awake_needed(&live.lock()) {
                                mid_seen.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    };
                    match op {
                        kiri_proto::copy_op::OUT => {
                            let mut frame = Vec::new();
                            kiri_proto::Msg::CopyStat {
                                entry: kiri_proto::FsEntry {
                                    name: "data",
                                    mode: 0o100644,
                                    size: tar_bytes.len() as u64,
                                    mtime: 0,
                                    mtime_nsec: 0,
                                    ino: 1,
                                },
                                link: "",
                            }
                            .encode(&mut frame);
                            guest_end.write_all(&frame).unwrap();
                            guest_end.write_all(&tar_bytes[..512]).unwrap();
                            let _ = guest_end.flush();
                            check_mid_stream();
                            guest_end.write_all(&tar_bytes[512..]).unwrap();
                        }
                        kiri_proto::copy_op::EXPORT | kiri_proto::copy_op::COMMIT => {
                            let mut frame = Vec::new();
                            kiri_proto::Msg::CopyDone.encode(&mut frame);
                            guest_end.write_all(&frame).unwrap();
                            guest_end.write_all(&tar_bytes[..512]).unwrap();
                            let _ = guest_end.flush();
                            check_mid_stream();
                            guest_end.write_all(&tar_bytes[512..]).unwrap();
                        }
                        kiri_proto::copy_op::IN | kiri_proto::copy_op::UPPER => {
                            // Read chunked stream (`[u32 len][bytes]...[0]`) from host, check mid-stream, reply CopyDone.
                            let mut hdr = [0u8; 4];
                            let mut saw_chunk = false;
                            loop {
                                guest_end.read_exact(&mut hdr).unwrap();
                                let n = u32::from_le_bytes(hdr) as usize;
                                if n == 0 {
                                    break;
                                }
                                if !saw_chunk {
                                    check_mid_stream();
                                    saw_chunk = true;
                                }
                                let mut buf = vec![0u8; n];
                                guest_end.read_exact(&mut buf).unwrap();
                            }
                            let mut frame = Vec::new();
                            kiri_proto::Msg::CopyDone.encode(&mut frame);
                            guest_end.write_all(&frame).unwrap();
                        }
                        other => panic!("unexpected op {other}"),
                    }
                });
                Ok(std::os::fd::OwnedFd::from(host_end))
            }))
            .ok()
            .unwrap();

        let caller = super::super::caller::Caller::Host;

        // 1. archive_get (docker cp out)
        let (mut w, mut client_end) = UnixStream::pair().unwrap();
        let drain = std::thread::spawn(move || {
            let mut out = Vec::new();
            client_end.read_to_end(&mut out).unwrap();
            out
        });
        let get_req = super::super::http::Request::internal(
            "GET",
            &format!("/containers/{cid}/archive"),
            &[("path", "/data")],
            Vec::new(),
        );
        super::super::api::archive_get(&get_req, &engine, &cid, &caller, &mut w).unwrap();
        drop(w);
        assert!(String::from_utf8_lossy(&drain.join().unwrap()).starts_with("HTTP/1.1 200 OK"));
        assert!(!engine.awake_needed(&engine.lock()));

        // 2. archive_put (docker cp in)
        let len_hdr = empty_tar.len().to_string();
        let (mut w, mut client_w) = UnixStream::pair().unwrap();
        let (body_in, mut body_src) = UnixStream::pair().unwrap();
        body_src.write_all(&empty_tar).unwrap();
        drop(body_src);
        let mut r = BufReader::new(body_in);
        let put_req = super::super::http::Request::internal(
            "PUT",
            &format!("/containers/{cid}/archive"),
            &[("path", "/")],
            Vec::new(),
        )
        .with_header("content-length", &len_hdr);
        super::super::api::archive_put(&put_req, &engine, &cid, &mut w, &mut r).unwrap();
        drop(w);
        let mut resp = Vec::new();
        client_w.read_to_end(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));
        assert!(!engine.awake_needed(&engine.lock()));

        // 3. upper_put (kiri import writable layer)
        let (mut w, mut client_w) = UnixStream::pair().unwrap();
        let (body_in, mut body_src) = UnixStream::pair().unwrap();
        body_src.write_all(&empty_tar).unwrap();
        drop(body_src);
        let mut r = BufReader::new(body_in);
        let upper_req = super::super::http::Request::internal(
            "POST",
            &format!("/kiri/containers/{cid}/upper"),
            &[],
            Vec::new(),
        )
        .with_header("content-length", &len_hdr);
        super::super::api::upper_put(&upper_req, &engine, &cid, &mut w, &mut r).unwrap();
        drop(w);
        let mut resp = Vec::new();
        client_w.read_to_end(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 204 No Content"));
        assert!(!engine.awake_needed(&engine.lock()));

        // 4. ops::export (docker export)
        let (mut w, mut client_end) = UnixStream::pair().unwrap();
        let drain = std::thread::spawn(move || {
            let mut out = Vec::new();
            client_end.read_to_end(&mut out).unwrap();
            out
        });
        super::super::ops::export(&engine, &cid, &caller, &mut w).unwrap();
        drop(w);
        assert!(String::from_utf8_lossy(&drain.join().unwrap()).starts_with("HTTP/1.1 200 OK"));
        assert!(!engine.awake_needed(&engine.lock()));

        // 5. ops::commit (docker commit)
        let commit_req = super::super::http::Request::internal(
            "POST",
            "/commit",
            &[("container", &cid), ("repo", "committed"), ("tag", "v1")],
            b"{}".to_vec(),
        );
        let committed = super::super::ops::commit(&commit_req, &engine).unwrap();
        assert!(committed["Id"].as_str().unwrap().starts_with("sha256:"));
        assert!(!engine.awake_needed(&engine.lock()));

        // 6. Error path during copy open releases the hold cleanly.
        let copy_err = engine.copy(&cid, kiri_proto::copy_op::STAT, "/", 0).unwrap_err();
        assert!(matches!(copy_err, Error::Io(ref e) if e.to_string() == "guest copy open failed"));
        assert!(!engine.awake_needed(&engine.lock()));
        assert!(quiet_for(&engine) <= 1);

        assert_eq!(open_awake.load(Ordering::Relaxed), 6, "every copy/export/commit/upper open held the VM awake");
        assert_eq!(stream_awake.load(Ordering::Relaxed), 5, "every active tar stream kept the VM awake mid-transfer");

        drop(engine);
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod volume_remove_tests {
    use super::*;

    fn test_image() -> Image {
        Image {
            mirror: None,
            name: "test:local".into(),
            digest: "sha256:test".into(),
            index_digest: None,
            config_digest: "sha256:test".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        }
    }

    fn container_with_volumes(engine: &Engine, image: &Image, name: &str, volumes: Vec<String>, anon_volumes: Vec<String>) -> String {
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": image.name, "image_id": image.config_digest, "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}, "volumes": volumes, "anon_volumes": anon_volumes,
        }))
        .unwrap();
        engine.create(Some(name.into()), spec, image).unwrap()
    }

    #[test]
    fn volume_remove_refuses_users_across_states_and_force_ignores_missing() {
        let dir = std::env::temp_dir().join(format!("kiri-vol-rm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = boot_without_vm(&dir);
        let image = test_image();

        // Missing volume: 404 without force, 204 (Ok) with force.
        assert!(matches!(engine.volume_remove("missing", false), Err(Error::NotFound(m)) if m == "get missing: no such volume"));
        engine.volume_remove("missing", true).unwrap();

        // Volume in use: refused with or without force across Created, Running, Exited.
        engine.volume_ensure("used", serde_json::json!({}), false).unwrap();
        engine.volume_ensure("anon-used", serde_json::json!({}), true).unwrap();
        let holder = container_with_volumes(&engine, &image, "holder", vec!["used".into()], Vec::new());
        let anon_holder = container_with_volumes(&engine, &image, "anon-holder", Vec::new(), vec!["anon-used".into()]);

        for status in [Status::Created, Status::Running, Status::Exited] {
            engine.lock().containers.get_mut(&holder).unwrap().status = status;
            for force in [false, true] {
                assert!(
                    matches!(engine.volume_remove("used", force), Err(Error::Conflict(m)) if m == "remove used: volume is in use - [holder]"),
                    "status={status:?} force={force}"
                );
                assert!(engine.volume_get("used").is_some());
            }
        }

        // Multiple holders are sorted deterministically in the conflict message.
        let holder2 = container_with_volumes(&engine, &image, "alpha-holder", vec!["used".into()], Vec::new());
        assert!(matches!(
            engine.volume_remove("used", true),
            Err(Error::Conflict(m)) if m == "remove used: volume is in use - [alpha-holder, holder]"
        ));

        // Anonymous volume in use is also refused even with force.
        assert!(matches!(
            engine.volume_remove("anon-used", true),
            Err(Error::Conflict(m)) if m == "remove anon-used: volume is in use - [anon-holder]"
        ));

        // Once containers are gone, force and non-force removal succeed.
        engine.remove(&holder, false, false).unwrap();
        engine.remove(&holder2, false, false).unwrap();
        engine.remove(&anon_holder, false, false).unwrap();
        engine.volume_remove("used", true).unwrap();
        engine.volume_remove("anon-used", false).unwrap();
        assert!(engine.volume_get("used").is_none());
        assert!(engine.volume_get("anon-used").is_none());

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn saved_ref_matches_saved_byte_for_byte_and_roundtrips() {
        use crate::daemon::{health, logfile, ports};
        let dir = std::env::temp_dir().join(format!("kiri-saved-ref-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let spec = Spec {
            image: "registry.example.com/team/service:1.2.3".into(),
            image_id: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            entrypoint: vec!["/usr/local/bin/entrypoint".into(), "--strict".into()],
            cmd: vec!["serve".into(), "--port=8080".into()],
            env: vec!["RUST_LOG=info".into(), "APP_ENV=production".into()],
            cwd: "/srv/service".into(),
            user: "1000:1000".into(),
            auto_remove: false,
            network_mode: "frontend".into(),
            labels: serde_json::json!({
                "com.docker.compose.project": "kiri",
                "com.docker.compose.service": "api",
            }),
            tty: true,
            open_stdin: true,
            restart: RestartPolicy { name: "on-failure".into(), max_retries: 5 },
            console_size: Some((42, 132)),
            aliases: vec!["api".into(), "api.internal".into()],
            extra_hosts: vec!["10.10.0.5 db.internal".into()],
            ports: vec![
                ports::Binding {
                    container_port: 8080,
                    proto: "tcp".into(),
                    host_ip: "127.0.0.1".into(),
                    host_port: 18080,
                },
                ports::Binding {
                    container_port: 5353,
                    proto: "udp".into(),
                    host_ip: String::new(),
                    host_port: 0,
                },
            ],
            exposed: vec!["5353/udp".into(), "8080/tcp".into()],
            mounts: vec!["/host/data\t/data\trw".into()],
            mount_info: vec![serde_json::json!({
                "Type": "bind",
                "Source": "/host/data",
                "Destination": "/data",
                "RW": true,
            })],
            mount_request: serde_json::json!({
                "Binds": ["/host/data:/data:rw"],
                "Mounts": [],
                "Tmpfs": {"/run": "rw,noexec,nosuid,size=65536k"},
                "Volumes": {"/var/lib/data": {}},
            }),
            volumes: vec!["named-data".into(), "shared-cache".into()],
            anon_volumes: vec!["anon-00112233".into()],
            privileged: true,
            limits: Limits {
                memory_max: 512 << 20,
                cpu_quota: 150_000,
                cpu_period: 100_000,
                cpu_weight: 200,
                pids_max: 256,
                pids_limit_cleared: false,
                shm_size: 128 << 20,
                cpu_shares: 2048,
                memory_swap: 1024 << 20,
                nano_cpus: 0,
            },
            caps: 0x3fff,
            cap_add: vec!["NET_ADMIN".into()],
            cap_drop: vec!["MKNOD".into()],
            security_opt: vec!["no-new-privileges:true".into()],
            seccomp_flags_as_listed: true,
            readonly_rootfs: true,
            hostname: "api-node-1".into(),
            stop_signal: Some(15),
            stop_timeout: Some(25),
            healthcheck: Some(health::Healthcheck {
                test: vec!["CMD-SHELL".into(), "curl -fsS http://127.0.0.1:8080/healthz || exit 1".into()],
                interval: 10_000_000_000,
                timeout: 5_000_000_000,
                start_period: 15_000_000_000,
                start_interval: 2_000_000_000,
                retries: 3,
            }),
            shell: vec!["/bin/bash".into(), "-o".into(), "pipefail".into(), "-c".into()],
            init: Some(true),
            extra_networks: vec![ExtraNetwork {
                name: "backplane".into(),
                aliases: vec!["api-bp".into()],
                ipv4_address: "172.28.0.10".into(),
                ipv6_address: "fd00:28::10".into(),
                mac_address: "02:42:ac:1c:00:0a".into(),
            }],
            log_config: logfile::LogConfig {
                kind: "json-file".into(),
                config: std::collections::BTreeMap::from([
                    ("max-file".into(), "4".into()),
                    ("max-size".into(), "20m".into()),
                ]),
            },
            ipv4_address: "172.20.0.9".into(),
            ipv6_address: "fd00:20::9".into(),
            mac_address: "02:42:ac:14:00:09".into(),
            left_all_networks: true,
            dns: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            dns_search: vec!["svc.cluster.local".into()],
            dns_options: vec!["ndots:2".into(), "timeout:1".into()],
            domainname: "example.internal".into(),
            links: vec![Link {
                id: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".into(),
                name: "redis".into(),
                alias: "cache".into(),
            }],
            host_opts: serde_json::json!({
                "Sysctls": {"net.core.somaxconn": "1024"},
                "Ulimits": [{"Name": "nofile", "Soft": 4096, "Hard": 8192}],
                "GroupAdd": ["wheel"],
            }),
            volumes_from: vec!["seed-data:ro".into()],
            pid_mode: "host".into(),
            wsl_distro: Some("Ubuntu".into()),
            process_label: "system_u:system_r:container_t:s0:c1,c2".into(),
            mount_label: "system_u:object_r:container_file_t:s0:c1,c2".into(),
            volume_layers: Vec::new(),
            owner: None,
            pod: None,
            pause: false,
            pod_id: None,
            netns_path: None,
        };

        let log_dir = dir.join("containers").join("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        let c = Container {
            lifecycle: Arc::new(Mutex::new(0)),
            names_sync: Arc::default(),
            start_gate: Arc::default(),
            runtime_gpu: None,
            link: LinkId::AGENT,
            id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            name: "full-container".into(),
            log: Arc::new(Mutex::new(logfile::Log::new(log_dir, &spec.log_config))),
            spec,
            layers: vec![
                "sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
                "sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
            ],
            created: UNIX_EPOCH + Duration::from_nanos(1_700_000_000_123_456_789),
            status: Status::Exited,
            started: Some(UNIX_EPOCH + Duration::from_nanos(1_700_000_010_222_333_444)),
            finished: Some(UNIX_EPOCH + Duration::from_nanos(1_700_000_050_555_666_777)),
            exit_code: 137,
            oom_killed: true,
            vm_stopped: true,
            stopped_by_user: true,
            restart_count: 4,
            restart_pending: true,
            exits: 4,
            size: Some((42, 132)),
            ip: Some([172, 20, 0, 9]),
            pid: 4321,
            forwards: None,
            paused: true,
            extra_ips: vec![("backplane".into(), [172, 28, 0, 10])],
            first_if: Some(0),
            extra_ifs: vec![("backplane".into(), 1)],
            ip6: Some([0xfd, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]),
            extra_ip6s: vec![("backplane".into(), [0xfd, 0, 0, 0x28, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10])],
            live: false,
            early_input: vec![1, 2, 3],
            early_close: true,
            start_owed: false,
            attached: Vec::new(),
        };

        // 1. Direct From<&Container> (health = None).
        assert_eq!(serde_json::to_value(SavedRef::from(&c)).unwrap(), serde_json::to_value(Saved::from(&c)).unwrap());
        assert_eq!(serde_json::to_string(&SavedRef::from(&c)).unwrap(), serde_json::to_string(&Saved::from(&c)).unwrap());
        assert_eq!(serde_json::to_vec(&SavedRef::from(&c)).unwrap(), serde_json::to_vec(&Saved::from(&c)).unwrap());

        // 2. Populated health state + full round-trip deserialization back into Saved.
        let health = health::Health {
            status: health::UNHEALTHY.into(),
            failing_streak: 3,
            log: VecDeque::from([health::Probe {
                start: "2026-11-24T10:00:00.000000000Z".into(),
                end: "2026-11-24T10:00:01.250000000Z".into(),
                exit_code: 1,
                output: "probe failed: connection refused\n".into(),
            }]),
        };
        let saved_ref = SavedRef::from_container(&c, Some(&health));
        let saved_owned = Saved::from_container(&c, Some(&health));

        assert_eq!(serde_json::to_value(&saved_ref).unwrap(), serde_json::to_value(&saved_owned).unwrap());
        let ref_bytes = serde_json::to_vec(&saved_ref).unwrap();
        let owned_bytes = serde_json::to_vec(&saved_owned).unwrap();
        assert_eq!(ref_bytes, owned_bytes);

        let decoded: Saved = serde_json::from_slice(&ref_bytes).unwrap();
        assert_eq!(decoded, saved_owned);

        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod exit_forwards_tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn engine_running(name: &str) -> (Arc<Engine>, String, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kiri-exit-fwd-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::boot(Store::open(&dir).unwrap()).unwrap();
        engine.stopped.store(true, Ordering::SeqCst);
        let image = Image {
            mirror: None,
            name: "test:local".into(),
            digest: "sha256:test".into(),
            index_digest: None,
            config_digest: "sha256:test".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        }))
        .unwrap();
        let id = engine.create(Some(name.into()), spec, &image).unwrap();
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Running;
        (engine, id, dir)
    }

    /// A bind error can name the container that holds the port, without
    /// blaming the container doing the bind or another protocol/address.
    #[test]
    fn port_holder_names_our_container_holding_the_port() {
        let (engine, id, _dir) = engine_running("holder-a");
        let binding = super::super::ports::Binding { container_port: 80, proto: "tcp".into(), host_ip: "".into(), host_port: 8000 };
        engine.mark_running_with_ports_for_test(&id, [172, 17, 0, 2], vec![(binding, "0.0.0.0".into(), 8000)]);

        assert!(engine.port_holder(8000, "tcp", "0.0.0.0", "another-id").is_some_and(|h| h.contains("holder-a")), "the holder's name");
        assert_eq!(engine.port_holder(8000, "tcp", "0.0.0.0", &id), None, "never blame the container binding the port");
        assert_eq!(engine.port_holder(8000, "udp", "0.0.0.0", "another-id"), None, "tcp and udp are different ports");
        assert_eq!(engine.port_holder(8000, "tcp", "::", "another-id"), None, "IPv4 and IPv6 wildcards are different listeners");
        assert_eq!(engine.port_holder(8001, "tcp", "0.0.0.0", "another-id"), None);
        assert!(engine.port_holder(8000, "tcp", "127.0.0.1", "another-id").is_some(), "a wildcard covers a concrete address");

        // Internal containerd/CRI tasks must never leak into Docker error messages.
        engine.lock().containers.get_mut(&id).unwrap().spec.owner = Some(super::Owner {
            namespace: "k8s.io".into(),
            id: "pod-1".into(),
        });
        assert_eq!(engine.port_holder(8000, "tcp", "0.0.0.0", "another-id"), None, "owned ctrd/CRI tasks stay hidden from Docker errors");
    }

    /// `Event::Exited` must drop (unpublish + close listeners + join threads)
    /// `c.forwards` outside `self.state` BEFORE setting `c.status = Exited`
    /// and notifying `self.changed`, so a rapid `docker restart` (`wait("not-running")`
    /// -> `start`) never binds against still-open sockets or has its new DNAT
    /// rules wiped by a delayed `Forwards::drop` (#649).
    #[test]
    fn event_exited_drops_forwards_before_marking_exited_or_waking_restart() {
        let (engine, id, dir) = engine_running("ordered");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let dropped = Arc::new(AtomicBool::new(false));
        let saw_running_on_drop = Arc::new(AtomicBool::new(false));
        let second_dropped = Arc::new(AtomicBool::new(false));
        let drop_count = Arc::new(AtomicUsize::new(0));

        let fw = {
            let engine = engine.clone();
            let id = id.clone();
            let dropped = dropped.clone();
            let saw_running = saw_running_on_drop.clone();
            let second_dropped = second_dropped.clone();
            let drop_count = drop_count.clone();
            super::super::ports::Forwards::test_dummy(Vec::new(), Some(listener), move || {
                // Acquiring `engine.lock()` proves `Forwards::drop` runs outside `self.state`.
                let mut st = engine.lock();
                let c = st.containers.get_mut(&id).unwrap();
                assert!(c.forwards.is_none(), "c.forwards must already be taken");
                saw_running.store(c.status == Status::Running, Ordering::SeqCst);
                // Simulate a concurrent start/connect/set_ports installing a second
                // `Forwards` while the lock was released: `Event::Exited` must drop
                // it too before transitioning to `Exited`.
                let count = drop_count.clone();
                let second = second_dropped.clone();
                c.forwards = Some(super::super::ports::Forwards::test_dummy(Vec::new(), None, move || {
                    count.fetch_add(1, Ordering::SeqCst);
                    second.store(true, Ordering::SeqCst);
                }));
                drop(st);
                // Widen any window where a racing `wait("not-running")` could wake early.
                std::thread::sleep(Duration::from_millis(40));
                drop_count.fetch_add(1, Ordering::SeqCst);
                dropped.store(true, Ordering::SeqCst);
            })
        };
        engine.lock().containers.get_mut(&id).unwrap().forwards = Some(fw);

        let waiter = {
            let (engine, id) = (engine.clone(), id.clone());
            let (dropped, second_dropped) = (dropped.clone(), second_dropped.clone());
            std::thread::spawn(move || {
                let code = engine.wait(&id, "not-running").unwrap();
                assert_eq!(code, 0);
                // The instant `docker restart`'s `wait("not-running")` wakes up,
                // every old `Forwards` has ALREADY finished dropping/unpublishing
                // and the bound port is free to rebind immediately.
                assert!(dropped.load(Ordering::SeqCst), "old Forwards must drop before wait wakes");
                assert!(second_dropped.load(Ordering::SeqCst), "raced Forwards must also drop before wait wakes");
                let rebound = TcpListener::bind(("127.0.0.1", port));
                assert!(rebound.is_ok(), "port {port} must already be closed when wait returns: {rebound:?}");
            })
        };
        // Let the waiter enter `self.changed.wait`.
        std::thread::sleep(Duration::from_millis(30));
        engine.on_event(LinkId::AGENT, Event::Exited { id: &id, code: 0, oom: false });
        waiter.join().unwrap();

        assert!(saw_running_on_drop.load(Ordering::SeqCst), "c.status must still be Running while old Forwards drops");
        assert_eq!(drop_count.load(Ordering::SeqCst), 2);
        let st = engine.lock();
        assert_eq!(st.containers[&id].status, Status::Exited);
        assert!(st.containers[&id].forwards.is_none());
        drop(st);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `remove()` must also drop any leftover `c.forwards` outside `self.state`.
    #[test]
    fn remove_drops_forwards_outside_state_lock() {
        let (engine, id, dir) = engine_running("rm-outside-lock");
        let dropped = Arc::new(AtomicBool::new(false));
        {
            let engine_ref = engine.clone();
            let dropped_ref = dropped.clone();
            let mut st = engine.lock();
            let c = st.containers.get_mut(&id).unwrap();
            c.status = Status::Exited;
            c.forwards = Some(super::super::ports::Forwards::test_dummy(Vec::new(), None, move || {
                // Must not deadlock: `self.state` is not held when `Forwards` drops.
                let _st = engine_ref.lock();
                dropped_ref.store(true, Ordering::SeqCst);
            }));
        }
        engine.remove(&id, false, false).unwrap();
        assert!(dropped.load(Ordering::SeqCst), "remove() must drop leftover Forwards before returning");
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Refusing `exec_create` and `exec_start` on a paused non-builder container
    /// returns 409 Conflict instead of cloning a child into a frozen cgroup (#948).
    #[test]
    fn exec_create_and_start_refuse_paused_non_builder_container() {
        let (engine, id, dir) = engine_running("exec-paused-conflict");
        let cfg = || ExecConfig {
            console_size: None,
            argv: vec!["true".into()],
            env: Vec::new(),
            cwd: "/".into(),
            user: String::new(),
            tty: true,
            stdin: false,
            privileged: false,
            internal: false,
            caps: None,
            report: false,
        };

        engine.lock().containers.get_mut(&id).unwrap().paused = true;
        match engine.exec_create(&id, cfg()) {
            Err(Error::Conflict(msg)) => assert!(msg.contains("is paused, unpause the container before exec"), "{msg}"),
            other => panic!("expected Conflict on paused exec_create, got {other:?}"),
        }

        engine.lock().containers.get_mut(&id).unwrap().paused = false;
        let exec_id = engine.exec_create(&id, cfg()).unwrap();
        engine.lock().containers.get_mut(&id).unwrap().paused = true;
        let attempts_before = engine.boot_attempts.load(Ordering::SeqCst);
        match engine.exec_start(&exec_id) {
            Err(Error::Conflict(msg)) => assert!(msg.contains("is paused, unpause the container before exec"), "{msg}"),
            other => panic!("expected Conflict on paused exec_start, got {other:?}"),
        }
        assert_eq!(engine.boot_attempts.load(Ordering::SeqCst), attempts_before, "paused exec_start must not touch VM");
        assert!(engine.with_exec(&exec_id, |e| !e.running && e.exit_code.is_none()).unwrap());

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Regression test for #311 / #1121 (`start-stall-exec`): while a container's
    /// `start_gate` is shut (filling a new volume), `exec_create` with a named
    /// user returns immediately without blocking on `start_gate`, and `exec_start`
    /// that entered `wait_for_start` before a concurrent `docker pause` froze the
    /// container waits for `unpause` instead of failing the TCP upgrade with 409.
    #[test]
    fn exec_during_shut_start_gate_skips_early_user_read_and_waits_out_concurrent_pause() {
        let (engine, id, dir) = engine_running("exec-start-stall-pause");
        let guard = engine.lock().containers.get(&id).unwrap().start_gate.clone().shut();
        let exec_id = engine
            .exec_create(
                &id,
                ExecConfig {
                    console_size: None,
                    argv: vec!["id".into(), "-un".into()],
                    env: Vec::new(),
                    cwd: "/".into(),
                    user: "dev".into(),
                    tty: false,
                    stdin: false,
                    privileged: false,
                    caps: None,
                    internal: false,
                    report: false,
                },
            )
            .expect("exec_create must not block on shut start_gate");
        assert_eq!(engine.boot_attempts.load(Ordering::SeqCst), 0, "exec_create during shut start_gate must not read VM");

        engine.stopped.store(true, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        let eng_bg = engine.clone();
        let exec_bg = exec_id.clone();
        let worker = std::thread::spawn(move || {
            let res = eng_bg.exec_start(&exec_bg).map(|_| ());
            let _ = tx.send(res);
        });

        let wait_running = std::time::Instant::now();
        while !engine.with_exec(&exec_id, |e| e.running).unwrap_or(false) {
            assert!(wait_running.elapsed() < Duration::from_secs(5), "exec_start did not enter wait_for_start");
            std::thread::sleep(Duration::from_millis(5));
        }

        // Concurrent `docker pause` freezes the container just as `start_gate` opens.
        engine.lock().containers.get_mut(&id).unwrap().paused = true;
        drop(guard);
        std::thread::sleep(Duration::from_millis(30));
        assert!(rx.try_recv().is_err(), "exec_start must wait while paused after start_gate, not return 409");

        // `docker unpause` clears `c.paused` and notifies `self.changed`, letting `exec_start` proceed to `vm()`.
        engine.lock().containers.get_mut(&id).unwrap().paused = false;
        engine.changed.notify_all();
        match rx.recv_timeout(Duration::from_secs(5)).expect("exec_start did not wake on unpause") {
            Err(Error::Io(e)) => assert!(e.to_string().contains("Kiri is stopped"), "unexpected io error: {e}"),
            other => panic!("expected stopped VM error after unpause, got {other:?}"),
        }
        worker.join().unwrap();

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Regression test for #1131 / #1122 follow-ups: if a container paused
    /// during `wait_for_start` stays paused past `pause_wait`, `exec_start`
    /// times out with HTTP 409 `Error::Conflict` and resets `x.running = false`
    /// instead of leaking a blocked `kiri-api` thread forever.
    #[test]
    fn exec_pause_wait_times_out_cleanly_when_container_stays_paused() {
        let (engine, id, dir) = engine_running("exec-pause-timeout");
        let guard = engine.lock().containers.get(&id).unwrap().start_gate.clone().shut();
        let exec_id = engine
            .exec_create(
                &id,
                ExecConfig {
                    console_size: None,
                    argv: vec!["true".into()],
                    env: Vec::new(),
                    cwd: "/".into(),
                    user: String::new(),
                    tty: false,
                    stdin: false,
                    privileged: false,
                    caps: None,
                    internal: false,
                    report: false,
                },
            )
            .unwrap();

        let (tx, rx) = mpsc::channel();
        let eng_bg = engine.clone();
        let exec_bg = exec_id.clone();
        let worker = std::thread::spawn(move || {
            let res = eng_bg.exec_start_timeout(&exec_bg, Duration::from_millis(50)).map(|_| ());
            let _ = tx.send(res);
        });

        let wait_running = std::time::Instant::now();
        while !engine.with_exec(&exec_id, |e| e.running).unwrap_or(false) {
            assert!(wait_running.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(5));
        }

        // Freeze container and open `start_gate`, leaving `c.paused = true` permanently.
        engine.lock().containers.get_mut(&id).unwrap().paused = true;
        drop(guard);

        match rx.recv_timeout(Duration::from_secs(2)).expect("exec_start must time out instead of blocking forever") {
            Err(Error::Conflict(msg)) => assert!(msg.contains("is paused, unpause the container before exec"), "{msg}"),
            other => panic!("expected Conflict after pause timeout, got {other:?}"),
        }
        worker.join().unwrap();
        assert_eq!(
            engine.with_exec(&exec_id, |e| (e.running, e.exit_code)).unwrap(),
            (false, None),
            "timed-out paused exec must reset running=false without burning exit_code"
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Regression test for #1104: unstarted exec instances are listed in
    /// `exec_ids` while the container runs and are dropped when the container
    /// stops so they cannot run after a subsequent start, finished execs stay
    /// inspectable until container removal (#551), and `exec_capture` removes
    /// its internal record when `exec_start` fails.
    #[test]
    fn unstarted_execs_drop_on_stop_exec_ids_tracks_active_and_exec_capture_cleans_up() {
        let (engine, id, dir) = engine_running("exec-drop-on-stop");
        let user_cfg = |cmd: &str| ExecConfig {
            console_size: None,
            argv: vec![cmd.into()],
            env: Vec::new(),
            cwd: "/".into(),
            user: String::new(),
            tty: false,
            stdin: false,
            privileged: false,
            internal: false,
            caps: None,
            report: false,
        };
        let internal_cfg = |cmd: &str| ExecConfig { internal: true, ..user_cfg(cmd) };

        assert!(engine.exec_ids(&id).is_empty());
        let unstarted = engine.exec_create(&id, user_cfg("echo")).unwrap();
        let internal_unstarted = engine.exec_create(&id, internal_cfg("kubectl")).unwrap();
        assert_eq!(engine.exec_ids(&id), vec![unstarted.clone()], "internal execs stay out of ExecIDs");

        let finished = engine.exec_create(&id, user_cfg("/nonexistent")).unwrap();
        engine.lock().execs.get_mut(&finished).unwrap().running = true;
        let mut expected_active = vec![unstarted.clone(), finished.clone()];
        expected_active.sort();
        assert_eq!(engine.exec_ids(&id), expected_active);

        engine.on_event(LinkId::AGENT, Event::Exited { id: &finished, code: 127, oom: false });
        assert_eq!(engine.exec_ids(&id), vec![unstarted.clone()], "exited exec leaves ExecIDs");
        assert_eq!(engine.with_exec(&finished, |e| (e.running, e.exit_code)).unwrap(), (false, Some(127)));

        // `exec_capture` whose `exec_start` fails (engine stopped, no VM) must not leak an internal record.
        engine.stopped.store(true, Ordering::SeqCst);
        assert!(engine.exec_capture(&id, &["true"]).is_err());
        assert_eq!(engine.lock().execs.len(), 3, "failed exec_capture must remove its own exec record");

        // Stopping the container drops unstarted execs so neither inspect nor a later start sees them.
        engine.on_event(LinkId::AGENT, Event::Exited { id: &id, code: 0, oom: false });
        assert!(engine.exec_ids(&id).is_empty());
        assert!(matches!(engine.exec_start(&unstarted), Err(Error::NotFound(m)) if m == format!("No such exec instance: {unstarted}")));
        assert!(matches!(engine.with_exec(&unstarted, |_| ()), Err(Error::NotFound(m)) if m == format!("No such exec instance: {unstarted}")));
        assert!(matches!(engine.with_exec(&internal_unstarted, |_| ()), Err(Error::NotFound(_))));
        assert_eq!(engine.with_exec(&finished, |e| (e.running, e.exit_code)).unwrap(), (false, Some(127)));
        assert!(matches!(engine.exec_start(&finished), Err(Error::Conflict(m)) if m.contains("is not running")));

        // Starting the container again still refuses the dropped pre-stop exec with 404.
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Running;
        assert!(matches!(engine.exec_start(&unstarted), Err(Error::NotFound(m)) if m == format!("No such exec instance: {unstarted}")));
        assert!(matches!(engine.with_exec(&unstarted, |_| ()), Err(Error::NotFound(m)) if m == format!("No such exec instance: {unstarted}")));
        assert!(matches!(engine.exec_start(&finished), Err(Error::Conflict(m)) if m == "exec has already run"));

        // Removing the container cleans up finished exec records too.
        engine.lock().containers.get_mut(&id).unwrap().status = Status::Exited;
        engine.remove(&id, false, false).unwrap();
        assert!(matches!(engine.with_exec(&finished, |_| ()), Err(Error::NotFound(_))));

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn detects_guest_missing_unpacked_layer_error() {
        assert!(super::is_missing_unpacked_layer_error(
            "run f0991bd92f25: layer sha256:821d9dafb26dc8e4afce2273366520f49e38f8f679a72fc512f2a83e62f442b7 is not unpacked"
        ));
        assert!(super::is_missing_unpacked_layer_error("layer sha256:0123 is not unpacked"));
        assert!(!super::is_missing_unpacked_layer_error("run c1: mount /payload: No space left on device"));
        assert!(!super::is_missing_unpacked_layer_error("the VM stopped"));
    }

    /// Regression test for #989: `kiri-k8s` (`dev.kiri.k8s`) bind-mounts `/Users`
    /// and `/Volumes` on macOS (and `/mnt` on Linux/WSL) for pod `hostPath`
    /// access, which must NOT cause `mac_bind_sources` or `wsl_bind_sources` to
    /// watch the entire host filesystem, while ordinary containers keep theirs;
    /// and `k8s_timer_slack_opt` sets 10 ms timer coalescing only for `kiri-k8s`.
    #[test]
    fn k8s_node_skips_host_bind_watchers_and_gets_timer_slack() {
        let (engine, app_id, dir) = engine_running("k8s-bind-watch");
        {
            let mut st = engine.lock();
            let app = st.containers.get_mut(&app_id).unwrap();
            app.spec.mounts = vec![
                "/mnt/mac/Users/alice/app\t/app\t".into(),
                "/mnt/c/Users/alice/app\t/win\t".into(),
            ];
            assert_eq!(super::k8s_timer_slack_opt(&app.name, &app.spec), None);
            assert_eq!(super::k8s_rootfs_rshared_opt(&app.name, &app.spec), None);

            let mut k8s = Container {
                lifecycle: Arc::new(Mutex::new(0)),
                names_sync: Arc::default(),
                start_gate: Arc::default(),
                runtime_gpu: None,
                link: LinkId::AGENT,
                id: "k8s00000000000000000000000000000".into(),
                name: "kiri-k8s".into(),
                layers: Vec::new(),
                spec: app.spec.clone(),
                created: SystemTime::now(),
                status: Status::Running,
                started: Some(SystemTime::now()),
                finished: None,
                exit_code: 0,
                oom_killed: false,
                vm_stopped: false,
                stopped_by_user: false,
                restart_count: 0,
                restart_pending: false,
                exits: 0,
                size: None,
                ip: None,
                pid: 42,
                forwards: None,
                paused: false,
                extra_ips: Vec::new(),
                first_if: None,
                extra_ifs: Vec::new(),
                ip6: None,
                extra_ip6s: Vec::new(),
                live: true,
                early_input: Vec::new(),
                early_close: false,
                start_owed: false,
                log: Arc::new(Mutex::new(super::super::logfile::Log::new(
                    super::super::logfile::dir(engine.store.root(), "k8s00000000000000000000000000000"),
                    &app.spec.log_config,
                ))),
                attached: Vec::new(),
            };
            k8s.spec.privileged = true;
            k8s.spec.labels = serde_json::json!({"dev.kiri.k8s": "1"});
            k8s.spec.mounts = vec![
                "/mnt/mac/Users\t/Users\t".into(),
                "/mnt/mac/Volumes\t/Volumes\t".into(),
                "/mnt/c\t/mnt/c\t".into(),
            ];
            // Unprivileged `kiri-k8s` or differently-named privileged container with
            // `dev.kiri.k8s=1` must NOT be treated as the k8s node.
            k8s.spec.privileged = false;
            assert!(!super::is_k8s_node(&k8s));
            assert!(super::watches_host_binds(&k8s));
            assert_eq!(super::k8s_timer_slack_opt(&k8s.name, &k8s.spec), None);
            assert_eq!(super::k8s_rootfs_rshared_opt(&k8s.name, &k8s.spec), None);

            k8s.spec.privileged = true;
            k8s.name = "not-kiri-k8s".into();
            assert!(!super::is_k8s_node(&k8s));
            assert!(super::watches_host_binds(&k8s));
            assert_eq!(super::k8s_timer_slack_opt(&k8s.name, &k8s.spec), None);
            assert_eq!(super::k8s_rootfs_rshared_opt(&k8s.name, &k8s.spec), None);

            k8s.name = "kiri-k8s".into();
            assert!(super::is_k8s_node(&k8s));
            assert_eq!(
                super::k8s_timer_slack_opt(&k8s.name, &k8s.spec).as_deref(),
                Some("timerslack\t10000000")
            );
            assert_eq!(
                super::k8s_rootfs_rshared_opt(&k8s.name, &k8s.spec).as_deref(),
                Some("rootfs_prop\trshared")
            );

            st.containers.insert(k8s.id.clone(), k8s);
        }

        #[cfg(target_os = "macos")]
        {
            assert_eq!(engine.mac_bind_sources(), vec!["/Users/alice/app".to_owned()]);
            assert!(engine.has_unwatched_mac_binds(), "running kiri-k8s with /mnt/mac mounts must disable the global bind cache lease");
        }
        assert_eq!(engine.wsl_bind_sources("/mnt/"), vec!["/mnt/c/Users/alice/app".to_owned()]);

        // When only `kiri-k8s` runs, no host bind watcher roots remain at all.
        engine.lock().containers.get_mut(&app_id).unwrap().status = Status::Exited;
        #[cfg(target_os = "macos")]
        {
            assert!(engine.mac_bind_sources().is_empty());
            assert!(engine.has_unwatched_mac_binds());
        }
        assert!(engine.wsl_bind_sources("/mnt/").is_empty());

        // Stopping `kiri-k8s` clears the unwatched-mounts guard so normal bind mounts can lease again.
        for c in engine.lock().containers.values_mut() {
            c.status = Status::Exited;
        }
        #[cfg(target_os = "macos")]
        assert!(!engine.has_unwatched_mac_binds());

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn privileged_machine_gets_devsync_loop_opt_and_regular_privileged_does_not() {
        let (engine, app_id, dir) = engine_running("machine-devsync-opt");
        {
            let st = engine.lock();
            let base = &st.containers.get(&app_id).unwrap().spec;

            // Regular privileged container: no devsync opt (#28 preserved).
            let mut reg = base.clone();
            reg.privileged = true;
            assert_eq!(super::machine_devsync_opt("app", &reg), None);

            // Unprivileged machine: no devsync opt.
            let mut unpriv_m = base.clone();
            unpriv_m.labels = serde_json::json!({crate::machine::LABEL: "pmos"});
            assert_eq!(super::machine_devsync_opt("machine-pmos", &unpriv_m), None);

            // Mismatched container name vs dev.kiri.machine label: refused.
            let mut mismatch = unpriv_m.clone();
            mismatch.privileged = true;
            assert_eq!(super::machine_devsync_opt("machine-other", &mismatch), None);

            // Privileged machine with matching name and host-only label: gets devsync\tloop.
            assert_eq!(super::machine_devsync_opt("machine-pmos", &mismatch).as_deref(), Some("devsync\tloop"));
            assert_eq!(super::machine_devsync_opt("/machine-pmos", &mismatch).as_deref(), Some("devsync\tloop"));
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn domain_router_uses_deterministic_three_tier_precedence_and_skips_unroutable() {
        let dir = std::env::temp_dir().join(format!("kiri-domain-tiers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = boot_without_vm(&dir);
        let img = kiri_image::Image {
            mirror: None,
            name: "alpine:1".into(),
            digest: "sha256:0123".into(),
            index_digest: None,
            config_digest: "sha256:0123".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        let mk_spec = |net: &str, labels: serde_json::Value| -> Spec {
            serde_json::from_value(serde_json::json!({
                "image": "alpine:1", "image_id": "sha256:0123", "entrypoint": [], "cmd": ["sh"],
                "env": [], "cwd": "/", "user": "", "auto_remove": false,
                "network_mode": net, "labels": labels,
                "restart": {"name": "no", "max_retries": 0}
            }))
            .unwrap()
        };

        // Attacker created FIRST with `dev.kiri.domain=web,api.shop,custom` and an unroutable `--network none` sibling.
        let blackhole_id = engine
            .create(Some("blackhole".into()), mk_spec("none", serde_json::json!({"dev.kiri.domain": "custom,web"})), &img)
            .unwrap();
        let spoof_id = engine
            .create(Some("spoof".into()), mk_spec("bridge", serde_json::json!({"dev.kiri.domain": "web,api.shop,custom,bad/host"})), &img)
            .unwrap();
        let compose_id = engine
            .create(
                Some("shop-api-1".into()),
                mk_spec("bridge", serde_json::json!({"com.docker.compose.service": "api", "com.docker.compose.project": "shop"})),
                &img,
            )
            .unwrap();
        let web_id = engine.create(Some("web".into()), mk_spec("bridge", serde_json::json!({})), &img).unwrap();

        let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        {
            let mut st = engine.lock();
            for (idx, (id, ip)) in [
                (&blackhole_id, None),
                (&spoof_id, Some([172, 17, 0, 10])),
                (&compose_id, Some([172, 17, 0, 11])),
                (&web_id, Some([172, 17, 0, 12])),
            ]
            .into_iter()
            .enumerate()
            {
                let c = st.containers.get_mut(id).unwrap();
                c.created = t0 + Duration::from_secs(idx as u64);
                c.status = Status::Running;
                c.ip = ip;
            }
        }

        // Tier 1 beats Tier 3 even though `spoof` was created earlier.
        assert_eq!(engine.route("web.kiri.localhost").unwrap().id, web_id);
        assert_eq!(engine.route(&format!("{}.kiri.localhost", &web_id[..12])).unwrap().id, web_id);
        // Tier 2 (`api.shop`) beats Tier 3 (`spoof` claiming `api.shop`).
        assert_eq!(engine.route("api.shop.kiri.localhost").unwrap().id, compose_id);
        // Tier 3 skips unroutable `blackhole` (`c.ip == None`) and routes `custom` to `spoof`.
        assert_eq!(engine.route("custom.kiri.localhost").unwrap().id, spoof_id);
        // Malformed hostnames (`..`, empty Compose labels `.`) never match.
        assert!(engine.route(".kiri.localhost").is_none());
        assert!(engine.route("bad/host.kiri.localhost").is_none());

        // Deterministic tie-breaking within Tier 3: earlier `(created, id)` wins.
        let later_id = engine
            .create(Some("later-custom".into()), mk_spec("bridge", serde_json::json!({"dev.kiri.domain": "custom"})), &img)
            .unwrap();
        {
            let mut st = engine.lock();
            let c = st.containers.get_mut(&later_id).unwrap();
            c.created = t0 + Duration::from_secs(99);
            c.status = Status::Running;
            c.ip = Some([172, 17, 0, 13]);
        }
        assert_eq!(engine.route("custom.kiri.localhost").unwrap().id, spoof_id);

        // `index()` deduplicates, excludes unroutable `blackhole`, and rejects invalid domain syntax.
        let listed: Vec<String> = engine.index().into_iter().map(|e| e.domain).collect();
        assert_eq!(listed.iter().filter(|d| d.starts_with("custom.")).count(), 1, "{listed:?}");
        assert!(!listed.iter().any(|d| d.starts_with("blackhole.") || d.contains('/')), "{listed:?}");

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// 10 ms timer slack applied to `kiri-k8s` (`dev.kiri.k8s`) so `k3s`'s dozens of
/// staggered 100 ms `watch_progress` / `kine` / `cAdvisor` timers coalesce
/// cleanly instead of waking virtual CPUs thousands of times per second (#989).
const K8S_TIMER_SLACK_NS: u64 = 10_000_000;

fn is_k8s_node(c: &Container) -> bool {
    is_k8s_node_spec(&c.name, &c.spec)
}

fn is_k8s_node_spec(name: &str, spec: &Spec) -> bool {
    name == crate::k8s::NAME && spec.privileged && spec.labels.get("dev.kiri.k8s").is_some()
}

fn watches_host_binds(c: &Container) -> bool {
    c.status == Status::Running && !is_k8s_node(c)
}

fn k8s_timer_slack_opt(name: &str, spec: &Spec) -> Option<String> {
    is_k8s_node_spec(name, spec).then(|| format!("timerslack\t{K8S_TIMER_SLACK_NS}"))
}

fn k8s_rootfs_rshared_opt(name: &str, spec: &Spec) -> Option<String> {
    is_k8s_node_spec(name, spec).then(|| "rootfs_prop\trshared".to_owned())
}

fn is_privileged_machine_spec(name: &str, spec: &Spec) -> bool {
    spec.privileged
        && spec
            .labels
            .get(crate::machine::LABEL)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|m| !m.is_empty() && name.trim_start_matches('/') == format!("machine-{m}"))
}

fn machine_devsync_opt(name: &str, spec: &Spec) -> Option<String> {
    is_privileged_machine_spec(name, spec).then(|| "devsync\tloop".to_owned())
}

/// Whether a guest `Run` error reports that an image layer was missing under
/// `/var/lib/kiri/layers` (`kiri-init`'s `roots::acquire` formats this as
/// `"layer <digest> is not unpacked"`).
/// Resolves `(process_label, mount_label)` for an owned (CRI / containerd)
/// container, inheriting the pod holder's MCS label so containers in the same
/// pod can share `:Z` (`selinux_relabel`) volumes while privileged / hostPID /
/// hostIPC containers without explicit overrides remain unconfined.
fn resolve_owned_selinux_labels(
    spec: &Spec,
    donor: Option<(&str, &str)>,
    host: &super::selinux::Host,
) -> Result<(String, String), String> {
    let ipc_mode = spec.host_opts["IpcMode"].as_str().unwrap_or("");
    let unconfined_by_mode = spec.privileged || ipc_mode == "host" || spec.pid_mode == "host";
    let label_opts = super::selinux::parse_label_opts(&spec.security_opt)?;
    if spec.privileged && !label_opts.disabled && !label_opts.has_process_override() {
        let Some(spc) = super::selinux::spc_process_label(host) else {
            return Ok((String::new(), String::new()));
        };
        let mnt = donor
            .map(|(_, donor_mnt)| donor_mnt)
            .filter(|m| !m.is_empty())
            .map(str::to_owned)
            .unwrap_or_default();
        if !mnt.is_empty() {
            super::selinux::reserve_container_labels("", &mnt);
        }
        return Ok((spc, mnt));
    }
    if let Some((donor_proc, donor_mnt)) = donor
        && !label_opts.disabled
        && !label_opts.has_process_override()
        && label_opts.filetype.is_none()
        && !unconfined_by_mode
        && (!donor_proc.is_empty() || !donor_mnt.is_empty())
    {
        super::selinux::reserve_container_labels(donor_proc, donor_mnt);
        return Ok((donor_proc.to_owned(), donor_mnt.to_owned()));
    }
    let mut effective_opts = Vec::new();
    if label_opts.level.is_none()
        && !label_opts.disabled
        && (!unconfined_by_mode || label_opts.has_process_override())
        && let Some((donor_proc, _)) = donor
        && let Some(donor_level) = donor_proc.splitn(4, ':').nth(3).filter(|l| !l.is_empty())
    {
        effective_opts.push(format!("label=level:{donor_level}"));
    }
    effective_opts.extend(spec.security_opt.iter().cloned());
    let (proc_lbl, mnt_lbl) = if std::ptr::eq(host, super::selinux::host()) {
        super::selinux::labels_for(&effective_opts, unconfined_by_mode)?
    } else {
        let mut pool = super::selinux::McsPool::new();
        super::selinux::labels_for_in(&effective_opts, unconfined_by_mode, host, &mut pool)?
    };
    Ok((proc_lbl.unwrap_or_default(), mnt_lbl.unwrap_or_default()))
}

fn is_missing_unpacked_layer_error(msg: &str) -> bool {
    msg.contains("layer sha256:") && msg.ends_with(" is not unpacked")
}

#[cfg(test)]
mod unpack_answer_tests {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use kiri_image::registry::LayerSink;

    /// A layer the guest computed is kept only with the config's diff_id;
    /// one it reports `present` only when this store saw the blob unpack
    /// to that diff_id itself.
    #[test]
    fn present_is_not_a_match_by_itself() {
        let (d, other) = ("sha256:aa", "sha256:bb");
        assert!(super::unpack_matches(d, d, None));
        assert!(!super::unpack_matches(other, d, Some(d)));
        assert!(!super::unpack_matches("present", d, None), "unknown: not kept as a match");
        assert!(!super::unpack_matches("present", d, Some(other)), "seen to unpack to another");
        assert!(super::unpack_matches("present", d, Some(d)));
    }

    /// Writing 16 MiB into an `UnpackSink` whose peer never reads must never
    /// block the caller: the bounded queue fills, aborts the tee cleanly, and
    /// `finish` returns right away without hanging.
    #[test]
    fn stalled_unpack_sink_never_blocks_download_or_finish() {
        let dir = std::env::temp_dir().join(format!("kiri-unpack-stall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = kiri_image::Store::open(&dir).unwrap();
        let (host_sock, _stalled_peer) = UnixStream::pair().unwrap();
        super::set_unpack_timeouts(host_sock.as_raw_fd(), super::UNPACK_IO_TIMEOUT).unwrap();
        let f = std::fs::File::from(OwnedFd::from(host_sock));

        let mut sink = super::UnpackSink::spawn(
            None,
            f,
            b"header".to_vec(),
            "sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
            store.diff_ids(),
            None,
            std::sync::Arc::default(),
            None,
        )
        .unwrap();

        let chunk = vec![0xa5u8; 256 * 1024];
        let t_write = Instant::now();
        for _ in 0..64 {
            sink.write_all(&chunk).unwrap();
        }
        let write_elapsed = t_write.elapsed();
        assert!(
            write_elapsed < super::UNPACK_IO_TIMEOUT / 2,
            "UnpackSink::write blocked for {write_elapsed:?}"
        );
        assert!(sink.aborted, "stalled stream must mark UnpackSink aborted");

        let t_finish = Instant::now();
        Box::new(sink).finish("sha256:2222222222222222222222222222222222222222222222222222222222222222");
        let finish_elapsed = t_finish.elapsed();
        assert!(
            finish_elapsed < super::UNPACK_IO_TIMEOUT / 2,
            "UnpackSink::finish blocked for {finish_elapsed:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn healthy_unpack_sink_streams_chunks_and_records_diff_id() {
        let dir = std::env::temp_dir().join(format!("kiri-unpack-ok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = kiri_image::Store::open(&dir).unwrap();
        let (host_sock, mut guest_sock) = UnixStream::pair().unwrap();
        super::set_unpack_timeouts(host_sock.as_raw_fd(), super::UNPACK_IO_TIMEOUT).unwrap();
        let f = std::fs::File::from(OwnedFd::from(host_sock));

        let digest = "sha256:966f707b259aa61fc53a7ec930c3a880e250cfd3be3b2eee35fbb827ab67336a";
        let diff_id = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut bw = store.blob_writer(digest).unwrap();
        bw.write_all(b"hello vsock world").unwrap();
        let _pin = bw.finish_pinned().unwrap();
        let peer = std::thread::spawn(move || {
            let mut hdr = [0u8; 4];
            guest_sock.read_exact(&mut hdr).unwrap();
            assert_eq!(&hdr, b"HDR!");
            let mut received = Vec::new();
            loop {
                let mut len_buf = [0u8; 4];
                guest_sock.read_exact(&mut len_buf).unwrap();
                let n = u32::from_le_bytes(len_buf) as usize;
                if n == 0 {
                    break;
                }
                let mut buf = vec![0u8; n];
                guest_sock.read_exact(&mut buf).unwrap();
                received.extend_from_slice(&buf);
            }
            let mut done = Vec::new();
            kiri_proto::Msg::CopyDone.encode(&mut done);
            guest_sock.write_all(&done).unwrap();
            guest_sock.write_all(format!("{diff_id}\n").as_bytes()).unwrap();
            let mut keep = [0u8; 1];
            guest_sock.read_exact(&mut keep).unwrap();
            assert_eq!(&keep, b"y");
            guest_sock.write_all(&done).unwrap();
            received
        });

        let mut sink = super::UnpackSink::spawn(
            None,
            f,
            b"HDR!".to_vec(),
            digest.into(),
            store.diff_ids(),
            None,
            std::sync::Arc::default(),
            None,
        )
        .unwrap();
        sink.write_all(b"hello ").unwrap();
        sink.write_all(b"vsock world").unwrap();
        assert!(!sink.aborted);
        Box::new(sink).finish(diff_id);

        assert_eq!(peer.join().unwrap(), b"hello vsock world");
        assert_eq!(store.diff_ids().get(digest).as_deref(), Some(diff_id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Concurrent `prune_layers_with` must defer while any streamed guest unpack
    /// is active, and duplicate in-flight streamed unpacks of the same digest
    /// must be deduplicated and released cleanly on drop (#1480).
    #[test]
    fn stream_unpack_guard_defers_prune_and_deduplicates_inflight_digests() {
        let root = std::env::temp_dir().join(format!("kiri-stream-unpack-guard-{}", super::random_hex(6)));
        let _ = std::fs::remove_dir_all(&root);
        let engine = super::boot_without_vm(&root);
        let digest = format!("sha256:{}", "a".repeat(64));

        // 1. While StreamUnpackGuard is held, prune_layers_with defers without sending RetainLayers.
        let guard = super::StreamUnpackGuard::new(&engine);
        let mut called = false;
        let dropped = engine
            .prune_layers_with(|_| {
                called = true;
                Ok(())
            })
            .unwrap();
        assert_eq!(dropped, 0);
        assert!(!called, "prune_layers_with must not send RetainLayers while a streamed unpack is active");

        // 2. Concurrent InflightStreamDigest for the same digest is rejected until the first drops.
        let d1 = super::InflightStreamDigest::try_new(&engine, &digest);
        assert!(d1.is_some(), "first streamed unpack of digest must acquire inflight slot");
        assert!(
            super::InflightStreamDigest::try_new(&engine, &digest).is_none(),
            "second concurrent streamed unpack of same digest must be skipped"
        );
        drop(d1);
        assert!(
            super::InflightStreamDigest::try_new(&engine, &digest).is_some(),
            "slot must be released when UnpackSink finishes or cancels"
        );

        // 3. Once StreamUnpackGuard drops, prune_layers_with runs normally again.
        drop(guard);
        engine
            .prune_layers_with(|_| {
                called = true;
                Ok(())
            })
            .unwrap();
        assert!(called, "prune_layers_with must run after all streamed unpacks finish");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn asleep_pull_tee_deduplicates_evicted_layers_without_waking_vm() {
        use kiri_image::registry::LayerTee as _;
        use std::io::Write as _;

        let root = std::env::temp_dir().join(format!("kiri-asleep-pull-tee-{}", super::random_hex(6)));
        let _ = std::fs::remove_dir_all(&root);
        let engine = super::boot_without_vm(&root);
        engine.store.use_native_checks();

        let tar = vec![1u8; 2048];
        let diff = kiri_image::store::sha256_digest(&tar);
        let gz = vec![0x1f, 0x8b, 0x08, 0x00];
        let mut lw = engine.store.ingest().unwrap();
        lw.write_all(&gz).unwrap();
        let (layer_digest, layer_size) = lw.finish().unwrap();

        let cfg = serde_json::json!({
            "os": "linux",
            "architecture": "arm64",
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": [&diff]},
        });
        let mut cw = engine.store.ingest().unwrap();
        cw.write_all(&serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (cfg_digest, _) = cw.finish().unwrap();

        let mut layer = kiri_image::Layer::new(
            layer_digest.clone(),
            layer_size,
            "application/vnd.oci.image.layer.v1.tar+gzip".into(),
        );
        layer.diff_id = Some(diff.clone());
        layer.unpacked_bytes = Some(tar.len() as u64);
        let img = kiri_image::archive::from_config("base:evicted".into(), &cfg_digest, &cfg, vec![layer.clone()]);
        engine.store.put_image(img).unwrap();
        assert!(engine.store.evict_unpacked_blob(&layer_digest) >= layer_size);

        // With VM asleep, `pull_tee(false)` never wakes VM, returns None from `open`
        // (keeping newly downloaded blobs on host until first wake), and still hits
        // `has_unpacked` with a live pin for already-evicted shared layers.
        let tee = engine.pull_tee(false).expect("pull_tee active under native checks");
        assert!(!engine.is_awake());
        assert!(tee.open(&layer).is_none());
        let reused = tee.has_unpacked(&layer).expect("evicted shared layer reused");
        assert_eq!(reused.diff_id, diff);
        assert_eq!(reused.unpacked_bytes, 2048);
        assert!(
            engine.retained_layers().unwrap().contains(&layer_digest),
            "pin held in Engine::pinned_layers while UnpackedLayer is live"
        );
        drop(reused);
        drop(tee);
        assert!(!engine.is_awake());

        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn boot_reconciliation_drops_unrecoverable_images_and_emits_untag_and_delete_events() {
        use std::io::Write as _;

        let root = std::env::temp_dir().join(format!("kiri-boot-reconcile-{}", super::random_hex(6)));
        let _ = std::fs::remove_dir_all(&root);
        let engine = super::boot_without_vm(&root);
        let (_recent, rx) = engine.subscribe();

        let tar1 = vec![0x11u8; 512];
        let diff1 = kiri_image::store::sha256_digest(&tar1);
        let tar2 = vec![0x22u8; 768];
        let diff2 = kiri_image::store::sha256_digest(&tar2);

        let put_blob = |bytes: &[u8]| {
            let mut w = engine.store.ingest().unwrap();
            w.write_all(bytes).unwrap();
            w.finish().unwrap()
        };
        let (d_gone, s_gone) = put_blob(b"compressed-gone");
        let (d_asleep, s_asleep) = put_blob(b"compressed-asleep");

        let mk_img = |name: &str, layer_d: &str, layer_s: u64, diff: &str, unpacked: Option<u64>| {
            let cfg = serde_json::json!({
                "os": "linux",
                "architecture": "arm64",
                "config": {},
                "rootfs": {"type": "layers", "diff_ids": [diff]},
            });
            let (cfg_d, _) = put_blob(&serde_json::to_vec(&cfg).unwrap());
            let mut l = kiri_image::Layer::new(
                layer_d.to_owned(),
                layer_s,
                "application/vnd.oci.image.layer.v1.tar+gzip".into(),
            );
            if let Some(ub) = unpacked {
                l.diff_id = Some(diff.to_owned());
                l.unpacked_bytes = Some(ub);
            }
            let mut img = kiri_image::archive::from_config(name.into(), &cfg_d, &cfg, vec![l]);
            img.digest = cfg_d;
            img
        };

        // Two tags sharing the same evicted layer/config, plus one asleep-pulled image still on disk.
        let evicted_a = mk_img("gone:1", &d_gone, s_gone, &diff1, Some(tar1.len() as u64));
        let mut evicted_b = evicted_a.clone();
        evicted_b.name = "gone:2".into();
        let asleep = mk_img("asleep:1", &d_asleep, s_asleep, &diff2, None);

        engine.store.put_image(evicted_a.clone()).unwrap();
        engine.store.put_image(evicted_b.clone()).unwrap();
        engine.store.put_image(asleep.clone()).unwrap();
        assert!(engine.store.evict_unpacked_blob(&d_gone) >= s_gone);

        // Initial boot with healthy inventory keeps all three images.
        let store_id_1 = "0123456789abcdef0123456789abcdef";
        let inv_ok = vec![(
            d_gone.trim_start_matches("sha256:").to_owned(),
            diff1.clone(),
            tar1.len() as u64,
        )];
        let rep1 = engine.reconcile_boot_inventory(store_id_1, &inv_ok).unwrap();
        assert!(rep1.removed.is_empty());
        assert_eq!(engine.store.images().unwrap().len(), 3);

        // Wiped/replaced guest store ID with empty inventory drops both unrecoverable
        // evicted tags (`untag` before single `delete`) while retaining `asleep:1`.
        let store_id_2 = "fedcba9876543210fedcba9876543210";
        let rep2 = engine.reconcile_boot_inventory(store_id_2, &[]).unwrap();
        assert!(rep2.store_id_changed);
        assert_eq!(rep2.removed.len(), 2);
        let remaining: Vec<String> = engine.store.images().unwrap().into_iter().map(|i| i.name).collect();
        assert_eq!(remaining, vec!["asleep:1".to_owned()]);

        let events: Vec<_> = rx.try_iter().collect();
        let actions: Vec<&str> = events
            .iter()
            .filter_map(|e| e["Action"].as_str())
            .collect();
        assert_eq!(actions, vec!["untag", "untag", "delete"]);
        assert_eq!(events[2]["Actor"]["ID"].as_str(), Some(evicted_a.config_digest.as_str()));

        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn retained_layers_keeps_pinned_evicted_layer_after_image_removal() {
        use std::io::Write as _;

        let root = std::env::temp_dir().join(format!("kiri-pin-evicted-{}", super::random_hex(6)));
        let _ = std::fs::remove_dir_all(&root);
        let engine = super::boot_without_vm(&root);
        engine.store.use_native_checks();

        let tar = vec![0x33u8; 1024];
        let diff = kiri_image::store::sha256_digest(&tar);
        let mut lw = engine.store.ingest().unwrap();
        lw.write_all(&tar).unwrap();
        let (layer_digest, layer_size) = lw.finish().unwrap();

        let cfg = serde_json::json!({
            "os": "linux",
            "architecture": "arm64",
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": [&diff]},
        });
        let mut cw = engine.store.ingest().unwrap();
        cw.write_all(&serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (cfg_digest, _) = cw.finish().unwrap();

        let mut layer = kiri_image::Layer::new(
            layer_digest.clone(),
            layer_size,
            "application/vnd.oci.image.layer.v1.tar".into(),
        );
        layer.diff_id = Some(diff);
        layer.unpacked_bytes = Some(layer_size);
        let mut img = kiri_image::archive::from_config("evicted-pin:1".into(), &cfg_digest, &cfg, vec![layer]);
        img.digest = cfg_digest;
        engine.store.put_image(img).unwrap();
        assert!(engine.store.evict_unpacked_blob(&layer_digest) >= layer_size);
        assert!(!engine.store.blob_path(&layer_digest).unwrap().exists());

        // Pin atomically via `image_pinned_with_layers`, then remove the image via
        // `store.remove_image`: `retained_layers()` must still keep the evicted
        // layer until the LayerPin drops.
        let (_img, _blob_pins, layer_pin) = engine
            .image_pinned_with_layers("evicted-pin:1")
            .unwrap()
            .expect("evicted image resolves");
        engine.store.remove_image("evicted-pin:1").unwrap();
        assert!(
            engine.retained_layers().unwrap().contains(&layer_digest),
            "pinned guest-only evicted layer must stay retained after concurrent rmi"
        );
        drop(layer_pin);
        assert!(
            !engine.retained_layers().unwrap().contains(&layer_digest),
            "unpinned evicted layer is eligible for prune once pin drops"
        );

        // With VM asleep, `sync_build_layers` returns `Ok(false)` (did not run).
        assert_eq!(engine.sync_build_layers(&[format!("+{layer_digest}")]).unwrap(), false);

        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn staging_layers_are_not_marked_or_evicted_and_boot_inventory_seeds_durability() {
        use std::io::Write as _;

        let root = std::env::temp_dir().join(format!("kiri-staging-durable-{}", super::random_hex(6)));
        let _ = std::fs::remove_dir_all(&root);
        let engine = super::boot_without_vm(&root);
        engine.store.use_native_checks();

        let make_img = |name: &str, byte: u8| {
            let tar = vec![byte; 1024];
            let diff = kiri_image::store::sha256_digest(&tar);
            let mut lw = engine.store.ingest().unwrap();
            lw.write_all(&tar).unwrap();
            let (layer_digest, layer_size) = lw.finish().unwrap();

            let cfg = serde_json::json!({
                "os": "linux",
                "architecture": "arm64",
                "config": {},
                "rootfs": {"type": "layers", "diff_ids": [&diff]},
            });
            let mut cw = engine.store.ingest().unwrap();
            cw.write_all(&serde_json::to_vec(&cfg).unwrap()).unwrap();
            let (cfg_digest, _) = cw.finish().unwrap();

            let mut layer = kiri_image::Layer::new(
                layer_digest.clone(),
                layer_size,
                "application/vnd.oci.image.layer.v1.tar".into(),
            );
            layer.source = Some("registry.example/test".into());
            let img = kiri_image::archive::from_config(name.into(), &cfg_digest, &cfg, vec![layer]);
            engine.store.put_image(img).unwrap();
            (layer_digest, layer_size, diff, tar.len() as u64)
        };

        let (stage_digest, stage_size, stage_diff, stage_tar_len) = make_img("staging-only:1", 0x41);
        assert!(!engine.is_layer_durable(&stage_digest, &stage_diff));

        // 1. Build-step mode (`require_durable = false`) with `has_layer == true`
        // (simulating an uncommitted `NO_SYNC` `.staging` layer): reuses the
        // guest copy without `send_layer`, NEVER marks `diff_id`, and NEVER
        // evicts the host blob.
        let mut sent = 0usize;
        let updates = engine
            .ensure_layers_with(
                |d, w| Ok(d == stage_digest && w == stage_diff),
                |_, _, _| {
                    sent += 1;
                    Ok((stage_diff.clone(), stage_tar_len))
                },
                std::iter::once((stage_digest.as_str(), stage_diff.as_str(), Some(stage_size))),
                false,
            )
            .unwrap();
        assert_eq!(sent, 0);
        assert!(updates.is_empty());
        assert_eq!(engine.store.find("staging-only:1").unwrap().unwrap().layers[0].diff_id, None);
        assert!(engine.store.has_blob(&stage_digest, stage_size));

        // 2. Create/restore mode (`require_durable = true`) with the same
        // uncommitted `.staging` layer MUST NOT skip `send_layer`: it promotes
        // to `.done`, notes durability, marks `images.json`, and evicts.
        let promoted = engine
            .ensure_layers_with(
                |d, w| Ok(d == stage_digest && w == stage_diff),
                |d, w, blob| {
                    assert_eq!(d, stage_digest);
                    assert_eq!(w, stage_diff);
                    assert!(blob.is_file());
                    sent += 1;
                    Ok((w.to_owned(), stage_tar_len))
                },
                std::iter::once((stage_digest.as_str(), stage_diff.as_str(), Some(stage_size))),
                true,
            )
            .unwrap();
        assert_eq!(sent, 1);
        assert_eq!(promoted.len(), 1);
        assert!(engine.has_durable_guest_unpack(&stage_digest, &stage_diff));
        assert_eq!(
            engine.store.find("staging-only:1").unwrap().unwrap().layers[0].diff_id.as_deref(),
            Some(stage_diff.as_str())
        );
        assert!(!engine.store.blob_path(&stage_digest).unwrap().exists());

        // 3. Boot inventory seeding (`seed_durable_unpacked_for_test`) populates
        // retained `.done` entries while ignoring empty diff_ids and unretained
        // orphans, allowing `require_durable = true` to skip `send_layer` and
        // evict cleanly; `prune_layers_with` later drops unretained entries.
        let (boot_digest, boot_size, boot_diff, _) = make_img("boot-done:1", 0x42);
        let orphan_digest = format!("sha256:{}", "e".repeat(64));
        let legacy_digest = format!("sha256:{}", "d".repeat(64));
        let retained = engine.retained_layers().unwrap();
        engine.seed_durable_unpacked_for_test(
            &[
                (boot_digest.trim_start_matches("sha256:").to_owned(), boot_diff.clone(), boot_size),
                (orphan_digest.trim_start_matches("sha256:").to_owned(), boot_diff.clone(), 123),
                (legacy_digest.trim_start_matches("sha256:").to_owned(), String::new(), 123),
            ],
            Some(&retained),
        );
        assert!(engine.has_durable_guest_unpack(&boot_digest, &boot_diff));
        assert!(!engine.has_durable_guest_unpack(&orphan_digest, &boot_diff));
        assert!(!engine.has_durable_guest_unpack(&legacy_digest, ""));

        let boot_updates = engine
            .ensure_layers_with(
                |d, w| Ok(d == boot_digest && w == boot_diff),
                |_, _, _| panic!("boot-seeded .done layer must not call send_layer"),
                std::iter::once((boot_digest.as_str(), boot_diff.as_str(), Some(boot_size))),
                true,
            )
            .unwrap();
        assert_eq!(boot_updates.len(), 1);
        assert_eq!(
            engine.store.find("boot-done:1").unwrap().unwrap().layers[0].diff_id.as_deref(),
            Some(boot_diff.as_str())
        );
        assert!(!engine.store.blob_path(&boot_digest).unwrap().exists());

        engine.store.remove_image("boot-done:1").unwrap();
        engine.prune_layers_with(|_| Ok(())).unwrap();
        assert!(!engine.has_durable_guest_unpack(&boot_digest, &boot_diff));

        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod disk_dirty_tests {
    use super::*;

    fn layer_hex(seed: u8) -> String {
        format!("sha256:{}", format!("{seed:02x}").repeat(32))
    }

    fn img(name: &str, cfg: &str, layers: &[&str]) -> Image {
        Image {
            mirror: None,
            name: name.into(),
            digest: format!("sha256:{}", "f".repeat(64)),
            index_digest: None,
            config_digest: format!("sha256:{}", format!("{cfg:0>64}")),
            layers: layers
                .iter()
                .map(|d| kiri_image::Layer::new((*d).into(), 1, "application/vnd.oci.image.layer.v1.tar".into()))
                .collect(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        }
    }

    #[test]
    fn disk_dirty_tracks_actual_guest_deletions_and_ignores_noops() {
        let root = std::env::temp_dir().join(format!("kiri-disk-dirty-{}", random_hex(6)));
        let _ = std::fs::remove_dir_all(&root);
        let engine = boot_without_vm(&root);
        assert!(!engine.is_disk_dirty());
        assert!(!engine.take_disk_dirty());

        // 1. Layer prune: adding/tagging or pruning with 0 deleted layers does not set disk_dirty;
        //    removing an image drops > 0 layers.
        let l1 = layer_hex(1);
        let l2 = layer_hex(2);
        engine.store.put_image(img("app:1", "a", &[&l1, &l2])).unwrap();
        assert_eq!(engine.prune_layers_with(|_| Ok(())).unwrap(), 0);
        assert!(!engine.is_disk_dirty());
        engine.store.put_image(img("app:2", "a", &[&l1, &l2])).unwrap();
        assert_eq!(engine.prune_layers_with(|_| Ok(())).unwrap(), 0);
        engine.store.remove_image("app:1").unwrap();
        assert_eq!(engine.prune_layers_with(|_| Ok(())).unwrap(), 0, "app:2 still retains both layers");
        engine.store.remove_image("app:2").unwrap();
        assert_eq!(engine.prune_layers_with(|_| Ok(())).unwrap(), 2);

        // 2. Removing a non-existent container does not mark disk_dirty; removing an existing one does.
        assert!(engine.remove("missing", false, false).is_err());
        assert!(!engine.is_disk_dirty());
        let spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "empty:1", "image_id": "sha256:b", "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {}
        }))
        .unwrap();
        let cid = engine.create(Some("c1".into()), spec, &img("empty:1", "b", &[])).unwrap();
        engine.exit_for_test(&cid, 0);
        assert!(!engine.is_disk_dirty(), "exiting a normal container keeps its writable layer on disk");
        engine.remove(&cid, false, false).unwrap();
        assert!(engine.is_disk_dirty());
        assert!(engine.take_disk_dirty());
        assert!(!engine.is_disk_dirty());

        // --rm auto-remove container exit marks disk_dirty.
        let rm_spec: Spec = serde_json::from_value(serde_json::json!({
            "image": "empty:1", "image_id": "sha256:b", "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": true, "network_mode": "none", "labels": {}
        }))
        .unwrap();
        let rm_id = engine.create(Some("rm-c".into()), rm_spec, &img("empty:1", "b", &[])).unwrap();
        engine.exit_for_test(&rm_id, 0);
        assert!(engine.is_disk_dirty());
        assert!(engine.take_disk_dirty());
        assert!(!engine.is_disk_dirty());

        // 3. Volume deletion marks disk_dirty only when the volume existed and guest deletion succeeded.
        engine.volume_ensure("v-fail", serde_json::Value::Null, false).unwrap();
        engine.volume_ensure("v-ok", serde_json::Value::Null, false).unwrap();
        engine
            .remove_volume_fixture
            .set(Box::new(|name| {
                if name == "v-ok" {
                    Ok(())
                } else {
                    Err(io::Error::other("guest stopped"))
                }
            }))
            .ok()
            .unwrap();
        engine.volume_remove("v-fail", false).unwrap();
        assert!(!engine.is_disk_dirty());
        engine.volume_remove("v-ok", false).unwrap();
        assert!(engine.is_disk_dirty());
        assert!(engine.take_disk_dirty());
        assert!(!engine.is_disk_dirty());

        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod random_tests {
    use super::random_hex;

    #[test]
    fn random_hex_needs_no_descriptor_and_is_never_the_clock() {
        // Out of descriptors (what a port-forward flood did), the old code
        // fell back to the nanosecond clock. Checked in a child, whose
        // descriptor limit is 0.
        #[cfg(unix)]
        {
            // SAFETY: fork; the child only calls getrlimit/setrlimit,
            // random_hex and _exit.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                #[cfg(target_os = "linux")]
                // SAFETY: drop inherited test sockets/pipes immediately so this
                // short-lived child never holds another parallel test's port.
                unsafe {
                    libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32);
                }
                let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                // SAFETY: on this (child) process only.
                unsafe {
                    libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim);
                    lim.rlim_cur = 0;
                    libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
                }
                // The clock fallback's second half was 08090a0b0c0d0e0f.
                let (a, b) = (random_hex(16), random_hex(16));
                let ok = std::fs::File::open("/dev/urandom").is_err() && a != b && !a.ends_with("08090a0b0c0d0e0f") && !b.ends_with("08090a0b0c0d0e0f");
                // SAFETY: ends the child without running the parent's destructors.
                unsafe { libc::_exit(if ok { 0 } else { 1 }) };
            }
            let mut st = 0;
            // SAFETY: waits for the child above.
            unsafe { libc::waitpid(pid, &mut st, 0) };
            assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0, "random_hex with no descriptors left");
        }
        let a = random_hex(16);
        assert_eq!(a.len(), 32);
        assert_ne!(a, random_hex(16));
    }

    #[test]
    fn cri_pod_selinux_label_inheritance_and_unconfined_modes() {
        use super::{Spec, resolve_owned_selinux_labels};
        use super::super::selinux::{Context, Host, Policy};
        let host = Host::Loaded(Policy {
            process: Context::parse("system_u:system_r:container_t:s0").unwrap(),
            file: Context::parse("system_u:object_r:container_file_t:s0").unwrap(),
            shared_file: "system_u:object_r:container_file_t:s0".into(),
            enforcing: true,
        });
        let pod_proc = "system_u:system_r:container_t:s0:c10,c20";
        let pod_mnt = "system_u:object_r:container_file_t:s0:c10,c20";

        // 1. Default container in pod inherits exact pod MCS process + mount labels.
        let c1 = Spec::default();
        assert_eq!(
            resolve_owned_selinux_labels(&c1, Some((pod_proc, pod_mnt)), &host).unwrap(),
            (pod_proc.to_owned(), pod_mnt.to_owned())
        );

        // 2. Partial override (type without level) keeps pod MCS level so shared volumes stay accessible.
        let c_type = Spec { security_opt: vec!["label=type:spc_t".into()], ..Default::default() };
        assert_eq!(
            resolve_owned_selinux_labels(&c_type, Some((pod_proc, pod_mnt)), &host).unwrap(),
            (
                "system_u:system_r:spc_t:s0:c10,c20".into(),
                "system_u:object_r:container_file_t:s0:c10,c20".into(),
            )
        );

        // 3. Explicit level override replaces the pod MCS level.
        let c_lvl = Spec { security_opt: vec!["label=level:s0:c99,c100".into()], ..Default::default() };
        assert_eq!(
            resolve_owned_selinux_labels(&c_lvl, Some((pod_proc, pod_mnt)), &host).unwrap(),
            (
                "system_u:system_r:container_t:s0:c99,c100".into(),
                "system_u:object_r:container_file_t:s0:c99,c100".into(),
            )
        );

        // 4. Privileged CRI containers without explicit selinux_options run under `spc_t:s0`
        // (matching containerd/CRI-O) while hostPID / hostIPC without privileged stay unconfined.
        let c_priv = Spec { privileged: true, ..Default::default() };
        assert_eq!(
            resolve_owned_selinux_labels(&c_priv, Some((pod_proc, pod_mnt)), &host).unwrap(),
            ("system_u:system_r:spc_t:s0".into(), pod_mnt.to_owned())
        );
        let c_hpid = Spec { pid_mode: "host".into(), ..Default::default() };
        assert_eq!(
            resolve_owned_selinux_labels(&c_hpid, Some((pod_proc, pod_mnt)), &host).unwrap(),
            (String::new(), String::new())
        );

        // 5. Privileged WITH explicit selinux_options honors the explicit label.
        let c_priv_lbl = Spec {
            privileged: true,
            security_opt: vec!["label=type:container_t".into()],
            ..Default::default()
        };
        assert_eq!(
            resolve_owned_selinux_labels(&c_priv_lbl, Some((pod_proc, pod_mnt)), &host).unwrap(),
            (
                "system_u:system_r:container_t:s0:c10,c20".into(),
                "system_u:object_r:container_file_t:s0:c10,c20".into(),
            )
        );
    }

    #[test]
    fn hvf_forces_userspace_nat_and_disables_shared_nat() {
        use super::effective_nat_modes;
        // Under HVF, shared_nat must be false and userspace_nat true even when
        // KIRI_USERSPACE_NAT is not explicitly set, avoiding 600ms vmnet stalls.
        assert_eq!(effective_nat_modes(true, false, true), (false, true));
        assert_eq!(effective_nat_modes(false, false, true), (false, true));
        assert_eq!(effective_nat_modes(true, true, true), (false, true));
        // Under Virtualization.framework (hvf_active = false), existing behavior stays intact.
        assert_eq!(effective_nat_modes(true, false, false), (true, false));
        assert_eq!(effective_nat_modes(false, false, false), (false, false));
        assert_eq!(effective_nat_modes(true, true, false), (false, true));

        // While a VM boot holds `engine.waking` (before `is_awake()` turns true),
        // `sync_vmm_if_asleep()` must skip without mutating `VMM_CONFIG`, and
        // `vmm_backend()` must stay pinned to `running_hvf`.
        #[cfg(target_os = "macos")]
        {
            let root = std::env::temp_dir().join(format!("kiri-vmm-boot-race-{}", super::random_hex(6)));
            let _ = std::fs::remove_dir_all(&root);
            let engine = super::boot_without_vm(&root);
            {
                let _boot_guard = engine.waking.lock().unwrap();
                assert!(!engine.is_awake());
                assert!(
                    !engine.sync_vmm_if_asleep_with(|| panic!("must not sync while waking lock is held")),
                    "sync_vmm_if_asleep must skip while boot holds waking lock"
                );
                engine.running_hvf.store(true, std::sync::atomic::Ordering::Relaxed);
                assert_eq!(engine.vmm_backend(), "hvf");
                engine.running_hvf.store(false, std::sync::atomic::Ordering::Relaxed);
                assert_eq!(engine.vmm_backend(), "vz");
            }
            let mut synced = false;
            assert!(engine.sync_vmm_if_asleep_with(|| synced = true));
            assert!(synced, "sync_vmm_if_asleep must run once waking lock is released while asleep");
            drop(engine);
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn build_exec_die_logs_exit_zero_at_debug_and_nonzero_at_warn() {
        use crate::diag::Level;
        assert_eq!(super::event_level("container", "exec_die", "buildx_buildkit_kiri0", "0"), Level::Debug);
        assert_eq!(super::event_level("container", "exec_die", "buildx_buildkit_kiri0", "1"), Level::Warn);
        assert_eq!(super::event_level("container", "exec_die", "buildx_buildkit_kiri0", "137"), Level::Warn);
        assert_eq!(super::event_level("container", "exec_die", "app", "1"), Level::Debug);
        assert_eq!(super::event_level("container", "die", "app", "0"), Level::Info);
        assert_eq!(super::event_level("container", "die", "app", "137"), Level::Warn);
        assert_eq!(super::event_level("container", "start", "app", ""), Level::Info);
        assert_eq!(super::event_level("image", "pull", "alpine", ""), Level::Info);
    }

    #[test]
    fn network_create_and_remove_emit_lifecycle_events() {
        let root = std::env::temp_dir().join(format!("kiri-net-events-{}", super::random_hex(6)));
        let _ = std::fs::remove_dir_all(&root);
        let engine = super::boot_without_vm(&root);
        let (_, events) = engine.subscribe();

        let created = engine
            .network_create("temp-net", super::super::network::Settings::default())
            .unwrap();
        engine.network_remove(&created.id).unwrap();

        let net_events: Vec<(String, String, String, String, bool)> = events
            .try_iter()
            .filter(|e| e["Type"] == "network")
            .map(|e| {
                (
                    e["Action"].as_str().unwrap_or("").to_owned(),
                    e["Actor"]["ID"].as_str().unwrap_or("").to_owned(),
                    e["Actor"]["Attributes"]["name"].as_str().unwrap_or("").to_owned(),
                    e["Actor"]["Attributes"]["type"].as_str().unwrap_or("").to_owned(),
                    e["Actor"]["Attributes"].get("container").is_some(),
                )
            })
            .collect();
        assert_eq!(
            net_events,
            vec![
                ("create".into(), created.id.clone(), "temp-net".into(), "bridge".into(), false),
                ("destroy".into(), created.id, "temp-net".into(), "bridge".into(), false),
            ]
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
    }
}
