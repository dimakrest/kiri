//! `GET /kiri/debug/memory` and the "memory held" log line: what the Mac really
//! holds of the VM's memory, against what Kiri allows it (#646, #1547).

use std::sync::Weak;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::engine::Engine;

/// How often the log's thread looks: often enough to see a stack come and go.
const LOOK: Duration = Duration::from_secs(30);
/// A line when a size moved by this much, in MiB...
const STEP: u64 = 256;
/// ...and one now and then anyway, so a log always says how things stand.
const QUIET: Duration = Duration::from_secs(30 * 60);

/// Whole MiB, for people and for the log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Sizes {
    ceiling: u64,
    allowed: u64,
    held: u64,
    swapped: u64,
    reclaimable: u64,
    balloon: u64,
    stuck: u64,
    missed: u64,
    returned_total: u64,
    return_calls: u64,
    return_errors: u64,
}

fn sizes(engine: &Engine) -> Result<Sizes, &'static str> {
    let vm = engine.awake_link().ok_or("the VM is asleep")?;
    let (ceiling, allowed) = engine.memory();
    let v = match vm.memory_view() {
        None => return Err("only Kiri's own VM backend (hvf) can tell"),
        Some(Err(_)) => return Err("macOS did not say which pages it holds"),
        Some(Ok(v)) => v,
    };
    Ok(Sizes {
        ceiling: ceiling >> 20,
        allowed: allowed >> 20,
        held: v.held >> 20,
        swapped: v.swapped >> 20,
        reclaimable: v.reclaimable >> 20,
        balloon: v.balloon >> 20,
        stuck: v.stuck >> 20,
        missed: v.missed >> 20,
        returned_total: v.returned_total >> 20,
        return_calls: v.return_calls,
        return_errors: v.return_errors,
    })
}

pub fn report(engine: &Engine) -> Value {
    let reason = engine.memory_status().reason.map(|r| r.as_str());
    let guest = json!({
        "used_mib": engine.memory_used() >> 20,
        "available_mib": engine.memory_available_bytes() >> 20,
        "stall": engine.memory_trouble().0,
        "oom_kills": engine.memory_trouble().1,
    });
    match sizes(engine) {
        Err(why) => json!({ "available": false, "why": why, "reason": reason, "guest": guest }),
        Ok(s) => json!({
            "available": true,
            "reason": reason,
            "guest": guest,
            "ceiling_mib": s.ceiling,
            "allowed_mib": s.allowed,
            "held_mib": s.held,
            "swapped_mib": s.swapped,
            "reclaimable_mib": s.reclaimable,
            "balloon_mib": s.balloon,
            "stuck_mib": s.stuck,
            "missed_mib": s.missed,
            "returned_total_mib": s.returned_total,
            "return_calls": s.return_calls,
            "return_errors": s.return_errors,
        }),
    }
}

/// Whether `now` tells more than the last line did.
fn worth_a_line(last: Option<(Sizes, Duration)>, now: &Sizes) -> bool {
    let Some((s, age)) = last else { return true };
    let moved = |a: u64, b: u64| a.abs_diff(b) >= STEP;
    age >= QUIET
        || now.return_errors != s.return_errors
        || moved(now.held, s.held)
        || moved(now.stuck, s.stuck)
        || moved(now.missed, s.missed)
}

/// Writes "memory held" to the engine's log when it changed, and at debug level on every look.
pub fn start(engine: Weak<Engine>) {
    let _ = std::thread::Builder::new().name("kiri-memview".into()).spawn(move || {
        let mut last: Option<(Sizes, Instant)> = None;
        loop {
            std::thread::sleep(LOOK);
            let Some(engine) = engine.upgrade() else { return };
            let Ok(s) = sizes(&engine) else {
                last = None;
                continue;
            };
            let level = if worth_a_line(last.map(|(s, at)| (s, at.elapsed())), &s) {
                last = Some((s, Instant::now()));
                crate::diag::Level::Info
            } else {
                crate::diag::Level::Debug
            };
            crate::diag::event!(
                level,
                "memory held",
                held_mib = s.held,
                allowed_mib = s.allowed,
                stuck_mib = s.stuck,
                missed_mib = s.missed,
                swapped_mib = s.swapped,
                balloon_mib = s.balloon,
                used_mib = engine.memory_used() >> 20,
                returned_total_mib = s.returned_total,
                return_errors = s.return_errors
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_comes_first_then_on_a_move_an_error_or_after_half_an_hour() {
        let s = Sizes { held: 4000, stuck: 1000, ..Default::default() };
        let soon = Duration::from_secs(30);
        assert!(worth_a_line(None, &s));
        assert!(!worth_a_line(Some((s, soon)), &s));
        assert!(!worth_a_line(Some((s, soon)), &Sizes { held: 4000 + STEP - 1, ..s }));
        assert!(worth_a_line(Some((s, soon)), &Sizes { held: 4000 - STEP, ..s }));
        assert!(worth_a_line(Some((s, soon)), &Sizes { stuck: 1000 + STEP, ..s }));
        assert!(worth_a_line(Some((s, soon)), &Sizes { missed: STEP, ..s }));
        assert!(worth_a_line(Some((s, soon)), &Sizes { return_errors: 1, ..s }));
        assert!(worth_a_line(Some((s, QUIET)), &s));
    }
}
