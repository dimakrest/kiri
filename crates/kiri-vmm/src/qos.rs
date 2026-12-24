//! The priority of the VM's own threads on macOS.

use std::io;
use std::sync::Once;

/// The first refusal is logged, not one for every thread of every VM.
static REFUSED: Once = Once::new();

/// The body of a thread, which first asks for the performance cores if
/// `fast_cores`.
pub(crate) fn with_fast_cores<T>(fast_cores: bool, body: impl FnOnce() -> T) -> impl FnOnce() -> T {
    move || {
        if fast_cores {
            prefer_fast_cores();
        }
        body()
    }
}

/// Asks macOS to keep the calling thread on the performance cores while other
/// programs are busy; at the default class it is moved to the efficiency cores
/// then. User-initiated, not user-interactive: the VM must not compete with
/// what draws the screen. A thread without the class works all the same, only
/// slower, so a refusal is no error.
fn prefer_fast_cores() {
    // SAFETY: sets the calling thread's own class.
    let rc = unsafe {
        libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INITIATED, 0)
    };
    if rc != 0 {
        let e = io::Error::from_raw_os_error(rc);
        REFUSED.call_once(|| eprintln!("[kiri-vmm] warning: macOS did not raise a VM thread's priority, so the VM may be slower while the Mac is busy: {e}"));
    }
}

/// The class `thread` asked for.
#[cfg(test)]
pub(crate) fn class_of(thread: libc::pthread_t) -> u32 {
    let mut class = libc::qos_class_t::QOS_CLASS_UNSPECIFIED;
    let mut relative = 0;
    // SAFETY: `thread` has not been joined, and both out-pointers are valid.
    let rc = unsafe { libc::pthread_get_qos_class_np(thread, &mut class, &mut relative) };
    assert_eq!((rc, relative), (0, 0));
    class as u32
}

/// The class of the calling thread.
#[cfg(test)]
pub(crate) fn class_here() -> u32 {
    // SAFETY: always the calling thread's own handle.
    class_of(unsafe { libc::pthread_self() })
}

#[cfg(test)]
pub(crate) const FAST: u32 = libc::qos_class_t::QOS_CLASS_USER_INITIATED as u32;
#[cfg(test)]
pub(crate) const ORDINARY: u32 = libc::qos_class_t::QOS_CLASS_DEFAULT as u32;

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    /// A connection's handler is started from a device thread, and must not end up above
    /// the rest of the daemon.
    #[test]
    fn only_the_thread_that_asks_is_raised() {
        let classes = || (class_here(), thread::spawn(class_here).join().unwrap());
        assert_eq!(
            thread::spawn(with_fast_cores(true, classes))
                .join()
                .unwrap(),
            (FAST, ORDINARY)
        );
        assert_eq!(
            thread::spawn(with_fast_cores(false, classes))
                .join()
                .unwrap(),
            (ORDINARY, ORDINARY)
        );
    }

    /// macOS refuses a class to a thread that set its own scheduling. The VM then runs as it
    /// did without one.
    #[test]
    fn a_refusal_is_not_fatal() {
        let refused = thread::spawn(|| {
            // SAFETY: changes the calling thread's own scheduling, with a valid parameter.
            unsafe {
                let mut param: libc::sched_param = std::mem::zeroed();
                let mut policy = 0;
                assert_eq!(
                    libc::pthread_getschedparam(libc::pthread_self(), &mut policy, &mut param),
                    0
                );
                assert_eq!(
                    libc::pthread_setschedparam(libc::pthread_self(), libc::SCHED_RR, &param),
                    0
                );
            }
            prefer_fast_cores();
            class_here()
        })
        .join()
        .unwrap();
        assert_ne!(refused, FAST);
        assert!(REFUSED.is_completed(), "a refusal is logged");
    }
}
