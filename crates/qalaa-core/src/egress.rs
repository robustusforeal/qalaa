//! One process-wide switch for every connection that leaves the panel (SSH, webhooks,
//! mail, S3, DNS probes). Demo mode turns it off once at start; each outgoing call site
//! asks `check` first and returns the error instead of opening a socket.

use std::sync::atomic::{AtomicBool, Ordering};

static DISABLED: AtomicBool = AtomicBool::new(false);

/// What a gated call site reports. Safe to show to a user.
pub const DISABLED_MSG: &str = "outgoing connections are disabled in the demo";

/// Turns outgoing connections off for the rest of the process. There is no way back.
pub fn disable() {
    DISABLED.store(true, Ordering::SeqCst);
}

pub fn is_disabled() -> bool {
    DISABLED.load(Ordering::SeqCst)
}

/// `Err` with a plain message when outgoing connections are off.
pub fn check() -> Result<(), &'static str> {
    if is_disabled() {
        Err(DISABLED_MSG)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disable_is_sticky_and_check_reports_it() {
        // The only test in this crate that flips the switch: it runs last in its own
        // process image of the unit tests, and nothing else here dials out.
        disable();
        assert!(is_disabled());
        assert_eq!(check(), Err(DISABLED_MSG));
    }
}
