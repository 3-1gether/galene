//! Waiting for something to happen, rather than for a while.

use std::thread;
use std::time::{Duration, Instant};

use tokio::time;

/// Far longer than anything takes on a busy computer: only a failure waits this long.
const LIMIT: Duration = Duration::from_secs(60);
const STEP: Duration = Duration::from_millis(10);

/// Waits until `check` has a value, and returns it.
///
/// # Panics
///
/// If it never has: `what` says what was waited for.
pub async fn until<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(found) = check() {
            return found;
        }
        assert!(start.elapsed() < LIMIT, "waited in vain for {what}");
        time::sleep(STEP).await;
    }
}

/// [`until`], outside of async code.
///
/// # Panics
///
/// As [`until`].
pub fn until_blocking<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(found) = check() {
            return found;
        }
        assert!(start.elapsed() < LIMIT, "waited in vain for {what}");
        thread::sleep(STEP);
    }
}
