//! Limits password guessing (not in Go Galène): after a few wrong passwords for an account, its
//! password isn't checked for a while, doubling up to a quarter of an hour, whoever asks; the
//! right one resets it. Accounts are keyed by group ("" for config.json's users) and username,
//! and only those that exist are counted, so the table is no bigger than the user lists.
//!
//! Off until [`enable`]d, as the server does when it starts: Galène's own tests try one wrong
//! password after another, as Go allows.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::{Error, NotAuthorised, Password};

/// Wrong passwords allowed before the first wait.
const FREE: u32 = 5;
const FIRST_WAIT: Duration = Duration::from_secs(30);
const MAX_WAIT: Duration = Duration::from_secs(15 * 60);
/// Failures older than this are forgotten.
const FORGET: Duration = Duration::from_secs(24 * 3600);

struct Account {
    failures: u32,
    last: Instant,
    until: Option<Instant>,
}

static ACCOUNTS: LazyLock<Mutex<HashMap<(String, String), Account>>> = LazyLock::new(Default::default);
static ENABLED: AtomicBool = AtomicBool::new(false);

/// Turns the limit on (or off, for tests).
pub fn enable(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
}

/// How long until the password of `user` in `group` may be checked again; `None`: now.
pub fn wait(group: &str, user: &str) -> Option<Duration> {
    if !ENABLED.load(Ordering::Relaxed) {
        return None;
    }
    let accounts = ACCOUNTS.lock().unwrap();
    let until = accounts.get(&(group.to_owned(), user.to_owned()))?.until?;
    until.checked_duration_since(Instant::now())
}

/// Records whether a password given for `user` in `group` (an existing account) was right.
pub fn record(group: &str, user: &str, right: bool) {
    if !ENABLED.load(Ordering::Relaxed) {
        return;
    }
    let mut accounts = ACCOUNTS.lock().unwrap();
    let key = (group.to_owned(), user.to_owned());
    if right {
        accounts.remove(&key);
        return;
    }
    let now = Instant::now();
    let a = accounts.entry(key).or_insert(Account { failures: 0, last: now, until: None });
    if now.duration_since(a.last) > FORGET {
        a.failures = 0;
    }
    a.failures += 1;
    a.last = now;
    if a.failures >= FREE {
        let doublings = (a.failures - FREE).min(10);
        a.until = Some(now + (FIRST_WAIT * 2u32.pow(doublings)).min(MAX_WAIT));
    }
}

/// Checks `given` against `password`, the password of `user` in `group`, unless that account
/// is waiting (then as a wrong password, so the wait reveals nothing more).
pub fn matches(group: &str, user: &str, password: &Password, given: &str) -> Result<bool, Error> {
    if wait(group, user).is_some() {
        return Err(NotAuthorised::BadPassword.into());
    }
    let right = password.matches(given)?;
    record(group, user, right);
    Ok(right)
}

/// Forgets every failure, and turns the limit off (tests start from a clean state).
#[doc(hidden)]
pub fn reset() {
    enable(false);
    ACCOUNTS.lock().unwrap().clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_after_a_few_failures_and_resets_on_success() {
        reset();
        let pw = Password::plain("right");
        assert!(!matches("throttle-g", "u", &pw, "wrong").unwrap());
        assert!(wait("throttle-g", "u").is_none() && ACCOUNTS.lock().unwrap().is_empty(), "off");
        enable(true);
        for _ in 0..FREE - 1 {
            assert!(!matches("throttle-g", "u", &pw, "wrong").unwrap());
        }
        assert!(wait("throttle-g", "u").is_none(), "{FREE} failures are free");
        assert!(!matches("throttle-g", "u", &pw, "wrong").unwrap());
        let w = wait("throttle-g", "u").unwrap();
        assert!(w > FIRST_WAIT - Duration::from_secs(1) && w <= FIRST_WAIT);
        // While waiting, even the right password is refused, as a wrong one.
        assert!(matches!(matches("throttle-g", "u", &pw, "right"), Err(Error::NotAuthorised(NotAuthorised::BadPassword))));
        // Others aren't affected.
        assert!(matches("throttle-g", "v", &pw, "right").unwrap());
        assert!(matches("other-group", "u", &pw, "right").unwrap());
        // Each further failure doubles the wait, up to the maximum.
        for _ in 0..20 {
            record("throttle-g", "u", false);
        }
        assert!(wait("throttle-g", "u").unwrap() <= MAX_WAIT);
        assert!(wait("throttle-g", "u").unwrap() > MAX_WAIT - Duration::from_secs(1));
        record("throttle-g", "u", true);
        assert!(wait("throttle-g", "u").is_none());
        reset();
    }
}
