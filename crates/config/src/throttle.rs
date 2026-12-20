//! Limits password guessing (not in Go Galène): after a few wrong passwords for an account, its
//! password isn't checked for a while, doubling up to a quarter of an hour; the right one resets
//! it. Accounts are keyed by group ("" for config.json's users) and username.
//!
//! Wrong passwords count against who sent them, when the caller says who that is
//! ([`from_sender`]): someone guessing at an account doesn't make its owner wait, until the
//! guesses of many senders add up. When the caller doesn't say, they count for everyone. An
//! address is only compared, as a keyed hash that dies with the process: never stored or logged.
//!
//! Off until [`enable`]d, as the server does when it starts: Galène's own tests try one wrong
//! password after another, as Go allows.

use std::cell::Cell;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::{Error, NotAuthorised, Password};

/// Wrong passwords allowed before the first wait.
const FREE: u32 = 5;
/// The same, for all the senders of one account together.
const FREE_ALL: u32 = 50;
const FIRST_WAIT: Duration = Duration::from_secs(30);
const MAX_WAIT: Duration = Duration::from_secs(15 * 60);
/// Failures older than this are forgotten.
const FORGET: Duration = Duration::from_secs(24 * 3600);
/// Entries kept: names that don't exist may be counted too, and anyone can make those up. Past
/// it, the entry longest without a failure goes.
const MAX_ENTRIES: usize = 10_000;

/// Whose failures an entry counts.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Who {
    /// Nobody said who sent them: they count for everyone.
    Anyone,
    /// One sender's.
    Sender(u64),
    /// Every known sender's together.
    All,
}

struct Entry {
    failures: u32,
    last: Instant,
    until: Option<Instant>,
}

/// Group, username and whose failures.
type Key = (String, String, Who);

static ENTRIES: LazyLock<Mutex<HashMap<Key, Entry>>> = LazyLock::new(Default::default);
static ENABLED: AtomicBool = AtomicBool::new(false);
static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);

thread_local! {
    static SENDER: Cell<Who> = const { Cell::new(Who::Anyone) };
}

/// Turns the limit on (or off, for tests).
pub fn enable(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
}

/// Runs `f`, a password check on this thread, as asked by the sender at `addr`; `None`: unknown,
/// as without this.
pub fn from_sender<T>(addr: Option<IpAddr>, f: impl FnOnce() -> T) -> T {
    struct Restore(Who);
    impl Drop for Restore {
        fn drop(&mut self) {
            SENDER.set(self.0);
        }
    }
    let who = match addr.map(|a| a.to_canonical()) {
        None => Who::Anyone,
        Some(IpAddr::V4(a)) => Who::Sender(KEY.hash_one(a)),
        // One machine has a whole /64 to send from.
        Some(IpAddr::V6(a)) => Who::Sender(KEY.hash_one(&a.octets()[..8])),
    };
    let _restore = Restore(SENDER.replace(who));
    f()
}

/// How long until the password of `user` in `group` may be checked again; `None`: now.
pub fn wait(group: &str, user: &str) -> Option<Duration> {
    if !ENABLED.load(Ordering::Relaxed) {
        return None;
    }
    let entries = ENTRIES.lock().unwrap();
    let now = Instant::now();
    [Who::Anyone, Who::All, SENDER.get()]
        .into_iter()
        .filter_map(|who| entries.get(&(group.to_owned(), user.to_owned(), who))?.until?.checked_duration_since(now))
        .max()
}

/// Records whether a password given for `user` in `group` was right. Whoever tells clients that
/// they must wait should record wrong ones for names that don't exist too, or the wait tells
/// which names do.
pub fn record(group: &str, user: &str, right: bool) {
    if !ENABLED.load(Ordering::Relaxed) {
        return;
    }
    let who = SENDER.get();
    let mut entries = ENTRIES.lock().unwrap();
    let key = |who| (group.to_owned(), user.to_owned(), who);
    if right {
        for w in [Who::Anyone, Who::All, who] {
            entries.remove(&key(w));
        }
        return;
    }
    let now = Instant::now();
    let all = (who != Who::Anyone).then_some((Who::All, FREE_ALL));
    for (w, free) in [Some((who, FREE)), all].into_iter().flatten() {
        if entries.len() >= MAX_ENTRIES
            && !entries.contains_key(&key(w))
            && let Some(oldest) = entries.iter().min_by_key(|(_, e)| e.last).map(|(k, _)| k.clone())
        {
            entries.remove(&oldest);
        }
        let e = entries.entry(key(w)).or_insert(Entry { failures: 0, last: now, until: None });
        if now.duration_since(e.last) > FORGET {
            e.failures = 0;
        }
        e.failures += 1;
        e.last = now;
        if e.failures >= free {
            let doublings = (e.failures - free).min(10);
            e.until = Some(now + (FIRST_WAIT * 2u32.pow(doublings)).min(MAX_WAIT));
        }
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
    ENTRIES.lock().unwrap().clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tests here share the switch and the table.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    #[test]
    fn waits_after_a_few_failures_and_resets_on_success() {
        let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        let pw = Password::plain("right");
        assert!(!matches("throttle-g", "u", &pw, "wrong").unwrap());
        assert!(wait("throttle-g", "u").is_none() && ENTRIES.lock().unwrap().is_empty(), "off");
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

    #[test]
    fn a_guesser_makes_itself_wait_not_the_owner() {
        let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        enable(true);
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let (guesser, owner) = (ip("203.0.113.5"), ip("203.0.113.6"));
        let pw = Password::plain("right");
        for _ in 0..FREE {
            assert!(!from_sender(guesser, || matches("throttle-s", "u", &pw, "wrong")).unwrap());
        }
        assert!(from_sender(guesser, || wait("throttle-s", "u")).is_some());
        assert!(wait("throttle-s", "u").is_none(), "set back after the call");
        assert!(from_sender(owner, || matches("throttle-s", "u", &pw, "right")).unwrap());
        assert!(from_sender(guesser, || wait("throttle-s", "u")).is_some(), "the owner's success isn't the guesser's");
        // A machine's whole IPv6 /64 is one sender; the next /64 is another.
        for _ in 0..FREE {
            from_sender(ip("2001:db8:0:1::1"), || record("throttle-s", "u6", false));
        }
        assert!(from_sender(ip("2001:db8:0:1:ffff::2"), || wait("throttle-s", "u6")).is_some());
        assert!(from_sender(ip("2001:db8:0:2::1"), || wait("throttle-s", "u6")).is_none());
        // Many senders' guesses add up: then everyone waits, as when nobody says who asks.
        for i in 0..FREE_ALL {
            assert!(from_sender(owner, || wait("throttle-s", "v")).is_none(), "after {i} failures");
            from_sender(Some(IpAddr::from([198, 51, 100, i as u8])), || record("throttle-s", "v", false));
        }
        assert!(from_sender(owner, || wait("throttle-s", "v")).is_some());
        assert!(wait("throttle-s", "v").is_some());
        // Made-up names don't grow the table for ever, and the newest entries stay.
        for i in 0..MAX_ENTRIES + 20 {
            record("throttle-s", &format!("nobody-{i}"), false);
        }
        let entries = ENTRIES.lock().unwrap();
        assert_eq!(entries.len(), MAX_ENTRIES);
        assert!(entries.contains_key(&("throttle-s".into(), format!("nobody-{}", MAX_ENTRIES + 19), Who::Anyone)));
        drop(entries);
        reset();
    }
}
