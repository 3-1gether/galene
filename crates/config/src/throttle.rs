//! Limits password guessing (not in Go Galène): after a few wrong passwords for an account, its
//! password isn't checked for a while, doubling up to a quarter of an hour; the right one resets
//! it. Accounts are keyed by group ("" for config.json's users) and username.
//!
//! Wrong passwords count against who sent them, when the caller says who that is
//! ([`from_sender`]): someone guessing at an account doesn't make its owner wait, until the
//! guesses of many senders add up. When the caller doesn't say, they count for everyone. An
//! address is only compared, as a keyed hash that dies with the process: never stored or logged.
//!
//! The table of failures has a limit, and anyone can make up names to fill it ([`record`]): when
//! it's full, made-up names go before accounts ([`matches`]), and an account's count for one
//! sender before its count for everyone, so no flood of them wipes an account's count. That holds
//! while accounts are fewer than the table's entries: where anyone may make accounts, thousands of
//! them can push out another account's count for everyone.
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
/// it, the one longest without a failure goes, but a made-up name's before an account's, and an
/// account's count for one sender before its count for everyone. Fewer in tests, which fill it
/// unoptimised.
const MAX_ENTRIES: usize = if cfg!(test) { 1_000 } else { 10_000 };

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
    /// Counted by [`matches`]: the name is an account's, not one anybody can make up.
    account: bool,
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
    waiting(&ENTRIES.lock().unwrap(), group, user)
}

/// [`wait`], in the locked table.
fn waiting(entries: &HashMap<Key, Entry>, group: &str, user: &str) -> Option<Duration> {
    let now = Instant::now();
    [Who::Anyone, Who::All, SENDER.get()]
        .into_iter()
        .filter_map(|who| entries.get(&(group.to_owned(), user.to_owned(), who))?.until?.checked_duration_since(now))
        .max()
}

/// Records whether a password given for `user` in `group` was right. Whoever tells clients that
/// they must wait should record wrong ones for names that don't exist too, or the wait tells
/// which names do. Those go here, never through [`matches`] (with a stand-in password, say):
/// what it counts is an account's, which outlasts them when the table is full. So after a flood
/// of made-up names, a name that still waits is an account's; to hide even that, answer a wait
/// as a wrong password, as [`matches`] does.
pub fn record(group: &str, user: &str, right: bool) {
    count(group, user, right, false);
}

/// [`record`], for an account's password when `account`: then a wrong one is counted before it's
/// checked ([`matches`]), so not while the account waits (`false`).
fn count(group: &str, user: &str, right: bool, account: bool) -> bool {
    if !ENABLED.load(Ordering::Relaxed) {
        return true;
    }
    let who = SENDER.get();
    let mut entries = ENTRIES.lock().unwrap();
    let key = |who| (group.to_owned(), user.to_owned(), who);
    if right {
        for w in [Who::Anyone, Who::All, who] {
            entries.remove(&key(w));
        }
        return true;
    }
    if account && waiting(&entries, group, user).is_some() {
        return false;
    }
    let now = Instant::now();
    let all = (who != Who::Anyone).then_some((Who::All, FREE_ALL));
    for (w, free) in [Some((who, FREE)), all].into_iter().flatten() {
        if entries.len() >= MAX_ENTRIES
            && !entries.contains_key(&key(w))
            && let Some(k) = entries
                .iter()
                // Made-up names by age alone: a new one's count for its sender mustn't go to make
                // room for its count for everyone, or it would wait later than an account.
                .min_by_key(|((.., whose), e)| (e.account, e.account && !matches!(whose, Who::Sender(_)), e.last))
                .map(|(k, _)| k.clone())
        {
            entries.remove(&k);
        }
        let e = entries.entry(key(w)).or_insert(Entry { failures: 0, last: now, until: None, account: false });
        e.account |= account;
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
    true
}

/// Checks `given` against `password`, the password of `user` in `group`, unless that account
/// is waiting (then as a wrong password, so the wait reveals nothing more). A check counts as a
/// wrong one from its start until it's found right, so checks started together can't all get
/// in before the wait.
pub fn matches(group: &str, user: &str, password: &Password, given: &str) -> Result<bool, Error> {
    if !count(group, user, false, true) {
        return Err(NotAuthorised::BadPassword.into());
    }
    let right = password.matches(given)?;
    if right {
        record(group, user, true);
    }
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

    /// A sender of its own for each `i`: a /64 in the documentation range.
    fn sender(i: usize) -> Option<IpAddr> {
        Some(IpAddr::from([0x2001, 0xdb8, (i >> 16) as u16, i as u16, 0, 0, 0, 1]))
    }

    #[test]
    fn made_up_names_dont_push_out_an_account() {
        let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        enable(true);
        let guesser = Some(IpAddr::from([203, 0, 113, 7]));
        let pw = Password::plain("right");
        for _ in 0..FREE {
            assert!(!from_sender(guesser, || matches("throttle-f", "u", &pw, "wrong")).unwrap());
        }
        // The guesser's count and everyone's, as they are now; and the table's size.
        let kept = || {
            let entries = ENTRIES.lock().unwrap();
            let kept = entries.iter().filter(|((g, u, _), e)| g == "throttle-f" && u == "u" && e.failures == FREE);
            (kept.count(), entries.len())
        };
        // Only these two: other tests may count wrong passwords at the same time.
        assert_eq!(kept().0, 2);
        // The table's size three times over in made-up names, from the guesser, then from as many
        // senders.
        for i in 0..3 * MAX_ENTRIES {
            from_sender(guesser, || record("throttle-f", &format!("nobody-{i}"), false));
            assert!(ENTRIES.lock().unwrap().len() <= MAX_ENTRIES);
        }
        assert_eq!(kept(), (2, MAX_ENTRIES));
        for i in 0..3 * MAX_ENTRIES {
            from_sender(sender(i), || record("throttle-f", &format!("nobody-{i}"), false));
            assert!(ENTRIES.lock().unwrap().len() <= MAX_ENTRIES);
        }
        assert_eq!(kept(), (2, MAX_ENTRIES));
        assert!(from_sender(guesser, || wait("throttle-f", "u")).is_some());
        reset();
    }

    #[test]
    fn after_a_flood_a_made_up_name_waits_as_an_account_does() {
        let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        enable(true);
        for i in 0..3 * MAX_ENTRIES {
            from_sender(sender(i), || record("throttle-m", &format!("nobody-{i}"), false));
        }
        // Wrong passwords for an account and for a made-up name, from one sender.
        let pw = Password::plain("right");
        let guesser = Some(IpAddr::from([203, 0, 113, 8]));
        let both = |n| {
            for _ in 0..n {
                from_sender(guesser, || record("throttle-m", "x", false));
                assert!(!from_sender(guesser, || matches("throttle-m", "u", &pw, "wrong")).unwrap());
            }
            from_sender(guesser, || (wait("throttle-m", "u").is_some(), wait("throttle-m", "x").is_some()))
        };
        assert_eq!(both(FREE - 1), (false, false));
        assert_eq!(both(1), (true, true));
        reset();
    }

    #[test]
    fn an_accounts_count_from_everyone_goes_last() {
        let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        enable(true);
        let pw = Password::plain("right");
        for i in 0..FREE_ALL as usize {
            assert!(!from_sender(sender(i), || matches("throttle-a", "u", &pw, "wrong")).unwrap());
        }
        assert!(wait("throttle-a", "u").is_some(), "everyone waits");
        // Another account's wrong passwords from ever more senders, the table's size three times
        // over, its owner signing in now and then (else everyone would wait after FREE_ALL). They
        // push out each other's.
        for i in 0..3 * MAX_ENTRIES {
            if i % FREE as usize == 0 {
                assert!(matches("throttle-a", "v", &pw, "right").unwrap());
            }
            assert!(!from_sender(sender(FREE_ALL as usize + i), || matches("throttle-a", "v", &pw, "wrong")).unwrap());
        }
        let entries = ENTRIES.lock().unwrap();
        let everyones = entries.get(&("throttle-a".into(), "u".into(), Who::All)).map(|e| e.failures);
        let len = entries.len();
        drop(entries);
        assert_eq!((everyones, len), (Some(FREE_ALL), MAX_ENTRIES));
        assert!(wait("throttle-a", "u").is_some(), "everyone still waits");
        reset();
    }

    /// `each` wrong passwords for `user` at once from each of `senders` senders: how many were
    /// checked.
    fn checked_at_once(user: &str, pw: &Password, senders: usize, each: usize) -> usize {
        let start = std::sync::Barrier::new(senders * each);
        std::thread::scope(|s| {
            let threads: Vec<_> = (0..senders * each)
                .map(|i| {
                    let start = &start;
                    s.spawn(move || {
                        start.wait();
                        from_sender(sender(i % senders), || matches("throttle-r", user, pw, "wrong")).is_ok()
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).filter(|&checked| checked).count()
        })
    }

    #[test]
    fn checks_started_together_get_no_more_tries() {
        let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        enable(true);
        // Slow, as a real hash is, so that the checks overlap.
        let pw = Password::pbkdf2("right", 10_000, 32, 8);
        assert_eq!(checked_at_once("u", &pw, 1, 4 * FREE as usize), FREE as usize, "from one sender");
        let senders = 2 * (FREE_ALL / FREE) as usize;
        assert_eq!(checked_at_once("v", &pw, senders, FREE as usize), FREE_ALL as usize, "from many");
        // The last free try is still checked, and the right password then clears the count.
        for _ in 0..FREE - 1 {
            assert!(!matches("throttle-r", "w", &pw, "wrong").unwrap());
        }
        assert!(matches("throttle-r", "w", &pw, "right").unwrap());
        assert!(wait("throttle-r", "w").is_none());
        reset();
    }
}
