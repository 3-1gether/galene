//! Limits password guessing, which Go Galène doesn't.
//!
//! After a few wrong passwords for an account, its password isn't checked for a while, doubling up
//! to a quarter of an hour; the right one resets it. Accounts are keyed by group ("" for
//! config.json's users) and username. The state is global to the process and shared by all
//! threads.
//!
//! Wrong passwords count against who sent them, when the caller says who that is (the `sender`
//! of each function, `None` when unknown): someone guessing at an account doesn't make its owner
//! wait, until the guesses of many senders add up. When the caller doesn't say, they count for
//! everyone. An address is only compared, as a keyed hash that dies with the process: never stored
//! or logged.
//!
//! The table of failures has a limit, and anyone can make up names to fill it
//! ([`record_wrong`]): when it's full, made-up names go before accounts ([`matches()`]), and an
//! account's count for one sender before its count for everyone, so no flood of them wipes an
//! account's count. That holds while accounts are fewer than the table's entries: where anyone may
//! make accounts, thousands of them can push out another account's count for everyone.
//!
//! Off until [`enable`]d, as the server does when it starts: Galène's own tests try one wrong
//! password after another, as Go allows.
//!
//! # Examples
//!
//! ```
//! use std::net::IpAddr;
//!
//! use galene_config::{Password, throttle};
//!
//! throttle::enable();
//! let stored = Password::plain("secret");
//! let (guesser, owner) = (IpAddr::from([192, 0, 2, 1]), IpAddr::from([198, 51, 100, 7]));
//!
//! // After five wrong passwords, the account waits, for their sender only.
//! for _ in 0..5 {
//!     assert!(!throttle::matches("example", "user", &stored, "guess", Some(guesser))?);
//! }
//! assert!(throttle::wait("example", "user", Some(guesser)).is_some());
//! // While it waits, even the right password fails, as a wrong one would.
//! assert!(throttle::matches("example", "user", &stored, "secret", Some(guesser)).is_err());
//! // Its owner isn't held up.
//! assert!(throttle::matches("example", "user", &stored, "secret", Some(owner))?);
//!
//! // A name that isn't an account's counts too, so that waiting doesn't tell which names exist.
//! throttle::record_wrong("example", "nobody", Some(guesser));
//! throttle::record_right("example", "nobody", Some(guesser));
//! assert!(throttle::wait("example", "nobody", Some(guesser)).is_none());
//! # Ok::<(), galene_config::Error>(())
//! ```

use std::collections::HashMap;
use std::hash::RandomState;
use std::net::IpAddr;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;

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

impl Who {
    /// Who sent a password from `sender`.
    fn of(sender: Option<IpAddr>) -> Who {
        use std::hash::BuildHasher;

        match sender.map(|a| a.to_canonical()) {
            None => Who::Anyone,
            Some(IpAddr::V4(a)) => Who::Sender(KEY.hash_one(a)),
            // One machine has a whole /64 to send from.
            Some(IpAddr::V6(a)) => Who::Sender(KEY.hash_one(&a.octets()[..8])),
        }
    }
}

struct Entry {
    failures: u32,
    last: Instant,
    until: Option<Instant>,
    /// Counted by [`matches()`]: the name is an account's, not one anybody can make up.
    account: bool,
}

/// Group, username and whose failures.
type Key = (String, String, Who);

static ENTRIES: LazyLock<Mutex<HashMap<Key, Entry>>> = LazyLock::new(Default::default);
static ENABLED: AtomicBool = AtomicBool::new(false);
static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);

/// Turns the limit on ([`reset`] turns it off, for tests).
pub fn enable() {
    ENABLED.store(true, Ordering::Relaxed);
}

/// How long until the password of `user` in `group` may be checked again for `sender`; `None`:
/// now, and always while the limit is off.
pub fn wait(group: &str, user: &str, sender: Option<IpAddr>) -> Option<Duration> {
    if !ENABLED.load(Ordering::Relaxed) {
        return None;
    }
    waiting(&ENTRIES.lock(), group, user, Who::of(sender))
}

/// [`wait`], in the locked table.
fn waiting(entries: &HashMap<Key, Entry>, group: &str, user: &str, who: Who) -> Option<Duration> {
    let now = Instant::now();
    [Who::Anyone, Who::All, who]
        .into_iter()
        .filter_map(|who| {
            entries
                .get(&(group.to_owned(), user.to_owned(), who))?
                .until?
                .checked_duration_since(now)
        })
        .max()
}

/// Records a wrong password given for `user` in `group` by `sender`.
///
/// Whoever tells clients that they must wait should record wrong ones for names that don't exist
/// too, or the wait tells which names do. Those go here, never through [`matches()`] (with a
/// stand-in password, say): what it counts is an account's, which outlasts them when the table is
/// full. So after a flood of made-up names, a name that still waits is an account's; to hide even
/// that, answer a wait as a wrong password, as [`matches()`] does.
pub fn record_wrong(group: &str, user: &str, sender: Option<IpAddr>) {
    fail(group, user, Who::of(sender), Name::Any);
}

/// Records a right password given for `user` in `group` by `sender`: it forgets the failures
/// that held `sender`.
pub fn record_right(group: &str, user: &str, sender: Option<IpAddr>) {
    forget(group, user, Who::of(sender));
}

/// [`record_right`].
fn forget(group: &str, user: &str, who: Who) {
    if !ENABLED.load(Ordering::Relaxed) {
        return;
    }
    let mut entries = ENTRIES.lock();
    for w in [Who::Anyone, Who::All, who] {
        entries.remove(&(group.to_owned(), user.to_owned(), w));
    }
}

/// Whose name a wrong password was given for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Name {
    /// Any name, which anybody can make up ([`record_wrong`]).
    Any,
    /// An account's ([`matches()`]).
    Account,
}

/// [`record_wrong`], or for an account's password: then a wrong one is counted before it's checked
/// ([`matches()`]), so not while the account waits (`false`).
fn fail(group: &str, user: &str, who: Who, name: Name) -> bool {
    if !ENABLED.load(Ordering::Relaxed) {
        return true;
    }
    let mut entries = ENTRIES.lock();
    let key = |who| (group.to_owned(), user.to_owned(), who);
    let account = name == Name::Account;
    if account && waiting(&entries, group, user, who).is_some() {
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
                .min_by_key(|((.., whose), e)| {
                    (
                        e.account,
                        e.account && !matches!(whose, Who::Sender(_)),
                        e.last,
                    )
                })
                .map(|(k, _)| k.clone())
        {
            entries.remove(&k);
        }
        let e = entries.entry(key(w)).or_insert(Entry {
            failures: 0,
            last: now,
            until: None,
            account: false,
        });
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

/// Checks `given`, sent by `sender`, against `password`, the password of `user` in `group`.
///
/// While that account waits for `sender` ([`wait`]), the password isn't checked: the check fails as
/// a wrong password does, so the wait reveals nothing more. A check counts as a wrong one from its
/// start until it's found right, so checks started together can't all get in before the wait.
/// Hashing a password (pbkdf2, bcrypt) takes a while and blocks the calling thread.
///
/// # Errors
///
/// [`Error::NotAuthorised`] with [`NotAuthorised::BadPassword`] while the account waits, which is
/// the error a wrong password gets from
/// [`Description::authenticate`](crate::Description::authenticate); and [`Password::matches`]'s
/// errors for a malformed password entry.
pub fn matches(
    group: &str,
    user: &str,
    password: &Password,
    given: &str,
    sender: Option<IpAddr>,
) -> Result<bool, Error> {
    let who = Who::of(sender);
    if !fail(group, user, who, Name::Account) {
        return Err(NotAuthorised::BadPassword.into());
    }
    let right = password.matches(given)?;
    if right {
        forget(group, user, who);
    }
    Ok(right)
}

/// Forgets every failure, and turns the limit off (tests start from a clean state).
#[doc(hidden)]
pub fn reset() {
    ENABLED.store(false, Ordering::Relaxed);
    ENTRIES.lock().clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    /// The tests here share the switch and the table.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    #[test]
    fn waits_after_a_few_failures_and_resets_on_success() {
        let _one = ONE_AT_A_TIME.lock();
        reset();
        let pw = Password::plain("right");
        assert!(!matches("throttle-g", "u", &pw, "wrong", None).unwrap());
        assert!(
            wait("throttle-g", "u", None).is_none() && ENTRIES.lock().is_empty(),
            "off"
        );
        enable();
        for _ in 0..FREE - 1 {
            assert!(!matches("throttle-g", "u", &pw, "wrong", None).unwrap());
        }
        assert!(
            wait("throttle-g", "u", None).is_none(),
            "{FREE} failures are free"
        );
        assert!(!matches("throttle-g", "u", &pw, "wrong", None).unwrap());
        let w = wait("throttle-g", "u", None).unwrap();
        assert!(w > FIRST_WAIT - Duration::from_secs(1) && w <= FIRST_WAIT);
        // While waiting, even the right password is refused, as a wrong one.
        assert!(matches!(
            matches("throttle-g", "u", &pw, "right", None),
            Err(Error::NotAuthorised(NotAuthorised::BadPassword))
        ));
        // Others aren't affected.
        assert!(matches("throttle-g", "v", &pw, "right", None).unwrap());
        assert!(matches("other-group", "u", &pw, "right", None).unwrap());
        // Each further failure doubles the wait, up to the maximum.
        for _ in 0..20 {
            record_wrong("throttle-g", "u", None);
        }
        assert!(wait("throttle-g", "u", None).unwrap() <= MAX_WAIT);
        assert!(wait("throttle-g", "u", None).unwrap() > MAX_WAIT - Duration::from_secs(1));
        record_right("throttle-g", "u", None);
        assert!(wait("throttle-g", "u", None).is_none());
        reset();
    }

    #[test]
    fn a_guesser_makes_itself_wait_not_the_owner() {
        let _one = ONE_AT_A_TIME.lock();
        reset();
        enable();
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let (guesser, owner) = (ip("203.0.113.5"), ip("203.0.113.6"));
        let pw = Password::plain("right");
        for _ in 0..FREE {
            assert!(!matches("throttle-s", "u", &pw, "wrong", guesser).unwrap());
        }
        assert!(wait("throttle-s", "u", guesser).is_some());
        assert!(wait("throttle-s", "u", None).is_none(), "not for everyone");
        assert!(matches("throttle-s", "u", &pw, "right", owner).unwrap());
        assert!(
            wait("throttle-s", "u", guesser).is_some(),
            "the owner's success isn't the guesser's"
        );
        // A machine's whole IPv6 /64 is one sender; the next /64 is another.
        for _ in 0..FREE {
            record_wrong("throttle-s", "u6", ip("2001:db8:0:1::1"));
        }
        assert!(wait("throttle-s", "u6", ip("2001:db8:0:1:ffff::2")).is_some());
        assert!(wait("throttle-s", "u6", ip("2001:db8:0:2::1")).is_none());
        // Many senders' guesses add up: then everyone waits, as when nobody says who asks.
        for i in 0..FREE_ALL {
            assert!(
                wait("throttle-s", "v", owner).is_none(),
                "after {i} failures"
            );
            record_wrong(
                "throttle-s",
                "v",
                Some(IpAddr::from([198, 51, 100, i as u8])),
            );
        }
        assert!(wait("throttle-s", "v", owner).is_some());
        assert!(wait("throttle-s", "v", None).is_some());
        // Made-up names don't grow the table for ever, and the newest entries stay.
        for i in 0..MAX_ENTRIES + 20 {
            record_wrong("throttle-s", &format!("nobody-{i}"), None);
        }
        let entries = ENTRIES.lock();
        assert_eq!(entries.len(), MAX_ENTRIES);
        assert!(entries.contains_key(&(
            "throttle-s".into(),
            format!("nobody-{}", MAX_ENTRIES + 19),
            Who::Anyone
        )));
        drop(entries);
        reset();
    }

    /// A sender of its own for each `i`: a /64 in the documentation range.
    fn sender(i: usize) -> Option<IpAddr> {
        Some(IpAddr::from([
            0x2001,
            0xdb8,
            (i >> 16) as u16,
            i as u16,
            0,
            0,
            0,
            1,
        ]))
    }

    #[test]
    fn made_up_names_dont_push_out_an_account() {
        let _one = ONE_AT_A_TIME.lock();
        reset();
        enable();
        let guesser = Some(IpAddr::from([203, 0, 113, 7]));
        let pw = Password::plain("right");
        for _ in 0..FREE {
            assert!(!matches("throttle-f", "u", &pw, "wrong", guesser).unwrap());
        }
        // The guesser's count and everyone's, as they are now; and the table's size.
        let kept = || {
            let entries = ENTRIES.lock();
            let kept = entries
                .iter()
                .filter(|((g, u, _), e)| g == "throttle-f" && u == "u" && e.failures == FREE);
            (kept.count(), entries.len())
        };
        // Only these two: other tests may count wrong passwords at the same time.
        assert_eq!(kept().0, 2);
        // The table's size three times over in made-up names, from the guesser, then from as many
        // senders.
        for i in 0..3 * MAX_ENTRIES {
            record_wrong("throttle-f", &format!("nobody-{i}"), guesser);
            assert!(ENTRIES.lock().len() <= MAX_ENTRIES);
        }
        assert_eq!(kept(), (2, MAX_ENTRIES));
        for i in 0..3 * MAX_ENTRIES {
            record_wrong("throttle-f", &format!("nobody-{i}"), sender(i));
            assert!(ENTRIES.lock().len() <= MAX_ENTRIES);
        }
        assert_eq!(kept(), (2, MAX_ENTRIES));
        assert!(wait("throttle-f", "u", guesser).is_some());
        reset();
    }

    #[test]
    fn after_a_flood_a_made_up_name_waits_as_an_account_does() {
        let _one = ONE_AT_A_TIME.lock();
        reset();
        enable();
        for i in 0..3 * MAX_ENTRIES {
            record_wrong("throttle-m", &format!("nobody-{i}"), sender(i));
        }
        // Wrong passwords for an account and for a made-up name, from one sender.
        let pw = Password::plain("right");
        let guesser = Some(IpAddr::from([203, 0, 113, 8]));
        let both = |n| {
            for _ in 0..n {
                record_wrong("throttle-m", "x", guesser);
                assert!(!matches("throttle-m", "u", &pw, "wrong", guesser).unwrap());
            }
            (
                wait("throttle-m", "u", guesser).is_some(),
                wait("throttle-m", "x", guesser).is_some(),
            )
        };
        assert_eq!(both(FREE - 1), (false, false));
        assert_eq!(both(1), (true, true));
        reset();
    }

    #[test]
    fn an_accounts_count_from_everyone_goes_last() {
        let _one = ONE_AT_A_TIME.lock();
        reset();
        enable();
        let pw = Password::plain("right");
        for i in 0..FREE_ALL as usize {
            assert!(!matches("throttle-a", "u", &pw, "wrong", sender(i)).unwrap());
        }
        assert!(wait("throttle-a", "u", None).is_some(), "everyone waits");
        // Another account's wrong passwords from ever more senders, the table's size three times
        // over, its owner signing in now and then (else everyone would wait after FREE_ALL). They
        // push out each other's.
        for i in 0..3 * MAX_ENTRIES {
            if i % FREE as usize == 0 {
                assert!(matches("throttle-a", "v", &pw, "right", None).unwrap());
            }
            assert!(
                !matches(
                    "throttle-a",
                    "v",
                    &pw,
                    "wrong",
                    sender(FREE_ALL as usize + i)
                )
                .unwrap()
            );
        }
        let entries = ENTRIES.lock();
        let everyones = entries
            .get(&("throttle-a".into(), "u".into(), Who::All))
            .map(|e| e.failures);
        let len = entries.len();
        drop(entries);
        assert_eq!((everyones, len), (Some(FREE_ALL), MAX_ENTRIES));
        assert!(
            wait("throttle-a", "u", None).is_some(),
            "everyone still waits"
        );
        reset();
    }

    /// `each` wrong passwords for `user` at once from each of `senders` senders: how many were
    /// checked.
    fn checked_at_once(user: &str, pw: &Password, senders: usize, each: usize) -> usize {
        let start = Barrier::new(senders * each);
        thread::scope(|s| {
            let threads: Vec<_> = (0..senders * each)
                .map(|i| {
                    let start = &start;
                    s.spawn(move || {
                        start.wait();
                        matches("throttle-r", user, pw, "wrong", sender(i % senders)).is_ok()
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|t| t.join().unwrap())
                .filter(|&checked| checked)
                .count()
        })
    }

    #[test]
    fn checks_started_together_get_no_more_tries() {
        let _one = ONE_AT_A_TIME.lock();
        reset();
        enable();
        // Slow, as a real hash is, so that the checks overlap.
        let pw = Password::pbkdf2("right", 10_000, 32, 8);
        assert_eq!(
            checked_at_once("u", &pw, 1, 4 * FREE as usize),
            FREE as usize,
            "from one sender"
        );
        let senders = 2 * (FREE_ALL / FREE) as usize;
        assert_eq!(
            checked_at_once("v", &pw, senders, FREE as usize),
            FREE_ALL as usize,
            "from many"
        );
        // The last free try is still checked, and the right password then clears the count.
        for _ in 0..FREE - 1 {
            assert!(!matches("throttle-r", "w", &pw, "wrong", None).unwrap());
        }
        assert!(matches("throttle-r", "w", &pw, "right", None).unwrap());
        assert!(wait("throttle-r", "w", None).is_none());
        reset();
    }
}
