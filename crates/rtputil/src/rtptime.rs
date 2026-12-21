//! RTP and NTP time helpers (Galène `rtptime`).
//!
//! Durations are signed nanosecond counts (`i64`), like Go's `time.Duration`,
//! because RTP/NTP deltas are routinely negative.
//!
//! # Examples
//!
//! ```
//! use std::time::{Duration, UNIX_EPOCH};
//!
//! use galene_rtputil::rtptime;
//!
//! // 20 ms of 48 kHz audio is 960 RTP timestamp units.
//! assert_eq!(rtptime::from_duration(20_000_000, 48_000), 960);
//! assert_eq!(rtptime::to_duration(960, 48_000), 20_000_000);
//!
//! // RTCP sender reports carry NTP times: 32.32 fixed point, from 1900.
//! let t = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
//! assert_eq!(rtptime::time_to_ntp(t) >> 32, 1_700_000_000 + 2_208_988_800);
//! assert_eq!(rtptime::ntp_to_time(rtptime::time_to_ntp(t)), t);
//! ```

use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The number of jiffies in a second.  This is the LCM of 48000, 96000 and
/// 65536.
pub const JIFFIES_PER_SEC: u32 = 24_576_000;

const NANOS_PER_SEC: u128 = 1_000_000_000;

/// Nanoseconds from the NTP epoch (1900-01-01) to the Unix epoch.
const NTP_UNIX_OFFSET_NANOS: i128 = 2_208_988_800 * 1_000_000_000;

/// The origin of [`now`]; fixed on first use of this module's clock functions.
fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

/// Converts a duration in nanoseconds into units of 1/`hz` seconds,
/// truncating towards zero.
#[must_use]
pub fn from_duration(d: i64, hz: u32) -> i64 {
    let q = (u128::from(d.unsigned_abs()) * u128::from(hz) / NANOS_PER_SEC) as i64;
    if d < 0 { q.wrapping_neg() } else { q }
}

/// Converts units of 1/`hz` seconds into a duration in nanoseconds,
/// truncating towards zero.  Returns 0 if `hz` is 0.
#[must_use]
pub fn to_duration(tm: i64, hz: u32) -> i64 {
    if hz == 0 {
        return 0;
    }
    let q = (u128::from(tm.unsigned_abs()) * NANOS_PER_SEC / u128::from(hz)) as i64;
    if tm < 0 { q.wrapping_neg() } else { q }
}

/// Signed nanoseconds from the module epoch to `tm`.
fn since_epoch(tm: Instant) -> i64 {
    let e = epoch();
    match tm.checked_duration_since(e) {
        Some(d) => d.as_nanos() as i64,
        None => -(e.duration_since(tm).as_nanos() as i64),
    }
}

/// Returns the current time in units of 1/`hz` seconds from an arbitrary
/// origin (the first use of this module's clock).
#[must_use]
pub fn now(hz: u32) -> u64 {
    // epoch() must run before reading the clock, or the first call wraps
    from_duration(epoch().elapsed().as_nanos() as i64, hz) as u64
}

/// Like [`now`], but in microseconds.
#[must_use]
pub fn microseconds() -> u64 {
    now(1_000_000)
}

/// Returns the current time in jiffies.
#[must_use]
pub fn jiffies() -> u64 {
    now(JIFFIES_PER_SEC)
}

/// Converts an instant into jiffies on the same scale as [`jiffies`].
/// Instants before the origin (the first use of this module's clock) wrap
/// around, as in Galène.
#[must_use]
pub fn time_to_jiffies(tm: Instant) -> u64 {
    from_duration(since_epoch(tm), JIFFIES_PER_SEC) as u64
}

/// Converts a 64-bit NTP timestamp into a wall-clock time.
#[must_use]
pub fn ntp_to_time(ntp: u64) -> SystemTime {
    let sec = ntp >> 32;
    let frac = ntp & 0xFFFF_FFFF;
    let nanos = i128::from(sec) * NANOS_PER_SEC as i128 + i128::from((frac * 1_000_000_000) >> 32)
        - NTP_UNIX_OFFSET_NANOS;
    if nanos >= 0 {
        UNIX_EPOCH + Duration::from_nanos(nanos as u64)
    } else {
        UNIX_EPOCH - Duration::from_nanos(nanos.unsigned_abs() as u64)
    }
}

/// Converts a wall-clock time into a 64-bit NTP timestamp.
#[must_use]
pub fn time_to_ntp(tm: SystemTime) -> u64 {
    let since_unix = match tm.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    };
    let d = since_unix + NTP_UNIX_OFFSET_NANOS;
    let sec = (d / NANOS_PER_SEC as i128) as u32;
    let frac = (d % NANOS_PER_SEC as i128) as u32;
    (u64::from(sec) << 32).wrapping_add((u64::from(frac) << 32) / 1_000_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::sleep;

    const SECOND: i64 = 1_000_000_000;

    #[test]
    fn duration() {
        assert_eq!(from_duration(SECOND, 48000), 48000);
        assert_eq!(from_duration(-SECOND, 48000), -48000);
        assert_eq!(to_duration(48000, 48000), SECOND);
        assert_eq!(to_duration(-48000, 48000), -SECOND);
    }

    #[test]
    fn duration_overflow() {
        let delta = 10 * 60 * SECOND;
        let dj = from_duration(delta, JIFFIES_PER_SEC);
        let mut prev = 0;
        let mut d = 0;
        while d < 1000 * 3600 * SECOND {
            let jiffies = from_duration(d, JIFFIES_PER_SEC);
            if d != 0 {
                assert_eq!(jiffies, prev + dj, "{d}");
            }
            assert_eq!(to_duration(jiffies, JIFFIES_PER_SEC), d, "{jiffies}");
            prev = jiffies;
            d += delta;
        }
    }

    fn differs(a: u64, b: u64, delta: u64) -> bool {
        a.abs_diff(b) >= delta
    }

    #[test]
    fn time() {
        let a = now(48000);
        sleep(Duration::from_millis(40));
        let b = now(48000) - a;
        assert!(!differs(b, 40 * 48, 160), "expected {}, got {b}", 40 * 48);

        let c = microseconds();
        sleep(Duration::from_millis(4));
        let d = microseconds() - c;
        assert!(!differs(d, 4000, 1000), "expected 4000, got {d}");

        let c = jiffies();
        sleep(Duration::from_nanos(
            1_000_000_000 * 10_000_000 / u64::from(JIFFIES_PER_SEC),
        ));
        let d = jiffies() - c;
        assert!(
            !differs(d, 10_000_000, 1_000_000),
            "expected 10000000, got {d}"
        );
    }

    #[test]
    fn ntp() {
        let now = SystemTime::now();
        let ntp = time_to_ntp(now);
        let now2 = ntp_to_time(ntp);
        let ntp2 = time_to_ntp(now2);

        let diff1 = now.duration_since(now2).unwrap_or_else(|e| e.duration());
        assert!(diff1 <= Duration::from_nanos(1), "{now:?} {now2:?}");

        let diff2 = (ntp2.wrapping_sub(ntp) as i64).unsigned_abs();
        assert!(diff2 <= 1 << 8, "{ntp} {ntp2}");
    }

    #[test]
    fn jiffies_of_instant() {
        let _ = jiffies(); // fix the origin before taking the instant
        let a = time_to_jiffies(Instant::now());
        let b = jiffies();
        assert!(b >= a && b - a < u64::from(JIFFIES_PER_SEC));
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/rtptime/rtptime_test.rs"]
#[expect(clippy::absolute_paths, reason = "Galène's test, kept as ported")]
mod galene_rtptime_test;
