// Port of galene/rtptime/rtptime_test.go. Do not modify: see tests/galene/README.md.

use super::*;

// Go's time.Duration constants, in nanoseconds.
const NANOSECOND: i64 = 1;
const SECOND: i64 = 1_000_000_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;

#[test]
fn test_duration() {
    let a = from_duration(SECOND, 48000);
    assert!(a == 48000, "Expected 48000, got {}", a);

    let b = from_duration(-SECOND, 48000);
    assert!(b == -48000, "Expected -48000, got {}", b);

    let c = to_duration(48000, 48000);
    assert!(c == SECOND, "Expected {}, got {}", SECOND, c);

    let d = to_duration(-48000, 48000);
    assert!(d == -SECOND, "Expected {}, got {}", -SECOND, d);
}

#[test]
fn test_duration_overflow() {
    let delta = 10 * MINUTE;
    let dj = from_duration(delta, JIFFIES_PER_SEC);
    let mut prev: i64 = 0;
    let mut d: i64 = 0;
    while d < 1000 * HOUR {
        let jiffies = from_duration(d, JIFFIES_PER_SEC);
        if d != 0 {
            assert!(jiffies == prev + dj, "{}: {}, {}", d, jiffies, prev);
        }
        let d2 = to_duration(jiffies, JIFFIES_PER_SEC);
        assert!(d2 == d, "{} != {} ({})", d2, d, jiffies);
        prev = jiffies;
        d += delta;
    }
}

fn differs(mut a: u64, mut b: u64, delta: u64) -> bool {
    if a < b {
        (a, b) = (b, a);
    }
    a - b >= delta
}

#[test]
fn test_time() {
    let a = now(48000);
    std::thread::sleep(Duration::from_millis(40));
    let b = now(48000) - a;
    assert!(!differs(b, 40 * 48, 160), "Expected {}, got {}", 4 * 48, b);

    let c = microseconds();
    std::thread::sleep(Duration::from_millis(4));
    let d = microseconds() - c;
    assert!(!differs(d, 4000, 1000), "Expected {}, got {}", 4000, d);

    let c = jiffies();
    std::thread::sleep(Duration::from_nanos(
        (SECOND * 10000000 / i64::from(JIFFIES_PER_SEC)) as u64,
    ));
    let d = jiffies() - c;
    assert!(
        !differs(d, 10000000, 1000000),
        "Expected {}, got {}",
        10000000,
        d
    );
}

#[test]
fn test_ntp() {
    let now = SystemTime::now();
    let ntp = time_to_ntp(now);
    let now2 = ntp_to_time(ntp);
    let ntp2 = time_to_ntp(now2);

    // now2.Sub(now).Abs()
    let diff1 = match now2.duration_since(now) {
        Ok(d) => d,
        Err(e) => e.duration(),
    };
    assert!(
        diff1 <= Duration::from_nanos(NANOSECOND as u64),
        "Expected {:?}, got {:?} (diff={:?})",
        now,
        now2,
        diff1
    );

    let mut diff2 = ntp2.wrapping_sub(ntp) as i64;
    if diff2 < 0 {
        diff2 = diff2.wrapping_neg();
    }
    assert!(
        diff2 <= (1 << 8),
        "Expected {}, got {} (diff={})",
        ntp,
        ntp2,
        diff2 as f64 / (1u64 << 32) as f64
    );
}
