// Port of galene/estimator/estimator_test.go. Do not modify: see tests/galene/README.md.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

const JIFFIES_PER_SEC: u64 = rtptime::JIFFIES_PER_SEC as u64;

#[test]
fn test_estimator() {
    let now = rtptime::jiffies();
    let e = Estimator::new_at(now, Duration::from_secs(1));

    e.estimate_at(now);
    e.accumulate(42);
    e.accumulate(128);
    e.estimate_at(now + JIFFIES_PER_SEC);
    let (rate, packet_rate) = e.estimate_at(now + (JIFFIES_PER_SEC * 1001) / 1000);

    assert!(rate == 42 + 128, "Expected {}, got {}", 42 + 128, rate);
    assert!(packet_rate == 2, "Expected 2, got {}", packet_rate);

    let (total_p, total_b) = e.totals();
    assert!(total_p == 2, "Expected 2, got {}", total_p);
    assert!(
        total_b == 42 + 128,
        "Expected {}, got {}",
        42 + 128,
        total_b
    );

    e.accumulate(12);

    let (total_p, total_b) = e.totals();
    assert!(total_p == 3, "Expected 2, got {}", total_p);
    assert!(
        total_b == 42 + 128 + 12,
        "Expected {}, got {}",
        42 + 128,
        total_b
    );
}

#[test]
fn test_estimator_many() {
    let mut now = rtptime::jiffies();
    let e = Estimator::new_at(now, Duration::from_secs(1));

    for i in 0..10000 {
        e.accumulate(42);
        now += JIFFIES_PER_SEC / 1000;
        let (b, p) = e.estimate_at(now);
        if i >= 1000 {
            assert!(
                p == 1000 && b == p * 42,
                "Got {} {} ({}), expected {} {}",
                p,
                b,
                1000,
                i,
                p * 42,
            );
        }
    }
}

#[test]
fn test_estimator_parallel() {
    let now = AtomicU64::new(rtptime::jiffies());
    let get_now = || now.load(SeqCst);
    let add_now = |v: u64| {
        now.fetch_add(v, SeqCst);
    };
    let e = Estimator::new_at(get_now(), Duration::from_secs(1));
    // e.mu.Lock(); defer e.mu.Unlock(); return e.estimate(getNow())
    let estimate = || e.estimate_locked(&mut lock(&e.inner), get_now());

    let f = |n: i32| {
        for i in 0..10000 {
            e.accumulate(42);
            add_now(JIFFIES_PER_SEC / 1000);
            let (b, p) = estimate();
            if i >= 1000 {
                assert!(
                    b == p * 42,
                    "{}: Got {} {} ({}), expected {} {}",
                    n,
                    p,
                    b,
                    i,
                    1000,
                    p * 42,
                );
            }
        }
    };

    std::thread::scope(|s| {
        for i in 0..16 {
            s.spawn(move || f(i));
        }
    });
}
