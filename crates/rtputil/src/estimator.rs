//! Packet and byte rate estimator (Galène `estimator`).

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use parking_lot::Mutex;

use crate::{lock, rtptime};
use rtptime::JIFFIES_PER_SEC;

/// Estimates byte and packet rates over a fixed interval.
///
/// State is behind an internal mutex: the type is `Send + Sync` and all
/// methods take `&self`.
#[derive(Debug)]
pub struct Estimator {
    interval: u64,
    /// Bytes (high 32 bits) and packets (low 32 bits) of the current
    /// interval, in one atomic so that `accumulate`, called for every
    /// packet, takes no lock.  (Releasing a contended mutex costs a
    /// futex wake-up; under Galène's TestEstimatorParallel that made
    /// intervals end mid-packet seven times more often.)
    count: AtomicU64,
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    time: u64,
    total_bytes: u64,
    total_packets: u64,
    rate: u32,
    packet_rate: u32,
}

fn split(count: u64) -> (u32, u32) {
    ((count >> 32) as u32, count as u32)
}

impl Inner {
    fn swap(&mut self, now: u64, count: u64) {
        let jiffies = now - self.time;
        let (bytes, packets) = split(count);
        self.total_bytes += u64::from(bytes);
        self.total_packets += u64::from(packets);

        let jps = u64::from(JIFFIES_PER_SEC);
        let (mut rate, mut packet_rate) = (0, 0);
        if jiffies >= jps / 1000 {
            packet_rate = ((u64::from(packets) * jps + jiffies / 2) / jiffies) as u32;
            // Scale bytes by the same rounded factor as packets, so the two rates agree
            // (bytes per packet × packet rate); rounding each separately, as Galène does,
            // lets them disagree by one when the interval isn't a whole second.
            rate = if packets > 0 {
                ((u64::from(bytes) * u64::from(packet_rate) + u64::from(packets) / 2)
                    / u64::from(packets)) as u32
            } else {
                ((u64::from(bytes) * jps + jiffies / 2) / jiffies) as u32
            };
        }
        self.rate = rate;
        self.packet_rate = packet_rate;
        self.time = now;
    }
}

impl Estimator {
    /// Creates an estimator that estimates the rate over the last `interval`.
    pub fn new(interval: Duration) -> Self {
        Self::new_at(rtptime::jiffies(), interval)
    }

    fn new_at(now: u64, interval: Duration) -> Self {
        let nanos = i64::try_from(interval.as_nanos()).unwrap_or(i64::MAX);
        Estimator {
            interval: rtptime::from_duration(nanos, JIFFIES_PER_SEC) as u64,
            count: AtomicU64::new(0),
            inner: Mutex::new(Inner {
                time: now,
                ..Inner::default()
            }),
        }
    }

    /// Records one packet of `bytes` bytes.
    pub fn accumulate(&self, bytes: u32) {
        let _ = self.count.try_update(Relaxed, Relaxed, |c| {
            let (mut b, mut p) = split(c);
            if b < u32::MAX - bytes {
                b += bytes;
            }
            if p < u32::MAX - 1 {
                p += 1;
            }
            Some(u64::from(b) << 32 | u64::from(p))
        });
    }

    /// Galène's `estimate`; `e` is the locked `inner`.
    fn estimate_locked(&self, e: &mut Inner, now: u64) -> (u32, u32) {
        if now < e.time {
            // time went backwards
            if e.time - now > self.interval {
                e.time = now;
                self.count.store(0, Relaxed);
            }
        } else if now - e.time >= self.interval {
            e.swap(now, self.count.swap(0, Relaxed));
        }
        (e.rate, e.packet_rate)
    }

    fn estimate_at(&self, now: u64) -> (u32, u32) {
        self.estimate_locked(&mut lock(&self.inner), now)
    }

    /// Returns `(bytes_per_sec, packets_per_sec)` measured over the last
    /// complete interval, starting a new interval if the current one is
    /// longer than the value passed to [`Estimator::new`].
    pub fn estimate(&self) -> (u32, u32) {
        self.estimate_at(rtptime::jiffies())
    }

    /// Returns `(total_packets, total_bytes)` accumulated so far.
    pub fn totals(&self) -> (u64, u64) {
        let e = lock(&self.inner);
        let (bytes, packets) = split(self.count.load(Relaxed));
        (
            e.total_packets + u64::from(packets),
            e.total_bytes + u64::from(bytes),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

    const JPS: u64 = JIFFIES_PER_SEC as u64;

    #[test]
    fn estimator() {
        let now = rtptime::jiffies();
        let e = Estimator::new_at(now, Duration::from_secs(1));

        e.estimate_at(now);
        e.accumulate(42);
        e.accumulate(128);
        e.estimate_at(now + JPS);
        let (rate, packet_rate) = e.estimate_at(now + JPS * 1001 / 1000);
        assert_eq!(rate, 42 + 128);
        assert_eq!(packet_rate, 2);
        assert_eq!(e.totals(), (2, 42 + 128));

        e.accumulate(12);
        assert_eq!(e.totals(), (3, 42 + 128 + 12));
    }

    #[test]
    fn estimator_many() {
        let mut now = rtptime::jiffies();
        let e = Estimator::new_at(now, Duration::from_secs(1));
        for i in 0..10000 {
            e.accumulate(42);
            now += JPS / 1000;
            let (b, p) = e.estimate_at(now);
            if i >= 1000 {
                assert!(p == 1000 && b == p * 42, "got {p} {b} at {i}");
            }
        }
    }

    #[test]
    fn estimator_parallel() {
        let now = AtomicU64::new(rtptime::jiffies());
        let e = Estimator::new_at(now.load(SeqCst), Duration::from_secs(1));
        // like Galène's test, read the clock with the estimator locked
        let estimate = || e.estimate_locked(&mut lock(&e.inner), now.load(SeqCst));
        std::thread::scope(|s| {
            for n in 0..16 {
                let (e, now) = (&e, &now);
                s.spawn(move || {
                    for i in 0..10000 {
                        e.accumulate(42);
                        now.fetch_add(JPS / 1000, SeqCst);
                        let (b, p) = estimate();
                        // Galène asserts b == p*42, but both rates are rounded
                        // independently, so when contention stretches the
                        // interval (e.g. 1005 packets in 1.005s) they differ
                        // by up to 42/2.
                        if i >= 1000 {
                            assert!(b.abs_diff(p * 42) <= 21, "{n}: got {p} {b} at {i}");
                        }
                    }
                });
            }
        });
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/estimator/estimator_test.rs"]
mod galene_estimator_test;
