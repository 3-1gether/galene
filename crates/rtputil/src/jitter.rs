//! Interarrival jitter estimator (Galène `jitter`, RFC 3550 section 6.4.1).
//!
//! # Examples
//!
//! ```
//! use galene_rtputil::{jitter, rtptime};
//!
//! // Video's RTP clock runs at 90 kHz.
//! let estimator = jitter::Estimator::new(90_000);
//! // The RTP timestamp of each packet, as it arrives.
//! for timestamp in [0, 3000, 6000] {
//!     estimator.accumulate(timestamp);
//! }
//! // In units of 1/90000 s, as receiver reports carry it; or in nanoseconds:
//! let nanos = rtptime::to_duration(estimator.jitter().into(), estimator.hz());
//! ```

use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering::Relaxed;

use crate::rtptime;

/// Interarrival jitter estimator.
///
/// Like Galène's, it expects a single writer: call [`accumulate`] from one
/// thread at a time (the packet reader).  [`jitter`] may be called
/// concurrently from any thread.  All state is atomic, so the type is
/// `Send + Sync` and needs no external lock.
///
/// [`accumulate`]: Estimator::accumulate
/// [`jitter`]: Estimator::jitter
#[derive(Debug)]
pub struct Estimator {
    hz: u32,
    timestamp: AtomicU32,
    time: AtomicU32,
    jitter: AtomicU32,
}

impl Estimator {
    /// Creates a jitter estimator that uses units of 1/`hz` seconds.
    #[must_use]
    pub fn new(hz: u32) -> Self {
        Estimator {
            hz,
            timestamp: AtomicU32::new(0),
            time: AtomicU32::new(0),
            jitter: AtomicU32::new(0),
        }
    }

    fn accumulate_at(&self, timestamp: u32, now: u32) {
        let (mut old_ts, mut old_time) = (self.timestamp.load(Relaxed), self.time.load(Relaxed));
        if old_time == 0 {
            (old_ts, old_time) = (timestamp, now);
        }

        let mut d = old_time
            .wrapping_sub(now)
            .wrapping_sub(old_ts.wrapping_sub(timestamp));
        if d & 0x8000_0000 != 0 {
            d = d.wrapping_neg();
        }
        let old = self.jitter.load(Relaxed);
        self.jitter
            .store(old.wrapping_mul(15).wrapping_add(d) / 16, Relaxed);

        self.timestamp.store(timestamp, Relaxed);
        self.time.store(now, Relaxed);
    }

    /// Accumulates a new sample: the RTP timestamp of a packet that has
    /// just arrived.
    pub fn accumulate(&self, timestamp: u32) {
        self.accumulate_at(timestamp, rtptime::now(self.hz) as u32);
    }

    /// Returns the estimated jitter, in units of 1/hz seconds.
    pub fn jitter(&self) -> u32 {
        self.jitter.load(Relaxed)
    }

    /// Returns the clock rate passed to [`Estimator::new`].
    pub fn hz(&self) -> u32 {
        self.hz
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(samples: &[(u32, u32)]) -> u32 {
        let e = Estimator::new(48000);
        for &(ts, now) in samples {
            e.accumulate_at(ts, now);
        }
        e.jitter()
    }

    #[test]
    fn jitter() {
        assert_eq!(run(&[(0, 0), (1000, 1000), (2000, 2000), (3000, 3000)]), 0);
        assert_eq!(run(&[(0, 0), (1000, 1000), (2000, 2200), (3000, 3000)]), 23);
        assert_eq!(run(&[(0, 0), (1000, 1000), (2000, 1800), (3000, 3000)]), 23);
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/jitter/jitter_test.rs"]
mod galene_jitter_test;
