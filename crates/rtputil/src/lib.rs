//! Pure RTP-processing helpers ported from Galène's Go packages of the same
//! names: codec inspection and rewriting (`codecs`), sequence-number
//! remapping (`packetmap`), the NACK/keyframe packet cache (`packetcache`),
//! rate and jitter estimation (`estimator`, `jitter`) and time helpers
//! (`rtptime`).
//!
//! Everything works on raw bytes and plain integers and never panics on
//! malformed input.  The stateful types (`packetmap::Map`,
//! `packetcache::Cache`, `estimator::Estimator`, `jitter::Estimator`) take
//! `&self`, are `Send + Sync` and can be shared through an `Arc`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod codecs;
pub mod estimator;
pub mod jitter;
pub mod packetcache;
pub mod packetmap;
pub mod rtptime;

use std::cmp::Ordering;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Compares two sequence numbers modulo 2^16.
fn compare(s1: u16, s2: u16) -> Ordering {
    if s1 == s2 {
        Ordering::Equal
    } else if s2.wrapping_sub(s1) & 0x8000 != 0 {
        Ordering::Greater
    } else {
        Ordering::Less
    }
}

/// Locks a mutex; our critical sections never panic, so poisoning is ignored.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_wraps() {
        assert_eq!(compare(1, 1), Ordering::Equal);
        assert_eq!(compare(1, 2), Ordering::Less);
        assert_eq!(compare(0xFFFF, 0), Ordering::Less);
        assert_eq!(compare(0, 0xFFFF), Ordering::Greater);
    }

    #[test]
    fn shareable() {
        fn send_sync<T: Send + Sync>() {}
        send_sync::<packetmap::Map>();
        send_sync::<packetcache::Cache>();
        send_sync::<estimator::Estimator>();
        send_sync::<jitter::Estimator>();
    }
}
