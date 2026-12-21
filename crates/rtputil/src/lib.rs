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
//!
//! # Examples
//!
//! Forwarding a VP8 stream to a subscriber that gets the base temporal layer
//! only: packets of the higher layer are dropped, and the others renumbered
//! so that the subscriber sees no gap.
//!
//! ```
//! use galene_rtputil::codecs::{self, Header};
//! use galene_rtputil::packetmap::Map;
//!
//! let map = Map::default();
//! let mut forwarded = vec![];
//! for (seqno, tid) in [(100, 0), (101, 1), (102, 0), (103, 1)] {
//!     // A VP8 payload descriptor with a temporal layer index (RFC 7741), then the frame.
//!     let payload = [0x90, 0x20, tid << 6, 0x01];
//!     let flags = codecs::payload_flags("video/VP8", Header { seqno, marker: true }, &payload)?;
//!     if flags.tid > 0 && map.drop_packet(seqno, flags.pid) {
//!         continue;
//!     }
//!     let (target, _pid_delta) = map.map(seqno, flags.pid).ok_or("can't be forwarded")?;
//!     forwarded.push(target);
//! }
//! assert_eq!(forwarded, [100, 101]);
//! // The subscriber's NACK for 101 is for the original 102.
//! assert_eq!(map.reverse(101), Some((102, 0)));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
#![forbid(unsafe_code)]

pub mod codecs;
pub mod estimator;
pub mod jitter;
pub mod packetcache;
pub mod packetmap;
pub mod rtptime;
mod seqno;
#[cfg(test)]
mod testing;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shareable() {
        fn send_sync<T: Send + Sync>() {}
        send_sync::<packetmap::Map>();
        send_sync::<packetcache::Cache>();
        send_sync::<estimator::Estimator>();
        send_sync::<jitter::Estimator>();
    }
}
