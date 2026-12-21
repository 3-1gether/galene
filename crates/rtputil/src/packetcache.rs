//! Packet cache (Galène's `packetcache`).
//!
//! A ring of recently received packets used to answer NACKs and to replay
//! the last keyframe, plus the loss bitmap and receiver statistics needed
//! for NACKs and receiver reports.
//!
//! # Examples
//!
//! ```
//! use galene_rtputil::packetcache::{BUF_SIZE, Cache};
//!
//! let cache = Cache::new(64).ok_or("capacity out of range")?;
//! cache.store(100, true, b"keyframe");
//! cache.store(102, false, b"delta"); // 101 was lost
//! cache.store(103, false, b"delta");
//!
//! // A NACK for what is missing before 104: 101, and none of the 16 after it.
//! assert_eq!(cache.bitmap_get(104), Some((101, 0)));
//!
//! // A subscriber's NACK for 100 is answered from the cache.
//! let mut buf = [0; BUF_SIZE];
//! let n = cache.get(100, &mut buf);
//! assert_eq!(&buf[..usize::from(n)], b"keyframe");
//! assert_eq!(cache.keyframe(), Some(100));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::cmp::Ordering::{Equal, Greater, Less};
use std::iter;

use parking_lot::Mutex;

use crate::seqno;
#[cfg(test)]
use crate::testing::lock; // Galène's test calls it bare

/// The maximum size of packets stored in the cache.  Chosen to be a
/// multiple of 8.
pub const BUF_SIZE: usize = 1504;

/// A cached packet; `length == 0` marks an empty slot.
#[derive(Clone)]
struct Entry {
    seqno: u16,
    length: u16,
    buf: [u8; BUF_SIZE],
}

const EMPTY: Entry = Entry {
    seqno: 0,
    length: 0,
    buf: [0; BUF_SIZE],
};

/// Recent loss history.
#[derive(Debug, Default)]
struct Bitmap {
    valid: bool,
    first: u16,
    bitmap: u32,
}

/// The packet cache.
///
/// State is behind an internal mutex: the type is `Send + Sync` and all
/// methods take `&self`, so the reader, the writers and the RTCP handlers
/// can share it through an `Arc`.
pub struct Cache {
    inner: Mutex<Inner>,
}

struct Inner {
    // stats
    last: u16,
    cycle: u16,
    last_valid: bool,
    expected: u32,
    total_expected: u32,
    received: u32,
    total_received: u32,
    // last seen keyframe
    keyframe: u16,
    keyframe_valid: bool,
    bitmap: Bitmap,
    // the actual cache
    tail: u16,
    entries: Vec<Entry>,
}

/// Receiver statistics, as returned by [`Cache::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Stats {
    /// Packets received since the last reset.
    pub received: u32,
    /// Packets received in total.
    pub total_received: u32,
    /// Packets expected since the last reset.
    pub expected: u32,
    /// Packets expected in total.
    pub total_expected: u32,
    /// Extended highest sequence number (cycles << 16 | seqno).
    pub e_seqno: u32,
}

fn valid_capacity(capacity: usize) -> bool {
    (1..=usize::from(u16::MAX)).contains(&capacity)
}

/// Returns true if `seqno` is unreasonably far in the past.
fn seqno_invalid(seqno: u16, reference: u16) -> bool {
    seqno::compare(reference, seqno) != Less && reference.wrapping_sub(seqno) > 0x100
}

impl Bitmap {
    /// Sets a bit in the bitmap, shifting if necessary.
    fn set(&mut self, seqno: u16) {
        if !self.valid || seqno_invalid(seqno, self.first) {
            *self = Bitmap {
                valid: true,
                first: seqno,
                bitmap: 1,
            };
            return;
        }

        if seqno::compare(self.first, seqno) == Greater {
            return;
        }

        if seqno.wrapping_sub(self.first) >= 32 {
            let shift = seqno.wrapping_sub(self.first) - 31;
            self.bitmap = self.bitmap.checked_shr(shift.into()).unwrap_or(0);
            self.first = self.first.wrapping_add(shift);
        }

        if self.bitmap & 1 == 1 {
            let ones = (!self.bitmap).trailing_zeros();
            self.bitmap = self.bitmap.checked_shr(ones).unwrap_or(0);
            self.first = self.first.wrapping_add(ones as u16);
        }

        let bit = seqno.wrapping_sub(self.first);
        self.bitmap |= 1u32.checked_shl(bit.into()).unwrap_or(0);
    }

    /// Shifts up to 17 bits out of the bitmap; see [`Cache::bitmap_get`].
    fn get(&mut self, next: u16) -> Option<(u16, u16)> {
        let mut first = self.first;
        if seqno::compare(first, next) != Less {
            return None;
        }
        let count = next.wrapping_sub(first).min(17);
        let mut bm = !self.bitmap & !(u32::MAX << count);
        self.bitmap >>= count;
        self.first = self.first.wrapping_add(count);

        if bm == 0 {
            return None;
        }

        if bm & 1 == 0 {
            let count = bm.trailing_zeros();
            bm >>= count;
            first = first.wrapping_add(count as u16);
        }

        Some((first, (bm >> 1) as u16))
    }
}

impl Cache {
    /// Creates a cache with the given capacity in packets.  Returns `None`
    /// unless `1 <= capacity <= 65535`.
    #[must_use]
    pub fn new(capacity: usize) -> Option<Cache> {
        valid_capacity(capacity).then(|| Cache {
            inner: Mutex::new(Inner {
                last: 0,
                cycle: 0,
                last_valid: false,
                expected: 0,
                total_expected: 0,
                received: 0,
                total_received: 0,
                keyframe: 0,
                keyframe_valid: false,
                bitmap: Bitmap::default(),
                tail: 0,
                entries: vec![EMPTY; capacity],
            }),
        })
    }

    /// Shifts up to 17 bits out of the loss bitmap, up to (excluding)
    /// `next`.  If any packet was missing, returns the first missing seqno
    /// and a bitmap of further missing packets after it, in the format of
    /// an RTCP NACK pair.
    pub fn bitmap_get(&self, next: u16) -> Option<(u16, u16)> {
        self.inner.lock().bitmap.get(next)
    }

    /// Stores a packet in the cache.  `keyframe` says whether the packet
    /// starts a keyframe.  Packets longer than [`BUF_SIZE`] are truncated.
    /// Returns the first seqno in the loss bitmap and the index at which
    /// the packet was stored (for [`Cache::get_at`]).
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "Galène's signature: the ported tests call it with keyframe"
    )]
    pub fn store(&self, seqno: u16, keyframe: bool, buf: &[u8]) -> (u16, u16) {
        let c = &mut *self.inner.lock();

        if !c.last_valid || seqno_invalid(seqno, c.last) {
            c.last = seqno;
            c.last_valid = true;
            c.expected = c.expected.wrapping_add(1);
            c.received = c.received.wrapping_add(1);
        } else {
            match seqno::compare(c.last, seqno) {
                Less => {
                    c.received = c.received.wrapping_add(1);
                    c.expected = c
                        .expected
                        .wrapping_add(u32::from(seqno.wrapping_sub(c.last)));
                    if seqno < c.last {
                        c.cycle = c.cycle.wrapping_add(1);
                    }
                    c.last = seqno;
                    if c.keyframe_valid && seqno::compare(c.keyframe, seqno) == Greater {
                        c.keyframe_valid = false;
                    }
                }
                Greater if c.received < c.expected => c.received += 1,
                Greater | Equal => {}
            }
        }
        c.bitmap.set(seqno);

        if keyframe {
            c.keyframe = seqno;
            c.keyframe_valid = true;
        }

        let i = c.tail;
        let e = &mut c.entries[usize::from(i)];
        let n = buf.len().min(BUF_SIZE);
        e.seqno = seqno;
        e.buf[..n].copy_from_slice(&buf[..n]);
        e.length = n as u16;
        c.tail = ((usize::from(i) + 1) % c.entries.len()) as u16;

        (c.bitmap.first, i)
    }

    /// Records that `n` additional packets are expected (e.g. after
    /// sending NACKs).
    pub fn expect(&self, n: u32) {
        let mut c = self.inner.lock();
        c.expected = c.expected.wrapping_add(n);
    }

    /// Copies packet `seqno` into `result` and returns the number of bytes
    /// copied, or 0 if the packet is not cached.  If `result` is empty,
    /// returns the packet's length instead.
    pub fn get(&self, seqno: u16, result: &mut [u8]) -> u16 {
        let c = self.inner.lock();
        c.entries
            .iter()
            .find(|e| e.length != 0 && e.seqno == seqno)
            .map_or(0, |e| {
                if result.is_empty() {
                    e.length
                } else {
                    copy_out(e, result)
                }
            })
    }

    /// Returns the highest seqno seen, if any packet was stored.
    pub fn last(&self) -> Option<u16> {
        let c = self.inner.lock();
        c.last_valid.then_some(c.last)
    }

    /// Like [`Cache::get`], but looks only at `index` (as returned by
    /// [`Cache::store`]).
    pub fn get_at(&self, seqno: u16, index: u16, result: &mut [u8]) -> u16 {
        let c = self.inner.lock();
        match c.entries.get(usize::from(index)) {
            Some(e) if e.seqno == seqno => copy_out(e, result),
            _ => 0,
        }
    }

    /// Returns the seqno of the last seen keyframe, unless newer packets
    /// have since overtaken it in a way that makes it stale.
    pub fn keyframe(&self) -> Option<u16> {
        let c = self.inner.lock();
        c.keyframe_valid.then_some(c.keyframe)
    }

    /// Resizes the cache.  This might invalidate indices of recently stored
    /// packets.  Capacities outside `1..=65535` are ignored.
    pub fn resize(&self, capacity: usize) {
        self.inner.lock().resize(capacity);
    }

    /// Like [`Cache::resize`], but only resizes if the capacity changes
    /// significantly and recent indices stay valid.  Returns true if the
    /// cache was resized.
    pub fn resize_cond(&self, capacity: usize) -> bool {
        let mut c = self.inner.lock();
        let current = c.entries.len();

        if !valid_capacity(capacity) || (current >= capacity * 3 / 4 && current < capacity * 2) {
            return false;
        }

        if capacity < current && usize::from(c.tail) > capacity {
            // this would invalidate too many indices
            return false;
        }

        c.resize(capacity);
        true
    }

    /// Returns statistics about received packets.
    #[must_use]
    pub fn stats(&self) -> Stats {
        self.inner.lock().stats()
    }

    /// Returns statistics about received packets, and resets the counters
    /// that aren't totals.
    pub fn take_stats(&self) -> Stats {
        let mut c = self.inner.lock();
        let s = c.stats();
        c.total_expected = s.total_expected;
        c.expected = 0;
        c.total_received = s.total_received;
        c.received = 0;
        s
    }

    /// Returns statistics about received packets, resetting the
    /// non-total counters if `reset` is true.
    #[deprecated(since = "0.4.0", note = "use `stats`, or `take_stats` to reset")]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "Galène's signature: the ported tests call it"
    )]
    pub fn get_stats(&self, reset: bool) -> Stats {
        if reset {
            self.take_stats()
        } else {
            self.stats()
        }
    }
}

fn copy_out(e: &Entry, result: &mut [u8]) -> u16 {
    let n = usize::from(e.length).min(result.len());
    result[..n].copy_from_slice(&e.buf[..n]);
    n as u16
}

impl Inner {
    fn stats(&self) -> Stats {
        Stats {
            received: self.received,
            total_received: self.total_received.wrapping_add(self.received),
            expected: self.expected,
            total_expected: self.total_expected.wrapping_add(self.expected),
            e_seqno: u32::from(self.cycle) << 16 | u32::from(self.last),
        }
    }

    fn resize(&mut self, capacity: usize) {
        let len = self.entries.len();
        if len == capacity || !valid_capacity(capacity) {
            return;
        }
        let tail = usize::from(self.tail);
        let e = &mut self.entries;
        if capacity > len {
            // open a gap of empty slots at the tail
            e.splice(tail..tail, iter::repeat_n(EMPTY, capacity - len));
        } else if capacity > tail {
            // drop the oldest packets, just after the tail
            e.drain(tail..tail + len - capacity);
        } else {
            // too bad, invalidate all indices
            e.truncate(tail);
            e.drain(..tail - capacity);
            self.tail = 0;
        }
    }
}

/// Computes a NACK pair `(first, bitmap)` for a prefix of `seqnos`.
///
/// `seqnos` is a sorted list. Returns the pair with the part of the list
/// that couldn't be covered, or `None` if `seqnos` is empty.
#[must_use]
pub fn to_bitmap(seqnos: &[u16]) -> Option<(u16, u16, &[u16])> {
    let (&first, mut remain) = seqnos.split_first()?;
    let mut bitmap = 0u16;
    while let Some((&s, rest)) = remain.split_first() {
        let delta = s.wrapping_sub(first).wrapping_sub(1);
        if delta >= 16 {
            break;
        }
        bitmap |= 1 << delta;
        remain = rest;
    }
    Some((first, bitmap, remain))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Expands a NACK pair like pion's `NackPair::PacketList`.
    fn packet_list(first: u16, bitmap: u16) -> Vec<u16> {
        let mut l = vec![first];
        for i in 0..16 {
            if bitmap & (1 << i) != 0 {
                l.push(first.wrapping_add(i + 1));
            }
        }
        l
    }

    fn random_buf(seed: &mut u64) -> Vec<u8> {
        let mut next = || {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            *seed
        };
        let len = (next() % (BUF_SIZE as u64 - 1)) as usize + 1;
        (0..len).map(|_| next() as u8).collect()
    }

    fn seqnos(cache: &Cache) -> Vec<u16> {
        lock(&cache.inner).entries.iter().map(|e| e.seqno).collect()
    }

    #[test]
    fn cache() {
        let mut seed = 0x1234_5678_9abc_def0;
        let buf1 = random_buf(&mut seed);
        let buf2 = random_buf(&mut seed);
        let cache = Cache::new(16).unwrap();

        assert_eq!(cache.last(), None);

        let (_, i1) = cache.store(13, false, &buf1);
        let (_, i2) = cache.store(17, false, &buf2);

        assert_eq!(cache.last(), Some(17));

        let mut buf = vec![0; BUF_SIZE];

        let l = cache.get(13, &mut buf);
        assert_eq!(&buf[..usize::from(l)], &buf1[..]);
        assert_eq!(cache.get(13, &mut []), buf1.len() as u16);
        let l = cache.get_at(13, i1, &mut buf);
        assert_eq!(&buf[..usize::from(l)], &buf1[..]);
        let l = cache.get(17, &mut buf);
        assert_eq!(&buf[..usize::from(l)], &buf2[..]);
        let l = cache.get_at(17, i2, &mut buf);
        assert_eq!(&buf[..usize::from(l)], &buf2[..]);

        assert_eq!(cache.get(42, &mut buf), 0, "creation ex nihilo");
        assert_eq!(cache.get_at(17, i1, &mut buf), 0);
        assert_eq!(cache.get_at(42, i2, &mut buf), 0);
    }

    #[test]
    fn cache_overflow() {
        let cache = Cache::new(16).unwrap();
        for i in 0..32u16 {
            cache.store(i, false, &[i as u8]);
        }
        for i in 0..32u16 {
            let mut buf = vec![0; BUF_SIZE];
            let l = cache.get(i, &mut buf);
            if i < 16 {
                assert_eq!(l, 0, "creation ex nihilo: {i}");
            } else {
                assert!(
                    l == 1 && buf[0] == i as u8,
                    "expected [{i}], got {:?}",
                    &buf[..l.into()]
                );
            }
        }
    }

    #[test]
    fn cache_grow() {
        let cache = Cache::new(16).unwrap();
        for i in 0..24u16 {
            cache.store(i, false, &[i as u8]);
        }
        cache.resize(32);
        let expected: Vec<u16> = (0..32)
            .map(|i| match i {
                0..8 => i + 16,
                24.. => i - 16,
                _ => 0,
            })
            .collect();
        assert_eq!(seqnos(&cache), expected);
    }

    #[test]
    fn cache_shrink() {
        let cache = Cache::new(16).unwrap();
        for i in 0..24u16 {
            cache.store(i, false, &[i as u8]);
        }
        cache.resize(12);
        let expected: Vec<u16> = (0..12)
            .map(|i| if i >= 8 { i + 4 } else { i + 16 })
            .collect();
        assert_eq!(seqnos(&cache), expected);
    }

    #[test]
    fn cache_grow_cond() {
        let cache = Cache::new(16).unwrap();
        let len = || lock(&cache.inner).entries.len();
        assert_eq!(len(), 16);
        assert!(!cache.resize_cond(17) && len() == 16, "grew cache by 1");
        assert!(!cache.resize_cond(15) && len() == 16, "shrunk cache by 1");
        assert!(cache.resize_cond(32) && len() == 32, "didn't grow cache");
        assert!(cache.resize_cond(16) && len() == 16, "didn't shrink cache");
    }

    const VALUE: u64 = 0xcdd5_8f1e_0353_79c0;

    fn store_value(cache: &Cache) -> u16 {
        let mut first = 0;
        for i in 0..64u16 {
            if VALUE & (1 << i) != 0 {
                (first, _) = cache.store(42 + i, false, &[0]);
            }
        }
        first
    }

    #[test]
    fn bitmap() {
        let cache = Cache::new(16).unwrap();
        let first = store_value(&cache);
        let value = VALUE >> (first - 42);
        assert_eq!(lock(&cache.inner).bitmap.bitmap, value as u32);
    }

    #[test]
    fn bitmap_wrap() {
        let cache = Cache::new(16).unwrap();
        cache.store(0x7000, false, &[0]);
        cache.store(0xA000, false, &[0]);
        let first = store_value(&cache);
        let value = VALUE >> (first - 42);
        assert_eq!(lock(&cache.inner).bitmap.bitmap, value as u32);
    }

    #[test]
    fn bitmap_get() {
        let cache = Cache::new(16).unwrap();
        store_value(&cache);

        let mut value = VALUE;
        let mut pos = 42u16;
        while lock(&cache.inner).bitmap.bitmap != 0 {
            let (first, mut bitmap) = cache.bitmap_get(42 + 65).expect("didn't find any 0 bits");
            assert!(
                first >= pos && first < pos + 64,
                "first is {first}, pos is {pos}"
            );
            value >>= first - pos;
            pos = first;
            assert_eq!(value & 1, 0, "value is odd");
            value >>= 1;
            pos += 1;
            while bitmap != 0 {
                assert_ne!(bitmap & 1, (value & 1) as u16, "bitmap mismatch");
                bitmap >>= 1;
                value >>= 1;
                pos += 1;
            }
        }
        assert_eq!(value, 0);
    }

    #[test]
    fn bitmap_packet() {
        let cache = Cache::new(16).unwrap();
        store_value(&cache);
        let (first, bitmap) = cache.bitmap_get(42 + 65).expect("didn't find any 0 bits");
        for s in packet_list(first, bitmap) {
            if !(42..42 + 64).contains(&s) {
                let bit = 1u64.checked_shl(s.wrapping_sub(42).into()).unwrap_or(0);
                assert_eq!(
                    VALUE & bit,
                    0,
                    "bit {} unexpectedly set",
                    s.wrapping_sub(42)
                );
            }
        }
    }

    #[test]
    fn to_bitmap_prefix() {
        let l = [18, 19, 32, 38];
        let (f, b, r) = to_bitmap(&l).unwrap();
        assert_eq!((f, b), (18, 1 | 1 << (32 - 18 - 1)));
        assert_eq!(r, &[38]);

        assert_eq!(to_bitmap(r), Some((38, 0, &[][..])));
        assert_eq!(to_bitmap(&[]), None);
    }

    #[test]
    fn to_bitmap_nack() {
        let l = [18, 19, 32, 38];
        let mut n = vec![];
        let mut m = &l[..];
        while let Some((f, b, rest)) = to_bitmap(m) {
            n.extend(packet_list(f, b));
            m = rest;
        }
        assert_eq!(n, l);
    }

    fn store_skipping(cache: &Cache, skip: &[u16]) {
        for i in 0..32u16 {
            if !skip.contains(&i) {
                cache.store(i, false, &[i as u8]);
            }
        }
    }

    fn stats(received: u32, expected: u32) -> Stats {
        Stats {
            received,
            total_received: received,
            expected,
            total_expected: expected,
            e_seqno: 31,
        }
    }

    #[test]
    fn cache_stats_full() {
        let cache = Cache::new(16).unwrap();
        store_skipping(&cache, &[]);
        assert_eq!(cache.stats(), stats(32, 32));
    }

    #[test]
    fn cache_stats_drop() {
        let cache = Cache::new(16).unwrap();
        store_skipping(&cache, &[8, 10]);
        assert_eq!(cache.stats(), stats(30, 32));
    }

    #[test]
    fn cache_stats_unordered() {
        let cache = Cache::new(16).unwrap();
        store_skipping(&cache, &[8, 10]);
        cache.store(8, false, &[8]);
        cache.store(10, false, &[10]);
        assert_eq!(cache.stats(), stats(32, 32));
    }

    #[test]
    fn cache_stats_nack() {
        let cache = Cache::new(16).unwrap();
        store_skipping(&cache, &[8, 10]);
        cache.expect(2);
        cache.store(8, false, &[8]);
        cache.store(10, false, &[10]);
        assert_eq!(cache.stats(), stats(32, 34));
    }

    // Not in Galène: inputs from the network must not panic.
    #[test]
    fn oversize_and_short_buffers() {
        let cache = Cache::new(1).unwrap();
        let (_, i) = cache.store(1, true, &[7; BUF_SIZE + 10]);
        assert_eq!(cache.get(1, &mut []), BUF_SIZE as u16);
        assert_eq!(cache.get_at(1, i, &mut [0; 4]), 4);
        assert_eq!(cache.keyframe(), Some(1));
        assert!(Cache::new(0).is_none() && Cache::new(65536).is_none());
        cache.resize(0);
        assert!(!cache.resize_cond(0));
        cache.store(2, false, &[1]);
        assert_eq!(cache.get_at(2, 0, &mut [0; 4]), 1);
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/packetcache/packetcache_test.rs"]
#[allow(
    clippy::manual_range_contains,
    reason = "the port keeps Go's comparisons"
)]
#[expect(deprecated, reason = "Galène's test reads the stats with get_stats")]
#[expect(clippy::absolute_paths, reason = "Galène's test, kept as ported")]
mod galene_packetcache_test;
