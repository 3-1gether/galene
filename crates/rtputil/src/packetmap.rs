//! Remapping of sequence numbers and VP8 picture ids (Galène `packetmap`).
//!
//! When the SFU drops packets (e.g. SVC layers the receiver doesn't get),
//! the remaining packets are renumbered so the receiver sees a contiguous
//! stream; [`Map::reverse`] maps the receiver's NACKs back to the
//! original sequence numbers.
//!
//! # Examples
//!
//! ```
//! use galene_rtputil::packetmap::Map;
//!
//! let map = Map::default();
//! assert_eq!(map.map(10, 0), Some((10, 0)));
//! // 11 isn't forwarded: the next packet takes its number.
//! assert!(map.drop_packet(11, 0));
//! assert_eq!(map.map(12, 0), Some((11, 0)));
//! assert_eq!(map.reverse(11), Some((12, 0)), "a NACK for 11 asks for 12");
//! ```

use std::cmp::Ordering::{Greater, Less};

use parking_lot::Mutex;

use crate::seqno;
#[cfg(test)]
use crate::testing::lock; // Galène's test calls it bare

const MAX_ENTRIES: usize = 128;

/// A sequence-number and picture-id remapping table for one down track.
///
/// State is behind an internal mutex: the type is `Send + Sync` and all
/// methods take `&self`, so the writer and the RTCP (NACK) reader can share
/// it.
#[derive(Debug, Default)]
pub struct Map {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    next: u16,
    next_pid: u16,
    delta: u16,
    pid_delta: u16,
    last_entry: u16,
    entries: Vec<Entry>,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    first: u16,
    count: u16,
    delta: u16,
    pid_delta: u16,
}

impl Map {
    /// Maps a seqno, adding the mapping if required.  Returns the target
    /// seqno and the picture-id delta to apply, or `None` if the packet
    /// cannot be mapped and must not be forwarded.
    pub fn map(&self, seqno: u16, pid: u16) -> Option<(u16, u16)> {
        self.inner.lock().map(seqno, pid)
    }

    /// Maps a target seqno back to the original seqno.  Returns the
    /// original seqno and the picture-id delta to apply in reverse.
    pub fn reverse(&self, seqno: u16) -> Option<(u16, u16)> {
        self.inner.lock().reverse(seqno)
    }

    /// Attempts to record a dropped packet.  Returns true if the packet is
    /// safe to drop; if false, the packet must be mapped and forwarded.
    pub fn drop_packet(&self, seqno: u16, pid: u16) -> bool {
        self.inner.lock().drop_packet(seqno, pid)
    }
}

impl Inner {
    fn map(&mut self, seqno: u16, pid: u16) -> Option<(u16, u16)> {
        if self.delta == 0 && self.entries.is_empty() {
            if seqno::compare(self.next, seqno) != Greater
                || self.next.wrapping_sub(seqno) > 8 * 1024
            {
                self.next = seqno.wrapping_add(1);
                self.next_pid = pid;
            }
            return Some((seqno, 0));
        }

        if seqno::compare(self.next, seqno) != Greater {
            if seqno.wrapping_sub(self.next) > 8 * 1024 {
                self.reset(seqno, pid);
                return Some((seqno, 0));
            }
            self.add_mapping(seqno, self.delta, self.pid_delta);
            self.next = seqno.wrapping_add(1);
            self.next_pid = pid;
            return Some((seqno.wrapping_add(self.delta), self.pid_delta));
        }

        if self.next.wrapping_sub(seqno) > 8 * 1024 {
            self.reset(seqno, pid);
            return Some((seqno, 0));
        }

        self.direct(seqno)
    }

    /// Forgets all mappings and restarts at `seqno`.
    fn reset(&mut self, seqno: u16, pid: u16) {
        *self = Inner {
            next: seqno.wrapping_add(1),
            next_pid: pid,
            ..Inner::default()
        };
    }

    fn add_mapping(&mut self, seqno: u16, delta: u16, pid_delta: u16) {
        let Some(&last) = self.entries.get(usize::from(self.last_entry)) else {
            // this shouldn't happen
            return;
        };

        if delta == last.delta && pid_delta == last.pid_delta {
            self.entries[usize::from(self.last_entry)].count =
                seqno.wrapping_sub(last.first).wrapping_add(1);
            return;
        }

        let mut f = seqno;
        let d = last.delta.wrapping_sub(delta);
        // expand the interval to cover missing values, but make sure the
        // targets don't overlap.
        if d < 8192 {
            let ff = last.first.wrapping_add(last.count).wrapping_add(d);
            if seqno::compare(ff, seqno) == Less {
                f = ff;
            }
        }
        let e = Entry {
            first: f,
            count: seqno.wrapping_sub(f).wrapping_add(1),
            delta,
            pid_delta,
        };

        if self.entries.len() < MAX_ENTRIES {
            self.entries.push(e);
            self.last_entry = (self.entries.len() - 1) as u16;
            return;
        }

        let j = (usize::from(self.last_entry) + 1) % MAX_ENTRIES;
        self.entries[j] = e;
        self.last_entry = j as u16;
    }

    /// Scans entries from the most recent backwards; `target` selects the
    /// first seqno of an entry (original or remapped side).
    fn lookup(&self, seqno: u16, target: impl Fn(&Entry) -> u16) -> Option<Entry> {
        let n = self.entries.len();
        let last = usize::from(self.last_entry);
        for k in 0..n {
            let e = self.entries[(last + n - k) % n];
            let f = target(&e);
            if seqno::compare(seqno, f) != Less {
                return (seqno::compare(seqno, f.wrapping_add(e.count)) == Less).then_some(e);
            }
        }
        None
    }

    /// Maps a seqno to a target seqno using existing entries only.
    fn direct(&self, seqno: u16) -> Option<(u16, u16)> {
        self.lookup(seqno, |e| e.first)
            .map(|e| (seqno.wrapping_add(e.delta), e.pid_delta))
    }

    fn reverse(&self, seqno: u16) -> Option<(u16, u16)> {
        if self.entries.is_empty() {
            return (self.delta == 0).then_some((seqno, 0));
        }
        self.lookup(seqno, |e| e.first.wrapping_add(e.delta))
            .map(|e| (seqno.wrapping_sub(e.delta), e.pid_delta))
    }

    fn drop_packet(&mut self, seqno: u16, pid: u16) -> bool {
        if seqno != self.next {
            return false;
        }

        if self.entries.is_empty() {
            self.entries.push(Entry {
                first: seqno.wrapping_sub(8192),
                count: 8192,
                delta: 0,
                pid_delta: 0,
            });
        }

        self.pid_delta = self.pid_delta.wrapping_add(pid.wrapping_sub(self.next_pid));
        self.next_pid = pid;

        self.delta = self.delta.wrapping_sub(1);
        self.next = seqno.wrapping_add(1);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[track_caller]
    fn expect(got: Option<(u16, u16)>, s: u16, p: u16) {
        assert_eq!(got, Some((s, p)));
    }

    fn pid_delta(m: &Map) -> u16 {
        lock(&m.inner).pid_delta
    }

    #[test]
    fn no_drops() {
        let m = Map::default();
        expect(m.map(42, 1001), 42, 0);
        expect(m.map(43, 1001), 43, 0);
        expect(m.map(44, 1002), 44, 0);
        expect(m.map(40, 1000), 40, 0);

        let i = lock(&m.inner);
        assert!(i.entries.is_empty() && i.delta == 0 && i.pid_delta == 0);
    }

    #[test]
    fn reorder() {
        let m = Map::default();
        expect(m.map(42, 1001), 42, 0);
        assert!(m.drop_packet(43, 1002));
        expect(m.map(45, 1003), 44, 1);
        expect(m.map(44, 1003), 43, 1);
    }

    #[test]
    fn drop_test() {
        let m = Map::default();
        expect(m.map(42, 1001), 42, 0);
        assert!(m.drop_packet(43, 1001));
        assert_eq!(pid_delta(&m), 0);
        expect(m.map(44, 1001), 43, 0);
        expect(m.map(45, 1002), 44, 0);
        assert!(m.drop_packet(46, 1003));
        assert_eq!(pid_delta(&m), 1);
        expect(m.map(47, 1003), 45, 1);
        assert!(m.drop_packet(48, 1003));
        assert_eq!(pid_delta(&m), 1);
        expect(m.map(49, 1003), 46, 1);
        expect(m.map(60, 1007), 57, 1);
        expect(m.map(13, 1000), 13, 0);
        expect(m.map(44, 1001), 43, 0);
        expect(m.map(45, 1002), 44, 0);
        assert_eq!(m.map(48, 3), None);

        assert_eq!(lock(&m.inner).direct(1000), None);
        expect(lock(&m.inner).direct(13), 13, 0);

        expect(m.reverse(44), 45, 0);
    }

    #[test]
    fn wraparound() {
        let m = Map::default();
        expect(m.map(0, 0), 0, 0);
        expect(m.map(1, 0), 1, 0);
        assert!(m.drop_packet(2, 1));
        assert_eq!(pid_delta(&m), 1);
        assert!(m.drop_packet(3, 1));
        assert_eq!(pid_delta(&m), 1);

        for i in 4..256000u32 {
            expect(
                m.map(i as u16, ((i / 2) & 0x7FFF) as u16),
                (i - 2) as u16,
                1,
            );
        }

        expect(
            m.map(((256000 & 0xFFFF) + 2) as u16, 1),
            (256000 & 0xFFFF) as u16,
            1,
        );
    }

    #[test]
    fn wraparound_drop() {
        let m = Map::default();
        expect(m.map(0, 0), 0, 0);
        expect(m.map(1, 0), 1, 0);
        assert!(m.drop_packet(2, 1));
        assert_eq!(pid_delta(&m), 1);
        assert!(m.drop_packet(3, 1));
        assert_eq!(pid_delta(&m), 1);

        let mut i = 4u32;
        while i < 256000 {
            let pid = ((i / 2) & 0x7FFF) as u16;
            expect(m.map(i as u16, pid), ((i - 1) / 3 * 2) as u16, 1);
            expect(m.map((i + 1) as u16, pid), ((i - 1) / 3 * 2 + 1) as u16, 1);
            assert!(m.drop_packet((i + 2) as u16, pid));
            i += 3;
        }

        expect(
            m.map(((256000 & 0xFFFF) + 4) as u16, 0),
            (((256000 - 1) / 3 * 2 + 4) & 0xFFFF) as u16,
            1,
        );
    }

    #[test]
    fn reset() {
        let m = Map::default();
        expect(m.map(42, 1001), 42, 0);
        assert!(m.drop_packet(43, 1001));
        assert_eq!(pid_delta(&m), 0);
        expect(m.map(44, 1001), 43, 0);
        expect(m.map(40000, 2001), 40000, 0);
        {
            let i = lock(&m.inner);
            assert!(i.delta == 0 && i.entries.is_empty(), "expected reset");
        }
        expect(m.map(40001, 2001), 40001, 0);
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/packetmap/packetmap_test.rs"]
mod galene_packetmap_test;
