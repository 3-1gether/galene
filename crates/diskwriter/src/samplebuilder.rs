//! Reorders RTP packets and reassembles them into frames (the role of
//! jech/samplebuilder in Galène).

use std::collections::VecDeque;

use bytes::Bytes;

use crate::codecs::Codec;

/// The parts of an RTP packet the builder needs.
#[derive(Clone, Debug)]
pub(crate) struct Pkt {
    pub seq: u16,
    pub ts: u32,
    pub marker: bool,
    pub payload: Bytes,
}

/// A reassembled frame and its RTP timestamp.
pub(crate) type Sample = (Vec<u8>, u32);

/// A packet this far behind the window is a discontinuity, not a late packet.
const RESET_DISTANCE: u16 = 512;

pub(crate) struct SampleBuilder {
    codec: Codec,
    max_late: u16,
    started: bool,
    /// The sequence number of `slots[0]`.
    tail: u16,
    /// Packets from `tail` on, None for the ones not received (yet).
    slots: VecDeque<Option<Pkt>>,
    /// Complete samples that were pushed out of the window.
    ready: VecDeque<Sample>,
}

impl SampleBuilder {
    /// A builder that holds at most `max_late` packets.
    pub(crate) fn new(max_late: u16, codec: Codec) -> Self {
        SampleBuilder {
            codec,
            max_late: max_late.max(1),
            started: false,
            tail: 0,
            slots: VecDeque::new(),
            ready: VecDeque::new(),
        }
    }

    pub(crate) fn push(&mut self, p: Pkt) {
        if !self.started {
            return self.restart(p);
        }
        let d = p.seq.wrapping_sub(self.tail);
        if d >= 0x8000 {
            // behind the window: drop it, unless the stream jumped back
            if self.tail.wrapping_sub(p.seq) >= RESET_DISTANCE {
                self.restart(p);
            }
            return;
        }
        if d >= self.max_late {
            if usize::from(d - self.max_late) >= self.slots.len() {
                return self.restart(p);
            }
            // make room, keeping the complete samples pushed out
            while p.seq.wrapping_sub(self.tail) >= self.max_late {
                match self.pop_complete() {
                    Some(s) => self.ready.push_back(s),
                    None => self.drop_front(),
                }
            }
        }
        let i = usize::from(p.seq.wrapping_sub(self.tail));
        if self.slots.len() <= i {
            self.slots.resize_with(i + 1, || None);
        }
        // a duplicate keeps the first copy
        self.slots[i].get_or_insert(p);
    }

    /// Returns the next sample, waiting for missing packets.
    pub(crate) fn pop(&mut self) -> Option<Sample> {
        self.ready.pop_front().or_else(|| self.pop_complete())
    }

    /// Returns the next sample, skipping incomplete ones.
    pub(crate) fn force_pop(&mut self) -> Option<Sample> {
        self.ready.pop_front().or_else(|| self.force_pop_window())
    }

    fn force_pop_window(&mut self) -> Option<Sample> {
        while !self.slots.is_empty() {
            if let Some(s) = self.pop_complete() {
                return Some(s);
            }
            self.drop_front();
        }
        None
    }

    /// Starts a new window at `p`, keeping the complete samples buffered.
    fn restart(&mut self, p: Pkt) {
        while let Some(s) = self.force_pop_window() {
            self.ready.push_back(s);
        }
        self.started = true;
        self.tail = p.seq;
        self.slots.clear();
        self.slots.push_back(Some(p));
    }

    fn drop_front(&mut self) {
        self.slots.pop_front();
        self.tail = self.tail.wrapping_add(1);
    }

    /// Pops the sample at the front of the window if it is complete.
    /// Packets at the front that cannot start a sample are dropped.
    fn pop_complete(&mut self) -> Option<Sample> {
        loop {
            let head = self.slots.front()?.as_ref()?;
            if !self.codec.is_frame_start(&head.payload) {
                // the start of its frame is gone
                self.drop_front();
                continue;
            }
            let ts = head.ts;
            let n = self.complete_len()?;
            let pkts: Vec<Pkt> = self.slots.drain(..n).flatten().collect();
            self.tail = self.tail.wrapping_add(n as u16);
            if let Some(data) = self.codec.depacketize(pkts.iter().map(|p| &p.payload)) {
                return Some((data, ts));
            }
        }
    }

    /// The number of packets of the sample at the front, if it is complete.
    fn complete_len(&self) -> Option<usize> {
        let ts = self.slots.front()?.as_ref()?.ts;
        for (i, slot) in self.slots.iter().enumerate() {
            let p = slot.as_ref()?;
            if i > 0 && p.ts != ts {
                // a new frame started right after the previous packet
                return Some(i);
            }
            if self.codec.is_frame_end(p.marker) {
                return Some(i + 1);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::iter;

    /// Three-packet VP8 frames starting at `seq`: the first packet starts
    /// the frame, the last has the marker.
    fn frame(seq: u16, ts: u32) -> [Pkt; 3] {
        [0, 1, 2].map(|i| {
            let seq = seq.wrapping_add(i);
            let d = if i == 0 { 0x10 } else { 0x00 };
            Pkt {
                seq,
                ts,
                marker: i == 2,
                payload: Bytes::from(vec![d, seq as u8, 1, 2, 3]),
            }
        })
    }

    /// The timestamps of the complete samples.
    fn drain(b: &mut SampleBuilder) -> Vec<u32> {
        iter::from_fn(|| b.pop()).map(|s| s.1).collect()
    }

    /// The timestamps of all the samples, past gaps too.
    fn force_drain(b: &mut SampleBuilder) -> Vec<u32> {
        iter::from_fn(|| b.force_pop()).map(|s| s.1).collect()
    }

    #[test]
    fn in_order_with_wraparound() {
        let mut b = SampleBuilder::new(256, Codec::Vp8);
        let mut out = vec![];
        for i in 0..10u16 {
            for p in frame(
                65530u16.wrapping_add(3 * i),
                (u32::MAX - 3000).wrapping_add(3000 * u32::from(i)),
            ) {
                b.push(p);
                out.extend(drain(&mut b));
            }
        }
        let want: Vec<u32> = (0..10)
            .map(|i| (u32::MAX - 3000).wrapping_add(3000 * i))
            .collect();
        assert_eq!(out, want);
        // tail is now 24: a jump back of less than RESET_DISTANCE is dropped
        for p in frame(10, 7) {
            b.push(p);
        }
        assert_eq!(b.pop(), None);
    }

    #[test]
    fn reorder_and_duplicates() {
        let mut b = SampleBuilder::new(256, Codec::Vp8);
        let [a, b1, c] = frame(10, 100);
        let [d, e, f] = frame(13, 200);
        for p in [a.clone(), c, a, d, b1.clone(), b1] {
            b.push(p);
        }
        let (data, ts) = b.pop().unwrap();
        assert_eq!(ts, 100);
        assert_eq!(data, [10, 1, 2, 3, 11, 1, 2, 3, 12, 1, 2, 3]);
        assert_eq!(b.pop(), None);
        b.push(f);
        b.push(e);
        assert_eq!(drain(&mut b), [200]);
    }

    #[test]
    fn loss_waits_then_force_skips() {
        let mut b = SampleBuilder::new(256, Codec::Vp8);
        let [a, _lost, c] = frame(0, 100);
        b.push(a);
        b.push(c);
        for p in frame(3, 200) {
            b.push(p);
        }
        assert_eq!(drain(&mut b), Vec::<u32>::new());
        assert_eq!(force_drain(&mut b), [200]);
    }

    #[test]
    fn loss_is_evicted() {
        let mut b = SampleBuilder::new(8, Codec::Vp8);
        let [a, _lost, c] = frame(0, 0);
        b.push(a);
        b.push(c);
        let mut out = vec![];
        for i in 1..6u16 {
            for p in frame(3 * i, u32::from(i)) {
                b.push(p);
                out.extend(drain(&mut b));
            }
        }
        assert_eq!(out, [1, 2, 3, 4, 5]);
    }

    #[test]
    fn jumps() {
        let mut b = SampleBuilder::new(32, Codec::Opus);
        let opus = |seq: u16| Pkt {
            seq,
            ts: u32::from(seq),
            marker: false,
            payload: Bytes::from_static(&[0xf8, 0]),
        };
        b.push(opus(5));
        b.push(opus(7)); // 6 is missing: 7 waits
        b.push(opus(5000)); // far forward: keep 5 and 7, restart
        assert_eq!(drain(&mut b), [5, 7, 5000]);
        b.push(opus(4000)); // far backward: restart
        b.push(opus(3990)); // late
        assert_eq!(drain(&mut b), [4000]);
        b.push(opus(4001));
        assert_eq!(drain(&mut b), [4001]);
    }
}
