//! A minimal WebM/Matroska muxer: what Galène gets from ebml-go's mkvcore
//! with a multi-track block sorter.  The Segment and its Clusters have
//! unknown sizes, so a file cut short by a crash is still readable; the
//! Duration is filled in on close.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufWriter, Seek, SeekFrom, Write};

use crate::codecs::Codec;
use crate::stream_recorder;

const EBML: &[u8] = &[0x1A, 0x45, 0xDF, 0xA3];
const EBML_VERSION: &[u8] = &[0x42, 0x86];
const EBML_READ_VERSION: &[u8] = &[0x42, 0xF7];
const EBML_MAX_ID_LENGTH: &[u8] = &[0x42, 0xF2];
const EBML_MAX_SIZE_LENGTH: &[u8] = &[0x42, 0xF3];
const DOC_TYPE: &[u8] = &[0x42, 0x82];
const DOC_TYPE_VERSION: &[u8] = &[0x42, 0x87];
const DOC_TYPE_READ_VERSION: &[u8] = &[0x42, 0x85];
const SEGMENT: &[u8] = &[0x18, 0x53, 0x80, 0x67];
const INFO: &[u8] = &[0x15, 0x49, 0xA9, 0x66];
const TIMECODE_SCALE: &[u8] = &[0x2A, 0xD7, 0xB1];
const MUXING_APP: &[u8] = &[0x4D, 0x80];
const WRITING_APP: &[u8] = &[0x57, 0x41];
const DURATION: &[u8] = &[0x44, 0x89];
const VOID: &[u8] = &[0xEC];
const TRACKS: &[u8] = &[0x16, 0x54, 0xAE, 0x6B];
const TRACK_ENTRY: &[u8] = &[0xAE];
const TRACK_NUMBER: &[u8] = &[0xD7];
const TRACK_UID: &[u8] = &[0x73, 0xC5];
const TRACK_TYPE: &[u8] = &[0x83];
const NAME: &[u8] = &[0x53, 0x6E];
const CODEC_ID: &[u8] = &[0x86];
const CODEC_PRIVATE: &[u8] = &[0x63, 0xA2];
const SEEK_PRE_ROLL: &[u8] = &[0x56, 0xBB];
const VIDEO: &[u8] = &[0xE0];
const PIXEL_WIDTH: &[u8] = &[0xB0];
const PIXEL_HEIGHT: &[u8] = &[0xBA];
const AUDIO: &[u8] = &[0xE1];
const SAMPLING_FREQUENCY: &[u8] = &[0xB5];
const CHANNELS: &[u8] = &[0x9F];
const CLUSTER: &[u8] = &[0x1F, 0x43, 0xB6, 0x75];
const TIMECODE: &[u8] = &[0xE7];
const SIMPLE_BLOCK: &[u8] = &[0xA3];
const UNKNOWN_SIZE: &[u8] = &[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];

/// Blocks held back to interleave the tracks; must be larger than the
/// sample builder's window.
const MAX_DELAYED: usize = stream_recorder::VIDEO_MAX_LATE as usize + 16;

/// The minimal EBML encoding of an element size.
fn size_vint(n: usize) -> Vec<u8> {
    let n = n as u64;
    let mut len = 1;
    // all-ones values are reserved for "unknown size"
    while len < 8 && n >= (1 << (7 * len)) - 1 {
        len += 1;
    }
    (n | 1 << (7 * len)).to_be_bytes()[8 - len..].to_vec()
}

fn elem(id: &[u8], body: &[u8]) -> Vec<u8> {
    [id, &size_vint(body.len()), body].concat()
}

fn uint(id: &[u8], v: u64) -> Vec<u8> {
    let skip = (v.leading_zeros() / 8).min(7) as usize;
    elem(id, &v.to_be_bytes()[skip..])
}

fn string(id: &[u8], s: &str) -> Vec<u8> {
    elem(id, s.as_bytes())
}

fn float(id: &[u8], v: f64) -> Vec<u8> {
    elem(id, &v.to_be_bytes())
}

/// The description of one track.
pub(crate) struct TrackEntry {
    pub codec: Codec,
    pub width: u32,
    pub height: u32,
    pub clock_rate: u32,
    pub channels: u16,
}

impl TrackEntry {
    fn encode(&self, number: u64) -> Vec<u8> {
        let video = self.codec.is_video();
        let mut body = [
            uint(TRACK_NUMBER, number),
            uint(TRACK_UID, number),
            uint(TRACK_TYPE, if video { 1 } else { 2 }),
            string(NAME, if video { "Video" } else { "Audio" }),
            string(CODEC_ID, self.codec.codec_id()),
        ]
        .concat();
        if video {
            let dims = [
                uint(PIXEL_WIDTH, self.width.into()),
                uint(PIXEL_HEIGHT, self.height.into()),
            ];
            body.extend(elem(VIDEO, &dims.concat()));
        } else {
            let channels = self.channels.clamp(1, 2) as u8;
            // OpusHead: version 1, no pre-skip, no gain, mapping family 0
            let head = [
                &b"OpusHead\x01"[..],
                &[channels, 0, 0],
                &self.clock_rate.to_le_bytes(),
                &[0, 0, 0],
            ]
            .concat();
            body.extend(elem(CODEC_PRIVATE, &head));
            body.extend(uint(SEEK_PRE_ROLL, 80_000_000));
            let audio = [
                float(SAMPLING_FREQUENCY, self.clock_rate.into()),
                uint(CHANNELS, channels.into()),
            ];
            body.extend(elem(AUDIO, &audio.concat()));
        }
        elem(TRACK_ENTRY, &body)
    }
}

struct Block {
    track: usize,
    ts: i64,
    keyframe: bool,
    data: Vec<u8>,
}

/// Writes `SimpleBlock`s for several tracks into one file, in timestamp order.
pub(crate) struct Muxer {
    out: BufWriter<File>,
    duration_pos: u64,
    /// Blocks not written yet, sorted by timestamp.
    pending: VecDeque<Block>,
    pending_per_track: Vec<usize>,
    /// The timestamp of the first block written, which is time 0.
    first: Option<i64>,
    cluster: Option<i64>,
    end: i64,
}

impl Muxer {
    /// Writes the headers to `file`, which must be empty.
    pub(crate) fn try_new(file: File, doc_type: &str, tracks: &[TrackEntry]) -> io::Result<Muxer> {
        let mut head = elem(
            EBML,
            &[
                uint(EBML_VERSION, 1),
                uint(EBML_READ_VERSION, 1),
                uint(EBML_MAX_ID_LENGTH, 4),
                uint(EBML_MAX_SIZE_LENGTH, 8),
                string(DOC_TYPE, doc_type),
                uint(DOC_TYPE_VERSION, 2),
                uint(DOC_TYPE_READ_VERSION, 2),
            ]
            .concat(),
        );
        head.extend([SEGMENT, UNKNOWN_SIZE].concat());
        let info = [
            uint(TIMECODE_SCALE, 1_000_000),
            string(MUXING_APP, "galene-diskwriter"),
            string(WRITING_APP, "galene-diskwriter"),
        ]
        .concat();
        // room for the Duration, an 8-byte float element of the same size
        let void = [VOID, &[0x89], &[0; 9]].concat();
        head.extend([INFO, &size_vint(info.len() + void.len()), &info].concat());
        let duration_pos = head.len() as u64;
        head.extend(void);
        let entries: Vec<u8> = tracks
            .iter()
            .zip(1..)
            .flat_map(|(t, n)| t.encode(n))
            .collect();
        head.extend(elem(TRACKS, &entries));

        let mut out = BufWriter::new(file);
        out.write_all(&head)?;
        Ok(Muxer {
            out,
            duration_pos,
            pending: VecDeque::new(),
            pending_per_track: vec![0; tracks.len()],
            first: None,
            cluster: None,
            end: 0,
        })
    }

    /// Queues a frame of track `track` (0-based) at time `ts` in milliseconds.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "keyframe is the frame's keyframe flag, a value"
    )]
    pub(crate) fn write(
        &mut self,
        track: usize,
        keyframe: bool,
        ts: i64,
        data: Vec<u8>,
    ) -> io::Result<()> {
        let Some(count) = self.pending_per_track.get_mut(track) else {
            return Ok(());
        };
        *count += 1;
        let i = self.pending.partition_point(|b| b.ts <= ts);
        self.pending.insert(
            i,
            Block {
                track,
                ts,
                keyframe,
                data,
            },
        );
        // a block is safe to write once every track has a later one
        while self.pending.len() > MAX_DELAYED || self.pending_per_track.iter().all(|&n| n > 0) {
            self.write_next()?;
        }
        Ok(())
    }

    fn write_next(&mut self) -> io::Result<()> {
        let Some(b) = self.pending.pop_front() else {
            return Ok(());
        };
        self.pending_per_track[b.track] -= 1;
        let first = *self.first.get_or_insert(b.ts);
        let t = b.ts - first;
        let mut rel = self.cluster.map(|c| t - c).unwrap_or(i64::MAX);
        if rel >= 0x7FFF {
            self.cluster = Some(t);
            rel = 0;
            self.out
                .write_all(&[CLUSTER, UNKNOWN_SIZE, &uint(TIMECODE, t as u64)].concat())?;
        }
        let (Ok(rel), Ok(t)) = (i16::try_from(rel), u64::try_from(t)) else {
            // shortcut: a block too far before its cluster is dropped; it
            // only happens after a large A/V sync correction.
            return Ok(());
        };
        let flags = if b.keyframe { 0x80 } else { 0 };
        let header = [
            0x80 | (b.track as u8 + 1),
            (rel >> 8) as u8,
            rel as u8,
            flags,
        ];
        self.out.write_all(
            &[
                SIMPLE_BLOCK,
                &size_vint(header.len() + b.data.len()),
                &header,
            ]
            .concat(),
        )?;
        self.out.write_all(&b.data)?;
        self.end = self.end.max(t as i64);
        Ok(())
    }

    /// Writes the pending blocks and the duration.
    pub(crate) fn finish(mut self) -> io::Result<()> {
        while !self.pending.is_empty() {
            self.write_next()?;
        }
        if self.first.is_some() {
            self.out.seek(SeekFrom::Start(self.duration_pos))?;
            self.out.write_all(&float(DURATION, self.end as f64))?;
        }
        self.out.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vint() {
        assert_eq!(size_vint(0), [0x80]);
        assert_eq!(size_vint(126), [0xFE]);
        assert_eq!(size_vint(127), [0x40, 0x7F]);
        assert_eq!(size_vint(16382), [0x7F, 0xFE]);
        assert_eq!(size_vint(16383), [0x20, 0x3F, 0xFF]);
        assert_eq!(uint(TRACK_NUMBER, 0), [0xD7, 0x81, 0]);
        assert_eq!(uint(TRACK_NUMBER, 0x1234), [0xD7, 0x82, 0x12, 0x34]);
        assert_eq!(float(DURATION, 0.0).len(), 11);
    }
}
