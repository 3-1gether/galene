//! The parts of Galène's `codecs` package the disk writer needs.

use bytes::Bytes;
use rtc_rtp::codec::h264::H264Packet;
use rtc_rtp::codec::opus::OpusPacket;
use rtc_rtp::codec::vp8::Vp8Packet;
use rtc_rtp::codec::vp9::Vp9Packet;
use rtc_rtp::packetizer::Depacketizer;

/// A codec the disk writer can record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Codec {
    Opus,
    Vp8,
    Vp9,
    H264,
}

impl Codec {
    pub(crate) fn from_mime(mime: &str) -> Option<Codec> {
        match mime.to_ascii_lowercase().as_str() {
            "audio/opus" => Some(Codec::Opus),
            "video/vp8" => Some(Codec::Vp8),
            "video/vp9" => Some(Codec::Vp9),
            "video/h264" => Some(Codec::H264),
            _ => None,
        }
    }

    pub(crate) fn is_video(self) -> bool {
        self != Codec::Opus
    }

    /// The Matroska `CodecID`.
    pub(crate) fn codec_id(self) -> &'static str {
        match self {
            Codec::Opus => "A_OPUS",
            Codec::Vp8 => "V_VP8",
            Codec::Vp9 => "V_VP9",
            Codec::H264 => "V_MPEG4/ISO/AVC",
        }
    }

    /// Whether a packet may be the first one of a frame.
    pub(crate) fn is_frame_start(self, payload: &Bytes) -> bool {
        match self {
            Codec::Opus => true,
            // S=1 and PID=0: the start of the first partition
            Codec::Vp8 => payload.first().is_some_and(|b| b & 0x17 == 0x10),
            Codec::Vp9 => Vp9Packet::default().is_partition_head(payload),
            Codec::H264 => H264Packet::default().is_partition_head(payload),
        }
    }

    /// Whether a packet is the last one of a frame.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "marker is the packet's RTP marker bit, a value"
    )]
    pub(crate) fn is_frame_end(self, marker: bool) -> bool {
        self == Codec::Opus || marker
    }

    /// Reassembles a frame from the payloads of its packets.  Returns None
    /// if any payload is malformed or the frame is empty.
    pub(crate) fn depacketize<'payload>(
        self,
        payloads: impl Iterator<Item = &'payload Bytes>,
    ) -> Option<Vec<u8>> {
        let mut d: Box<dyn Depacketizer> = match self {
            Codec::Opus => Box::new(OpusPacket),
            Codec::Vp8 => Box::<Vp8Packet>::default(),
            Codec::Vp9 => Box::<Vp9Packet>::default(),
            Codec::H264 => Box::<H264Packet>::default(),
        };
        let mut out = Vec::new();
        for p in payloads {
            out.extend_from_slice(&d.depacketize(p).ok()?);
        }
        (!out.is_empty()).then_some(out)
    }
}

/// Whether a packet is the start of a keyframe (codecs.Keyframe, with
/// "unknown" mapped to false).
pub(crate) fn keyframe(codec: Codec, payload: &Bytes) -> bool {
    match codec {
        Codec::Opus => false,
        Codec::Vp8 => {
            let mut vp8 = Vp8Packet::default();
            let Ok(p) = vp8.depacketize(payload) else {
                return false;
            };
            vp8.s != 0 && vp8.pid == 0 && p.first().is_some_and(|b| b & 1 == 0)
        }
        Codec::Vp9 => {
            let mut vp9 = Vp9Packet::default();
            let Ok(p) = vp9.depacketize(payload) else {
                return false;
            };
            let Some(&b) = p.first() else { return false };
            if !vp9.b || b & 0xc0 != 0x80 {
                return false;
            }
            if (b >> 4) & 0x3 != 3 {
                b & 0xC == 0
            } else {
                b & 0x6 == 0
            }
        }
        Codec::H264 => h264_keyframe(payload),
    }
}

fn h264_keyframe(p: &[u8]) -> bool {
    let Some(&b0) = p.first() else { return false };
    let nalu = b0 & 0x1F;
    match nalu {
        1..=23 => nalu == 7,
        24..=27 => {
            // STAP-A, STAP-B, MTAP16 or MTAP24
            let mut i = if nalu == 24 { 1 } else { 3 };
            let offset = match nalu {
                26 => 3,
                27 => 4,
                _ => 0,
            };
            while i < p.len() {
                let Some(len) = p.get(i..i + 2) else {
                    return false;
                };
                let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
                i += 2;
                if i + len > p.len() || offset >= len {
                    return false;
                }
                match p[i + offset] & 0x1F {
                    7 => return true,
                    n if n >= 24 => return false,
                    _ => {}
                }
                i += len;
            }
            false
        }
        // FU-A or FU-B: only a starting fragment can be a keyframe
        28 | 29 => p.get(1).is_some_and(|b| b & 0x80 != 0 && b & 0x1F == 7),
        _ => false,
    }
}

/// The dimensions of a keyframe, or (0, 0) if unknown (codecs.KeyframeDimensions).
pub(crate) fn keyframe_dimensions(codec: Codec, payload: &Bytes) -> (u32, u32) {
    match codec {
        Codec::Vp8 => {
            let mut vp8 = Vp8Packet::default();
            match vp8.depacketize(payload) {
                Ok(p) if p.len() >= 10 => {
                    let raw = u32::from_le_bytes([p[6], p[7], p[8], p[9]]);
                    (raw & 0x3FFF, (raw >> 16) & 0x3FFF)
                }
                _ => (0, 0),
            }
        }
        Codec::Vp9 => {
            let mut vp9 = Vp9Packet::default();
            if vp9.depacketize(payload).is_err() || !vp9.v {
                return (0, 0);
            }
            vp9.width
                .iter()
                .zip(&vp9.height)
                .fold((0, 0), |(w, h), (&pw, &ph)| {
                    (w.max(u32::from(pw)), h.max(u32::from(ph)))
                })
        }
        Codec::Opus | Codec::H264 => (0, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RTP packets from Galène's codecs_test.go: the first is a keyframe, the
    // second is not.  Their headers are 12 bytes long.
    fn check(codec: Codec, ps: [&[u8]; 2]) {
        for (i, p) in ps.iter().enumerate() {
            let payload = Bytes::copy_from_slice(&p[12..]);
            assert_eq!(keyframe(codec, &payload), i == 0, "{codec:?} packet {i}");
        }
    }

    #[test]
    fn vp8_keyframe() {
        check(
            Codec::Vp8,
            [
                &[
                    0x80, 0xe0, 0x71, 0x3e, 0x5d, 0x6f, 0x3c, 0xc5, 0x75, 0xc, 0x80, 0x96, 0x90,
                    0x80, 0xb0, 0x4c, 0x90, 0x2, 0x0, 0x9d, 0x1, 0x2a, 0x10, 0x0, 0x10, 0x0, 0x39,
                    0x3, 0x0, 0x0, 0x1c, 0x22, 0x16, 0x16, 0x22, 0x66, 0x12, 0x20, 0x4, 0x90, 0x40,
                    0x4e, 0x9e, 0x8d, 0xe9, 0x40, 0xfe, 0xff, 0xab, 0x59, 0x72, 0x30, 0xd1, 0xaf,
                    0xe4, 0x6a, 0x11, 0x3, 0xfd, 0x15, 0xe9, 0x2, 0x2e, 0xdf, 0xd9, 0xd1, 0xb8,
                    0x0, 0x0,
                ],
                &[
                    0x80, 0x6f, 0x61, 0x8f, 0xd5, 0x36, 0xdc, 0x15, 0x1b, 0x4a, 0xb5, 0x29, 0x78,
                    0x9, 0xa1, 0x93, 0xa0, 0x5b, 0xd8, 0xf1, 0xde, 0x87, 0x23, 0x5a, 0xb9, 0x19,
                    0x97, 0xb7, 0xbd, 0xbf, 0xf7, 0x6e, 0xad, 0x82, 0xc4, 0x70, 0x1c, 0xc9, 0x3a,
                    0xb4, 0x1f, 0x13, 0x45, 0xb5, 0xf1, 0x0, 0xa5, 0xa5, 0xa9, 0xd0, 0xa5, 0xdf,
                    0x67, 0x88, 0x26, 0x30, 0x32,
                ],
            ],
        );
        // the keyframe above is 16x16
        let p = Bytes::from_static(&[
            0x90, 0x80, 0xb0, 0x4c, 0x90, 0x2, 0x0, 0x9d, 0x1, 0x2a, 0x10, 0x0, 0x10, 0x0, 0x39,
        ]);
        assert_eq!(keyframe_dimensions(Codec::Vp8, &p), (16, 16));
    }

    #[test]
    fn vp9_keyframe() {
        check(
            Codec::Vp9,
            [
                &[
                    0x80, 0xe2, 0x6c, 0xb9, 0xcd, 0xa2, 0x77, 0x5c, 0xea, 0xf0, 0x14, 0xe9, 0x8f,
                    0xbd, 0x90, 0x18, 0x0, 0x10, 0x0, 0x10, 0x1, 0x4, 0x1, 0x82, 0x49, 0x83, 0x42,
                    0x0, 0x0, 0xf0, 0x0, 0xf4, 0x2, 0x38, 0x24, 0x1c, 0x18, 0x10, 0x0, 0x0, 0x20,
                    0x40, 0x0, 0x22, 0x9b, 0xff, 0xff, 0xd7, 0xe6, 0xc0, 0xa, 0xf2, 0x32, 0xd4,
                    0xdd, 0xa3, 0x69, 0xc6, 0xca, 0xd1, 0x50, 0xeb, 0x1c, 0x1, 0x50, 0x91, 0xf6,
                    0x64, 0xc7, 0x35, 0xe9, 0x0, 0xfe, 0x76, 0xb2, 0xb, 0x4d, 0xd7, 0x35, 0x23,
                    0xf3, 0x9f, 0x7f, 0x86, 0x37, 0xb9, 0x65, 0x3a, 0xf9, 0x66, 0xa0, 0x6a, 0xb2,
                    0x9b, 0xb3, 0x36, 0x5b, 0x47, 0xf2, 0x26, 0x5c, 0xe2, 0x23, 0x4f, 0xff, 0xff,
                    0xff, 0xfe, 0xc3, 0x49, 0x6b, 0x14, 0x58, 0x4d, 0xdc, 0xd8, 0xf5, 0x76, 0x81,
                    0x2e, 0xb3, 0x7f, 0xff, 0xfe, 0x18, 0xc8, 0xf8, 0x1b, 0xf6, 0xee, 0xc3, 0xc,
                    0x6f, 0x23, 0x34, 0x80,
                ],
                &[
                    0x80, 0xe2, 0x4a, 0xb5, 0x1a, 0x33, 0x3f, 0x7b, 0x9c, 0xda, 0x7b, 0xd0, 0x8d,
                    0xec, 0x14, 0x86, 0x0, 0x40, 0x92, 0x88, 0x2c, 0x50, 0x83, 0x30, 0x10, 0x1c,
                    0x6, 0x3, 0x0, 0x82, 0x99, 0x15, 0xc8, 0x0, 0x0, 0x0, 0x0, 0x18, 0x70, 0x0,
                    0x0, 0x4c, 0x4, 0xa0,
                ],
            ],
        );
    }

    #[test]
    fn h264_keyframe() {
        check(
            Codec::H264,
            [
                &[
                    0x80, 0xe6, 0xf, 0xae, 0xfa, 0x86, 0x3b, 0x49, 0x59, 0xbd, 0x79, 0xe7, 0x78,
                    0x0, 0xc, 0x67, 0x42, 0xc0, 0xc, 0x8c, 0x8d, 0x4e, 0x40, 0x3c, 0x22, 0x11,
                    0xa8, 0x0, 0x4, 0x68, 0xce, 0x3c, 0x80, 0x0, 0x1a, 0x65, 0xb8, 0x0, 0x4, 0x0,
                    0x0, 0x9, 0xe3, 0x31, 0x40, 0x0, 0x46, 0x76, 0x38, 0x0, 0x8, 0x2, 0x47, 0x0,
                    0x2, 0x7f, 0x3f, 0x77, 0x6f, 0x67, 0x80,
                ],
                &[
                    0x80, 0xe6, 0xf, 0xaf, 0xfa, 0x86, 0x46, 0x89, 0x59, 0xbd, 0x79, 0xe7, 0x61,
                    0xe0, 0x0, 0x40, 0x0, 0xbe, 0x40, 0x9e, 0xa0,
                ],
            ],
        );
    }
}
