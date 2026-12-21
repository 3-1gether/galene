//! Codec-specific packet inspection and rewriting (Galène's `codecs`).
//!
//! Keyframe detection, keyframe dimensions, VP8/VP9 payload-descriptor
//! flags used for SVC/temporal-layer dropping, and seqno/picture-id
//! rewriting.
//!
//! `codec` arguments are MIME types such as `"video/VP8"`, compared
//! case-insensitively.  Unknown codecs are not an error.
//!
//! # Examples
//!
//! ```
//! use galene_rtputil::codecs::{self, Header};
//!
//! // A VP8 payload descriptor (the start of partition 0), then the start of a 640x480 keyframe.
//! let payload = [0x10, 0x00, 0x00, 0x00, 0x9d, 0x01, 0x2a, 0x80, 0x02, 0xe0, 0x01];
//! assert_eq!(codecs::keyframe("video/VP8", &payload), Some(true));
//! let size = codecs::keyframe_dimensions("video/VP8", &payload).ok_or("no dimensions")?;
//! assert_eq!((size.width, size.height), (640, 480));
//!
//! let flags = codecs::payload_flags("video/VP8", Header { seqno: 7, marker: false }, &payload)?;
//! assert!(flags.start && flags.keyframe && !flags.end);
//! assert_eq!(codecs::keyframe("audio/opus", &payload), None, "not known for this codec");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::{error, fmt};

/// Error returned for packets that cannot be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The packet is shorter than its headers claim.
    Truncated,
    /// A VP9 payload descriptor with too many spatial layers or reference
    /// indices.
    Invalid,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Truncated => "truncated packet",
            Error::Invalid => "invalid VP9 payload descriptor",
        })
    }
}

impl error::Error for Error {}

use Error::{Invalid, Truncated};

fn is(codec: &str, mime: &str) -> bool {
    codec.eq_ignore_ascii_case(mime)
}

fn byte(p: &[u8], i: usize) -> Result<u8, Error> {
    p.get(i).copied().ok_or(Truncated)
}

/// Returns the payload of an RTP packet (after CSRCs, header extension
/// and before padding).
fn rtp_payload(buf: &[u8]) -> Result<&[u8], Error> {
    if buf.len() < 12 {
        return Err(Truncated);
    }
    let mut n = 12 + 4 * usize::from(buf[0] & 0x0F);
    if buf[0] & 0x10 != 0 {
        let ext = buf.get(n..n + 4).ok_or(Truncated)?;
        n += 4 + 4 * usize::from(u16::from_be_bytes([ext[2], ext[3]]));
    }
    let mut end = buf.len();
    if end < n {
        return Err(Truncated);
    }
    if buf[0] & 0x20 != 0 {
        if end <= n {
            return Err(Truncated);
        }
        end = end
            .checked_sub(usize::from(buf[end - 1]))
            .filter(|&e| e >= n)
            .ok_or(Truncated)?;
    }
    Ok(&buf[n..end])
}

/// The parts of a VP8 payload descriptor (RFC 7741) that we use.
struct Vp8<'payload> {
    n: bool,
    s: bool,
    partition: u8,
    picture_id: u16,
    tid: u8,
    y: bool,
    payload: &'payload [u8],
}

fn parse_vp8(p: &[u8]) -> Result<Vp8<'_>, Error> {
    let b0 = byte(p, 0)?;
    let mut i = 1;
    let (mut ib, mut l, mut t, mut k) = (false, false, false, false);
    if b0 & 0x80 != 0 {
        let b = byte(p, i)?;
        (ib, l, t, k) = (b & 0x80 != 0, b & 0x40 != 0, b & 0x20 != 0, b & 0x10 != 0);
        i += 1;
    }
    let mut picture_id = 0;
    if ib {
        let b = byte(p, i)?;
        if b & 0x80 != 0 {
            picture_id = u16::from(b & 0x7F) << 8 | u16::from(byte(p, i + 1)?);
            i += 2;
        } else {
            picture_id = u16::from(b);
            i += 1;
        }
    }
    if l {
        byte(p, i)?; // TL0PICIDX
        i += 1;
    }
    let (mut tid, mut y) = (0, false);
    if t || k {
        let b = byte(p, i)?;
        if t {
            (tid, y) = (b >> 6, (b >> 5) & 1 != 0);
        }
        i += 1;
    }
    Ok(Vp8 {
        n: b0 & 0x20 != 0,
        s: b0 & 0x10 != 0,
        partition: b0 & 0x07,
        picture_id,
        tid,
        y,
        payload: &p[i..],
    })
}

/// The parts of a VP9 payload descriptor (RFC 9628) that we use.
struct Vp9<'payload> {
    p: bool,
    b: bool,
    e: bool,
    v: bool,
    tid: u8,
    u: bool,
    sid: u8,
    /// Largest width and height in the scalability structure, if any.
    width: u16,
    height: u16,
    payload: &'payload [u8],
}

fn parse_vp9(p: &[u8]) -> Result<Vp9<'_>, Error> {
    let b0 = byte(p, 0)?;
    let (i, pf, l, f) = (
        b0 & 0x80 != 0,
        b0 & 0x40 != 0,
        b0 & 0x20 != 0,
        b0 & 0x10 != 0,
    );
    let mut d = Vp9 {
        p: pf,
        b: b0 & 0x08 != 0,
        e: b0 & 0x04 != 0,
        v: b0 & 0x02 != 0,
        tid: 0,
        u: false,
        sid: 0,
        width: 0,
        height: 0,
        payload: &[],
    };
    let mut pos = 1;

    if i {
        pos += if byte(p, pos)? & 0x80 != 0 {
            byte(p, pos + 1)?;
            2
        } else {
            1
        };
    }

    if l {
        let b = byte(p, pos)?;
        (d.tid, d.u, d.sid) = (b >> 5, b & 0x10 != 0, (b >> 1) & 0x7);
        if d.sid >= 5 {
            return Err(Invalid);
        }
        pos += 1;
        if !f {
            byte(p, pos)?; // TL0PICIDX
            pos += 1;
        }
    }

    if f && pf {
        // up to 3 reference indices
        for n in 1.. {
            let b = byte(p, pos)?;
            pos += 1;
            if b & 0x01 == 0 {
                break;
            }
            if n >= 3 {
                return Err(Invalid);
            }
        }
    }

    if d.v {
        let b = byte(p, pos)?;
        pos += 1;
        let ns = usize::from(b >> 5) + 1;
        if b & 0x10 != 0 {
            let sizes = p.get(pos..pos + 4 * ns).ok_or(Truncated)?;
            for c in sizes.as_chunks::<4>().0 {
                d.width = d.width.max(u16::from_be_bytes([c[0], c[1]]));
                d.height = d.height.max(u16::from_be_bytes([c[2], c[3]]));
            }
            pos += 4 * ns;
        }
        if b & 0x08 != 0 {
            let ng = byte(p, pos)?;
            pos += 1;
            for _ in 0..ng {
                let r = usize::from((byte(p, pos)? >> 2) & 0x3);
                pos += 1;
                if p.len() < pos + r {
                    return Err(Truncated);
                }
                pos += r;
            }
        }
    }

    d.payload = &p[pos..];
    Ok(d)
}

/// Keyframe test on the start of a VP9 frame (uncompressed header).
fn vp9_keyframe(payload: &[u8]) -> Option<bool> {
    let &b = payload.first()?;
    if b & 0xC0 != 0x80 {
        return None;
    }
    let profile = (b >> 4) & 0x3;
    Some(if profile != 3 {
        b & 0xC == 0
    } else {
        b & 0x6 == 0
    })
}

/// Splits the next OBU, preceded by its length, off an AV1 aggregation
/// payload.  Returns the OBU, the number of bytes consumed and whether the
/// OBU is truncated.
fn split_obu(data: &[u8]) -> (&[u8], usize, bool) {
    let (mut offset, mut length) = (0, 0usize);
    loop {
        if data.len() <= offset {
            return (&[], offset, offset > 0);
        }
        if offset >= 4 {
            return (&[], offset, true);
        }
        let l = data[offset];
        length |= usize::from(l & 0x7F) << (offset * 7);
        offset += 1;
        if l & 0x80 == 0 {
            break;
        }
    }
    if data.len() < offset + length {
        return (&data[offset..], data.len(), true);
    }
    (&data[offset..offset + length], offset + length, false)
}

fn av1_keyframe(p: &[u8]) -> Option<bool> {
    if p.len() < 2 {
        return Some(false);
    }
    // Z=0, N=1
    if p[0] & 0x88 != 0x08 {
        return Some(false);
    }
    let w = usize::from((p[0] & 0x30) >> 4);
    let mut offset = 1;
    let mut i = 0;
    loop {
        let rest = p.get(offset..).unwrap_or(&[]);
        // The last of W OBUs has no length: it takes the rest.
        let (obu, length, truncated) = if w == i + 1 {
            (rest, rest.len(), false)
        } else {
            split_obu(rest)
        };
        let tpe = (obu.first()? & 0x38) >> 3;
        if i == 0 {
            // OBU_SEQUENCE_HEADER
            if tpe != 1 {
                return Some(false);
            }
        } else if tpe == 3 || tpe == 6 {
            // OBU_FRAME_HEADER or OBU_FRAME
            let &h = obu.get(1)?;
            // show_existing_frame == 0
            if h & 0x80 != 0 {
                return Some(false);
            }
            // frame_type == KEY_FRAME
            return Some(h & 0x60 == 0);
        }
        if truncated || i >= w {
            // the first frame header is in a second packet, give up.
            return None;
        }
        offset += length;
        i += 1;
    }
}

fn h264_keyframe(p: &[u8]) -> Option<bool> {
    let nalu = p.first()? & 0x1F;
    match nalu {
        0 => None, // reserved
        1..=23 => Some(nalu == 7),
        24..=27 => {
            // STAP-A, STAP-B, MTAP16 or MTAP24
            let mut i = if nalu == 24 { 1 } else { 3 }; // skip DON
            let offset = match nalu {
                26 => 3,
                27 => 4,
                _ => 0,
            };
            while i < p.len() {
                let length = usize::from(u16::from_be_bytes([p[i], *p.get(i + 1)?]));
                i += 2;
                if i + length > p.len() || offset >= length {
                    return None;
                }
                match p[i + offset] & 0x1F {
                    7 => return Some(true),
                    24.. => return None, // is this legal?
                    _ => {}
                }
                i += length;
            }
            (i == p.len()).then_some(false)
        }
        28 | 29 => {
            // FU-A or FU-B
            let &b = p.get(1)?;
            // only a starting fragment can be a keyframe
            Some(b & 0x80 != 0 && b & 0x1F == 7)
        }
        _ => None,
    }
}

/// Determines whether an RTP payload is the start of a keyframe.
///
/// Returns `Some(true)` if it is, `Some(false)` if it definitely isn't, and
/// `None` if this cannot be determined (unknown codec, malformed packet, or
/// the information is in another packet).  Supports VP8, VP9, AV1 and
/// H.264.
#[must_use]
pub fn keyframe(codec: &str, payload: &[u8]) -> Option<bool> {
    if is(codec, "video/vp8") {
        let vp8 = parse_vp8(payload).ok()?;
        let &b = vp8.payload.first()?;
        Some(vp8.s && vp8.partition == 0 && b & 0x1 == 0)
    } else if is(codec, "video/vp9") {
        let vp9 = parse_vp9(payload).ok()?;
        vp9.payload.first()?;
        if !vp9.b {
            return Some(false);
        }
        vp9_keyframe(vp9.payload)
    } else if is(codec, "video/av1") {
        av1_keyframe(payload)
    } else if is(codec, "video/h264") {
        h264_keyframe(payload)
    } else {
        None
    }
}

/// A picture's size in pixels, as returned by [`keyframe_dimensions`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Dimensions {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
}

/// Returns the dimensions carried by an RTP payload, or `None` if unknown.
///
/// For VP8 the payload must be the start of a keyframe; for VP9 the
/// dimensions come from the scalability structure.  Other codecs always
/// yield `None`.
#[must_use]
pub fn keyframe_dimensions(codec: &str, payload: &[u8]) -> Option<Dimensions> {
    if is(codec, "video/vp8") {
        let vp8 = parse_vp8(payload).ok()?;
        let b = vp8.payload.get(6..10)?;
        let raw = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        Some(Dimensions {
            width: raw & 0x3FFF,
            height: (raw >> 16) & 0x3FFF,
        })
    } else if is(codec, "video/vp9") {
        match parse_vp9(payload) {
            Ok(vp9) if vp9.v => Some(Dimensions {
                width: vp9.width.into(),
                height: vp9.height.into(),
            }),
            _ => None,
        }
    } else {
        None
    }
}

/// Per-packet information used by the forwarding path to decide what to
/// drop and how to rewrite.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Flags {
    /// RTP sequence number.
    pub seqno: u16,
    /// RTP marker bit.
    pub marker: bool,
    /// First packet of a frame.
    pub start: bool,
    /// Last packet of a frame (VP8: the marker bit; VP9: the E bit).
    pub end: bool,
    /// Start of a keyframe.
    pub keyframe: bool,
    /// Picture id (VP8 only).
    pub pid: u16,
    /// Temporal layer id.
    pub tid: u8,
    /// Spatial layer id (VP9 only).
    pub sid: u8,
    /// Switching up to this temporal layer is possible at this packet.
    pub tid_up_sync: bool,
    /// Switching up to this spatial layer is possible at this packet.
    pub sid_up_sync: bool,
    /// Not used as a reference by higher spatial layers (VP9 Z bit).
    pub sid_non_reference: bool,
    /// The frame may be discarded (VP8 N bit).
    pub discardable: bool,
}

/// Parses the flags of a whole RTP packet.  Only the seqno and marker are
/// filled for codecs other than VP8 and VP9.
///
/// # Errors
///
/// [`Error::Truncated`] if the packet is shorter than its RTP header (or,
/// for VP8 and VP9, its payload descriptor) says; [`Error::Invalid`] for a
/// VP9 payload descriptor with too many spatial layers or reference
/// indices.
pub fn packet_flags(codec: &str, buf: &[u8]) -> Result<Flags, Error> {
    if buf.len() < 4 {
        return Err(Truncated);
    }
    let header = Header {
        seqno: u16::from_be_bytes([buf[2], buf[3]]),
        marker: buf[1] & 0x80 != 0,
    };
    if is(codec, "video/vp8") || is(codec, "video/vp9") {
        payload_flags(codec, header, rtp_payload(buf)?)
    } else {
        Ok(Flags {
            seqno: header.seqno,
            marker: header.marker,
            ..Flags::default()
        })
    }
}

/// The fields of an RTP packet's fixed header that [`payload_flags`] needs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "two fields of RFC 3550's fixed header, which won't change; callers build it"
)]
pub struct Header {
    /// RTP sequence number.
    pub seqno: u16,
    /// RTP marker bit.
    pub marker: bool,
}

/// [`packet_flags`] for a packet whose header is already parsed: `payload` is the RTP
/// payload without padding.
///
/// # Errors
///
/// For VP8 and VP9, [`Error::Truncated`] if the payload is shorter than its
/// payload descriptor says, and [`Error::Invalid`] for a VP9 descriptor
/// with too many spatial layers or reference indices.
pub fn payload_flags(codec: &str, header: Header, payload: &[u8]) -> Result<Flags, Error> {
    let mut flags = Flags {
        seqno: header.seqno,
        marker: header.marker,
        ..Flags::default()
    };

    if is(codec, "video/vp8") {
        let vp8 = parse_vp8(payload)?;
        flags.start = vp8.s && vp8.partition == 0;
        flags.end = flags.marker;
        flags.keyframe = flags.start && vp8.payload.first().is_some_and(|b| b & 0x1 == 0);
        flags.pid = vp8.picture_id;
        flags.tid = vp8.tid;
        flags.tid_up_sync = flags.keyframe || vp8.y;
        flags.sid_up_sync = flags.keyframe;
        flags.discardable = vp8.n;
    } else if is(codec, "video/vp9") {
        let vp9 = parse_vp9(payload)?;
        flags.start = vp9.b;
        flags.end = vp9.e;
        flags.keyframe = vp9.b && vp9_keyframe(vp9.payload) == Some(true);
        flags.tid = vp9.tid;
        flags.sid = vp9.sid;
        flags.tid_up_sync = flags.keyframe || vp9.u;
        flags.sid_up_sync = flags.keyframe || !vp9.p;
        flags.sid_non_reference = payload[0] & 0x01 != 0;
    }
    Ok(flags)
}

/// Rewrites a whole RTP packet in place: optionally sets the marker bit,
/// sets the seqno and, for VP8 only, adds `delta` to the picture id
/// (modulo its width).  The picture id is left alone when `delta` is 0.
///
/// # Errors
///
/// [`Error::Truncated`] if the packet is shorter than its RTP header (or,
/// for VP8, its payload descriptor) says. The marker and seqno may have been
/// written by then.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "Galène's signature: the ported tests call it with set_marker"
)]
pub fn rewrite_packet(
    codec: &str,
    data: &mut [u8],
    set_marker: bool,
    seqno: u16,
    delta: u16,
) -> Result<(), Error> {
    if data.len() < 12 {
        return Err(Truncated);
    }
    if set_marker {
        data[1] |= 0x80;
    }
    data[2..4].copy_from_slice(&seqno.to_be_bytes());
    if delta == 0 {
        return Ok(());
    }

    let mut offset = 12 + usize::from(data[0] & 0x0F) * 4;
    if data.len() <= offset {
        return Err(Truncated);
    }
    if data[0] & 0x10 != 0 {
        let ext = data.get(offset..offset + 4).ok_or(Truncated)?;
        offset += 4 + usize::from(u16::from_be_bytes([ext[2], ext[3]])) * 4;
        if data.len() < offset + 4 {
            return Err(Truncated);
        }
    }

    // only rewrite PID for VP8.
    if !is(codec, "video/vp8") {
        return Ok(());
    }
    // X bit, then I bit
    for _ in 0..2 {
        if data[offset] & 0x80 == 0 {
            return Ok(());
        }
        offset += 1;
        if data.len() <= offset {
            return Err(Truncated);
        }
    }
    if data[offset] & 0x80 != 0 {
        let lo = *data.get(offset + 1).ok_or(Truncated)?;
        let pid =
            (u16::from(data[offset] & 0x7F) << 8 | u16::from(lo)).wrapping_add(delta) & 0x7FFF;
        data[offset] = 0x80 | (pid >> 8) as u8;
        data[offset + 1] = pid as u8;
    } else {
        data[offset] = data[offset].wrapping_add(delta as u8) & 0x7F;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_keyframe(codec: &str, ps: &[&[u8]]) {
        for (i, p) in ps.iter().enumerate() {
            let payload = rtp_payload(p).unwrap();
            assert_eq!(keyframe(codec, payload), Some(i == 0), "{codec} p{i}");
        }
    }

    #[test]
    fn vp8_keyframe() {
        check_keyframe(
            "video/vp8",
            &[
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
    }

    const VP9_KEYFRAME: &[u8] = &[
        0x80, 0xe2, 0x6c, 0xb9, 0xcd, 0xa2, 0x77, 0x5c, 0xea, 0xf0, 0x14, 0xe9, 0x8f, 0xbd, 0x90,
        0x18, 0x0, 0x10, 0x0, 0x10, 0x1, 0x4, 0x1, 0x82, 0x49, 0x83, 0x42, 0x0, 0x0, 0xf0, 0x0,
        0xf4, 0x2, 0x38, 0x24, 0x1c, 0x18, 0x10, 0x0, 0x0, 0x20, 0x40, 0x0, 0x22, 0x9b, 0xff, 0xff,
        0xd7, 0xe6, 0xc0, 0xa, 0xf2, 0x32, 0xd4, 0xdd, 0xa3, 0x69, 0xc6, 0xca, 0xd1, 0x50, 0xeb,
        0x1c, 0x1, 0x50, 0x91, 0xf6, 0x64, 0xc7, 0x35, 0xe9, 0x0, 0xfe, 0x76, 0xb2, 0xb, 0x4d,
        0xd7, 0x35, 0x23, 0xf3, 0x9f, 0x7f, 0x86, 0x37, 0xb9, 0x65, 0x3a, 0xf9, 0x66, 0xa0, 0x6a,
        0xb2, 0x9b, 0xb3, 0x36, 0x5b, 0x47, 0xf2, 0x26, 0x5c, 0xe2, 0x23, 0x4f, 0xff, 0xff, 0xff,
        0xfe, 0xc3, 0x49, 0x6b, 0x14, 0x58, 0x4d, 0xdc, 0xd8, 0xf5, 0x76, 0x81, 0x2e, 0xb3, 0x7f,
        0xff, 0xfe, 0x18, 0xc8, 0xf8, 0x1b, 0xf6, 0xee, 0xc3, 0xc, 0x6f, 0x23, 0x34, 0x80,
    ];

    #[test]
    fn vp9_keyframe() {
        check_keyframe(
            "video/vp9",
            &[
                VP9_KEYFRAME,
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
        check_keyframe(
            "video/h264",
            &[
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

    const VP8: &[u8] = &[
        0x80, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 0, //
        0x90, 0x80, 0x80, 57, //
        0, 0, 0, 0,
    ];

    const EMPTY_VP8: &[u8] = &[0x80, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 0, 0x00];

    const VP9: &[u8] = &[
        0x80, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 0, //
        0x88, 0x80, 57, 0,
    ];

    #[test]
    fn packet_flags_vp8() {
        let f = packet_flags("video/vp8", VP8).unwrap();
        assert!(
            f.seqno == 42
                && f.start
                && f.pid == 57
                && f.sid == 0
                && f.tid == 0
                && f.tid_up_sync
                && !f.discardable,
            "{f:?}"
        );
    }

    #[test]
    fn empty_packet_flags_vp8() {
        let f = packet_flags("video/vp8", EMPTY_VP8).unwrap();
        assert!(
            f.seqno == 42
                && !f.start
                && f.sid == 0
                && f.tid == 0
                && !f.tid_up_sync
                && !f.discardable,
            "{f:?}"
        );
    }

    #[test]
    fn rewrite_vp8() {
        for i in 0..0x7fffu16 {
            let mut buf = VP8.to_vec();
            rewrite_packet("video/vp8", &mut buf, true, i, i).unwrap();
            let f = packet_flags("video/vp8", &buf).unwrap();
            assert!(
                f.seqno == i && f.pid == (57 + i) & 0x7FFF && f.marker,
                "{i}: {f:?}"
            );
        }
    }

    #[test]
    fn rewrite_empty_vp8() {
        for i in 0..0x7fffu16 {
            let mut buf = EMPTY_VP8.to_vec();
            rewrite_packet("video/vp8", &mut buf, true, i, i).unwrap();
            let f = packet_flags("video/vp8", &buf).unwrap();
            assert!(f.seqno == i && f.marker, "{i}: {f:?}");
        }
    }

    #[test]
    fn packet_flags_vp9() {
        let f = packet_flags("video/vp9", VP9).unwrap();
        assert!(
            f.seqno == 42
                && f.start
                && f.pid == 0
                && f.sid == 0
                && f.tid == 0
                && !f.tid_up_sync
                && !f.discardable,
            "{f:?}"
        );
    }

    #[test]
    fn rewrite_vp9() {
        for i in 0..0x7fffu16 {
            let mut buf = VP9.to_vec();
            rewrite_packet("video/vp9", &mut buf, true, i, i).unwrap();
            let f = packet_flags("video/vp9", &buf).unwrap();
            assert!(f.seqno == i && f.pid == 0 && f.marker, "{i}: {f:?}");
        }
    }

    // Not in Galène's tests.

    #[test]
    fn dimensions() {
        let payload = rtp_payload(VP9_KEYFRAME).unwrap();
        assert_eq!(
            keyframe_dimensions("video/VP9", payload),
            Some(Dimensions {
                width: 16,
                height: 16
            })
        );
        assert_eq!(keyframe_dimensions("video/h264", payload), None);
    }

    #[test]
    fn av1() {
        // W=1, N=1: a sequence header only, so the frame header is elsewhere
        assert_eq!(keyframe("video/av1", &[0x18, 0x08, 0x00]), None);
        // W=2, N=1: sequence header (length 1), then a key OBU_FRAME
        assert_eq!(
            keyframe("video/AV1", &[0x28, 0x01, 0x08, 0x30, 0x00]),
            Some(true)
        );
        // ... and an inter OBU_FRAME
        assert_eq!(
            keyframe("video/av1", &[0x28, 0x01, 0x08, 0x30, 0x20]),
            Some(false)
        );
        // N=0
        assert_eq!(keyframe("video/av1", &[0x20, 0x01, 0x08]), Some(false));
    }

    #[test]
    fn malformed_never_panics() {
        let codecs = [
            "video/vp8",
            "video/vp9",
            "video/av1",
            "video/h264",
            "audio/opus",
        ];
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for len in 0..64 {
            for _ in 0..200 {
                let mut buf: Vec<u8> = (0..len)
                    .map(|_| {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        seed as u8
                    })
                    .collect();
                for c in codecs {
                    let _ = keyframe(c, &buf);
                    let _ = keyframe_dimensions(c, &buf);
                    let _ = packet_flags(c, &buf);
                    let _ = rewrite_packet(c, &mut buf, true, 1, 3);
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/codecs/codecs_test.rs"]
mod galene_codecs_test;
