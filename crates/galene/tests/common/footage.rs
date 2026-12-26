//! What a microphone, a camera or a shared screen gives a browser to send, as RTP payloads.
//!
//! Only their beginnings are real sound and pictures, as far as a server looks at them. The rest
//! is a text, which tells whoever receives them what they hear or see.

use std::iter;

/// A codec, as browsers offer it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Codec {
    /// Sound, with every browser.
    Opus,
    /// Opus with each packet sent twice (RFC 2198).
    Red,
    /// Pictures, with every browser.
    Vp8,
    /// Pictures.
    Vp9,
    /// Pictures, from phones and broadcasting software.
    H264,
}

impl Codec {
    /// Every codec a browser here speaks, those it prefers first.
    pub const ALL: [Codec; 5] = [Codec::Opus, Codec::Red, Codec::Vp8, Codec::Vp9, Codec::H264];

    /// Its MIME type.
    #[must_use]
    pub fn mime_type(self) -> &'static str {
        match self {
            Codec::Opus => "audio/opus",
            Codec::Red => "audio/red",
            Codec::Vp8 => "video/VP8",
            Codec::Vp9 => "video/VP9",
            Codec::H264 => "video/H264",
        }
    }

    /// Its payload type, as Chromium numbers them.
    #[must_use]
    pub fn payload_type(self) -> u8 {
        match self {
            Codec::Opus => 111,
            Codec::Red => 63,
            Codec::Vp8 => 96,
            Codec::Vp9 => 98,
            Codec::H264 => 108,
        }
    }

    /// Its format parameters.
    #[must_use]
    pub fn parameters(self) -> &'static str {
        match self {
            Codec::Opus => "minptime=10;useinbandfec=1",
            Codec::Red => "111/111",
            Codec::Vp8 => "",
            Codec::Vp9 => "profile-id=0",
            Codec::H264 => "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f",
        }
    }

    /// Whether it carries sound rather than pictures.
    #[must_use]
    pub fn is_sound(self) -> bool {
        matches!(self, Codec::Opus | Codec::Red)
    }

    /// Ticks of its RTP clock in a second.
    #[must_use]
    pub fn clock_rate(self) -> u32 {
        if self.is_sound() { 48_000 } else { 90_000 }
    }
}

/// How a camera's or a screen's pictures are sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Quality {
    /// One size.
    Single,
    /// Two sizes at once (simulcast): `h`, and `l` for those who ask for less.
    Simulcast,
}

/// What a stream shows and says.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Footage {
    /// The text in each packet.
    pub text: String,
    /// The sound's codec, if it has any.
    pub sound: Option<Codec>,
    /// The pictures' codec, if it has any.
    pub pictures: Option<Codec>,
    /// How the pictures are sent.
    pub quality: Quality,
}

impl Footage {
    /// A camera and a microphone, as Galène's client sends them by default.
    #[must_use]
    pub fn camera(text: &str) -> Self {
        Footage {
            text: text.to_owned(),
            sound: Some(Codec::Opus),
            pictures: Some(Codec::Vp8),
            quality: Quality::Single,
        }
    }

    /// A microphone alone.
    #[must_use]
    pub fn voice(text: &str) -> Self {
        Footage {
            pictures: None,
            ..Self::camera(text)
        }
    }

    /// Pictures alone, as of a screen.
    #[must_use]
    pub fn screen(text: &str) -> Self {
        Footage {
            sound: None,
            ..Self::camera(text)
        }
    }

    /// The same with pictures in `codec`.
    #[must_use]
    pub fn in_codec(self, codec: Codec) -> Self {
        Footage {
            pictures: Some(codec),
            ..self
        }
    }

    /// The same in two sizes.
    #[must_use]
    pub fn in_two_sizes(self) -> Self {
        Footage {
            quality: Quality::Simulcast,
            ..self
        }
    }

    /// The names of the sizes its pictures come in, the best first; one empty name for one size.
    #[must_use]
    pub fn sizes(&self) -> &'static [&'static str] {
        match self.quality {
            Quality::Single => &[""],
            Quality::Simulcast => &["h", "l"],
        }
    }

    /// Twenty milliseconds of sound.
    #[must_use]
    pub fn sound(&self) -> Vec<u8> {
        let speech = [b"\xf8", self.text.as_bytes()].concat();
        if self.sound != Some(Codec::Red) {
            return speech;
        }
        // The previous packet, as good as empty, then this one (RFC 2198): both Opus.
        let opus = Codec::Opus.payload_type();
        let earlier = [0x80 | opus, 0x0f, 0x00, 0x01]; // 960 ticks ago, one byte
        [&earlier[..], &[opus], b"\xf8", &speech].concat()
    }

    /// The payloads of picture `n` in the size `size`: a whole one, or what changed since the
    /// last. The packets between two whole ones all count on those before them.
    #[must_use]
    pub fn picture(&self, size: &str, n: u16, kind: Picture) -> Vec<Vec<u8>> {
        let text = match size {
            "" => self.text.clone(),
            "h" => format!("{}, large", self.text),
            _ => format!("{}, small", self.text),
        };
        // A small picture is one packet; a large one three.
        let (packets, bytes) = if size == "l" { (1, 200) } else { (3, 700) };
        let mut body = text.into_bytes();
        body.resize(bytes, b'.');
        match self.pictures {
            Some(Codec::Vp9) => vp9(n, kind, &body),
            Some(Codec::H264) => h264(kind, &body),
            _ => vp8(n, kind, packets, &body),
        }
    }
}

/// How much of a picture is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Picture {
    /// All of it (a keyframe).
    Whole,
    /// What changed since the last one.
    Change,
}

/// The width and height of every picture.
pub const SIZE: (u16, u16) = (640, 360);

/// VP8 (RFC 7741), in three temporal layers: one picture in four, in two, and all of them.
fn vp8(n: u16, kind: Picture, packets: usize, body: &[u8]) -> Vec<Vec<u8>> {
    let layer = [0, 2, 1, 2][usize::from(n % 4)];
    let layer = if kind == Picture::Whole { 0 } else { layer };
    let [high, low] = (n | 0x8000).to_be_bytes();
    let descriptor = |start: u8| {
        // Extended; with a picture id, a TL0PICIDX and a layer that decoding may go up to.
        [
            0x80 | start,
            0xe0,
            high,
            low,
            (n / 4) as u8,
            layer << 6 | 0x20,
        ]
    };
    let header = match kind {
        Picture::Whole => {
            let ([w0, w1], [h0, h1]) = (SIZE.0.to_le_bytes(), SIZE.1.to_le_bytes());
            vec![0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a, w0, w1, h0, h1]
        }
        Picture::Change => vec![0x11, 0x02, 0x00],
    };
    iter::once([&descriptor(0x10)[..], &header, body].concat())
        .chain((1..packets).map(|_| [&descriptor(0)[..], body].concat()))
        .collect()
}

/// VP9 (RFC 9628), in two spatial layers, the second of which needs the first (SVC).
fn vp9(n: u16, kind: Picture, body: &[u8]) -> Vec<Vec<u8>> {
    let [high, low] = (n | 0x8000).to_be_bytes();
    let whole = kind == Picture::Whole;
    let mut packets = vec![];
    for (layer, name) in [(0_u8, "coarse"), (1, "fine")] {
        for begins in [true, false] {
            let sizes = whole && begins && layer == 0;
            let mut flags = 0x80 | 0x20; // a picture id and layers
            flags |= if whole { 0 } else { 0x40 };
            flags |= if begins { 0x08 } else { 0x04 };
            flags |= if sizes { 0x02 } else { 0 };
            let depends = layer; // on the layer below
            let mut p = vec![flags, high, low, layer << 1 | depends, n as u8];
            if sizes {
                p.push(1 << 5 | 0x10);
                for (w, h) in [(SIZE.0 / 2, SIZE.1 / 2), SIZE] {
                    p.extend(w.to_be_bytes());
                    p.extend(h.to_be_bytes());
                }
            }
            if begins {
                // The start of the frame itself. The finer layer of a whole picture is what
                // changes from the coarser one.
                p.push(if whole && layer == 0 { 0x80 } else { 0x84 });
            }
            p.extend(name.as_bytes());
            p.push(b' ');
            p.extend(body);
            packets.push(p);
        }
    }
    packets
}

/// H.264 (RFC 6184), a NAL unit in each packet.
fn h264(kind: Picture, body: &[u8]) -> Vec<Vec<u8>> {
    match kind {
        Picture::Whole => vec![
            // 640x360, baseline profile, level 3.1.
            vec![
                0x67, 0x42, 0xe0, 0x1f, 0xda, 0x02, 0x80, 0xbf, 0xe5, 0xc0, 0x44, 0x00, 0x00, 0x03,
                0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0xc8, 0x3c, 0x60, 0xca, 0x80,
            ],
            vec![0x68, 0xce, 0x06, 0xe2],
            [b"\x65", body].concat(),
        ],
        Picture::Change => vec![[b"\x41", body].concat()],
    }
}
