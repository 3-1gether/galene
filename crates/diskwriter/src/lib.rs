//! Server-side recording of published streams to WebM files: a port of
//! Galène's `diskwriter` package, decoupled from the WebRTC stack.
//!
//! A [`Recorder`] owns the recordings directory.  Each published stream
//! (one user's audio and video tracks) is recorded by a [`StreamRecorder`]
//! that the caller feeds with RTP packets and RTCP sender-report times.
//! Files are named `<root>/<group>/<local time>-<username>.webm` (`.mkv`
//! for H.264), are created lazily on the first video keyframe (or the
//! first audio frame of an audio-only stream), and a new file is started
//! whenever the video dimensions change.
//!
//! # Examples
//!
//! ```
//! use std::{env, fs, process};
//!
//! use bytes::Bytes;
//! use galene_diskwriter::{Action, Kind, Packet, Recorder, TrackSpec};
//! use rtc_rtp::Header;
//!
//! let root = env::temp_dir().join(format!("galene-diskwriter-example-{}", process::id()));
//! let opus = TrackSpec {
//!     kind: Kind::Audio,
//!     mime_type: "audio/opus".into(),
//!     clock_rate: 48_000,
//!     channels: 2,
//!     fmtp: String::new(),
//! };
//! let mut stream = Recorder::new(root.clone()).open("test", "user", &[opus])?;
//! // A second of 20 ms Opus frames on track 0, the first of those given to `open`.
//! for seqno in 0..50 {
//!     let header = Header {
//!         sequence_number: seqno,
//!         timestamp: u32::from(seqno) * 960,
//!         ..Default::default()
//!     };
//!     let packet = Packet { header, payload: Bytes::from_static(&[0xf8, 0xff, 0xfe]) };
//!     if stream.write_rtp(0, &packet)? == Action::RequestKeyframe {
//!         // Send the publisher a PLI (only ever asked for video).
//!     }
//! }
//! stream.close()?;
//!
//! let file = fs::read_dir(root.join("test"))?.next().ok_or("no file")??;
//! assert!(file.file_name().to_string_lossy().ends_with("-user.webm"));
//! fs::remove_dir_all(&root)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
#![forbid(unsafe_code)]

mod codecs;
mod recorder;
mod samplebuilder;
mod stream_recorder;
mod webm;

pub use recorder::{Kind, Recorder, TrackSpec};
/// The RTP packet type, the same as `rtc::rtp::Packet`.
pub use rtc_rtp::Packet;
pub use stream_recorder::{Action, StreamRecorder};
