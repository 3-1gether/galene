//! The recordings directory, and what to record in it.

use std::fs::DirBuilder;
use std::io;
use std::path::{Component, Path, PathBuf};

use jiff::tz::TimeZone;

use crate::StreamRecorder;

/// The kind of a track.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// An audio track.
    Audio,
    /// A video track.
    Video,
}

/// The negotiated codec of a published track.
#[derive(Clone, Debug)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a track's codec parameters, as SDP gives them; callers fill them in"
)]
pub struct TrackSpec {
    /// Informational: as in Galène, the codec (and so the kind) is taken
    /// from `mime_type`.
    pub kind: Kind,
    /// The codec, e.g. "video/VP8" or "audio/opus" (case-insensitive).
    /// Opus, VP8, VP9 and H.264 are recorded; other codecs are ignored.
    pub mime_type: String,
    /// The RTP clock rate.
    pub clock_rate: u32,
    /// The number of audio channels (2 for Opus).
    pub channels: u16,
    /// Informational: the SDP format parameters.
    pub fmtp: String,
}

/// Owns the recordings root directory.
#[derive(Clone, Debug)]
pub struct Recorder {
    root: PathBuf,
}

impl Recorder {
    /// A recorder writing under `root` (Galène's `-recordings` directory).
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        // The first local-time lookup loads the time zone (about a millisecond): here, not when a
        // file opens between two packets, whose arrival times date them.
        let _ = TimeZone::system();
        Recorder { root }
    }

    /// Starts recording one published stream of `username` in `group`.
    ///
    /// At most one Opus track and one video track are recorded, the first
    /// of each in `tracks`; pass the highest simulcast layer only.  The
    /// indices of `tracks` are the ones to use with the returned recorder.
    /// The group's directory is created (mode 0700 on Unix) if need be; the
    /// file only once there is something to write.
    ///
    /// # Errors
    ///
    /// An error of kind [`io::ErrorKind::InvalidInput`] if `group` is empty
    /// or not a relative path of plain names (no `..`); another if no track
    /// can be recorded (Opus, VP8, VP9 or H.264 with a clock rate) or the
    /// group's directory can't be created.
    pub fn open(
        &self,
        group: &str,
        username: &str,
        tracks: &[TrackSpec],
    ) -> io::Result<StreamRecorder> {
        if group.is_empty()
            || Path::new(group)
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bad group name",
            ));
        }
        let dir = self.root.join(group);
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
        StreamRecorder::new(dir, username, tracks)
    }
}
