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
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod codecs;
mod samplebuilder;
mod webm;

use std::collections::VecDeque;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use codecs::Codec;
use samplebuilder::{Pkt, SampleBuilder};
use webm::Muxer;

/// The RTP packet type, the same as `rtc::rtp::Packet`.
pub use rtc_rtp::Packet;

const AUDIO_MAX_LATE: u16 = 32;
const VIDEO_MAX_LATE: u16 = 256;

/// The kind of a track.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An audio track.
    Audio,
    /// A video track.
    Video,
}

/// The negotiated codec of a published track.
#[derive(Clone, Debug)]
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

/// What the caller should do after [`StreamRecorder::write_rtp`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Action {
    /// Nothing.
    None,
    /// Send the publisher a PLI for this (video) track.  Already limited
    /// to one every 500ms.
    RequestKeyframe,
}

/// Owns the recordings root directory.
#[derive(Clone, Debug)]
pub struct Recorder {
    root: PathBuf,
}

impl Recorder {
    /// A recorder writing under `root` (Galène's `-recordings` directory).
    pub fn new(root: PathBuf) -> Self {
        // The first local-time lookup loads the time zone (about a millisecond): here, not when a
        // file opens between two packets, whose arrival times date them.
        let _ = jiff::tz::TimeZone::system();
        Recorder { root }
    }

    /// Starts recording one published stream of `username` in `group`.
    ///
    /// At most one Opus track and one video track are recorded, the first
    /// of each in `tracks`; pass the highest simulcast layer only.  The
    /// indices of `tracks` are the ones to use with the returned recorder.
    /// Fails if no track can be recorded, if the group name is not a
    /// relative path, or if its directory cannot be created.
    pub fn open(
        &self,
        group: &str,
        username: &str,
        tracks: Vec<TrackSpec>,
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
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir)?;
        StreamRecorder::new(dir, username, &tracks)
    }
}

#[derive(Clone, Copy)]
struct SavedKeyframe {
    ts: u32,
    width: u32,
    height: u32,
}

struct Track {
    codec: Codec,
    clock_rate: u32,
    channels: u16,
    builder: SampleBuilder,
    last_seqno: Option<u16>,
    /// The RTP timestamp of time 0 in the file.
    origin: Option<u32>,
    /// The last sender report, remote_ntp == 0 if none.
    remote_ntp: u64,
    remote_rtp: u32,
    kf_requested: Option<Instant>,
    last_kf: Option<Instant>,
    /// Recent keyframes; Galène keeps only the last one, which loses the
    /// keyframe flag of frames held back by a gap.
    saved_kfs: VecDeque<SavedKeyframe>,
}

impl Track {
    fn new(codec: Codec, clock_rate: u32, channels: u16) -> Self {
        let max_late = if codec.is_video() {
            VIDEO_MAX_LATE
        } else {
            AUDIO_MAX_LATE
        };
        Track {
            codec,
            clock_rate,
            channels,
            builder: SampleBuilder::new(max_late, codec),
            last_seqno: None,
            origin: None,
            remote_ntp: 0,
            remote_rtp: 0,
            kf_requested: None,
            last_kf: None,
            saved_kfs: VecDeque::new(),
        }
    }
}

/// Records one published stream (Galène's `diskConn`).
///
/// Not thread-safe by itself: put it behind a mutex if packets of its
/// tracks arrive on different tasks.  Writing does blocking file I/O.
/// Dropping it closes it, ignoring errors.
pub struct StreamRecorder {
    dir: PathBuf,
    username: String,
    has_video: bool,
    /// Caller's track index to index in `tracks`.
    map: Vec<Option<usize>>,
    /// The recorded tracks, audio first; track i is number i+1 in the file.
    tracks: Vec<Track>,
    mux: Option<Muxer>,
    width: u32,
    height: u32,
    /// The local time of time 0 in the file.
    origin_local: Option<Instant>,
    /// The sender's NTP time of time 0 in the file, 0 if unknown.
    origin_remote: u64,
    warnings: Vec<String>,
}

impl StreamRecorder {
    fn new(dir: PathBuf, username: &str, specs: &[TrackSpec]) -> io::Result<Self> {
        let mut warnings = Vec::new();
        let (mut audio, mut video) = (None, None);
        for (i, spec) in specs.iter().enumerate() {
            match Codec::from_mime(&spec.mime_type).filter(|_| spec.clock_rate > 0) {
                Some(Codec::Opus) if audio.is_some() => {
                    warnings.push("Multiple audio tracks, recording just one".into())
                }
                Some(Codec::Opus) => audio = Some((i, Codec::Opus)),
                Some(_) if video.is_some() => {
                    warnings.push("Multiple video tracks, recording just one".into())
                }
                Some(c) => video = Some((i, c)),
                None => warnings.push(format!("Unknown codec, {}, not recording", spec.mime_type)),
            }
        }
        if audio.is_none() && video.is_none() {
            return Err(io::Error::other("no usable tracks found"));
        }
        let mut map = vec![None; specs.len()];
        let mut tracks = Vec::new();
        for (i, codec) in [audio, video].into_iter().flatten() {
            map[i] = Some(tracks.len());
            tracks.push(Track::new(codec, specs[i].clock_rate, specs[i].channels));
        }
        Ok(StreamRecorder {
            dir,
            username: username.to_owned(),
            has_video: video.is_some(),
            map,
            tracks,
            mux: None,
            width: 0,
            height: 0,
            origin_local: None,
            origin_remote: 0,
            warnings,
        })
    }

    /// Problems found by [`Recorder::open`] that did not prevent recording,
    /// to be shown to the group operators as Galène does.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Records one RTP packet received on track `index`.  Packets may be
    /// lost, duplicated or out of order.  Errors are file creation or write
    /// errors; recording carries on with the next packet.  Galène reports
    /// them to the group operators at most once every 10 seconds.
    pub fn write_rtp(&mut self, index: usize, packet: &Packet) -> io::Result<Action> {
        let Some(&Some(i)) = self.map.get(index) else {
            return Ok(Action::None);
        };
        let now = Instant::now();
        let seqno = packet.header.sequence_number;
        let t = &mut self.tracks[i];
        let mut want_kf = false;
        match t.last_seqno {
            Some(last) if seqno.wrapping_sub(last) & 0x8000 == 0 => {
                // shortcut: Go also refetches the skipped packets from the
                // packet cache; here the caller hands over all it has.
                want_kf = seqno.wrapping_sub(last) >= 256;
                t.last_seqno = Some(seqno);
            }
            Some(last) => {
                if last.wrapping_sub(seqno) >= 512 {
                    t.last_seqno = None;
                    want_kf = true;
                }
            }
            None => t.last_seqno = Some(seqno),
        }
        let pkt = Pkt {
            seq: seqno,
            ts: packet.header.timestamp,
            marker: packet.header.marker,
            payload: packet.payload.clone(),
        };
        want_kf |= self.write_packet(i, pkt, now)?;

        let t = &mut self.tracks[i];
        if want_kf
            && t.codec.is_video()
            && t.kf_requested
                .is_none_or(|r| now - r > Duration::from_millis(500))
        {
            t.kf_requested = Some(now);
            return Ok(Action::RequestKeyframe);
        }
        Ok(Action::None)
    }

    /// Records an RTCP sender report of track `index`: RTP time `rtp` is
    /// NTP time `ntp`.  Call it for every sender report, and right after
    /// opening if one was already received.
    pub fn set_time_offset(&mut self, index: usize, ntp: u64, rtp: u32) {
        if let Some(&Some(i)) = self.map.get(index) {
            self.set_track_time_offset(i, ntp, rtp);
        }
    }

    /// Flushes the buffered frames, even those after a gap, and closes the
    /// file.
    pub fn close(mut self) -> io::Result<()> {
        self.finish()
    }

    fn finish(&mut self) -> io::Result<()> {
        let mut res = Ok(());
        for i in 0..self.tracks.len() {
            res = res.and(self.write_buffered(i, true));
        }
        res = res.and(self.close_file());
        self.reset_origins();
        res
    }

    /// Galène's writeRTP.  Returns true if a keyframe is wanted.
    fn write_packet(&mut self, i: usize, p: Pkt, now: Instant) -> io::Result<bool> {
        let mut want_kf = false;
        let t = &mut self.tracks[i];
        if t.codec.is_video() {
            if codecs::keyframe(t.codec, &p.payload) {
                let (width, height) = codecs::keyframe_dimensions(t.codec, &p.payload);
                if t.saved_kfs.len() >= 16 {
                    t.saved_kfs.pop_front();
                }
                t.saved_kfs.push_back(SavedKeyframe {
                    ts: p.ts,
                    width,
                    height,
                });
                t.last_kf = Some(now);
                if t.origin.is_none() {
                    self.set_origin(i, p.ts, now);
                }
            } else if t.last_kf.is_none_or(|k| now - k > Duration::from_secs(4)) {
                want_kf = true;
            }
        }
        if self.tracks[i].origin.is_none() && (!self.has_video || self.origin_local.is_some()) {
            self.set_origin(i, p.ts, now);
        }
        self.tracks[i].builder.push(p);
        self.write_buffered(i, false)?;
        Ok(want_kf)
    }

    /// Writes the complete samples of track `i`; if `force`, also those
    /// behind incomplete ones.
    fn write_buffered(&mut self, i: usize, force: bool) -> io::Result<()> {
        loop {
            let t = &mut self.tracks[i];
            let sample = if force {
                t.builder.force_pop()
            } else {
                t.builder.pop()
            };
            let Some((data, ts)) = sample else {
                return Ok(());
            };
            if let Some(origin) = t.origin
                && (ts.wrapping_sub(origin) as i32) < 0
            {
                if origin.wrapping_sub(ts) < 0x10000 {
                    // late packet before origin, drop
                    continue;
                }
                // we've gone around 2^31 timestamps: start a new file
                self.close_file()?;
                self.reset_origins();
            }

            let t = &self.tracks[i];
            let keyframe = if t.codec.is_video() {
                let kf = t.saved_kfs.iter().rfind(|k| k.ts == ts).copied();
                if let Some(k) = kf {
                    self.init_writer(k.width, k.height, i, ts)?;
                }
                kf.is_some()
            } else {
                if self.mux.is_none() && !self.has_video {
                    self.init_writer(0, 0, i, ts)?;
                }
                true
            };

            let t = &self.tracks[i];
            let Some(mux) = &mut self.mux else { continue };
            let Some(origin) = t.origin else {
                return Ok(());
            };
            let tm = u64::from(ts.wrapping_sub(origin)) * 1000 / u64::from(t.clock_rate);
            mux.write(i, keyframe, tm as i64, data)?;
        }
    }

    /// Opens a file if none is open or the video dimensions changed, making
    /// timestamp `ts` of track `i` time 0 of the new file.
    fn init_writer(&mut self, width: u32, height: u32, i: usize, ts: u32) -> io::Result<()> {
        if self.mux.is_some() {
            if (width, height) == (self.width, self.height) {
                return Ok(());
            }
            // Galène also resets the origins here, which drops this
            // keyframe and everything until the next one; we keep A/V sync
            // and start the new file at this keyframe.
            self.close_file()?;
        }
        self.adjust_origin(i, ts);

        let matroska = self.tracks.iter().any(|t| t.codec == Codec::H264);
        let file = open_disk_file(
            &self.dir,
            &self.username,
            if matroska { "mkv" } else { "webm" },
        )?;
        let entries: Vec<_> = self
            .tracks
            .iter()
            .map(|t| webm::TrackEntry {
                codec: t.codec,
                width,
                height,
                clock_rate: t.clock_rate,
                channels: t.channels,
            })
            .collect();
        self.mux = Some(Muxer::new(
            file,
            if matroska { "matroska" } else { "webm" },
            &entries,
        )?);
        self.width = width;
        self.height = height;
        Ok(())
    }

    fn close_file(&mut self) -> io::Result<()> {
        self.mux.take().map_or(Ok(()), Muxer::finish)
    }

    fn reset_origins(&mut self) {
        self.origin_local = None;
        self.origin_remote = 0;
        for t in &mut self.tracks {
            t.origin = None;
        }
    }

    /// Sets the origin of track `i` after receiving a packet with timestamp
    /// `ts` at local time `now`.
    fn set_origin(&mut self, i: usize, ts: u32, now: Instant) {
        let t = &self.tracks[i];
        let hz = t.clock_rate;
        // the sender's time of `ts`, if it sent a report
        let remote = (t.remote_ntp != 0).then(|| {
            ntp_to_ns(t.remote_ntp)
                + to_duration(i64::from(ts.wrapping_sub(t.remote_rtp) as i32), hz)
        });
        match (self.origin_local, remote) {
            (None, _) => {
                self.tracks[i].origin = Some(ts);
                self.origin_local = Some(now);
                self.origin_remote = remote.map_or(0, ns_to_ntp);
            }
            (Some(_), Some(remote)) if self.origin_remote != 0 => {
                let d = remote - ntp_to_ns(self.origin_remote);
                self.tracks[i].origin = Some(ts.wrapping_sub(from_duration(d, hz) as u32));
            }
            (Some(local), _) => {
                let d = signed_since(now, local);
                self.tracks[i].origin = Some(ts.wrapping_sub(from_duration(d, hz) as u32));
                if let Some(remote) = remote {
                    self.origin_remote = ns_to_ntp(remote - d);
                }
            }
        }
    }

    /// Adjusts the origin of track `i` given a sender report.
    fn set_track_time_offset(&mut self, i: usize, ntp: u64, rtp: u32) {
        let t = &mut self.tracks[i];
        if let Some(origin) = t.origin {
            let local = to_duration(i64::from(rtp.wrapping_sub(origin) as i32), t.clock_rate);
            if self.origin_remote == 0 {
                self.origin_remote = ns_to_ntp(ntp_to_ns(ntp) - local);
            } else {
                let remote = ntp_to_ns(ntp) - ntp_to_ns(self.origin_remote);
                let delta = from_duration(remote - local, t.clock_rate);
                t.origin = Some(origin.wrapping_sub(delta as u32));
            }
        }
        t.remote_ntp = ntp;
        t.remote_rtp = rtp;
    }

    /// Shifts all origins so that the origin of track `i` is `ts`.
    fn adjust_origin(&mut self, i: usize, ts: u32) {
        let t = &self.tracks[i];
        let Some(origin) = t.origin.filter(|&o| o != ts) else {
            return;
        };
        let offset = to_duration(i64::from(ts.wrapping_sub(origin) as i32), t.clock_rate);
        if let Some(local) = self.origin_local {
            let d = Duration::from_nanos(offset.unsigned_abs() as u64);
            let shifted = if offset >= 0 {
                local.checked_add(d)
            } else {
                local.checked_sub(d)
            };
            self.origin_local = Some(shifted.unwrap_or(local));
        }
        if self.origin_remote != 0 {
            self.origin_remote = ns_to_ntp(ntp_to_ns(self.origin_remote) + offset);
        }
        for t in &mut self.tracks {
            if let Some(o) = t.origin {
                t.origin = Some(o.wrapping_add(from_duration(offset, t.clock_rate) as u32));
            }
        }
    }
}

// the caller may move a recorder to another task or thread
const _: fn() = || {
    fn send<T: Send>() {}
    send::<StreamRecorder>();
};

impl Drop for StreamRecorder {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// Makes a string safe to use in a file name.  It need not be injective,
/// since file name collisions are checked.
fn sanitise(s: &str) -> String {
    s.replace('/', "-slash-").replace('\\', "-backslash-")
}

/// Creates a new file named after the local time and `username`.
fn open_disk_file(dir: &Path, username: &str, extension: &str) -> io::Result<File> {
    let mut filename = jiff::ZonedDateTime::now()
        .strftime("%Y-%m-%dT%H:%M:%S%.3f")
        .to_string();
    if !username.is_empty() {
        filename = format!("{filename}-{}", sanitise(username));
    }
    for counter in 0..100 {
        let name = match counter {
            0 => format!("{filename}.{extension}"),
            _ => format!("{filename}-{counter:02}.{extension}"),
        };
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        match options.open(dir.join(name)) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            res => return res,
        }
    }
    Err(io::Error::other("couldn't create file"))
}

// The parts of Galène's rtptime package used here; durations are in
// nanoseconds.

const NS_PER_SEC: i128 = 1_000_000_000;

/// Converts a duration into units of 1/hz.
fn from_duration(d: i128, hz: u32) -> i64 {
    (d * i128::from(hz) / NS_PER_SEC) as i64
}

/// Converts units of 1/hz into a duration; hz must not be 0.
fn to_duration(tm: i64, hz: u32) -> i128 {
    i128::from(tm) * NS_PER_SEC / i128::from(hz)
}

/// Converts an NTP time into nanoseconds since the NTP epoch.
fn ntp_to_ns(ntp: u64) -> i128 {
    i128::from(ntp >> 32) * NS_PER_SEC + ((i128::from(ntp & 0xFFFF_FFFF) * NS_PER_SEC) >> 32)
}

/// Converts nanoseconds since the NTP epoch into an NTP time.
fn ns_to_ntp(ns: i128) -> u64 {
    let sec = ns.div_euclid(NS_PER_SEC) as u32;
    let frac = ns.rem_euclid(NS_PER_SEC);
    (u64::from(sec) << 32) + ((frac << 32) / NS_PER_SEC) as u64
}

/// `now - then` in nanoseconds, which may be negative.
fn signed_since(now: Instant, then: Instant) -> i128 {
    match now.checked_duration_since(then) {
        Some(d) => d.as_nanos() as i128,
        None => -(then.duration_since(now).as_nanos() as i128),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_sanitise() {
        for (a, b) in [
            ("Alas", "Alas"),
            (", poor Horatio", ", poor Horatio"),
            ("I/knew\\him/well", "I-slash-knew-backslash-him-slash-well"),
        ] {
            assert_eq!(sanitise(a), b);
        }
    }

    /// A stream with one track at 100Hz, as in Galène's tests.
    fn conn() -> StreamRecorder {
        let spec = TrackSpec {
            kind: Kind::Audio,
            mime_type: "audio/opus".into(),
            clock_rate: 100,
            channels: 2,
            fmtp: String::new(),
        };
        StreamRecorder::new(PathBuf::new(), "", &[spec]).unwrap()
    }

    /// The current wall-clock time in nanoseconds since the NTP epoch.
    fn wall_now() -> i128 {
        let unix = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        unix.as_nanos() as i128 + 2_208_988_800 * NS_PER_SEC
    }

    fn assert_near_now(ntp: u64) {
        let d = wall_now() - ntp_to_ns(ntp);
        assert!(d.abs() < 1_000_000, "{d}ns away from now");
    }

    #[test]
    fn adjust_origin_local_now() {
        let now = Instant::now();
        let mut c = conn();
        c.set_origin(0, 132, now);
        assert_eq!(c.origin_local, Some(now));
        assert_eq!(c.origin_remote, 0);
        assert_eq!(c.tracks[0].origin, Some(132));
    }

    #[test]
    fn adjust_origin_local_earlier() {
        let now = Instant::now() + Duration::from_secs(1);
        let earlier = now - Duration::from_secs(1);
        let mut c = conn();
        c.origin_local = Some(earlier);
        c.set_origin(0, 132, now);
        assert_eq!(c.origin_local, Some(earlier));
        assert_eq!(c.origin_remote, 0);
        assert_eq!(c.tracks[0].origin, Some(32));
    }

    #[test]
    fn adjust_origin_local_later() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let mut c = conn();
        c.origin_local = Some(later);
        c.set_origin(0, 32, now);
        assert_eq!(c.origin_local, Some(later));
        assert_eq!(c.origin_remote, 0);
        assert_eq!(c.tracks[0].origin, Some(132));
    }

    #[test]
    fn adjust_origin_remote() {
        let now = Instant::now();
        let mut c = conn();
        c.tracks[0].remote_ntp = ns_to_ntp(wall_now() - NS_PER_SEC);
        c.tracks[0].remote_rtp = 32;
        c.set_origin(0, 132, now);
        assert_eq!(c.origin_local, Some(now));
        assert_near_now(c.origin_remote);
        assert_eq!(c.tracks[0].origin, Some(132));
    }

    #[test]
    fn adjust_origin_local_remote() {
        let now = Instant::now();
        let mut c = conn();
        c.set_origin(0, 132, now);
        c.set_track_time_offset(0, ns_to_ntp(wall_now() - NS_PER_SEC), 32);
        c.set_origin(0, 132, now);
        assert_eq!(c.origin_local, Some(now));
        assert_near_now(c.origin_remote);
        assert_eq!(c.tracks[0].origin, Some(132));
    }

    #[test]
    fn duration() {
        assert_eq!(from_duration(NS_PER_SEC, 48000), 48000);
        assert_eq!(from_duration(-NS_PER_SEC, 48000), -48000);
        assert_eq!(to_duration(48000, 48000), NS_PER_SEC);
        assert_eq!(to_duration(-48000, 48000), -NS_PER_SEC);
    }

    #[test]
    fn ntp() {
        let now = wall_now();
        let ntp = ns_to_ntp(now);
        assert!((ntp_to_ns(ntp) - now).abs() <= 1);
        assert!(ns_to_ntp(ntp_to_ns(ntp)).abs_diff(ntp) <= 1 << 8);
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/diskwriter/diskwriter_test.rs"]
mod galene_diskwriter_test;
