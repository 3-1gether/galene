//! Builds files from synthetic RTP and checks their structure.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use std::{fs, thread};

use bytes::Bytes;
use galene_diskwriter::{Action, Kind, Recorder, StreamRecorder, TrackSpec};
use rtc_rtp::{Header, Packet};

fn root(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("diskwriter-{name}"));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn spec(mime: &str, clock_rate: u32, channels: u16) -> TrackSpec {
    let kind = if mime.starts_with("audio/") {
        Kind::Audio
    } else {
        Kind::Video
    };
    TrackSpec {
        kind,
        mime_type: mime.into(),
        clock_rate,
        channels,
        fmtp: String::new(),
    }
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "marker is the packet's RTP marker bit, a value"
)]
fn packet(seq: u16, ts: u32, marker: bool, payload: Vec<u8>) -> Packet {
    let header = Header {
        version: 2,
        marker,
        payload_type: 96,
        sequence_number: seq,
        timestamp: ts,
        ssrc: 1,
        ..Default::default()
    };
    Packet {
        header,
        payload: Bytes::from(payload),
    }
}

/// A three-packet VP8 frame; `keyframe` gives its dimensions.
fn vp8_frame(seq: u16, ts: u32, keyframe: Option<(u16, u16)>) -> Vec<Packet> {
    let mut first = vec![0x10]; // S=1, PID=0
    match keyframe {
        Some((w, h)) => {
            first.extend([0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a]);
            first.extend(w.to_le_bytes());
            first.extend(h.to_le_bytes());
        }
        None => first.extend([0x11, 0x02, 0x00]),
    }
    first.extend([0xAA; 50]);
    vec![
        packet(seq, ts, false, first),
        packet(
            seq.wrapping_add(1),
            ts,
            false,
            [&[0u8][..], &[0xBB; 50]].concat(),
        ),
        packet(
            seq.wrapping_add(2),
            ts,
            true,
            [&[0u8][..], &[0xCC; 50]].concat(),
        ),
    ]
}

fn opus(seq: u16, ts: u32) -> Packet {
    packet(seq, ts, false, [&[0xF8u8][..], &[0x55; 40]].concat())
}

#[derive(Debug, Default)]
struct Parsed {
    doc_type: String,
    codecs: Vec<String>,
    width: u64,
    height: u64,
    opus_head: bool,
    duration: Option<f64>,
    /// (track number, time in ms, keyframe).
    blocks: Vec<(u8, i64, bool)>,
}

/// Walks the file, descending into master elements (possibly of unknown
/// size) and recording the leaves the tests look at.
fn parse(buf: &[u8]) -> Parsed {
    const MASTERS: [u64; 8] = [
        0x1A45DFA3, 0x18538067, 0x1549A966, 0x1654AE6B, 0xAE, 0xE0, 0xE1, 0x1F43B675,
    ];
    /// A big-endian number from its first byte and the rest.
    fn be(first: u8, rest: &[u8]) -> u64 {
        rest.iter()
            .fold(u64::from(first), |v, &b| v << 8 | u64::from(b))
    }
    /// The element ID at `pos`, its length marker kept, and its length.
    fn id(buf: &[u8], pos: usize) -> (u64, usize) {
        let len = buf[pos].leading_zeros() as usize + 1;
        (be(buf[pos], &buf[pos + 1..pos + len]), len)
    }
    /// The element size at `pos`, its length marker dropped, and its length.
    fn size(buf: &[u8], pos: usize) -> (u64, usize) {
        let len = buf[pos].leading_zeros() as usize + 1;
        let first = buf[pos] & (0xFFu16 >> len) as u8;
        (be(first, &buf[pos + 1..pos + len]), len)
    }
    let uint = |d: &[u8]| d.iter().fold(0u64, |v, &b| v << 8 | u64::from(b));
    let mut p = Parsed::default();
    let (mut pos, mut cluster) = (0, 0);
    while pos < buf.len() {
        let (id, n) = id(buf, pos);
        pos += n;
        let (size, n) = size(buf, pos);
        pos += n;
        if MASTERS.contains(&id) {
            continue;
        }
        let d = &buf[pos..pos + size as usize];
        pos += size as usize;
        match id {
            0x4282 => p.doc_type = String::from_utf8(d.to_vec()).unwrap(),
            0x86 => p.codecs.push(String::from_utf8(d.to_vec()).unwrap()),
            0x63A2 => p.opus_head = d.starts_with(b"OpusHead") && d.len() == 19,
            0xB0 => p.width = uint(d),
            0xBA => p.height = uint(d),
            0x4489 => p.duration = Some(f64::from_be_bytes(d.try_into().unwrap())),
            0xE7 => cluster = uint(d) as i64,
            0xA3 => {
                let rel = i16::from_be_bytes([d[1], d[2]]);
                p.blocks
                    .push((d[0] & 0x7F, cluster + i64::from(rel), d[3] & 0x80 != 0));
            }
            _ => {}
        }
    }
    p
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    // "x.webm" was created before "x-01.webm"
    v.sort_by_key(|p| (p.as_os_str().len(), p.clone()));
    v
}

fn times(p: &Parsed, track: u8) -> Vec<i64> {
    p.blocks
        .iter()
        .filter(|b| b.0 == track)
        .map(|b| b.1)
        .collect()
}

fn increasing(v: &[i64]) -> bool {
    v.windows(2).all(|w| w[0] < w[1])
}

/// Runs ffprobe, if installed, and returns its "key=value" output.
fn ffprobe(file: &Path) -> Option<String> {
    let out = Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-show_entries",
            "stream=codec_name,width,height:format=duration",
        ])
        .args(["-of", "default=nw=1"])
        .arg(file)
        .output()
        .ok()?;
    assert!(
        out.status.success(),
        "ffprobe: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(String::from_utf8(out.stdout).unwrap())
}

fn feed(s: &mut StreamRecorder, packets: &[(usize, Packet)]) -> Vec<Action> {
    packets
        .iter()
        .map(|(i, p)| s.write_rtp(*i, p).unwrap())
        .collect()
}

/// Five seconds of VP8 at 30fps and Opus at 50pps, with sequence numbers
/// and timestamps that wrap around, a lost packet in each track, some
/// reordering and a duplicate.
#[test]
fn vp8_opus_with_loss_and_reorder() {
    let dir = root("vp8-opus");
    let rec = Recorder::new(dir.clone());
    // the caller's order differs from the file's (audio first)
    let mut s = rec
        .open(
            "test/sub",
            "jch/x",
            &[spec("video/VP8", 90000, 0), spec("audio/opus", 48000, 2)],
        )
        .unwrap();
    assert!(s.warnings().is_empty());

    let mut events: Vec<(u32, usize, Packet)> = vec![];
    let (vseq, vts) = (65000u16, u32::MAX - 90000);
    for k in 0..150u32 {
        let kf = (k % 60 == 0).then_some((640, 480));
        for (j, p) in vp8_frame(
            vseq.wrapping_add(3 * k as u16),
            vts.wrapping_add(3000 * k),
            kf,
        )
        .into_iter()
        .enumerate()
        {
            if !(k == 40 && j == 1) {
                events.push((k * 100 / 3, 0, p));
            }
        }
    }
    let (aseq, ats) = (65530u16, u32::MAX - 96000);
    for k in 0..250u32 {
        if k != 100 {
            events.push((
                k * 20,
                1,
                opus(aseq.wrapping_add(k as u16), ats.wrapping_add(960 * k)),
            ));
        }
    }
    events.sort_by_key(|e| e.0);
    let mut packets: Vec<(usize, Packet)> = events.into_iter().map(|(_, i, p)| (i, p)).collect();
    for i in [10, 51, 200, 333, 500] {
        packets.swap(i, i + 1);
    }
    packets.insert(77, packets[70].clone());

    let actions = feed(&mut s, &packets);
    assert!(actions.iter().all(|a| *a == Action::None));
    s.close().unwrap();

    let dir = dir.join("test/sub");
    let files = files(&dir);
    assert_eq!(files.len(), 1);
    let name = files[0].file_name().unwrap().to_str().unwrap();
    assert!(name.ends_with("-jch-slash-x.webm"), "{name}");
    assert_eq!(
        name.len(),
        "2006-01-02T15:04:05.000-jch-slash-x.webm".len(),
        "{name}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&files[0]).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    let p = parse(&fs::read(&files[0]).unwrap());
    assert_eq!(p.doc_type, "webm");
    assert_eq!(p.codecs, ["A_OPUS", "V_VP8"]);
    assert!(p.opus_head);
    assert_eq!((p.width, p.height), (640, 480));

    let video = times(&p, 2);
    assert_eq!(video.len(), 149, "the frame with a lost packet is dropped");
    assert!(increasing(&video));
    assert_eq!(video[0], 0);
    assert_eq!(*video.last().unwrap(), 4966);
    let keys: Vec<i64> = p
        .blocks
        .iter()
        .filter(|b| b.0 == 2 && b.2)
        .map(|b| b.1)
        .collect();
    assert_eq!(keys, [0, 2000, 4000]);

    let audio = times(&p, 1);
    assert_eq!(audio.len(), 249);
    assert!(increasing(&audio));
    assert!(audio[0] <= 2 && *audio.last().unwrap() >= 4978, "{audio:?}");
    assert!(
        p.blocks.iter().filter(|b| b.0 == 1).all(|b| b.2),
        "audio blocks are keyframes"
    );

    let duration = p.duration.unwrap();
    assert!((4966.0..5000.0).contains(&duration), "{duration}");

    if let Some(out) = ffprobe(&files[0]) {
        assert!(out.contains("codec_name=opus"), "{out}");
        assert!(out.contains("codec_name=vp8"), "{out}");
        assert!(
            out.contains("width=640") && out.contains("height=480"),
            "{out}"
        );
        let d: f64 = out
            .lines()
            .find_map(|l| l.strip_prefix("duration="))
            .unwrap()
            .parse()
            .unwrap();
        assert!((4.9..5.1).contains(&d), "{out}");
    }
}

#[test]
fn audio_only() {
    let dir = root("audio");
    let mut s = Recorder::new(dir.clone())
        .open(
            "g",
            "",
            &[spec("audio/opus", 48000, 2), spec("video/AV1", 90000, 0)],
        )
        .unwrap();
    assert_eq!(s.warnings(), ["Unknown codec, video/AV1, not recording"]);
    let packets: Vec<_> = (0..100u16)
        .map(|k| (0, opus(k, 1000 + 960 * u32::from(k))))
        .collect();
    assert!(feed(&mut s, &packets).iter().all(|a| *a == Action::None));
    // a packet for the ignored track
    assert_eq!(s.write_rtp(1, &opus(0, 0)).unwrap(), Action::None);
    s.close().unwrap();

    let files = files(&dir.join("g"));
    assert_eq!(files.len(), 1);
    let name = files[0].file_name().unwrap().to_str().unwrap();
    assert_eq!(name.len(), "2006-01-02T15:04:05.000.webm".len(), "{name}");
    let p = parse(&fs::read(&files[0]).unwrap());
    assert_eq!(p.codecs, ["A_OPUS"]);
    let audio = times(&p, 1);
    assert_eq!(audio.len(), 100);
    assert_eq!((audio[0], audio[99]), (0, 1980));
    if let Some(out) = ffprobe(&files[0]) {
        assert!(out.contains("codec_name=opus"), "{out}");
    }
}

/// Recording starts at a keyframe, asking for one (rate-limited) until then.
#[test]
fn waits_for_keyframe() {
    let dir = root("keyframe");
    let mut s = Recorder::new(dir.clone())
        .open("g", "u", &[spec("video/vp8", 90000, 0)])
        .unwrap();
    let mut packets = vp8_frame(0, 0, None);
    packets.extend(vp8_frame(3, 3000, None));
    let actions: Vec<_> = packets.iter().map(|p| s.write_rtp(0, p).unwrap()).collect();
    assert_eq!(actions[0], Action::RequestKeyframe);
    assert!(actions[1..].iter().all(|a| *a == Action::None));
    assert!(
        files(&dir.join("g")).is_empty(),
        "no file before the first keyframe"
    );

    for (k, p) in (2..5u16)
        .flat_map(|k| vp8_frame(3 * k, 3000 * u32::from(k), (k == 2).then_some((320, 240))))
        .enumerate()
    {
        assert_eq!(s.write_rtp(0, &p).unwrap(), Action::None, "packet {k}");
    }
    // a jump of 300 packets asks for a keyframe again, once the rate limit allows
    thread::sleep(Duration::from_millis(510));
    let jump = vp8_frame(900, 30000, None);
    let actions: Vec<_> = jump.iter().map(|p| s.write_rtp(0, p).unwrap()).collect();
    assert_eq!(actions[0], Action::RequestKeyframe);
    s.close().unwrap();

    let files = files(&dir.join("g"));
    assert_eq!(files.len(), 1);
    let p = parse(&fs::read(&files[0]).unwrap());
    assert_eq!(
        p.blocks,
        [
            (1, 0, true),
            (1, 33, false),
            (1, 66, false),
            (1, 266, false)
        ]
    );
}

/// A keyframe with new dimensions starts a new file at that keyframe.
#[test]
fn geometry_change() {
    let dir = root("geometry");
    let mut s = Recorder::new(dir.clone())
        .open("g", "u", &[spec("video/vp8", 90000, 0)])
        .unwrap();
    for k in 0..20u16 {
        let dims = match k {
            0 | 5 => Some((640, 480)),
            10 => Some((320, 180)),
            _ => None,
        };
        for p in vp8_frame(3 * k, 3000 * u32::from(k), dims) {
            assert_eq!(s.write_rtp(0, &p).unwrap(), Action::None);
        }
    }
    s.close().unwrap();

    let files = files(&dir.join("g"));
    assert_eq!(files.len(), 2, "{files:?}");
    let (a, b) = (
        parse(&fs::read(&files[0]).unwrap()),
        parse(&fs::read(&files[1]).unwrap()),
    );
    assert_eq!((a.width, a.height, a.blocks.len()), (640, 480, 10));
    assert_eq!((b.width, b.height, b.blocks.len()), (320, 180, 10));
    assert_eq!(b.blocks[0], (1, 0, true));
    assert_eq!(b.blocks[9].1, 300);
}

/// Sender reports saying that audio was captured 500ms after the video
/// shift the audio by 500ms, although both arrive together.
#[test]
fn sender_report_sync() {
    let dir = root("sync");
    let mut s = Recorder::new(dir.clone())
        .open(
            "g",
            "u",
            &[spec("audio/opus", 48000, 2), spec("video/vp8", 90000, 0)],
        )
        .unwrap();
    let ntp = 3_900_000_000u64 << 32;
    s.set_time_offset(0, ntp + (1 << 31), 5000); // audio 5000 is at ntp + 0.5s
    s.set_time_offset(1, ntp, 7000); // video 7000 is at ntp
    let mut packets = vec![];
    for k in 0..30u32 {
        packets.extend(
            vp8_frame(3 * k as u16, 7000 + 3000 * k, (k == 0).then_some((64, 64)))
                .into_iter()
                .map(|p| (1, p)),
        );
        packets.push((0, opus(k as u16, 5000 + 960 * k)));
    }
    feed(&mut s, &packets);
    s.close().unwrap();

    let p = parse(&fs::read(&files(&dir.join("g"))[0]).unwrap());
    assert_eq!(times(&p, 2)[0], 0);
    assert_eq!(times(&p, 1)[0], 500);
}

#[test]
fn h264_is_matroska() {
    let dir = root("h264");
    let mut s = Recorder::new(dir.clone())
        .open("g", "u", &[spec("video/H264", 90000, 0)])
        .unwrap();
    let mut seq = 0;
    for k in 0..10u32 {
        let nalus: Vec<(u8, bool)> = if k == 0 {
            vec![(0x67, false), (0x68, false), (0x65, true)]
        } else {
            vec![(0x41, true)]
        };
        for (nalu, marker) in nalus {
            assert_eq!(
                s.write_rtp(0, &packet(seq, 3000 * k, marker, vec![nalu, 1, 2, 3]))
                    .unwrap(),
                Action::None
            );
            seq += 1;
        }
    }
    s.close().unwrap();

    let files = files(&dir.join("g"));
    assert!(files[0].to_str().unwrap().ends_with("-u.mkv"));
    let p = parse(&fs::read(&files[0]).unwrap());
    assert_eq!(
        (p.doc_type.as_str(), p.codecs[0].as_str()),
        ("matroska", "V_MPEG4/ISO/AVC")
    );
    assert_eq!(p.blocks.len(), 10);
    assert!(p.blocks[0].2);
}

#[test]
fn bad_input() {
    let rec = Recorder::new(root("bad"));
    for group in ["", "..", "a/../b", "/abs", "./a"] {
        assert!(
            rec.open(group, "u", &[spec("audio/opus", 48000, 2)])
                .is_err(),
            "{group:?}"
        );
    }
    assert!(rec.open("g", "u", &[spec("video/AV1", 90000, 0)]).is_err());
    assert!(rec.open("g", "u", &[spec("audio/opus", 0, 2)]).is_err());
}

/// Random packets must not panic, whatever the codec.
#[test]
fn garbage() {
    let mut seed = 0x2545F4914F6CDD1Du64;
    let mut rand = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let dir = root("garbage");
    for (n, mime) in ["video/vp8", "video/vp9", "video/h264"].iter().enumerate() {
        let mut s = Recorder::new(dir.clone())
            .open(
                &format!("g{n}"),
                "u",
                &[spec(mime, 90000, 0), spec("audio/opus", 48000, 2)],
            )
            .unwrap();
        let (mut seq, mut ts) = (0u16, 0u32);
        for _ in 0..20000 {
            let r = rand();
            // mostly small steps, sometimes wild jumps
            seq = if r % 50 == 0 {
                r as u16
            } else {
                seq.wrapping_add((r >> 8) as u16 % 4)
            };
            ts = if r % 70 == 1 {
                (r >> 16) as u32
            } else {
                ts.wrapping_add((r >> 24) as u32 % 4000)
            };
            let len = (r >> 32) as usize % 40;
            let mut payload: Vec<u8> = (0..len).map(|_| rand() as u8).collect();
            if r % 5 == 0 && !payload.is_empty() {
                payload[0] = [0x10, 0x90, 0x88, 0x8A, 0x67, 0x7C, 0x18][(r >> 40) as usize % 7];
            }
            let _ = s.write_rtp(
                (r >> 48) as usize % 3,
                &packet(seq, ts, r & 1 << 60 != 0, payload),
            );
            if r % 100 == 0 {
                s.set_time_offset((r >> 8) as usize % 2, rand(), rand() as u32);
            }
        }
        s.close().unwrap();
    }
}
