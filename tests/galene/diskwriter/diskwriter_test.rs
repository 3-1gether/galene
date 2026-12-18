// Port of galene/diskwriter/diskwriter_test.go. Do not modify: see tests/galene/README.md.

use super::*;

use std::time::SystemTime;

use galene_rtputil::rtptime;

#[test]
fn test_sanitise() {
    let tests = [
        ("Alas", "Alas"),
        (", poor Horatio", ", poor Horatio"),
        ("I/knew\\him/well", "I-slash-knew-backslash-him-slash-well"),
    ];

    for (a, b) in tests {
        let c = sanitise(a);
        if c != b {
            panic!("sanitise({a}): got {c}, expected {b}");
        }
    }
}

// Go's time.Now() carries both a monotonic and a wall-clock reading; here
// the local timeline is an Instant and NTP times come from a SystemTime.
fn time_now() -> (Instant, SystemTime) {
    (Instant::now(), SystemTime::now())
}

// &diskConn{tracks: []*diskTrack{{}}}; Go passes the clock rate (100) to
// setOrigin and setTimeOffset, Rust takes it from the track.
fn disk_conn() -> StreamRecorder {
    let spec = TrackSpec {
        kind: Kind::Audio,
        mime_type: "audio/opus".into(),
        clock_rate: 100,
        channels: 2,
        fmtp: String::new(),
    };
    StreamRecorder::new(PathBuf::new(), "", &[spec]).unwrap()
}

// |now - NTPToTime(ntp)|
fn abs_delta(now: SystemTime, ntp: u64) -> Duration {
    match now.duration_since(rtptime::ntp_to_time(ntp)) {
        Ok(d) => d,
        Err(e) => e.duration(),
    }
}

#[test]
fn test_adjust_origin_local_now() {
    let (now, _) = time_now();

    let mut c = disk_conn();
    c.set_origin(0, 132, now);

    if c.origin_local != Some(now) {
        panic!("Expected {now:?}, got {:?}", c.origin_local);
    }

    if c.origin_remote != 0 {
        panic!("Expected 0, got {}", c.origin_remote);
    }

    if c.tracks[0].origin != Some(132) {
        panic!("Expected 132, got {:?}", c.tracks[0].origin);
    }
}

#[test]
fn test_adjust_origin_local_earlier() {
    let (now, _) = time_now();
    let earlier = now - Duration::from_secs(1);

    let mut c = disk_conn();
    c.origin_local = Some(earlier);
    c.set_origin(0, 132, now);

    if c.origin_local != Some(earlier) {
        panic!("Expected {earlier:?}, got {:?}", c.origin_local);
    }

    if c.origin_remote != 0 {
        panic!("Expected 0, got {}", c.origin_remote);
    }

    if c.tracks[0].origin != Some(32) {
        panic!("Expected 32, got {:?}", c.tracks[0].origin);
    }
}

#[test]
fn test_adjust_origin_local_later() {
    let (now, _) = time_now();
    let later = now + Duration::from_secs(1);

    let mut c = disk_conn();
    c.origin_local = Some(later);
    c.set_origin(0, 32, now);

    if c.origin_local != Some(later) {
        panic!("Expected {later:?}, got {:?}", c.origin_local);
    }

    if c.origin_remote != 0 {
        panic!("Expected 0, got {}", c.origin_remote);
    }

    if c.tracks[0].origin != Some(132) {
        panic!("Expected 132, got {:?}", c.tracks[0].origin);
    }
}

#[test]
fn test_adjust_origin_remote() {
    let (now, now_wall) = time_now();
    let earlier_wall = now_wall - Duration::from_secs(1);

    let mut c = disk_conn();
    c.tracks[0].remote_ntp = rtptime::time_to_ntp(earlier_wall);
    c.tracks[0].remote_rtp = 32;
    c.set_origin(0, 132, now);

    if c.origin_local != Some(now) {
        panic!("Expected {now:?}, got {:?}", c.origin_local);
    }

    let d = abs_delta(now_wall, c.origin_remote);
    if d > Duration::from_millis(1) {
        panic!(
            "Expected {}, got {} (delta {d:?})",
            rtptime::time_to_ntp(now_wall),
            c.origin_remote
        );
    }

    if c.tracks[0].origin != Some(132) {
        panic!("Expected 132, got {:?}", c.tracks[0].origin);
    }
}

#[test]
fn test_adjust_origin_local_remote() {
    let (now, now_wall) = time_now();
    let earlier_wall = now_wall - Duration::from_secs(1);

    let mut c = disk_conn();
    c.set_origin(0, 132, now);

    c.set_track_time_offset(0, rtptime::time_to_ntp(earlier_wall), 32);

    c.set_origin(0, 132, now);

    if c.origin_local != Some(now) {
        panic!("Expected {now:?}, got {:?}", c.origin_local);
    }

    let d = abs_delta(now_wall, c.origin_remote);
    if d > Duration::from_millis(1) {
        panic!(
            "Expected {}, got {} (delta {d:?})",
            rtptime::time_to_ntp(now_wall),
            c.origin_remote
        );
    }

    if c.tracks[0].origin != Some(132) {
        panic!("Expected 132, got {:?}", c.tracks[0].origin);
    }
}
