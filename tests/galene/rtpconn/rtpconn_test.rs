// Port of galene/rtpconn/rtpconn_test.go. Do not modify: see tests/galene/README.md.

use super::*;

#[test]
fn test_down_track_atomics() {
    // The shared state of a down track (rtpDownTrack's atomics and bitrates in Go).
    let down = DownStats::default();

    down.set_time_offset(1, 2);
    down.set_rtt(3);
    down.set_sr_time(4, 5);
    down.max_bitrate.set(6);
    down.max_remb_bitrate.set(7);
    let info = LayerInfo {
        sid: 8,
        wanted_sid: 9,
        max_sid: 10,
        tid: 11,
        wanted_tid: 12,
        max_tid: 13,
        limit_sid: true,
    };
    down.set_layer_info(info);
    let (ntp, rtp) = down.get_time_offset();
    let rtt = down.get_rtt();
    let (sr, srntp) = down.get_sr_time();
    let (br, sbr, tbr) = down.get_max_bitrate();
    let info2 = down.get_layer_info();
    assert!(
        ntp == 1
            && rtp == 2
            && rtt == 3
            && sr == 4
            && srntp == 5
            && br == 6
            && sbr == 8
            && tbr == 11,
        "Expected 1 2 3 4 5 6 8 11, got {ntp} {rtp} {rtt} {sr} {srntp} {br} {sbr} {tbr}"
    );
    assert_eq!(info2, info, "Expected {info:?}, got {info2:?}");
}

#[test]
fn test_sadd() {
    let ts: &[(u64, u64, u64)] = &[
        (0, 0, 0),
        (1, 2, 3),
        (!0u64 - 10, 5, !0u64 - 5),
        (!0u64 - 10, 15, !0u64),
    ];
    for &(x, y, z) in ts {
        let s = sadd(x, y);
        assert_eq!(s, z, "{x} + {y}: expected {z}, got {s}");
    }
}
