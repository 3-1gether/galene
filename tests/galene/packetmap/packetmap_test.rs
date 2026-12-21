// Port of galene/packetmap/packetmap_test.go. Do not modify: see tests/galene/README.md.

use super::*;

/// Go's (ok, seqno, pid) triple: the Rust functions return None where Go
/// returns (false, 0, 0).
fn okp(r: Option<(u16, u16)>) -> (bool, u16, u16) {
    match r {
        Some((s, p)) => (true, s, p),
        None => (false, 0, 0),
    }
}

#[test]
fn test_no_drops() {
    let m = Map::default();

    let (ok, s, p) = okp(m.map(42, 1001));
    assert!(
        ok && s == 42 && p == 0,
        "Expected 42, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let (ok, s, p) = okp(m.map(43, 1001));
    assert!(
        ok && s == 43 && p == 0,
        "Expected 43, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let (ok, s, p) = okp(m.map(44, 1002));
    assert!(
        ok && s == 44 && p == 0,
        "Expected 43, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let (ok, s, p) = okp(m.map(40, 1000));
    assert!(
        ok && s == 40 && p == 0,
        "Expected 40, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let i = lock(&m.inner);
    assert!(
        !(!i.entries.is_empty() || i.delta != 0 || i.pid_delta != 0),
        "Expected 0, got {} {} {}",
        i.entries.len(),
        i.delta,
        i.pid_delta
    );
}

#[test]
fn test_reorder() {
    let m = Map::default();

    let (ok, s, p) = okp(m.map(42, 1001));
    assert!(
        ok && s == 42 && p == 0,
        "Expected 42, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let ok = m.drop_packet(43, 1002);
    assert!(ok, "Expected ok");

    let (ok, s, p) = okp(m.map(45, 1003));
    assert!(
        ok && s == 44 && p == 1,
        "Expected 44, 1, got {}, {}, {}",
        ok,
        s,
        p
    );

    let (ok, s, p) = okp(m.map(44, 1003));
    assert!(
        ok && s == 43 && p == 1,
        "Expected 43, 0, got {}, {}, {}",
        ok,
        s,
        p
    );
}

#[test]
fn test_drop() {
    let m = Map::default();
    let pid_delta = || lock(&m.inner).pid_delta;

    let (ok, s, p) = okp(m.map(42, 1001));
    assert!(
        ok && s == 42 && p == 0,
        "Expected 42, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let ok = m.drop_packet(43, 1001);
    assert!(
        ok && pid_delta() == 0,
        "Expected 0, got {}, {}",
        ok,
        pid_delta()
    );

    let (ok, s, p) = okp(m.map(44, 1001));
    assert!(
        ok && s == 43 && p == 0,
        "Expected 43, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let (ok, s, p) = okp(m.map(45, 1002));
    assert!(
        ok && s == 44 && p == 0,
        "Expected 44, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let ok = m.drop_packet(46, 1003);
    assert!(
        ok && pid_delta() == 1,
        "Expected 1, got {}, {}",
        ok,
        pid_delta()
    );

    let (ok, s, p) = okp(m.map(47, 1003));
    assert!(
        ok && s == 45 && p == 1,
        "Expected 45, 1, got {}, {}, {}",
        ok,
        s,
        p
    );

    let ok = m.drop_packet(48, 1003);
    assert!(
        ok && pid_delta() == 1,
        "Expected 1, got {}, {}",
        ok,
        pid_delta()
    );

    let (ok, s, p) = okp(m.map(49, 1003));
    assert!(
        ok && s == 46 && p == 1,
        "Expected 45, 1, got {}, {}, {}",
        ok,
        s,
        p
    );

    let (ok, s, p) = okp(m.map(60, 1007));
    assert!(
        ok && s == 57 && p == 1,
        "Expected 57, 1, got {}, {}, {}",
        ok,
        s,
        p
    );

    let (ok, s, p) = okp(m.map(13, 1000));
    assert!(
        ok && s == 13 && p == 0,
        "Expected 13, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let (ok, s, p) = okp(m.map(44, 1001));
    assert!(
        ok && s == 43 && p == 0,
        "Expected 43, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let (ok, s, p) = okp(m.map(45, 1002));
    assert!(
        ok && s == 44 && p == 0,
        "Expected 44, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let (ok, _s, _p) = okp(m.map(48, 3));
    assert!(!ok, "Expected not ok");

    let (ok, _s, _p) = okp(lock(&m.inner).direct(1000));
    assert!(!ok, "Expected not ok");

    let (ok, s, p) = okp(lock(&m.inner).direct(13));
    assert!(
        ok && s == 13 && p == 0,
        "Expected 13, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let (ok, s, p) = okp(m.reverse(44));
    assert!(
        ok && s == 45 && p == 0,
        "Expected 45, 0, got {} {} {}",
        ok,
        s,
        p
    );
}

#[test]
fn test_wraparound() {
    let m = Map::default();
    let pid_delta = || lock(&m.inner).pid_delta;

    let (ok, s, p) = okp(m.map(0, 0));
    assert!(
        ok && s == 0 && p == 0,
        "Expected 0, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let (ok, s, p) = okp(m.map(1, 0));
    assert!(
        ok && s == 1 && p == 0,
        "Expected 1, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let ok = m.drop_packet(2, 1);
    assert!(
        ok && pid_delta() == 1,
        "Expected 1, got {}, {}",
        ok,
        pid_delta()
    );

    let ok = m.drop_packet(3, 1);
    assert!(
        ok && pid_delta() == 1,
        "Expected 1, got {}, {}",
        ok,
        pid_delta()
    );

    for i in 4..256000i32 {
        let (ok, s, p) = okp(m.map(i as u16, ((i / 2) & 0x7FFF) as u16));
        assert!(
            ok && s == (i - 2) as u16 && p == 1,
            "Expected {}, {}, got {}, {}, {}",
            (i - 2) as u16,
            1,
            ok,
            s,
            p
        );
    }

    let (ok, s, p) = okp(m.map(((256000 & 0xFFFF) + 2) as u16, 1));
    let expect = (256000 & 0xFFFF) as u16;
    assert!(
        ok && s == expect && p == 1,
        "Expected {}, 1, got {}, {}, {}",
        expect,
        ok,
        s,
        p
    );
}

#[test]
fn test_wraparound_drop() {
    let m = Map::default();
    let pid_delta = || lock(&m.inner).pid_delta;

    let (ok, s, p) = okp(m.map(0, 0));
    assert!(
        ok && s == 0 && p == 0,
        "Expected 0, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let (ok, s, p) = okp(m.map(1, 0));
    assert!(
        ok && s == 1 && p == 0,
        "Expected 1, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let ok = m.drop_packet(2, 1);
    assert!(
        ok && pid_delta() == 1,
        "Expected 1, got {}, {}",
        ok,
        pid_delta()
    );

    let ok = m.drop_packet(3, 1);
    assert!(
        ok && pid_delta() == 1,
        "Expected 1, got {}, {}",
        ok,
        pid_delta()
    );

    let mut i = 4i32;
    while i < 256000 {
        let (ok, s, p) = okp(m.map(i as u16, ((i / 2) & 0x7FFF) as u16));
        assert!(
            ok && s == ((i - 1) / 3 * 2) as u16 && p == 1,
            "Expected {}, {}, got {}, {}, {}",
            ((i - 1) / 3 * 2) as u16,
            1,
            ok,
            s,
            p
        );
        let (ok, s, p) = okp(m.map((i + 1) as u16, ((i / 2) & 0x7FFF) as u16));
        assert!(
            ok && s == ((i - 1) / 3 * 2 + 1) as u16 && p == 1,
            "Expected {}, {}, got {}, {}, {}",
            ((i - 1) / 3 * 2 + 1) as u16,
            1,
            ok,
            s,
            p
        );
        let ok = m.drop_packet((i + 2) as u16, ((i / 2) & 0x7FFF) as u16);
        assert!(ok, "Expected ok");
        i += 3;
    }

    let (ok, s, p) = okp(m.map(((256000 & 0xFFFF) + 4) as u16, 0));
    let expect = (((256000 - 1) / 3 * 2 + 4) & 0xFFFF) as u16;
    assert!(
        ok && s == expect && p == 1,
        "Expected {}, 1, got {}, {}, {}",
        expect,
        ok,
        s,
        p
    );
}

#[test]
fn test_reset() {
    let m = Map::default();
    let pid_delta = || lock(&m.inner).pid_delta;

    let (ok, s, p) = okp(m.map(42, 1001));
    assert!(
        ok && s == 42 && p == 0,
        "Expected 42, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let ok = m.drop_packet(43, 1001);
    assert!(
        ok && pid_delta() == 0,
        "Expected 0, got {}, {}",
        ok,
        pid_delta()
    );

    let (ok, s, p) = okp(m.map(44, 1001));
    assert!(
        ok && s == 43 && p == 0,
        "Expected 43, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    let (ok, s, p) = okp(m.map(40000, 2001));
    assert!(
        ok && s == 40000 && p == 0,
        "Expected 32000, 0, got {}, {}, {}",
        ok,
        s,
        p
    );

    {
        let i = lock(&m.inner);
        // Go's `m.entries != nil`: reset() sets entries to nil, and entries
        // is otherwise never empty.
        assert!(!(i.delta != 0 || !i.entries.is_empty()), "Expected reset");
    }

    let (ok, s, p) = okp(m.map(40001, 2001));
    assert!(
        ok && s == 40001 && p == 0,
        "Expected 32001, 0, got {}, {}, {}",
        ok,
        s,
        p
    );
}
