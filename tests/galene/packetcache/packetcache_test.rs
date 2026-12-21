// Port of galene/packetcache/packetcache_test.go. Do not modify: see tests/galene/README.md.

use super::*;

use std::hash::{BuildHasher, RandomState};

/// Go's math/rand, randomly seeded like Go's top-level functions.
fn rand_u64() -> u64 {
    thread_local! {
        static STATE: std::cell::Cell<u64> = std::cell::Cell::new(RandomState::new().hash_one(0u64) | 1);
    }
    STATE.with(|s| {
        let mut x = s.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.set(x);
        x
    })
}

fn random_buf() -> Vec<u8> {
    let length = (rand_u64() % (BUF_SIZE as u64 - 1)) as usize + 1;
    (0..length).map(|_| rand_u64() as u8).collect()
}

/// Go's `>>` on a uint64: shifting by 64 or more yields 0.
fn shr(v: u64, n: u16) -> u64 {
    v.checked_shr(n.into()).unwrap_or(0)
}

/// Go's `<<` on a uint64: shifting by 64 or more yields 0.
fn shl(v: u64, n: u16) -> u64 {
    v.checked_shl(n.into()).unwrap_or(0)
}

/// pion's rtcp.NackPair.
struct NackPair {
    packet_id: u16,
    lost_packets: u16,
}

impl NackPair {
    fn range(&self, mut f: impl FnMut(u16) -> bool) {
        let more = f(self.packet_id);
        if !more {
            return;
        }
        let mut b = self.lost_packets;
        let mut i = 0u16;
        while b != 0 {
            if b & (1 << i) != 0 {
                b &= !(1 << i);
                let more = f(self.packet_id.wrapping_add(i).wrapping_add(1));
                if !more {
                    return;
                }
            }
            i += 1;
        }
    }

    fn packet_list(&self) -> Vec<u16> {
        let mut out = Vec::with_capacity(17);
        self.range(|seqno| {
            out.push(seqno);
            true
        });
        out
    }
}

#[test]
fn test_cache() {
    let buf1 = random_buf();
    let buf2 = random_buf();
    let cache = Cache::new(16).unwrap();

    let found = cache.last().is_some();
    assert!(!found, "Found in empty cache");

    let (_, i1) = cache.store(13, false, &buf1);
    let (_, i2) = cache.store(17, false, &buf2);

    let last = cache.last();
    let (seqno, found) = (last.unwrap_or(0), last.is_some());
    assert!(found, "Not found");
    assert!(seqno == 17, "Expected {}, got {}", 17, seqno);

    let mut buf = vec![0u8; BUF_SIZE];

    let l = cache.get(13, &mut buf);
    assert!(buf[..usize::from(l)] == buf1[..], "Couldn't get 13");
    let l = cache.get(13, &mut []);
    assert!(l == buf1.len() as u16, "Couldn't retrieve length");
    let l = cache.get_at(13, i1, &mut buf);
    assert!(
        buf[..usize::from(l)] == buf1[..],
        "Couldn't get 13 at {}",
        i1
    );
    let l = cache.get(17, &mut buf);
    assert!(buf[..usize::from(l)] == buf2[..], "Couldn't get 17");
    let l = cache.get_at(17, i2, &mut buf);
    assert!(
        buf[..usize::from(l)] == buf2[..],
        "Couldn't get 17 at {}",
        i2
    );

    let l = cache.get(42, &mut buf);
    assert!(l == 0, "Creation ex nihilo");

    let l = cache.get_at(17, i1, &mut buf);
    assert!(l == 0, "Got 17 at {}", i1);

    let l = cache.get_at(42, i2, &mut buf);
    assert!(l == 0, "Got 42 at {}", i2);
}

#[test]
fn test_cache_overflow() {
    let cache = Cache::new(16).unwrap();

    for i in 0..32 {
        cache.store(i as u16, false, &[i as u8]);
    }

    for i in 0..32 {
        let mut buf = vec![0u8; BUF_SIZE];
        let l = cache.get(i as u16, &mut buf);
        if i < 16 {
            assert!(l == 0, "Creation ex nihilo: {}", i);
        } else {
            assert!(
                l == 1 && buf[0] == i as u8,
                "Expected [{}], got {:?}",
                i,
                &buf[..usize::from(l)]
            );
        }
    }
}

#[test]
fn test_cache_grow() {
    let cache = Cache::new(16).unwrap();

    for i in 0..24 {
        cache.store(i as u16, false, &[i as u8]);
    }

    cache.resize(32);
    for i in 0..32 {
        let mut expected = 0u16;
        if i < 8 {
            expected = (i + 16) as u16;
        }
        if i >= 24 {
            expected = (i - 16) as u16;
        }
        let got = lock(&cache.inner).entries[i].seqno;
        assert!(
            got == expected,
            "At {}, got {}, expected {}",
            i,
            got,
            expected
        );
    }
}

#[test]
fn test_cache_shrink() {
    let cache = Cache::new(16).unwrap();

    for i in 0..24 {
        cache.store(i as u16, false, &[i as u8]);
    }

    cache.resize(12);
    for i in 0..12 {
        let mut expected = (i + 16) as u16;
        if i >= 8 {
            expected = (i + 4) as u16;
        }
        let got = lock(&cache.inner).entries[i].seqno;
        assert!(
            got == expected,
            "At {}, got {}, expected {}",
            i,
            got,
            expected
        );
    }
}

#[test]
fn test_cache_grow_cond() {
    let cache = Cache::new(16).unwrap();
    let len = || lock(&cache.inner).entries.len();
    assert!(len() == 16, "Expected 16, got {}", len());

    let done = cache.resize_cond(17);
    assert!(!done && len() == 16, "Grew cache by 1");

    let done = cache.resize_cond(15);
    assert!(!done && len() == 16, "Shrunk cache by 1");

    let done = cache.resize_cond(32);
    assert!(done && len() == 32, "Didn't grow cache");

    let done = cache.resize_cond(16);
    assert!(done && len() == 16, "Didn't shrink cache");
}

#[test]
fn test_bitmap() {
    let mut value = 0xcdd58f1e035379c0u64;
    let packet = vec![0u8; 1];

    let cache = Cache::new(16).unwrap();

    let mut first = 0u16;
    for i in 0..64u16 {
        if value & shl(1, i) != 0 {
            (first, _) = cache.store(42 + i, false, &packet);
        }
    }

    value = shr(value, first.wrapping_sub(42));
    let bitmap = lock(&cache.inner).bitmap.bitmap;
    assert!(
        value as u32 == bitmap,
        "Got {:b}, expected {:b}",
        bitmap,
        value
    );
}

#[test]
fn test_bitmap_wrap() {
    let mut value = 0xcdd58f1e035379c0u64;
    let packet = vec![0u8; 1];

    let cache = Cache::new(16).unwrap();

    cache.store(0x7000, false, &packet);
    cache.store(0xA000, false, &packet);

    let mut first = 0u16;
    for i in 0..64u16 {
        if value & shl(1, i) != 0 {
            (first, _) = cache.store(42 + i, false, &packet);
        }
    }

    value = shr(value, first.wrapping_sub(42));
    let bitmap = lock(&cache.inner).bitmap.bitmap;
    assert!(
        value as u32 == bitmap,
        "Got {:b}, expected {:b}",
        bitmap,
        value
    );
}

#[test]
fn test_bitmap_get() {
    let mut value = 0xcdd58f1e035379c0u64;
    let packet = vec![0u8; 1];

    let cache = Cache::new(16).unwrap();

    for i in 0..64u16 {
        if value & shl(1, i) != 0 {
            cache.store(42 + i, false, &packet);
        }
    }

    let mut pos = 42u16;
    while lock(&cache.inner).bitmap.bitmap != 0 {
        // Go's BitmapGet returns (found, first, bitmap); found is false
        // exactly when the Rust bitmap_get returns None.
        let Some((first, mut bitmap)) = cache.bitmap_get(42 + 65) else {
            panic!("Didn't find any 0 bits");
        };
        assert!(
            !(first < pos || first >= pos.wrapping_add(64)),
            "First is {}, pos is {}",
            first,
            pos
        );
        value = shr(value, first.wrapping_sub(pos));
        pos = first;
        assert!(value & 1 == 0, "Value is odd");
        value >>= 1;
        pos = pos.wrapping_add(1);
        while bitmap != 0 {
            assert!((bitmap & 1) as u8 != (value & 1) as u8, "Bitmap mismatch");
            bitmap >>= 1;
            value >>= 1;
            pos = pos.wrapping_add(1);
        }
    }
    assert!(value == 0, "Value is {}", value);
}

#[test]
fn test_bitmap_packet() {
    let value = 0xcdd58f1e035379c0u64;
    let packet = vec![0u8; 1];

    let cache = Cache::new(16).unwrap();

    for i in 0..64u16 {
        if value & shl(1, i) != 0 {
            cache.store(42 + i, false, &packet);
        }
    }

    let Some((first, bitmap)) = cache.bitmap_get(42 + 65) else {
        panic!("Didn't find any 0 bits");
    };

    let p = NackPair {
        packet_id: first,
        lost_packets: bitmap,
    };
    p.range(|s| {
        if s < 42 || s >= 42 + 64 {
            assert!(
                value & shl(1, s.wrapping_sub(42)) == 0,
                "Bit {} unexpectedly set",
                s.wrapping_sub(42)
            );
        }
        true
    });
}

#[test]
fn test_to_bitmap() {
    let l: Vec<u16> = vec![18, 19, 32, 38];
    let bb = (1 | 1 << (32 - 18 - 1)) as u16;
    let (f, b, r) = to_bitmap(&l).unwrap();
    assert!(
        f == 18 && b == bb,
        "Expected {} {}, Got {} {}",
        18,
        bb,
        f,
        b
    );
    assert!(r.len() == 1 && r[0] == 38, "Expected [38], got {:?}", r);

    let (f2, b2, r2) = to_bitmap(r).unwrap();
    assert!(
        f2 == 38 && b2 == 0 && r2.is_empty(),
        "Expected 38 0, got {} {} {:?}",
        f2,
        b2,
        r2
    );
}

#[test]
fn test_to_bitmap_nack() {
    let l: Vec<u16> = vec![18, 19, 32, 38];
    let mut nacks: Vec<NackPair> = vec![];
    let mut m = &l[..];
    while !m.is_empty() {
        let (f, b);
        (f, b, m) = to_bitmap(m).unwrap();
        nacks.push(NackPair {
            packet_id: f,
            lost_packets: b,
        });
    }
    let mut n: Vec<u16> = vec![];
    let mut nacks = &nacks[..];
    while !nacks.is_empty() {
        n.extend(nacks[0].packet_list());
        nacks = &nacks[1..];
    }
    assert!(l == n, "Expected {:?}, got {:?}", l, n);
}

#[test]
fn test_cache_stats_full() {
    let cache = Cache::new(16).unwrap();
    for i in 0..32 {
        cache.store(i as u16, false, &[i as u8]);
    }
    let stats = cache.get_stats(false);
    assert!(
        stats.received == 32
            && stats.total_received == 32
            && stats.expected == 32
            && stats.total_expected == 32
            && stats.e_seqno == 31,
        "Expected 32, 32, 32, 32, 31, got {:?}",
        stats
    );
}

#[test]
fn test_cache_stats_drop() {
    let cache = Cache::new(16).unwrap();
    for i in 0..32 {
        if i != 8 && i != 10 {
            cache.store(i as u16, false, &[i as u8]);
        }
    }
    let stats = cache.get_stats(false);
    assert!(
        stats.received == 30
            && stats.total_received == 30
            && stats.expected == 32
            && stats.total_expected == 32
            && stats.e_seqno == 31,
        "Expected 30, 30, 32, 32, 31, got {:?}",
        stats
    );
}

#[test]
fn test_cache_stats_unordered() {
    let cache = Cache::new(16).unwrap();
    for i in 0..32 {
        if i != 8 && i != 10 {
            cache.store(i as u16, false, &[i as u8]);
        }
    }
    cache.store(8u16, false, &[8]);
    cache.store(10u16, false, &[10]);
    let stats = cache.get_stats(false);
    assert!(
        stats.received == 32
            && stats.total_received == 32
            && stats.expected == 32
            && stats.total_expected == 32
            && stats.e_seqno == 31,
        "Expected 32, 32, 32, 32, 31, got {:?}",
        stats
    );
}

#[test]
fn test_cache_stats_nack() {
    let cache = Cache::new(16).unwrap();
    for i in 0..32 {
        if i != 8 && i != 10 {
            cache.store(i as u16, false, &[i as u8]);
        }
    }
    cache.expect(2);
    cache.store(8u16, false, &[8]);
    cache.store(10u16, false, &[10]);
    let stats = cache.get_stats(false);
    assert!(
        stats.received == 32
            && stats.total_received == 32
            && stats.expected == 34
            && stats.total_expected == 34
            && stats.e_seqno == 31,
        "Expected 32, 32, 34, 34, 31, got {:?}",
        stats
    );
}
