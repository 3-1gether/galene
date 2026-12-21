//! RTP sequence numbers, which wrap around at 2^16.

use std::cmp::Ordering;

/// Compares two sequence numbers modulo 2^16.
pub(crate) fn compare(s1: u16, s2: u16) -> Ordering {
    if s1 == s2 {
        Ordering::Equal
    } else if s2.wrapping_sub(s1) & 0x8000 != 0 {
        Ordering::Greater
    } else {
        Ordering::Less
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_wraps() {
        assert_eq!(compare(1, 1), Ordering::Equal);
        assert_eq!(compare(1, 2), Ordering::Less);
        assert_eq!(compare(0xFFFF, 0), Ordering::Less);
        assert_eq!(compare(0, 0xFFFF), Ordering::Greater);
    }
}
