// Port of galene/jitter/jitter_test.go. Do not modify: see tests/galene/README.md.

use super::*;

#[test]
fn test_jitter() {
    let mut e = Estimator::new(48000);
    e.accumulate_at(0, 0);
    e.accumulate_at(1000, 1000);
    e.accumulate_at(2000, 2000);
    e.accumulate_at(3000, 3000);

    assert!(e.jitter() == 0, "Expected 0, got {}", e.jitter());

    e = Estimator::new(48000);
    e.accumulate_at(0, 0);
    e.accumulate_at(1000, 1000);
    e.accumulate_at(2000, 2200);
    e.accumulate_at(3000, 3000);

    assert!(e.jitter() == 23, "Expected 23, got {}", e.jitter());

    e = Estimator::new(48000);
    e.accumulate_at(0, 0);
    e.accumulate_at(1000, 1000);
    e.accumulate_at(2000, 1800);
    e.accumulate_at(3000, 3000);

    assert!(e.jitter() == 23, "Expected 23, got {}", e.jitter());
}
