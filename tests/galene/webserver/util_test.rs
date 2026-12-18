// Port of galene/webserver/util_test.go. Do not modify: see tests/galene/README.md.

use super::*;

#[test]
fn test_parse_bearer_token() {
    let a: &[(&str, &str)] = &[
        ("", ""),
        ("foo", ""),
        ("foo bar", ""),
        (" foo bar", ""),
        ("foo bar ", ""),
        ("Bearer", ""),
        ("Bearer ", ""),
        ("Bearer foo", "foo"),
        ("bearer foo", "foo"),
        (" Bearer foo", "foo"),
        ("Bearer foo ", "foo"),
        (" Bearer foo ", "foo"),
        ("Bearer foo bar", ""),
    ];

    for (a, b) in a {
        let bb = parse_bearer_token(a);
        assert_eq!(bb, *b, "Bearer token {a}, got {bb}, expected {b}");
    }
}
