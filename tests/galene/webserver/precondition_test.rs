// Port of galene/webserver/precondition_test.go. Do not modify: see tests/galene/README.md.
//
// checkPreconditions(w, r, etag) is check(method, headers, etag) here: it returns the status
// Go writes to w, and "done" is whether it returned one.

use super::*;

use axum::http::HeaderValue;

#[test]
fn test_etag_match() {
    let matches: &[(&str, &str)] = &[
        (r#""foo""#, r#""foo""#),
        (r#""foo""#, r#" "foo""#),
        (r#""foo""#, r#""foo" "#),
        (r#""foo""#, r#" "foo" "#),
        (r#""foo""#, r#""foo", "bar""#),
        (r#""foo""#, r#""bar", "foo""#),
        (r#"W/"foo""#, r#"W/"foo""#),
    ];

    let mismatch: &[(&str, &str)] = &[
        ("", ""),
        ("", "*"),
        ("", r#""foo""#),
        (r#""foo""#, ""),
        (r#""foo""#, r#""bar""#),
        (r#""foo""#, r#""bar", "baz""#),
        (r#""foo""#, r#""baz", "bar""#),
        (r#""foo""#, r#"W/"foo""#),
        (r#"W/"foo""#, r#""foo""#),
    ];

    for (etag, header) in matches {
        let m = etag_match(etag, header);
        assert!(m, "{etag:?} {header:?}: got {m}, expected true");
    }

    for (etag, header) in mismatch {
        let m = etag_match(etag, header);
        assert!(!m, "{etag:?} {header:?}: got {m}, expected false");
    }
}

#[test]
fn test_check_preconditions() {
    let tests: &[(&str, &str, &str, &str, u16)] = &[
        ("GET", "", "", "", 0),
        ("GET", "", "*", "", 412),
        ("GET", "", "", "*", 0),
        ("POST", "", "*", "", 412),
        ("POST", "", "", "*", 0),
        ("GET", r#""123""#, "", "", 0),
        ("GET", r#""123""#, r#""123""#, "", 0),
        ("GET", r#""123""#, r#""124""#, "", 412),
        ("POST", r#""123""#, r#""124""#, "", 412),
        ("GET", r#""123""#, "*", "", 0),
        ("GET", r#""123""#, "", r#""123""#, 304),
        ("POST", r#""123""#, "", r#""123""#, 412),
        ("GET", r#""123""#, "", r#""124""#, 0),
        ("GET", r#""123""#, "", "*", 304),
    ];

    for &(method, etag, im, inm, result) in tests {
        let mut h = HeaderMap::new();
        if !im.is_empty() {
            h.insert(header::IF_MATCH, HeaderValue::from_str(im).unwrap());
        }
        if !inm.is_empty() {
            h.insert(header::IF_NONE_MATCH, HeaderValue::from_str(inm).unwrap());
        }
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let status = check(&method, &h, etag);
        let done = status.is_some();
        let status_code = status.map_or(0, |s| s.as_u16());
        assert!(
            done == (result != 0) && status_code == result,
            "{etag:?} {im:?} {inm:?}: got {status_code}, expected {result}"
        );
    }
}
