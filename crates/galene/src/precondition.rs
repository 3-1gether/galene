//! HTTP conditional requests (webserver/precondition.go, RFC 7232).

use axum::http::{HeaderMap, Method, StatusCode, header};

/// The first entity tag in `s` and what follows it.
fn scan_etag(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start_matches([' ', '\t', '\n', '\r']);
    let start = if s.starts_with("W/") { 2 } else { 0 };
    let b = s.as_bytes();
    if b.len() < start + 2 || b[start] != b'"' {
        return None;
    }
    for (i, &c) in b.iter().enumerate().skip(start + 1) {
        match c {
            b'"' => return Some((&s[..=i], &s[i + 1..])),
            0x21 | 0x23..=0x7e | 0x80.. => {}
            _ => return None,
        }
    }
    None
}

/// Whether `etag` matches an If-Match / If-None-Match value; an empty etag is a
/// nonexistent object.
#[must_use]
pub fn etag_match(etag: &str, header: &str) -> bool {
    if header.is_empty() {
        return false;
    }
    if header == etag {
        return true;
    }
    let mut h = header;
    loop {
        h = h.trim_start_matches([' ', '\t', '\n', '\r']);
        if h.is_empty() {
            return false;
        }
        if let Some(rest) = h.strip_prefix(',') {
            h = rest;
            continue;
        }
        if h.starts_with('*') {
            return !etag.is_empty();
        }
        let Some((e, rest)) = scan_etag(h) else {
            return false;
        };
        if e == etag {
            return true;
        }
        h = rest;
    }
}

/// Some(status) if the request's preconditions fail and that status must be returned.
pub fn check(method: &Method, headers: &HeaderMap, etag: &str) -> Option<StatusCode> {
    let get = |h| {
        headers
            .get(h)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    };
    let im = get(header::IF_MATCH);
    if !im.is_empty() && !etag_match(etag, im) {
        return Some(StatusCode::PRECONDITION_FAILED);
    }
    let inm = get(header::IF_NONE_MATCH);
    if !inm.is_empty() && etag_match(etag, inm) {
        return Some(if *method == Method::GET || *method == Method::HEAD {
            StatusCode::NOT_MODIFIED
        } else {
            StatusCode::PRECONDITION_FAILED
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::etag_match;

    #[test]
    fn matching() {
        assert!(etag_match("\"a\"", "\"a\""));
        assert!(etag_match("\"a\"", "\"b\", \"a\""));
        assert!(etag_match("\"a\"", "*"));
        assert!(!etag_match("", "*"));
        assert!(!etag_match("\"a\"", "\"b\""));
        assert!(!etag_match("\"a\"", ""));
        assert!(!etag_match("\"a\"", "W/\"a\""));
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/webserver/precondition_test.rs"]
mod galene_precondition_test;
