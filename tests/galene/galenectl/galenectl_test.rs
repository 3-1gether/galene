// Port of galene/galenectl/galenectl_test.go. Do not modify: see tests/galene/README.md.

use super::*;

#[test]
fn test_make_password() {
    let doit = |pw: &Password| {
        let ok = pw.matches("secret").unwrap_or(false);
        if !ok {
            panic!("{pw:?} didn't match");
        }
        let ok = pw.matches("notsecret").unwrap_or(false);
        if ok {
            panic!("{pw:?} did match");
        }
    };
    let pw = make_password("secret", "pbkdf2", 4096, 32, 8, 0)
        .unwrap_or_else(|e| panic!("PBKDF2: {e}"));
    doit(&pw);

    let pw = make_password("secret", "bcrypt", 0, 0, 0, 10)
        .unwrap_or_else(|e| panic!("bcrypt: {e}"));
    doit(&pw);

    let pw = make_password("", "wildcard", 0, 0, 0, 0)
        .unwrap_or_else(|e| panic!("Wildcard: {e}"));
    let ok = pw.matches("notsecretatall").unwrap_or(false);
    if !ok {
        panic!("Wildcard didn't match");
    }
}

#[test]
fn test_format_permissions() {
    let tests = [
        (r#""op""#, "op", "[cmopt]"),
        (r#""present""#, "present", "[mp]"),
        (r#""observe""#, "observe", "[]"),
        (r#""admin""#, "admin", "[a]"),
        (r#"["message", "present", "token"]"#, "[mpt]", "[mpt]"),
        (r#"[]"#, "[]", "[]"),
    ];
    for (j, tv, tp) in tests {
        // json.Unmarshal into a group.Permissions
        let p = serde_json::from_str::<Value>(j)
            .map_err(|e| e.to_string())
            .and_then(|v| Permissions::from_json(Some(&v)));
        let p = match p {
            Ok(p) => p,
            Err(e) => panic!("Unmarshal {j:?}: {e}"),
        };
        let v = p.format();
        if v != tv {
            panic!("Expected {tv}, got {v}");
        }
        // formatRawPermissions(p.Permissions(nil))
        let pp = format_raw_permissions(&p.expand(), false);
        if pp != tp {
            panic!("Expected {tp}, got {pp}");
        }
    }
}

#[test]
fn test_match() {
    let tests: &[(&[&str], &str, bool)] = &[
        (&[], "foo", false),
        (&["foo"], "foo", true),
        (&["foo"], "bar", false),
        (&["foo*"], "foobar", true),
        (&["foo*"], "foo", true),
        (&["foo*"], "bar", false),
        (&["foo", "bar"], "foo", true),
        (&["foo", "bar"], "bar", true),
        (&["foo", "bar"], "baz", false),
        (&["foo", "[", "bar"], "bar", false),
    ];
    for &(ps, v, tm) in tests {
        let ps: Vec<String> = ps.iter().map(|s| s.to_string()).collect();
        // Go's match; match is a Rust keyword
        let (m, err) = match match_any(&ps, v) {
            Ok(m) => (m, None),
            Err(e) => (false, Some(e)),
        };
        if m != tm {
            panic!("Expected {tm}, got {m} ({err:?})");
        }
    }
}

#[test]
fn test_parse_permissions() {
    // Go's any: None for nil (error), a JSON array for []string, a JSON
    // string for string
    let tests: &[(&str, bool, Option<Value>)] = &[
        ("", false, None),
        ("   ", false, None),
        (
            r#"["message", "present", "token"]"#,
            false,
            Some(json!(["message", "present", "token"])),
        ),
        ("[]", false, Some(json!([]))),
        ("[foo]", false, None),
        (r#"  ["message"]"#, false, Some(json!(["message"]))),
        ("op", false, Some(json!("op"))),
        ("present", false, Some(json!("present"))),
        ("unknown", false, Some(json!("unknown"))),
        ("  op  ", false, Some(json!("op"))),
        (
            "op",
            true,
            Some(json!(["op", "present", "message", "caption", "token"])),
        ),
        ("present", true, Some(json!(["present", "message"]))),
        ("message", true, Some(json!(["message"]))),
        ("observe", true, Some(json!([]))),
        ("caption", true, Some(json!(["caption"]))),
        ("admin", true, Some(json!(["admin"]))),
        ("unknown", true, None),
    ];

    for (i, e, to) in tests {
        let (o, err) = match parse_permissions(i, *e) {
            Ok(o) => (Some(o), None),
            Err(err) => (None, Some(err)),
        };
        if err.is_some() != to.is_none() {
            panic!("parsePermissions({i}, {e}): expected {to:?}, got {o:?} ({err:?})");
        }

        if o != *to {
            panic!("parsePermissions({i}, {e}): expected {to:?}, got {o:?}");
        }
    }
}
