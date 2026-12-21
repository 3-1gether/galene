//! Ports of the Go library behaviour galenectl relies on: url.JoinPath,
//! path.Match, group permissions and passwords, encoding/json output.

use std::{iter, str};

use serde::Serialize;
use serde_json::ser::PrettyFormatter;
use serde_json::{Serializer, Value, json};
use sha2::Sha256;

use crate::ctl;

/// url.JoinPath(base, elems...)
pub fn join_url(base: &str, elems: &[&str]) -> Result<String, String> {
    let (head, rest) = match base.find("://") {
        Some(i) => {
            let j = base[i + 3..]
                .find(['/', '?', '#'])
                .map_or(base.len(), |j| i + 3 + j);
            base.split_at(j)
        }
        None => ("", base),
    };
    let (raw, tail) = rest.split_at(rest.find(['?', '#']).unwrap_or(rest.len()));
    let decoded = unescape(raw)?;
    let first = if valid_encoded(raw) {
        raw.to_string()
    } else {
        escape(&decoded)
    };

    let rooted = first.starts_with('/');
    let first = if rooted { first } else { format!("/{first}") };
    let last = elems.last().copied().unwrap_or(first.as_str());
    let all: Vec<&str> = iter::once(first.as_str())
        .chain(elems.iter().copied())
        .filter(|e| !e.is_empty())
        .collect();
    let joined = clean(&all.join("/"));
    let mut p = if rooted {
        joined
    } else {
        joined[1..].to_string()
    };
    if last.ends_with('/') && !p.ends_with('/') {
        p.push('/');
    }
    // Go silently keeps the base path here, we refuse instead.
    let decoded = unescape(&p)?;
    let path = if valid_encoded(&p) {
        p
    } else {
        escape(&decoded)
    };
    let slash = if !head.is_empty() && !path.is_empty() && !path.starts_with('/') {
        "/"
    } else {
        ""
    };
    Ok(format!("{head}{slash}{path}{tail}"))
}

/// Go's `path.Clean`.
fn clean(p: &str) -> String {
    let rooted = p.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." if out.last().is_some_and(|s| *s != "..") => {
                out.pop();
            }
            ".." if rooted => {}
            s => out.push(s),
        }
    }
    let s = out.join("/");
    if rooted {
        format!("/{s}")
    } else if s.is_empty() {
        ".".into()
    } else {
        s
    }
}

/// Go's `shouldEscape(c, encodePath)`.
fn should_escape(c: u8) -> bool {
    !(c.is_ascii_alphanumeric() || b"-_.~$&+,/:;=@".contains(&c))
}

fn valid_encoded(s: &str) -> bool {
    s.bytes()
        .all(|c| b"!$&'()*+,;=:@[]%".contains(&c) || !should_escape(c))
}

fn escape(s: &[u8]) -> String {
    s.iter()
        .map(|&c| {
            if should_escape(c) {
                format!("%{c:02X}")
            } else {
                (c as char).to_string()
            }
        })
        .collect()
}

fn unescape(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'%' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        match b
            .get(i + 1..i + 3)
            .and_then(|h| u8::from_str_radix(str::from_utf8(h).ok()?, 16).ok())
        {
            Some(c) if b[i + 1].is_ascii_hexdigit() => out.push(c),
            _ => {
                let bad = String::from_utf8_lossy(&b[i..b.len().min(i + 3)]).into_owned();
                return Err(format!("invalid URL escape {bad:?}"));
            }
        }
        i += 3;
    }
    Ok(out)
}

pub const ERR_BAD_PATTERN: &str = "syntax error in pattern";

/// Go's `path.Match`.
pub fn path_match(pattern: &str, name: &str) -> Result<bool, &'static str> {
    let (mut pattern, mut name) = (pattern.as_bytes(), name.as_bytes());
    'pattern: while !pattern.is_empty() {
        let (star, chunk, rest) = scan_chunk(pattern);
        pattern = rest;
        if star && chunk.is_empty() {
            return Ok(!name.contains(&b'/'));
        }
        let r = match_chunk(chunk, name);
        if let Ok(Some(t)) = r
            && (t.is_empty() || !pattern.is_empty())
        {
            name = t;
            continue;
        }
        r?;
        if star {
            let mut i = 0;
            while i < name.len() && name[i] != b'/' {
                if let Some(t) = match_chunk(chunk, &name[i + 1..])? {
                    if pattern.is_empty() && !t.is_empty() {
                        i += 1;
                        continue;
                    }
                    name = t;
                    continue 'pattern;
                }
                i += 1;
            }
        }
        // check that the rest of the pattern is well-formed
        while !pattern.is_empty() {
            let (_, chunk, rest) = scan_chunk(pattern);
            pattern = rest;
            match_chunk(chunk, b"")?;
        }
        return Ok(false);
    }
    Ok(name.is_empty())
}

fn scan_chunk(mut p: &[u8]) -> (bool, &[u8], &[u8]) {
    let mut star = false;
    while p.first() == Some(&b'*') {
        p = &p[1..];
        star = true;
    }
    let mut inrange = false;
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            b'\\' if i + 1 < p.len() => i += 1,
            b'[' => inrange = true,
            b']' => inrange = false,
            b'*' if !inrange => break,
            _ => {}
        }
        i += 1;
    }
    (star, &p[..i], &p[i..])
}

/// Go's `utf8.DecodeRune`.
fn decode_rune(s: &[u8]) -> (u32, usize) {
    for n in 1..=s.len().min(4) {
        if let Ok(c) = str::from_utf8(&s[..n]) {
            return (c.chars().next().map_or(0xfffd, u32::from), n);
        }
    }
    (0xfffd, s.len().min(1))
}

fn match_chunk<'name>(
    mut chunk: &[u8],
    mut s: &'name [u8],
) -> Result<Option<&'name [u8]>, &'static str> {
    let mut failed = false;
    while !chunk.is_empty() {
        if !failed && s.is_empty() {
            failed = true;
        }
        match chunk[0] {
            b'[' => {
                let mut r = 0;
                if !failed {
                    let (c, n) = decode_rune(s);
                    r = c;
                    s = &s[n..];
                }
                chunk = &chunk[1..];
                let negated = chunk.first() == Some(&b'^');
                if negated {
                    chunk = &chunk[1..];
                }
                let mut matched = false;
                let mut nrange = 0;
                loop {
                    if chunk.first() == Some(&b']') && nrange > 0 {
                        chunk = &chunk[1..];
                        break;
                    }
                    let (lo, rest) = get_esc(chunk)?;
                    chunk = rest;
                    let mut hi = lo;
                    if chunk[0] == b'-' {
                        (hi, chunk) = get_esc(&chunk[1..])?;
                    }
                    if lo <= r && r <= hi {
                        matched = true;
                    }
                    nrange += 1;
                }
                if matched == negated {
                    failed = true;
                }
            }
            b'?' => {
                if !failed {
                    if s[0] == b'/' {
                        failed = true;
                    }
                    s = &s[decode_rune(s).1..];
                }
                chunk = &chunk[1..];
            }
            c => {
                if c == b'\\' {
                    chunk = &chunk[1..];
                    if chunk.is_empty() {
                        return Err(ERR_BAD_PATTERN);
                    }
                }
                if !failed {
                    if chunk[0] != s[0] {
                        failed = true;
                    }
                    s = &s[1..];
                }
                chunk = &chunk[1..];
            }
        }
    }
    Ok(if failed { None } else { Some(s) })
}

fn get_esc(mut chunk: &[u8]) -> Result<(u32, &[u8]), &'static str> {
    if chunk.is_empty() || chunk[0] == b'-' || chunk[0] == b']' {
        return Err(ERR_BAD_PATTERN);
    }
    if chunk[0] == b'\\' {
        chunk = &chunk[1..];
        if chunk.is_empty() {
            return Err(ERR_BAD_PATTERN);
        }
    }
    let (r, n) = decode_rune(chunk);
    if (r == 0xfffd && n == 1) || chunk.len() == n {
        return Err(ERR_BAD_PATTERN);
    }
    Ok((r, &chunk[n..]))
}

/// galenectl's match: does value match any of the patterns?
pub fn match_any(patterns: &[String], value: &str) -> Result<bool, &'static str> {
    for p in patterns {
        if path_match(p, value)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Galène's `group.permissionsMap`.
fn permissions_map(name: &str) -> Option<&'static [&'static str]> {
    Some(match name {
        "op" => &["op", "present", "message", "caption", "token"],
        "present" => &["present", "message"],
        "message" => &["message"],
        "observe" => &[],
        "caption" => &["caption"],
        "admin" => &["admin"],
        _ => return None,
    })
}

/// group.Permissions: either a named set or an explicit (possibly null) list.
#[derive(Debug, PartialEq)]
pub enum Permissions {
    Named(String),
    List(Option<Vec<String>>),
}

impl Permissions {
    /// Permissions.UnmarshalJSON; a missing field is the zero value.
    pub fn from_json(v: Option<&Value>) -> Result<Self, String> {
        match v {
            None | Some(Value::Null) => Ok(Permissions::List(None)),
            Some(Value::String(s)) if permissions_map(s).is_some() => {
                Ok(Permissions::Named(s.clone()))
            }
            Some(Value::String(_)) => Err("unknown permission".into()),
            Some(v) => serde_json::from_value(v.clone())
                .map(|a| Permissions::List(Some(a)))
                .map_err(|e| e.to_string()),
        }
    }

    /// Galène's `Permissions.Permissions(nil)`.
    #[cfg(test)]
    pub fn expand(&self) -> Vec<String> {
        match self {
            Permissions::Named(n) => permissions_map(n)
                .unwrap_or(&[])
                .iter()
                .map(ToString::to_string)
                .collect(),
            Permissions::List(l) => l.clone().unwrap_or_default(),
        }
    }

    /// galenectl's `formatPermissions`.
    pub fn format(&self) -> String {
        match self {
            Permissions::Named(n) => n.clone(),
            Permissions::List(None) => "null".into(),
            Permissions::List(Some(l)) => format_raw_permissions(l, false),
        }
    }
}

/// formatRawPermissions: sorted first letters, with an H for
/// includeSubgroups (used by list-tokens).
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "Galène's test calls it as Go's formatRawPermissions"
)]
pub fn format_raw_permissions(perms: &[String], subgroups: bool) -> String {
    let mut b: Vec<u8> = perms
        .iter()
        .map(|p| p.bytes().next().unwrap_or(b'?'))
        .collect();
    if subgroups {
        b.push(b'H');
    }
    b.sort_unstable();
    format!("[{}]", String::from_utf8_lossy(&b))
}

/// parsePermissions: a permission name, expanded to its list if `expand`, or a JSON list.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "Galène's test calls it as Go's parsePermissions"
)]
pub fn parse_permissions(p: &str, expand: bool) -> Result<Value, String> {
    let p = p.trim();
    if p.is_empty() {
        return Err("empty permissions".into());
    }
    if p.starts_with('[') {
        let a: Vec<String> = serde_json::from_str(p).map_err(|e| e.to_string())?;
        return Ok(json!(a));
    }
    if !expand {
        return Ok(json!(p));
    }
    permissions_map(p)
        .map(|v| json!(v))
        .ok_or_else(|| "unknown permission".into())
}

/// Galène's `group.Password`, as galenectl imports Galène's group package.
pub use galene_config::Password;

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// galenectl's `makePassword`.
pub fn make_password(
    pw: &str,
    algorithm: &str,
    iterations: i64,
    length: i64,
    saltlen: i64,
    cost: i64,
) -> Result<Password, String> {
    let mut salt = vec![0u8; usize::try_from(saltlen).map_err(|_| "invalid salt length")?];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    match algorithm {
        "pbkdf2" => {
            let mut key = vec![0u8; usize::try_from(length).map_err(|_| "invalid key length")?];
            // Go's pbkdf2 does a single iteration for any count below 2
            let rounds = u32::try_from(iterations.max(1)).map_err(|_| "too many iterations")?;
            pbkdf2::pbkdf2_hmac::<Sha256>(pw.as_bytes(), &salt, rounds, &mut key);
            Ok(Password {
                kind: "pbkdf2".into(),
                hash: "sha-256".into(),
                key: Some(hex(&key)),
                salt: hex(&salt),
                iterations,
            })
        }
        "bcrypt" => {
            // like Go's bcrypt, use the default cost below the minimum
            let cost = if cost < 4 { 10 } else { cost };
            if cost > 31 {
                return Err(format!(
                    "crypto/bcrypt: cost {cost} is outside allowed inclusive range 4..31"
                ));
            }
            let h = bcrypt::non_truncating_hash_with_result(pw, cost as u32)
                .map_err(|e| e.to_string())?
                .format_for_version(bcrypt::Version::TwoA);
            Ok(Password {
                kind: "bcrypt".into(),
                key: Some(h),
                ..Default::default()
            })
        }
        "wildcard" => {
            if !pw.is_empty() {
                ctl::fatal("Wildcard password must be the empty string");
            }
            Ok(Password {
                kind: "wildcard".into(),
                ..Default::default()
            })
        }
        _ => Err("unknown password type".into()),
    }
}

/// encoding/json output (json.Marshal), with Go's HTML escaping.
pub fn go_json(v: &impl Serialize) -> String {
    let mut buf = Vec::new();
    v.serialize(&mut Serializer::new(&mut buf))
        .expect("JSON serialisation of in-memory values");
    go_escaped(buf)
}

/// [`go_json`], indented by four spaces (Encoder.SetIndent).
pub fn go_json_indented(v: &impl Serialize) -> String {
    let mut buf = Vec::new();
    let f = PrettyFormatter::with_indent(b"    ");
    v.serialize(&mut Serializer::with_formatter(&mut buf, f))
        .expect("JSON serialisation of in-memory values");
    go_escaped(buf)
}

/// serde's output escaped as Go's.
fn go_escaped(buf: Vec<u8>) -> String {
    // these characters can only occur inside strings in serde's output
    String::from_utf8(buf)
        .expect("serde_json emits UTF-8")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Go's `time.Time.MarshalJSON` (RFC 3339 with trimmed nanoseconds) of now + `ns`.
pub fn time_from_now(ns: i64) -> String {
    let t = jiff::ZonedDateTime::now() + jiff::SignedDuration::from_nanos(ns);
    let mut s = t.strftime("%Y-%m-%dT%H:%M:%S").to_string();
    let frac = t.subsec_nanosecond();
    if frac != 0 {
        s += format!(".{frac:09}").trim_end_matches('0');
    }
    if t.offset().seconds() == 0 {
        s.push('Z');
    } else {
        s += &t.strftime("%:z").to_string();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Galène's `group.Password.Match`, for the types `makePassword` produces.
    fn password_match(p: &Password, pw: &str) -> bool {
        match p.kind.as_str() {
            "wildcard" => true,
            "pbkdf2" => {
                assert_eq!(p.hash, "sha-256");
                let key = unhex(p.key.as_ref().unwrap());
                let mut theirs = vec![0; key.len()];
                let rounds = p.iterations as u32;
                pbkdf2::pbkdf2_hmac::<Sha256>(pw.as_bytes(), &unhex(&p.salt), rounds, &mut theirs);
                key == theirs
            }
            "bcrypt" => bcrypt::verify(pw, p.key.as_ref().unwrap()).unwrap(),
            t => panic!("unexpected type {t}"),
        }
    }

    #[test]
    fn make_password_test() {
        for pw in [
            make_password("secret", "pbkdf2", 4096, 32, 8, 0).unwrap(),
            make_password("secret", "bcrypt", 0, 0, 0, 10).unwrap(),
        ] {
            assert!(password_match(&pw, "secret"), "{pw:?} didn't match");
            assert!(!password_match(&pw, "notsecret"), "{pw:?} did match");
        }
        let pw = make_password("", "wildcard", 0, 0, 0, 0).unwrap();
        assert!(password_match(&pw, "notsecretatall"));
        assert_eq!(go_json(&pw), r#"{"type":"wildcard"}"#);

        let pw = make_password("secret", "pbkdf2", 4096, 32, 8, 0).unwrap();
        let j: Value = serde_json::from_str(&go_json(&pw)).unwrap();
        assert_eq!(j["type"], "pbkdf2");
        assert_eq!(j["hash"], "sha-256");
        assert_eq!(j["iterations"], 4096);
        assert_eq!(j["key"].as_str().unwrap().len(), 64);
        assert_eq!(j["salt"].as_str().unwrap().len(), 16);
        assert!(go_json(&pw).starts_with(r#"{"type":"pbkdf2","hash":"sha-256","key":""#));

        let pw = make_password("secret", "bcrypt", 0, 0, 0, 4).unwrap();
        assert!(pw.key.as_ref().unwrap().starts_with("$2a$04$"));
        assert_eq!(go_json(&pw).find("\"salt\""), None);
        let pw = make_password("secret", "bcrypt", 0, 0, 0, 1).unwrap();
        assert!(pw.key.unwrap().starts_with("$2a$10$"));
        assert!(make_password("secret", "bcrypt", 0, 0, 0, 32).is_err());
        assert!(make_password("secret", "md5", 0, 0, 0, 0).is_err());
    }

    #[test]
    fn format_permissions() {
        let tests = [
            (r#""op""#, "op", "[cmopt]"),
            (r#""present""#, "present", "[mp]"),
            (r#""observe""#, "observe", "[]"),
            (r#""admin""#, "admin", "[a]"),
            (r#"["message", "present", "token"]"#, "[mpt]", "[mpt]"),
            ("[]", "[]", "[]"),
            ("null", "null", "[]"),
        ];
        for (j, v, p) in tests {
            let value: Value = serde_json::from_str(j).unwrap();
            let perms = Permissions::from_json(Some(&value)).unwrap();
            assert_eq!(perms.format(), v, "{j}");
            assert_eq!(format_raw_permissions(&perms.expand(), false), p, "{j}");
        }
        assert!(Permissions::from_json(Some(&json!("unknown"))).is_err());
        assert_eq!(
            format_raw_permissions(&["present".into(), "".into()], true),
            "[?Hp]"
        );
    }

    #[test]
    fn match_test() {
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
        for (ps, v, m) in tests {
            let ps: Vec<String> = ps.iter().map(ToString::to_string).collect();
            assert_eq!(match_any(&ps, v).unwrap_or(false), *m, "{ps:?} {v}");
        }
        assert_eq!(match_any(&["[".into()], "x"), Err(ERR_BAD_PATTERN));
    }

    #[test]
    fn path_match_test() {
        // a selection of Go's path/match_test.go
        let tests: &[(&str, &str, Result<bool, &str>)] = &[
            ("abc", "abc", Ok(true)),
            ("*", "abc", Ok(true)),
            ("*c", "abc", Ok(true)),
            ("a*", "a", Ok(true)),
            ("a*", "ab/c", Ok(false)),
            ("a*/b", "abc/b", Ok(true)),
            ("a*b*c*d*e*/f", "axbxcxdxe/f", Ok(true)),
            ("a*b*c*d*e*/f", "axbxcxdxexxx/fff", Ok(false)),
            ("ab[c]", "abc", Ok(true)),
            ("ab[b-d]", "abc", Ok(true)),
            ("ab[e-g]", "abc", Ok(false)),
            ("ab[^c]", "abc", Ok(false)),
            ("ab[^e-g]", "abc", Ok(true)),
            ("a\\*b", "a*b", Ok(true)),
            ("a\\*b", "ab", Ok(false)),
            ("a?b", "a☺b", Ok(true)),
            ("a[^a]b", "a☺b", Ok(true)),
            ("a???b", "a☺b", Ok(false)),
            ("[a-ζ]*", "α", Ok(true)),
            ("*[a-ζ]", "A", Ok(false)),
            ("a?b", "a/b", Ok(false)),
            ("a*b", "a/b", Ok(false)),
            ("[\\]a]", "]", Ok(true)),
            ("[\\-]", "-", Ok(true)),
            ("[x\\-]", "z", Ok(false)),
            ("[]a]", "]", Err(ERR_BAD_PATTERN)),
            ("[-]", "-", Err(ERR_BAD_PATTERN)),
            ("[x-]", "x", Err(ERR_BAD_PATTERN)),
            ("\\", "a", Err(ERR_BAD_PATTERN)),
            ("[a-b-c]", "a", Err(ERR_BAD_PATTERN)),
            ("[", "a", Err(ERR_BAD_PATTERN)),
            ("[^", "a", Err(ERR_BAD_PATTERN)),
            ("a[", "a", Err(ERR_BAD_PATTERN)),
            ("a[", "ab", Err(ERR_BAD_PATTERN)),
            ("a[", "x", Err(ERR_BAD_PATTERN)),
            ("a/b[", "x", Err(ERR_BAD_PATTERN)),
            ("*x", "xxx", Ok(true)),
        ];
        for (p, s, r) in tests {
            assert_eq!(path_match(p, s), *r, "Match({p:?}, {s:?})");
        }
    }

    #[test]
    fn parse_permissions_test() {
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
        for (i, e, o) in tests {
            assert_eq!(
                parse_permissions(i, *e).ok(),
                *o,
                "parsePermissions({i:?}, {e})"
            );
        }
    }

    #[test]
    fn join_url_test() {
        let j = |b: &str, e: &[&str]| join_url(b, e).unwrap();
        let s = "https://localhost:8443";
        assert_eq!(
            j(s, &["/galene-api/v0/.groups/"]),
            "https://localhost:8443/galene-api/v0/.groups/"
        );
        assert_eq!(
            j(
                s,
                &[
                    "/galene-api/v0/.groups",
                    "a/b",
                    ".users",
                    "bob",
                    ".password"
                ]
            ),
            "https://localhost:8443/galene-api/v0/.groups/a/b/.users/bob/.password"
        );
        assert_eq!(
            j(
                "http://h/base/",
                &["/galene-api/v0/.groups/", "g", ".users/"]
            ),
            "http://h/base/galene-api/v0/.groups/g/.users/"
        );
        assert_eq!(
            j(
                &j(s, &["/galene-api/v0/.groups/", "g", ".users/"]),
                &["vimes"]
            ),
            "https://localhost:8443/galene-api/v0/.groups/g/.users/vimes"
        );
        // empty elements are dropped, dot segments are cleaned
        assert_eq!(
            j(s, &["/x", "", ".users", ""]),
            "https://localhost:8443/x/.users"
        );
        assert_eq!(j(s, &["/x/", "../../y"]), "https://localhost:8443/y");
        // escaping
        assert_eq!(j(s, &["/x", "a b?"]), "https://localhost:8443/x/a%20b%3F");
        assert_eq!(j(s, &["/x", "a%20b"]), "https://localhost:8443/x/a%20b");
        assert_eq!(j(s, &["/x", "é"]), "https://localhost:8443/x/%C3%A9");
        assert_eq!(j("http://h:1/p?q=1", &["x"]), "http://h:1/p/x?q=1");
        assert_eq!(
            join_url(s, &["/x", "100%"]),
            Err("invalid URL escape \"%\"".into())
        );
        assert_eq!(
            join_url(s, &["/x", "%zz"]),
            Err("invalid URL escape \"%zz\"".into())
        );
    }

    #[test]
    fn go_json_test() {
        assert_eq!(
            go_json(&json!({"b": "<&>", "a": []})),
            "{\"a\":[],\"b\":\"\\u003c\\u0026\\u003e\"}"
        );
        assert_eq!(
            go_json_indented(&json!({"a": {}, "b": [1]})),
            "{\n    \"a\": {},\n    \"b\": [\n        1\n    ]\n}"
        );
    }

    #[test]
    fn time_test() {
        let t = time_from_now(0);
        let parsed: jiff::Timestamp = t.parse().unwrap();
        assert!(
            (parsed.as_second() - jiff::Timestamp::now().as_second()).abs() < 5,
            "{t}"
        );
        if let Some(i) = t.find('.') {
            let frac: String = t[i + 1..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            assert!(!frac.ends_with('0'), "{t}");
        }
    }
}
