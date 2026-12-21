//! Port of Galène's `token/jwt.go`, including the parts of golang-jwt v5
//! that it relies on (parsing, signature verification, claim validation).

use std::{iter, str};

use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::{Engine, alphabet};
use hmac::Hmac;
use p256::ecdsa::{Signature, VerifyingKey};
use rsa::{BoxedUint, Pkcs1v15Sign, PublicKey as RsaPublicKey};
use serde_json::Value;
use sha2::{Sha256, Sha384, Sha512};
use time::OffsetDateTime;

use crate::{Error, Grant, JsonObject};

/// Go's `base64.RawURLEncoding`: no padding, lenient trailing bits.
const RAW_URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

/// Algorithms registered in golang-jwt; others are "unavailable".
const KNOWN_ALGS: &[&str] = &[
    "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256",
    "ES384", "ES512", "EdDSA", "none",
];

const LEEWAY_SECS: i128 = 5;

fn decode_b64(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    // Go's decoder ignores newlines
    if s.contains(['\r', '\n']) {
        return RAW_URL.decode(s.replace(['\r', '\n'], ""));
    }
    RAW_URL.decode(s)
}

/// A verification key parsed from a JWK.
#[derive(Debug)]
pub(crate) enum Key {
    Hmac(Vec<u8>),
    Ec(VerifyingKey),
    Rsa { n: Vec<u8>, e: u64 },
}

fn b64_field(key: &JsonObject, k: &str) -> Result<Vec<u8>, Error> {
    let v = key
        .get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::other(format!("key {k} not found")))?;
    decode_b64(v).map_err(|e| Error::other(e.to_string()))
}

/// Parses a JWK (Go's `ParseKey`).  Accepts `oct` with HS256/384/512, `EC`
/// with ES256 on P-256, and `RSA` with RS256.
pub(crate) fn parse_key(key: &JsonObject) -> Result<Key, Error> {
    let get = |k: &str| key.get(k).and_then(Value::as_str);
    let kty = get("kty").ok_or_else(|| Error::other("kty not found"))?;
    let alg = get("alg").ok_or_else(|| Error::other("alg not found"))?;
    match kty {
        "oct" => {
            let length = match alg {
                "HS256" => 32,
                "HS384" => 48,
                "HS512" => 64,
                _ => return Err(Error::other("unknown alg")),
            };
            let k = b64_field(key, "k")?;
            if k.len() != length {
                return Err(Error::other("bad length for key"));
            }
            Ok(Key::Hmac(k))
        }
        "EC" => {
            if alg != "ES256" {
                return Err(Error::other("unknown alg"));
            }
            if get("crv").ok_or_else(|| Error::other("crv not found"))? != "P-256" {
                return Err(Error::other("unknown crv"));
            }
            let (x, y) = (b64_field(key, "x")?, b64_field(key, "y")?);
            let not_on_curve = || Error::other("key is not on curve");
            // Go reads coordinates as big integers of any length.
            let mut point = vec![4u8];
            for c in [x, y] {
                let c = &c[c.iter().position(|b| *b != 0).unwrap_or(c.len())..];
                if c.len() > 32 {
                    return Err(not_on_curve());
                }
                point.extend(iter::repeat_n(0, 32 - c.len()));
                point.extend_from_slice(c);
            }
            VerifyingKey::from_sec1_bytes(&point)
                .map(Key::Ec)
                .map_err(|_| not_on_curve())
        }
        "RSA" => {
            if alg != "RS256" {
                return Err(Error::other("unknown alg"));
            }
            let n = b64_field(key, "n")?;
            let e = b64_field(key, "e")?;
            if e.len() > 8 {
                return Err(Error::other("unsupported e"));
            }
            let e = e.iter().fold(0u64, |acc, b| acc << 8 | u64::from(*b));
            Ok(Key::Rsa { n, e })
        }
        _ => Err(Error::other("unknown key type")),
    }
}

/// Parses the keys matching `alg` and `kid` (all keys if empty).  Fails if
/// any selected key is invalid.
pub(crate) fn parse_keys(keys: &[JsonObject], alg: &str, kid: &str) -> Result<Vec<Key>, Error> {
    let matches = |k: &JsonObject, f: &str, v: &str| {
        v.is_empty() || k.get(f).and_then(Value::as_str) == Some(v)
    };
    keys.iter()
        .filter(|k| matches(k, "alg", alg) && matches(k, "kid", kid))
        .map(parse_key)
        .collect()
}

fn verify(alg: &str, key: &Key, msg: &[u8], sig: &[u8]) -> bool {
    use hmac::{KeyInit, Mac};
    use p256::ecdsa::signature::Verifier;
    use sha2::Digest;

    match (alg, key) {
        ("HS256", Key::Hmac(k)) => Hmac::<Sha256>::new_from_slice(k)
            .is_ok_and(|m| m.chain_update(msg).verify_slice(sig).is_ok()),
        ("HS384", Key::Hmac(k)) => Hmac::<Sha384>::new_from_slice(k)
            .is_ok_and(|m| m.chain_update(msg).verify_slice(sig).is_ok()),
        ("HS512", Key::Hmac(k)) => Hmac::<Sha512>::new_from_slice(k)
            .is_ok_and(|m| m.chain_update(msg).verify_slice(sig).is_ok()),
        ("ES256", Key::Ec(k)) => {
            sig.len() == 64 && Signature::from_slice(sig).is_ok_and(|s| k.verify(msg, &s).is_ok())
        }
        ("RS256", Key::Rsa { n, e }) => {
            // Go (since 1.24) rejects RSA keys smaller than 1024 bits.
            let n = BoxedUint::from_be_slice_vartime(n);
            RsaPublicKey::new_with_size_limits(n, BoxedUint::from(*e), 1024..=16384).is_ok_and(
                |k| {
                    k.verify(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(msg), sig)
                        .is_ok()
                },
            )
        }
        _ => false,
    }
}

fn decode_object(seg: &str) -> Option<JsonObject> {
    match serde_json::from_slice(&decode_b64(seg).ok()?).ok()? {
        Value::Object(o) => Some(o),
        Value::Null => Some(JsonObject::new()),
        Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => None,
    }
}

/// A golang-jwt `NumericDate` claim, in whole seconds.
fn numeric_date(claims: &JsonObject, key: &str) -> Result<Option<i128>, Error> {
    match claims.get(key) {
        None => Ok(None),
        Some(Value::Number(n)) => {
            let f = n.as_f64().unwrap_or(0.0);
            Ok((f != 0.0).then(|| f.floor() as i64 as i128))
        }
        Some(_) => Err(Error::other(format!("{key} is invalid"))),
    }
}

/// golang-jwt validation with `WithExpirationRequired`, `WithIssuedAt` and
/// a 5 second leeway.
fn validate_claims(claims: &JsonObject) -> Result<(), Error> {
    let now = OffsetDateTime::now_utc().unix_timestamp_nanos();
    let secs = |s: i128| s * 1_000_000_000;
    match numeric_date(claims, "exp")? {
        None => return Err(Error::other("token is missing required claim: exp")),
        Some(exp) if now >= secs(exp + LEEWAY_SECS) => {
            return Err(Error::other("token is expired"));
        }
        _ => {}
    }
    if numeric_date(claims, "nbf")?.is_some_and(|nbf| now < secs(nbf - LEEWAY_SECS)) {
        return Err(Error::other("token is not valid yet"));
    }
    if numeric_date(claims, "iat")?.is_some_and(|iat| now < secs(iat - LEEWAY_SECS)) {
        return Err(Error::other("token used before issued"));
    }
    Ok(())
}

/// Tries to parse and verify `token` as a JWT.  Returns `Ok(None)` if it
/// doesn't look like a JWT (golang-jwt's `ErrTokenMalformed`).
pub(crate) fn parse(token: &str, keys: &[JsonObject]) -> Result<Option<Jwt>, Error> {
    let mut parts = token.split('.');
    let (Some(h), Some(c), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Ok(None);
    };
    let Some(header) = decode_object(h) else {
        return Ok(None);
    };
    let Some(claims) = decode_object(c) else {
        return Ok(None);
    };
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::other("signing method (alg) is unspecified"))?;
    if !KNOWN_ALGS.contains(&alg) {
        return Err(Error::other("signing method (alg) is unavailable"));
    }
    let Ok(sig) = decode_b64(s) else {
        return Ok(None);
    };

    let kid = header.get("kid").and_then(Value::as_str).unwrap_or("");
    let ks = parse_keys(keys, alg, kid)?;
    if ks.is_empty() {
        return Err(Error::other("keyfunc returned empty verification key set"));
    }
    let msg = &token.as_bytes()[..h.len() + 1 + c.len()];
    if !ks.iter().any(|k| verify(alg, k, msg, &sig)) {
        return Err(Error::other("token signature is invalid"));
    }
    validate_claims(&claims)?;
    Ok(Some(Jwt { claims }))
}

/// A JWT whose signature and times [`token::parse()`](crate::token::parse()) has
/// checked; [`Jwt::grant`] checks what it grants.
#[derive(Clone, Debug)]
pub struct Jwt {
    claims: JsonObject,
}

/// Go's `url.Parse(u)` reduced to what audience checks need: the host
/// (with port, as written) and the unescaped path.  `None` if Go would fail.
fn parse_url(u: &str) -> Option<(&str, Vec<u8>)> {
    let (u, frag) = u.split_once('#').unwrap_or((u, ""));
    unescape(frag)?;
    if u.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let mut rest = u;
    for (i, c) in u.char_indices() {
        match c {
            'a'..='z' | 'A'..='Z' => {}
            '0'..='9' | '+' | '-' | '.' if i > 0 => {}
            ':' if i == 0 => return None,
            ':' => {
                rest = &u[i + 1..];
                break;
            }
            _ => break,
        }
    }
    let scheme = rest.len() != u.len();
    let rest = rest.split_once('?').map_or(rest, |(r, _)| r);
    if scheme && !rest.starts_with('/') {
        return Some(("", Vec::new())); // opaque URL
    }
    let (host, path) = match rest.strip_prefix("//") {
        Some(r) if !r.starts_with('/') => {
            let (auth, path) = r.find('/').map_or((r, ""), |i| r.split_at(i));
            let host = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
            let port = match host.strip_prefix('[') {
                Some(h) => h.split_once(']')?.1,
                None => host.rfind(':').map_or("", |i| &host[i..]),
            };
            if !port.is_empty() && !port[1..].bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (host, path)
        }
        _ => ("", rest),
    };
    Some((host, unescape(path)?))
}

fn unescape(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(out)
}

/// Whether `path` is that of `group`'s page, or with `include_subgroups` that of an ancestor.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "Galène's matchGroup, which its test calls"
)]
fn match_group(path: &[u8], group: &str, include_subgroups: bool) -> bool {
    let want = format!("/group/{group}/");
    if !include_subgroups {
        return path == want.as_bytes();
    }
    path.starts_with(b"/group/") && path.ends_with(b"/") && want.as_bytes().starts_with(path)
}

impl Jwt {
    /// Checks the audience (`aud` must contain a URL `.../group/<group>/` on
    /// `host`, or on an ancestor group with `include-subgroups`) and returns
    /// what it grants: the subject and permissions.
    ///
    /// # Errors
    ///
    /// [`Error::Other`] if `sub` isn't a string, `aud` isn't a string or a
    /// list of strings, no audience is the page of `group` on `host` (empty:
    /// any host), or `permissions` isn't a list of strings.
    pub fn grant(&self, host: &str, group: &str) -> Result<Grant, Error> {
        let sub = match self.claims.get("sub") {
            None => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(_) => return Err(Error::other("sub is invalid")),
        };
        let aud: Vec<&str> = match self.claims.get("aud") {
            Some(Value::String(s)) => vec![s],
            Some(Value::Array(a)) => a
                .iter()
                .map(Value::as_str)
                .collect::<Option<_>>()
                .ok_or_else(|| Error::other("aud is invalid"))?,
            _ => Vec::new(),
        };
        let include_subgroups = self
            .claims
            .get("include-subgroups")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ok = aud.iter().filter_map(|u| parse_url(u)).any(|(h, path)| {
            (host.is_empty() || h.to_lowercase() == host.to_lowercase())
                && match_group(&path, group, include_subgroups)
        });
        if !ok {
            return Err(Error::other("token for wrong group"));
        }
        let perms = match self.claims.get("permissions") {
            None | Some(Value::Null) => Vec::new(),
            Some(p) => serde_json::from_value(p.clone())
                .map_err(|_| Error::other("invalid 'permissions' field"))?,
        };
        Ok(Grant {
            username: sub,
            permissions: perms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;

    fn obj(s: &str) -> JsonObject {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn jwk_hs256() {
        let k =
            obj(r#"{"kty":"oct","alg":"HS256","k":"4S9YZLHK1traIaXQooCnPfBw_yR8j9VEPaAMWAog_YQ"}"#);
        assert!(matches!(parse_key(&k).unwrap(), Key::Hmac(k) if k.len() == 32));
    }

    #[test]
    fn jwk_es256() {
        let k = obj(r#"{"kty":"EC","alg":"ES256","crv":"P-256",
                "x":"dElK9qBNyCpRXdvJsn4GdjrFzScSzpkz_I0JhKbYC88",
                "y":"pBhVb37haKvwEoleoW3qxnT4y5bK35_RTP7_RmFKR6Q"}"#);
        assert!(matches!(parse_key(&k).unwrap(), Key::Ec(_)));
        let mut bad = k;
        bad.insert(
            "y".into(),
            "pBhVb37haKvwEoleoW3qxnT4y5bK35_RTP7_RmFKR6M".into(),
        );
        assert!(parse_key(&bad).is_err());
    }

    #[test]
    fn jwk_rs256() {
        let k = obj(r#"{"kty":"RSA","alg":"RS256",
                "n":"pkW_7FkYAlKo4NSs-npeA4y6hHZk274RmQ1pf1nqNmXfipYqO4yySLWERZlj3B_yOCkXGn_MPQ-dZ5wiJEi1wW2RNMzb4_r1Q2l2GWZDTRLz4GGHIV0ZCdupacjVXN4lIa-oNJx2N8Pgfsla2zYRkaE9Le19uG5ncP1TW6INqd9-bSll95PIF59OQ10BvZGgGc1MYqVNB0mI0Q9OwSG4R2yaPGAnp8v2Wdjc0hDHzNBHajcjzsx0ZTM44s-rj-1-Z0JN-Gx1tG2UTPvrWXJcqfLvwE-9mGPfct8NgMDDdS_dX-xNF3RK-F93OwVfg6lccnCwOWpNwF6ZoFqxEXFcxw",
                "e":"AQAB"}"#);
        assert!(matches!(parse_key(&k).unwrap(), Key::Rsa { n, e: 65537 } if n.len() == 256));
    }

    #[test]
    fn match_groups() {
        let good = [
            ("/group/a/", "a", false),
            ("/group/a/b/", "a/b", false),
            ("/group/a/", "a", true),
            ("/group/a/", "a/b", true),
            ("/group/a/b/", "a/b", true),
            ("/group/a/b/", "a/b/c", true),
        ];
        let bad = [
            ("/group/a/", "b", false),
            ("/group/a", "a", false),
            ("/group/a", "a", true),
            ("/group/a/", "a/b", false),
            ("/group/a/b/", "a", false),
            ("/group/a/b/", "a", true),
        ];
        for (p, g, s) in good {
            assert!(match_group(p.as_bytes(), g, s), "{p} {g} {s}");
        }
        for (p, g, s) in bad {
            assert!(!match_group(p.as_bytes(), g, s), "{p} {g} {s}");
        }
    }

    #[test]
    fn urls() {
        let p = |u| parse_url(u).map(|(h, p)| (h.to_string(), String::from_utf8(p).unwrap()));
        let hp = |h: &str, p: &str| Some((h.to_string(), p.to_string()));
        assert_eq!(
            p("https://galene.org:8443/group/a/"),
            hp("galene.org:8443", "/group/a/")
        );
        assert_eq!(p("https://u:p@h/group/%61/?q#f"), hp("h", "/group/a/"));
        assert_eq!(p("//h/group/a/"), hp("h", "/group/a/"));
        assert_eq!(p("/group/a/"), hp("", "/group/a/"));
        assert_eq!(p("https://[::1]:80/x"), hp("[::1]:80", "/x"));
        assert_eq!(p("mailto:x@y"), hp("", ""));
        assert_eq!(p("https://h:x/group/a/"), None);
        assert_eq!(p("https://h/group/%zz/"), None);
        assert_eq!(p(":/group/a/"), None);
        assert_eq!(p("https://h/\n"), None);
    }

    fn keys() -> Vec<JsonObject> {
        vec![obj(
            r#"{"alg":"HS256","k":"H7pCkktUl5KyPCZ7CKw09y1j460tfIv4dRcS1XstUKY","key_ops":["sign","verify"],"kty":"oct"}"#,
        )]
    }

    #[test]
    fn jwt() {
        let keys = keys();
        let good = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqb2huIiwiYXVkIjoiaHR0cHM6Ly9nYWxlbmUub3JnOjg0NDMvZ3JvdXAvYXV0aC8iLCJwZXJtaXNzaW9ucyI6WyJwcmVzZW50Il0sImlhdCI6MTY0NTMxMDI5NCwiZXhwIjoyOTA2NzUwMjk0LCJpc3MiOiJodHRwOi8vbG9jYWxob3N0OjEyMzQvIn0.6xXpgBkBMn4PSBpnwYHb-gRn_Q97Yq9DoKkAf2_6iwc";
        let tok = parse(good, &keys).unwrap().unwrap();
        let present = vec!["present".to_string()];
        assert_eq!(
            tok.grant("galene.org:8443", "auth").unwrap(),
            Grant {
                username: "john".into(),
                permissions: present.clone()
            }
        );
        assert_eq!(
            tok.grant("GALENE.org:8443", "auth").unwrap().username,
            "john"
        );
        assert!(tok.grant("", "auth").is_ok());
        assert!(tok.grant("galene.org", "auth").is_err());
        assert!(tok.grant("galene.org:8443", "not-auth").is_err());
        assert!(tok.grant("galene.org:8443", "auth/subgroup").is_err());

        let empty_sub = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIiLCJhdWQiOiJodHRwczovL2dhbGVuZS5vcmc6ODQ0My9ncm91cC9hdXRoLyIsInBlcm1pc3Npb25zIjpbInByZXNlbnQiXSwiaWF0IjoxNjQ1MzEwMjk0LCJleHAiOjI5MDY3NTAyOTQsImlzcyI6Imh0dHA6Ly9sb2NhbGhvc3Q6MTIzNC8ifQo.xwpHIRzKAIgiHKG1pVQyZlXcolmvRwNvBm6FN2gTwZw";
        let tok = parse(empty_sub, &keys).unwrap().unwrap();
        assert_eq!(
            tok.grant("galene.org:8443", "auth").unwrap(),
            Grant {
                username: String::new(),
                permissions: present.clone()
            }
        );

        let no_sub = "eyJhbGciOiJIUzI1NiJ9.eyJhdWQiOiJodHRwczovL2dhbGVuZS5vcmc6ODQ0My9ncm91cC9hdXRoLyIsInBlcm1pc3Npb25zIjpbInByZXNlbnQiXSwiaWF0IjoxNjQ1MzEwMjk0LCJleHAiOjI5MDY3NTAyOTQsImlzcyI6Imh0dHA6Ly9sb2NhbGhvc3Q6MTIzNC8ifQo.7LvoZEKPNVvsRe8SjLxmKa1TgjTA4ZQo2LMPJSXl-ro";
        let tok = parse(no_sub, &keys).unwrap().unwrap();
        assert_eq!(
            tok.grant("galene.org:8443", "auth").unwrap(),
            Grant {
                username: String::new(),
                permissions: present
            }
        );

        let bad = "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJzdWIiOiJqb2huIiwiYXVkIjoiaHR0cHM6Ly9nYWxlbmUub3JnOjg0NDMvZ3JvdXAvYXV0aC8iLCJwZXJtaXNzaW9ucyI6WyJwcmVzZW50Il0sImlhdCI6MTY0NTMxMDQ2OSwiZXhwIjoyOTA2NzUwNDY5LCJpc3MiOiJodHRwOi8vbG9jYWxob3N0OjEyMzQvIn0.";
        assert!(parse(bad, &keys).is_err());

        let expired = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqb2huIiwiYXVkIjoiaHR0cHM6Ly9nYWxlbmUub3JnOjg0NDMvZ3JvdXAvYXV0aC8iLCJwZXJtaXNzaW9ucyI6WyJwcmVzZW50Il0sImlhdCI6MTY0NTMxMDMyMiwiZXhwIjoxNjQ1MzEwMzUyLCJpc3MiOiJodHRwOi8vbG9jYWxob3N0OjEyMzQvIn0.jyqRhoV6iK54SvlP33Fy630aDo-sLNmKKi1kcfqs378";
        let e = parse(expired, &keys).unwrap_err();
        assert!(e.to_string().contains("expired"), "{e}");

        let none = "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJzdWIiOiJqb2huIiwiYXVkIjoiaHR0cHM6Ly9nYWxlbmUub3JnOjg0NDMvZ3JvdXAvYXV0aC8iLCJwZXJtaXNzaW9ucyI6WyJwcmVzZW50Il0sImlhdCI6MTY0NTMxMDQwMSwiZXhwIjoxNjQ1MzEwNDMxLCJpc3MiOiJodHRwOi8vbG9jYWxob3N0OjEyMzQvIn0.";
        assert!(parse(none, &keys).is_err());

        let subgroups = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqb2huIiwiYXVkIjoiaHR0cHM6Ly9nYWxlbmUub3JnOjg0NDMvZ3JvdXAvYXV0aC8iLCJpbmNsdWRlLXN1Ymdyb3VwcyI6dHJ1ZSwicGVybWlzc2lvbnMiOlsicHJlc2VudCJdLCJpYXQiOjE2NDUzMTAyOTQsImV4cCI6MjkwNjc1MDI5NCwiaXNzIjoiaHR0cDovL2xvY2FsaG9zdDoxMjM0LyJ9.ty4B7cJPCGJPMadwOCNMGQirIByj1L9AxWiDFnBm5wA";
        let tok = parse(subgroups, &keys).unwrap().unwrap();
        tok.grant("galene.org:8443", "auth/subgroup").unwrap();

        // tampered signature
        let tampered = format!("{}x", &good[..good.len() - 1]);
        assert!(parse(&tampered, &keys).is_err());
        // not JWTs: fall back to stateful tokens
        for t in ["token", "a.b", "a.b.c.d", "e30.!!.x", "W10.e30.x"] {
            assert!(parse(t, &keys).unwrap().is_none(), "{t}");
        }
        // looks like a JWT, but no alg
        assert!(parse("e30.e30.x", &keys).is_err());
    }

    fn sign(header: &str, claims: &str, sk: &SigningKey) -> String {
        let msg = format!("{}.{}", RAW_URL.encode(header), RAW_URL.encode(claims));
        let sig: Signature = sk.sign(msg.as_bytes());
        format!("{msg}.{}", RAW_URL.encode(sig.to_bytes()))
    }

    #[test]
    fn jwt_es256_and_claims() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let point = sk.verifying_key().to_sec1_point(false);
        let jwk = |kid: &str| {
            obj(&format!(
                r#"{{"kty":"EC","alg":"ES256","crv":"P-256","kid":"{kid}","x":"{}","y":"{}"}}"#,
                RAW_URL.encode(point.x().unwrap()),
                RAW_URL.encode(point.y().unwrap())
            ))
        };
        let other = SigningKey::from_slice(&[8u8; 32]).unwrap();
        let p2 = other.verifying_key().to_sec1_point(false);
        let wrong = obj(&format!(
            r#"{{"kty":"EC","alg":"ES256","crv":"P-256","kid":"k2","x":"{}","y":"{}"}}"#,
            RAW_URL.encode(p2.x().unwrap()),
            RAW_URL.encode(p2.y().unwrap())
        ));
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let claims = |extra: &str| {
            format!(
                r#"{{"aud":["x","https://h/group/g/"],"exp":{},"permissions":null{extra}}}"#,
                now + 60
            )
        };
        let keys = vec![wrong, jwk("k1")];

        let t = sign(r#"{"alg":"ES256"}"#, &claims(""), &sk);
        let tok = parse(&t, &keys).unwrap().unwrap();
        assert_eq!(tok.grant("h", "g").unwrap(), Grant::default());
        // kid selects the key
        let t = sign(r#"{"alg":"ES256","kid":"k1"}"#, &claims(""), &sk);
        assert!(parse(&t, &keys).unwrap().is_some());
        let t = sign(r#"{"alg":"ES256","kid":"k2"}"#, &claims(""), &sk);
        assert!(parse(&t, &keys).is_err());
        let t = sign(r#"{"alg":"ES256","kid":"k3"}"#, &claims(""), &sk);
        assert!(parse(&t, &keys).is_err());
        // alg must match the key
        let t = sign(r#"{"alg":"ES384"}"#, &claims(""), &sk);
        assert!(parse(&t, &keys).is_err());

        let check = |c: &str| parse(&sign(r#"{"alg":"ES256"}"#, c, &sk), &keys);
        assert!(check(&format!(r#"{{"exp":{}}}"#, now - 2)).is_ok()); // leeway
        assert!(check(&format!(r#"{{"exp":{}}}"#, now - 10)).is_err());
        assert!(check(r#"{"exp":0}"#).is_err());
        assert!(check(r#"{"exp":"soon"}"#).is_err());
        assert!(check(&format!(r#"{{"exp":{},"nbf":{}}}"#, now + 60, now + 30)).is_err());
        assert!(check(&format!(r#"{{"exp":{},"iat":{}}}"#, now + 60, now + 30)).is_err());
        assert!(check(&format!(r#"{{"exp":{},"iat":{}}}"#, now + 60, now + 2)).is_ok());

        let tok = check(&claims(r#","sub":3"#)).unwrap().unwrap();
        assert!(tok.grant("h", "g").is_err());
        let tok = check(&format!(r#"{{"exp":{},"aud":[1]}}"#, now + 60))
            .unwrap()
            .unwrap();
        assert!(tok.grant("", "g").is_err());
        let tok = check(&format!(
            r#"{{"exp":{},"aud":"https://h/group/g/","permissions":["op",1]}}"#,
            now + 60
        ))
        .unwrap()
        .unwrap();
        assert!(tok.grant("", "g").is_err());
    }
}

#[cfg(test)]
#[path = "../../../../tests/galene/token/jwt_test.rs"]
#[expect(deprecated, reason = "Galène's test checks tokens with check")]
#[expect(clippy::absolute_paths, reason = "Galène's test, kept as ported")]
mod galene_jwt_test;
