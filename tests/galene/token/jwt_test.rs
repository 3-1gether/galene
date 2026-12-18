// Port of galene/token/jwt_test.go. Do not modify: see tests/galene/README.md.

use super::*;

// Go's Parse (token.go), which shadows this module's JWT-only parse.
use crate::token::{TokenStore, parse};

#[test]
fn test_jwkhs256() {
    let key = r#"{
            "kty":"oct",
            "alg":"HS256",
            "k":"4S9YZLHK1traIaXQooCnPfBw_yR8j9VEPaAMWAog_YQ"
        }"#;
    let j: JsonObject = match serde_json::from_str(key) {
        Ok(j) => j,
        Err(err) => panic!("Unmarshal: {err}"),
    };
    let k = match parse_key(&j) {
        Ok(k) => k,
        Err(err) => panic!("ParseKey: {err}"),
    };
    assert!(
        matches!(&k, Key::Hmac(kk) if kk.len() == 32),
        "ParseKey: got {k:?}"
    );
}

#[test]
fn test_jwkes256() {
    let key = r#"{
            "kty":"EC",
            "alg":"ES256",
            "crv":"P-256",
            "x":"dElK9qBNyCpRXdvJsn4GdjrFzScSzpkz_I0JhKbYC88",
            "y":"pBhVb37haKvwEoleoW3qxnT4y5bK35_RTP7_RmFKR6Q"
        }"#;
    let j: JsonObject = match serde_json::from_str(key) {
        Ok(j) => j,
        Err(err) => panic!("Unmarshal: {err}"),
    };
    let k = match parse_key(&j) {
        Ok(k) => k,
        Err(err) => panic!("ParseKey: {err}"),
    };
    // A p256 VerifyingKey is an ECDSA public key on P-256 by its type.
    let Key::Ec(kk) = &k else {
        panic!("ParseKey: got {k:?}");
    };
    // Decoding the point back checks that it is on the curve.
    let point = kk.to_sec1_point(false);
    assert!(
        p256::ecdsa::VerifyingKey::from_sec1_bytes(point.as_bytes()).is_ok(),
        "point is not on curve"
    );
}

#[test]
fn test_jwkrs256() {
    let key = r#"{
            "kty": "RSA",
            "alg": "RS256",
            "n": "pkW_7FkYAlKo4NSs-npeA4y6hHZk274RmQ1pf1nqNmXfipYqO4yySLWERZlj3B_yOCkXGn_MPQ-dZ5wiJEi1wW2RNMzb4_r1Q2l2GWZDTRLz4GGHIV0ZCdupacjVXN4lIa-oNJx2N8Pgfsla2zYRkaE9Le19uG5ncP1TW6INqd9-bSll95PIF59OQ10BvZGgGc1MYqVNB0mI0Q9OwSG4R2yaPGAnp8v2Wdjc0hDHzNBHajcjzsx0ZTM44s-rj-1-Z0JN-Gx1tG2UTPvrWXJcqfLvwE-9mGPfct8NgMDDdS_dX-xNF3RK-F93OwVfg6lccnCwOWpNwF6ZoFqxEXFcxw",
            "e": "AQAB"
        }"#;
    let j: JsonObject = match serde_json::from_str(key) {
        Ok(j) => j,
        Err(err) => panic!("Unmarshal: {err}"),
    };
    let k = match parse_key(&j) {
        Ok(k) => k,
        Err(err) => panic!("ParseKey: {err}"),
    };
    // rsa.PublicKey.Size(): the modulus length in bytes.
    let size = |n: &[u8]| n.iter().skip_while(|b| **b == 0).count();
    assert!(
        matches!(&k, Key::Rsa { n, .. } if size(n) == 256),
        "ParseKey: got {k:?}"
    );
}

#[test]
fn test_match_group() {
    struct Tt {
        p: &'static str,
        g: &'static str,
        s: bool,
    }
    let tt = |p, g, s| Tt { p, g, s };
    let good = [
        tt("/group/a/", "a", false),
        tt("/group/a/b/", "a/b", false),
        tt("/group/a/", "a", true),
        tt("/group/a/", "a/b", true),
        tt("/group/a/b/", "a/b", true),
        tt("/group/a/b/", "a/b/c", true),
    ];

    let bad = [
        tt("/group/a/", "b", false),
        tt("/group/a", "a", false),
        tt("/group/a", "a", true),
        tt("/group/a/", "a/b", false),
        tt("/group/a/b/", "a", false),
        tt("/group/a/b/", "a", true),
    ];

    let mut failed = false;
    for test in &good {
        if !match_group(test.p.as_bytes(), test.g, test.s) {
            eprintln!("{} {} {} didn't match", test.p, test.g, test.s);
            failed = true;
        }
    }

    for test in &bad {
        if match_group(test.p.as_bytes(), test.g, test.s) {
            eprintln!("{} {} {} matched", test.p, test.g, test.s);
            failed = true;
        }
    }
    assert!(!failed);
}

#[test]
fn test_jwt() {
    let key = r#"{"alg":"HS256","k":"H7pCkktUl5KyPCZ7CKw09y1j460tfIv4dRcS1XstUKY","key_ops":["sign","verify"],"kty":"oct"}"#;
    let k: JsonObject = match serde_json::from_str(key) {
        Ok(k) => k,
        Err(err) => panic!("Unmarshal: {err}"),
    };

    let keys = vec![k];
    // Go's package-level stateful token state, with no file name set.
    let tokens = TokenStore::new(None);
    let present = vec!["present".to_string()];
    let mut failed = false;

    let good_token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqb2huIiwiYXVkIjoiaHR0cHM6Ly9nYWxlbmUub3JnOjg0NDMvZ3JvdXAvYXV0aC8iLCJwZXJtaXNzaW9ucyI6WyJwcmVzZW50Il0sImlhdCI6MTY0NTMxMDI5NCwiZXhwIjoyOTA2NzUwMjk0LCJpc3MiOiJodHRwOi8vbG9jYWxob3N0OjEyMzQvIn0.6xXpgBkBMn4PSBpnwYHb-gRn_Q97Yq9DoKkAf2_6iwc";

    let tok = match parse(good_token, &keys, &tokens) {
        Ok(tok) => tok,
        Err(err) => panic!("Couldn't parse goodToken: {err}"),
    };

    match tok.check("galene.org:8443", "auth") {
        Ok((username, perms)) => {
            if username != "john" || perms != present {
                eprintln!("Expected john, [present], got {username} {perms:?}");
                failed = true;
            }
        }
        Err(err) => {
            eprintln!("goodToken is not valid: {err}");
            failed = true;
        }
    }

    match tok.check("galene.org:8443", "auth") {
        Ok((username, perms)) => {
            if username != "john" || perms != present {
                eprintln!("Expected john, [present], got {username} {perms:?}");
                failed = true;
            }
        }
        Err(err) => {
            eprintln!("goodToken is not valid: {err}");
            failed = true;
        }
    }

    if let Err(err) = tok.check("", "auth") {
        eprintln!("goodToken is not valid: {err}");
        failed = true;
    }

    if tok.check("galene.org", "auth").is_ok() {
        eprintln!("goodToken is valid for wrong hostname");
        failed = true;
    }

    if tok.check("galene.org:8443", "not-auth").is_ok() {
        eprintln!("goodToken is valid for wrong group");
        failed = true;
    }

    if tok.check("galene.org:8443", "auth/subgroup").is_ok() {
        eprintln!("goodToken is valid for subgroup");
        failed = true;
    }

    let empty_sub_token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIiLCJhdWQiOiJodHRwczovL2dhbGVuZS5vcmc6ODQ0My9ncm91cC9hdXRoLyIsInBlcm1pc3Npb25zIjpbInByZXNlbnQiXSwiaWF0IjoxNjQ1MzEwMjk0LCJleHAiOjI5MDY3NTAyOTQsImlzcyI6Imh0dHA6Ly9sb2NhbGhvc3Q6MTIzNC8ifQo.xwpHIRzKAIgiHKG1pVQyZlXcolmvRwNvBm6FN2gTwZw";

    let tok = match parse(empty_sub_token, &keys, &tokens) {
        Ok(tok) => tok,
        Err(err) => panic!("Couldn't parse emptySubToken: {err}"),
    };
    match tok.check("galene.org:8443", "auth") {
        Ok((username, perms)) => {
            if !username.is_empty() || perms != present {
                eprintln!("Expected \"\", [present], got {username} {perms:?}");
                failed = true;
            }
        }
        Err(err) => {
            eprintln!("anonymousToken is not valid: {err}");
            failed = true;
        }
    }

    let no_sub_token = "eyJhbGciOiJIUzI1NiJ9.eyJhdWQiOiJodHRwczovL2dhbGVuZS5vcmc6ODQ0My9ncm91cC9hdXRoLyIsInBlcm1pc3Npb25zIjpbInByZXNlbnQiXSwiaWF0IjoxNjQ1MzEwMjk0LCJleHAiOjI5MDY3NTAyOTQsImlzcyI6Imh0dHA6Ly9sb2NhbGhvc3Q6MTIzNC8ifQo.7LvoZEKPNVvsRe8SjLxmKa1TgjTA4ZQo2LMPJSXl-ro";

    let tok = match parse(no_sub_token, &keys, &tokens) {
        Ok(tok) => tok,
        Err(err) => panic!("Couldn't parse noSubToken: {err}"),
    };
    match tok.check("galene.org:8443", "auth") {
        Ok((username, perms)) => {
            if !username.is_empty() || perms != present {
                eprintln!("Expected \"\", [present], got {username} {perms:?}");
                failed = true;
            }
        }
        Err(err) => {
            eprintln!("noSubToken is not valid: {err}");
            failed = true;
        }
    }

    let bad_token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJzdWIiOiJqb2huIiwiYXVkIjoiaHR0cHM6Ly9nYWxlbmUub3JnOjg0NDMvZ3JvdXAvYXV0aC8iLCJwZXJtaXNzaW9ucyI6WyJwcmVzZW50Il0sImlhdCI6MTY0NTMxMDQ2OSwiZXhwIjoyOTA2NzUwNDY5LCJpc3MiOiJodHRwOi8vbG9jYWxob3N0OjEyMzQvIn0.";

    if parse(bad_token, &keys, &tokens).is_ok() {
        eprintln!("badToken is good");
        failed = true;
    }

    let expired_token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqb2huIiwiYXVkIjoiaHR0cHM6Ly9nYWxlbmUub3JnOjg0NDMvZ3JvdXAvYXV0aC8iLCJwZXJtaXNzaW9ucyI6WyJwcmVzZW50Il0sImlhdCI6MTY0NTMxMDMyMiwiZXhwIjoxNjQ1MzEwMzUyLCJpc3MiOiJodHRwOi8vbG9jYWxob3N0OjEyMzQvIn0.jyqRhoV6iK54SvlP33Fy630aDo-sLNmKKi1kcfqs378";

    if parse(expired_token, &keys, &tokens).is_ok() {
        eprintln!("expiredToken is good");
        failed = true;
    }

    let none_token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJzdWIiOiJqb2huIiwiYXVkIjoiaHR0cHM6Ly9nYWxlbmUub3JnOjg0NDMvZ3JvdXAvYXV0aC8iLCJwZXJtaXNzaW9ucyI6WyJwcmVzZW50Il0sImlhdCI6MTY0NTMxMDQwMSwiZXhwIjoxNjQ1MzEwNDMxLCJpc3MiOiJodHRwOi8vbG9jYWxob3N0OjEyMzQvIn0.";
    if parse(none_token, &keys, &tokens).is_ok() {
        eprintln!("noneToken is good");
        failed = true;
    }

    let subgroups_token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqb2huIiwiYXVkIjoiaHR0cHM6Ly9nYWxlbmUub3JnOjg0NDMvZ3JvdXAvYXV0aC8iLCJpbmNsdWRlLXN1Ymdyb3VwcyI6dHJ1ZSwicGVybWlzc2lvbnMiOlsicHJlc2VudCJdLCJpYXQiOjE2NDUzMTAyOTQsImV4cCI6MjkwNjc1MDI5NCwiaXNzIjoiaHR0cDovL2xvY2FsaG9zdDoxMjM0LyJ9.ty4B7cJPCGJPMadwOCNMGQirIByj1L9AxWiDFnBm5wA";
    let tok = match parse(subgroups_token, &keys, &tokens) {
        Ok(tok) => tok,
        Err(err) => panic!("subgroupsToken is not valid: {err}"),
    };

    if let Err(err) = tok.check("galene.org:8443", "auth/subgroup") {
        eprintln!("subgroupsToken is not valid for subgroup: {err}");
        failed = true;
    }

    assert!(!failed);
}
