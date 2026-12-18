// Port of galene/token/token_test.go. Do not modify: see tests/galene/README.md.

use super::*;

use time::{Duration, OffsetDateTime};

#[test]
fn test_token() {
    let d = tempfile::tempdir().unwrap();
    let filename = d.path().join("test.jsonl");
    // Go's package-level stateful token state.
    let tokens = TokenStore::new(Some(filename.clone()));

    let f = crate::private_options()
        .create(true)
        .append(true)
        .open(&filename);
    if let Err(err) = f {
        panic!("Create: {err}");
    }
    drop(f);

    let future = OffsetDateTime::now_utc() + Duration::hours(1);
    let user = "user".to_string();
    let r = tokens.update(
        Stateful {
            token: "token".into(),
            group: "group".into(),
            username: Some(user),
            permissions: Some(vec!["present".into()]),
            expires: Some(future),
            ..Default::default()
        },
        "",
    );
    if let Err(err) = r {
        panic!("Add: {err}");
    }

    let token = match parse("token", &[], &tokens) {
        Ok(token) => token,
        Err(err) => panic!("Parse: {err}"),
    };

    if let Err(err) = token.check("galene.org:8443", "group") {
        panic!("Check: {err}");
    }

    let token = parse("bad", &[], &tokens);
    assert!(token.is_err(), "Expected error, got {token:?}");

    let token = parse("bad", &Vec::<JsonObject>::new(), &tokens);
    assert!(token.is_err(), "Expected error, got {token:?}");
}
