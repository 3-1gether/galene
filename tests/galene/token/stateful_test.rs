// Port of galene/token/stateful_test.go. Do not modify: see tests/galene/README.md.

use super::*;

use std::path::Path;

use time::Duration;

fn time_equal(a: Option<OffsetDateTime>, b: Option<OffsetDateTime>) -> bool {
    if a.is_none() && b.is_none() {
        return true;
    }

    if let (Some(a), Some(b)) = (a, b) {
        return a == b;
    }

    false
}

fn equal(a: &Stateful, b: &Stateful) -> bool {
    if a.token != b.token
        || a.group != b.group
        || a.username != b.username
        || a.permissions != b.permissions
        || !time_equal(a.expires, b.expires)
        || a.issued_by != b.issued_by
        || !time_equal(a.issued_at, b.issued_at)
    {
        return false;
    }

    true
}

#[test]
fn test_stateful_check() {
    let now = OffsetDateTime::now_utc();
    let past = now - Duration::hours(1);
    let near_future = now + Duration::hours(1) / 2;
    let future = now + Duration::hours(1);
    let user = "user".to_string();
    let user2 = "user2".to_string();
    let token1 = Stateful {
        token: "token".into(),
        group: "group".into(),
        username: Some(user.clone()),
        permissions: Some(vec!["present".into(), "message".into()]),
        expires: Some(future),
        ..Default::default()
    };
    let token2 = Stateful {
        token: "token".into(),
        group: "group".into(),
        permissions: Some(vec!["present".into(), "message".into()]),
        expires: Some(future),
        ..Default::default()
    };
    let token3 = Stateful {
        token: "token".into(),
        group: "group".into(),
        username: Some(user.clone()),
        permissions: Some(vec!["present".into(), "message".into()]),
        expires: Some(past),
        ..Default::default()
    };
    let token4 = Stateful {
        token: "token".into(),
        group: "group".into(),
        username: Some(user.clone()),
        permissions: Some(vec!["present".into(), "message".into()]),
        expires: Some(future),
        not_before: Some(near_future),
        ..Default::default()
    };
    let token5 = Stateful {
        token: "token".into(),
        group: "group".into(),
        include_subgroups: true,
        username: Some(user.clone()),
        permissions: Some(vec!["present".into(), "message".into()]),
        expires: Some(future),
        ..Default::default()
    };
    let token6 = Stateful {
        token: "token".into(),
        group: "".into(),
        include_subgroups: false,
        username: Some(user.clone()),
        permissions: Some(vec!["present".into(), "message".into()]),
        expires: Some(future),
        ..Default::default()
    };
    let token7 = Stateful {
        token: "token".into(),
        group: "".into(),
        include_subgroups: true,
        username: Some(user.clone()),
        permissions: Some(vec!["present".into(), "message".into()]),
        expires: Some(future),
        ..Default::default()
    };

    struct Success<'a> {
        token: &'a Stateful,
        group: &'a str,
        username: Option<&'a str>,
        exp_username: &'a str,
        exp_permissions: Vec<String>,
    }
    let pm = || vec!["present".to_string(), "message".to_string()];
    let success = [
        Success {
            token: &token1,
            group: "group",
            username: Some(&user),
            exp_username: &user,
            exp_permissions: pm(),
        },
        Success {
            token: &token1,
            group: "group",
            username: Some(&user2),
            exp_username: &user,
            exp_permissions: pm(),
        },
        Success {
            token: &token1,
            group: "group",
            username: None,
            exp_username: &user,
            exp_permissions: pm(),
        },
        Success {
            token: &token2,
            group: "group",
            username: Some(&user),
            exp_username: "",
            exp_permissions: pm(),
        },
        Success {
            token: &token5,
            group: "group",
            username: Some(&user),
            exp_username: "user",
            exp_permissions: pm(),
        },
        Success {
            token: &token5,
            group: "group/subgroup",
            username: Some(&user),
            exp_username: "user",
            exp_permissions: pm(),
        },
        Success {
            token: &token7,
            group: "group/subgroup",
            username: Some(&user),
            exp_username: "user",
            exp_permissions: pm(),
        },
        Success {
            token: &token7,
            group: "",
            username: Some(&user),
            exp_username: "user",
            exp_permissions: pm(),
        },
    ];

    for (i, s) in success.iter().enumerate() {
        let r = s.token.check("", s.group);
        assert!(
            matches!(&r, Ok((u, p)) if u == s.exp_username && *p == s.exp_permissions),
            "Check {i} failed: {:?} {} {:?} -> {r:?}",
            s.token,
            s.group,
            s.username
        );
    }

    struct Failure<'a> {
        token: &'a Stateful,
        group: &'a str,
        username: Option<&'a str>,
    }
    let failure = [
        Failure {
            token: &token1,
            group: "group2",
            username: Some(&user),
        },
        Failure {
            token: &token3,
            group: "group",
            username: Some(&user),
        },
        Failure {
            token: &token4,
            group: "group",
            username: Some(&user),
        },
        Failure {
            token: &token5,
            group: "groups",
            username: Some(&user),
        },
        Failure {
            token: &token6,
            group: "",
            username: Some(&user),
        },
        Failure {
            token: &token6,
            group: "group",
            username: Some(&user),
        },
    ];

    for (i, s) in failure.iter().enumerate() {
        let r = s.token.check("", s.group);
        assert!(
            r.is_err(),
            "Check {i} succeded: {:?} {} {:?} -> {r:?}",
            s.token,
            s.group,
            s.username
        );
    }
}

fn read_token_file(filename: &Path) -> Vec<Stateful> {
    let data = fs::read(filename).unwrap();
    let mut a = Vec::new();
    for t in serde_json::Deserializer::from_slice(&data).into_iter::<Stateful>() {
        a.push(t.unwrap());
    }
    a
}

fn expect_token_array(a: &[Stateful], b: &[Stateful]) {
    assert_eq!(a.len(), b.len(), "Bad length: {} != {}", a.len(), b.len());
    let mut aa = a.to_vec();
    aa.sort_by(|x, y| x.token.cmp(&y.token));
    let mut bb = b.to_vec();
    bb.sort_by(|x, y| x.token.cmp(&y.token));

    assert_eq!(
        aa.len(),
        bb.len(),
        "Not equal: {} != {}",
        aa.len(),
        bb.len()
    );

    for (i, ta) in aa.iter().enumerate() {
        let tb = &bb[i];
        assert!(equal(ta, tb), "Not equal: {ta:?} != {tb:?}");
    }
}

fn expect_tokens(tokens: &HashMap<String, Stateful>, value: &[Stateful]) {
    let mut a = Vec::with_capacity(tokens.len());
    for (tok, token) in tokens {
        assert_eq!(
            *tok, token.token,
            "Inconsistent token: {tok} != {}",
            token.token
        );
        a.push(token.clone());
    }
    expect_token_array(&a, value);
}

fn expect_token_file(filename: &Path, value: &[Stateful]) {
    let a = read_token_file(filename);
    expect_token_array(&a, value);
}

#[test]
fn test_token_storage() {
    let d = tempfile::tempdir().unwrap();
    let filename = d.path().join("test.jsonl");
    let s = TokenStore::new(Some(filename.clone()));
    let now = OffsetDateTime::now_utc();
    let past = now - Duration::hours(1);
    let near_future = now + Duration::hours(1) / 2;
    let future = now + Duration::hours(1);
    let user1 = "user1".to_string();
    let user2 = "user2".to_string();
    let user3 = "user3".to_string();
    let mut tokens = vec![
        Stateful {
            token: "tok1".into(),
            group: "test".into(),
            username: Some(user1),
            permissions: Some(vec!["present".into(), "message".into()]),
            expires: Some(future),
            ..Default::default()
        },
        Stateful {
            token: "tok2".into(),
            group: "test".into(),
            username: Some(user2),
            permissions: Some(vec!["present".into(), "record".into(), "message".into()]),
            expires: Some(near_future),
            not_before: Some(past),
            ..Default::default()
        },
        Stateful {
            token: "tok3".into(),
            group: "test".into(),
            username: Some(user3),
            permissions: Some(vec!["present".into(), "message".into()]),
            expires: Some(near_future),
            ..Default::default()
        },
    ];
    for (i, token) in tokens.iter().enumerate() {
        let new = match s.update(token.clone(), "") {
            Ok(new) => new,
            Err(err) => panic!("Add: {err}"),
        };
        assert!(equal(&new, token), "Add: got {new:?}, expected {token:?}");
        expect_tokens(&s.lock().tokens, &tokens[..i + 1]);
        expect_token_file(&filename, &tokens[..i + 1]);
    }

    s.lock().mod_time = None;
    if let Err(err) = s.lock().load() {
        panic!("Load: {err}");
    }
    expect_tokens(&s.lock().tokens, &tokens);

    let (t1, etag) = match s.get("tok2") {
        Ok(r) => r,
        Err(err) => panic!("Get: {err}"),
    };
    let mut t2 = t1.clone();
    let soon = now + Duration::hours(1);
    t2.expires = Some(soon);
    let err = s.update(t2.clone(), "").err();
    assert!(
        matches!(err, Some(Error::TagMismatch)),
        "Update: got {err:?}, expected ErrTagMismatch"
    );
    let err = s.update(t2.clone(), "\"bad\"").err();
    assert!(
        matches!(err, Some(Error::TagMismatch)),
        "Update: got {err:?}, expected ErrTagMismatch"
    );
    let new = match s.update(t2.clone(), &etag) {
        Ok(new) => new,
        Err(err) => panic!("Update: {err}"),
    };
    tokens[1].expires = Some(future);
    assert!(
        equal(&new, &tokens[1]),
        "Edit: got {:?}, expected {new:?}",
        tokens[1]
    );
    expect_tokens(&s.lock().tokens, &tokens);
    expect_token_file(&filename, &tokens);

    s.lock().tokens.clear();

    if let Err(err) = s.lock().rewrite() {
        panic!("rewrite(empty): {err}");
    }

    let err = fs::metadata(&filename).err();
    assert!(
        err.as_ref()
            .is_some_and(|e| e.kind() == io::ErrorKind::NotFound),
        "existence check: {err:?}"
    );
}

#[test]
fn test_expire() {
    let d = tempfile::tempdir().unwrap();
    let filename = d.path().join("test.jsonl");
    let s = TokenStore::new(Some(filename.clone()));
    let now = OffsetDateTime::now_utc();
    let future = now + Duration::hours(1);
    let past = now - Duration::hours(24 * 6);
    let long_past = now - Duration::hours(24 * 8);
    let user = "user".to_string();

    let tokens = vec![
        Stateful {
            token: "tok1".into(),
            group: "test".into(),
            username: Some(user.clone()),
            permissions: Some(vec!["present".into(), "message".into()]),
            expires: Some(now),
            ..Default::default()
        },
        Stateful {
            token: "tok2".into(),
            group: "test".into(),
            username: Some(user.clone()),
            permissions: Some(vec!["present".into(), "message".into()]),
            expires: Some(future),
            ..Default::default()
        },
        Stateful {
            token: "tok3".into(),
            group: "test".into(),
            username: Some(user.clone()),
            permissions: Some(vec!["present".into(), "message".into()]),
            expires: Some(now),
            ..Default::default()
        },
        Stateful {
            token: "tok4".into(),
            group: "test".into(),
            username: Some(user.clone()),
            permissions: Some(vec!["present".into(), "message".into()]),
            expires: Some(past),
            ..Default::default()
        },
        Stateful {
            token: "tok5".into(),
            group: "test".into(),
            username: Some(user.clone()),
            permissions: Some(vec!["present".into(), "message".into()]),
            expires: Some(long_past),
            ..Default::default()
        },
    ];

    for token in &tokens {
        if let Err(err) = s.update(token.clone(), "") {
            panic!("Add: {err}");
        }
    }

    expect_tokens(&s.lock().tokens, &tokens);
    expect_token_file(&filename, &tokens);

    if let Err(err) = s.expire() {
        panic!("Expire: {err}");
    }

    expect_tokens(&s.lock().tokens, &tokens[..tokens.len() - 1]);
    expect_token_file(&filename, &tokens[..tokens.len() - 1]);
}
