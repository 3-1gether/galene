// Port of galene/group/description_test.go. Do not modify: see tests/galene/README.md.

use super::*;

use std::fs;
use std::path::Path;

use crate::GroupStore;

#[test]
fn test_marshal_user_description() {
    let tests = [
        r#"{}"#,
        r#"{"permissions":"present"}"#,
        r#"{"password":"secret"}"#,
        r#"{"password":"secret","permissions":"present"}"#,
        r#"{"password":"secret","permissions":["present"]}"#,
        r#"{"password":{"type":"wildcard"},"permissions":"observe"}"#,
        r#"{"password":{"type":"wildcard"},"permissions":[]}"#,
    ];

    let mut failed = false;
    for test in tests {
        let u: UserDescription = match serde_json::from_str(test) {
            Ok(u) => u,
            Err(err) => {
                eprintln!("Unmarshal {test}: {err}");
                failed = true;
                continue;
            }
        };
        let v = serde_json::to_string(&u);
        if !matches!(&v, Ok(v) if v == test) {
            eprintln!("Marshal {test}: got {v:?}");
            failed = true;
        }
    }
    assert!(!failed);
}

#[test]
fn test_empty_json() {
    struct EmptyTest {
        value: Result<String, serde_json::Error>,
        result: &'static str,
        name: &'static str,
    }

    let empty_tests = [
        EmptyTest {
            value: serde_json::to_string(&Password::default()),
            result: "{}",
            name: "password",
        },
        EmptyTest {
            value: serde_json::to_string(&Permissions::default()),
            result: "null",
            name: "permissions",
        },
        EmptyTest {
            value: serde_json::to_string(&UserDescription::default()),
            result: "{}",
            name: "user description",
        },
    ];

    let mut failed = false;
    for v in empty_tests {
        if !matches!(&v.value, Ok(b) if b == v.result) {
            eprintln!(
                "Marshal empty {}: {:?}, expected {:?}",
                v.name, v.value, v.result
            );
            failed = true;
        }
    }
    assert!(!failed);
}

const DESC_JSON: &str = r#"
{
    "max-history-age": 10,
    "auto-subgroups": true,
    "users": {
        "jch": {"password": "topsecret", "permissions": "op"},
        "john": {"password": "secret", "permissions": "present"},
        "james": {"password": "secret2", "permissions": "message"},
        "peter": {"password": "secret4"}
    },
    "wildcard-user":
        {"permissions": "message", "password": {"type":"wildcard"}}
}"#;

#[test]
fn test_description_json() {
    let d: Description = match serde_json::from_str(DESC_JSON) {
        Ok(d) => d,
        Err(err) => panic!("unmarshal: {err}"),
    };

    let dd = match serde_json::to_string(&d) {
        Ok(dd) => dd,
        Err(err) => panic!("marshal: {err}"),
    };

    let ddd: Description = match serde_json::from_str(&dd) {
        Ok(ddd) => ddd,
        Err(err) => panic!("unmarshal: {err}"),
    };

    assert!(d == ddd, "Got {ddd:?}, expected {d:?}");
}

const OBSOLETE_JSON: &str = r#"
{
   "op": [{"username": "jch","password": "topsecret"}],
   "max-history-age": 10,
   "allow-subgroups": true,
   "presenter": [
       {"username": "john", "password": "secret"}
   ],
   "other": [
       {"username": "james", "password": "secret2"},
       {"username": "peter", "password": "secret4"},
       {}
   ]
}"#;

// From galene/group/group_test.go, which shares the package.
fn permissions_equal(a: &[String], b: &[String]) -> bool {
    // nil case
    if a.is_empty() && b.is_empty() {
        return true;
    }
    if a.len() != b.len() {
        return false;
    }
    let mut aa = a.to_vec();
    aa.sort();
    let mut bb = b.to_vec();
    bb.sort();
    aa == bb
}

#[test]
fn test_upgrade_description() {
    let d1: Description = match serde_json::from_str(DESC_JSON) {
        Ok(d) => d,
        Err(err) => panic!("unmarshal: {err}"),
    };
    let mut d2: Description = match serde_json::from_str(OBSOLETE_JSON) {
        Ok(d) => d,
        Err(err) => panic!("unmarshal: {err}"),
    };
    d2.upgrade();

    let mut failed = false;

    if d1.auto_subgroups != d2.auto_subgroups || d1.allow_subgroups != d2.allow_subgroups {
        eprintln!("AllowSubgroups not upgraded correctly");
        failed = true;
    }

    if !d2.op.is_empty() || !d2.presenter.is_empty() || !d2.other.is_empty() {
        eprintln!("legacy field is not nil");
        failed = true;
    }

    let len = |d: &Description| d.users.as_ref().map_or(0, |u| u.len());
    if len(&d1) != len(&d2) {
        eprintln!("length not equal: {} != {}", len(&d1), len(&d2));
        failed = true;
    }

    for (k, v1) in d1.users.iter().flatten() {
        if k == "peter" {
            // not representable in the old format
            continue;
        }
        let v2 = d2
            .users
            .as_ref()
            .and_then(|u| u.get(k))
            .cloned()
            .unwrap_or_default();
        if v1.password != v2.password
            || !permissions_equal(
                &v1.permissions.permissions(Some(&d1)),
                &v2.permissions.permissions(Some(&d2)),
            )
        {
            eprintln!("{k} not equal: {v1:?} != {v2:?}");
            failed = true;
        }
    }

    if d1.wildcard_user.is_some() || d2.wildcard_user.is_some() {
        let w1 = d1.wildcard_user.as_ref().unwrap();
        let w2 = d2.wildcard_user.as_ref().unwrap();
        if w1.password != w2.password
            || !permissions_equal(
                &w1.permissions.permissions(Some(&d1)),
                &w2.permissions.permissions(Some(&d2)),
            )
        {
            eprintln!("WildcardUser not equal: {w1:?} != {w2:?}");
            failed = true;
        }
    }

    assert!(!failed);
}

fn setup_test(dir: &Path, datadir: &Path, writable: bool) -> std::io::Result<GroupStore> {
    let store = GroupStore::new(dir, datadir);
    let mut conf = "{}";
    if writable {
        conf = r#"{"writableGroups": true}"#;
    }
    fs::write(datadir.join("config.json"), conf)?;
    Ok(store)
}

#[test]
fn test_non_writable_groups() {
    let (dir, datadir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let s = match setup_test(dir.path(), datadir.path(), false) {
        Ok(s) => s,
        Err(err) => panic!("setupTest: {err}"),
    };

    let mut failed = false;

    let err = s.get_description("test").err();
    if !matches!(err, Some(Error::NotFound)) {
        eprintln!("GetDescription: got {err:?}, expected ErrNotExist");
        failed = true;
    }

    let err = s
        .update_description("test", "", &Description::default())
        .err();
    if !matches!(err, Some(Error::NotAuthorised(NotAuthorised::NotWritable))) {
        eprintln!("UpdateDescription: got {err:?}, expected ErrDescriptionsNotWritable");
        failed = true;
    }

    assert!(!failed);
}

#[test]
fn test_writable_groups() {
    let (dir, datadir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let s = match setup_test(dir.path(), datadir.path(), true) {
        Ok(s) => s,
        Err(err) => panic!("setupTest: {err}"),
    };

    let mut failed = false;

    let err = s.get_description("test").err();
    if !matches!(err, Some(Error::NotFound)) {
        eprintln!("GetDescription: got {err:?}, expected ErrNotExist");
        failed = true;
    }

    let err = s
        .update_description("test", "\"etag\"", &Description::default())
        .err();
    if !matches!(err, Some(Error::TagMismatch)) {
        eprintln!("UpdateDescription: got {err:?}, expected ErrTagMismatch");
        failed = true;
    }

    if let Err(err) = s.update_description("test", "", &Description::default()) {
        panic!("UpdateDescription: got {err}");
    }

    if let Err(err) = s.get_description("test") {
        eprintln!("GetDescription: got {err}");
        failed = true;
    }

    let fi = fs::metadata(dir.path().join("test.json")).expect("Stat");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Go's FileMode of a regular file holds only the permission bits.
        let mode = fi.permissions().mode();
        if !fi.is_file() || mode & 0o7777 != 0o600 {
            eprintln!("Mode is 0o{:03o} (expected 0o600)", mode);
            failed = true;
        }
    }
    #[cfg(not(unix))]
    let _ = fi;

    let (mut desc, token) = match s.get_sanitised_description("test") {
        Ok((desc, token)) => {
            if token.is_empty() {
                eprintln!("GetSanitisedDescription: got empty token");
                failed = true;
            }
            (desc, token)
        }
        Err(err) => panic!("GetSanitisedDescription: got {err}"),
    };

    desc.display_name = "Test".into();

    let err = s.update_description("test", "\"badetag\"", &desc).err();
    if !matches!(err, Some(Error::TagMismatch)) {
        eprintln!("UpdateDescription: got {err:?}, expected ErrTagMismatch");
        failed = true;
    }

    if let Err(err) = s.update_description("test", &token, &desc) {
        eprintln!("UpdateDescription: got {err}");
        failed = true;
    }

    match s.get_description("test") {
        Ok(desc) if desc.display_name == "Test" => {}
        r => {
            eprintln!(
                "GetDescription: expected {:?} {:?}, got {:?}",
                None::<Error>,
                "Test",
                r.map(|d| d.display_name.clone())
            );
            failed = true;
        }
    }
    failed |= test_user(&s, "jch", false);
    failed |= test_user(&s, "", true);

    assert!(!failed);
}

/// Returns true if a check failed.
fn test_user(s: &GroupStore, username: &str, wildcard: bool) -> bool {
    let mut failed = false;

    let err = s.get_sanitised_user("test", username, wildcard).err();
    if !matches!(err, Some(Error::NotFound)) {
        eprintln!("GetSanitisedUser: got {err:?}, expected ErrNotExist");
        failed = true;
    }

    let err = s
        .update_user(
            "test",
            username,
            wildcard,
            "",
            &UserDescription {
                permissions: Permissions::Named("observe".into()),
                ..Default::default()
            },
        )
        .err();
    if let Some(err) = err {
        eprintln!("UpdateUser: got {err}");
        failed = true;
    }

    let r = s.get_sanitised_user("test", username, wildcard);
    let token = match &r {
        Ok((user, token))
            if !token.is_empty() && user.permissions == Permissions::Named("observe".into()) =>
        {
            token.clone()
        }
        _ => {
            eprintln!(
                "GetDescription: got {r:?}, expected {:?} {:?}",
                None::<Error>, "observe"
            );
            failed = true;
            r.map(|(_, token)| token).unwrap_or_default()
        }
    };

    let err = s
        .update_user(
            "test",
            username,
            wildcard,
            "",
            &UserDescription {
                permissions: Permissions::Named("present".into()),
                ..Default::default()
            },
        )
        .err();
    if !matches!(err, Some(Error::TagMismatch)) {
        eprintln!("UpdateDescription: got {err:?}, expected ErrTagMismatch");
        failed = true;
    }

    let err = s
        .update_user(
            "test",
            username,
            wildcard,
            &token,
            &UserDescription {
                permissions: Permissions::Named("present".into()),
                ..Default::default()
            },
        )
        .err();
    if let Some(err) = err {
        eprintln!("UpdateUser: got {err}");
        failed = true;
    }

    let pw = "pw";
    let err = s
        .set_user_password(
            "test",
            username,
            wildcard,
            Password {
                kind: "plain".into(),
                key: Some(pw.into()),
                ..Default::default()
            },
        )
        .err();
    if let Some(err) = err {
        eprintln!("SetUserPassword: got {err}");
        failed = true;
    }

    failed
}

#[test]
fn test_sub_group() {
    let (dir, datadir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let s = match setup_test(dir.path(), datadir.path(), true) {
        Ok(s) => s,
        Err(err) => panic!("setupTest: {err}"),
    };

    if let Err(err) = s.update_description("dir/test", "", &Description::default()) {
        panic!("UpdateDescription: got {err}");
    }
}
