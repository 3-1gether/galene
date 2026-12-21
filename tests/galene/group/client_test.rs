// Port of galene/group/client_test.go. Do not modify: see tests/galene/README.md.

use super::*;

fn pw1() -> Password {
    Password {
        kind: "plain".into(),
        key: Some("".into()),
        ..Default::default()
    }
}

fn pw2() -> Password {
    Password {
        kind: "plain".into(),
        key: Some("pass".into()),
        ..Default::default()
    }
}

fn pw3() -> Password {
    Password {
        kind: "pbkdf2".into(),
        hash: "sha-256".into(),
        key: Some("fe499504e8f144693fae828e8e371d50e019d0e4c84994fa03f7f445bd8a570a".into()),
        salt: "bcc1717851030776".into(),
        iterations: 4096,
    }
}

fn pw4() -> Password {
    Password {
        kind: "bcrypt".into(),
        key: Some("$2a$10$afOr2f33onT/nDFFyT3mbOq5FMSw1wWXfyTXQTBMbKvZpBkoD3Qwu".into()),
        ..Default::default()
    }
}

fn pw5() -> Password {
    Password::default()
}

fn pw6() -> Password {
    Password {
        kind: "bad".into(),
        ..Default::default()
    }
}

#[test]
fn test_good() {
    let r = pw1().matches("");
    assert!(matches!(r, Ok(true)), "pw2 doesn't match ({r:?})");
    let r = pw2().matches("pass");
    assert!(matches!(r, Ok(true)), "pw2 doesn't match ({r:?})");
    let r = pw3().matches("pass");
    assert!(matches!(r, Ok(true)), "pw3 doesn't match ({r:?})");
    let r = pw4().matches("pass");
    assert!(matches!(r, Ok(true)), "pw4 doesn't match ({r:?})");
}

#[test]
fn test_bad() {
    assert!(matches!(pw2().matches("bad"), Ok(false)), "pw2 matches bad");
    assert!(
        matches!(pw2().matches("bad1"), Ok(false)),
        "pw2 matches bad1"
    );
    assert!(matches!(pw3().matches("bad"), Ok(false)), "pw3 matches");
    assert!(matches!(pw4().matches("bad"), Ok(false)), "pw4 matches");
    assert!(matches!(pw5().matches(""), Ok(false)), "pw5 matches");
    assert!(matches!(pw5().matches("bad"), Ok(false)), "pw5 matches");
    assert!(pw6().matches("bad").is_err(), "pw6 matches");
}

#[test]
fn test_empty_key() {
    for tpe in ["plain", "pbkdf2", "bcrypt", "bad"] {
        let pw = Password {
            kind: tpe.into(),
            ..Default::default()
        };
        assert!(
            pw.matches("").is_err(),
            "empty password of type {tpe} didn't error"
        );
    }

    let pw = Password::default();
    assert!(
        matches!(pw.matches(""), Ok(false)),
        "empty password empty type matched"
    );
}

#[test]
fn test_json() {
    let plain = serde_json::to_string(&pw2());
    assert!(
        matches!(&plain, Ok(s) if s == r#""pass""#),
        "Expected \"pass\", got {plain:?}"
    );

    for pw in [pw1(), pw2(), pw3(), pw4(), pw5()] {
        let j = serde_json::to_string(&pw).expect("Marshal");
        let pw2 = serde_json::from_str::<Password>(&j);
        match pw2 {
            Err(e) => panic!("Unmarshal: {e}"),
            Ok(pw2) => assert_eq!(pw, pw2, "Expected {pw:?}, got {pw2:?}"),
        }
    }
}
