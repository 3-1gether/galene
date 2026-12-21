// Port of galene/group/group_test.go. Do not modify: see tests/galene/README.md.

use super::*;

use std::collections::HashMap;
use std::time::SystemTime;

use galene_config::token::TokenStore;
use galene_config::{ClientCredentials, Error};

use crate::media::{codec_payload_type, codecs_from_name, fmtp_value};

#[test]
fn test_constant_time_compare() {
    let tests: &[(&str, &str)] = &[
        ("", ""),
        ("a", "a"),
        ("a", "b"),
        ("foo", "foo"),
        ("foo", "bar"),
        ("foo", "foo1"),
        ("foo1", "foo"),
    ];

    for (a, b) in tests {
        let e = galene_config::constant_time_compare(a, b);
        assert_eq!(e, a == b, "constantTimeCompare({a}, {b}): got {e}");
    }
}

#[test]
fn test_group() {
    let _serial = crate::serial_test();

    GROUPS.lock().unwrap().clear();
    let _ = add("group", Some(Arc::new(Desc::default())));
    let mut desc = Desc::default();
    desc.public = true;
    let _ = add("group/subgroup", Some(Arc::new(desc)));
    let n = GROUPS.lock().unwrap().len();
    assert_eq!(n, 2, "Expected 2, got {n}");
    let g = get("group");
    let g2 = get("group/subgroup");
    let g = g.expect("Couldn't get group");
    assert!(g2.is_some(), "Couldn't get group/subgroup");
    let name = &g.name;
    assert_eq!(name, "group", "Name: expected group1, got {name}");
    let locked = g.locked().is_some();
    assert!(!locked, "Locked: expected false, got {locked}");
    // g.API() is APIFromNames(description.Codecs).
    let api = crate::media::media_engine(&g.description().codecs);
    assert!(api.is_ok(), "Couldn't get API: {:?}", api.err());

    let names = get_names();
    assert_eq!(names.len(), 2, "Expected 2, got {names:?}");

    let subs = subgroups("group");
    assert_eq!(subs.len(), 1, "Expected 1 element, got {}", subs.len());

    let public = public(None);
    assert!(
        public.len() == 1 && public[0]["name"] == "group/subgroup",
        "Expected group/subgroup, got {public:?}"
    );
}

#[test]
fn test_chat_history() {
    let g = Group::new("", Arc::new(Desc::default()));
    let user = "user".to_string();
    for i in 0..2 * MAX_CHAT_HISTORY {
        g.add_to_chat_history(ChatEntry {
            id: format!("id-{i}"),
            source: format!("source-{}", i % 4),
            user: Some(user.clone()),
            time: SystemTime::now(),
            kind: String::new(),
            value: Some(Value::String(format!("{i}"))),
        });
    }
    let h = g.chat_history();
    assert_eq!(
        h.len(),
        MAX_CHAT_HISTORY,
        "Expected {MAX_CHAT_HISTORY}, got {}",
        h.len()
    );
    for (i, s) in h.iter().enumerate() {
        let j = i + MAX_CHAT_HISTORY;
        assert_eq!(s.id, format!("id-{j}"), "Expected {j}, got {}", s.id);
        assert_eq!(
            s.source,
            format!("source-{}", j % 4),
            "Expected {}, got {}",
            j % 4,
            s.id
        );
        assert_eq!(
            s.value.as_ref().and_then(Value::as_str),
            Some(format!("{j}").as_str()),
            "Expected {j}, got {:?}",
            s.value
        );
    }

    let l = h.len();
    let j = MAX_CHAT_HISTORY + 4;
    g.clear_chat_history(&format!("id-{j}"), &format!("source-{}", j % 4));
    let lh = g.chat_history().len();
    assert_eq!(lh, l - 1, "Expected {}, got {lh}", l - 1);
    g.clear_chat_history("", &format!("source-{}", j % 4));
    let lh = g.chat_history().len();
    assert_eq!(lh, l * 3 / 4, "Expected {}, got {lh}", l * 3 / 4);
    g.clear_chat_history("", "");
    let lh = g.chat_history().len();
    assert_eq!(lh, 0, "Expected 0, got {lh}");
}

fn permissions_equal(a: &[String], b: &[&str]) -> bool {
    // nil case
    if a.is_empty() && b.is_empty() {
        return true;
    }
    if a.len() != b.len() {
        return false;
    }
    let mut aa: Vec<&str> = a.iter().map(String::as_str).collect();
    aa.sort();
    let mut bb: Vec<&str> = b.to_vec();
    bb.sort();
    aa == bb
}

fn creds(username: &str, password: &str) -> ClientCredentials {
    ClientCredentials {
        username: Some(username.to_string()),
        password: password.to_string(),
        ..Default::default()
    }
}

fn bad_clients() -> Vec<ClientCredentials> {
    vec![
        creds("jch", "foo"),
        creds("john", "foo"),
        creds("james", "foo"),
    ]
}

const DESC2_JSON: &str = r#"
{
    "max-history-age": 10,
    "auto-subgroups": true,
    "users": {
        "jch": {"password": "topsecret", "permissions": "op"},
        "john": {"password": "secret", "permissions": "present"},
        "james": {"password": "secret2", "permissions": "message"},
        "peter": {"password": "secret4"},
        "admin": {"password": "admin", "permissions": "admin"},
        "speech-to-text": {"password": {"type": "wildcard"},
                           "permissions": "caption"}
    },
    "wildcard-user":
        {"permissions": "message", "password": {"type":"wildcard"}}
}"#;

fn good_clients() -> Vec<(ClientCredentials, Vec<&'static str>)> {
    vec![
        (
            creds("jch", "topsecret"),
            vec!["op", "present", "message", "caption", "token"],
        ),
        (creds("john", "secret"), vec!["present", "message"]),
        (creds("james", "secret2"), vec!["message"]),
        (creds("paul", "secret3"), vec!["message"]),
        (creds("peter", "secret4"), vec![]),
        (creds("admin", "admin"), vec!["admin"]),
        (
            ClientCredentials {
                username: Some("speech-to-text".into()),
                ..Default::default()
            },
            vec!["caption"],
        ),
    ]
}

/// The token store and canonical host are globals in Go; neither matters to password
/// authentication.
fn get_permission(
    desc: &Desc,
    group: &str,
    c: &ClientCredentials,
) -> Result<(String, Vec<String>), Error> {
    desc.get_permission(group, c, "", &TokenStore::new(None))
}

#[test]
fn test_permissions() {
    let desc: Desc = serde_json::from_str(DESC2_JSON).unwrap_or_else(|e| panic!("unmarshal: {e}"));
    let g = Group::new("", Arc::new(desc));

    for c in bad_clients() {
        // bad <username>
        let r = get_permission(&g.description(), &g.name, &c);
        assert!(
            matches!(r, Err(Error::NotAuthorised(_))),
            "GetPermission {c:?}: {r:?}"
        );
    }

    for (c, p) in good_clients() {
        // good <username>
        match get_permission(&g.description(), &g.name, &c) {
            Err(e) => panic!("GetPermission {c:?}: {e}"),
            Ok((u, perms)) => assert!(
                Some(&u) == c.username.as_ref() && permissions_equal(&perms, &p),
                "{c:?}: got {u} {perms:?}, expected {p:?}"
            ),
        }
    }
}

#[test]
fn test_extra_permissions() {
    let j = r#"
{
    "users": {
        "jch": {"password": "topsecret", "permissions": "op"},
        "john": {"password": "secret", "permissions": "present"},
        "james": {"password": "secret2", "permissions": "observe"}
    }
}"#;

    let mut d: Desc = serde_json::from_str(j).unwrap_or_else(|e| panic!("unmarshal: {e}"));

    let doit = |d: &Desc, u: &str, p: &[&str]| {
        let pu = d.users.as_ref().unwrap()[u]
            .permissions
            .permissions(Some(d));
        assert!(permissions_equal(&pu, p), "{u}: expected {p:?}, got {pu:?}");
    };

    doit(&d, "jch", &["op", "token", "present", "message", "caption"]);
    doit(&d, "john", &["present", "message"]);
    doit(&d, "james", &[]);

    d.allow_recording = true;
    d.unrestricted_tokens = false;

    doit(
        &d,
        "jch",
        &["op", "record", "token", "present", "message", "caption"],
    );
    doit(&d, "john", &["present", "message"]);
    doit(&d, "james", &[]);

    d.allow_recording = false;
    d.unrestricted_tokens = true;

    doit(&d, "jch", &["op", "token", "present", "message", "caption"]);
    doit(&d, "john", &["token", "present", "message"]);
    doit(&d, "james", &[]);

    d.allow_recording = true;
    d.unrestricted_tokens = true;

    doit(
        &d,
        "jch",
        &["op", "record", "token", "present", "message", "caption"],
    );
    doit(&d, "john", &["token", "present", "message"]);
    doit(&d, "james", &[]);
}

#[test]
fn test_username_taken() {
    let desc: Desc = serde_json::from_str(DESC2_JSON).unwrap_or_else(|e| panic!("unmarshal: {e}"));
    let g = Group::new("", Arc::new(desc));

    assert!(
        !g.user_exists(""),
        "UserExists(\"\") is true, expected false"
    );
    assert!(g.user_exists("john"), "UserExists(john) is false");
    assert!(g.user_exists("james"), "UserExists(james) is false");
    assert!(!g.user_exists("paul"), "UserExists(paul) is true");
}

#[test]
fn test_fmtp_value() {
    let fmtp_tests: &[(&str, &str, &str)] = &[
        ("", "foo", ""),
        ("profile-id=0", "profile-id", "0"),
        ("profile-id=0", "foo", ""),
        (
            "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f",
            "profile-level-id",
            "42001f",
        ),
        ("foo=1;bar=2;quux=3", "foo", "1"),
        ("foo=1;bar=2;quux=3", "bar", "2"),
        ("foo=1;bar=2;quux=3", "fu", ""),
    ];

    for (fmtp, key, value) in fmtp_tests {
        let v = fmtp_value(fmtp, key);
        assert_eq!(
            v, *value,
            "fmtpValue({fmtp}, {key}) = {v}, expected {value}"
        );
    }
}

#[test]
fn test_valid_group_name() {
    let tests: &[(&str, bool)] = &[
        ("", false),
        ("/", false),
        ("/foo", false),
        ("foo/", false),
        ("./foo", false),
        ("foo/.", false),
        ("../foo", false),
        ("foo/..", false),
        ("foo/./bar", false),
        ("foo/../bar", false),
        ("foo\\bar", false),
        ("foo", true),
        ("foo/bar", true),
    ];

    for (name, result) in tests {
        let r = valid_group_name(name);
        assert_eq!(r, *result, "Valid {name}: got {r}, expected {result}");
    }
}

#[test]
fn test_payload_type_distinct() {
    let names = ["vp8", "vp9", "av1", "h264", "opus", "g722", "pcmu", "pcma"];

    let mut m: HashMap<u8, &str> = HashMap::new();

    for n in names {
        let codec = codecs_from_name(n);
        assert!(!codec.is_empty(), "{n}: unknown codec");
        let pt = codec_payload_type(&codec[0].mime_type, &codec[0].sdp_fmtp_line);
        let Some(pt) = pt else {
            panic!("{}: unknown codec", codec[0].mime_type)
        };
        if let Some(other) = m.get(&pt) {
            panic!("Duplicate ptype {pt}: {n} and {other}");
        }
        m.insert(pt, n);
    }
}
