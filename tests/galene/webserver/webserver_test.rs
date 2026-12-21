// Port of galene/webserver/webserver_test.go. Do not modify: see tests/galene/README.md.

use super::*;

use galene_config::Configuration;
use galene_ice::{CredentialType, IceServer};

use crate::api::global_admin_match;
use crate::whip::{crypt, format_ice_server, new_id};

#[test]
fn test_parse_group_name() {
    let a: &[(&str, &str)] = &[
        ("", ""),
        ("/foo", ""),
        ("foo", ""),
        ("group/foo", ""),
        ("/group", ""),
        ("/group/..", ""),
        ("/group/foo/../bar", "bar"),
        ("/group/foo", "foo"),
        ("/group/foo/", "foo"),
        ("/group/foo/bar", "foo/bar"),
        ("/group/foo/bar/", "foo/bar"),
    ];

    for (p, g) in a {
        let gg = parse_group_name("/group/", p).unwrap_or_default();
        assert_eq!(gg, *g, "Path {p}, got {gg}, expected {g}");
    }
}

#[test]
fn test_base() {
    let _serial = crate::serial_test();

    let a: &[(&str, bool, &str, &str)] = &[
        ("", true, "a.org", "https://a.org"),
        ("", false, "a.org", "http://a.org"),
        ("/base", true, "a.org", "https://a.org/base"),
        ("/base", false, "a.org", "http://a.org/base"),
        ("http:", true, "a.org", "http://a.org"),
        ("https:", false, "a.org", "https://a.org"),
        ("http:/base", true, "a.org", "http://a.org/base"),
        ("https:/base", false, "a.org", "https://a.org/base"),
        ("https://b.org", true, "a.org", "https://b.org"),
        ("https://b.org", false, "a.org", "https://b.org"),
        ("http://b.org", true, "a.org", "http://b.org"),
        ("http://b.org", false, "a.org", "http://b.org"),
    ];

    let dir = tempfile::tempdir().unwrap();
    // group.DataDirectory = dir
    config::init(dir.path(), dir.path());

    for &(p, t, h, res) in a {
        let conf = Configuration {
            proxy_url: p.to_string(),
            ..Default::default()
        };
        let c = match serde_json::to_vec(&conf) {
            Ok(c) => c,
            Err(e) => panic!("Marshal: {e}"),
        };
        if let Err(e) = std::fs::write(dir.path().join("config.json"), c) {
            panic!("Write: {e}");
        }
        // The request's TLS state and Host.
        let base = base_url(t, h);
        let got = base.as_ref().map(ToString::to_string);
        assert!(got.as_deref() == Some(res), "Expected {res}, got {got:?}");
    }
}

#[test]
fn test_parse_split() {
    let a: &[(&str, &str, &str, &str)] = &[
        ("", "", "", ""),
        ("/a", "/a", "", ""),
        ("/.a", "", ".a", ""),
        ("/.a/", "", ".a", "/"),
        ("/.a/b", "", ".a", "/b"),
        ("/.a/b/", "", ".a", "/b/"),
        ("/.a/b/c", "", ".a", "/b/c"),
        ("/.a/b/c", "", ".a", "/b/c"),
        ("/.a/b/.c/", "", ".a", "/b/.c/"),
        ("/a/.b", "/a", ".b", ""),
        ("/a/.b/", "/a", ".b", "/"),
        ("/a/.b/c", "/a", ".b", "/c"),
        ("/a/.b/c/", "/a", ".b", "/c/"),
        ("/a/.b/c/d", "/a", ".b", "/c/d"),
        ("/a/.b/c/d/", "/a", ".b", "/c/d/"),
        ("/a/.b/c/.d/", "/a", ".b", "/c/.d/"),
    ];

    for &(p, pa, pb, pc) in a {
        let (a, b, c) = split_path(p);
        assert!(
            pa == a && pb == b && pc == c,
            "Path {p}, got {a}, {b}, {c}, expected {pa}, {pb}, {pc}"
        );
    }
}

#[test]
fn test_format_ice_server() {
    let a: Vec<(IceServer, &str)> = vec![
        (
            IceServer {
                urls: vec!["stun:stun.example.org:3478".into()],
                ..Default::default()
            },
            "<stun:stun.example.org:3478>; rel=\"ice-server\"",
        ),
        (
            IceServer {
                urls: vec!["turn:turn.example.org:3478".into()],
                username: "toto".into(),
                credential: "titi".into(),
                credential_type: CredentialType::Password,
            },
            "<turn:turn.example.org:3478>; rel=\"ice-server\"; \
             username=\"toto\"; credential=\"titi\"; \
             credential-type=\"password\"",
        ),
        (
            IceServer {
                urls: vec!["turns:turn.example.org:5349".into()],
                username: "toto".into(),
                credential: "titi".into(),
                credential_type: CredentialType::Password,
            },
            "<turns:turn.example.org:5349>; rel=\"ice-server\"; \
             username=\"toto\"; credential=\"titi\"; \
             credential-type=\"password\"",
        ),
        (
            IceServer {
                urls: vec!["https://stun.example.org".into()],
                ..Default::default()
            },
            "",
        ),
    ];

    for (s, v) in &a {
        // t.Run(s.URLs[0])
        let got = format_ice_server(s, &s.urls[0]);
        assert_eq!(got, *v, "{}: Got {got}, expected {v}", s.urls[0]);
    }
}

#[test]
fn test_match_admin() {
    let _serial = crate::serial_test();

    let d = tempfile::tempdir().unwrap();
    // group.DataDirectory = d
    config::init(d.path(), d.path());

    let filename = d.path().join("config.json");
    if let Err(e) = std::fs::write(
        &filename,
        r#"{
	    "users": {
		"root": {"password": "pwd", "permissions": "admin"},
		"notroot": {"password": "pwd"}
	    }
	}"#,
    ) {
        panic!("Create {}: {e}", filename.display());
    }

    let r = global_admin_match("jch", "pwd");
    assert!(matches!(r, Ok(false)), "jch: {r:?}");

    let r = global_admin_match("root", "pwd");
    assert!(matches!(r, Ok(true)), "root: {r:?}");

    let r = global_admin_match("root", "notpwd");
    assert!(matches!(r, Ok(false)), "root: {r:?}");

    let r = global_admin_match("root", "");
    assert!(matches!(r, Ok(false)), "root: {r:?}");

    let r = global_admin_match("notroot", "pwd");
    assert!(matches!(r, Ok(false)), "notroot: {r:?}");

    let r = global_admin_match("notroot", "notpwd");
    assert!(matches!(r, Ok(false)), "notroot: {r:?}");
}

#[test]
fn test_obfuscate() {
    // obfuscate(id) is crypt(id, true), deobfuscate(id) is crypt(id, false).
    let id = new_id();
    let obfuscated = crypt(&id, true).unwrap_or_else(|| panic!("obfuscate: error"));
    let id2 = crypt(&obfuscated, false).unwrap_or_else(|| panic!("deobfuscate: error"));
    assert_eq!(id, id2, "not equal: {id}, {id2}");

    assert!(crypt("toto", true).is_none(), "obfuscate: no errror");
}
