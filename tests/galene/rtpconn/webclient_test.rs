// Port of galene/rtpconn/webclient_test.go. Do not modify: see tests/galene/README.md.
//
// parseStatefulToken is parse_token in src/config.rs, so this file is included from there.

use super::*;

const TOKENS: &[&str] = &[
    r#"{
	    "token": "a",
	    "group": "g",
	    "username": "u",
	    "permissions":["present"],
	    "expires": "2023-05-03T20:24:47.616624532+02:00"
	}"#,
    r#"{
	    "token": "a",
	    "group": "g"
	}"#,
    r#"{
	    "token": "a",
	    "group": "g",
            "username":""
	}"#,
];

#[test]
fn test_parse_stateful_token() {
    for (i, tok) in TOKENS.iter().enumerate() {
        let t1: Stateful = match serde_json::from_str(tok) {
            Ok(t) => t,
            Err(e) => panic!("Unmarshal {i}: {e}"),
        };
        let m: Value = match serde_json::from_str(tok) {
            Ok(m) => m,
            Err(e) => panic!("Unmarshal (map) {i}: {e}"),
        };
        let t2 = parse_token(Some(&m));
        if let Err(e) = &t2 {
            panic!("parseStatefulToken {i}: {e:?}");
        }
        let t2 = t2.ok().map(|(t, _)| t);
        assert!(Some(&t1) == t2.as_ref(), "Mismatch: {t1:?}, {t2:?}");
    }
}
