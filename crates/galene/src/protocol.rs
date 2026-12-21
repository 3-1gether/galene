//! Galène's WebSocket message (rtpconn/webclient.go `clientMessage`), field for field.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use webrtc::peer_connection::RTCIceCandidateInit;

pub const PROTOCOL_VERSION: &str = "2";

/// Go decodes `null` as the zero value; Galène's client sends it for unset fields.
fn nullable<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_empty_map(m: &Option<Map<String, Value>>) -> bool {
    m.as_ref().is_none_or(Map::is_empty)
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub struct Message {
    #[serde(rename = "type", default, deserialize_with = "nullable")]
    pub typ: String,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub version: Vec<String>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub kind: String,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub error: String,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub id: String,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub replace: String,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub source: String,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub dest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub password: String,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub token: String,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "is_false"
    )]
    pub privileged: bool,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Value>,
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub data: Option<Map<String, Value>>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "is_false"
    )]
    pub noecho: bool,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub time: String,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub sdp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<RTCIceCandidateInit>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<Value>,
    #[serde(
        rename = "rtcConfiguration",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub rtc_configuration: Option<Value>,
}

impl Message {
    pub fn new(typ: &str) -> Self {
        Message {
            typ: typ.to_owned(),
            ..Default::default()
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("message serialises")
    }
}

/// Current time as Galène writes it (RFC 3339).
pub fn now() -> String {
    rfc3339(jiff::Timestamp::now())
}

/// [t] as Galène writes times: RFC 3339 in UTC, to the second.
pub fn rfc3339(t: jiff::Timestamp) -> String {
    t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// A random id in Galène's format (8 bytes, unpadded base64url).
pub fn random_id() -> String {
    use base64::Engine;
    let bytes: [u8; 8] = rand::random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omits_empty_fields_like_go() {
        let mut m = Message::new("user");
        m.kind = "delete".into();
        m.id = "abc".into();
        m.username = Some(String::new());
        assert_eq!(
            m.to_json(),
            r#"{"type":"user","kind":"delete","id":"abc","username":""}"#
        );
        let parsed: Message = serde_json::from_str(
            r#"{"type":"join","kind":"join","group":"g","username":"bob","value":null}"#,
        )
        .unwrap();
        assert_eq!(parsed.group, "g");
        assert!(parsed.value.is_none());
        let parsed: Message = serde_json::from_str(
            r#"{"type":"join","password":null,"permissions":null,"noecho":null}"#,
        )
        .unwrap();
        assert_eq!(parsed.password, "");
    }

    #[test]
    fn times_to_the_second_in_utc() {
        let t: jiff::Timestamp = "2026-12-18T22:30:45.987654321+01:00".parse().unwrap();
        assert_eq!(super::rfc3339(t), "2026-12-18T21:30:45Z");
    }
}
