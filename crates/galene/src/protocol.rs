//! Galène's WebSocket message (rtpconn/webclient.go `clientMessage`), field for field.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use webrtc::peer_connection::RTCIceCandidateInit;

/// The version of Galène's protocol that this server speaks, sent in its `handshake`.
pub const PROTOCOL_VERSION: &str = "2";

/// Go decodes `null` as the zero value; Galène's client sends it for unset fields.
fn nullable<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[expect(
    clippy::ref_option,
    reason = "serde's skip_serializing_if passes the field by reference"
)]
fn is_empty_map(m: &Option<Map<String, Value>>) -> bool {
    m.as_ref().is_none_or(Map::is_empty)
}

/// A message of Galène's protocol, in either direction.
///
/// It is serialised as Go does it: empty fields are left out, and `null` reads as a field's zero
/// value. Which fields a message has depends on its type ([`Message::typ`]); those it doesn't use
/// are empty.
///
/// # Examples
///
/// ```
/// use galene::protocol::Message;
///
/// let join: Message = serde_json::from_str(
///     r#"{"type": "join", "kind": "join", "group": "lobby", "password": null}"#,
/// )?;
/// assert_eq!((join.group.as_str(), join.password.as_str()), ("lobby", ""));
///
/// let mut reply = Message::new("joined");
/// reply.kind = "fail".into();
/// reply.group = join.group;
/// assert_eq!(reply.to_json(), r#"{"type":"joined","kind":"fail","group":"lobby"}"#);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[non_exhaustive]
pub struct Message {
    /// The message type (`type`): `handshake`, `ping`, `join`, `joined`, `request`, `offer`,
    /// `answer`, `ice`, `chat`, `usermessage`, `groupaction`, `useraction`, ...
    #[serde(rename = "type", default, deserialize_with = "nullable")]
    pub typ: String,
    /// The protocol versions the sender speaks, in a `handshake`.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub version: Vec<String>,
    /// What a message of its type is about: `join` or `leave` in a `join`; `join`, `fail`,
    /// `change`, `leave` or `redirect` in a `joined`; `add`, `change` or `delete` in a `user`; the
    /// action of a `groupaction` or `useraction`; a chat message's kind (`me`, `caption`).
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub kind: String,
    /// Why a join failed, for the client to act on (`need-username`, `duplicate-username`), in a
    /// `joined` of kind `fail`.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub error: String,
    /// An id: the stream's in `offer`, `answer`, `ice`, `requestStream`, `close` and `abort`; the
    /// client's own in `handshake`; the member's in `user`; the message's in `chat`.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub id: String,
    /// In an `offer`, the id of the stream this one replaces.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub replace: String,
    /// The client id of the sender of a chat message, user message or action; the server refuses
    /// one that isn't the sender's own.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub source: String,
    /// The client id a chat message, user message or user action is for; empty for the whole
    /// group.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub dest: String,
    /// A username: the one asked for in a `join`, the client's own in `joined`, a member's in
    /// `user`, a sender's in chat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The password, in a `join`.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub password: String,
    /// A stateful or JWT token, in a `join`, instead of a password.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub token: String,
    /// Whether the sender is an operator or the server itself, as the server tells it.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "is_false"
    )]
    pub privileged: bool,
    /// The permissions held in the group, the client's own in `joined`, a member's in `user`.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub permissions: Vec<String>,
    /// The group's status ([`Group::status`](crate::group::Group::status)), in `joined`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Value>,
    /// Data: what a client says about itself in `join` and `user`, the group's in `joined`.
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub data: Option<Map<String, Value>>,
    /// The group's name, in `join` and `joined`.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub group: String,
    /// The content: a chat message's, a user message's, or an action's argument.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    /// In a chat message, not to be sent back to its sender.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "is_false"
    )]
    pub noecho: bool,
    /// When the server received a chat message, in RFC 3339 ([`rfc3339`]).
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub time: String,
    /// The session description of an `offer` or `answer`.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub sdp: String,
    /// An ICE candidate, in `ice`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<RTCIceCandidateInit>,
    /// In an `offer`, the stream's label: `camera`, `screenshare`, `video`, ...
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub label: String,
    /// What the client wants to receive: by label in `request` (`{"camera": ["audio",
    /// "video"]}`), as a list of tracks in `requestStream`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<Value>,
    /// The `RTCConfiguration` (ICE servers and policy) for the client's peer connections, in
    /// `joined`.
    #[serde(
        rename = "rtcConfiguration",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub rtc_configuration: Option<Value>,
}

impl Message {
    /// An empty message of type `typ`.
    #[must_use]
    pub fn new(typ: &str) -> Self {
        Message {
            typ: typ.to_owned(),
            ..Default::default()
        }
    }

    /// The message as JSON text, as Galène sends it.
    ///
    /// # Panics
    ///
    /// Never in practice: every field serialises to JSON. The `expect` only says so.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("message serialises")
    }
}

/// The current time, as Galène writes it ([`rfc3339`]).
#[must_use]
pub fn now() -> String {
    rfc3339(jiff::Timestamp::now())
}

/// `t` as Galène writes times: RFC 3339 in UTC, to the second.
///
/// # Examples
///
/// ```
/// let t: jiff::Timestamp = "2026-12-18T22:30:45.987+01:00".parse()?;
/// assert_eq!(galene::protocol::rfc3339(t), "2026-12-18T21:30:45Z");
/// # Ok::<(), jiff::Error>(())
/// ```
#[must_use]
pub fn rfc3339(t: jiff::Timestamp) -> String {
    t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// A random id in Galène's format (8 bytes, unpadded base64url).
#[must_use]
pub fn random_id() -> String {
    use base64::Engine;
    let bytes: [u8; 8] = rand::random();
    URL_SAFE_NO_PAD.encode(bytes)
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
