//! JSON as Galène writes and reads it.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Deserializer, Map, Value};

use crate::Error;

/// A JSON object, as used for JWKs (`authKeys`) and JWT claims.
pub type JsonObject = Map<String, Value>;

/// For serde's `skip_serializing_if`, like Go's `omitempty`.
pub(crate) fn is_false(b: &bool) -> bool {
    !*b
}

/// For serde's `skip_serializing_if`, like Go's `omitempty`.
pub(crate) fn is_zero(i: &i64) -> bool {
    *i == 0
}

/// Serialises like Go's `json.Encoder.Encode`: HTML-safe escaping and a
/// trailing newline.
pub(crate) fn go_json<T: Serialize>(v: &T) -> Result<Vec<u8>, Error> {
    let s = serde_json::to_string(v)?;
    let mut out = String::with_capacity(s.len() + 1);
    // These characters can only occur inside JSON strings.
    for c in s.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out.push('\n');
    Ok(out.into_bytes())
}

/// Decodes the first JSON value in `data`, rejecting unknown fields, like
/// Go's `json.Decoder` with `DisallowUnknownFields`.
pub(crate) fn decode_strict<T: DeserializeOwned>(data: &[u8]) -> Result<T, Error> {
    let mut de = Deserializer::from_slice(data);
    let mut unknown = None;
    let v = serde_ignored::deserialize(&mut de, |p| {
        unknown.get_or_insert_with(|| p.to_string());
    })?;
    match unknown {
        Some(f) => Err(Error::Other(format!("json: unknown field \"{f}\""))),
        None => Ok(v),
    }
}
