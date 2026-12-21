//! Port of Galène's `group/client.go` passwords.

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use sha2::Sha256;

use crate::{Error, json};

/// A password as stored in group descriptions and `config.json`.
///
/// In JSON this is either a plain string (a cleartext password) or an
/// object such as `{"type":"pbkdf2","hash":"sha-256","key":..,"salt":..,
/// "iterations":..}`, `{"type":"bcrypt","key":..}` or `{"type":"wildcard"}`.
/// The fields mirror Go's struct so that any JSON round-trips exactly.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", default)]
#[expect(
    clippy::exhaustive_structs,
    reason = "Galène's password format; other crates build it with struct update syntax"
)]
pub struct Password {
    /// The password type (`"plain"`, `"pbkdf2"`, `"bcrypt"`, `"wildcard"`);
    /// empty means "no password", which never matches.  JSON `type`.
    #[serde(rename = "type", skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// The hash function for pbkdf2 (only `"sha-256"` is supported).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hash: String,
    /// The cleartext password, the hex-encoded pbkdf2 key or the bcrypt hash.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The hex-encoded pbkdf2 salt.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub salt: String,
    /// The number of pbkdf2 iterations.
    #[serde(skip_serializing_if = "json::is_zero")]
    pub iterations: i64,
}

impl Serialize for Password {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.kind == "plain"
            && self.hash.is_empty()
            && self.salt.is_empty()
            && self.iterations == 0
        {
            self.key.serialize(s)
        } else {
            Password::serialize(self, s)
        }
    }
}

impl<'de> Deserialize<'de> for Password {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            Value::String(k) => Ok(Password::plain(k)),
            // Go unmarshals null into an empty string, hence a plain "".
            Value::Null => Ok(Password::plain("")),
            v @ (Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_)) => {
                Password::deserialize(v).map_err(de::Error::custom)
            }
        }
    }
}

/// Compares `a` and `b` in time proportional to the length of `a`.
#[must_use]
pub fn constant_time_compare(a: &str, b: &str) -> bool {
    ct_eq(a.as_bytes(), b.as_bytes())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = u8::from(a.len() != b.len());
    for (i, x) in a.iter().enumerate() {
        diff |= x ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

impl Password {
    /// A cleartext password.
    #[must_use]
    pub fn plain(key: impl Into<String>) -> Self {
        Password {
            kind: "plain".into(),
            key: Some(key.into()),
            ..Default::default()
        }
    }

    /// A password that matches anything.
    #[must_use]
    pub fn wildcard() -> Self {
        Password {
            kind: "wildcard".into(),
            ..Default::default()
        }
    }

    /// Hashes `password` with PBKDF2-HMAC-SHA256 and a random salt, like
    /// `galenectl hash-password -type pbkdf2` (defaults: 4096 iterations,
    /// 32-byte key, 8-byte salt).
    #[must_use]
    pub fn pbkdf2(password: &str, iterations: u32, key_len: usize, salt_len: usize) -> Self {
        let mut salt = vec![0u8; salt_len];
        rand::fill(&mut salt[..]);
        let mut key = vec![0u8; key_len];
        pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, iterations, &mut key);
        Password {
            kind: "pbkdf2".into(),
            hash: "sha-256".into(),
            key: Some(hex::encode(key)),
            salt: hex::encode(salt),
            iterations: iterations.into(),
        }
    }

    /// Hashes `password` with bcrypt (`$2a$` format, like Go).  The admin
    /// API's `POST .../.password` uses cost 8; a cost below 4 means 10, as
    /// in Go.
    ///
    /// # Errors
    ///
    /// [`Error::Other`] if bcrypt refuses: a password longer than 72 bytes
    /// (it isn't truncated) or a cost above 31.
    pub fn bcrypt(password: &str, cost: u32) -> Result<Self, Error> {
        // Go silently replaces too small costs by the default cost.
        let cost = if cost < 4 { 10 } else { cost };
        let key = bcrypt::non_truncating_hash_with_result(password, cost)
            .map_err(|e| Error::other(format!("bcrypt: {e}")))?
            .format_for_version(bcrypt::Version::TwoA);
        Ok(Password {
            kind: "bcrypt".into(),
            key: Some(key),
            ..Default::default()
        })
    }

    /// Checks whether `pw` matches this password, in constant time for
    /// cleartext ones.  An empty type never matches, a wildcard always does.
    ///
    /// This only compares: it neither waits nor counts failures. A server
    /// checking passwords from the network goes through
    /// [`throttle::matches()`](crate::throttle::matches()) instead.
    ///
    /// # Errors
    ///
    /// [`Error::Other`] for a malformed or unknown password: no key, a key or
    /// salt that isn't hex, a hash other than `"sha-256"`, a bcrypt hash bcrypt
    /// can't read, or an unknown type.
    ///
    /// # Examples
    ///
    /// ```
    /// use galene_config::Password;
    ///
    /// let stored: Password = serde_json::from_str(r#""secret""#)?;
    /// assert!(stored.matches("secret")?);
    /// assert!(!stored.matches("guess")?);
    ///
    /// let hashed = Password::pbkdf2("secret", 4096, 32, 8);
    /// assert!(hashed.matches("secret")?);
    /// assert!(!Password::default().matches("")?, "no password never matches");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn matches(&self, pw: &str) -> Result<bool, Error> {
        let key = || {
            self.key
                .as_deref()
                .ok_or_else(|| Error::other("missing key"))
        };
        match self.kind.as_str() {
            "" => Ok(false),
            "plain" => Ok(constant_time_compare(pw, key()?)),
            "wildcard" => Ok(true),
            "pbkdf2" => {
                let key = hex::decode(key()?).map_err(|e| Error::other(e.to_string()))?;
                let salt = hex::decode(&self.salt).map_err(|e| Error::other(e.to_string()))?;
                if self.hash != "sha-256" {
                    return Err(Error::other("unknown hash type"));
                }
                // Go performs at least one iteration whatever the count.
                let iterations = self.iterations.clamp(1, u32::MAX.into()) as u32;
                let mut theirs = vec![0u8; key.len()];
                pbkdf2::pbkdf2_hmac::<Sha256>(pw.as_bytes(), &salt, iterations, &mut theirs);
                Ok(ct_eq(&key, &theirs))
            }
            "bcrypt" => {
                bcrypt::verify(pw, key()?).map_err(|e| Error::other(format!("bcrypt: {e}")))
            }
            _ => Err(Error::other("unknown password type")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn good() {
        assert!(Password::plain("").matches("").unwrap());
        assert!(Password::plain("pass").matches("pass").unwrap());
        assert!(pw3().matches("pass").unwrap());
        assert!(pw4().matches("pass").unwrap());
        assert!(Password::wildcard().matches("anything").unwrap());
    }

    #[test]
    fn bad() {
        let pw2 = Password::plain("pass");
        assert!(!pw2.matches("bad").unwrap());
        assert!(!pw2.matches("bad1").unwrap());
        assert!(!pw3().matches("bad").unwrap());
        assert!(!pw4().matches("bad").unwrap());
        assert!(!Password::default().matches("").unwrap());
        assert!(!Password::default().matches("bad").unwrap());
        let pw6 = Password {
            kind: "bad".into(),
            ..Default::default()
        };
        assert!(pw6.matches("bad").is_err());
    }

    #[test]
    fn empty_key() {
        for t in ["plain", "pbkdf2", "bcrypt", "bad"] {
            let pw = Password {
                kind: t.into(),
                ..Default::default()
            };
            assert!(pw.matches("").is_err(), "{t}");
        }
        assert!(!Password::default().matches("").unwrap());
    }

    #[test]
    fn json() {
        assert_eq!(
            serde_json::to_string(&Password::plain("pass")).unwrap(),
            r#""pass""#
        );
        assert_eq!(serde_json::to_string(&Password::default()).unwrap(), "{}");
        assert_eq!(
            serde_json::to_string(&pw4()).unwrap(),
            r#"{"type":"bcrypt","key":"$2a$10$afOr2f33onT/nDFFyT3mbOq5FMSw1wWXfyTXQTBMbKvZpBkoD3Qwu"}"#
        );
        assert_eq!(
            serde_json::to_string(&pw3()).unwrap(),
            r#"{"type":"pbkdf2","hash":"sha-256","key":"fe499504e8f144693fae828e8e371d50e019d0e4c84994fa03f7f445bd8a570a","salt":"bcc1717851030776","iterations":4096}"#
        );
        for pw in [
            Password::plain(""),
            Password::plain("pass"),
            pw3(),
            pw4(),
            Password::default(),
        ] {
            let j = serde_json::to_string(&pw).unwrap();
            let pw2: Password = serde_json::from_str(&j).unwrap();
            assert_eq!(pw, pw2, "{j}");
        }
        let null: Password = serde_json::from_str("null").unwrap();
        assert_eq!(null, Password::plain(""));
        assert!(serde_json::from_str::<Password>("42").is_err());
    }

    #[test]
    fn constant_time() {
        for (a, b) in [
            ("", ""),
            ("a", "a"),
            ("a", "b"),
            ("foo", "foo"),
            ("foo", "bar"),
            ("foo", "foo1"),
            ("foo1", "foo"),
        ] {
            assert_eq!(constant_time_compare(a, b), a == b, "{a} {b}");
        }
    }

    #[test]
    fn hashing() {
        let pw = Password::pbkdf2("secret", 4096, 32, 8);
        assert_eq!(pw.key.as_ref().unwrap().len(), 64);
        assert_eq!(pw.salt.len(), 16);
        assert!(pw.matches("secret").unwrap());
        assert!(!pw.matches("other").unwrap());

        let pw = Password::bcrypt("secret", 4).unwrap();
        assert!(pw.key.as_ref().unwrap().starts_with("$2a$04$"));
        assert!(pw.matches("secret").unwrap());
        assert!(!pw.matches("other").unwrap());
        assert!(Password::bcrypt(&"x".repeat(73), 4).is_err());
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/group/client_test.rs"]
mod galene_client_test;
