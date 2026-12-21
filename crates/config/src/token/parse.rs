//! A token of either kind, as a client presents it.

use crate::token::{Jwt, Stateful, TokenStore, jwt};
use crate::{Error, Grant, JsonObject};

/// A parsed and cryptographically valid token.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Token {
    /// A JWT signed by one of the group's keys.
    Jwt(Jwt),
    /// A stateful token from the token store.
    Stateful(Stateful),
}

impl Token {
    /// Checks that the token grants access to `group` on `host` (the
    /// configuration's `canonicalHost`; empty accepts any host) and returns
    /// what it grants: the username (empty if the token doesn't specify one)
    /// and the permissions.
    ///
    /// # Errors
    ///
    /// [`Error::Other`] if the token doesn't grant access to `group` on
    /// `host`, or isn't valid now; see [`Jwt::grant`] and [`Stateful::grant`].
    pub fn grant(&self, host: &str, group: &str) -> Result<Grant, Error> {
        match self {
            Token::Jwt(t) => t.grant(host, group),
            Token::Stateful(t) => t.grant(host, group),
        }
    }

    /// Checks that the token grants access to `group` on `host` (the
    /// configuration's `canonicalHost`; empty accepts any host) and returns
    /// the username (empty if the token doesn't specify one) and the
    /// permissions.
    ///
    /// # Errors
    ///
    /// As [`Token::grant`].
    #[deprecated(since = "0.4.0", note = "use `grant`, whose fields are named")]
    pub fn check(&self, host: &str, group: &str) -> Result<(String, Vec<String>), Error> {
        self.grant(host, group).map(|g| (g.username, g.permissions))
    }

    /// Whether the client must provide a username to use this token.
    #[must_use]
    pub fn needs_username(&self) -> bool {
        match self {
            Token::Jwt(_) => false,
            Token::Stateful(t) => t.needs_username(),
        }
    }
}

/// Parses a token: first as a JWT verified against `keys` (the group's
/// `authKeys`), then, if it doesn't look like a JWT, as a stateful token
/// looked up in `tokens`.
///
/// A JWT is checked here (signature, `exp`, `nbf` and `iat`, with 5 seconds
/// of leeway); what it grants, and a stateful token's validity, are checked
/// by [`Token::grant`]. Keys may be `oct` (HS256, HS384, HS512), `EC` (ES256
/// on P-256) or `RSA` (RS256) JWKs.
///
/// # Errors
///
/// - [`Error::Other`] for a JWT with an unknown algorithm, that no key in
///   `keys` verifies, or that has expired, isn't valid yet or lacks `exp`; and
///   if a key that the JWT's `alg` and `kid` select is invalid.
/// - [`Error::NotFound`] if it isn't a JWT and `tokens` has no such token.
/// - [`Error::Io`] or [`Error::Json`] if the token file can't be read.
///
/// # Examples
///
/// A JWT, verified with the group's key:
///
/// ```
/// use galene_config::JsonObject;
/// use galene_config::token::{self, TokenStore};
///
/// let keys: Vec<JsonObject> = serde_json::from_str(
///     r#"[{"kty": "oct", "alg": "HS256", "k": "4S9YZLHK1traIaXQooCnPfBw_yR8j9VEPaAMWAog_YQ"}]"#,
/// )?;
/// let jwt = sign(&serde_json::json!({
///     "sub": "user",
///     "aud": "https://galene.example.org/group/test/",
///     "permissions": ["present"],
///     "exp": an_hour_from_now()?,
/// }));
/// let token = token::parse(&jwt, &keys, &TokenStore::new(None))?;
/// let grant = token.grant("galene.example.org", "test")?;
/// assert_eq!(grant.username, "user");
/// assert_eq!(grant.permissions, ["present"]);
/// assert!(token.grant("galene.example.org", "other").is_err());
/// # fn an_hour_from_now() -> Result<u64, std::time::SystemTimeError> {
/// #     Ok(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() + 3600)
/// # }
/// # fn sign(claims: &serde_json::Value) -> String {
/// #     use base64::Engine;
/// #     use hmac::{KeyInit, Mac};
/// #     let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
/// #     let key = b64.decode("4S9YZLHK1traIaXQooCnPfBw_yR8j9VEPaAMWAog_YQ").expect("key");
/// #     let header = b64.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
/// #     let msg = format!("{header}.{}", b64.encode(claims.to_string()));
/// #     let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&key).expect("key");
/// #     mac.update(msg.as_bytes());
/// #     format!("{msg}.{}", b64.encode(mac.finalize().into_bytes()))
/// # }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// A stateful token, from the token store:
///
/// ```
/// use galene_config::token::{self, Stateful, TokenStore};
/// use time::{Duration, OffsetDateTime};
///
/// let dir = tempfile::tempdir()?;
/// let tokens = TokenStore::new(Some(dir.path().join("tokens.jsonl")));
/// tokens.update(
///     Stateful {
///         token: "a-random-string".into(),
///         group: "test".into(),
///         permissions: Some(vec!["present".into()]),
///         expires: Some(OffsetDateTime::now_utc() + Duration::hours(1)),
///         ..Default::default()
///     },
///     "", // a new token
/// )?;
/// let token = token::parse("a-random-string", &[], &tokens)?;
/// assert!(token.needs_username(), "it names no user: the client picks one");
/// assert_eq!(token.grant("", "test")?.permissions, ["present"]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn parse(token: &str, keys: &[JsonObject], tokens: &TokenStore) -> Result<Token, Error> {
    if let Some(jwt) = jwt::parse(token, keys)? {
        return Ok(Token::Jwt(jwt));
    }
    Ok(Token::Stateful(tokens.token(token)?.value))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use time::{Duration, OffsetDateTime};

    use super::*;

    #[test]
    fn token() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("test.jsonl");
        fs::write(&path, "").unwrap();
        let store = TokenStore::new(Some(path));
        store
            .update(
                Stateful {
                    token: "token".into(),
                    group: "group".into(),
                    username: Some("user".into()),
                    permissions: Some(vec!["present".into()]),
                    expires: Some(OffsetDateTime::now_utc() + Duration::hours(1)),
                    ..Default::default()
                },
                "",
            )
            .unwrap();

        let token = parse("token", &[], &store).unwrap();
        token.grant("galene.org:8443", "group").unwrap();
        assert!(!token.needs_username());

        assert!(matches!(parse("bad", &[], &store), Err(Error::NotFound)));
    }
}
