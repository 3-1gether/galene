//! Port of Galène's `token` package: stateful tokens and JWTs.

pub(crate) mod jwt;
mod stateful;

pub use jwt::Jwt;
pub use stateful::{Stateful, TokenStore};

use crate::{Error, JsonObject};

/// A parsed and cryptographically valid token.
#[derive(Clone, Debug)]
pub enum Token {
    /// A JWT signed by one of the group's keys.
    Jwt(Jwt),
    /// A stateful token from the token store.
    Stateful(Stateful),
}

impl Token {
    /// Checks that the token grants access to `group` on `host` (the
    /// configuration's `canonicalHost`; empty accepts any host) and returns
    /// the username (empty if the token doesn't specify one) and the
    /// permissions.
    pub fn check(&self, host: &str, group: &str) -> Result<(String, Vec<String>), Error> {
        match self {
            Token::Jwt(t) => t.check(host, group),
            Token::Stateful(t) => t.check(host, group),
        }
    }

    /// Whether the client must provide a username to use this token.
    pub fn needs_username(&self) -> bool {
        match self {
            Token::Jwt(_) => false,
            Token::Stateful(t) => t.needs_username(),
        }
    }
}

/// Parses a token: first as a JWT verified against `keys` (the group's
/// `authKeys`), then, if it doesn't look like a JWT, as a stateful token
/// looked up in `tokens` ([`Error::NotFound`] if unknown).
pub fn parse(token: &str, keys: &[JsonObject], tokens: &TokenStore) -> Result<Token, Error> {
    if let Some(jwt) = jwt::parse(token, keys)? {
        return Ok(Token::Jwt(jwt));
    }
    Ok(Token::Stateful(tokens.get(token)?.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;

    #[test]
    fn token() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("test.jsonl");
        std::fs::write(&path, "").unwrap();
        let store = TokenStore::new(Some(path));
        store
            .update(
                Stateful {
                    token: "token".into(),
                    group: "group".into(),
                    username: Some("user".into()),
                    permissions: Some(vec!["present".into()]),
                    expires: Some(OffsetDateTime::now_utc() + time::Duration::hours(1)),
                    ..Default::default()
                },
                "",
            )
            .unwrap();

        let token = parse("token", &[], &store).unwrap();
        token.check("galene.org:8443", "group").unwrap();
        assert!(!token.needs_username());

        assert!(matches!(parse("bad", &[], &store), Err(Error::NotFound)));
    }
}

#[cfg(test)]
#[path = "../../../../tests/galene/token/token_test.rs"]
mod galene_token_test;
