//! Port of Galène's `token/stateful.go`.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::path::PathBuf;
use std::time::SystemTime;

use parking_lot::{Mutex, MutexGuard};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{Error, Grant, Tagged, files, json};

/// A stateful token, one line of `tokens.jsonl`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[expect(
    clippy::exhaustive_structs,
    reason = "Galène's token format; other crates build it with struct update syntax"
)]
pub struct Stateful {
    /// The token itself.
    pub token: String,
    /// The group the token grants access to.
    pub group: String,
    /// Whether the token also grants access to subgroups.
    #[serde(rename = "includeSubgroups", skip_serializing_if = "json::is_false")]
    pub include_subgroups: bool,
    /// The username imposed by the token; if `None`, the client chooses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The permissions granted (serialised as `null` when `None`).
    pub permissions: Option<Vec<String>>,
    /// The expiry time; a token without one is never valid.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires: Option<OffsetDateTime>,
    /// The time before which the token is not valid.
    #[serde(
        rename = "not-before",
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub not_before: Option<OffsetDateTime>,
    /// When the token was created.
    #[serde(
        rename = "issuedAt",
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub issued_at: Option<OffsetDateTime>,
    /// Who created the token.
    #[serde(rename = "issuedBy", skip_serializing_if = "Option::is_none")]
    pub issued_by: Option<String>,
}

impl Stateful {
    fn matches(&self, group: &str) -> bool {
        if group.is_empty() {
            return self.include_subgroups && self.group.is_empty();
        }
        if group == self.group {
            return true;
        }
        self.include_subgroups
            && (self.group.is_empty()
                || group
                    .strip_prefix(&self.group)
                    .is_some_and(|r| r.starts_with('/')))
    }

    /// Checks that the token is valid now for `group` (`host` is unused) and
    /// returns what it grants: its username (empty if none) and permissions.
    ///
    /// # Errors
    ///
    /// [`Error::Other`] if the token isn't for `group` (nor for a parent of
    /// it, with `include_subgroups`), has no expiry or has expired, or isn't
    /// valid yet (`not_before`).
    pub fn grant(&self, _host: &str, group: &str) -> Result<Grant, Error> {
        if !self.matches(group) {
            return Err(Error::other("token for bad group"));
        }
        let now = OffsetDateTime::now_utc();
        if self.expires.is_none_or(|e| now > e) {
            return Err(Error::other("token has expired"));
        }
        if self.not_before.is_some_and(|nb| now < nb) {
            return Err(Error::other("token is in the future"));
        }
        Ok(Grant {
            username: self.username.clone().unwrap_or_default(),
            permissions: self.permissions.clone().unwrap_or_default(),
        })
    }

    /// Checks that the token is valid now for `group` (`host` is unused) and
    /// returns its username (empty if none) and permissions.
    ///
    /// # Errors
    ///
    /// As [`Stateful::grant`].
    #[deprecated(since = "0.4.0", note = "use `grant`, whose fields are named")]
    pub fn check(&self, host: &str, group: &str) -> Result<(String, Vec<String>), Error> {
        self.grant(host, group).map(|g| (g.username, g.permissions))
    }

    /// Whether the client must supply a username.
    #[must_use]
    pub fn needs_username(&self) -> bool {
        self.username.is_none()
    }
}

#[derive(Default)]
struct State {
    path: Option<PathBuf>,
    file_size: u64,
    mod_time: Option<SystemTime>,
    tokens: HashMap<String, Stateful>,
}

/// The set of stateful tokens, kept in sync with a JSONL file (normally
/// `data/var/tokens.jsonl`).
///
/// Shareable between threads: each call takes the store's lock for as long as
/// it reads or writes the file, which it re-reads when its size or time has
/// changed. A missing file is an empty store. Changes are conditional on the
/// store's ETag, which changes with the file. See [`token::parse()`](crate::token::parse())
/// for an example.
pub struct TokenStore {
    state: Mutex<State>,
}

impl TokenStore {
    /// A store backed by `path`; with `None`, there are no stateful tokens
    /// and updates fail.
    #[must_use]
    pub fn new(path: Option<PathBuf>) -> Self {
        TokenStore {
            state: Mutex::new(State {
                path,
                ..Default::default()
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock()
    }

    /// Fetches a token, with the store's ETag.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the store has no such token, and
    /// [`Error::Io`] or [`Error::Json`] if the token file can't be read or a
    /// line of it isn't a token.
    pub fn token(&self, token: &str) -> Result<Tagged<Stateful>, Error> {
        let mut st = self.lock();
        let etag = st.load()?;
        let t = st.tokens.get(token).ok_or(Error::NotFound)?;
        Ok(Tagged {
            value: t.clone(),
            etag,
        })
    }

    /// Fetches a token and the store's ETag.
    ///
    /// # Errors
    ///
    /// As [`TokenStore::token`].
    #[deprecated(since = "0.4.0", note = "use `token`, whose fields are named")]
    pub fn get(&self, token: &str) -> Result<(Stateful, String), Error> {
        self.token(token).map(|t| (t.value, t.etag))
    }

    /// Adds or replaces a token.  A new token requires an empty `etag`; an
    /// existing one requires the store's current ETag.  Returns the token as
    /// stored.
    ///
    /// # Errors
    ///
    /// - [`Error::TagMismatch`] if `etag` isn't the store's current ETag for
    ///   a token it has, or isn't empty for a new one.
    /// - For a store made without a file: [`Error::NotFound`], or
    ///   [`Error::TagMismatch`] with an `etag`.
    /// - [`Error::Io`] or [`Error::Json`] if the token file can't be read or a
    ///   line of it isn't a token, and [`Error::Io`] if it can't be written.
    pub fn update(&self, token: Stateful, etag: &str) -> Result<Stateful, Error> {
        let mut st = self.lock();
        if st.path.is_none() {
            return Err(if etag.is_empty() {
                Error::NotFound
            } else {
                Error::TagMismatch
            });
        }
        st.load()?;
        if st.tokens.contains_key(&token.token) {
            if etag != st.etag() {
                return Err(Error::TagMismatch);
            }
            let old = st.tokens.insert(token.token.clone(), token.clone());
            if let Err(e) = st.rewrite() {
                st.tokens.extend(old.map(|o| (o.token.clone(), o)));
                return Err(e);
            }
            return Ok(token);
        }
        if !etag.is_empty() {
            return Err(Error::TagMismatch);
        }
        st.add(token)
    }

    /// Deletes a token if the store matches `etag`.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if there is no such token (or no file),
    /// [`Error::TagMismatch`] if `etag` isn't the store's current ETag, and
    /// [`Error::Io`] or [`Error::Json`] if the token file can't be read or a
    /// line of it isn't a token; [`Error::Io`] if it can't be
    /// written.
    pub fn delete(&self, token: &str, etag: &str) -> Result<(), Error> {
        let mut st = self.lock();
        if st.path.is_none() {
            return Err(Error::NotFound);
        }
        st.load()?;
        if !st.tokens.contains_key(token) {
            return Err(Error::NotFound);
        }
        if etag != st.etag() {
            return Err(Error::TagMismatch);
        }
        let old = st.tokens.remove(token);
        if let Err(e) = st.rewrite() {
            st.tokens.extend(old.map(|o| (o.token.clone(), o)));
            return Err(e);
        }
        Ok(())
    }

    /// The tokens for `group` (exactly), sorted by expiry (tokens without
    /// expiry first), with the store's ETag (empty if there is no file).
    ///
    /// # Errors
    ///
    /// [`Error::Io`] or [`Error::Json`] if the token file can't be read or a
    /// line of it isn't a token.
    pub fn group_tokens(&self, group: &str) -> Result<Tagged<Vec<Stateful>>, Error> {
        let mut st = self.lock();
        let etag = st.load()?;
        Ok(Tagged {
            value: st.sorted(Some(group)),
            etag,
        })
    }

    /// The tokens for `group` (exactly), sorted by expiry (tokens without
    /// expiry first), and the store's ETag (empty if there is no file).
    ///
    /// # Errors
    ///
    /// As [`TokenStore::group_tokens`].
    #[deprecated(since = "0.4.0", note = "use `group_tokens`, whose fields are named")]
    pub fn list(&self, group: &str) -> Result<(Vec<Stateful>, String), Error> {
        self.group_tokens(group).map(|t| (t.value, t.etag))
    }

    /// Every token, of every group, sorted as [`TokenStore::group_tokens`]
    /// sorts them, with the store's ETag.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] or [`Error::Json`] if the token file can't be read or a
    /// line of it isn't a token.
    pub fn all(&self) -> Result<Tagged<Vec<Stateful>>, Error> {
        let mut st = self.lock();
        let etag = st.load()?;
        Ok(Tagged {
            value: st.sorted(None),
            etag,
        })
    }

    /// Removes tokens that expired more than a week ago; the server calls it
    /// periodically.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] or [`Error::Json`] if the token file can't be read or a
    /// line of it isn't a token, and
    /// [`Error::Io`] if it can't be rewritten.
    pub fn expire(&self) -> Result<(), Error> {
        let mut st = self.lock();
        st.load()?;
        let cutoff = OffsetDateTime::now_utc() - time::Duration::days(7);
        let before = st.tokens.len();
        st.tokens
            .retain(|_, t| t.expires.is_none_or(|e| e >= cutoff));
        if st.tokens.len() != before {
            st.rewrite()?;
        }
        Ok(())
    }
}

impl State {
    fn reset(&mut self) {
        self.mod_time = None;
        self.file_size = 0;
        self.tokens.clear();
    }

    fn etag(&self) -> String {
        self.mod_time
            .map(|t| files::make_etag(self.file_size, t))
            .unwrap_or_default()
    }

    fn set_metadata(&mut self, meta: io::Result<fs::Metadata>) {
        match meta {
            Ok(m) => {
                self.mod_time = m.modified().ok();
                self.file_size = m.len();
            }
            // shouldn't happen, force a full read next time
            Err(_) => self.reset(),
        }
    }

    /// Reloads the tokens if the file changed; returns the ETag.
    fn load(&mut self) -> Result<String, Error> {
        let Some(path) = self.path.clone() else {
            self.reset();
            return Ok(String::new());
        };
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                self.reset();
                return if e.kind() == io::ErrorKind::NotFound {
                    Ok(String::new())
                } else {
                    Err(e.into())
                };
            }
        };
        if self.mod_time.is_some()
            && self.mod_time == meta.modified().ok()
            && self.file_size == meta.len()
        {
            return Ok(self.etag());
        }
        let r = File::open(&path).and_then(files::read_with_metadata);
        let (data, meta) = match r {
            Ok(r) => r,
            Err(e) => {
                self.reset();
                return if e.kind() == io::ErrorKind::NotFound {
                    Ok(String::new())
                } else {
                    Err(e.into())
                };
            }
        };
        let mut tokens = HashMap::new();
        for t in serde_json::Deserializer::from_slice(&data).into_iter::<Stateful>() {
            match t {
                Ok(t) => {
                    tokens.insert(t.token.clone(), t);
                }
                Err(e) => {
                    self.reset();
                    return Err(e.into());
                }
            }
        }
        self.tokens = tokens;
        self.set_metadata(Ok(meta));
        Ok(self.etag())
    }

    fn sorted(&self, group: Option<&str>) -> Vec<Stateful> {
        let mut a: Vec<Stateful> = self
            .tokens
            .values()
            .filter(|t| group.is_none_or(|g| t.group == g))
            .cloned()
            .collect();
        a.sort_by(|x, y| {
            x.expires
                .cmp(&y.expires)
                .then_with(|| x.token.cmp(&y.token))
        });
        a
    }

    /// Appends a new token to the file.
    fn add(&mut self, token: Stateful) -> Result<Stateful, Error> {
        use std::io::Write;

        let path = self.path.clone().ok_or(Error::NotFound)?;
        if let Some(dir) = path.parent() {
            files::create_private_dir(dir)?;
        }
        let mut f = files::private_options()
            .create(true)
            .append(true)
            .open(&path)?;
        f.write_all(&json::go_json(&token)?)?;
        self.tokens.insert(token.token.clone(), token.clone());
        self.set_metadata(f.metadata());
        Ok(token)
    }

    /// Rewrites the whole file, or removes it if there are no tokens.
    fn rewrite(&mut self) -> Result<(), Error> {
        let path = self.path.clone().ok_or(Error::NotFound)?;
        if self.tokens.is_empty() {
            return match fs::remove_file(&path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
                _ => Ok(()),
            };
        }
        let mut data = Vec::new();
        for t in self.sorted(None) {
            data.extend(json::go_json(&t)?);
        }
        files::write_atomic(&path, "tokens", "", &data)?;
        self.set_metadata(fs::metadata(&path));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use time::Duration;
    use time::format_description::well_known::Rfc3339;

    fn tok(
        token: &str,
        group: &str,
        user: Option<&str>,
        expires: Option<OffsetDateTime>,
    ) -> Stateful {
        Stateful {
            token: token.into(),
            group: group.into(),
            username: user.map(Into::into),
            permissions: Some(vec!["present".into(), "message".into()]),
            expires,
            ..Default::default()
        }
    }

    #[test]
    fn stateful_check() {
        let now = OffsetDateTime::now_utc();
        let (past, near, future) = (
            now - Duration::hours(1),
            now + Duration::minutes(30),
            now + Duration::hours(1),
        );
        let token1 = tok("token", "group", Some("user"), Some(future));
        let token2 = tok("token", "group", None, Some(future));
        let token3 = tok("token", "group", Some("user"), Some(past));
        let token4 = Stateful {
            not_before: Some(near),
            ..token1.clone()
        };
        let token5 = Stateful {
            include_subgroups: true,
            ..token1.clone()
        };
        let token6 = tok("token", "", Some("user"), Some(future));
        let token7 = Stateful {
            include_subgroups: true,
            ..token6.clone()
        };
        let perms = vec!["present".to_string(), "message".to_string()];

        for (t, g, u) in [
            (&token1, "group", "user"),
            (&token2, "group", ""),
            (&token5, "group", "user"),
            (&token5, "group/subgroup", "user"),
            (&token7, "group/subgroup", "user"),
            (&token7, "", "user"),
        ] {
            assert_eq!(
                t.grant("", g).unwrap(),
                Grant {
                    username: u.to_string(),
                    permissions: perms.clone()
                },
                "{t:?} {g}"
            );
        }
        for (t, g) in [
            (&token1, "group2"),
            (&token3, "group"),
            (&token4, "group"),
            (&token5, "groups"),
            (&token6, ""),
            (&token6, "group"),
        ] {
            assert!(t.grant("", g).is_err(), "{t:?} {g}");
        }
        assert!(token2.needs_username());
        assert!(!token1.needs_username());
    }

    fn read_file(path: &Path) -> Vec<Stateful> {
        let data = fs::read(path).unwrap();
        let mut v: Vec<Stateful> = serde_json::Deserializer::from_slice(&data)
            .into_iter()
            .map(Result::unwrap)
            .collect();
        v.sort_by(|a, b| a.token.cmp(&b.token));
        v
    }

    fn in_memory(s: &TokenStore) -> Vec<Stateful> {
        let mut v: Vec<Stateful> = s.lock().tokens.values().cloned().collect();
        v.sort_by(|a, b| a.token.cmp(&b.token));
        v
    }

    #[test]
    fn token_storage() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("var/test.jsonl");
        let s = TokenStore::new(Some(path.clone()));
        let now = OffsetDateTime::now_utc();
        let (past, near, future) = (
            now - Duration::hours(1),
            now + Duration::minutes(30),
            now + Duration::hours(1),
        );
        let mut tokens = vec![
            tok("tok1", "test", Some("user1"), Some(future)),
            Stateful {
                not_before: Some(past),
                permissions: Some(vec!["present".into(), "record".into(), "message".into()]),
                ..tok("tok2", "test", Some("user2"), Some(near))
            },
            tok("tok3", "test", Some("user3"), Some(near)),
        ];
        for (i, t) in tokens.iter().enumerate() {
            assert_eq!(&s.update(t.clone(), "").unwrap(), t);
            assert_eq!(in_memory(&s), tokens[..=i]);
            assert_eq!(read_file(&path), tokens[..=i]);
        }
        assert!(matches!(
            s.update(tokens[0].clone(), ""),
            Err(Error::TagMismatch)
        ));

        s.lock().mod_time = None;
        s.lock().load().unwrap();
        assert_eq!(in_memory(&s), tokens);

        let Tagged { value: t1, etag } = s.token("tok2").unwrap();
        let t2 = Stateful {
            expires: Some(future),
            ..t1
        };
        assert!(matches!(s.update(t2.clone(), ""), Err(Error::TagMismatch)));
        assert!(matches!(
            s.update(t2.clone(), "\"bad\""),
            Err(Error::TagMismatch)
        ));
        assert_eq!(s.update(t2.clone(), &etag).unwrap(), t2);
        tokens[1].expires = Some(future);
        assert_eq!(in_memory(&s), tokens);
        assert_eq!(read_file(&path), tokens);

        let Tagged { value: list, etag } = s.group_tokens("test").unwrap();
        assert_eq!(
            list.iter().map(|t| t.token.as_str()).collect::<Vec<_>>(),
            ["tok3", "tok1", "tok2"]
        );
        assert!(s.group_tokens("other").unwrap().value.is_empty());

        assert!(matches!(
            s.delete("tok1", "\"bad\""),
            Err(Error::TagMismatch)
        ));
        assert!(matches!(s.delete("nope", &etag), Err(Error::NotFound)));
        s.delete("tok1", &etag).unwrap();
        assert!(matches!(s.token("tok1"), Err(Error::NotFound)));

        s.lock().tokens.clear();
        s.lock().rewrite().unwrap();
        assert!(!path.exists());
        assert_eq!(s.group_tokens("test").unwrap(), Tagged::default());
    }

    fn rfc3339(s: &str) -> OffsetDateTime {
        OffsetDateTime::parse(s, &Rfc3339).unwrap()
    }

    #[test]
    fn file_format() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("tokens.jsonl");
        let s = TokenStore::new(Some(path.clone()));
        let t = Stateful {
            token: "a<b".into(),
            group: "g".into(),
            expires: Some(rfc3339("2024-01-02T03:04:05.120+01:00")),
            issued_at: Some(rfc3339("2024-01-01T00:00:00+00:00")),
            ..Default::default()
        };
        s.update(t.clone(), "").unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "{\"token\":\"a\\u003cb\",\"group\":\"g\",\"permissions\":null,\"expires\":\"2024-01-02T03:04:05.12+01:00\",\"issuedAt\":\"2024-01-01T00:00:00Z\"}\n"
        );
        // Go writes "not-before" and "includeSubgroups" too
        fs::write(
            &path,
            "{\"token\":\"x\",\"group\":\"\",\"includeSubgroups\":true,\"username\":\"u\",\"permissions\":[\"op\"],\"not-before\":\"2024-01-01T00:00:00.123456789Z\",\"issuedBy\":\"me\",\"extra\":1}\n",
        )
        .unwrap();
        let x = s.token("x").unwrap().value;
        assert!(x.include_subgroups && x.not_before.is_some());
        assert_eq!(x.issued_by.as_deref(), Some("me"));

        let disabled = TokenStore::new(None);
        assert!(matches!(
            disabled.update(t.clone(), ""),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            disabled.update(t, "\"x\""),
            Err(Error::TagMismatch)
        ));
        assert!(matches!(disabled.token("x"), Err(Error::NotFound)));
    }

    #[test]
    fn expire() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("test.jsonl");
        let s = TokenStore::new(Some(path.clone()));
        let now = OffsetDateTime::now_utc();
        let tokens = vec![
            tok("tok1", "test", Some("user"), Some(now)),
            tok("tok2", "test", Some("user"), Some(now + Duration::hours(1))),
            tok("tok3", "test", Some("user"), Some(now)),
            tok("tok4", "test", Some("user"), Some(now - Duration::days(6))),
            tok("tok5", "test", Some("user"), Some(now - Duration::days(8))),
        ];
        for t in &tokens {
            s.update(t.clone(), "").unwrap();
        }
        assert_eq!(in_memory(&s), tokens);
        assert_eq!(read_file(&path), tokens);
        s.expire().unwrap();
        assert_eq!(in_memory(&s), tokens[..4]);
        assert_eq!(read_file(&path), tokens[..4]);
    }

    #[test]
    fn all_groups() {
        let d = tempfile::tempdir().unwrap();
        let s = TokenStore::new(Some(d.path().join("test.jsonl")));
        let now = OffsetDateTime::now_utc();
        let (a, b) = (
            tok("tok1", "one", Some("user"), Some(now)),
            tok("tok2", "two/sub", None, Some(now)),
        );
        s.update(a.clone(), "").unwrap();
        s.update(b.clone(), "").unwrap();
        assert_eq!(s.all().unwrap().value, vec![a.clone(), b]);
        assert_eq!(s.group_tokens("one").unwrap().value, vec![a]);
    }
}

#[cfg(test)]
#[path = "../../../../tests/galene/token/stateful_test.rs"]
#[allow(clippy::needless_bool, reason = "mirrors Go's `equal` literally")]
#[expect(
    clippy::redundant_clone,
    clippy::single_char_lifetime_names,
    reason = "Galène's test, kept as ported"
)]
#[expect(
    deprecated,
    reason = "Galène's test uses get, list and check, which return tuples"
)]
mod galene_stateful_test;
