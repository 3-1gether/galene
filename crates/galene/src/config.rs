//! The server's view of galene-config: the group store, the token store, and the
//! glue between their errors and the group code.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use std::{error, fmt, thread};

use galene_config::token::{Stateful, TokenStore};
use galene_config::{Configuration, Error, Grant, GroupStore, NotAuthorised, Tagged};
use parking_lot::RwLock;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::group::{Group, JoinError};
use crate::protocol;

pub use galene_config::ClientCredentials;
pub use galene_config::Description as Desc;

static STORE: RwLock<Option<Arc<GroupStore>>> = RwLock::new(None);
static TOKENS: RwLock<Option<Arc<TokenStore>>> = RwLock::new(None);

/// Sets the groups and data directories. Main calls it once; tests that change the
/// directories (as Galène's tests assign group.Directory) call it again, replacing the
/// previous stores.
pub fn init(groups_dir: &Path, data_dir: &Path) {
    *STORE.write() = Some(Arc::new(GroupStore::new(groups_dir, data_dir)));
    let tokens = TokenStore::new(Some(data_dir.join("var").join("tokens.jsonl")));
    *TOKENS.write() = Some(Arc::new(tokens));
}

/// The group store of the groups and data directories [`init`] set last.
///
/// # Panics
///
/// If [`init`] hasn't been called.
pub fn store() -> Arc<GroupStore> {
    STORE.read().clone().expect("config::init called in main")
}

/// The store of stateful tokens, `var/tokens.jsonl` in the data directory [`init`] set last.
///
/// # Panics
///
/// If [`init`] hasn't been called.
pub fn tokens() -> Arc<TokenStore> {
    TOKENS.read().clone().expect("config::init called in main")
}

/// The global configuration, `config.json` in the data directory, read again at each call as
/// Galène does; the default if it can't be read (logged, unless there is no such file).
#[must_use]
pub fn configuration() -> Configuration {
    store().configuration().unwrap_or_else(|e| {
        if !matches!(e, Error::NotFound) {
            log::info!("Read config.json: {e}");
        }
        Configuration::default()
    })
}

/// Whether the configuration lets the administrative API change group files (`writableGroups`),
/// so that members may change their own passwords.
#[must_use]
pub fn writable_groups() -> bool {
    configuration().writable_groups
}

fn join_error(e: Error) -> JoinError {
    match e {
        Error::NotFound => JoinError::NotFound,
        Error::UsernameRequired => JoinError::NeedUsername(e.to_string()),
        Error::NotAuthorised(NotAuthorised::DuplicateUsername) => {
            JoinError::DuplicateUsername(e.to_string())
        }
        Error::NotAuthorised(_) => JoinError::NotAuthorised(e.to_string()),
        e @ (Error::TagMismatch
        | Error::UnknownPermission
        | Error::Io(_)
        | Error::Json(_)
        | Error::Other(_)
        | _) => JoinError::Internal(e.to_string()),
    }
}

/// The description of the group `name`: its file in the groups directory or, for an
/// auto-subgroup, its parent's. It is cached until the file changes.
///
/// # Errors
///
/// [`JoinError::NotFound`] if no file describes the group (or its parent's doesn't allow
/// auto-subgroups), and [`JoinError::Internal`] if the file can't be read or parsed.
///
/// # Examples
///
/// ```
/// use std::fs;
///
/// let dir = tempfile::tempdir()?;
/// fs::write(dir.path().join("lobby.json"), r#"{"displayName": "Lobby"}"#)?;
/// galene::config::init(dir.path(), dir.path());
/// let desc = galene::config::read_description("lobby")?;
/// assert_eq!(desc.display_name, "Lobby");
/// assert!(galene::config::read_description("elsewhere").is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn read_description(name: &str) -> Result<Arc<Desc>, JoinError> {
    store().description(name).map_err(join_error)
}

/// Whether the description on disk is still the one we have.
#[must_use]
pub fn description_unchanged(name: &str, desc: &Desc) -> bool {
    store()
        .description(name)
        .is_ok_and(|d| d.same_version(desc))
}

/// Whether the description has an entry for the user `username`; the wildcard user doesn't
/// count.
#[must_use]
pub fn user_exists(desc: &Desc, username: &str) -> bool {
    desc.user_exists(username)
}

/// Checks `creds` against the description of `group`: the username and permissions they grant.
///
/// Wrong passwords count against `creds.sender` ([`galene_config::throttle`]). Hashing a
/// password blocks the thread for a while: async code calls this off its runtime's threads.
///
/// # Errors
///
/// [`JoinError::NeedUsername`] for a token that names no user when the client gave none;
/// [`JoinError::DuplicateUsername`] for a username that a token can't take, being a user's of
/// the group; [`JoinError::NotAuthorised`] for wrong credentials, a bad or expired token or an
/// invalid username; and [`JoinError::Internal`] for a malformed password entry or token store.
pub fn authenticate(
    desc: &Desc,
    group: &str,
    creds: &ClientCredentials,
) -> Result<Grant, JoinError> {
    desc.authenticate(group, creds, &configuration().canonical_host, &tokens())
        .map_err(join_error)
}

/// Whether `user` and `password`, sent by `sender`, grant the permission `perm` in `group`, as
/// the Basic credentials of a request for `/recordings/`.
///
/// A wrong password counts against `sender`, and costs the calling thread 200 ms on top of the
/// hashing: call it off the async threads.
#[must_use]
pub fn has_permission_with_password(
    group: &str,
    user: &str,
    password: &str,
    perm: &str,
    sender: Option<IpAddr>,
) -> bool {
    let Ok(desc) = store().description(group) else {
        return false;
    };
    let creds = ClientCredentials {
        username: Some(user.to_owned()),
        password: password.to_owned(),
        sender,
        ..Default::default()
    };
    match desc.authenticate(group, &creds, &configuration().canonical_host, &tokens()) {
        Ok(grant) => grant.permissions.iter().any(|p| p == perm),
        Err(Error::NotAuthorised(_)) => {
            thread::sleep(Duration::from_millis(200));
            false
        }
        Err(_) => false,
    }
}

/// Public groups on disk, so they show on the landing page before anyone joins: their
/// descriptions by name.
#[must_use]
pub fn public_descriptions() -> BTreeMap<String, Arc<Desc>> {
    store()
        .description_names()
        .into_iter()
        .filter_map(|name| {
            let d = store().description(&name).ok()?;
            d.public.then_some((name, d))
        })
        .collect()
}

/// Removes the stateful tokens that expired more than a week ago; a failure is logged.
pub fn expire_tokens() {
    if let Err(e) = tokens().expire() {
        log::info!("Expire tokens: {e}");
    }
}

// ---------- tokens created from the chat (groupaction maketoken/edittoken/listtokens) ----------

/// Why a token action from the chat failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum TokenError {
    /// The client lacks the permissions the action needs (`op`, `token`, or one it would grant).
    NotAuthorised,
    /// Anything else: a malformed token, a field that can't be set, or the store's error; the
    /// text is what the client is told.
    Other(String),
}

impl TokenError {
    /// The kind of error the client is told: Galène's "not-authorised" or "error".
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            TokenError::NotAuthorised => "not-authorised",
            TokenError::Other(_) => "error",
        }
    }
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TokenError::NotAuthorised => f.write_str("not authorised"),
            TokenError::Other(m) => f.write_str(m),
        }
    }
}

impl error::Error for TokenError {}

impl From<Error> for TokenError {
    fn from(e: Error) -> Self {
        TokenError::Other(e.to_string())
    }
}

type TokenResult = Result<Value, TokenError>;

/// A [`TokenError::Other`] with message `m`.
fn other(m: &str) -> TokenError {
    TokenError::Other(m.to_owned())
}

/// parseStatefulToken in Go: only these fields; times are RFC 3339 or milliseconds from now.
fn parse_token(v: Option<&Value>) -> Result<(Stateful, bool), TokenError> {
    let Some(Value::Object(m)) = v else {
        return Err(other("bad token value"));
    };
    let string = |k: &str| match m.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        _ => Err(other("bad string value")),
    };
    let time = |k: &str| match m.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => OffsetDateTime::parse(s, &Rfc3339)
            .map(Some)
            .map_err(|_| other("bad time value")),
        Some(Value::Number(n)) => {
            let ms = n.as_f64().unwrap_or_default() as i64;
            Ok(Some(
                OffsetDateTime::now_utc() + time::Duration::milliseconds(ms),
            ))
        }
        _ => Err(other("bad time value")),
    };
    let permissions = match m.get("permissions") {
        None | Some(Value::Null) => None,
        Some(Value::Array(a)) => Some(
            a.iter()
                .map(|p| {
                    p.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| other("bad string list"))
                })
                .collect::<Result<Vec<_>, _>>()?,
        ),
        _ => return Err(other("bad string list")),
    };
    let has_permissions = permissions.is_some();
    let t = Stateful {
        token: string("token")?.unwrap_or_default(),
        group: string("group")?.unwrap_or_default(),
        username: string("username")?,
        permissions,
        expires: time("expires")?,
        not_before: time("not-before")?,
        ..Default::default()
    };
    Ok((t, has_permissions))
}

fn to_json(t: &Stateful) -> TokenResult {
    serde_json::to_value(t).map_err(|e| TokenError::Other(e.to_string()))
}

/// Creates a stateful token for the group `g`, as the `maketoken` group action does, issued by
/// the client `username` holding `perms`.
///
/// `value` is the client's template: `group` must be `g`'s name, `expires` is required, and
/// `username`, `permissions` and `not-before` are optional; times are RFC 3339 or milliseconds
/// from now. The server picks the token itself. Returns the token as stored, as JSON.
///
/// # Errors
///
/// [`TokenError::NotAuthorised`] if `perms` lacks `token` or a permission the token would grant;
/// [`TokenError::Other`] if `value` is malformed, names a token, another group or a username of
/// the group's, has no expiry, or if the token store can't be written.
pub fn make_token(
    g: &Group,
    username: &str,
    perms: &[String],
    value: Option<&Value>,
) -> TokenResult {
    let has = |p: &str| perms.iter().any(|x| x == p);
    if !has("token") {
        return Err(TokenError::NotAuthorised);
    }
    let (mut tok, _) = parse_token(value)?;
    if !tok.token.is_empty() {
        return Err(other("client specified token"));
    }
    tok.token = protocol::random_id();
    if tok.group != g.name {
        return Err(other("wrong group in token"));
    }
    if tok.expires.is_none() {
        return Err(other("token doesn't expire"));
    }
    if tok.username.as_deref().is_some_and(|u| g.user_exists(u)) {
        return Err(other("that username is taken"));
    }
    if tok.permissions.iter().flatten().any(|p| !has(p)) {
        return Err(TokenError::NotAuthorised);
    }
    if !username.is_empty() {
        tok.issued_by = Some(username.to_owned());
    }
    tok.issued_at = Some(OffsetDateTime::now_utc());
    let new = tokens().update(tok, "")?;
    to_json(&new)
}

/// Changes the expiry or start of a stateful token, as the `edittoken` group action does, for a
/// client holding `perms`.
///
/// `value` names the token (`token`) and gives the new `expires` or `not-before`; nothing else
/// may change. Returns the token as stored, as JSON.
///
/// # Errors
///
/// [`TokenError::NotAuthorised`] unless `perms` has both `op` and `token`; [`TokenError::Other`]
/// if `value` is malformed or sets another field, if there is no such token, or if the token
/// store can't be read or written.
pub fn edit_token(perms: &[String], value: Option<&Value>) -> TokenResult {
    if !perms.iter().any(|p| p == "op") || !perms.iter().any(|p| p == "token") {
        return Err(TokenError::NotAuthorised);
    }
    let (tok, has_permissions) = parse_token(value)?;
    if !tok.group.is_empty() || tok.username.is_some() || has_permissions {
        return Err(other("this field cannot be edited"));
    }
    let Tagged {
        value: mut t, etag, ..
    } = tokens().token(&tok.token)?;
    if tok.expires.is_some() {
        t.expires = tok.expires;
    }
    if tok.not_before.is_some() {
        t.not_before = tok.not_before;
    }
    let new = tokens().update(t, &etag)?;
    to_json(&new)
}

/// The stateful tokens of the group `g`, as a JSON array, for the `listtokens` group action and a
/// client holding `perms`.
///
/// # Errors
///
/// [`TokenError::NotAuthorised`] unless `perms` has both `op` and `token`; [`TokenError::Other`]
/// if the token store can't be read.
pub fn list_tokens(g: &Group, perms: &[String]) -> TokenResult {
    if !perms.iter().any(|p| p == "op") || !perms.iter().any(|p| p == "token") {
        return Err(TokenError::NotAuthorised);
    }
    let list = tokens().group_tokens(&g.name)?;
    Ok(json!(list.value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_values() {
        let (t, perms) = parse_token(Some(
            &json!({"group": "g", "expires": 60000, "permissions": ["present"]}),
        ))
        .unwrap();
        assert_eq!(t.group, "g");
        assert!(perms);
        assert!(t.expires.unwrap() > OffsetDateTime::now_utc());
        assert!(parse_token(Some(&json!({"expires": "yesterday"}))).is_err());
        assert!(parse_token(Some(&json!({"permissions": [1]}))).is_err());
        assert!(parse_token(None).is_err());
    }

    /// The client is told the kind of error and its text, as Go tells it.
    #[test]
    fn token_errors() {
        let told = |r: TokenResult| r.map_err(|e| (e.kind(), e.to_string())).unwrap_err();
        assert_eq!(
            told(edit_token(&[], None)),
            ("not-authorised", "not authorised".into())
        );
        let perms = ["op".to_owned(), "token".to_owned()];
        assert_eq!(
            told(edit_token(&perms, None)),
            ("error", "bad token value".into())
        );
        assert_eq!(
            told(edit_token(&perms, Some(&json!({"group": "g"})))),
            ("error", "this field cannot be edited".into())
        );
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/rtpconn/webclient_test.rs"]
mod galene_webclient_test;
