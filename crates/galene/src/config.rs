//! The server's view of galene-config: the group store, the token store, and the
//! glue between their errors and the group code.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use galene_config::token::{Stateful, TokenStore};
use galene_config::{Configuration, Error, GroupStore, NotAuthorised};
use parking_lot::RwLock;
use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::group::{Group, JoinError};

pub use galene_config::ClientCredentials as Creds;
pub type Desc = galene_config::Description;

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

pub fn store() -> Arc<GroupStore> {
    STORE.read().clone().expect("config::init called in main")
}

pub fn tokens() -> Arc<TokenStore> {
    TOKENS.read().clone().expect("config::init called in main")
}

/// data/config.json; re-read on every call, as Galène does.
pub fn conf() -> Configuration {
    store().configuration().unwrap_or_else(|e| {
        if !matches!(e, Error::NotFound) {
            log::info!("Read config.json: {e}");
        }
        Configuration::default()
    })
}

pub fn writable_groups() -> bool {
    conf().writable_groups
}

fn join_error(e: Error) -> JoinError {
    match e {
        Error::NotFound => JoinError::NotFound,
        Error::UsernameRequired => JoinError::NeedUsername(e.to_string()),
        Error::NotAuthorised(NotAuthorised::DuplicateUsername) => {
            JoinError::DuplicateUsername(e.to_string())
        }
        Error::NotAuthorised(_) => JoinError::NotAuthorised(e.to_string()),
        e => JoinError::Internal(e.to_string()),
    }
}

pub fn read_desc(name: &str) -> Result<Arc<Desc>, JoinError> {
    store().get_description(name).map_err(join_error)
}

/// Whether the description on disk is still the one we have.
pub fn desc_unchanged(name: &str, desc: &Desc) -> bool {
    store()
        .get_description(name)
        .is_ok_and(|d| d.same_version(desc))
}

pub fn user_exists(desc: &Desc, username: &str) -> bool {
    desc.user_exists(username)
}

/// Checks credentials against a group's description; returns username and permissions.
pub fn get_permission(
    desc: &Desc,
    group: &str,
    creds: &Creds,
) -> Result<(String, Vec<String>), JoinError> {
    desc.get_permission(group, creds, &conf().canonical_host, &tokens())
        .map_err(join_error)
}

/// Whether `user`/`password`, sent by `sender`, grant `perm` in `group` (basic auth on
/// /recordings/).
pub fn has_permission_with_password(
    group: &str,
    user: &str,
    password: &str,
    perm: &str,
    sender: Option<IpAddr>,
) -> bool {
    let Ok(desc) = store().get_description(group) else {
        return false;
    };
    let creds = Creds {
        username: Some(user.to_owned()),
        password: password.to_owned(),
        sender,
        ..Default::default()
    };
    match desc.get_permission(group, &creds, &conf().canonical_host, &tokens()) {
        Ok((_, perms)) => perms.iter().any(|p| p == perm),
        Err(Error::NotAuthorised(_)) => {
            std::thread::sleep(std::time::Duration::from_millis(200));
            false
        }
        Err(_) => false,
    }
}

/// Public groups on disk, so they show on the landing page before anyone joins.
pub fn public_descriptions() -> Vec<(String, Arc<Desc>)> {
    store()
        .description_names()
        .into_iter()
        .filter_map(|name| {
            let d = store().get_description(&name).ok()?;
            d.public.then_some((name, d))
        })
        .collect()
}

pub fn expire_tokens() {
    if let Err(e) = tokens().expire() {
        log::info!("Expire tokens: {e}");
    }
}

// ---------- tokens created from the chat (groupaction maketoken/edittoken/listtokens) ----------

/// Why a token action from the chat failed.
#[derive(Debug)]
pub enum TokenError {
    NotAuthorised,
    Other(String),
}

impl TokenError {
    /// The kind of error the client is told: Galène's "not-authorised" or "error".
    pub fn kind(&self) -> &'static str {
        match self {
            TokenError::NotAuthorised => "not-authorised",
            TokenError::Other(_) => "error",
        }
    }
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenError::NotAuthorised => f.write_str("not authorised"),
            TokenError::Other(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for TokenError {}

type TokenResult = Result<Value, TokenError>;

fn error(m: impl ToString) -> TokenError {
    TokenError::Other(m.to_string())
}

/// parseStatefulToken in Go: only these fields; times are RFC 3339 or milliseconds from now.
fn parse_token(v: Option<&Value>) -> Result<(Stateful, bool), TokenError> {
    let Some(Value::Object(m)) = v else {
        return Err(error("bad token value"));
    };
    let string = |k: &str| match m.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        _ => Err(error("bad string value")),
    };
    let time = |k: &str| match m.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                .map(Some)
                .map_err(|_| error("bad time value"))
        }
        Some(Value::Number(n)) => {
            let ms = n.as_f64().unwrap_or_default() as i64;
            Ok(Some(
                OffsetDateTime::now_utc() + time::Duration::milliseconds(ms),
            ))
        }
        _ => Err(error("bad time value")),
    };
    let permissions = match m.get("permissions") {
        None | Some(Value::Null) => None,
        Some(Value::Array(a)) => Some(
            a.iter()
                .map(|p| {
                    p.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| error("bad string list"))
                })
                .collect::<Result<Vec<_>, _>>()?,
        ),
        _ => return Err(error("bad string list")),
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
    serde_json::to_value(t).map_err(error)
}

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
        return Err(error("client specified token"));
    }
    tok.token = crate::protocol::random_id();
    if tok.group != g.name {
        return Err(error("wrong group in token"));
    }
    if tok.expires.is_none() {
        return Err(error("token doesn't expire"));
    }
    if tok.username.as_deref().is_some_and(|u| g.user_exists(u)) {
        return Err(error("that username is taken"));
    }
    if tok.permissions.iter().flatten().any(|p| !has(p)) {
        return Err(TokenError::NotAuthorised);
    }
    if !username.is_empty() {
        tok.issued_by = Some(username.to_owned());
    }
    tok.issued_at = Some(OffsetDateTime::now_utc());
    let new = tokens().update(tok, "").map_err(error)?;
    to_json(&new)
}

pub fn edit_token(perms: &[String], value: Option<&Value>) -> TokenResult {
    if !perms.iter().any(|p| p == "op") || !perms.iter().any(|p| p == "token") {
        return Err(TokenError::NotAuthorised);
    }
    let (tok, has_permissions) = parse_token(value)?;
    if !tok.group.is_empty() || tok.username.is_some() || has_permissions {
        return Err(error("this field cannot be edited"));
    }
    let (mut t, etag) = tokens().get(&tok.token).map_err(error)?;
    if tok.expires.is_some() {
        t.expires = tok.expires;
    }
    if tok.not_before.is_some() {
        t.not_before = tok.not_before;
    }
    let new = tokens().update(t, &etag).map_err(error)?;
    to_json(&new)
}

pub fn list_tokens(g: &Group, perms: &[String]) -> TokenResult {
    if !perms.iter().any(|p| p == "op") || !perms.iter().any(|p| p == "token") {
        return Err(TokenError::NotAuthorised);
    }
    let (list, _) = tokens().list(&g.name).map_err(error)?;
    Ok(json!(list))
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
