//! Port of the data types of Galène's `group/description.go` and the
//! authorisation code of `group/group.go`.

use std::collections::BTreeMap;
use std::mem;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use serde::de::{self, Deserializer};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::error::UNKNOWN_PERMISSION;
use crate::token::{self, TokenStore};
use crate::{Error, Grant, JsonObject, NotAuthorised, Password, files, json, throttle};

/// The history age used when `max-history-age` is not set.
pub const DEFAULT_MAX_HISTORY_AGE: Duration = Duration::from_secs(4 * 3600);

const PERMISSIONS_MAP: &[(&str, &[&str])] = &[
    ("op", &["op", "present", "message", "caption", "token"]),
    ("present", &["present", "message"]),
    ("message", &["message"]),
    ("observe", &[]),
    ("caption", &["caption"]),
    ("admin", &["admin"]),
];

fn named_permissions(name: &str) -> Option<&'static [&'static str]> {
    PERMISSIONS_MAP
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, p)| *p)
}

/// A user's permissions: either a named set (`"op"`, `"present"`, ...) or
/// an explicit list of permissions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Permissions {
    /// No permissions given (JSON `null`, or the field is absent).
    #[default]
    Unset,
    /// A named permission set, expanded by [`Permissions::permissions`].
    Named(String),
    /// An explicit list of permissions.
    List(Vec<String>),
}

impl Permissions {
    /// A named permission set: `"op"`, `"present"`, `"message"`,
    /// `"observe"`, `"caption"` or `"admin"`.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownPermission`] for any other name.
    pub fn named(name: &str) -> Result<Self, Error> {
        named_permissions(name)
            .map(|_| Permissions::Named(name.to_string()))
            .ok_or(Error::UnknownPermission)
    }

    /// Expands to the list of permissions granted.  Named sets gain
    /// `record` (for `op`) when the group allows recording, and `token`
    /// (for `present`) when the group has unrestricted tokens.
    #[must_use]
    pub fn permissions(&self, desc: Option<&Description>) -> Vec<String> {
        let name = match self {
            Permissions::Unset => return Vec::new(),
            Permissions::List(l) => return l.clone(),
            Permissions::Named(n) => n,
        };
        let mut perms: Vec<String> = named_permissions(name)
            .unwrap_or_default()
            .iter()
            .map(ToString::to_string)
            .collect();
        let has = |perms: &[String], p: &str| perms.iter().any(|x| x == p);
        if desc.is_some_and(|d| d.allow_recording) && has(&perms, "op") && !has(&perms, "record") {
            perms.insert(0, "record".into());
        }
        if desc.is_some_and(|d| d.unrestricted_tokens)
            && has(&perms, "present")
            && !has(&perms, "token")
        {
            perms.insert(0, "token".into());
        }
        perms
    }
}

impl Serialize for Permissions {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Permissions::Unset => s.serialize_none(),
            Permissions::Named(n) => s.serialize_str(n),
            Permissions::List(l) => l.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for Permissions {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            Value::Null => Ok(Permissions::Unset),
            Value::String(s) => match named_permissions(&s) {
                Some(_) => Ok(Permissions::Named(s)),
                None => Err(de::Error::custom(UNKNOWN_PERMISSION)),
            },
            v @ (Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_)) => {
                Vec::<String>::deserialize(v)
                    .map(Permissions::List)
                    .map_err(de::Error::custom)
            }
        }
    }
}

/// A user entry in a group description or in `config.json`.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
#[expect(
    clippy::exhaustive_structs,
    reason = "Galène's user format; other crates build it with struct update syntax"
)]
pub struct UserDescription {
    /// The user's password.
    pub password: Password,
    /// The user's permissions.
    pub permissions: Permissions,
}

impl Serialize for UserDescription {
    /// Omits an untyped password and unset permissions, like Galène.
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(None)?;
        if !self.password.kind.is_empty() {
            m.serialize_entry("password", &self.password)?;
        }
        if self.permissions != Permissions::Unset {
            m.serialize_entry("permissions", &self.permissions)?;
        }
        m.end()
    }
}

/// An entry of the obsolete `op`, `presenter` and `other` fields.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ClientPattern {
    /// The username; empty for a wildcard entry.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub username: String,
    /// The password; absent means any password.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<Password>,
}

#[expect(
    clippy::ref_option,
    reason = "serde's skip_serializing_if passes &field"
)]
fn is_empty_users(u: &Option<BTreeMap<String, UserDescription>>) -> bool {
    u.as_ref().is_none_or(BTreeMap::is_empty)
}

#[expect(
    clippy::ref_option,
    reason = "serde's skip_serializing_if passes &field"
)]
fn is_empty_keys(k: &Option<Vec<JsonObject>>) -> bool {
    k.as_ref().is_none_or(Vec::is_empty)
}

/// A group description (`groups/<name>.json`), together with metadata about
/// the file it was read from.  Fields serialise in Galène's order with
/// Galène's names, omitting defaults.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Description {
    /// The file this was read from; for a subgroup, the parent's file.
    #[serde(skip)]
    pub file_name: PathBuf,
    #[serde(skip)]
    pub(crate) mod_time: Option<SystemTime>,
    #[serde(skip)]
    pub(crate) file_size: u64,
    #[serde(skip)]
    pub(crate) is_subgroup: bool,

    /// The user-friendly group name.
    #[serde(rename = "displayName", skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    /// A user-readable description of the group.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// A user-readable contact, typically an e-mail address.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub contact: String,
    /// A user-readable comment, ignored by the server.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub comment: String,
    /// Whether to display the group on the landing page.
    #[serde(skip_serializing_if = "json::is_false")]
    pub public: bool,
    /// A URL to redirect the group to.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub redirect: String,
    /// The maximum number of simultaneous clients; unlimited if 0.
    #[serde(rename = "max-clients", skip_serializing_if = "json::is_zero")]
    pub max_clients: i64,
    /// The maximum number of simultaneous clients with the same non-empty
    /// username, operators excepted (as for `max-clients`), counted in the
    /// group and its auto-subgroups together; unlimited if 0.  Not in Galène.
    #[serde(rename = "max-clients-per-user", skip_serializing_if = "json::is_zero")]
    pub max_clients_per_user: i64,
    /// The time, in seconds, for which history entries are kept.
    #[serde(rename = "max-history-age", skip_serializing_if = "json::is_zero")]
    pub max_history_age: i64,
    /// Time after which joining is no longer allowed.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires: Option<OffsetDateTime>,
    /// Time before which joining is not allowed.
    #[serde(
        rename = "not-before",
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub not_before: Option<OffsetDateTime>,
    /// Whether recording is allowed.
    #[serde(rename = "allow-recording", skip_serializing_if = "json::is_false")]
    pub allow_recording: bool,
    /// Whether presenters may create tokens.
    #[serde(rename = "unrestricted-tokens", skip_serializing_if = "json::is_false")]
    pub unrestricted_tokens: bool,
    /// Whether subgroups are created on the fly.
    #[serde(rename = "auto-subgroups", skip_serializing_if = "json::is_false")]
    pub auto_subgroups: bool,
    /// Whether to lock the group when the last op logs out.
    #[serde(skip_serializing_if = "json::is_false")]
    pub autolock: bool,
    /// Whether to kick all users when the last op logs out.
    #[serde(skip_serializing_if = "json::is_false")]
    pub autokick: bool,
    /// Users allowed to log in.  `Some(empty)` is distinct from `None` for
    /// the sanitisation check, as in Go.
    #[serde(skip_serializing_if = "is_empty_users")]
    pub users: Option<BTreeMap<String, UserDescription>>,
    /// Credentials for users with an arbitrary username.
    #[serde(rename = "wildcard-user", skip_serializing_if = "Option::is_none")]
    pub wildcard_user: Option<UserDescription>,
    /// The JWKs used to verify JWT tokens.
    #[serde(rename = "authKeys", skip_serializing_if = "is_empty_keys")]
    pub auth_keys: Option<Vec<JsonObject>>,
    /// The URL of the authentication server, if any.
    #[serde(rename = "authServer", skip_serializing_if = "String::is_empty")]
    pub auth_server: String,
    /// The URL of the authentication portal, if any.
    #[serde(rename = "authPortal", skip_serializing_if = "String::is_empty")]
    pub auth_portal: String,
    /// Codec preferences; empty means the server's default.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub codecs: Vec<String>,

    /// Obsolete, converted to `users` when read from disk.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub op: Vec<ClientPattern>,
    /// Obsolete, converted to `users` when read from disk.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub presenter: Vec<ClientPattern>,
    /// Obsolete, converted to `users` when read from disk.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub other: Vec<ClientPattern>,
    /// Obsolete, converted to `auto-subgroups` when read from disk.
    #[serde(rename = "allow-subgroups", skip_serializing_if = "json::is_false")]
    pub allow_subgroups: bool,
    /// Obsolete and ignored.
    #[serde(rename = "allow-anonymous", skip_serializing_if = "json::is_false")]
    pub allow_anonymous: bool,
}

/// The credentials presented by a client.
#[derive(Clone, Debug, Default)]
#[expect(
    clippy::exhaustive_structs,
    reason = "other crates, Galène's tests among them, build it with struct update syntax"
)]
pub struct ClientCredentials {
    /// Set for server-internal clients (e.g. the disk writer).
    pub system: bool,
    /// The username, if any.
    pub username: Option<String>,
    /// The password; may be empty.
    pub password: String,
    /// A stateful or JWT token; empty if none.
    pub token: String,
    /// The address they came from, which wrong passwords count against
    /// ([`throttle`]); `None` when unknown: then they
    /// count for everyone.
    pub sender: Option<IpAddr>,
}

/// Go's `path.Clean("/" + name)`.
pub(crate) fn clean_rooted(name: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for seg in name.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    format!("/{}", out.join("/"))
}

/// Whether `name` is a valid group name: non-empty, no backslashes, and
/// already in canonical form (no `.`/`..` components, no leading, trailing
/// or doubled slashes).
#[must_use]
pub fn valid_group_name(name: &str) -> bool {
    if name.contains('\\') {
        return false;
    }
    let s = clean_rooted(name);
    s != "/" && s.strip_prefix('/') == Some(name)
}

fn valid_username(username: &str) -> bool {
    username.is_empty() || valid_group_name(username)
}

impl Description {
    /// The time for which chat history is kept.
    #[must_use]
    pub fn max_history_age(&self) -> Duration {
        if self.max_history_age != 0 {
            Duration::from_secs(self.max_history_age.max(0) as u64)
        } else {
            DEFAULT_MAX_HISTORY_AGE
        }
    }

    /// Whether `self` and `other` were read from the same version of the
    /// same file (Go's `descriptionMatch`).
    #[must_use]
    pub fn same_version(&self, other: &Description) -> bool {
        self.file_name == other.file_name
            && self.file_size == other.file_size
            && self.mod_time == other.mod_time
    }

    /// Whether there is a user entry with the given username.
    #[must_use]
    pub fn user_exists(&self, username: &str) -> bool {
        self.users
            .as_ref()
            .is_some_and(|u| u.contains_key(username))
    }

    pub(crate) fn etag(&self) -> String {
        files::make_etag(
            self.file_size,
            self.mod_time.unwrap_or(SystemTime::UNIX_EPOCH),
        )
    }

    /// Converts obsolete fields to their modern equivalent.
    pub(crate) fn upgrade(&mut self) {
        if self.allow_anonymous {
            log::warn!(
                "{}: field allow-anonymous is obsolete, ignored",
                self.file_name.display()
            );
            self.allow_anonymous = false;
        }
        if self.allow_subgroups {
            self.auto_subgroups = true;
            self.allow_subgroups = false;
        }
        for (patterns, perm) in [
            (mem::take(&mut self.op), "op"),
            (mem::take(&mut self.presenter), "present"),
            (mem::take(&mut self.other), "message"),
        ] {
            for p in patterns {
                let user = UserDescription {
                    password: p.password.unwrap_or_else(Password::wildcard),
                    permissions: Permissions::Named(perm.into()),
                };
                if p.username.is_empty() {
                    if self.wildcard_user.is_some() {
                        log::warn!("{}: duplicate wildcard user", self.file_name.display());
                    } else {
                        self.wildcard_user = Some(user);
                    }
                    continue;
                }
                let users = self.users.get_or_insert_default();
                if users.contains_key(&p.username) {
                    log::warn!(
                        "{}: duplicate user {}, ignored",
                        self.file_name.display(),
                        p.username
                    );
                    continue;
                }
                users.insert(p.username, user);
            }
        }
    }

    fn password_permission(
        &self,
        group: &str,
        creds: &ClientCredentials,
    ) -> Result<&Permissions, Error> {
        let username = creds
            .username
            .as_ref()
            .ok_or_else(|| Error::other("username not provided"))?;
        if let Some(u) = self.users.as_ref().and_then(|u| u.get(username)) {
            return if throttle::matches(
                group,
                username,
                &u.password,
                &creds.password,
                creds.sender,
            )? {
                Ok(&u.permissions)
            } else {
                Err(NotAuthorised::BadPassword.into())
            };
        }
        // The wildcard password, whatever the username: guesses count as one account's.
        match &self.wildcard_user {
            Some(w)
                if throttle::matches(group, "*", &w.password, &creds.password, creds.sender)
                    .unwrap_or(false) =>
            {
                Ok(&w.permissions)
            }
            _ => Err(NotAuthorised::NoSuchUsername.into()),
        }
    }

    /// Authenticates `creds` against this description of group `group`,
    /// returning what they grant: the username and permissions.
    ///
    /// `canonical_host` is the configuration's `canonicalHost`, used to check
    /// JWT audiences (empty accepts any host).  A token, if any, is checked
    /// first; else the username and password, against the user of that name
    /// or else the wildcard user. Wrong passwords count against
    /// `creds.sender` in the [`throttle`]. Password hashing may take a while:
    /// this blocks the calling thread.
    ///
    /// # Errors
    ///
    /// - [`Error::UsernameRequired`] for a token that names no user, given
    ///   without a username.
    /// - [`Error::NotAuthorised`]: a wrong password (or any, while the
    ///   throttle holds the account), an unknown user, an invalid token or one
    ///   for another group, a username a declared user already has (with a
    ///   token that names none), or an invalid username.
    /// - [`Error::Other`] without a username or a token, or for a user entry
    ///   whose password is malformed.
    pub fn authenticate(
        &self,
        group: &str,
        creds: &ClientCredentials,
        canonical_host: &str,
        tokens: &TokenStore,
    ) -> Result<Grant, Error> {
        let not_authorised = |e: Error| Error::from(NotAuthorised::Token(e.to_string()));
        let grant = if !creds.token.is_empty() {
            let keys = self.auth_keys.as_deref().unwrap_or_default();
            let tok = token::parse(&creds.token, keys, tokens).map_err(not_authorised)?;
            if creds.username.is_none() && tok.needs_username() {
                return Err(Error::UsernameRequired);
            }
            let mut grant = tok.grant(canonical_host, group).map_err(not_authorised)?;
            if let (true, Some(u)) = (grant.username.is_empty(), &creds.username) {
                if self.user_exists(u) {
                    return Err(NotAuthorised::DuplicateUsername.into());
                }
                grant.username.clone_from(u);
            }
            grant
        } else if let Some(u) = &creds.username {
            Grant {
                username: u.clone(),
                permissions: self
                    .password_permission(group, creds)?
                    .permissions(Some(self)),
            }
        } else {
            return Err(Error::other("neither username nor token provided"));
        };
        if !valid_username(&grant.username) {
            return Err(NotAuthorised::InvalidUsername.into());
        }
        Ok(grant)
    }

    /// Authenticates `creds` against this description of group `group`,
    /// returning the username and permissions.  See [`Description::authenticate`].
    ///
    /// # Errors
    ///
    /// As [`Description::authenticate`].
    #[deprecated(
        since = "0.4.0",
        note = "use `authenticate`, whose result has named fields"
    )]
    pub fn get_permission(
        &self,
        group: &str,
        creds: &ClientCredentials,
        canonical_host: &str,
        tokens: &TokenStore,
    ) -> Result<(String, Vec<String>), Error> {
        self.authenticate(group, creds, canonical_host, tokens)
            .map(|g| (g.username, g.permissions))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sorted(mut v: Vec<String>) -> Vec<String> {
        v.sort();
        v
    }

    fn perms_eq(a: Vec<String>, b: &[&str]) -> bool {
        let mut b: Vec<String> = b.iter().map(ToString::to_string).collect();
        b.sort();
        sorted(a) == b
    }

    #[test]
    fn marshal_user_description() {
        for t in [
            r#"{}"#,
            r#"{"permissions":"present"}"#,
            r#"{"password":"secret"}"#,
            r#"{"password":"secret","permissions":"present"}"#,
            r#"{"password":"secret","permissions":["present"]}"#,
            r#"{"password":{"type":"wildcard"},"permissions":"observe"}"#,
            r#"{"password":{"type":"wildcard"},"permissions":[]}"#,
        ] {
            let u: UserDescription = serde_json::from_str(t).unwrap();
            assert_eq!(serde_json::to_string(&u).unwrap(), t);
        }
    }

    #[test]
    fn empty_json() {
        assert_eq!(serde_json::to_string(&Password::default()).unwrap(), "{}");
        assert_eq!(
            serde_json::to_string(&Permissions::default()).unwrap(),
            "null"
        );
        assert_eq!(
            serde_json::to_string(&UserDescription::default()).unwrap(),
            "{}"
        );
        assert_eq!(
            serde_json::to_string(&Description::default()).unwrap(),
            "{}"
        );
    }

    #[test]
    fn unknown_permission() {
        let e = serde_json::from_str::<UserDescription>(r#"{"permissions":"bad"}"#).unwrap_err();
        assert!(matches!(Error::from(e), Error::UnknownPermission));
        assert!(matches!(
            Permissions::named("bad"),
            Err(Error::UnknownPermission)
        ));
        assert_eq!(
            Permissions::named("op").unwrap(),
            Permissions::Named("op".into())
        );
    }

    pub(crate) const DESC_JSON: &str = r#"
{
    "max-history-age": 10,
    "auto-subgroups": true,
    "users": {
        "jch": {"password": "topsecret", "permissions": "op"},
        "john": {"password": "secret", "permissions": "present"},
        "james": {"password": "secret2", "permissions": "message"},
        "peter": {"password": "secret4"}
    },
    "wildcard-user":
        {"permissions": "message", "password": {"type":"wildcard"}}
}"#;

    #[test]
    fn description_json() {
        let d: Description = serde_json::from_str(DESC_JSON).unwrap();
        let dd = serde_json::to_string(&d).unwrap();
        let ddd: Description = serde_json::from_str(&dd).unwrap();
        assert_eq!(d, ddd);
        assert_eq!(
            dd,
            r#"{"max-history-age":10,"auto-subgroups":true,"users":{"james":{"password":"secret2","permissions":"message"},"jch":{"password":"topsecret","permissions":"op"},"john":{"password":"secret","permissions":"present"},"peter":{"password":"secret4"}},"wildcard-user":{"password":{"type":"wildcard"},"permissions":"message"}}"#
        );
    }

    #[test]
    fn max_clients_per_user() {
        let j = r#"{"max-clients":6,"max-clients-per-user":4,"auto-subgroups":true}"#;
        let d: Description = serde_json::from_str(j).unwrap();
        assert_eq!((d.max_clients, d.max_clients_per_user), (6, 4));
        assert_eq!(serde_json::to_string(&d).unwrap(), j);
        let unlimited = Description {
            max_clients_per_user: 0,
            ..d
        };
        assert_eq!(
            serde_json::to_string(&unlimited).unwrap(),
            r#"{"max-clients":6,"auto-subgroups":true}"#
        );
    }

    #[test]
    fn description_times() {
        let j = r#"{"expires":"2024-01-02T03:04:05.5+01:00","not-before":"2024-01-01T00:00:00Z"}"#;
        let d: Description = serde_json::from_str(j).unwrap();
        assert_eq!(serde_json::to_string(&d).unwrap(), j);
    }

    const OBSOLETE_JSON: &str = r#"
{
   "op": [{"username": "jch","password": "topsecret"}],
   "max-history-age": 10,
   "allow-subgroups": true,
   "presenter": [
       {"username": "john", "password": "secret"}
   ],
   "other": [
       {"username": "james", "password": "secret2"},
       {"username": "peter", "password": "secret4"},
       {}
   ]
}"#;

    #[test]
    fn upgrade_description() {
        let d1: Description = serde_json::from_str(DESC_JSON).unwrap();
        let mut d2: Description = serde_json::from_str(OBSOLETE_JSON).unwrap();
        d2.upgrade();

        assert_eq!(d1.auto_subgroups, d2.auto_subgroups);
        assert_eq!(d1.allow_subgroups, d2.allow_subgroups);
        assert!(d2.op.is_empty() && d2.presenter.is_empty() && d2.other.is_empty());

        let (u1, u2) = (d1.users.as_ref().unwrap(), d2.users.as_ref().unwrap());
        assert_eq!(u1.len(), u2.len());
        for (k, v1) in u1 {
            if k == "peter" {
                // not representable in the old format
                continue;
            }
            let v2 = &u2[k];
            assert_eq!(v1.password, v2.password, "{k}");
            assert_eq!(
                sorted(v1.permissions.permissions(Some(&d1))),
                sorted(v2.permissions.permissions(Some(&d2))),
                "{k}"
            );
        }

        let (w1, w2) = (
            d1.wildcard_user.as_ref().unwrap(),
            d2.wildcard_user.as_ref().unwrap(),
        );
        assert_eq!(w1.password, w2.password);
        assert_eq!(
            w1.permissions.permissions(Some(&d1)),
            w2.permissions.permissions(Some(&d2))
        );
    }

    const DESC2_JSON: &str = r#"
{
    "max-history-age": 10,
    "auto-subgroups": true,
    "users": {
        "jch": {"password": "topsecret", "permissions": "op"},
        "john": {"password": "secret", "permissions": "present"},
        "james": {"password": "secret2", "permissions": "message"},
        "peter": {"password": "secret4"},
        "admin": {"password": "admin", "permissions": "admin"},
        "speech-to-text": {"password": {"type": "wildcard"},
                           "permissions": "caption"}
    },
    "wildcard-user":
        {"permissions": "message", "password": {"type":"wildcard"}}
}"#;

    fn creds(u: &str, p: &str) -> ClientCredentials {
        ClientCredentials {
            username: Some(u.into()),
            password: p.into(),
            ..Default::default()
        }
    }

    #[test]
    fn permissions() {
        let d: Description = serde_json::from_str(DESC2_JSON).unwrap();
        let tokens = TokenStore::new(None);
        for c in [
            creds("jch", "foo"),
            creds("john", "foo"),
            creds("james", "foo"),
        ] {
            let r = d.authenticate("", &c, "", &tokens);
            assert!(matches!(r, Err(Error::NotAuthorised(_))), "{c:?} {r:?}");
        }
        let good: &[(&str, &str, &[&str])] = &[
            (
                "jch",
                "topsecret",
                &["op", "present", "message", "caption", "token"],
            ),
            ("john", "secret", &["present", "message"]),
            ("james", "secret2", &["message"]),
            ("paul", "secret3", &["message"]),
            ("peter", "secret4", &[]),
            ("admin", "admin", &["admin"]),
            ("speech-to-text", "", &["caption"]),
        ];
        for (u, p, perms) in good {
            let grant = d.authenticate("", &creds(u, p), "", &tokens).unwrap();
            assert_eq!(&grant.username, u);
            assert!(perms_eq(grant.permissions, perms), "{u}");
        }
        let r = d.authenticate("", &ClientCredentials::default(), "", &tokens);
        assert!(matches!(r, Err(Error::Other(_))));
        let r = d.authenticate("", &creds("../x", "foo"), "", &tokens);
        assert!(matches!(
            r,
            Err(Error::NotAuthorised(NotAuthorised::InvalidUsername))
        ));
    }

    #[test]
    fn extra_permissions() {
        let j = r#"
{
    "users": {
        "jch": {"password": "topsecret", "permissions": "op"},
        "john": {"password": "secret", "permissions": "present"},
        "james": {"password": "secret2", "permissions": "observe"}
    }
}"#;
        let mut d: Description = serde_json::from_str(j).unwrap();
        let check = |d: &Description, u: &str, p: &[&str]| {
            let got = d.users.as_ref().unwrap()[u]
                .permissions
                .permissions(Some(d));
            assert!(perms_eq(got.clone(), p), "{u}: expected {p:?}, got {got:?}");
        };
        let op = ["op", "token", "present", "message", "caption"];
        let op_record = ["op", "record", "token", "present", "message", "caption"];

        check(&d, "jch", &op);
        check(&d, "john", &["present", "message"]);
        check(&d, "james", &[]);

        (d.allow_recording, d.unrestricted_tokens) = (true, false);
        check(&d, "jch", &op_record);
        check(&d, "john", &["present", "message"]);
        check(&d, "james", &[]);

        (d.allow_recording, d.unrestricted_tokens) = (false, true);
        check(&d, "jch", &op);
        check(&d, "john", &["token", "present", "message"]);
        check(&d, "james", &[]);

        (d.allow_recording, d.unrestricted_tokens) = (true, true);
        check(&d, "jch", &op_record);
        check(&d, "john", &["token", "present", "message"]);
        check(&d, "james", &[]);
    }

    #[test]
    fn username_taken() {
        let d: Description = serde_json::from_str(DESC2_JSON).unwrap();
        assert!(!d.user_exists(""));
        assert!(d.user_exists("john"));
        assert!(d.user_exists("james"));
        assert!(!d.user_exists("paul"));
    }

    #[test]
    fn group_names() {
        for (name, ok) in [
            ("", false),
            ("/", false),
            ("/foo", false),
            ("foo/", false),
            ("./foo", false),
            ("foo/.", false),
            ("../foo", false),
            ("foo/..", false),
            ("foo/./bar", false),
            ("foo/../bar", false),
            ("foo\\bar", false),
            ("foo", true),
            ("foo/bar", true),
        ] {
            assert_eq!(valid_group_name(name), ok, "{name}");
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/group/description_test.rs"]
#[expect(
    deprecated,
    reason = "Galène's test uses the store's Go-shaped methods"
)]
#[expect(
    clippy::absolute_paths,
    clippy::fn_params_excessive_bools,
    clippy::redundant_closure_for_method_calls,
    reason = "Galène's test, kept as ported"
)]
mod galene_description_test;
