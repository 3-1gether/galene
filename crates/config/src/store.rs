//! Port of the on-disk parts of Galène's `group/description.go` and of
//! `Configuration` in `group/group.go`.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::description::clean_rooted;
use crate::token::jwt;
use crate::{
    ClientPattern, Description, Error, JsonObject, NotAuthorised, Password, Tagged,
    UserDescription, files, json,
};

/// The global configuration (`data/config.json`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[expect(
    clippy::exhaustive_structs,
    reason = "Galène's format; other crates, Galène's tests among them, build it with struct \
              update syntax"
)]
pub struct Configuration {
    /// The canonical host name; also used to check JWT audiences.
    #[serde(rename = "canonicalHost", skip_serializing_if = "String::is_empty")]
    pub canonical_host: String,
    /// Origins allowed for CORS on the public interface.
    #[serde(rename = "allowOrigin", skip_serializing_if = "Vec::is_empty")]
    pub allow_origin: Vec<String>,
    /// Origins allowed for CORS on the admin API.
    #[serde(rename = "allowAdminOrigin", skip_serializing_if = "Vec::is_empty")]
    pub allow_admin_origin: Vec<String>,
    /// The external URL when running behind a reverse proxy.
    #[serde(rename = "proxyURL", skip_serializing_if = "String::is_empty")]
    pub proxy_url: String,
    /// Whether group descriptions may be modified through the API.
    #[serde(rename = "writableGroups", skip_serializing_if = "json::is_false")]
    pub writable_groups: bool,
    /// Global users (administrators).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub users: BTreeMap<String, UserDescription>,
    /// Obsolete and ignored.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub admin: Vec<ClientPattern>,
}

/// A user entry of a group: that of a username, or the wildcard user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a named user or the wildcard user, two states that won't change"
)]
pub enum UserRef<'name> {
    /// The user of this name.
    Named(&'name str),
    /// The wildcard user, whose entry applies to any username.
    Wildcard,
}

impl<'name> UserRef<'name> {
    /// Galène's pair of a username and a wildcard flag: with the flag, the
    /// username must be empty.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "converts the Go-shaped arguments of the deprecated methods"
    )]
    fn from_go(username: &'name str, wildcard: bool) -> Result<Self, Error> {
        match (wildcard, username.is_empty()) {
            (false, _) => Ok(UserRef::Named(username)),
            (true, true) => Ok(UserRef::Wildcard),
            (true, false) => Err(Error::other("wildcard with username")),
        }
    }
}

impl Description {
    fn user(&self, user: UserRef<'_>) -> Option<&UserDescription> {
        match user {
            UserRef::Named(name) => self.users.as_ref().and_then(|u| u.get(name)),
            UserRef::Wildcard => self.wildcard_user.as_ref(),
        }
    }

    fn user_mut(&mut self, user: UserRef<'_>) -> Option<&mut UserDescription> {
        match user {
            UserRef::Named(name) => self.users.as_mut().and_then(|u| u.get_mut(name)),
            UserRef::Wildcard => self.wildcard_user.as_mut(),
        }
    }
}

/// Access to the groups directory and to `config.json` in the data
/// directory.
///
/// Group `a/b` is described by `groups/a/b.json`. Descriptions are cached and
/// reloaded when their file's size or time changes. Shareable between
/// threads: calls read the files as they go (they block on disk I/O), and
/// changes, which hold a lock while they rewrite a file, are serialised.
/// Changes are conditional on the ETag a value was read with ([`Tagged`]), and
/// need `writableGroups` in `config.json`, as in Galène.
///
/// # Examples
///
/// ```
/// use std::fs;
///
/// use galene_config::{ClientCredentials, GroupStore, TokenStore, UserRef};
///
/// let dir = tempfile::tempdir()?;
/// let (groups, data) = (dir.path().join("groups"), dir.path().join("data"));
/// fs::create_dir_all(&groups)?;
/// fs::create_dir_all(&data)?;
/// fs::write(
///     groups.join("test.json"),
///     r#"{"users": {"admin": {"password": "secret", "permissions": "op"}}}"#,
/// )?;
/// fs::write(data.join("config.json"), r#"{"writableGroups": true}"#)?;
/// let store = GroupStore::new(groups, data);
///
/// // A client joining with a username and password.
/// let desc = store.description("test")?;
/// let creds = ClientCredentials {
///     username: Some("admin".into()),
///     password: "secret".into(),
///     ..Default::default()
/// };
/// let grant = desc.authenticate("test", &creds, "", &TokenStore::new(None))?;
/// assert!(grant.permissions.iter().any(|p| p == "op"));
///
/// // A change, conditional on the ETag the user was read with.
/// let admin = store.sanitised_user("test", UserRef::Named("admin"))?;
/// store.delete_user("test", UserRef::Named("admin"), &admin.etag)?;
/// assert!(store.users("test")?.value.is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct GroupStore {
    groups_dir: PathBuf,
    data_dir: PathBuf,
    /// Parsed description files, keyed by file name.  Also serialises
    /// writers, like Go's `groups.mu`.
    cache: Mutex<HashMap<PathBuf, Arc<Description>>>,
}

impl GroupStore {
    /// A store for the given groups directory (`-groups`) and data
    /// directory (`-data`).
    pub fn new(groups_dir: impl Into<PathBuf>, data_dir: impl Into<PathBuf>) -> Self {
        GroupStore {
            groups_dir: groups_dir.into(),
            data_dir: data_dir.into(),
            cache: Mutex::default(),
        }
    }

    /// Reads `config.json`.  A missing file yields the default
    /// configuration; unknown fields are an error.  Galène re-reads the
    /// file on every call (its size/mtime cache never hits), and so do we.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if it can't be read, and [`Error::Json`],
    /// [`Error::UnknownPermission`] or [`Error::Other`] (an unknown field) if
    /// it isn't a valid configuration.
    pub fn configuration(&self) -> Result<Configuration, Error> {
        let filename = self.data_dir.join("config.json");
        let data = match fs::read(&filename) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Configuration::default()),
            r => r?,
        };
        let mut conf: Configuration = json::decode_strict(&data)?;
        if !conf.admin.is_empty() {
            log::warn!(
                "{}: field \"admin\" is obsolete, ignored",
                filename.display()
            );
            conf.admin.clear();
        }
        Ok(conf)
    }

    fn file_name(&self, name: &str) -> PathBuf {
        self.groups_dir
            .join(format!("{}.json", &clean_rooted(name)[1..]))
    }

    /// Finds the description file for `name`, falling back to ancestors with
    /// [`Lookup::OrAncestor`] (Go's `getDescriptionFile`).
    fn find<T>(
        &self,
        mut name: &str,
        lookup: Lookup,
        get: impl Fn(&Path) -> io::Result<T>,
    ) -> Result<Found<T>, Error> {
        let mut is_subgroup = false;
        while !name.is_empty() {
            let file = self.file_name(name);
            match get(&file) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                r => {
                    return Ok(Found {
                        value: r?,
                        file,
                        is_subgroup,
                    });
                }
            }
            if lookup == Lookup::Exact {
                break;
            }
            is_subgroup = true;
            name = name
                .rsplit_once('/')
                .map_or("", |(dir, _)| dir)
                .trim_end_matches('/');
        }
        Err(Error::NotFound)
    }

    fn read_file(f: File, file_name: PathBuf) -> Result<Description, Error> {
        let (data, meta) = files::read_with_metadata(f)?;
        let mut desc: Description = json::decode_strict(&data)?;
        desc.file_name = file_name;
        desc.file_size = meta.len();
        desc.mod_time = meta.modified().ok();
        desc.upgrade();
        Ok(desc)
    }

    /// Reads a description from disk without subgroup fallback (Go's
    /// `readDescription(name, false)`).
    fn read_description(&self, name: &str) -> Result<Description, Error> {
        let found = self.find(name, Lookup::Exact, |p| File::open(p))?;
        Self::read_file(found.value, found.file)
    }

    /// Gets a group's description, from cache if the file hasn't changed.
    /// For a subgroup of a group with `auto-subgroups`, returns the parent's
    /// description made private.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if neither the group nor a parent has a file, or
    /// if the nearest parent's doesn't allow `auto-subgroups`; [`Error::Io`]
    /// if it can't be read, and [`Error::Json`], [`Error::UnknownPermission`]
    /// or [`Error::Other`] (an unknown field) if it isn't a valid description.
    pub fn description(&self, name: &str) -> Result<Arc<Description>, Error> {
        let Found {
            value: meta,
            file,
            is_subgroup,
        } = self.find(name, Lookup::OrAncestor, |p| fs::metadata(p))?;
        let mut cache = self.cache.lock();
        let base = match cache.get(&file) {
            Some(d) if d.file_size == meta.len() && d.mod_time == meta.modified().ok() => d.clone(),
            _ => {
                let d = Arc::new(Self::read_file(File::open(&file)?, file.clone())?);
                cache.insert(file, d.clone());
                d
            }
        };
        drop(cache);
        if !is_subgroup {
            return Ok(base);
        }
        if !base.auto_subgroups {
            return Err(Error::NotFound);
        }
        let mut desc = (*base).clone();
        desc.is_subgroup = true;
        desc.public = false;
        desc.description.clear();
        Ok(Arc::new(desc))
    }

    /// Gets a group's description; see [`GroupStore::description`].
    ///
    /// # Errors
    ///
    /// As [`GroupStore::description`].
    #[deprecated(since = "0.4.0", note = "use `description`")]
    pub fn get_description(&self, name: &str) -> Result<Arc<Description>, Error> {
        self.description(name)
    }

    /// The publishable subset of a description (no users or keys), with its
    /// ETag.  Subgroups are not found.
    ///
    /// # Errors
    ///
    /// As [`GroupStore::description`], and [`Error::NotFound`] for a
    /// subgroup.
    pub fn sanitised_description(&self, name: &str) -> Result<Tagged<Description>, Error> {
        let d = self.description(name)?;
        if d.is_subgroup {
            return Err(Error::NotFound);
        }
        let mut desc = (*d).clone();
        desc.users = None;
        desc.wildcard_user = None;
        desc.auth_keys = None;
        let etag = desc.etag();
        Ok(Tagged { value: desc, etag })
    }

    /// The publishable subset of a description (no users or keys) and its
    /// ETag.  Subgroups are not found.
    ///
    /// # Errors
    ///
    /// As [`GroupStore::sanitised_description`].
    #[deprecated(
        since = "0.4.0",
        note = "use `sanitised_description`, whose result has named fields"
    )]
    pub fn get_sanitised_description(&self, name: &str) -> Result<(Description, String), Error> {
        self.sanitised_description(name).map(|d| (d.value, d.etag))
    }

    /// The ETag of a group's description file.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the group has no file of its own (a subgroup
    /// has none), and [`Error::Io`] if its metadata can't be read.
    pub fn description_tag(&self, name: &str) -> Result<String, Error> {
        let meta = self.find(name, Lookup::Exact, |p| fs::metadata(p))?.value;
        Ok(files::make_etag(meta.len(), meta.modified()?))
    }

    /// Deletes a group's description if it matches `etag`.  Like Galène,
    /// this doesn't require `writableGroups`.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the group has no file of its own,
    /// [`Error::TagMismatch`] if `etag` isn't the file's, and [`Error::Io`] if
    /// it can't be removed.
    pub fn delete_description(&self, name: &str, etag: &str) -> Result<(), Error> {
        let mut cache = self.cache.lock();
        let Found {
            value: meta, file, ..
        } = self.find(name, Lookup::Exact, |p| fs::metadata(p))?;
        if etag != files::make_etag(meta.len(), meta.modified()?) {
            return Err(Error::TagMismatch);
        }
        cache.remove(&file);
        Ok(fs::remove_file(file)?)
    }

    /// Creates (with an empty `etag`) or overwrites a description if it
    /// matches `etag`.  `desc` must be sanitised (no users, wildcard user
    /// or keys); those of the existing description are preserved.
    ///
    /// # Errors
    ///
    /// [`Error::Other`] if `desc` isn't sanitised, [`Error::TagMismatch`] if
    /// `etag` isn't the existing description's (or isn't empty for a new one),
    /// the errors of reading the existing one (see [`GroupStore::description`]),
    /// [`NotAuthorised::NotWritable`] unless `config.json` sets `writableGroups`,
    /// the errors of reading `config.json`, and [`Error::Io`] if the file can't be written.
    pub fn update_description(
        &self,
        name: &str,
        etag: &str,
        desc: &Description,
    ) -> Result<(), Error> {
        if desc.users.is_some() || desc.wildcard_user.is_some() || desc.auth_keys.is_some() {
            return Err(Error::other("description is not sanitised"));
        }
        let mut cache = self.cache.lock();
        let (old, file) = match self.read_description(name) {
            Ok(old) => {
                let file = old.file_name.clone();
                (Some(old), file)
            }
            Err(Error::NotFound) => (None, self.file_name(name)),
            Err(e) => return Err(e),
        };
        if old.as_ref().map(Description::etag).unwrap_or_default() != etag {
            return Err(Error::TagMismatch);
        }
        let mut new = desc.clone();
        if let Some(old) = old {
            new.users = old.users;
            new.wildcard_user = old.wildcard_user;
            new.auth_keys = old.auth_keys;
        }
        self.rewrite(&mut cache, &file, &new)
    }

    fn rewrite(
        &self,
        cache: &mut HashMap<PathBuf, Arc<Description>>,
        file: &Path,
        desc: &Description,
    ) -> Result<(), Error> {
        if !self.configuration()?.writable_groups {
            return Err(NotAuthorised::NotWritable.into());
        }
        // mtime granularity is coarse, don't trust it for our own writes
        cache.remove(file);
        let dir = file.parent().unwrap_or(Path::new("."));
        files::create_private_dir(dir)?;
        Ok(files::write_atomic(
            file,
            "",
            ".temp",
            &json::go_json(desc)?,
        )?)
    }

    /// The names of all groups that have a description file, including
    /// those in subdirectories.  Hidden files and directories are skipped.
    pub fn description_names(&self) -> Vec<String> {
        fn walk(root: &Path, dir: &Path, names: &mut Vec<String>) {
            let Ok(rd) = fs::read_dir(dir) else { return };
            let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
            entries.sort_by_key(fs::DirEntry::file_name);
            for e in entries {
                if e.file_name().as_encoded_bytes().first() == Some(&b'.') {
                    continue;
                }
                let path = e.path();
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    walk(root, &path, names);
                } else if let Some(name) = path
                    .strip_prefix(root)
                    .ok()
                    .and_then(Path::to_str)
                    .and_then(|p| p.strip_suffix(".json"))
                {
                    names.push(name.to_string());
                }
            }
        }
        let mut names = Vec::new();
        walk(&self.groups_dir, &self.groups_dir, &mut names);
        names
    }

    /// Replaces a group's JWKs (`authKeys`; `None` removes them).  The keys
    /// are validated first.
    ///
    /// # Errors
    ///
    /// [`Error::Other`] if a key isn't a JWK that [`token::parse()`](crate::token::parse())
    /// accepts, [`Error::NotFound`] if the group has no file of its own, the
    /// errors of reading it (see [`GroupStore::description`]),
    /// [`NotAuthorised::NotWritable`] unless `config.json` sets `writableGroups`,
    /// the errors of reading `config.json`, and [`Error::Io`] if the file can't be written.
    pub fn set_keys(&self, group: &str, keys: Option<Vec<JsonObject>>) -> Result<(), Error> {
        if let Some(k) = &keys {
            jwt::parse_keys(k, "", "")?;
        }
        let mut cache = self.cache.lock();
        let mut desc = self.read_description(group)?;
        desc.auth_keys = keys;
        self.rewrite(&mut cache, &desc.file_name.clone(), &desc)
    }

    /// The (sorted) usernames declared in a group, with the description's ETag.
    ///
    /// # Errors
    ///
    /// As [`GroupStore::description`].
    pub fn users(&self, group: &str) -> Result<Tagged<Vec<String>>, Error> {
        let desc = self.description(group)?;
        Ok(Tagged {
            value: desc.users.iter().flat_map(|u| u.keys().cloned()).collect(),
            etag: desc.etag(),
        })
    }

    /// A user's entry without its password, with the description's ETag.
    ///
    /// # Errors
    ///
    /// As [`GroupStore::description`], and [`Error::NotFound`] if the group
    /// has no such user.
    pub fn sanitised_user(
        &self,
        group: &str,
        user: UserRef<'_>,
    ) -> Result<Tagged<UserDescription>, Error> {
        let desc = self.description(group)?;
        let mut value = desc.user(user).ok_or(Error::NotFound)?.clone();
        value.password = Password::default();
        Ok(Tagged {
            value,
            etag: desc.etag(),
        })
    }

    /// A user's entry without its password, and the description's ETag.
    /// With `wildcard`, the wildcard user (`username` must be empty).
    ///
    /// # Errors
    ///
    /// [`Error::Other`] if `wildcard` comes with a username, else as
    /// [`GroupStore::sanitised_user`].
    #[deprecated(
        since = "0.4.0",
        note = "use `sanitised_user`, which takes a `UserRef` and returns named fields"
    )]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "Galène's signature, kept for its tests"
    )]
    pub fn get_sanitised_user(
        &self,
        group: &str,
        username: &str,
        wildcard: bool,
    ) -> Result<(UserDescription, String), Error> {
        let user = UserRef::from_go(username, wildcard)?;
        self.sanitised_user(group, user).map(|u| (u.value, u.etag))
    }

    /// The ETag of the description holding a user.
    ///
    /// # Errors
    ///
    /// As [`GroupStore::sanitised_user`].
    pub fn user_tag(&self, group: &str, user: UserRef<'_>) -> Result<String, Error> {
        Ok(self.sanitised_user(group, user)?.etag)
    }

    /// Deletes a user if the description matches `etag`.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the group has no file of its own or no such
    /// user, [`Error::TagMismatch`] if `etag` isn't the description's, the
    /// errors of reading it (see [`GroupStore::description`]),
    /// [`NotAuthorised::NotWritable`] unless `config.json` sets `writableGroups`,
    /// the errors of reading `config.json`, and [`Error::Io`] if the file can't be written.
    pub fn delete_user(&self, group: &str, user: UserRef<'_>, etag: &str) -> Result<(), Error> {
        let mut cache = self.cache.lock();
        let mut desc = self.read_description(group)?;
        if desc.user(user).is_none() {
            return Err(Error::NotFound);
        }
        if desc.etag() != etag {
            return Err(Error::TagMismatch);
        }
        match user {
            UserRef::Named(name) => {
                if let Some(u) = desc.users.as_mut() {
                    u.remove(name);
                }
            }
            UserRef::Wildcard => desc.wildcard_user = None,
        }
        self.rewrite(&mut cache, &desc.file_name.clone(), &desc)
    }

    /// Creates (with an empty `etag`) or updates a user if the description
    /// matches `etag`.  `entry` must have no password; the existing one is
    /// preserved.
    ///
    /// # Errors
    ///
    /// [`Error::Other`] if `entry` has a password, [`Error::NotFound`] if the
    /// group has no file of its own, [`Error::TagMismatch`] if `etag` isn't
    /// the description's for an existing user (or isn't empty for a new one),
    /// the errors of reading it (see [`GroupStore::description`]),
    /// [`NotAuthorised::NotWritable`] unless `config.json` sets `writableGroups`,
    /// the errors of reading `config.json`, and [`Error::Io`] if the file can't be written.
    pub fn set_user(
        &self,
        group: &str,
        user: UserRef<'_>,
        etag: &str,
        entry: &UserDescription,
    ) -> Result<(), Error> {
        if !entry.password.kind.is_empty() || entry.password.key.is_some() {
            return Err(Error::other("user description is not sanitised"));
        }
        let mut cache = self.cache.lock();
        let mut desc = self.read_description(group)?;
        let old = desc.user(user);
        let old_etag = old.map(|_| desc.etag()).unwrap_or_default();
        if old_etag != etag {
            return Err(Error::TagMismatch);
        }
        let new = UserDescription {
            password: old.map(|o| o.password.clone()).unwrap_or_default(),
            permissions: entry.permissions.clone(),
        };
        match user {
            UserRef::Named(name) => {
                desc.users.get_or_insert_default().insert(name.into(), new);
            }
            UserRef::Wildcard => desc.wildcard_user = Some(new),
        }
        self.rewrite(&mut cache, &desc.file_name.clone(), &desc)
    }

    /// Creates (with an empty `etag`) or updates a user if the description
    /// matches `etag`.  With `wildcard`, the wildcard user (`username` must be
    /// empty).  See [`GroupStore::set_user`].
    ///
    /// # Errors
    ///
    /// [`Error::Other`] if `wildcard` comes with a username, else as
    /// [`GroupStore::set_user`].
    #[deprecated(since = "0.4.0", note = "use `set_user`, which takes a `UserRef`")]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "Galène's signature, kept for its tests"
    )]
    pub fn update_user(
        &self,
        group: &str,
        username: &str,
        wildcard: bool,
        etag: &str,
        user: &UserDescription,
    ) -> Result<(), Error> {
        self.set_user(group, UserRef::from_go(username, wildcard)?, etag, user)
    }

    /// Sets an existing user's password (an empty [`Password`] removes it).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the group has no file of its own or no such
    /// user, the errors of reading it (see [`GroupStore::description`]),
    /// [`NotAuthorised::NotWritable`] unless `config.json` sets `writableGroups`,
    /// the errors of reading `config.json`, and [`Error::Io`] if the file can't be written.
    pub fn set_password(&self, group: &str, user: UserRef<'_>, pw: Password) -> Result<(), Error> {
        let mut cache = self.cache.lock();
        let mut desc = self.read_description(group)?;
        desc.user_mut(user).ok_or(Error::NotFound)?.password = pw;
        self.rewrite(&mut cache, &desc.file_name.clone(), &desc)
    }

    /// Sets an existing user's password (an empty [`Password`] removes it).
    /// With `wildcard`, the wildcard user (`username` must be empty).
    ///
    /// # Errors
    ///
    /// [`Error::Other`] if `wildcard` comes with a username, else as
    /// [`GroupStore::set_password`].
    #[deprecated(since = "0.4.0", note = "use `set_password`, which takes a `UserRef`")]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "Galène's signature, kept for its tests"
    )]
    pub fn set_user_password(
        &self,
        group: &str,
        username: &str,
        wildcard: bool,
        pw: Password,
    ) -> Result<(), Error> {
        self.set_password(group, UserRef::from_go(username, wildcard)?, pw)
    }
}

/// Where [`GroupStore::find`] looks for a description file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lookup {
    /// The group's own file only.
    Exact,
    /// The group's own file, or the nearest ancestor's.
    OrAncestor,
}

/// A description file found by [`GroupStore::find`].
struct Found<T> {
    /// What was read from the file.
    value: T,
    file: PathBuf,
    /// Whether the file is an ancestor's.
    is_subgroup: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Permissions, TokenStore};

    #[test]
    fn shareable() {
        fn check<T: Send + Sync>() {}
        check::<GroupStore>();
        check::<TokenStore>();
    }

    /// A `config.json` that lets the API write group descriptions.
    const WRITABLE: &str = r#"{"writableGroups": true}"#;

    /// A store with this `config.json`.
    fn setup(conf: &str) -> (tempfile::TempDir, tempfile::TempDir, GroupStore) {
        let (groups, data) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        fs::write(data.path().join("config.json"), conf).unwrap();
        let store = GroupStore::new(groups.path(), data.path());
        (groups, data, store)
    }

    #[test]
    fn non_writable_groups() {
        let (_g, _d, s) = setup("{}");
        assert!(matches!(s.description("test"), Err(Error::NotFound)));
        let r = s.update_description("test", "", &Description::default());
        assert!(matches!(
            r,
            Err(Error::NotAuthorised(NotAuthorised::NotWritable))
        ));
    }

    #[test]
    fn writable_groups() {
        let (g, _d, s) = setup(WRITABLE);
        assert!(matches!(s.description("test"), Err(Error::NotFound)));
        let r = s.update_description("test", "\"etag\"", &Description::default());
        assert!(matches!(r, Err(Error::TagMismatch)));
        s.update_description("test", "", &Description::default())
            .unwrap();
        s.description("test").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(g.path().join("test.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let Tagged {
            value: mut desc,
            etag,
        } = s.sanitised_description("test").unwrap();
        assert!(!etag.is_empty());
        desc.display_name = "Test".into();
        let r = s.update_description("test", "\"badetag\"", &desc);
        assert!(matches!(r, Err(Error::TagMismatch)));
        s.update_description("test", &etag, &desc).unwrap();
        assert_eq!(s.description("test").unwrap().display_name, "Test");

        check_user(&s, UserRef::Named("jch"));
        check_user(&s, UserRef::Wildcard);

        let data = fs::read_to_string(g.path().join("test.json")).unwrap();
        assert_eq!(
            data,
            "{\"displayName\":\"Test\",\"users\":{\"jch\":{\"password\":\"pw\",\"permissions\":\"present\"}},\"wildcard-user\":{\"password\":\"pw\",\"permissions\":\"present\"}}\n"
        );
        assert_eq!(s.users("test").unwrap().value, ["jch"]);

        let jch = UserRef::Named("jch");
        let etag = s.user_tag("test", jch).unwrap();
        s.delete_user("test", jch, &etag).unwrap();
        assert!(matches!(
            s.sanitised_user("test", jch),
            Err(Error::NotFound)
        ));

        let etag = s.description_tag("test").unwrap();
        assert!(matches!(
            s.delete_description("test", "\"x\""),
            Err(Error::TagMismatch)
        ));
        s.delete_description("test", &etag).unwrap();
        assert!(matches!(s.description("test"), Err(Error::NotFound)));
    }

    fn check_user(s: &GroupStore, user: UserRef<'_>) {
        let r = s.sanitised_user("test", user);
        assert!(matches!(r, Err(Error::NotFound)));

        let observe = UserDescription {
            permissions: Permissions::Named("observe".into()),
            ..Default::default()
        };
        s.set_user("test", user, "", &observe).unwrap();
        let entry = s.sanitised_user("test", user).unwrap();
        assert!(!entry.etag.is_empty());
        assert_eq!(
            entry.value.permissions,
            Permissions::Named("observe".into())
        );

        let present = UserDescription {
            permissions: Permissions::Named("present".into()),
            ..Default::default()
        };
        let r = s.set_user("test", user, "", &present);
        assert!(matches!(r, Err(Error::TagMismatch)));
        s.set_user("test", user, &entry.etag, &present).unwrap();

        s.set_password("test", user, Password::plain("pw")).unwrap();
        let unsanitised = UserDescription {
            password: Password::plain("x"),
            ..Default::default()
        };
        assert!(s.set_user("test", user, "", &unsanitised).is_err());
    }

    #[test]
    fn sub_group() {
        let (g, _d, s) = setup(WRITABLE);
        s.update_description("dir/test", "", &Description::default())
            .unwrap();
        assert!(g.path().join("dir/test.json").exists());
        assert!(s.description("dir/test").is_ok());
        assert!(matches!(
            s.description("dir/test/sub"),
            Err(Error::NotFound)
        ));

        fs::write(
            g.path().join("auto.json"),
            r#"{"auto-subgroups": true, "public": true, "description": "d"}"#,
        )
        .unwrap();
        let sub = s.description("auto/a/b").unwrap();
        assert!(!sub.public && sub.description.is_empty());
        assert_eq!(sub.file_name, g.path().join("auto.json"));
        assert!(matches!(
            s.sanitised_description("auto/a"),
            Err(Error::NotFound)
        ));
        assert!(s.description("auto").unwrap().public);

        fs::create_dir(g.path().join(".hidden")).unwrap();
        fs::write(g.path().join(".hidden/x.json"), "{}").unwrap();
        fs::write(g.path().join(".y.json"), "{}").unwrap();
        fs::write(g.path().join("z.txt"), "").unwrap();
        assert_eq!(s.description_names(), ["auto", "dir/test"]);
    }

    #[test]
    fn strict_parsing_and_reload() {
        let (g, _d, s) = setup(WRITABLE);
        let file = g.path().join("g.json");
        fs::write(&file, r#"{"users": {"u": {"password": "p", "bogus": 1}}}"#).unwrap();
        assert!(matches!(s.description("g"), Err(Error::Other(_))));
        // unknown fields inside password objects are allowed, as in Go
        fs::write(
            &file,
            r#"{"users": {"u": {"password": {"type": "wildcard", "x": 1}}}}"#,
        )
        .unwrap();
        assert!(s.description("g").unwrap().user_exists("u"));
        fs::write(
            &file,
            r#"{"op": [{"username": "a", "password": "b"}], "displayName": "x"}"#,
        )
        .unwrap();
        let d = s.description("g").unwrap();
        assert_eq!(d.display_name, "x");
        assert_eq!(
            d.users.as_ref().unwrap()["a"].permissions,
            Permissions::Named("op".into())
        );

        fs::write(s.data_dir.join("config.json"), r#"{"bogus": true}"#).unwrap();
        assert!(s.configuration().is_err());
        fs::remove_file(s.data_dir.join("config.json")).unwrap();
        assert_eq!(s.configuration().unwrap(), Configuration::default());
    }

    #[test]
    fn keys() {
        let (g, _d, s) = setup(WRITABLE);
        fs::write(g.path().join("k.json"), "{}").unwrap();
        let bad: JsonObject =
            serde_json::from_str(r#"{"kty": "oct", "alg": "HS256", "k": "AA"}"#).unwrap();
        assert!(s.set_keys("k", Some(vec![bad])).is_err());
        let good: JsonObject = serde_json::from_str(
            r#"{"kty":"oct","alg":"HS256","k":"4S9YZLHK1traIaXQooCnPfBw_yR8j9VEPaAMWAog_YQ"}"#,
        )
        .unwrap();
        s.set_keys("k", Some(vec![good.clone()])).unwrap();
        assert_eq!(s.description("k").unwrap().auth_keys, Some(vec![good]));
        s.set_keys("k", None).unwrap();
        assert_eq!(s.description("k").unwrap().auth_keys, None);
    }
}
