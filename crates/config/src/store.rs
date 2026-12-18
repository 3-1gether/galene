//! Port of the on-disk parts of Galène's `group/description.go` and of
//! `Configuration` in `group/group.go`.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

use crate::description::clean_rooted;
use crate::token::jwt;
use crate::{
    ClientPattern, Description, Error, JsonObject, NotAuthorised, Password, UserDescription,
    decode_strict, go_json, is_false, make_etag, read_with_metadata,
};

/// The global configuration (`data/config.json`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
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
    #[serde(rename = "writableGroups", skip_serializing_if = "is_false")]
    pub writable_groups: bool,
    /// Global users (administrators).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub users: BTreeMap<String, UserDescription>,
    /// Obsolete and ignored.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub admin: Vec<ClientPattern>,
}

/// Access to the groups directory and to `config.json` in the data
/// directory.  Descriptions are cached and reloaded when their file
/// changes.  Shareable between threads.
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

    fn lock(&self) -> MutexGuard<'_, HashMap<PathBuf, Arc<Description>>> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reads `config.json`.  A missing file yields the default
    /// configuration; unknown fields are an error.  Galène re-reads the
    /// file on every call (its size/mtime cache never hits), and so do we.
    pub fn configuration(&self) -> Result<Configuration, Error> {
        let filename = self.data_dir.join("config.json");
        let data = match fs::read(&filename) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Configuration::default()),
            r => r?,
        };
        let mut conf: Configuration = decode_strict(&data)?;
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

    /// Finds the description file for `name`, falling back to ancestors if
    /// `allow_subgroups` (Go's `getDescriptionFile`).
    fn find<T>(
        &self,
        mut name: &str,
        allow_subgroups: bool,
        get: impl Fn(&Path) -> io::Result<T>,
    ) -> Result<(T, PathBuf, bool), Error> {
        let mut is_subgroup = false;
        while !name.is_empty() {
            let file = self.file_name(name);
            match get(&file) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                r => return Ok((r?, file, is_subgroup)),
            }
            if !allow_subgroups {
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
        let (data, meta) = read_with_metadata(f)?;
        let mut desc: Description = decode_strict(&data)?;
        desc.file_name = file_name;
        desc.file_size = meta.len();
        desc.mod_time = meta.modified().ok();
        desc.upgrade();
        Ok(desc)
    }

    /// Reads a description from disk without subgroup fallback (Go's
    /// `readDescription(name, false)`).
    fn read_description(&self, name: &str) -> Result<Description, Error> {
        let (f, file, _) = self.find(name, false, |p| File::open(p))?;
        Self::read_file(f, file)
    }

    /// Gets a group's description, from cache if the file hasn't changed.
    /// For a subgroup of a group with `auto-subgroups`, returns the parent's
    /// description made private.
    pub fn get_description(&self, name: &str) -> Result<Arc<Description>, Error> {
        let (meta, file, is_subgroup) = self.find(name, true, |p| fs::metadata(p))?;
        let mut cache = self.lock();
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

    /// The publishable subset of a description (no users or keys) and its
    /// ETag.  Subgroups are not found.
    pub fn get_sanitised_description(&self, name: &str) -> Result<(Description, String), Error> {
        let d = self.get_description(name)?;
        if d.is_subgroup {
            return Err(Error::NotFound);
        }
        let mut desc = (*d).clone();
        desc.users = None;
        desc.wildcard_user = None;
        desc.auth_keys = None;
        let etag = desc.etag();
        Ok((desc, etag))
    }

    /// The ETag of a group's description file.
    pub fn description_tag(&self, name: &str) -> Result<String, Error> {
        let (meta, _, _) = self.find(name, false, |p| fs::metadata(p))?;
        Ok(make_etag(meta.len(), meta.modified()?))
    }

    /// Deletes a group's description if it matches `etag`.  Like Galène,
    /// this doesn't require `writableGroups`.
    pub fn delete_description(&self, name: &str, etag: &str) -> Result<(), Error> {
        let mut cache = self.lock();
        let (meta, file, _) = self.find(name, false, |p| fs::metadata(p))?;
        if etag != make_etag(meta.len(), meta.modified()?) {
            return Err(Error::TagMismatch);
        }
        cache.remove(&file);
        Ok(fs::remove_file(file)?)
    }

    /// Creates (with an empty `etag`) or overwrites a description if it
    /// matches `etag`.  `desc` must be sanitised (no users, wildcard user
    /// or keys); those of the existing description are preserved.
    pub fn update_description(
        &self,
        name: &str,
        etag: &str,
        desc: &Description,
    ) -> Result<(), Error> {
        if desc.users.is_some() || desc.wildcard_user.is_some() || desc.auth_keys.is_some() {
            return Err(Error::other("description is not sanitised"));
        }
        let mut cache = self.lock();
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
        crate::create_private_dir(dir)?;
        Ok(crate::write_atomic(file, "", ".temp", &go_json(desc)?)?)
    }

    /// The names of all groups that have a description file, including
    /// those in subdirectories.  Hidden files and directories are skipped.
    pub fn description_names(&self) -> Vec<String> {
        fn walk(root: &Path, dir: &Path, names: &mut Vec<String>) {
            let Ok(rd) = fs::read_dir(dir) else { return };
            let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
            entries.sort_by_key(|e| e.file_name());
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

    /// Replaces a group's JWKs (`None` removes them).  The keys are
    /// validated first.
    pub fn set_keys(&self, group: &str, keys: Option<Vec<JsonObject>>) -> Result<(), Error> {
        if let Some(k) = &keys {
            jwt::parse_keys(k, "", "")?;
        }
        let mut cache = self.lock();
        let mut desc = self.read_description(group)?;
        desc.auth_keys = keys;
        self.rewrite(&mut cache, &desc.file_name.clone(), &desc)
    }

    /// The (sorted) usernames declared in a group, and the description's ETag.
    pub fn get_users(&self, group: &str) -> Result<(Vec<String>, String), Error> {
        let desc = self.get_description(group)?;
        let users = desc.users.iter().flat_map(|u| u.keys().cloned()).collect();
        Ok((users, desc.etag()))
    }

    /// A user's entry without its password, and the description's ETag.
    /// With `wildcard`, the wildcard user (`username` must be empty).
    pub fn get_sanitised_user(
        &self,
        group: &str,
        username: &str,
        wildcard: bool,
    ) -> Result<(UserDescription, String), Error> {
        check_wildcard(username, wildcard)?;
        let desc = self.get_description(group)?;
        let user = if wildcard {
            desc.wildcard_user.as_ref()
        } else {
            desc.users.as_ref().and_then(|u| u.get(username))
        };
        let mut user = user.ok_or(Error::NotFound)?.clone();
        user.password = Password::default();
        Ok((user, desc.etag()))
    }

    /// The ETag of the description holding a user.
    pub fn get_user_tag(
        &self,
        group: &str,
        username: &str,
        wildcard: bool,
    ) -> Result<String, Error> {
        Ok(self.get_sanitised_user(group, username, wildcard)?.1)
    }

    /// Deletes a user if the description matches `etag`.
    pub fn delete_user(
        &self,
        group: &str,
        username: &str,
        wildcard: bool,
        etag: &str,
    ) -> Result<(), Error> {
        check_wildcard(username, wildcard)?;
        let mut cache = self.lock();
        let mut desc = self.read_description(group)?;
        let exists = if wildcard {
            desc.wildcard_user.is_some()
        } else {
            desc.user_exists(username)
        };
        if !exists {
            return Err(Error::NotFound);
        }
        if desc.etag() != etag {
            return Err(Error::TagMismatch);
        }
        if wildcard {
            desc.wildcard_user = None;
        } else if let Some(u) = desc.users.as_mut() {
            u.remove(username);
        }
        self.rewrite(&mut cache, &desc.file_name.clone(), &desc)
    }

    /// Creates (with an empty `etag`) or updates a user if the description
    /// matches `etag`.  `user` must have no password; the existing one is
    /// preserved.
    pub fn update_user(
        &self,
        group: &str,
        username: &str,
        wildcard: bool,
        etag: &str,
        user: &UserDescription,
    ) -> Result<(), Error> {
        check_wildcard(username, wildcard)?;
        if !user.password.kind.is_empty() || user.password.key.is_some() {
            return Err(Error::other("user description is not sanitised"));
        }
        let mut cache = self.lock();
        let mut desc = self.read_description(group)?;
        let old = if wildcard {
            desc.wildcard_user.as_ref()
        } else {
            desc.users.as_ref().and_then(|u| u.get(username))
        };
        let old_etag = old.map(|_| desc.etag()).unwrap_or_default();
        if old_etag != etag {
            return Err(Error::TagMismatch);
        }
        let new = UserDescription {
            password: old.map(|o| o.password.clone()).unwrap_or_default(),
            permissions: user.permissions.clone(),
        };
        if wildcard {
            desc.wildcard_user = Some(new);
        } else {
            desc.users
                .get_or_insert_default()
                .insert(username.into(), new);
        }
        self.rewrite(&mut cache, &desc.file_name.clone(), &desc)
    }

    /// Sets an existing user's password (an empty [`Password`] removes it).
    pub fn set_user_password(
        &self,
        group: &str,
        username: &str,
        wildcard: bool,
        pw: Password,
    ) -> Result<(), Error> {
        check_wildcard(username, wildcard)?;
        let mut cache = self.lock();
        let mut desc = self.read_description(group)?;
        let user = if wildcard {
            desc.wildcard_user.as_mut()
        } else {
            desc.users.as_mut().and_then(|u| u.get_mut(username))
        };
        user.ok_or(Error::NotFound)?.password = pw;
        self.rewrite(&mut cache, &desc.file_name.clone(), &desc)
    }
}

fn check_wildcard(username: &str, wildcard: bool) -> Result<(), Error> {
    if wildcard && !username.is_empty() {
        return Err(Error::other("wildcard with username"));
    }
    Ok(())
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

    fn setup(writable: bool) -> (tempfile::TempDir, tempfile::TempDir, GroupStore) {
        let (groups, data) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let conf = if writable {
            r#"{"writableGroups": true}"#
        } else {
            "{}"
        };
        fs::write(data.path().join("config.json"), conf).unwrap();
        let store = GroupStore::new(groups.path(), data.path());
        (groups, data, store)
    }

    #[test]
    fn non_writable_groups() {
        let (_g, _d, s) = setup(false);
        assert!(matches!(s.get_description("test"), Err(Error::NotFound)));
        let r = s.update_description("test", "", &Description::default());
        assert!(matches!(
            r,
            Err(Error::NotAuthorised(NotAuthorised::NotWritable))
        ));
    }

    #[test]
    fn writable_groups() {
        let (g, _d, s) = setup(true);
        assert!(matches!(s.get_description("test"), Err(Error::NotFound)));
        let r = s.update_description("test", "\"etag\"", &Description::default());
        assert!(matches!(r, Err(Error::TagMismatch)));
        s.update_description("test", "", &Description::default())
            .unwrap();
        s.get_description("test").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(g.path().join("test.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let (mut desc, etag) = s.get_sanitised_description("test").unwrap();
        assert!(!etag.is_empty());
        desc.display_name = "Test".into();
        let r = s.update_description("test", "\"badetag\"", &desc);
        assert!(matches!(r, Err(Error::TagMismatch)));
        s.update_description("test", &etag, &desc).unwrap();
        assert_eq!(s.get_description("test").unwrap().display_name, "Test");

        check_user(&s, "jch", false);
        check_user(&s, "", true);

        let data = fs::read_to_string(g.path().join("test.json")).unwrap();
        assert_eq!(
            data,
            "{\"displayName\":\"Test\",\"users\":{\"jch\":{\"password\":\"pw\",\"permissions\":\"present\"}},\"wildcard-user\":{\"password\":\"pw\",\"permissions\":\"present\"}}\n"
        );
        assert_eq!(s.get_users("test").unwrap().0, ["jch"]);

        let etag = s.get_user_tag("test", "jch", false).unwrap();
        s.delete_user("test", "jch", false, &etag).unwrap();
        assert!(matches!(
            s.get_sanitised_user("test", "jch", false),
            Err(Error::NotFound)
        ));

        let etag = s.description_tag("test").unwrap();
        assert!(matches!(
            s.delete_description("test", "\"x\""),
            Err(Error::TagMismatch)
        ));
        s.delete_description("test", &etag).unwrap();
        assert!(matches!(s.get_description("test"), Err(Error::NotFound)));
    }

    fn check_user(s: &GroupStore, username: &str, wildcard: bool) {
        let r = s.get_sanitised_user("test", username, wildcard);
        assert!(matches!(r, Err(Error::NotFound)));

        let observe = UserDescription {
            permissions: Permissions::Named("observe".into()),
            ..Default::default()
        };
        s.update_user("test", username, wildcard, "", &observe)
            .unwrap();
        let (user, etag) = s.get_sanitised_user("test", username, wildcard).unwrap();
        assert!(!etag.is_empty());
        assert_eq!(user.permissions, Permissions::Named("observe".into()));

        let present = UserDescription {
            permissions: Permissions::Named("present".into()),
            ..Default::default()
        };
        let r = s.update_user("test", username, wildcard, "", &present);
        assert!(matches!(r, Err(Error::TagMismatch)));
        s.update_user("test", username, wildcard, &etag, &present)
            .unwrap();

        s.set_user_password("test", username, wildcard, Password::plain("pw"))
            .unwrap();
        let unsanitised = UserDescription {
            password: Password::plain("x"),
            ..Default::default()
        };
        assert!(
            s.update_user("test", username, wildcard, "", &unsanitised)
                .is_err()
        );
    }

    #[test]
    fn sub_group() {
        let (g, _d, s) = setup(true);
        s.update_description("dir/test", "", &Description::default())
            .unwrap();
        assert!(g.path().join("dir/test.json").exists());
        assert!(s.get_description("dir/test").is_ok());
        assert!(matches!(
            s.get_description("dir/test/sub"),
            Err(Error::NotFound)
        ));

        fs::write(
            g.path().join("auto.json"),
            r#"{"auto-subgroups": true, "public": true, "description": "d"}"#,
        )
        .unwrap();
        let sub = s.get_description("auto/a/b").unwrap();
        assert!(!sub.public && sub.description.is_empty());
        assert_eq!(sub.file_name, g.path().join("auto.json"));
        assert!(matches!(
            s.get_sanitised_description("auto/a"),
            Err(Error::NotFound)
        ));
        assert!(s.get_description("auto").unwrap().public);

        fs::create_dir(g.path().join(".hidden")).unwrap();
        fs::write(g.path().join(".hidden/x.json"), "{}").unwrap();
        fs::write(g.path().join(".y.json"), "{}").unwrap();
        fs::write(g.path().join("z.txt"), "").unwrap();
        assert_eq!(s.description_names(), ["auto", "dir/test"]);
    }

    #[test]
    fn strict_parsing_and_reload() {
        let (g, _d, s) = setup(true);
        let file = g.path().join("g.json");
        fs::write(&file, r#"{"users": {"u": {"password": "p", "bogus": 1}}}"#).unwrap();
        assert!(matches!(s.get_description("g"), Err(Error::Other(_))));
        // unknown fields inside password objects are allowed, as in Go
        fs::write(
            &file,
            r#"{"users": {"u": {"password": {"type": "wildcard", "x": 1}}}}"#,
        )
        .unwrap();
        assert!(s.get_description("g").unwrap().user_exists("u"));
        fs::write(
            &file,
            r#"{"op": [{"username": "a", "password": "b"}], "displayName": "x"}"#,
        )
        .unwrap();
        let d = s.get_description("g").unwrap();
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
        let (g, _d, s) = setup(true);
        fs::write(g.path().join("k.json"), "{}").unwrap();
        let bad: JsonObject =
            serde_json::from_str(r#"{"kty": "oct", "alg": "HS256", "k": "AA"}"#).unwrap();
        assert!(s.set_keys("k", Some(vec![bad])).is_err());
        let good: JsonObject = serde_json::from_str(
            r#"{"kty":"oct","alg":"HS256","k":"4S9YZLHK1traIaXQooCnPfBw_yR8j9VEPaAMWAog_YQ"}"#,
        )
        .unwrap();
        s.set_keys("k", Some(vec![good.clone()])).unwrap();
        assert_eq!(s.get_description("k").unwrap().auth_keys, Some(vec![good]));
        s.set_keys("k", None).unwrap();
        assert_eq!(s.get_description("k").unwrap().auth_keys, None);
    }
}
