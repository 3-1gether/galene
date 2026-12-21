//! Groups in memory (group/group.go): membership, locking, chat history, status.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::{Instant, SystemTime};

use parking_lot::Mutex;
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::config::{self, Creds, Desc};
use crate::media::{UpConn, UpTrack};
use crate::protocol::Message;
use crate::web::BaseUrl;

/// Why joining failed; the client maps these to Galène's `joined`/`fail` messages.
#[derive(Debug)]
pub enum JoinError {
    NeedUsername(String),
    DuplicateUsername(String),
    NotAuthorised(String),
    NotFound,
    User(String),
    Protocol(String),
    Internal(String),
}

impl std::fmt::Display for JoinError {
    /// The message for the client, as Go's error text.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JoinError::NotFound => f.write_str("group does not exist"),
            JoinError::NeedUsername(m)
            | JoinError::DuplicateUsername(m)
            | JoinError::NotAuthorised(m)
            | JoinError::User(m)
            | JoinError::Protocol(m)
            | JoinError::Internal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for JoinError {}

/// Anything that can sit in a group: browsers, the disk recorder, WHIP publishers.
pub trait Client: std::any::Any + Send + Sync + 'static {
    fn id(&self) -> String;
    fn username(&self) -> String;
    fn permissions(&self) -> Vec<String>;
    fn data(&self) -> Map<String, Value>;
    fn addr(&self) -> Option<SocketAddr> {
        None
    }
    fn init(&self, username: String, permissions: Vec<String>);
    fn push_client(
        &self,
        group: &str,
        kind: &str,
        id: &str,
        username: &str,
        permissions: &[String],
        data: &Map<String, Value>,
    );
    fn push_conn(
        &self,
        g: &Arc<Group>,
        id: &str,
        up: Option<Arc<UpConn>>,
        tracks: Vec<Arc<UpTrack>>,
        replace: &str,
    );
    fn request_conns(&self, target: Arc<dyn Client>, g: &Arc<Group>, id: &str);
    fn joined(&self, group: &str, kind: &str);
    fn kick(&self, id: &str, username: Option<&str>, message: &str);
    fn warn(&self, _oponly: bool, _message: &str) {}
    /// Delivers a chat or user message; false if this client doesn't chat.
    fn send(&self, _m: &Message) -> bool {
        false
    }
    /// The disk recorder, so "record" can find it.
    fn is_recorder(&self) -> bool {
        false
    }
    fn close(&self) {}
    /// Connection statistics for /galene-api/v0/.stats, if this client has any.
    fn stats(&self) -> Option<tokio::sync::oneshot::Receiver<serde_json::Value>> {
        None
    }
}

#[derive(Clone, Serialize)]
pub struct ChatEntry {
    pub id: String,
    pub source: String,
    pub user: Option<String>,
    pub time: SystemTime,
    pub kind: String,
    pub value: Option<Value>,
}

const MAX_CHAT_HISTORY: usize = 50;
/// Fifty lines of chat take a few kilobytes of memory. Go keeps fifty messages however long, for
/// hours after a group empties: of a megabyte each, fifty megabytes a group.
const MAX_CHAT_HISTORY_BYTES: usize = 64 * 1024;

/// Roughly the memory a chat entry takes, as counted for [`MAX_CHAT_HISTORY_BYTES`].
fn entry_size(e: &ChatEntry) -> usize {
    // A JSON value takes its text and some 64 bytes: serde_json's Value is 32, and an array's
    // spare room, a map's node or an allocation's overhead about as much again. So an array of
    // zeros counts 64 bytes a zero, where its JSON has two.
    fn value_size(v: &Value) -> usize {
        2 * size_of::<Value>()
            + match v {
                Value::String(s) => s.len(),
                Value::Array(a) => a.iter().map(value_size).sum(),
                Value::Object(o) => o
                    .iter()
                    .map(|(k, v)| 2 * size_of::<Value>() + k.len() + value_size(v))
                    .sum(),
                _ => 0,
            }
    }
    let text = [&e.id, &e.source, &e.kind]
        .into_iter()
        .chain(&e.user)
        .map(String::len)
        .sum::<usize>();
    size_of::<ChatEntry>() + text + e.value.as_ref().map_or(0, value_size)
}

pub struct Group {
    pub name: String,
    inner: Mutex<Inner>,
}

struct Inner {
    description: Arc<Desc>,
    locked: Option<String>,
    clients: Vec<Arc<dyn Client>>,
    history: VecDeque<ChatEntry>,
    timestamp: Instant,
    data: Map<String, Value>,
}

static GROUPS: LazyLock<Mutex<HashMap<String, Arc<Group>>>> = LazyLock::new(Default::default);

impl Group {
    fn new(name: &str, description: Arc<Desc>) -> Group {
        Group {
            name: name.to_owned(),
            inner: Mutex::new(Inner {
                description,
                locked: None,
                clients: vec![],
                history: VecDeque::new(),
                timestamp: Instant::now(),
                data: Map::new(),
            }),
        }
    }

    pub fn description(&self) -> Arc<Desc> {
        self.inner.lock().description.clone()
    }

    pub fn locked(&self) -> Option<String> {
        self.inner.lock().locked.clone()
    }

    /// Locks the group with `message` for those it refuses (an empty one: the default), or unlocks
    /// it with `None`.
    pub fn set_locked(&self, locked: Option<&str>) {
        let clients = {
            let mut inner = self.inner.lock();
            inner.locked = locked.map(str::to_owned);
            inner.clients.clone()
        };
        for c in clients {
            c.joined(&self.name, "change");
        }
    }

    pub fn data(&self) -> Map<String, Value> {
        self.inner.lock().data.clone()
    }

    pub fn update_data(&self, d: Map<String, Value>) {
        let clients = {
            let mut inner = self.inner.lock();
            for (k, v) in d {
                if v.is_null() {
                    inner.data.remove(&k);
                } else {
                    inner.data.insert(k, v);
                }
            }
            inner.clients.clone()
        };
        for c in clients {
            c.joined(&self.name, "change");
        }
    }

    pub fn client_count(&self) -> usize {
        self.inner.lock().clients.len()
    }

    pub fn get_clients(&self, except: Option<&str>) -> Vec<Arc<dyn Client>> {
        let inner = self.inner.lock();
        inner
            .clients
            .iter()
            .filter(|c| Some(c.id().as_str()) != except)
            .cloned()
            .collect()
    }

    pub fn get_client(&self, id: &str) -> Option<Arc<dyn Client>> {
        self.inner
            .lock()
            .clients
            .iter()
            .find(|c| c.id() == id)
            .cloned()
    }

    pub fn user_exists(&self, username: &str) -> bool {
        config::user_exists(&self.description(), username)
    }

    fn may_expire(&self) -> bool {
        let inner = self.inner.lock();
        !inner.description.public
            && inner.clients.is_empty()
            && inner.timestamp.elapsed() > inner.description.max_history_age()
    }

    pub fn clear_chat_history(&self, id: &str, user_id: &str) {
        let mut inner = self.inner.lock();
        if id.is_empty() && user_id.is_empty() {
            inner.history.clear();
        } else {
            inner
                .history
                .retain(|e| !(e.source == user_id && (id.is_empty() || e.id == id)));
        }
    }

    pub fn add_to_chat_history(&self, entry: ChatEntry) {
        // One too big to keep doesn't push out the others either.
        if entry_size(&entry) > MAX_CHAT_HISTORY_BYTES {
            return;
        }
        let mut inner = self.inner.lock();
        inner.history.push_back(entry);
        let mut total: usize = inner.history.iter().map(entry_size).sum();
        while inner.history.len() > MAX_CHAT_HISTORY || total > MAX_CHAT_HISTORY_BYTES {
            total -= inner.history.pop_front().as_ref().map_or(0, entry_size);
        }
    }

    pub fn chat_history(&self) -> Vec<ChatEntry> {
        let mut inner = self.inner.lock();
        let age = inner.description.max_history_age();
        let now = SystemTime::now();
        let keep_from = inner
            .history
            .iter()
            .position(|e| now.duration_since(e.time).unwrap_or_default() <= age)
            .unwrap_or(inner.history.len());
        inner.history.drain(..keep_from);
        inner.history.iter().cloned().collect()
    }

    /// The group's status (Group.Status in Go), for `whom`. `base` is the server's external URL;
    /// without it, location and endpoint are omitted.
    pub fn status(&self, whom: StatusFor, base: Option<&BaseUrl>) -> Value {
        let authentified = whom == StatusFor::Member;
        let desc = self.description();
        let mut s = Map::new();
        s.insert("name".into(), json!(self.name));
        let mut put = |k: &str, v: &str| {
            if !v.is_empty() {
                s.insert(k.into(), json!(v));
            }
        };
        if !desc.redirect.is_empty() {
            put("redirect", &desc.redirect);
            put("displayName", &desc.display_name);
            put("description", &desc.description);
            return Value::Object(s);
        }
        if let Some(base) = base {
            let ws = if base.scheme == "http" { "ws" } else { "wss" };
            let root = base.path.trim_end_matches('/');
            put(
                "location",
                &format!("{}://{}{root}/group/{}/", base.scheme, base.host, self.name),
            );
            put("endpoint", &format!("{ws}://{}{root}/ws", base.host));
        }
        put("displayName", &desc.display_name);
        put("authServer", &desc.auth_server);
        put("authPortal", &desc.auth_portal);
        put("description", &desc.description);
        if authentified || desc.public {
            if self.locked().is_some() {
                s.insert("locked".into(), json!(true));
            }
            s.insert("clientCount".into(), json!(self.client_count()));
        }
        if authentified && config::writable_groups() {
            s.insert("canChangePassword".into(), json!(true));
        }
        Value::Object(s)
    }

    /// Warns every operator (WallOps in Go).
    pub fn wall_ops(&self, message: &str) {
        for c in self.get_clients(None) {
            c.warn(true, message);
        }
    }
}

/// Whom a group's status is for (`authentified` in Go).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StatusFor {
    /// Anyone who asks: what a public group shows.
    Anyone,
    /// A client in the group.
    Member,
}

/// Group names: no leading/trailing slash, no "." or ".." components, no backslash.
pub fn valid_group_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('\\')
        && !name.starts_with('.')
        && name
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

/// Finds or creates the group, refreshing its description from disk (Add in Go).
pub fn add(name: &str, desc: Option<Arc<Desc>>) -> Result<Arc<Group>, JoinError> {
    if !valid_group_name(name) {
        return Err(JoinError::User("illegal group name".into()));
    }
    let (g, notify, kick) = {
        let mut groups = GROUPS.lock();
        let g = match groups.get(name) {
            Some(g) => g.clone(),
            None => {
                let desc = match &desc {
                    Some(d) => d.clone(),
                    None => config::read_desc(name)?,
                };
                let g = Arc::new(Group::new(name, desc));
                groups.insert(name.to_owned(), g.clone());
                g
            }
        };
        let mut inner = g.inner.lock();
        let mut notify = false;
        if let Some(d) = desc {
            if !Arc::ptr_eq(&d, &inner.description) && *d != *inner.description {
                inner.description = d;
                notify = true;
            }
        } else if !config::desc_unchanged(name, &inner.description) {
            match config::read_desc(name) {
                Ok(d) => {
                    inner.description = d;
                    notify = true;
                }
                Err(e) => {
                    if inner.clients.is_empty() {
                        groups.remove(name);
                    }
                    return Err(e);
                }
            }
        }
        let kick = auto_lock_kick(&g.name, &mut inner);
        let notify = if notify {
            inner.clients.clone()
        } else {
            vec![]
        };
        drop(inner);
        (g, notify, kick)
    };
    for c in notify {
        c.joined(name, "change");
    }
    kick_all(kick);
    Ok(g)
}

pub fn get(name: &str) -> Option<Arc<Group>> {
    GROUPS.lock().get(name).cloned()
}

/// The group as `add` gives it, except that one not running yet isn't kept: for requests that
/// only look at it (its page or status, WHIP's OPTIONS). Go adds it, so that anyone could fill
/// the server's memory with a group (and a copy of its description) per name they try.
pub fn peek(name: &str) -> Result<Arc<Group>, JoinError> {
    if get(name).is_some() {
        return add(name, None);
    }
    if !valid_group_name(name) {
        return Err(JoinError::User("illegal group name".into()));
    }
    Ok(Arc::new(Group::new(name, config::read_desc(name)?)))
}

pub fn get_names() -> Vec<String> {
    GROUPS.lock().keys().cloned().collect()
}

pub fn all() -> Vec<Arc<Group>> {
    GROUPS.lock().values().cloned().collect()
}

fn delete(name: &str) -> bool {
    let mut groups = GROUPS.lock();
    let empty = groups
        .get(name)
        .is_some_and(|g| g.inner.lock().clients.is_empty());
    if empty {
        groups.remove(name);
    }
    empty
}

/// Authorises `c` and adds it to the group (AddClient in Go). A group this created for a client it
/// then refused isn't kept: else every failed join would leave one behind.
pub fn add_client(
    name: &str,
    c: Arc<dyn Client>,
    creds: Option<Creds>,
) -> Result<Arc<Group>, JoinError> {
    // Not for clients (the recorder has no credentials): as a group that isn't there, which tells nothing.
    if creds.is_some() && !(crate::app().joinable)(name) {
        return Err(JoinError::NotFound);
    }
    let existed = get(name).is_some();
    let g = add(name, None)?;
    let r = join(g, c, creds);
    if r.is_err() && !existed {
        delete(name);
    }
    r
}

/// Joins held to `max-clients-per-user` go one at a time, so that a count across groups holds.
static PER_USER_JOINS: Mutex<()> = Mutex::new(());

fn join(g: Arc<Group>, c: Arc<dyn Client>, creds: Option<Creds>) -> Result<Arc<Group>, JoinError> {
    // A user's clients count in all the groups of a description file: a group and its
    // auto-subgroups, which its users may open as they like.
    let desc = g.description();
    let serial = (desc.max_clients_per_user > 0).then(|| PER_USER_JOINS.lock());
    let family: Vec<_> = if serial.is_some() {
        all()
            .into_iter()
            .filter(|o| {
                !Arc::ptr_eq(o, &g) && o.inner.lock().description.file_name == desc.file_name
            })
            .collect()
    } else {
        vec![]
    };
    let (me, others) = {
        let mut inner = g.inner.lock();
        if let Some(creds) = creds {
            let (username, perms) = config::get_permission(&inner.description, &g.name, &creds)?;
            c.init(username, perms.clone());
            let op = perms.iter().any(|p| p == "op");
            if !op {
                if let Some(m) = &inner.locked {
                    return Err(JoinError::User(if m.is_empty() {
                        "this group is locked".into()
                    } else {
                        m.clone()
                    }));
                }
                let now = SystemTime::now();
                if inner
                    .description
                    .not_before
                    .is_some_and(|t| SystemTime::from(t) > now)
                {
                    return Err(JoinError::User("this group is not open yet".into()));
                }
                if inner
                    .description
                    .expires
                    .is_some_and(|t| SystemTime::from(t) < now)
                {
                    return Err(JoinError::User("this group is closed".into()));
                }
                if inner.description.autokick
                    && !inner
                        .clients
                        .iter()
                        .any(|c| c.permissions().iter().any(|p| p == "op"))
                {
                    return Err(JoinError::User(
                        "there are no operators in this group".into(),
                    ));
                }
                let max = inner.description.max_clients;
                if max > 0 && inner.clients.len() as i64 >= max {
                    return Err(JoinError::User("too many users".into()));
                }
                // Each client may hold connections and their ports: one user mustn't take them all.
                let (per_user, username) = (inner.description.max_clients_per_user, c.username());
                let theirs = |clients: &[Arc<dyn Client>]| {
                    clients
                        .iter()
                        .filter(|cc| cc.username() == username)
                        .count()
                };
                // Copied first, as get_clients does: another group's lock isn't held while counting.
                let elsewhere = || {
                    family
                        .iter()
                        .map(|o| o.inner.lock().clients.clone())
                        .map(|cs| theirs(&cs))
                        .sum::<usize>()
                };
                if per_user > 0
                    && !username.is_empty()
                    && (theirs(&inner.clients) + elsewhere()) as i64 >= per_user
                {
                    return Err(JoinError::User("too many connections".into()));
                }
            }
        }
        let id = c.id();
        if id.is_empty() {
            return Err(JoinError::Internal("client has empty id".into()));
        }
        if inner.clients.iter().any(|cc| cc.id() == id) {
            return Err(JoinError::Protocol("duplicate client id".into()));
        }
        let others = inner.clients.clone();
        inner.clients.push(c.clone());
        inner.timestamp = Instant::now();
        (c, others)
    };

    me.joined(&g.name, "join");
    let (id, u, p, d) = (me.id(), me.username(), me.permissions(), me.data());
    me.push_client(&g.name, "add", &id, &u, &p, &d);
    for cc in others {
        me.push_client(
            &g.name,
            "add",
            &cc.id(),
            &cc.username(),
            &cc.permissions(),
            &cc.data(),
        );
        cc.push_client(&g.name, "add", &id, &u, &p, &d);
    }
    Ok(g)
}

pub fn del_client(g: &Arc<Group>, c: &dyn Client) {
    let id = c.id();
    let clients = {
        let mut inner = g.inner.lock();
        let Some(i) = inner.clients.iter().position(|cc| cc.id() == id) else {
            return;
        };
        inner.clients.remove(i);
        inner.timestamp = Instant::now();
        inner.clients.clone()
    };
    c.joined(&g.name, "leave");
    let username = c.username();
    for cc in clients {
        cc.push_client(&g.name, "delete", &id, &username, &[], &Map::new());
    }
    let kick = auto_lock_kick(&g.name, &mut g.inner.lock());
    kick_all(kick);
}

/// Locks a group left without operators if its description says so; returns the clients to kick
/// if it says that, to be kicked once its lock is released (a kick may leave the group).
#[must_use]
fn auto_lock_kick(name: &str, inner: &mut Inner) -> Vec<Arc<dyn Client>> {
    let desc = &inner.description;
    if !(desc.autolock && inner.locked.is_none()) && !desc.autokick {
        return vec![];
    }
    if inner
        .clients
        .iter()
        .any(|c| c.permissions().iter().any(|p| p == "op"))
    {
        return vec![];
    }
    if desc.autolock && inner.locked.is_none() {
        inner.locked = Some("this group is locked".into());
        for c in &inner.clients {
            c.joined(name, "change");
        }
    }
    if desc.autokick {
        inner.clients.clone()
    } else {
        vec![]
    }
}

fn kick_all(clients: Vec<Arc<dyn Client>>) {
    for c in clients {
        c.kick("", None, "there are no operators in this group");
    }
}

#[derive(Serialize)]
pub struct SubGroup {
    pub name: String,
    #[serde(rename = "clientCount", skip_serializing_if = "is_zero")]
    pub client_count: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

pub fn subgroups(parent: &str) -> Vec<SubGroup> {
    let prefix = format!("{parent}/");
    all()
        .into_iter()
        .filter(|g| g.name.starts_with(&prefix))
        .map(|g| SubGroup {
            client_count: g.client_count(),
            name: g.name.clone(),
        })
        .collect()
}

/// Public groups for the landing page, sorted by name.
pub fn public(base: Option<&BaseUrl>) -> Vec<Value> {
    let mut gs: Vec<_> = all()
        .into_iter()
        .filter(|g| g.description().public)
        .collect();
    gs.sort_by(|a, b| a.name.cmp(&b.name));
    gs.iter()
        .map(|g| g.status(StatusFor::Anyone, base))
        .collect()
}

/// Periodic refresh (Update in Go): expire idle groups, reload descriptions, and load
/// public groups so they appear on the landing page.
pub fn update() {
    for g in all() {
        let deleted = g.may_expire() && delete(&g.name);
        if !deleted {
            let _ = add(&g.name, None);
        }
    }
    for (name, desc) in config::public_descriptions() {
        let _ = add(&name, Some(desc));
    }
}

/// Locks every group and kicks everyone out.
pub fn shutdown(message: &str) {
    for g in all() {
        g.set_locked(Some(message));
        for c in g.get_clients(None) {
            c.kick("", None, message);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_errors_read_as_go_sends_them() {
        assert_eq!(
            JoinError::User("too many users".into()).to_string(),
            "too many users"
        );
        assert_eq!(
            JoinError::NotAuthorised("not authorised: bad password".into()).to_string(),
            "not authorised: bad password"
        );
        assert_eq!(JoinError::NotFound.to_string(), "group does not exist");
    }

    #[test]
    fn group_names() {
        for ok in ["a", "a/b", "city-watch", "a.b"] {
            assert!(valid_group_name(ok), "{ok}");
        }
        for bad in ["", "/a", "a/", ".a", "a/../b", "a/./b", "a//b", "a\\b"] {
            assert!(!valid_group_name(bad), "{bad}");
        }
    }

    /// A client that keeps only the username it joined with.
    struct Named(String, Mutex<String>);

    impl Client for Named {
        fn id(&self) -> String {
            self.0.clone()
        }
        fn username(&self) -> String {
            self.1.lock().clone()
        }
        fn permissions(&self) -> Vec<String> {
            vec![]
        }
        fn data(&self) -> Map<String, Value> {
            Map::new()
        }
        fn init(&self, username: String, _: Vec<String>) {
            *self.1.lock() = username;
        }
        fn push_client(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &[String],
            _: &Map<String, Value>,
        ) {
        }
        fn push_conn(
            &self,
            _: &Arc<Group>,
            _: &str,
            _: Option<Arc<UpConn>>,
            _: Vec<Arc<UpTrack>>,
            _: &str,
        ) {
        }
        fn request_conns(&self, _: Arc<dyn Client>, _: &Arc<Group>, _: &str) {}
        fn joined(&self, _: &str, _: &str) {}
        fn kick(&self, _: &str, _: Option<&str>, _: &str) {}
    }

    #[tokio::test]
    async fn max_clients_per_user() {
        let _serial = crate::SERIAL.lock().await;
        let (groups, data) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let users = r#""users": {"u": {"password": "pw", "permissions": "present"},
            "v": {"password": "pw", "permissions": "present"}, "o": {"password": "pw", "permissions": "op"}},
            "wildcard-user": {"password": {"type": "wildcard"}, "permissions": "present"}"#;
        let desc = |more: &str| format!(r#"{{"max-clients-per-user": 2, {more}{users}}}"#);
        std::fs::write(
            groups.path().join("rooms.json"),
            desc(r#""auto-subgroups": true, "#),
        )
        .unwrap();
        std::fs::write(groups.path().join("other.json"), desc("")).unwrap();
        crate::config::init(groups.path(), data.path());
        let join = |group: &str, id: &str, username: &str| {
            let c: Arc<dyn Client> = Arc::new(Named(id.into(), Mutex::default()));
            let creds = Creds {
                username: Some(username.into()),
                password: "pw".into(),
                ..Default::default()
            };
            add_client(group, c.clone(), Some(creds)).map(|g| (g, c))
        };
        let refused =
            |r: Result<_, _>| matches!(r, Err(JoinError::User(m)) if m == "too many connections");
        // A user's clients count in a group and its subgroups together, and in no other group.
        let u1 = join("rooms/a", "c1", "u").unwrap();
        let mut joined = vec![join("rooms/b", "c2", "u").unwrap()];
        assert!(refused(join("rooms/c", "c3", "u")));
        assert!(refused(join("rooms/a", "c3", "u")));
        joined.extend([
            join("other", "c3", "u").unwrap(),
            join("other", "c4", "u").unwrap(),
        ]);
        // Other users, clients without a username and operators aren't held to it.
        for (id, username) in [
            ("c5", "v"),
            ("c6", ""),
            ("c7", ""),
            ("c8", ""),
            ("c9", "o"),
            ("c10", "o"),
            ("c11", "o"),
        ] {
            joined.push(join("rooms/c", id, username).unwrap());
        }
        // One that leaves makes room.
        del_client(&u1.0, &*u1.1);
        joined.push(join("rooms/c", "c12", "u").unwrap());
        // A panic while holding another group's lock, and the joins' own, stops no other join, nor
        // the refresh or removal of that group.
        let p = add("rooms/p", None).unwrap();
        let q = p.clone();
        let _ = std::thread::spawn(move || {
            let _locks = (p.inner.lock(), PER_USER_JOINS.lock());
            panic!("holding both locks, as a bug would");
        })
        .join();
        joined.push(join("rooms/c", "c13", "v").unwrap());
        assert!(refused(join("rooms/c", "c14", "v")));
        assert!(add("rooms/p", None).is_ok() && !q.may_expire() && delete("rooms/p"));
        for (g, c) in &joined {
            del_client(g, &**c);
        }
        assert!(joined.iter().all(|(g, _)| g.client_count() == 0));
    }

    #[test]
    fn chat_history_has_limits() {
        let g = Group::new("chat", Arc::default());
        let say = |value: Value| {
            let time = SystemTime::now();
            g.add_to_chat_history(ChatEntry {
                id: "i".into(),
                source: "s".into(),
                user: None,
                time,
                kind: String::new(),
                value: Some(value),
            });
        };
        let said = || {
            g.chat_history()
                .into_iter()
                .map(|e| e.value.unwrap())
                .collect::<Vec<_>>()
        };
        // The last fifty, as in Go...
        (0..60).for_each(|i| say(json!(i.to_string())));
        assert_eq!(
            said(),
            (10..60).map(|i| json!(i.to_string())).collect::<Vec<_>>()
        );
        // ...in no more than 64 kB: a long one pushes out those before it; one too long isn't kept.
        let y = || json!("y".repeat(40_000));
        say(json!("x".repeat(40_000)));
        say(y());
        assert_eq!(said(), [y()]);
        say(json!("z".repeat(70_000)));
        assert_eq!(said(), [y()]);
        // Kilobytes of memory, not of JSON: 30,000 zeros are 60 kB as JSON, a megabyte in memory.
        say(json!(vec![0; 30_000]));
        assert_eq!(said(), [y()]);
        say(json!(vec![0; 300]));
        assert_eq!(said(), [y(), json!(vec![0; 300])]);
    }
}

/// The ported group_test locks GROUPS as Go's does a mutex, through std's API:
/// `GROUPS.lock().unwrap()`.
#[cfg(test)]
trait Unwrap {
    fn unwrap(self) -> Self;
}

#[cfg(test)]
impl<T> Unwrap for parking_lot::MutexGuard<'_, T> {
    fn unwrap(self) -> Self {
        self
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/group/group_test.rs"]
mod galene_group_test;
