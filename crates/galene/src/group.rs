//! Groups in memory (group/group.go): membership, locking, chat history, status.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Instant, SystemTime};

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
    fn push_client(&self, group: &str, kind: &str, id: &str, username: &str, permissions: &[String], data: &Map<String, Value>);
    fn push_conn(&self, g: &Arc<Group>, id: &str, up: Option<Arc<UpConn>>, tracks: Vec<Arc<UpTrack>>, replace: &str);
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
                Value::Object(o) => o.iter().map(|(k, v)| 2 * size_of::<Value>() + k.len() + value_size(v)).sum(),
                _ => 0,
            }
    }
    let text = [&e.id, &e.source, &e.kind].into_iter().chain(&e.user).map(String::len).sum::<usize>();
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
    history: Vec<ChatEntry>,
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
                history: vec![],
                timestamp: Instant::now(),
                data: Map::new(),
            }),
        }
    }

    pub fn description(&self) -> Arc<Desc> {
        self.inner.lock().unwrap().description.clone()
    }

    pub fn locked(&self) -> Option<String> {
        self.inner.lock().unwrap().locked.clone()
    }

    pub fn set_locked(&self, locked: bool, message: &str) {
        let clients = {
            let mut inner = self.inner.lock().unwrap();
            inner.locked = locked.then(|| message.to_owned());
            inner.clients.clone()
        };
        for c in clients {
            c.joined(&self.name, "change");
        }
    }

    pub fn data(&self) -> Map<String, Value> {
        self.inner.lock().unwrap().data.clone()
    }

    pub fn update_data(&self, d: Map<String, Value>) {
        let clients = {
            let mut inner = self.inner.lock().unwrap();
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
        self.inner.lock().unwrap().clients.len()
    }

    pub fn get_clients(&self, except: Option<&str>) -> Vec<Arc<dyn Client>> {
        let inner = self.inner.lock().unwrap();
        inner.clients.iter().filter(|c| Some(c.id().as_str()) != except).cloned().collect()
    }

    pub fn get_client(&self, id: &str) -> Option<Arc<dyn Client>> {
        self.inner.lock().unwrap().clients.iter().find(|c| c.id() == id).cloned()
    }

    pub fn user_exists(&self, username: &str) -> bool {
        config::user_exists(&self.description(), username)
    }

    fn may_expire(&self) -> bool {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        !inner.description.public
            && inner.clients.is_empty()
            && inner.timestamp.elapsed() > inner.description.max_history_age()
    }

    pub fn clear_chat_history(&self, id: &str, user_id: &str) {
        let mut inner = self.inner.lock().unwrap();
        if id.is_empty() && user_id.is_empty() {
            inner.history.clear();
        } else {
            inner.history.retain(|e| !(e.source == user_id && (id.is_empty() || e.id == id)));
        }
    }

    pub fn add_to_chat_history(&self, entry: ChatEntry) {
        // One too big to keep doesn't push out the others either.
        if entry_size(&entry) > MAX_CHAT_HISTORY_BYTES {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.history.push(entry);
        let mut total: usize = inner.history.iter().map(entry_size).sum();
        while inner.history.len() > MAX_CHAT_HISTORY || total > MAX_CHAT_HISTORY_BYTES {
            total -= entry_size(&inner.history.remove(0));
        }
    }

    pub fn chat_history(&self) -> Vec<ChatEntry> {
        let mut inner = self.inner.lock().unwrap();
        let age = inner.description.max_history_age();
        let now = SystemTime::now();
        let keep_from = inner
            .history
            .iter()
            .position(|e| now.duration_since(e.time).unwrap_or_default() <= age)
            .unwrap_or(inner.history.len());
        inner.history.drain(..keep_from);
        inner.history.clone()
    }

    /// The group's status (Group.Status in Go). `base` is the server's external URL; without
    /// it, location and endpoint are omitted.
    pub fn status(&self, authentified: bool, base: Option<&BaseUrl>) -> Value {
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
            put("location", &format!("{}://{}{root}/group/{}/", base.scheme, base.host, self.name));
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

/// Group names: no leading/trailing slash, no "." or ".." components, no backslash.
pub fn valid_group_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('\\')
        && !name.starts_with('.')
        && name.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// Finds or creates the group, refreshing its description from disk (Add in Go).
pub fn add(name: &str, desc: Option<Arc<Desc>>) -> Result<Arc<Group>, JoinError> {
    if !valid_group_name(name) {
        return Err(JoinError::User("illegal group name".into()));
    }
    let (g, notify) = {
        let mut groups = GROUPS.lock().unwrap();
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
        // A group's poisoned lock mustn't poison GROUPS too, and so every join.
        let mut inner = g.inner.lock().unwrap_or_else(PoisonError::into_inner);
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
        auto_lock_kick(&g.name, &mut inner);
        let notify = if notify { inner.clients.clone() } else { vec![] };
        drop(inner);
        (g, notify)
    };
    for c in notify {
        c.joined(name, "change");
    }
    Ok(g)
}

pub fn get(name: &str) -> Option<Arc<Group>> {
    GROUPS.lock().unwrap().get(name).cloned()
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
    GROUPS.lock().unwrap().keys().cloned().collect()
}

pub fn all() -> Vec<Arc<Group>> {
    GROUPS.lock().unwrap().values().cloned().collect()
}

fn delete(name: &str) -> bool {
    let mut groups = GROUPS.lock().unwrap();
    let empty = groups.get(name).is_some_and(|g| g.inner.lock().unwrap_or_else(PoisonError::into_inner).clients.is_empty());
    if empty {
        groups.remove(name);
    }
    empty
}

/// Authorises `c` and adds it to the group (AddClient in Go). A group this created for a client it
/// then refused isn't kept: else every failed join would leave one behind.
pub fn add_client(name: &str, c: Arc<dyn Client>, creds: Option<Creds>) -> Result<Arc<Group>, JoinError> {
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
    // A panic elsewhere, that poisoned a lock, mustn't stop the joins to every other group.
    let serial = (desc.max_clients_per_user > 0).then(|| PER_USER_JOINS.lock().unwrap_or_else(PoisonError::into_inner));
    fn peek(o: &Group) -> std::sync::MutexGuard<'_, Inner> {
        o.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
    let family: Vec<_> = if serial.is_some() {
        all().into_iter().filter(|o| !Arc::ptr_eq(o, &g) && peek(o).description.file_name == desc.file_name).collect()
    } else {
        vec![]
    };
    let (me, others) = {
        let mut inner = g.inner.lock().unwrap();
        if let Some(creds) = creds {
            let (username, perms) = config::get_permission(&inner.description, &g.name, &creds)?;
            c.init(username, perms.clone());
            let op = perms.iter().any(|p| p == "op");
            if !op {
                if let Some(m) = &inner.locked {
                    return Err(JoinError::User(if m.is_empty() { "this group is locked".into() } else { m.clone() }));
                }
                let now = SystemTime::now();
                if inner.description.not_before.is_some_and(|t| SystemTime::from(t) > now) {
                    return Err(JoinError::User("this group is not open yet".into()));
                }
                if inner.description.expires.is_some_and(|t| SystemTime::from(t) < now) {
                    return Err(JoinError::User("this group is closed".into()));
                }
                if inner.description.autokick
                    && !inner.clients.iter().any(|c| c.permissions().iter().any(|p| p == "op"))
                {
                    return Err(JoinError::User("there are no operators in this group".into()));
                }
                let max = inner.description.max_clients;
                if max > 0 && inner.clients.len() as i64 >= max {
                    return Err(JoinError::User("too many users".into()));
                }
                // Each client may hold connections and their ports: one user mustn't take them all.
                let (per_user, username) = (inner.description.max_clients_per_user, c.username());
                let theirs = |clients: &[Arc<dyn Client>]| clients.iter().filter(|cc| cc.username() == username).count();
                // Copied first, as get_clients does: another group's lock isn't held while counting.
                let elsewhere = || family.iter().map(|o| peek(o).clients.clone()).map(|cs| theirs(&cs)).sum::<usize>();
                if per_user > 0 && !username.is_empty() && (theirs(&inner.clients) + elsewhere()) as i64 >= per_user {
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
        me.push_client(&g.name, "add", &cc.id(), &cc.username(), &cc.permissions(), &cc.data());
        cc.push_client(&g.name, "add", &id, &u, &p, &d);
    }
    Ok(g)
}

pub fn del_client(g: &Arc<Group>, c: &dyn Client) {
    let id = c.id();
    let clients = {
        let mut inner = g.inner.lock().unwrap();
        let Some(i) = inner.clients.iter().position(|cc| cc.id() == id) else { return };
        inner.clients.remove(i);
        inner.timestamp = Instant::now();
        inner.clients.clone()
    };
    c.joined(&g.name, "leave");
    let username = c.username();
    for cc in clients {
        cc.push_client(&g.name, "delete", &id, &username, &[], &Map::new());
    }
    let mut inner = g.inner.lock().unwrap();
    auto_lock_kick(&g.name, &mut inner);
}

fn auto_lock_kick(name: &str, inner: &mut Inner) {
    let desc = &inner.description;
    if !(desc.autolock && inner.locked.is_none()) && !desc.autokick {
        return;
    }
    if inner.clients.iter().any(|c| c.permissions().iter().any(|p| p == "op")) {
        return;
    }
    if desc.autolock && inner.locked.is_none() {
        inner.locked = Some("this group is locked".into());
        for c in &inner.clients {
            c.joined(name, "change");
        }
    }
    if desc.autokick {
        let clients = inner.clients.clone();
        tokio::spawn(async move {
            for c in clients {
                c.kick("", None, "there are no operators in this group");
            }
        });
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
        .map(|g| SubGroup { client_count: g.client_count(), name: g.name.clone() })
        .collect()
}

/// Public groups for the landing page, sorted by name.
pub fn public(base: Option<&BaseUrl>) -> Vec<Value> {
    let mut gs: Vec<_> = all().into_iter().filter(|g| g.description().public).collect();
    gs.sort_by(|a, b| a.name.cmp(&b.name));
    gs.iter().map(|g| g.status(false, base)).collect()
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
        g.set_locked(true, message);
        for c in g.get_clients(None) {
            c.kick("", None, message);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            self.1.lock().unwrap().clone()
        }
        fn permissions(&self) -> Vec<String> {
            vec![]
        }
        fn data(&self) -> Map<String, Value> {
            Map::new()
        }
        fn init(&self, username: String, _: Vec<String>) {
            *self.1.lock().unwrap() = username;
        }
        fn push_client(&self, _: &str, _: &str, _: &str, _: &str, _: &[String], _: &Map<String, Value>) {}
        fn push_conn(&self, _: &Arc<Group>, _: &str, _: Option<Arc<UpConn>>, _: Vec<Arc<UpTrack>>, _: &str) {}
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
        std::fs::write(groups.path().join("rooms.json"), desc(r#""auto-subgroups": true, "#)).unwrap();
        std::fs::write(groups.path().join("other.json"), desc("")).unwrap();
        crate::config::init(groups.path(), data.path());
        let join = |group: &str, id: &str, username: &str| {
            let c: Arc<dyn Client> = Arc::new(Named(id.into(), Mutex::default()));
            let creds = Creds { username: Some(username.into()), password: "pw".into(), ..Default::default() };
            add_client(group, c.clone(), Some(creds)).map(|g| (g, c))
        };
        let refused = |r: Result<_, _>| matches!(r, Err(JoinError::User(m)) if m == "too many connections");
        // A user's clients count in a group and its subgroups together, and in no other group.
        let u1 = join("rooms/a", "c1", "u").unwrap();
        let mut joined = vec![join("rooms/b", "c2", "u").unwrap()];
        assert!(refused(join("rooms/c", "c3", "u")));
        assert!(refused(join("rooms/a", "c3", "u")));
        joined.extend([join("other", "c3", "u").unwrap(), join("other", "c4", "u").unwrap()]);
        // Other users, clients without a username and operators aren't held to it.
        for (id, username) in [("c5", "v"), ("c6", ""), ("c7", ""), ("c8", ""), ("c9", "o"), ("c10", "o"), ("c11", "o")] {
            joined.push(join("rooms/c", id, username).unwrap());
        }
        // One that leaves makes room.
        del_client(&u1.0, &*u1.1);
        joined.push(join("rooms/c", "c12", "u").unwrap());
        // A panic that poisoned another group's lock, and the joins' own, stops no other join, nor
        // the refresh or removal of that group.
        let p = add("rooms/p", None).unwrap();
        let q = p.clone();
        let _ = std::thread::spawn(move || {
            let _locks = (p.inner.lock().unwrap(), PER_USER_JOINS.lock().unwrap());
            panic!("poisoning both locks, as a bug would");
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
            g.add_to_chat_history(ChatEntry { id: "i".into(), source: "s".into(), user: None, time, kind: String::new(), value: Some(value) });
        };
        let said = || g.chat_history().into_iter().map(|e| e.value.unwrap()).collect::<Vec<_>>();
        // The last fifty, as in Go...
        (0..60).for_each(|i| say(json!(i.to_string())));
        assert_eq!(said(), (10..60).map(|i| json!(i.to_string())).collect::<Vec<_>>());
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

#[cfg(test)]
#[path = "../../../tests/galene/group/group_test.rs"]
mod galene_group_test;
