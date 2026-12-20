//! A browser speaking Galène's protocol over WebSocket (rtpconn/webclient.go).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message as WsMessage, WebSocket};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use webrtc::peer_connection::RTCSessionDescription;

use crate::config::Creds;
use crate::group::{self, ChatEntry, Client, Group, JoinError};
use crate::media::{DownConn, EventSink, Negotiation, PcEvent, UpConn, UpTrack, new_up_conn};
use crate::protocol::{Message, PROTOCOL_VERSION, now, random_id};
use rtc::rtp_transceiver::rtp_sender::RtpCodecKind;

/// TWOGETHER_DEBUG=1 logs the signalling messages of every client.
static DEBUG: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| std::env::var_os("TWOGETHER_DEBUG").is_some());

/// Streams a connection may publish at once (a camera, a screen, a few more): each takes ports
/// and open files, so without a limit one client could use up the server's. Go has none.
const MAX_UP_STREAMS: usize = 8;
/// How long a connection may be in no group: one that never joins would hold its place (an open
/// file) for as long as it liked, and a thousand of them all the server has. Go has no limit.
const JOIN_WITHIN: Duration = Duration::from_secs(20);

enum Out {
    Text(String),
    Close(u16, String),
}

enum Action {
    PushConn { g: Arc<Group>, id: String, up: Option<Arc<UpConn>>, tracks: Vec<Arc<UpTrack>>, replace: String },
    RequestConns { target: Arc<dyn Client>, g: Arc<Group>, id: String },
    ConnFailed(String),
    PushClient { group: String, kind: String, id: String, username: String, permissions: Vec<String>, data: Map<String, Value> },
    Joined { group: String, kind: String },
    ChangePermissions(String),
    Kick { id: String, username: Option<String>, message: String },
    Stats(tokio::sync::oneshot::Sender<Value>),
}

/// Why a session ended; decides the last message and the close code.
enum End {
    Normal,
    Protocol(String),
    User(String),
    Kick { id: String, username: Option<String>, message: String },
    Other(String),
}

#[derive(Default)]
struct State {
    username: String,
    permissions: Vec<String>,
    data: Map<String, Value>,
    group: Option<Arc<Group>>,
}

pub struct WebClient {
    id: String,
    addr: SocketAddr,
    /// Who connected, when known: wrong passwords count against them (never shown or logged).
    sender: Option<IpAddr>,
    state: Mutex<State>,
    actions: mpsc::UnboundedSender<Action>,
    out: mpsc::UnboundedSender<Out>,
}

impl WebClient {
    fn write(&self, m: &Message) {
        if *DEBUG && !matches!(m.typ.as_str(), "ice" | "pong" | "ping") {
            log::info!("{} <- {} {} id={} replace={} label={}", self.id, m.typ, m.kind, m.id, m.replace, m.label);
        }
        let _ = self.out.send(Out::Text(m.to_json()));
    }
    fn has(&self, perm: &str) -> bool {
        self.state.lock().unwrap().permissions.iter().any(|p| p == perm)
    }
    fn group(&self) -> Option<Arc<Group>> {
        self.state.lock().unwrap().group.clone()
    }
    fn action(&self, a: Action) {
        let _ = self.actions.send(a);
    }
}

fn user_message(kind: &str, dest: &str, value: &str) -> Message {
    Message {
        kind: kind.into(),
        dest: dest.into(),
        privileged: true,
        value: Some(json!(value)),
        ..Message::new("usermessage")
    }
}

impl Client for WebClient {
    fn id(&self) -> String {
        self.id.clone()
    }
    fn username(&self) -> String {
        self.state.lock().unwrap().username.clone()
    }
    fn permissions(&self) -> Vec<String> {
        self.state.lock().unwrap().permissions.clone()
    }
    fn data(&self) -> Map<String, Value> {
        self.state.lock().unwrap().data.clone()
    }
    fn addr(&self) -> Option<SocketAddr> {
        Some(self.addr)
    }
    fn init(&self, username: String, permissions: Vec<String>) {
        let mut s = self.state.lock().unwrap();
        s.username = username;
        s.permissions = permissions;
    }
    fn push_client(&self, group: &str, kind: &str, id: &str, username: &str, permissions: &[String], data: &Map<String, Value>) {
        self.action(Action::PushClient {
            group: group.into(),
            kind: kind.into(),
            id: id.into(),
            username: username.into(),
            permissions: permissions.to_vec(),
            data: data.clone(),
        });
    }
    fn push_conn(&self, g: &Arc<Group>, id: &str, up: Option<Arc<UpConn>>, tracks: Vec<Arc<UpTrack>>, replace: &str) {
        self.action(Action::PushConn { g: g.clone(), id: id.into(), up, tracks, replace: replace.into() });
    }
    fn request_conns(&self, target: Arc<dyn Client>, g: &Arc<Group>, id: &str) {
        self.action(Action::RequestConns { target, g: g.clone(), id: id.into() });
    }
    fn joined(&self, group: &str, kind: &str) {
        self.action(Action::Joined { group: group.into(), kind: kind.into() });
    }
    fn kick(&self, id: &str, username: Option<&str>, message: &str) {
        self.action(Action::Kick { id: id.into(), username: username.map(Into::into), message: message.into() });
    }
    fn warn(&self, oponly: bool, message: &str) {
        if !oponly || self.has("op") {
            self.write(&user_message("warning", &self.id, message));
        }
    }
    fn stats(&self) -> Option<tokio::sync::oneshot::Receiver<Value>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.action(Action::Stats(tx));
        Some(rx)
    }
    fn send(&self, m: &Message) -> bool {
        self.write(m);
        true
    }
}

struct Session {
    client: Arc<WebClient>,
    requested: HashMap<String, Vec<String>>,
    up: HashMap<String, Arc<UpConn>>,
    down: HashMap<String, DownConn>,
}

/// Runs one WebSocket connection to completion (StartClient in Go).
pub async fn serve(ws: WebSocket, addr: SocketAddr, sender: Option<IpAddr>) {
    let (mut sink, mut stream) = ws.split();
    let first: Result<Option<Result<WsMessage, axum::Error>>, _> = tokio::time::timeout(Duration::from_secs(15), stream.next()).await;
    let Ok(Some(Ok(WsMessage::Text(text)))) = first else { return };
    let hello: Message = match serde_json::from_str::<Message>(&text) {
        Ok(m) if m.typ == "handshake" => m,
        _ => {
            let frame = CloseFrame { code: 1002, reason: "you must handshake first".into() };
            let _ = sink.send(WsMessage::Close(Some(frame))).await;
            return;
        }
    };
    let version_error = !hello.version.iter().any(|v| v == PROTOCOL_VERSION);

    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let (act_tx, act_rx) = mpsc::unbounded_channel();
    let client = Arc::new(WebClient { id: hello.id, addr, sender, state: Mutex::default(), actions: act_tx, out: out_tx });
    let writer = tokio::spawn(async move {
        while let Some(out) = out_rx.recv().await {
            let msg = match out {
                Out::Text(t) => WsMessage::Text(t.into()),
                Out::Close(code, reason) => {
                    let _ = sink.send(WsMessage::Close(Some(CloseFrame { code, reason: reason.into() }))).await;
                    break;
                }
            };
            // A client that can't take a message within half a second is gone (as in Go).
            match tokio::time::timeout(Duration::from_millis(500), sink.send(msg)).await {
                Ok(Ok(())) => {}
                _ => break,
            }
        }
        let _ = sink.close().await;
    });

    let mut session = Session { client: client.clone(), requested: HashMap::new(), up: HashMap::new(), down: HashMap::new() };
    let end = session.run(&mut stream, act_rx, version_error).await;
    session.leave_group().await;

    let id = client.id.clone();
    let (last, code, reason) = match end {
        End::Normal => (None, 1000, String::new()),
        End::Protocol(e) => (Some(user_message("error", &id, &e)), 1002, e),
        End::User(e) => (Some(user_message("error", &id, &e)), 1000, e),
        End::Kick { id: kid, username, message } => {
            let message = if message.is_empty() { "you have been kicked out".to_owned() } else { message };
            let m = Message {
                id: kid,
                username,
                ..user_message("kicked", &id, &message)
            };
            (Some(m), 1000, message)
        }
        End::Other(e) => {
            // No address: it may be a person's, and logs are kept.
            log::info!("client: {e}");
            (None, 1011, String::new())
        }
    };
    if let Some(m) = last {
        client.write(&m);
    }
    let _ = client.out.send(Out::Close(code, reason));
    drop(session);
    let _ = writer.await;
}

type WsStream = futures_util::stream::SplitStream<WebSocket>;

impl Session {
    fn me(&self) -> Arc<dyn Client> {
        self.client.clone()
    }

    fn write(&self, m: &Message) {
        self.client.write(m);
    }

    fn error(&self, e: &str) {
        self.write(&user_message("error", &self.client.id, e));
    }

    async fn run(&mut self, stream: &mut WsStream, mut actions: mpsc::UnboundedReceiver<Action>, version_error: bool) -> End {
        self.write(&Message { version: vec![PROTOCOL_VERSION.into()], ..Message::new("handshake") });
        if version_error {
            self.write(&user_message(
                "warning",
                &self.client.id,
                "This client is using an unknown protocol version.\nPerhaps it needs upgrading?\nTrying to continue, things may break.",
            ));
        }
        let mut ticker = tokio::time::interval(Duration::from_secs(10));
        let mut last_read = Instant::now();
        let mut last_in_group = Instant::now();
        loop {
            let result = tokio::select! {
                msg = stream.next() => match msg {
                    Some(Ok(WsMessage::Text(text))) => {
                        last_read = Instant::now();
                        match serde_json::from_str::<Message>(&text) {
                            Ok(m) => self.handle_message(m).await,
                            Err(e) => Err(End::Other(format!("bad message: {e}"))),
                        }
                    }
                    Some(Ok(WsMessage::Close(_))) | None => Err(End::Normal),
                    Some(Ok(_)) => Ok(()),
                    Some(Err(e)) => Err(End::Other(e.to_string())),
                },
                Some(a) = actions.recv() => self.handle_action(a).await,
                _ = ticker.tick() => {
                    if self.client.group().is_some() {
                        last_in_group = Instant::now();
                    }
                    if last_read.elapsed() > Duration::from_secs(45) {
                        Err(End::Other("client is dead".into()))
                    } else if last_in_group.elapsed() > JOIN_WITHIN {
                        Err(End::Protocol("you must join a group".into()))
                    } else {
                        // Some reverse proxies time out idle connections at 60 seconds.
                        if last_read.elapsed() > Duration::from_secs(20) {
                            self.write(&Message::new("ping"));
                        }
                        Ok(())
                    }
                }
            };
            if let Err(end) = result {
                return end;
            }
        }
    }

    fn pc_config(&self) -> crate::media::PcConfig {
        let group = self.client.group();
        let mut codecs = group.as_ref().map(|g| g.description().codecs.clone()).unwrap_or_default();
        if codecs.is_empty()
            && let Some(g) = &group
        {
            codecs = (crate::app().codecs)(&g.name);
        }
        crate::server().pc_config(codecs)
    }

    fn sink(&self) -> EventSink {
        let client = self.client.clone();
        Arc::new(move |e| match e {
            PcEvent::Ice { id, candidate } => {
                client.write(&Message { id, candidate: Some(candidate), ..Message::new("ice") });
            }
            PcEvent::Failed { id } => client.action(Action::ConnFailed(id)),
        })
    }

    // ---------- streams ----------

    async fn got_offer(&mut self, id: &str, label: &str, sdp: String, replace: &str) -> Result<(), String> {
        if self.down.contains_key(id) {
            return Err("adding duplicate connection".into());
        }
        let answer = if let Some(up) = self.up.get(id) {
            let pc = up.pc.clone();
            let renegotiated = async {
                pc.set_remote_description(RTCSessionDescription::offer(sdp)?).await?;
                let answer = pc.create_answer(None).await?;
                let sdp = answer.sdp.clone();
                pc.set_local_description(answer).await?;
                Ok::<_, webrtc::error::Error>(sdp)
            };
            renegotiated.await.map_err(|e| e.to_string())?
        } else {
            let g = self.client.group().ok_or("join a group first")?;
            // Not counting the one this offer replaces.
            let replacing = !replace.is_empty() && self.up.contains_key(replace);
            if self.up.len() - usize::from(replacing) >= MAX_UP_STREAMS {
                return Err("too many streams".into());
            }
            let me = self.client.id.clone();
            let on_push = Box::new(move |up: &Arc<UpConn>| {
                let replace = up.replace(true);
                for c in g.get_clients(Some(&me)) {
                    c.push_conn(&g, &up.id, Some(up.clone()), up.tracks(), &replace);
                }
            });
            let username = self.client.username();
            let (up, answer) = new_up_conn(&self.pc_config(), id, label, &self.client.id, &username, sdp, self.sink(), on_push)
                .await
                .map_err(|e| e.to_string())?;
            self.up.insert(id.to_owned(), up);
            answer
        };
        // Only one of our own streams: replacing closes it on everyone's screens (Go doesn't check).
        if !replace.is_empty() && self.up.contains_key(replace) {
            if let Some(up) = self.up.get(id) {
                up.set_replace(replace);
            }
            self.del_up_conn(replace, false).await;
        }
        self.write(&Message { id: id.into(), sdp: answer, ..Message::new("answer") });
        Ok(())
    }

    /// Closes one of our published streams; `push` tells the subscribers.
    async fn del_up_conn(&mut self, id: &str, push: bool) -> bool {
        let Some(up) = self.up.remove(id) else { return false };
        let replace = up.replace(false);
        up.close().await;
        if push && let Some(g) = self.client.group() {
            for c in g.get_clients(Some(&self.client.id)) {
                c.push_conn(&g, id, None, vec![], &replace);
            }
        }
        true
    }

    fn fail_up_conn(&self, id: &str, message: &str) {
        if !id.is_empty() {
            self.write(&Message { id: id.into(), ..Message::new("abort") });
        }
        if !message.is_empty() {
            self.error(message);
        }
    }

    async fn close_down_conn(&mut self, id: &str, message: &str) {
        if let Some(down) = self.down.remove(id) {
            down.close().await;
        }
        self.write(&Message { id: id.into(), ..Message::new("close") });
        if !message.is_empty() {
            self.error(message);
        }
    }

    fn offer_message(down: &DownConn, sdp: String, replace: &str) -> Message {
        Message {
            id: down.id.clone(),
            label: down.remote.label.clone(),
            replace: replace.into(),
            source: down.remote.client_id.clone(),
            username: Some(down.remote.username.clone()),
            sdp,
            ..Message::new("offer")
        }
    }

    /// Someone published, changed or closed a stream (pushDownConn in Go).
    async fn push_down_conn(&mut self, id: &str, up: Option<Arc<UpConn>>, tracks: &[Arc<UpTrack>], replace: &str) {
        let mut wanted = vec![];
        let mut limit_sid = false;
        if let Some(up) = &up {
            let old = self.down.get(if replace.is_empty() { up.id.as_str() } else { replace });
            let req = old
                .and_then(|d| d.requested.clone())
                .or_else(|| self.requested.get(&up.label).cloned())
                .or_else(|| self.requested.get("").cloned())
                .unwrap_or_default();
            (wanted, limit_sid) = requested_tracks(&req, tracks);
        }
        if !replace.is_empty()
            && let Some(old) = self.down.remove(replace)
        {
            old.close().await;
        }
        let mut replace = replace.to_owned();
        if let (Some(up), false) = (up, wanted.is_empty()) {
            match self.offer_down(id, up, &wanted, limit_sid, &replace).await {
                Ok(sent) => {
                    if sent {
                        replace.clear();
                    }
                }
                Err(e) => self.close_down_conn(id, &e).await,
            }
        } else {
            self.close_down_conn(id, "").await;
        }
        if !replace.is_empty() {
            self.close_down_conn(&replace, "").await;
        }
    }

    /// Returns whether the replacement was taken care of by an offer.
    async fn offer_down(&mut self, id: &str, up: Arc<UpConn>, wanted: &[Arc<UpTrack>], limit_sid: bool, replace: &str) -> Result<bool, String> {
        if self.up.contains_key(&up.id) {
            return Err("adding duplicate connection".into());
        }
        if !self.down.contains_key(id) {
            let down = DownConn::new(&self.pc_config(), up, self.sink()).await.map_err(|e| e.to_string())?;
            self.down.insert(id.to_owned(), down);
        }
        let down = self.down.get_mut(id).expect("just inserted");
        if !down.replace_tracks(wanted, limit_sid).await.map_err(|e| e.to_string())? {
            return Ok(false);
        }
        if let Some(sdp) = down.negotiate(false).await.map_err(|e| e.to_string())? {
            let m = Self::offer_message(down, sdp, replace);
            self.write(&m);
        }
        Ok(true)
    }

    async fn got_answer(&mut self, id: &str, sdp: String) {
        let Some(down) = self.down.get_mut(id) else {
            return self.close_down_conn(id, "").await;
        };
        if let Err(e) = down.got_answer(sdp).await {
            log::info!("answer {id}: {e}");
            return self.close_down_conn(id, &e.to_string()).await;
        }
        if down.negotiation > Negotiation::Unneeded {
            let restart = down.negotiation == Negotiation::RestartIce;
            match down.negotiate(restart).await {
                Ok(Some(sdp)) => {
                    let m = Self::offer_message(down, sdp, "");
                    self.write(&m);
                }
                Ok(None) => {}
                Err(e) => self.close_down_conn(id, &e.to_string()).await,
            }
        }
    }

    async fn renegotiate_down(&mut self, id: &str) {
        let Some(down) = self.down.get_mut(id) else { return };
        match down.negotiate(true).await {
            Ok(Some(sdp)) => {
                let m = Self::offer_message(down, sdp, "");
                self.write(&m);
            }
            Ok(None) => {}
            Err(e) => self.close_down_conn(id, &e.to_string()).await,
        }
    }

    /// Asks everyone else to (re)send us their streams.
    fn request_all(&self, id: &str) {
        let Some(g) = self.client.group() else { return };
        for c in g.get_clients(Some(&self.client.id)) {
            c.request_conns(self.me(), &g, id);
        }
    }

    async fn leave_group(&mut self) {
        let Some(g) = self.client.group() else { return };
        let ids: Vec<String> = self.up.keys().cloned().collect();
        for id in ids {
            self.del_up_conn(&id, true).await;
        }
        for (_, down) in self.down.drain() {
            down.close().await;
        }
        group::del_client(&g, self.client.as_ref());
        let mut s = self.client.state.lock().unwrap();
        s.permissions.clear();
        s.data.clear();
        s.group = None;
        self.requested.clear();
    }

    // ---------- messages from the browser ----------

    async fn handle_message(&mut self, m: Message) -> Result<(), End> {
        if *DEBUG && !matches!(m.typ.as_str(), "ice" | "pong" | "ping") {
            log::info!("{} -> {} {} id={} replace={} label={} request={:?}", self.client.id, m.typ, m.kind, m.id, m.replace, m.label, m.request);
        }
        if !m.source.is_empty() && m.source != self.client.id {
            return Err(End::Protocol("spoofed client id".into()));
        }
        if m.typ != "join"
            && let Some(u) = &m.username
            && *u != self.client.username()
        {
            return Err(End::Protocol("spoofed username".into()));
        }
        let has = |p: &str| self.client.has(p);
        match m.typ.as_str() {
            "join" => return self.join(m).await,
            "request" => {
                let requested = parse_requested(m.request.as_ref()).ok_or_else(|| End::Other("bad type".into()))?;
                if self.client.group().is_none() {
                    return Err(End::Other("attempted to request with no group joined".into()));
                }
                self.requested = requested;
                self.request_all("");
            }
            "requestStream" => {
                // The stream may have been replaced while this was in flight; Go drops the
                // client here, which loses a whole session to a race.
                let Some(down) = self.down.get_mut(&m.id) else { return Ok(()) };
                // null means "back to the client-wide request", as in Go.
                down.requested = match &m.request {
                    None | Some(Value::Null) => None,
                    r => Some(string_array(r.as_ref()).ok_or_else(|| End::Other("bad type".into()))?),
                };
                let (owner, up_id) = (down.remote.client_id.clone(), down.remote.id.clone());
                if let Some(g) = self.client.group()
                    && let Some(c) = g.get_client(&owner)
                {
                    c.request_conns(self.me(), &g, &up_id);
                }
            }
            "offer" => {
                if m.id.is_empty() {
                    return Err(End::Protocol("empty id".into()));
                }
                if !has("present") {
                    if !m.replace.is_empty() {
                        self.del_up_conn(&m.replace, true).await;
                    }
                    self.write(&Message { id: m.id.clone(), ..Message::new("abort") });
                    self.error("not authorised");
                    return Ok(());
                }
                if let Err(e) = self.got_offer(&m.id, &m.label, m.sdp, &m.replace).await {
                    log::info!("offer: {e}");
                    self.fail_up_conn(&m.id, &e);
                }
            }
            "answer" => {
                if m.id.is_empty() {
                    return Err(End::Protocol("empty id".into()));
                }
                self.got_answer(&m.id, m.sdp).await;
            }
            "renegotiate" => {
                if m.id.is_empty() {
                    return Err(End::Protocol("empty id".into()));
                }
                self.renegotiate_down(&m.id).await;
            }
            "close" => {
                if m.id.is_empty() {
                    return Err(End::Protocol("empty id".into()));
                }
                self.del_up_conn(&m.id, true).await;
            }
            "abort" => {
                if m.id.is_empty() {
                    return Err(End::Protocol("empty id".into()));
                }
                self.close_down_conn(&m.id, "").await;
            }
            "ice" => {
                if m.id.is_empty() {
                    return Err(End::Protocol("empty id".into()));
                }
                let candidate = m.candidate.ok_or_else(|| End::Protocol("null candidate".into()))?;
                if let Some(up) = self.up.get(&m.id) {
                    let _ = up.add_ice_candidate(candidate).await;
                } else if let Some(down) = self.down.get_mut(&m.id) {
                    let _ = down.add_ice_candidate(candidate).await;
                }
            }
            "chat" | "usermessage" => self.chat(m),
            "groupaction" => self.group_action(m).await?,
            "useraction" => self.user_action(m)?,
            "ping" => self.write(&Message::new("pong")),
            "pong" => {}
            _ => return Err(End::Protocol("unexpected message".into())),
        }
        Ok(())
    }

    async fn join(&mut self, m: Message) -> Result<(), End> {
        if m.kind == "leave" {
            match self.client.group() {
                Some(g) if g.name == m.group => {
                    self.leave_group().await;
                    return Ok(());
                }
                _ => return Err(End::User("you are not joined".into())),
            }
        }
        if m.kind != "join" {
            return Err(End::Protocol("unknown kind".into()));
        }
        if self.client.group().is_some() {
            return Err(End::Protocol("cannot join multiple groups".into()));
        }
        self.client.state.lock().unwrap().data = m.data.clone().unwrap_or_default();
        let creds = Creds { username: m.username.clone(), password: m.password.clone(), token: m.token.clone(), system: false };
        // Password hashing may be slow; don't stall the other tasks on this thread.
        let joined = tokio::task::block_in_place(|| {
            galene_config::throttle::from_sender(self.client.sender, || group::add_client(&m.group, self.me(), Some(creds)))
        });
        let g = match joined {
            Ok(g) => g,
            Err(e) => {
                let (error, value) = match e {
                    JoinError::NeedUsername(s) => ("need-username", s),
                    JoinError::DuplicateUsername(s) => ("duplicate-username", s),
                    JoinError::NotAuthorised(why) => {
                        log::info!("join {:?}: {why}", m.group); // quoted: anyone picks the name
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        ("", "not authorised".into())
                    }
                    JoinError::NotFound => ("", "group does not exist".into()),
                    JoinError::User(s) => ("", s),
                    JoinError::Protocol(s) => return Err(End::Protocol(s)),
                    JoinError::Internal(s) => {
                        log::info!("join {:?}: {s}", m.group);
                        ("", "internal server error".into())
                    }
                };
                self.write(&Message {
                    kind: "fail".into(),
                    error: error.into(),
                    group: m.group,
                    username: Some(self.client.username()),
                    value: Some(json!(value)),
                    ..Message::new("joined")
                });
                return Ok(());
            }
        };
        let redirect = g.description().redirect.clone();
        if !redirect.is_empty() {
            group::del_client(&g, self.client.as_ref());
            self.write(&Message {
                kind: "redirect".into(),
                group: m.group,
                username: Some(self.client.username()),
                value: Some(json!(redirect)),
                ..Message::new("joined")
            });
            return Ok(());
        }
        self.client.state.lock().unwrap().group = Some(g);
        Ok(())
    }

    fn chat(&self, m: Message) {
        let Some(g) = self.client.group() else { return self.error("join a group first") };
        let required = if m.typ == "chat" && m.kind == "caption" { "caption" } else { "message" };
        if !self.client.has(required) {
            return self.error("not authorised");
        }
        let mut id = m.id.clone();
        if m.typ == "chat" && m.dest.is_empty() && id.is_empty() {
            id = random_id();
        }
        let time = now();
        if m.typ == "chat" && m.dest.is_empty() {
            g.add_to_chat_history(ChatEntry {
                id: id.clone(),
                source: m.source.clone(),
                user: m.username.clone(),
                time: std::time::SystemTime::now(),
                kind: m.kind.clone(),
                value: m.value.clone(),
            });
        }
        let out = Message {
            typ: m.typ,
            id,
            source: m.source,
            dest: m.dest.clone(),
            username: m.username,
            privileged: self.client.has("op"),
            time,
            kind: m.kind,
            noecho: m.noecho,
            value: m.value,
            ..Default::default()
        };
        if m.dest.is_empty() {
            let except = out.noecho.then_some(self.client.id.as_str());
            for c in g.get_clients(except) {
                c.send(&out);
            }
        } else {
            match g.get_client(&m.dest) {
                None => self.error("user unknown"),
                Some(c) => {
                    if !c.send(&out) {
                        self.error("this user doesn't chat");
                    }
                }
            }
        }
    }

    async fn group_action(&mut self, m: Message) -> Result<(), End> {
        let Some(g) = self.client.group() else {
            self.error("join a group first");
            return Ok(());
        };
        let has = |p: &str| self.client.has(p);
        match m.kind.as_str() {
            "clearchat" => {
                if !has("op") {
                    return {
                        self.error("not authorised");
                        Ok(())
                    };
                }
                let (mut id, mut user_id) = (String::new(), String::new());
                if let Some(v) = &m.value {
                    let Some(v) = v.as_object() else { return {
                        self.error("bad value in clearchat");
                        Ok(())
                    } };
                    id = v.get("id").and_then(Value::as_str).unwrap_or_default().into();
                    user_id = v.get("userId").and_then(Value::as_str).unwrap_or_default().into();
                    if user_id.is_empty() && !id.is_empty() {
                        return {
                            self.error("bad value in clearchat");
                            Ok(())
                        };
                    }
                }
                g.clear_chat_history(&id, &user_id);
                let out = Message { kind: "clearchat".into(), value: m.value, privileged: true, ..Message::new("usermessage") };
                for c in g.get_clients(None) {
                    c.send(&out);
                }
            }
            "lock" | "unlock" => {
                if !has("op") {
                    return {
                        self.error("not authorised");
                        Ok(())
                    };
                }
                let message = m.value.as_ref().and_then(Value::as_str).unwrap_or_default();
                g.set_locked(m.kind == "lock", message);
            }
            "record" => {
                if !has("record") {
                    return {
                        self.error("not authorised");
                        Ok(())
                    };
                }
                if g.get_clients(None).iter().any(|c| c.is_recorder()) {
                    return {
                        self.error("already recording");
                        Ok(())
                    };
                }
                #[cfg(feature = "recording")]
                match crate::disk::start(&g) {
                    Ok(disk) => {
                        for c in g.get_clients(Some(&disk.id())) {
                            c.request_conns(disk.clone(), &g, "");
                        }
                    }
                    Err(e) => self.error(&e),
                }
                #[cfg(not(feature = "recording"))]
                self.error("this server doesn't record");
            }
            "unrecord" => {
                if !has("record") {
                    return {
                        self.error("not authorised");
                        Ok(())
                    };
                }
                for c in g.get_clients(None).into_iter().filter(|c| c.is_recorder()) {
                    c.close();
                    group::del_client(&g, c.as_ref());
                }
            }
            "subgroups" => {
                if !has("op") {
                    return {
                        self.error("not authorised");
                        Ok(())
                    };
                }
                self.write(&Message {
                    kind: "subgrouplist".into(),
                    dest: self.client.id.clone(),
                    time: now(),
                    value: Some(json!(group::subgroups(&g.name))),
                    ..Message::new("usermessage")
                });
            }
            "setdata" => {
                if !has("op") {
                    return {
                        self.error("not authorised");
                        Ok(())
                    };
                }
                let Some(Value::Object(data)) = m.value else { return {
                    self.error("Bad value in setdata");
                    Ok(())
                } };
                g.update_data(data);
            }
            "maketoken" | "edittoken" | "listtokens" => {
                let kind = if m.kind == "listtokens" { "tokenlist" } else { "token" };
                let perms = self.client.permissions();
                let result = match m.kind.as_str() {
                    "maketoken" => crate::config::make_token(&g, &self.client.username(), &perms, m.value.as_ref()),
                    "edittoken" => crate::config::edit_token(&perms, m.value.as_ref()),
                    _ => crate::config::list_tokens(&g, &perms),
                };
                let (error, value) = match result {
                    Ok(v) => (String::new(), v),
                    Err((e, msg)) => (e.to_owned(), json!(msg)),
                };
                self.write(&Message { kind: kind.into(), privileged: true, error, value: Some(value), ..Message::new("usermessage") });
            }
            _ => return Err(End::User("unknown group action".into())),
        }
        Ok(())
    }

    fn user_action(&self, m: Message) -> Result<(), End> {
        let Some(g) = self.client.group() else {
            self.error("join a group first");
            return Ok(());
        };
        match m.kind.as_str() {
            "op" | "unop" | "present" | "unpresent" | "shutup" | "unshutup" => {
                if !self.client.has("op") {
                    return {
                        self.error("not authorised");
                        Ok(())
                    };
                }
                match g.get_client(&m.dest) {
                    None => self.error("no such user"),
                    Some(c) => change_permissions(c.as_ref(), &m.kind),
                }
            }
            "identify" => {
                if !self.client.has("op") {
                    return {
                        self.error("not authorised");
                        Ok(())
                    };
                }
                let Some(d) = g.get_client(&m.dest) else { return {
                    self.error("client not found");
                    Ok(())
                } };
                let mut value = Map::new();
                value.insert("id".into(), json!(d.id()));
                let u = d.username();
                if !u.is_empty() {
                    value.insert("username".into(), json!(u));
                }
                if let Some(a) = d.addr() {
                    value.insert("address".into(), json!(a.to_string()));
                }
                d.warn(false, &format!("Your IP address has been communicated to user {}.", self.client.username()));
                self.write(&Message { kind: "userinfo".into(), privileged: true, value: Some(Value::Object(value)), ..Message::new("usermessage") });
            }
            "kick" => {
                if !self.client.has("op") {
                    return {
                        self.error("not authorised");
                        Ok(())
                    };
                }
                let message = m.value.as_ref().and_then(Value::as_str).unwrap_or_default();
                match g.get_client(&m.dest) {
                    None => self.error("no such user"),
                    Some(c) => c.kick(&m.source, m.username.as_deref(), message),
                }
            }
            "setdata" => {
                if m.dest != self.client.id {
                    return {
                        self.error("not authorised");
                        Ok(())
                    };
                }
                let Some(Value::Object(data)) = m.value else { return {
                    self.error("Bad value in setdata");
                    Ok(())
                } };
                let data = {
                    let mut s = self.client.state.lock().unwrap();
                    for (k, v) in data {
                        if v.is_null() {
                            s.data.remove(&k);
                        } else {
                            s.data.insert(k, v);
                        }
                    }
                    s.data.clone()
                };
                let (id, user, perms) = (self.client.id.clone(), self.client.username(), self.client.permissions());
                for c in g.get_clients(None) {
                    c.push_client(&g.name, "change", &id, &user, &perms, &data);
                }
            }
            _ => return Err(End::User("unknown user action".into())),
        }
        Ok(())
    }

    // ---------- actions from the rest of the server ----------

    async fn handle_action(&mut self, a: Action) -> Result<(), End> {
        match a {
            Action::Stats(reply) => {
                let mut up = vec![];
                for u in self.up.values() {
                    up.push(crate::stats::up(u).await);
                }
                let mut down = vec![];
                for d in self.down.values() {
                    down.push(crate::stats::down(d).await);
                }
                let mut v = json!({ "id": self.client.id });
                if !up.is_empty() {
                    v["up"] = up.into();
                }
                if !down.is_empty() {
                    v["down"] = down.into();
                }
                let _ = reply.send(v);
            }
            Action::PushConn { g, id, up, tracks, replace } => {
                if self.client.group().is_some_and(|mine| Arc::ptr_eq(&mine, &g)) {
                    self.push_down_conn(&id, up, &tracks, &replace).await;
                }
            }
            Action::RequestConns { target, g, id } => {
                if self.client.group().is_some_and(|mine| Arc::ptr_eq(&mine, &g)) {
                    for up in self.up.values().filter(|u| id.is_empty() || u.id == id) {
                        target.push_conn(&g, &up.id, Some(up.clone()), up.tracks(), &up.replace(false));
                    }
                }
            }
            Action::ConnFailed(id) => {
                if self.down.contains_key(&id) {
                    self.renegotiate_down(&id).await;
                } else if self.up.contains_key(&id) {
                    self.write(&Message { id, ..Message::new("renegotiate") });
                }
            }
            Action::PushClient { group, kind, id, username, permissions, data } => {
                if self.client.group().is_some_and(|g| g.name == group) {
                    self.write(&Message {
                        kind,
                        id,
                        username: Some(username),
                        permissions,
                        data: Some(data),
                        ..Message::new("user")
                    });
                }
            }
            Action::Joined { group, kind } => self.joined(&group, &kind),
            Action::ChangePermissions(kind) => self.permissions_changed(&kind).await?,
            Action::Kick { id, username, message } => return Err(End::Kick { id, username, message }),
        }
        Ok(())
    }

    fn joined(&self, name: &str, kind: &str) {
        let g = if name.is_empty() { None } else { group::get(name) };
        let mut m = Message {
            kind: kind.into(),
            group: name.into(),
            username: Some(self.client.username()),
            permissions: self.client.permissions(),
            rtc_configuration: Some(crate::server().browser_ice()),
            ..Message::new("joined")
        };
        if let Some(g) = &g {
            m.status = Some(g.status(true, None));
            m.data = Some(g.data());
        }
        self.write(&m);
        if kind == "join"
            && let Some(g) = g
        {
            for e in g.chat_history() {
                self.write(&Message {
                    id: e.id,
                    source: e.source,
                    username: e.user,
                    time: jiff::Timestamp::try_from(e.time).map(crate::protocol::rfc3339).unwrap_or_default(),
                    value: e.value,
                    kind: e.kind,
                    ..Message::new("chathistory")
                });
            }
        }
    }

    async fn permissions_changed(&mut self, kind: &str) -> Result<(), End> {
        let Some(g) = self.client.group() else { return Err(End::Other("permissions changed in no group".into())) };
        {
            let mut s = self.client.state.lock().unwrap();
            let p = &mut s.permissions;
            let add = |p: &mut Vec<String>, v: &str| {
                if !p.iter().any(|x| x == v) {
                    p.push(v.into());
                }
            };
            match kind {
                "op" => {
                    add(p, "op");
                    if g.description().allow_recording {
                        add(p, "record");
                    }
                }
                "unop" => p.retain(|x| x != "op" && x != "record"),
                "present" => add(p, "present"),
                "unpresent" => p.retain(|x| x != "present"),
                "shutup" => p.retain(|x| x != "message"),
                "unshutup" => add(p, "message"),
                _ => return Err(End::User("unknown permission".into())),
            }
        }
        self.write(&Message {
            kind: "change".into(),
            group: g.name.clone(),
            username: Some(self.client.username()),
            permissions: self.client.permissions(),
            status: Some(g.status(true, None)),
            rtc_configuration: Some(crate::server().browser_ice()),
            ..Message::new("joined")
        });
        if !self.client.has("present") {
            let ids: Vec<String> = self.up.keys().cloned().collect();
            for id in ids {
                if self.del_up_conn(&id, true).await {
                    self.fail_up_conn(&id, "permission denied");
                }
            }
        }
        let (id, user, perms, data) = (self.client.id.clone(), self.client.username(), self.client.permissions(), self.client.data());
        for c in g.get_clients(None) {
            c.push_client(&g.name, "change", &id, &user, &perms, &data);
        }
        Ok(())
    }
}

/// An operator changed `c`'s permissions; only browsers have changeable permissions.
fn change_permissions(c: &dyn Client, kind: &str) {
    // The target applies the change in its own session, like Go's changePermissionsAction.
    if let Some(web) = (c as &dyn std::any::Any).downcast_ref::<WebClient>() {
        web.action(Action::ChangePermissions(kind.into()));
    }
}

fn string_array(v: Option<&Value>) -> Option<Vec<String>> {
    match v {
        None | Some(Value::Null) => Some(vec![]),
        Some(Value::Array(a)) => a.iter().map(|s| s.as_str().map(String::from)).collect(),
        _ => None,
    }
}

fn parse_requested(v: Option<&Value>) -> Option<HashMap<String, Vec<String>>> {
    match v {
        None | Some(Value::Null) => Some(HashMap::new()),
        Some(Value::Object(m)) => m.iter().map(|(k, v)| Some((k.clone(), string_array(Some(v))?))).collect(),
        _ => None,
    }
}

/// Picks the tracks a subscriber asked for: "audio", "video" (best layer) or "video-low"
/// (lowest layer).
/// The tracks a subscriber asked for, and whether "video-low" must be served by limiting
/// an SVC stream to its lowest spatial layer (no simulcast layer to pick).
fn requested_tracks(req: &[String], tracks: &[Arc<UpTrack>]) -> (Vec<Arc<UpTrack>>, bool) {
    let want = |s: &str| req.iter().any(|r| r == s);
    let mut out = vec![];
    if want("audio")
        && let Some(t) = tracks.iter().find(|t| t.kind == RtpCodecKind::Audio)
    {
        out.push(t.clone());
    }
    let mut videos = tracks.iter().filter(|t| t.kind == RtpCodecKind::Video);
    let mut limit_sid = false;
    if want("video") {
        out.extend(videos.clone().next().cloned());
    } else if want("video-low") {
        limit_sid = videos.clone().count() < 2;
        out.extend(videos.next_back().cloned());
    }
    (out, limit_sid)
}

#[cfg(test)]
#[path = "../../../tests/galene/unbounded/unbounded_test.rs"]
mod galene_unbounded_test;
