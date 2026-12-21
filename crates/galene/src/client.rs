//! A browser speaking Galène's protocol over WebSocket (rtpconn/webclient.go).

use std::any::Any;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime};
use std::{env, fmt};

use axum::extract::ws::{CloseFrame, Message as WsMessage, WebSocket};
use futures_util::stream::SplitStream;
use futures_util::{SinkExt, StreamExt};
use parking_lot::Mutex;
use rtc::rtp_transceiver::rtp_sender::RtpCodecKind;
use serde_json::{Map, Value, json};
use tokio::sync::{mpsc, oneshot};
use tokio::{task, time};
use webrtc::error;

use crate::config::{self, ClientCredentials};
#[cfg(feature = "recording")]
use crate::disk;
use crate::group::{self, ChatEntry, Client, Group, JoinError, StatusFor};
use crate::media::{
    self, Answered, DownConn, EventSink, Negotiation, PeerConnectionConfig, PeerConnectionEvent,
    SpatialLayers, UpConn, UpTrack,
};
use crate::protocol::{self, Message, PROTOCOL_VERSION};
use crate::stats;

/// `TWOGETHER_DEBUG=1` logs the signalling messages of every client.
static DEBUG: LazyLock<bool> = LazyLock::new(|| env::var_os("TWOGETHER_DEBUG").is_some());

/// Streams a connection may publish at once (a camera, a screen, a few more): each takes ports
/// and open files, so without a limit one client could use up the server's. Go has none.
const MAX_UP_STREAMS: usize = 8;
/// How long a connection may be in no group: one that never joins would hold its place (an open
/// file) for as long as it liked, and a thousand of them all the server has. Go has no limit.
const JOIN_WITHIN: Duration = Duration::from_secs(20);
/// What a client may keep about itself on the server (its join's data and setdata together), as
/// JSON: Galène's client keeps a raised hand there. Go has no limit.
const MAX_CLIENT_DATA: usize = 4096;
/// Labels a request may name, and tracks per label: Galène's client names two labels with two
/// tracks each. Go has no limit.
const MAX_REQUESTED: usize = 8;
/// A client's or a stream's id, a stream's label, and a label or track in a request: Galène's
/// client sends 32 characters or a word, and the server keeps them, an id in several places. Go
/// has no limit.
const MAX_NAME_LEN: usize = 256;
/// What may wait to be sent to a client, as [`queued_size`] counts it. One further behind is gone,
/// as one is that can't take a message within half a second: else a client reading slowly, but
/// not that slowly, would have the server keep all it's sent for as long as it stayed. A join's
/// burst is far less. Go's queue takes 100 messages, then makes their senders wait.
const MAX_QUEUED: usize = 4 << 20;

/// Why a stream couldn't be set up, as the client is told: our refusal, or WebRTC's error.
enum StreamError {
    Refused(&'static str),
    WebRtc(error::Error),
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StreamError::Refused(m) => f.write_str(m),
            StreamError::WebRtc(e) => e.fmt(f),
        }
    }
}

impl From<&'static str> for StreamError {
    fn from(m: &'static str) -> Self {
        StreamError::Refused(m)
    }
}

impl From<error::Error> for StreamError {
    fn from(e: error::Error) -> Self {
        StreamError::WebRtc(e)
    }
}

enum Out {
    Text(String),
    Close(u16, String),
}

enum Action {
    PushConn {
        g: Arc<Group>,
        id: String,
        up: Option<Arc<UpConn>>,
        tracks: Vec<Arc<UpTrack>>,
        replace: String,
    },
    RequestConns {
        target: Arc<dyn Client>,
        g: Arc<Group>,
        id: String,
    },
    ConnFailed(String),
    /// A "user" message, counted as waiting (see [`WebClient::queue`]): sent if the client is
    /// still in `group`.
    PushClient {
        group: String,
        text: String,
    },
    Joined {
        group: String,
        kind: String,
    },
    ChangePermissions(String),
    Kick {
        id: String,
        username: Option<String>,
        message: String,
    },
    Stats(oneshot::Sender<Value>),
    /// The client can't keep up: its writer gave up, or too much waits for it.
    Gone,
}

/// Why a session ended; decides the last message and the close code.
enum End {
    Normal,
    Protocol(String),
    User(String),
    Kick {
        id: String,
        username: Option<String>,
        message: String,
    },
    Other(String),
}

#[derive(Default)]
struct State {
    username: String,
    permissions: Vec<String>,
    data: Map<String, Value>,
    group: Option<Arc<Group>>,
}

/// A browser in a group, over a WebSocket speaking Galène's protocol: the [`Client`] that
/// [`serve`] makes for each connection, its session running in a task of its own.
pub struct WebClient {
    id: String,
    addr: SocketAddr,
    /// Who connected, when known: wrong passwords count against them (never shown or logged).
    sender: Option<IpAddr>,
    state: Mutex<State>,
    actions: mpsc::UnboundedSender<Action>,
    out: mpsc::UnboundedSender<Out>,
    /// What waits for the client, in `out` and in `actions` as "user" messages.
    queued: Arc<AtomicUsize>,
}

impl WebClient {
    fn text(&self, m: &Message) -> String {
        if *DEBUG && !matches!(m.typ.as_str(), "ice" | "pong" | "ping") {
            log::info!(
                "{} <- {} {} id={} replace={} label={}",
                self.id,
                m.typ,
                m.kind,
                m.id,
                m.replace,
                m.label
            );
        }
        m.to_json()
    }
    /// Counts `text` as waiting for the client, unless that's more than [`MAX_QUEUED`]: then the
    /// client is gone, its session ends, and nothing more is counted (a message missed would break
    /// the protocol).
    fn queue(&self, text: &String) -> bool {
        let n = queued_size(text);
        match self
            .queued
            .try_update(Relaxed, Relaxed, |q| (q <= MAX_QUEUED).then(|| q + n))
        {
            Ok(q) if q + n <= MAX_QUEUED => true,
            Ok(_) => {
                let _ = self.actions.send(Action::Gone);
                false
            }
            Err(_) => false,
        }
    }
    fn write(&self, m: &Message) {
        let t = self.text(m);
        if self.queue(&t) {
            let _ = self.out.send(Out::Text(t));
        }
    }
    fn has(&self, perm: &str) -> bool {
        self.state.lock().permissions.iter().any(|p| p == perm)
    }
    fn group(&self) -> Option<Arc<Group>> {
        self.state.lock().group.clone()
    }
    fn action(&self, a: Action) {
        let _ = self.actions.send(a);
    }
    fn peer_connection_config(&self) -> PeerConnectionConfig {
        let group = self.group();
        let mut codecs = group
            .as_ref()
            .map(|g| g.description().codecs.clone())
            .unwrap_or_default();
        if codecs.is_empty()
            && let Some(g) = &group
        {
            codecs = (crate::app().codecs)(&g.name);
        }
        crate::server().peer_connection_config(codecs)
    }
    fn sink(self: &Arc<Self>) -> EventSink {
        let client = self.clone();
        Arc::new(move |e| match e {
            PeerConnectionEvent::Ice { id, candidate } => {
                client.write(&Message {
                    id,
                    candidate: Some(candidate),
                    ..Message::new("ice")
                });
            }
            PeerConnectionEvent::Failed { id } => client.action(Action::ConnFailed(id)),
        })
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
        self.state.lock().username.clone()
    }
    fn permissions(&self) -> Vec<String> {
        self.state.lock().permissions.clone()
    }
    fn data(&self) -> Map<String, Value> {
        self.state.lock().data.clone()
    }
    fn addr(&self) -> Option<SocketAddr> {
        Some(self.addr)
    }
    fn init(&self, username: String, permissions: Vec<String>) {
        let mut s = self.state.lock();
        s.username = username;
        s.permissions = permissions;
    }
    fn push_client(
        &self,
        group: &str,
        kind: &str,
        id: &str,
        username: &str,
        permissions: &[String],
        data: &Map<String, Value>,
    ) {
        // As text, counted from now: a session kept busy mustn't have a copy of someone's data
        // kept for each of their changes.
        let text = self.text(&Message {
            kind: kind.into(),
            id: id.into(),
            username: Some(username.into()),
            permissions: permissions.to_vec(),
            data: Some(data.clone()),
            ..Message::new("user")
        });
        if self.queue(&text) {
            self.action(Action::PushClient {
                group: group.into(),
                text,
            });
        }
    }
    fn push_conn(
        &self,
        g: &Arc<Group>,
        id: &str,
        up: Option<Arc<UpConn>>,
        tracks: Vec<Arc<UpTrack>>,
        replace: &str,
    ) {
        self.action(Action::PushConn {
            g: g.clone(),
            id: id.into(),
            up,
            tracks,
            replace: replace.into(),
        });
    }
    fn request_conns(&self, target: Arc<dyn Client>, g: &Arc<Group>, id: &str) {
        self.action(Action::RequestConns {
            target,
            g: g.clone(),
            id: id.into(),
        });
    }
    fn joined(&self, group: &str, kind: &str) {
        self.action(Action::Joined {
            group: group.into(),
            kind: kind.into(),
        });
    }
    fn kick(&self, id: &str, username: Option<&str>, message: &str) {
        self.action(Action::Kick {
            id: id.into(),
            username: username.map(Into::into),
            message: message.into(),
        });
    }
    fn warn(&self, message: &str) {
        self.write(&user_message("warning", &self.id, message));
    }
    fn stats(&self) -> Option<oneshot::Receiver<Value>> {
        let (tx, rx) = oneshot::channel();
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

/// Runs one WebSocket connection to completion (`StartClient` in Go).
///
/// `addr` is the peer's address, which operators may ask for (the `identify` user action), and
/// `sender` whom wrong passwords count against ([`crate::web::sender`]).
pub async fn serve(ws: WebSocket, addr: SocketAddr, sender: Option<IpAddr>) {
    let (mut sink, mut stream) = ws.split();
    let first: Result<Option<Result<WsMessage, axum::Error>>, _> =
        time::timeout(Duration::from_secs(15), stream.next()).await;
    let Ok(Some(Ok(WsMessage::Text(text)))) = first else {
        return;
    };
    let hello: Message = match serde_json::from_str::<Message>(&text) {
        Ok(m) if m.typ == "handshake" && m.id.len() <= MAX_NAME_LEN => m,
        _ => {
            let frame = CloseFrame {
                code: 1002,
                reason: "you must handshake first".into(),
            };
            let _ = sink.send(WsMessage::Close(Some(frame))).await;
            return;
        }
    };

    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let (act_tx, act_rx) = mpsc::unbounded_channel();
    let queued = Arc::new(AtomicUsize::new(0));
    let client = Arc::new(WebClient {
        id: hello.id,
        addr,
        sender,
        state: Mutex::default(),
        actions: act_tx.clone(),
        out: out_tx,
        queued: queued.clone(),
    });
    let writer = tokio::spawn(async move {
        // A client that can't take a message within half a second is gone (as in Go), and one too
        // far behind; nor may it keep the writer, and what waits for it, when closing.
        let within = Duration::from_millis(500);
        while let Some(out) = out_rx.recv().await {
            let msg = match out {
                Out::Text(t) => {
                    if !dequeue(&queued, &t) {
                        break;
                    }
                    WsMessage::Text(t.into())
                }
                Out::Close(code, reason) => {
                    let _ = time::timeout(
                        within,
                        sink.send(WsMessage::Close(Some(CloseFrame {
                            code,
                            reason: reason.into(),
                        }))),
                    )
                    .await;
                    break;
                }
            };
            match time::timeout(within, sink.send(msg)).await {
                Ok(Ok(())) => {}
                _ => break,
            }
        }
        let _ = time::timeout(within, sink.close()).await;
        // Its session ends with it, as Go's does when this closes the connection.
        let _ = act_tx.send(Action::Gone);
    });

    let mut session = Session {
        client: client.clone(),
        requested: HashMap::new(),
        up: HashMap::new(),
        down: HashMap::new(),
    };
    let end = session.run(&mut stream, act_rx, &hello.version).await;
    session.leave_group().await;

    let id = client.id.clone();
    let (last, code, reason) = match end {
        End::Normal => (None, 1000, String::new()),
        End::Protocol(e) => (Some(user_message("error", &id, &e)), 1002, e),
        End::User(e) => (Some(user_message("error", &id, &e)), 1000, e),
        End::Kick {
            id: kid,
            username,
            message,
        } => {
            let message = if message.is_empty() {
                "you have been kicked out".to_owned()
            } else {
                message
            };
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

type WsStream = SplitStream<WebSocket>;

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

    async fn run(
        &mut self,
        stream: &mut WsStream,
        mut actions: mpsc::UnboundedReceiver<Action>,
        versions: &[String],
    ) -> End {
        self.write(&Message {
            version: vec![PROTOCOL_VERSION.into()],
            ..Message::new("handshake")
        });
        if !versions.iter().any(|v| v == PROTOCOL_VERSION) {
            self.write(&user_message(
                "warning",
                &self.client.id,
                "This client is using an unknown protocol version.\nPerhaps it needs upgrading?\nTrying to continue, things may break.",
            ));
        }
        let mut ticker = time::interval(Duration::from_secs(10));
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

    // ---------- streams ----------

    async fn got_offer(
        &mut self,
        id: &str,
        label: &str,
        sdp: String,
        replace: &str,
    ) -> Result<(), StreamError> {
        if id.len() > MAX_NAME_LEN || label.len() > MAX_NAME_LEN {
            return Err("stream id or label too long".into());
        }
        if self.down.contains_key(id) {
            return Err("adding duplicate connection".into());
        }
        let answer = if let Some(up) = self.up.get(id).cloned() {
            up.renegotiate(sdp).await?
        } else {
            let g = self.client.group().ok_or("join a group first")?;
            // Not counting the one this offer replaces.
            let replacing = !replace.is_empty() && self.up.contains_key(replace);
            if self.up.len() - usize::from(replacing) >= MAX_UP_STREAMS {
                return Err("too many streams".into());
            }
            let me = self.client.id.clone();
            let on_push = Box::new(move |up: &Arc<UpConn>| {
                let replace = up.take_replace();
                for c in g.clients(Some(&me)) {
                    c.push_conn(&g, &up.id, Some(up.clone()), up.tracks(), &replace);
                }
            });
            let username = self.client.username();
            let Answered { conn: up, answer } = media::new_up_conn(
                &self.client.peer_connection_config(),
                id,
                label,
                &self.client.id,
                &username,
                sdp,
                self.client.sink(),
                on_push,
            )
            .await?;
            self.up.insert(id.to_owned(), up);
            answer
        };
        // Only one of our own streams: replacing closes it on everyone's screens (Go doesn't check).
        if !replace.is_empty() && self.up.contains_key(replace) {
            if let Some(up) = self.up.get(id) {
                up.set_replace(replace);
            }
            self.close_up_conn(replace).await;
        }
        self.write(&Message {
            id: id.into(),
            sdp: answer,
            ..Message::new("answer")
        });
        Ok(())
    }

    /// Closes one of our published streams and tells the subscribers; false if there is none.
    async fn delete_up_conn(&mut self, id: &str) -> bool {
        let Some(replace) = self.close_up_conn(id).await else {
            return false;
        };
        if let Some(g) = self.client.group() {
            for c in g.clients(Some(&self.client.id)) {
                c.push_conn(&g, id, None, vec![], &replace);
            }
        }
        true
    }

    /// Closes one of our published streams without telling the subscribers: the id of the
    /// stream it replaced, or `None` if there is none.
    async fn close_up_conn(&mut self, id: &str) -> Option<String> {
        let up = self.up.remove(id)?;
        let replace = up.replace();
        up.close().await;
        Some(replace)
    }

    fn fail_up_conn(&self, id: &str, message: &str) {
        if !id.is_empty() {
            self.write(&Message {
                id: id.into(),
                ..Message::new("abort")
            });
        }
        if !message.is_empty() {
            self.error(message);
        }
    }

    async fn close_down_conn(&mut self, id: &str, message: &str) {
        if let Some(down) = self.down.remove(id) {
            down.close().await;
        }
        self.write(&Message {
            id: id.into(),
            ..Message::new("close")
        });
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
    async fn push_down_conn(
        &mut self,
        id: &str,
        up: Option<Arc<UpConn>>,
        tracks: &[Arc<UpTrack>],
        replace: &str,
    ) {
        let mut wanted = vec![];
        let mut layers = SpatialLayers::All;
        if let Some(up) = &up {
            let old = self.down.get(if replace.is_empty() {
                up.id.as_str()
            } else {
                replace
            });
            let req = old
                .and_then(|d| d.requested.clone())
                .or_else(|| self.requested.get(&up.label).cloned())
                .or_else(|| self.requested.get("").cloned())
                .unwrap_or_default();
            (wanted, layers) = requested_tracks(&req, tracks);
        }
        if !replace.is_empty()
            && let Some(old) = self.down.remove(replace)
        {
            old.close().await;
        }
        let mut replace = replace.to_owned();
        if let (Some(up), false) = (up, wanted.is_empty()) {
            match self.offer_down(id, up, &wanted, layers, &replace).await {
                Ok(sent) => {
                    if sent {
                        replace.clear();
                    }
                }
                Err(e) => self.close_down_conn(id, &e.to_string()).await,
            }
        } else {
            self.close_down_conn(id, "").await;
        }
        if !replace.is_empty() {
            self.close_down_conn(&replace, "").await;
        }
    }

    /// Returns whether the replacement was taken care of by an offer.
    async fn offer_down(
        &mut self,
        id: &str,
        up: Arc<UpConn>,
        wanted: &[Arc<UpTrack>],
        layers: SpatialLayers,
        replace: &str,
    ) -> Result<bool, StreamError> {
        if self.up.contains_key(&up.id) {
            return Err("adding duplicate connection".into());
        }
        let down = match self.down.entry(id.to_owned()) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => e.insert(
                DownConn::try_new(
                    &self.client.peer_connection_config(),
                    up,
                    self.client.sink(),
                )
                .await?,
            ),
        };
        if !down.replace_tracks(wanted, layers).await? {
            return Ok(false);
        }
        if let Some(sdp) = down.negotiate(Negotiation::Needed).await? {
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
            match down.negotiate(down.negotiation).await {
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
        let Some(down) = self.down.get_mut(id) else {
            return;
        };
        match down.negotiate(Negotiation::RestartIce).await {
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
        for c in g.clients(Some(&self.client.id)) {
            c.request_conns(self.me(), &g, id);
        }
    }

    async fn leave_group(&mut self) {
        let Some(g) = self.client.group() else { return };
        let ids: Vec<String> = self.up.keys().cloned().collect();
        for id in ids {
            self.delete_up_conn(&id).await;
        }
        for (_, down) in self.down.drain() {
            down.close().await;
        }
        group::delete_client(&g, self.client.as_ref());
        let mut s = self.client.state.lock();
        s.permissions.clear();
        s.data.clear();
        s.group = None;
        self.requested.clear();
    }

    // ---------- messages from the browser ----------

    async fn handle_message(&mut self, m: Message) -> Result<(), End> {
        if *DEBUG && !matches!(m.typ.as_str(), "ice" | "pong" | "ping") {
            log::info!(
                "{} -> {} {} id={} replace={} label={} request={:?}",
                self.client.id,
                m.typ,
                m.kind,
                m.id,
                m.replace,
                m.label,
                m.request
            );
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
                let requested = parse_requested(m.request.as_ref())
                    .ok_or_else(|| End::Other("bad type".into()))?;
                if self.client.group().is_none() {
                    return Err(End::Other(
                        "attempted to request with no group joined".into(),
                    ));
                }
                self.requested = requested;
                self.request_all("");
            }
            "requestStream" => {
                // The stream may have been replaced while this was in flight; Go drops the
                // client here, which loses a whole session to a race.
                let Some(down) = self.down.get_mut(&m.id) else {
                    return Ok(());
                };
                // null means "back to the client-wide request", as in Go.
                down.requested = match &m.request {
                    None | Some(Value::Null) => None,
                    r => Some(
                        string_array(r.as_ref()).ok_or_else(|| End::Other("bad type".into()))?,
                    ),
                };
                let (owner, up_id) = (down.remote.client_id.clone(), down.remote.id.clone());
                if let Some(g) = self.client.group()
                    && let Some(c) = g.client(&owner)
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
                        self.delete_up_conn(&m.replace).await;
                    }
                    self.write(&Message {
                        id: m.id.clone(),
                        ..Message::new("abort")
                    });
                    self.error("not authorised");
                    return Ok(());
                }
                if let Err(e) = self.got_offer(&m.id, &m.label, m.sdp, &m.replace).await {
                    log::info!("offer: {e}");
                    self.fail_up_conn(&m.id, &e.to_string());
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
                self.delete_up_conn(&m.id).await;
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
                let candidate = m
                    .candidate
                    .ok_or_else(|| End::Protocol("null candidate".into()))?;
                if let Some(up) = self.up.get(&m.id) {
                    let _ = up.add_ice_candidate(candidate).await;
                } else if let Some(down) = self.down.get_mut(&m.id) {
                    let _ = down.add_ice_candidate(candidate).await;
                }
            }
            "chat" | "usermessage" => self.chat(m),
            "groupaction" => self.group_action(m)?,
            "useraction" => self.user_action(m)?,
            "ping" => self.write(&Message::new("pong")),
            "pong" => {}
            _ => return Err(End::Protocol("unexpected message".into())),
        }
        Ok(())
    }

    async fn join(&mut self, mut m: Message) -> Result<(), End> {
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
        let data = m.data.take().unwrap_or_default();
        let joined = if too_much_data(&data) {
            Err(JoinError::User("too much data".into()))
        } else {
            self.client.state.lock().data = data;
            let creds = ClientCredentials {
                username: m.username.clone(),
                password: m.password.clone(),
                token: m.token.clone(),
                system: false,
                sender: self.client.sender,
            };
            // Password hashing may be slow; don't stall the other tasks on this thread.
            task::block_in_place(|| group::add_client(&m.group, self.me(), Some(creds)))
        };
        let g = match joined {
            Ok(g) => g,
            Err(e) => {
                let (error, value) = match e {
                    JoinError::NeedUsername(s) => ("need-username", s),
                    JoinError::DuplicateUsername(s) => ("duplicate-username", s),
                    JoinError::NotAuthorised(why) => {
                        log::info!("join {:?}: {why}", m.group); // quoted: anyone picks the name
                        time::sleep(Duration::from_millis(200)).await;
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
            group::delete_client(&g, self.client.as_ref());
            self.write(&Message {
                kind: "redirect".into(),
                group: m.group,
                username: Some(self.client.username()),
                value: Some(json!(redirect)),
                ..Message::new("joined")
            });
            return Ok(());
        }
        self.client.state.lock().group = Some(g);
        Ok(())
    }

    fn chat(&self, m: Message) {
        let Some(g) = self.client.group() else {
            return self.error("join a group first");
        };
        let required = if m.typ == "chat" && m.kind == "caption" {
            "caption"
        } else {
            "message"
        };
        if !self.client.has(required) {
            return self.error("not authorised");
        }
        let mut id = m.id.clone();
        if m.typ == "chat" && m.dest.is_empty() && id.is_empty() {
            id = protocol::random_id();
        }
        let time = protocol::now();
        if m.typ == "chat" && m.dest.is_empty() {
            g.add_to_chat_history(ChatEntry {
                id: id.clone(),
                source: m.source.clone(),
                user: m.username.clone(),
                time: SystemTime::now(),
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
            for c in g.clients(except) {
                c.send(&out);
            }
        } else {
            match g.client(&m.dest) {
                None => self.error("user unknown"),
                Some(c) => {
                    if !c.send(&out) {
                        self.error("this user doesn't chat");
                    }
                }
            }
        }
    }

    fn group_action(&mut self, m: Message) -> Result<(), End> {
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
                    let Some(v) = v.as_object() else {
                        return {
                            self.error("bad value in clearchat");
                            Ok(())
                        };
                    };
                    id = v
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .into();
                    user_id = v
                        .get("userId")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .into();
                    if user_id.is_empty() && !id.is_empty() {
                        return {
                            self.error("bad value in clearchat");
                            Ok(())
                        };
                    }
                }
                g.clear_chat_history(&id, &user_id);
                let out = Message {
                    kind: "clearchat".into(),
                    value: m.value,
                    privileged: true,
                    ..Message::new("usermessage")
                };
                for c in g.clients(None) {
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
                g.set_locked((m.kind == "lock").then_some(message));
            }
            "record" => {
                if !has("record") {
                    return {
                        self.error("not authorised");
                        Ok(())
                    };
                }
                if g.clients(None).iter().any(|c| c.is_recorder()) {
                    return {
                        self.error("already recording");
                        Ok(())
                    };
                }
                #[cfg(feature = "recording")]
                match disk::start(&g) {
                    Ok(disk) => {
                        for c in g.clients(Some(&disk.id())) {
                            c.request_conns(disk.clone(), &g, "");
                        }
                    }
                    Err(e) => self.error(&e.to_string()),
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
                for c in g.clients(None) {
                    if c.is_recorder() {
                        c.close();
                        group::delete_client(&g, c.as_ref());
                    }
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
                    time: protocol::now(),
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
                let Some(Value::Object(data)) = m.value else {
                    return {
                        self.error("Bad value in setdata");
                        Ok(())
                    };
                };
                g.update_data(data);
            }
            "maketoken" | "edittoken" | "listtokens" => {
                let kind = if m.kind == "listtokens" {
                    "tokenlist"
                } else {
                    "token"
                };
                let perms = self.client.permissions();
                let result = match m.kind.as_str() {
                    "maketoken" => {
                        config::make_token(&g, &self.client.username(), &perms, m.value.as_ref())
                    }
                    "edittoken" => config::edit_token(&perms, m.value.as_ref()),
                    _ => config::list_tokens(&g, &perms),
                };
                let (error, value) = match result {
                    Ok(v) => (String::new(), v),
                    Err(e) => (e.kind().to_owned(), json!(e.to_string())),
                };
                self.write(&Message {
                    kind: kind.into(),
                    privileged: true,
                    error,
                    value: Some(value),
                    ..Message::new("usermessage")
                });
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
                match g.client(&m.dest) {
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
                let Some(d) = g.client(&m.dest) else {
                    return {
                        self.error("client not found");
                        Ok(())
                    };
                };
                let mut value = Map::new();
                value.insert("id".into(), json!(d.id()));
                let u = d.username();
                if !u.is_empty() {
                    value.insert("username".into(), json!(u));
                }
                if let Some(a) = d.addr() {
                    value.insert("address".into(), json!(a.to_string()));
                }
                d.warn(&format!(
                    "Your IP address has been communicated to user {}.",
                    self.client.username()
                ));
                self.write(&Message {
                    kind: "userinfo".into(),
                    privileged: true,
                    value: Some(Value::Object(value)),
                    ..Message::new("usermessage")
                });
            }
            "kick" => {
                if !self.client.has("op") {
                    return {
                        self.error("not authorised");
                        Ok(())
                    };
                }
                let message = m.value.as_ref().and_then(Value::as_str).unwrap_or_default();
                match g.client(&m.dest) {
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
                let Some(Value::Object(changes)) = m.value else {
                    return {
                        self.error("Bad value in setdata");
                        Ok(())
                    };
                };
                let mut data = self.client.data();
                for (k, v) in changes {
                    if v.is_null() {
                        data.remove(&k);
                    } else {
                        data.insert(k, v);
                    }
                }
                if too_much_data(&data) {
                    return {
                        self.error("too much data");
                        Ok(())
                    };
                }
                self.client.state.lock().data.clone_from(&data);
                let (id, user, perms) = (
                    self.client.id.clone(),
                    self.client.username(),
                    self.client.permissions(),
                );
                for c in g.clients(None) {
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
                    up.push(stats::up(u).await);
                }
                let mut down = vec![];
                for d in self.down.values() {
                    down.push(stats::down(d).await);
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
            Action::PushConn {
                g,
                id,
                up,
                tracks,
                replace,
            } => {
                if self
                    .client
                    .group()
                    .is_some_and(|mine| Arc::ptr_eq(&mine, &g))
                {
                    self.push_down_conn(&id, up, &tracks, &replace).await;
                }
            }
            Action::RequestConns { target, g, id } => {
                if self
                    .client
                    .group()
                    .is_some_and(|mine| Arc::ptr_eq(&mine, &g))
                {
                    for up in self.up.values() {
                        if id.is_empty() || up.id == id {
                            target.push_conn(
                                &g,
                                &up.id,
                                Some(up.clone()),
                                up.tracks(),
                                &up.replace(),
                            );
                        }
                    }
                }
            }
            Action::ConnFailed(id) => {
                if self.down.contains_key(&id) {
                    self.renegotiate_down(&id).await;
                } else if self.up.contains_key(&id) {
                    self.write(&Message {
                        id,
                        ..Message::new("renegotiate")
                    });
                }
            }
            Action::PushClient { group, text } => {
                if self.client.group().is_some_and(|g| g.name == group) {
                    let _ = self.client.out.send(Out::Text(text));
                } else {
                    dequeue(&self.client.queued, &text);
                }
            }
            Action::Joined { group, kind } => self.joined(&group, &kind),
            Action::ChangePermissions(kind) => self.permissions_changed(&kind).await?,
            Action::Kick {
                id,
                username,
                message,
            } => {
                return Err(End::Kick {
                    id,
                    username,
                    message,
                });
            }
            Action::Gone => return Err(End::Other("client is too slow".into())),
        }
        Ok(())
    }

    fn joined(&self, name: &str, kind: &str) {
        let g = if name.is_empty() {
            None
        } else {
            group::get(name)
        };
        let mut m = Message {
            kind: kind.into(),
            group: name.into(),
            username: Some(self.client.username()),
            permissions: self.client.permissions(),
            // a credential only to a client in a group, not to one leaving it or kicked out
            rtc_configuration: (kind != "leave")
                .then(|| crate::server().browser_ice(&self.client.username(), &self.client.id)),
            ..Message::new("joined")
        };
        if let Some(g) = &g {
            m.status = Some(g.status(StatusFor::Member, None));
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
                    time: jiff::Timestamp::try_from(e.time)
                        .map(protocol::rfc3339)
                        .unwrap_or_default(),
                    value: e.value,
                    kind: e.kind,
                    ..Message::new("chathistory")
                });
            }
        }
    }

    async fn permissions_changed(&mut self, kind: &str) -> Result<(), End> {
        let Some(g) = self.client.group() else {
            return Err(End::Other("permissions changed in no group".into()));
        };
        // Read before taking the client's lock: a join takes the group's lock, then its clients'.
        let recording = g.description().allow_recording;
        {
            let mut s = self.client.state.lock();
            let p = &mut s.permissions;
            let add = |p: &mut Vec<String>, v: &str| {
                if !p.iter().any(|x| x == v) {
                    p.push(v.into());
                }
            };
            match kind {
                "op" => {
                    add(p, "op");
                    if recording {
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
            status: Some(g.status(StatusFor::Member, None)),
            rtc_configuration: Some(
                crate::server().browser_ice(&self.client.username(), &self.client.id),
            ),
            ..Message::new("joined")
        });
        if !self.client.has("present") {
            let ids: Vec<String> = self.up.keys().cloned().collect();
            for id in ids {
                if self.delete_up_conn(&id).await {
                    self.fail_up_conn(&id, "permission denied");
                }
            }
        }
        let (id, user, perms, data) = (
            self.client.id.clone(),
            self.client.username(),
            self.client.permissions(),
            self.client.data(),
        );
        for c in g.clients(None) {
            c.push_client(&g.name, "change", &id, &user, &perms, &data);
        }
        Ok(())
    }
}

/// An operator changed `c`'s permissions; only browsers have changeable permissions.
fn change_permissions(c: &dyn Client, kind: &str) {
    // The target applies the change in its own session, like Go's changePermissionsAction.
    if let Some(web) = (c as &dyn Any).downcast_ref::<WebClient>() {
        web.action(Action::ChangePermissions(kind.into()));
    }
}

/// Counts `text` as no longer waiting for its client: false if the client is gone.
fn dequeue(queued: &AtomicUsize, text: &String) -> bool {
    let n = queued_size(text);
    queued
        .try_update(Relaxed, Relaxed, |q| (q <= MAX_QUEUED).then(|| q - n))
        .is_ok()
}

/// A message's text as it waits: `serde_json` leaves the text room to grow, and its place in the
/// queue and the allocation take some 64 bytes more.
fn queued_size(text: &String) -> usize {
    text.capacity() + 64
}

fn too_much_data(data: &Map<String, Value>) -> bool {
    serde_json::to_vec(data).map_or(usize::MAX, |v| v.len()) > MAX_CLIENT_DATA
}

/// The tracks requested of a stream: at most [`MAX_REQUESTED`] short names.
fn string_array(v: Option<&Value>) -> Option<Vec<String>> {
    match v {
        None | Some(Value::Null) => Some(vec![]),
        Some(Value::Array(a)) if a.len() <= MAX_REQUESTED => a
            .iter()
            .map(|s| {
                s.as_str()
                    .filter(|s| s.len() <= MAX_NAME_LEN)
                    .map(String::from)
            })
            .collect(),
        _ => None,
    }
}

/// The tracks requested by label: at most [`MAX_REQUESTED`] short labels.
fn parse_requested(v: Option<&Value>) -> Option<HashMap<String, Vec<String>>> {
    match v {
        None | Some(Value::Null) => Some(HashMap::new()),
        Some(Value::Object(m))
            if m.len() <= MAX_REQUESTED && m.keys().all(|k| k.len() <= MAX_NAME_LEN) =>
        {
            m.iter()
                .map(|(k, v)| Some((k.clone(), string_array(Some(v))?)))
                .collect()
        }
        _ => None,
    }
}

/// Picks the tracks a subscriber asked for: "audio", "video" (best layer) or "video-low"
/// (lowest layer).
/// The tracks a subscriber asked for, and the spatial layers of an SVC stream: "video-low" with
/// no simulcast layer to pick is served by its lowest.
fn requested_tracks(req: &[String], tracks: &[Arc<UpTrack>]) -> (Vec<Arc<UpTrack>>, SpatialLayers) {
    let want = |s: &str| req.iter().any(|r| r == s);
    let mut out = vec![];
    if want("audio")
        && let Some(t) = tracks.iter().find(|t| t.kind == RtpCodecKind::Audio)
    {
        out.push(t.clone());
    }
    let mut videos = tracks.iter().filter(|t| t.kind == RtpCodecKind::Video);
    let mut layers = SpatialLayers::All;
    if want("video") {
        out.extend(videos.clone().next().cloned());
    } else if want("video-low") {
        if videos.clone().count() < 2 {
            layers = SpatialLayers::Lowest;
        }
        out.extend(videos.next_back().cloned());
    }
    (out, layers)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::ops::Range;
    use std::sync::mpsc as std_mpsc;
    use std::{fs, iter, thread};

    use tokio::runtime;
    use webrtc::peer_connection::RTCIceCandidateInit;

    use crate::media::Claim;

    /// An offer with an audio section for each mid.
    fn offer(mids: Range<usize>) -> String {
        let fingerprint = (16..48)
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        let bundle = mids
            .clone()
            .map(|m| m.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        let mut sdp = format!(
            "v=0\r\no=- 46 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE {bundle}\r\n"
        );
        for m in mids {
            sdp += &format!(
                "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\n\
                 a=fingerprint:sha-256 {fingerprint}\r\na=setup:actpass\r\na=mid:{m}\r\na=sendonly\r\na=rtcp-mux\r\na=rtpmap:111 opus/48000/2\r\n"
            );
        }
        sdp
    }

    /// Offers stream `id`, and returns what the client is told (see [`told_now`]).
    async fn send_offer(
        s: &mut Session,
        told: &mut mpsc::UnboundedReceiver<Out>,
        id: &str,
        sdp: String,
    ) -> Vec<String> {
        assert!(
            s.handle_message(Message {
                id: id.into(),
                label: "camera".into(),
                sdp,
                ..Message::new("offer")
            })
            .await
            .is_ok()
        );
        told_now(told)
    }

    /// What the client has been told: the types of the messages, an error's text, and a failed
    /// join's kind and text.
    fn told_now(told: &mut mpsc::UnboundedReceiver<Out>) -> Vec<String> {
        let mut got = vec![];
        while let Ok(Out::Text(t)) = told.try_recv() {
            let m: Message = serde_json::from_str(&t).unwrap();
            let text = || m.value.as_ref().unwrap().as_str().unwrap().to_owned();
            match m.typ.as_str() {
                "ice" => {}
                "usermessage" => got.push(text()),
                "joined" => got.extend([m.kind.clone(), text()]),
                _ => got.push(m.typ),
            }
        }
        got
    }

    #[tokio::test]
    async fn streams_and_candidates_have_limits() {
        let _serial = crate::SERIAL.lock().await;
        crate::init_test_server(true, &env::temp_dir());
        let (groups, data) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        fs::write(
            groups.path().join("limits.json"),
            r#"{"users": {"u": {"password": "pw", "permissions": "present"}}}"#,
        )
        .unwrap();
        config::init(groups.path(), data.path());
        let (out, mut told) = mpsc::unbounded_channel();
        let actions = mpsc::unbounded_channel().0;
        let addr = SocketAddr::from(([127, 0, 0, 1], 9));
        let client = Arc::new(WebClient {
            id: "limits".into(),
            addr,
            sender: None,
            state: Mutex::default(),
            actions,
            out,
            queued: Arc::default(),
        });
        let creds = ClientCredentials {
            username: Some("u".into()),
            password: "pw".into(),
            ..Default::default()
        };
        let g = group::add_client("limits", client.clone(), Some(creds)).unwrap();
        client.state.lock().group = Some(g);
        let mut s = Session {
            client,
            requested: HashMap::new(),
            up: HashMap::new(),
            down: HashMap::new(),
        };
        let too_many = ["abort", "too many media sections"];

        // Seventeen sections are refused before anything is made of them; sixteen are taken.
        assert_eq!(
            send_offer(&mut s, &mut told, "big", offer(0..17)).await,
            too_many
        );
        assert!(!s.up.contains_key("big"));
        assert!(Claim::new("big").is_some(), "the id was never taken");
        assert_eq!(
            send_offer(&mut s, &mut told, "big", offer(0..16)).await,
            ["answer"]
        );
        assert_eq!(
            s.up["big"].peer_connection.get_transceivers().await.len(),
            16
        );
        // A renegotiation can't add a seventeenth, nor trade them for new ones; the same ones are fine.
        assert_eq!(
            send_offer(&mut s, &mut told, "big", offer(0..17)).await,
            too_many
        );
        assert_eq!(
            send_offer(&mut s, &mut told, "big", offer(16..18)).await,
            too_many
        );
        assert_eq!(
            s.up["big"].peer_connection.get_transceivers().await.len(),
            16
        );
        assert_eq!(
            send_offer(&mut s, &mut told, "big", offer(0..16)).await,
            ["answer"]
        );
        // A voice call's camera, turned on: a stream grows.
        assert_eq!(
            send_offer(&mut s, &mut told, "cam", offer(0..1)).await,
            ["answer"]
        );
        assert_eq!(
            send_offer(&mut s, &mut told, "cam", offer(0..2)).await,
            ["answer"]
        );
        assert_eq!(
            s.up["cam"].peer_connection.get_transceivers().await.len(),
            2
        );
        // An offer no bigger than a browser's, first or again, and no candidate in it longer.
        let too_long = ["abort", "session description too long"];
        let padded = |sdp: String| format!("{sdp}{}", "a=x\r\n".repeat(1024));
        assert_eq!(
            send_offer(&mut s, &mut told, "pad", padded(offer(0..2))).await,
            too_long
        );
        assert!(!s.up.contains_key("pad"));
        assert_eq!(
            send_offer(&mut s, &mut told, "cam", padded(offer(0..2))).await,
            too_long
        );
        let candidate_line = format!(
            "a=candidate:{} 1 udp 1 127.0.0.1 9 typ host\r\n",
            "f".repeat(1024)
        );
        assert_eq!(
            send_offer(
                &mut s,
                &mut told,
                "cam",
                format!("{}{candidate_line}", offer(0..2))
            )
            .await,
            too_long
        );
        // Audio and video only, first or again: webrtc would answer a data channel too, and
        // nothing here reads one.
        let only_av = ["abort", "only audio and video may be published"];
        let data_channel = |sdp: String| {
            let (head, tail) = sdp.rsplit_once("m=audio 9 UDP/TLS/RTP/SAVPF 111").unwrap();
            format!(
                "{head}m=application 9 UDP/DTLS/SCTP webrtc-datachannel{tail}a=sctp-port:5000\r\n"
            )
        };
        assert_eq!(
            send_offer(&mut s, &mut told, "dc", data_channel(offer(0..2))).await,
            only_av
        );
        assert!(!s.up.contains_key("dc"));
        assert_eq!(
            send_offer(&mut s, &mut told, "cam", data_channel(offer(0..3))).await,
            only_av
        );
        assert_eq!(
            s.up["cam"].peer_connection.get_transceivers().await.len(),
            2
        );
        // Ids and labels no longer than names.
        let too_long_name = ["abort", "stream id or label too long"];
        assert_eq!(
            send_offer(
                &mut s,
                &mut told,
                &"i".repeat(MAX_NAME_LEN + 1),
                offer(0..1)
            )
            .await,
            too_long_name
        );
        let labelled = Message {
            id: "labelled".into(),
            label: "l".repeat(MAX_NAME_LEN + 1),
            sdp: offer(0..1),
            ..Message::new("offer")
        };
        assert!(s.handle_message(labelled).await.is_ok());
        assert_eq!(told_now(&mut told), too_long_name);
        assert_eq!(s.up.len(), 2);
        assert_eq!(
            send_offer(&mut s, &mut told, "cam", offer(0..2)).await,
            ["answer"]
        );

        // A subscriber's candidates: as many and as long as a browser's, until its answer.
        let mut down = DownConn::try_new(
            &s.client.peer_connection_config(),
            s.up["cam"].clone(),
            s.client.sink(),
        )
        .await
        .unwrap();
        let candidate = |c: String| RTCIceCandidateInit {
            candidate: c,
            ..Default::default()
        };
        let host = |port: usize| {
            candidate(format!(
                "candidate:1 1 udp 2130706431 192.0.2.1 {port} typ host"
            ))
        };
        assert!(
            down.add_ice_candidate(candidate(format!(
                "candidate:{} 1 udp 1 192.0.2.1 9 typ host",
                "f".repeat(1024)
            )))
            .await
            .is_err()
        );
        for port in 1..=64 {
            assert!(down.add_ice_candidate(host(port)).await.is_ok(), "{port}");
        }
        assert!(down.add_ice_candidate(host(65)).await.is_err());
        // Its answer no bigger than a browser's either.
        assert_eq!(
            down.got_answer(padded("v=0\r\n".into()))
                .await
                .unwrap_err()
                .to_string(),
            too_long[1]
        );
        down.close().await;
        s.leave_group().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn what_a_client_keeps_has_limits() {
        let _serial = crate::SERIAL.lock().await;
        crate::init_test_server(true, &env::temp_dir());
        let (groups, data) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        fs::write(
            groups.path().join("keeps.json"),
            r#"{"users": {"u": {"password": "pw", "permissions": "present"}}}"#,
        )
        .unwrap();
        config::init(groups.path(), data.path());
        let (out, mut told) = mpsc::unbounded_channel();
        let actions = mpsc::unbounded_channel().0;
        let addr = SocketAddr::from(([127, 0, 0, 1], 9));
        let client = Arc::new(WebClient {
            id: "keeps".into(),
            addr,
            sender: None,
            state: Mutex::default(),
            actions,
            out,
            queued: Arc::default(),
        });
        let mut s = Session {
            client: client.clone(),
            requested: HashMap::new(),
            up: HashMap::new(),
            down: HashMap::new(),
        };
        // Keys k<i>, each some 9 bytes of JSON.
        let keys = |r: Range<usize>, v: Value| {
            r.map(|i| (format!("k{i}"), v.clone()))
                .collect::<Map<_, _>>()
        };

        // A join's data and setdata are kept to 4 kB of JSON together; anything more is refused.
        let join = |data| Message {
            kind: "join".into(),
            group: "keeps".into(),
            username: Some("u".into()),
            password: "pw".into(),
            data: Some(data),
            ..Message::new("join")
        };
        assert!(s.handle_message(join(keys(0..600, json!(1)))).await.is_ok());
        assert_eq!(told_now(&mut told), ["fail", "too much data"]);
        assert!(client.group().is_none() && client.data().is_empty());
        assert!(s.handle_message(join(keys(0..300, json!(1)))).await.is_ok());
        assert!(client.group().is_some());
        let setdata = |changes| Message {
            kind: "setdata".into(),
            dest: "keeps".into(),
            value: Some(Value::Object(changes)),
            ..Message::new("useraction")
        };
        assert!(
            s.handle_message(setdata(keys(300..600, json!(1))))
                .await
                .is_ok()
        );
        assert_eq!(told_now(&mut told), ["too much data"]);
        assert_eq!(client.data(), keys(0..300, json!(1)));
        // Clearing some makes room.
        let clear_and_add = keys(0..300, Value::Null)
            .into_iter()
            .chain(keys(300..400, json!(1)))
            .collect();
        assert!(s.handle_message(setdata(clear_and_add)).await.is_ok());
        assert!(told_now(&mut told).is_empty());
        assert_eq!(client.data(), keys(300..400, json!(1)));

        // A request names a few short labels, with a few short tracks each, as Galène's client and
        // 2gether's page do; more is refused as a request of the wrong type is.
        let request = |r: Value| Message {
            request: Some(r),
            ..Message::new("request")
        };
        for r in [
            json!({"": ["audio", "video"], "screenshare": ["video"]}),
            json!({"screenshare": ["audio", "video"], "": ["audio"]}),
            json!({"": ["audio", "video-low"]}),
        ] {
            assert!(s.handle_message(request(r)).await.is_ok());
        }
        let long = "x".repeat(MAX_NAME_LEN + 1);
        let one = |label: &str, tracks: Value| {
            Value::Object(Map::from_iter([(label.to_owned(), tracks)]))
        };
        for r in [
            Value::Object(
                (0..=MAX_REQUESTED)
                    .map(|i| (i.to_string(), json!(["audio"])))
                    .collect(),
            ),
            one(&long, json!(["audio"])),
            one("", json!(vec!["audio"; MAX_REQUESTED + 1])),
            one("", json!([long])),
        ] {
            assert!(matches!(
                s.handle_message(request(r)).await,
                Err(End::Other(_))
            ));
        }
        assert_eq!(s.requested[""], ["audio", "video-low"]);
        // So are those of one stream (requestStream).
        assert!(string_array(Some(&json!(["audio", "video-low"]))).is_some());
        assert!(string_array(Some(&json!(vec!["audio"; MAX_REQUESTED + 1]))).is_none());
        s.leave_group().await;
    }

    /// A join held to max-clients-per-user reads each client's username under the group's lock, for
    /// as long as a password takes to check: an operator's change of one of them, meanwhile, mustn't
    /// hold that client's lock while it waits for the group's.
    #[tokio::test(flavor = "multi_thread")]
    async fn op_during_a_capped_join() {
        let _serial = crate::SERIAL.lock().await;
        crate::init_test_server(true, &env::temp_dir());
        let (groups, data) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        // y's password takes a while to check (a second or so, unoptimised).
        let slow =
            serde_json::to_string(&galene_config::Password::pbkdf2("pw", 200_000, 32, 8)).unwrap();
        let users = format!(
            r#"{{"x": {{"password": "pw", "permissions": "present"}}, "y": {{"password": {slow}, "permissions": "present"}}}}"#
        );
        fs::write(
            groups.path().join("capped.json"),
            format!(r#"{{"max-clients-per-user": 4, "users": {users}}}"#),
        )
        .unwrap();
        config::init(groups.path(), data.path());
        let web = |id: &str| {
            let (out, actions) = (mpsc::unbounded_channel().0, mpsc::unbounded_channel().0);
            let addr = SocketAddr::from(([127, 0, 0, 1], 9));
            Arc::new(WebClient {
                id: id.into(),
                addr,
                sender: None,
                state: Mutex::default(),
                actions,
                out,
                queued: Arc::default(),
            })
        };
        let creds = |u: &str| ClientCredentials {
            username: Some(u.into()),
            password: "pw".into(),
            ..Default::default()
        };
        let x = web("x");
        let g = group::add_client("capped", x.clone(), Some(creds("x"))).unwrap();
        x.state.lock().group = Some(g.clone());
        let (y, (joined_tx, joined)) = (web("y"), std_mpsc::channel());
        let yc = y.clone();
        thread::spawn(move || {
            joined_tx.send(group::add_client("capped", yc, Some(creds("y"))).is_ok())
        });
        thread::sleep(Duration::from_millis(100));
        // Meanwhile x is made an operator: its session applies it.
        let ((op_tx, opped), xc) = (std_mpsc::channel(), x.clone());
        thread::spawn(move || {
            let rt = runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let mut s = Session {
                client: xc,
                requested: HashMap::new(),
                up: HashMap::new(),
                down: HashMap::new(),
            };
            op_tx.send(
                rt.block_on(s.handle_action(Action::ChangePermissions("op".into())))
                    .is_ok(),
            )
        });
        assert_eq!(
            joined.recv_timeout(Duration::from_secs(20)),
            Ok(true),
            "the join"
        );
        assert_eq!(
            opped.recv_timeout(Duration::from_secs(5)),
            Ok(true),
            "the change"
        );
        assert!(x.has("op") && g.client_count() == 2);
        group::delete_client(&g, &*y);
        group::delete_client(&g, &*x);
    }

    #[tokio::test]
    async fn a_client_too_slow_is_gone() {
        let (out, mut told) = mpsc::unbounded_channel();
        let (actions, mut todo) = mpsc::unbounded_channel();
        let addr = SocketAddr::from(([127, 0, 0, 1], 9));
        let client = Arc::new(WebClient {
            id: "slow".into(),
            addr,
            sender: None,
            state: Mutex::default(),
            actions,
            out,
            queued: Arc::default(),
        });
        let mut s = Session {
            client: client.clone(),
            requested: HashMap::new(),
            up: HashMap::new(),
            down: HashMap::new(),
        };
        let queued = || client.queued.load(Relaxed);

        // "user" messages count from when they're pushed; one for a group left is counted out.
        client.push_client("g", "add", "id", "bob", &[], &Map::new());
        assert!(queued() > 0);
        assert!(s.handle_action(todo.try_recv().unwrap()).await.is_ok());
        assert_eq!(queued(), 0);
        // A client that takes what it's sent may be sent any amount...
        let chat = Message {
            value: Some(json!("x".repeat(64 << 10))),
            ..Message::new("chat")
        };
        for _ in 0..200 {
            client.write(&chat);
            let Ok(Out::Text(t)) = told.try_recv() else {
                panic!("not sent")
            };
            assert!(dequeue(&client.queued, &t));
        }
        // ...and one that doesn't, a few megabytes: then it's gone, and its session ends.
        for _ in 0..200 {
            client.write(&chat);
        }
        assert_eq!(
            iter::from_fn(|| told.try_recv().ok()).count(),
            MAX_QUEUED / queued_size(&chat.to_json())
        );
        let Ok(gone) = todo.try_recv() else {
            panic!("not gone")
        };
        assert!(matches!(s.handle_action(gone).await, Err(End::Other(_))));
        // Nothing more waits for it, and its writer stops at the next message.
        client.write(&Message::new("pong"));
        client.push_client("g", "add", "id", "bob", &[], &Map::new());
        assert!(told.try_recv().is_err() && todo.try_recv().is_err());
        assert!(!dequeue(&client.queued, &chat.to_json()));
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/unbounded/unbounded_test.rs"]
#[expect(
    clippy::absolute_paths,
    clippy::doc_markdown,
    reason = "Galène's test, kept as ported"
)]
mod galene_unbounded_test;
