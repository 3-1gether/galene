//! Somebody in a meeting: a browser with Galène's web client, or another program that speaks its
//! protocol.

use std::collections::HashMap;
use std::sync::Arc;
use std::thread;

use futures_util::{SinkExt, StreamExt};
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{self, Message};
use webrtc::peer_connection::{
    RTCConfiguration, RTCConfigurationBuilder, RTCIceServer, RTCIceTransportPolicy,
};

use super::connection::{Candidates, Sending, Showing};
use super::footage::Footage;
use super::server::Server;
use super::wait;

/// Somebody connected to the server.
pub struct Participant {
    /// The id its program chose.
    pub id: String,
    state: Arc<State>,
}

struct State {
    socket: mpsc::UnboundedSender<Message>,
    /// What came from the server and nobody asked for yet, in order.
    inbox: Mutex<Vec<Value>>,
    /// Why the server closed the connection.
    closed: Mutex<Option<(u16, String)>>,
    username: Mutex<String>,
    /// The configuration for WebRTC that came with the last `joined`.
    rtc: Mutex<Value>,
    sending: Mutex<HashMap<String, Arc<Sending>>>,
    shown: Mutex<HashMap<String, Stream>>,
}

/// Something somebody else sends.
#[derive(Clone)]
#[non_exhaustive]
pub struct Stream {
    /// The stream's id.
    pub id: String,
    /// Who sends it.
    pub username: String,
    /// `camera`, `screenshare` or `video`.
    pub label: String,
    /// What arrives of it.
    pub showing: Arc<Showing>,
}

impl Participant {
    /// Opens the page of a meeting: connects, and introduces itself as `id`.
    ///
    /// # Panics
    ///
    /// If the server refuses.
    pub async fn connect(server: &Server, id: &str) -> Self {
        let participant = Self::connect_from(server, id, &server.url(""))
            .await
            .unwrap();
        participant.send(&json!({"type": "handshake", "version": ["2"], "id": id}));
        participant
            .receives(&json!({"type": "handshake", "version": ["2"]}))
            .await;
        participant
    }

    /// Connects from a page of the site `origin`, without a word.
    ///
    /// # Errors
    ///
    /// If the server refuses.
    ///
    /// # Panics
    ///
    /// If `origin` isn't one.
    pub async fn connect_from(
        server: &Server,
        id: &str,
        origin: &str,
    ) -> Result<Self, tungstenite::Error> {
        let mut request = server
            .url("/ws")
            .replacen("http", "ws", 1)
            .into_client_request()?;
        request
            .headers_mut()
            .insert("Origin", origin.parse().unwrap());
        let (stream, _) = tokio_tungstenite::connect_async(request).await?;
        let (mut write, mut read) = stream.split();
        let (socket, mut outgoing) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(message) = outgoing.recv().await {
                if write.send(message).await.is_err() {
                    break;
                }
            }
            let _ = write.close().await;
        });
        let state = Arc::new(State {
            socket,
            inbox: Mutex::default(),
            closed: Mutex::default(),
            username: Mutex::default(),
            rtc: Mutex::default(),
            sending: Mutex::default(),
            shown: Mutex::default(),
        });
        let weak = Arc::downgrade(&state);
        tokio::spawn(async move {
            let mut reason = (1006, String::new());
            while let Some(Ok(message)) = read.next().await {
                let Some(state) = weak.upgrade() else { return };
                match message {
                    Message::Text(text) => {
                        let message: Value = serde_json::from_str(&text).unwrap();
                        state.signal(&message).await;
                        state.inbox.lock().push(message);
                    }
                    Message::Close(Some(frame)) => {
                        reason = (frame.code.into(), frame.reason.to_string());
                    }
                    Message::Close(None)
                    | Message::Binary(_)
                    | Message::Ping(_)
                    | Message::Pong(_)
                    | Message::Frame(_) => {}
                }
            }
            if let Some(state) = weak.upgrade() {
                *state.closed.lock() = Some(reason);
            }
        });
        Ok(Participant {
            id: id.to_owned(),
            state,
        })
    }

    fn username(&self) -> String {
        self.state.username.lock().clone()
    }

    /// Asks to join `group`.
    pub fn ask_to_join(&self, group: &str, username: &str, password: &str) {
        self.send(&json!({
            "type": "join", "kind": "join",
            "group": group, "username": username, "password": password,
        }));
    }

    /// Connects and joins `group`; the username serves as id.
    pub async fn join(server: &Server, group: &str, username: &str, password: &str) -> Self {
        let participant = Self::connect(server, username).await;
        participant.ask_to_join(group, username, password);
        participant
            .receives(&json!({"type": "joined", "kind": "join", "group": group}))
            .await;
        participant
    }

    /// [`join`](Self::join), and shows everything that everybody sends.
    pub async fn watch(server: &Server, group: &str, username: &str, password: &str) -> Self {
        let participant = Self::join(server, group, username, password).await;
        participant.request(&json!({"": ["audio", "video"]}));
        participant
    }

    /// Sends `message`.
    pub fn send(&self, message: &Value) {
        self.send_text(&message.to_string());
    }

    /// Sends `text`, whatever it is.
    pub fn send_text(&self, text: &str) {
        // The connection may be closed already, which the server's messages tell.
        let _ = self.state.socket.send(Message::text(text));
    }

    /// Says which streams to send: by label, `audio`, `video` or `video-low`.
    pub fn request(&self, streams: &Value) {
        self.send(&json!({"type": "request", "request": streams}));
    }

    /// Asks the server to do `kind` to the user with the id `dest`.
    pub fn user_action(&self, kind: &str, dest: &str, value: &Value) {
        self.send(&json!({
            "type": "useraction", "kind": kind, "source": self.id, "username": self.username(),
            "dest": dest, "value": value,
        }));
    }

    /// Asks the server to do `kind` to the group.
    pub fn group_action(&self, kind: &str, value: &Value) {
        self.send(&json!({
            "type": "groupaction", "kind": kind, "source": self.id, "username": self.username(),
            "value": value,
        }));
    }

    /// Says `text` to everybody.
    pub fn chat(&self, text: &str) {
        self.send(&json!({
            "type": "chat", "source": self.id, "username": self.username(), "value": text,
        }));
    }

    /// Waits for a message with all of the fields of `pattern`, and takes it out of the inbox
    /// with those before it that match.
    ///
    /// # Panics
    ///
    /// If none comes.
    pub async fn receives(&self, pattern: &Value) -> Value {
        let what = format!("{}: a message like {pattern}", self.id);
        wait::until(&what, || {
            let mut inbox = self.state.inbox.lock();
            let found = inbox.iter().position(|m| matches(m, pattern));
            if found.is_none()
                && let Some((code, reason)) = &*self.state.closed.lock()
            {
                panic!("{what}: closed with {code} {reason}, after {inbox:#?}");
            }
            found.map(|i| inbox.remove(i))
        })
        .await
    }

    /// Whether a message with all of the fields of `pattern` has come before the server answers
    /// one sent now; it stays in the inbox.
    pub async fn has_received(&self, pattern: &Value) -> bool {
        !self.received(pattern).await.is_empty()
    }

    /// The messages with all of the fields of `pattern` that have come before the server answers
    /// one sent now; they stay in the inbox.
    pub async fn received(&self, pattern: &Value) -> Vec<Value> {
        self.catch_up().await;
        let inbox = self.state.inbox.lock();
        inbox
            .iter()
            .filter(|m| matches(m, pattern))
            .cloned()
            .collect()
    }

    /// Waits until the server has dealt with everything sent so far.
    pub async fn catch_up(&self) {
        self.send(&json!({"type": "ping"}));
        self.receives(&json!({"type": "pong"})).await;
    }

    /// Waits until the server closes the connection: the code and the reason.
    pub async fn is_disconnected(&self) -> (u16, String) {
        wait::until(&format!("{} to be disconnected", self.id), || {
            self.state.closed.lock().clone()
        })
        .await
    }

    /// Shows `footage` to the others, and returns the stream's id at once.
    pub async fn send_stream(&self, id: &str, label: &str, footage: Footage) -> Arc<Sending> {
        self.send_offer(json!({"type": "offer", "id": id, "label": label}), footage)
            .await
    }

    /// Replaces the stream `old` by the stream `id`, as the web client does when the settings
    /// of the camera change.
    pub async fn replace_stream(&self, old: &str, id: &str, footage: Footage) -> Arc<Sending> {
        let offer = json!({"type": "offer", "id": id, "label": "camera", "replace": old});
        self.send_offer(offer, footage).await
    }

    async fn send_offer(&self, mut offer: Value, footage: Footage) -> Arc<Sending> {
        let id = offer["id"].as_str().unwrap().to_owned();
        let (sending, candidates) = Sending::new(self.state.configuration(), footage).await;
        let sending = Arc::new(sending);
        self.state
            .sending
            .lock()
            .insert(id.clone(), Arc::clone(&sending));
        offer["source"] = json!(self.id);
        offer["sdp"] = json!(sending.offer().await);
        self.send(&offer);
        self.state.trickle(id, candidates);
        sending
    }

    /// Stops the stream `id`.
    ///
    /// # Panics
    ///
    /// If there is none.
    pub async fn stop_stream(&self, id: &str) {
        self.send(&json!({"type": "close", "id": id}));
        let sending = self.state.sending.lock().remove(id).unwrap();
        sending.stop().await;
    }

    /// Waits until something arrives from `username` with the label `label`.
    pub async fn stream(&self, username: &str, label: &str) -> Stream {
        let what = format!("{} to get {username}'s {label}", self.id);
        wait::until(&what, || {
            let shown = self.state.shown.lock();
            let mut streams = shown.values();
            streams
                .find(|s| s.username == username && s.label == label)
                .cloned()
        })
        .await
    }

    /// Waits until nothing more is shown of `username`'s `label`.
    pub async fn stream_ends(&self, username: &str, label: &str) {
        let what = format!("{username}'s {label} to end for {}", self.id);
        wait::until(&what, || {
            let shown = self.state.shown.lock();
            let still = shown
                .values()
                .any(|s| s.username == username && s.label == label);
            (!still).then_some(())
        })
        .await;
    }
}

/// Closes the page.
impl Drop for Participant {
    fn drop(&mut self) {
        let _ = self.state.socket.send(Message::Close(None));
        if thread::panicking() {
            eprintln!("--- {} also received", self.id);
            for message in &*self.state.inbox.lock() {
                // Without addresses of the computer: a test's output may end up anywhere.
                if message["type"] == "ice" {
                    continue;
                }
                let mut message = message.clone();
                message.as_object_mut().map(|m| m.remove("sdp"));
                eprintln!("{message}");
            }
        }
    }
}

impl State {
    fn send(&self, message: &Value) {
        let _ = self.socket.send(Message::text(message.to_string()));
    }

    /// How the browser is told to connect.
    fn configuration(&self) -> RTCConfiguration {
        rtc_configuration(&self.rtc.lock())
    }

    /// Does what a browser does by itself.
    async fn signal(self: &Arc<Self>, message: &Value) {
        let text = |field: &str| message[field].as_str().unwrap_or_default().to_owned();
        let id = text("id");
        match &*text("type") {
            "ping" => self.send(&json!({"type": "pong"})),
            "joined" => {
                *self.username.lock() = text("username");
                *self.rtc.lock() = message["rtcConfiguration"].clone();
            }
            "offer" => self.offered(message).await,
            "answer" => {
                let sending = self.sending.lock().get(&id).cloned();
                if let Some(sending) = sending {
                    sending.answered(text("sdp")).await;
                }
            }
            "ice" => {
                let candidate = serde_json::from_value(message["candidate"].clone()).unwrap();
                let sending = self.sending.lock().get(&id).cloned();
                let shown = self.shown.lock().get(&id).cloned();
                if let Some(sending) = sending {
                    sending.remote_candidate(candidate).await;
                } else if let Some(shown) = shown {
                    shown.showing.remote_candidate(candidate).await;
                }
            }
            "renegotiate" => {
                let sending = self.sending.lock().get(&id).cloned();
                if let Some(sending) = sending {
                    let sdp = sending.restart().await;
                    self.send(&json!({"type": "offer", "id": id, "label": "camera", "sdp": sdp}));
                }
            }
            "close" => {
                let shown = self.shown.lock().remove(&id);
                if let Some(shown) = shown {
                    shown.showing.close().await;
                }
            }
            "abort" => {
                let sending = self.sending.lock().remove(&id);
                if let Some(sending) = sending {
                    self.send(&json!({"type": "close", "id": id}));
                    sending.stop().await;
                }
            }
            _ => {}
        }
    }

    async fn offered(self: &Arc<Self>, offer: &Value) {
        let text = |field: &str| offer[field].as_str().unwrap_or_default().to_owned();
        let id = text("id");
        let replaced = self.shown.lock().remove(&text("replace"));
        if let Some(replaced) = replaced {
            replaced.showing.close().await;
        }
        let known = self.shown.lock().get(&id).cloned();
        let answer = if let Some(known) = known {
            known.showing.answer(text("sdp")).await
        } else {
            let (showing, candidates) = Showing::new(self.configuration()).await;
            let sdp = showing.answer(text("sdp")).await;
            self.shown.lock().insert(
                id.clone(),
                Stream {
                    id: id.clone(),
                    username: text("username"),
                    label: text("label"),
                    showing: Arc::new(showing),
                },
            );
            self.trickle(id.clone(), candidates);
            sdp
        };
        self.send(&json!({"type": "answer", "id": id, "sdp": answer}));
    }

    /// Passes on candidates as they are found.
    fn trickle(&self, id: String, mut candidates: Candidates) {
        let socket = self.socket.clone();
        tokio::spawn(async move {
            while let Some(candidate) = candidates.recv().await {
                let message = json!({"type": "ice", "id": id, "candidate": candidate});
                if socket.send(Message::text(message.to_string())).is_err() {
                    break;
                }
            }
        });
    }
}

/// What a browser makes of an `RTCConfiguration` in JSON.
#[must_use]
pub fn rtc_configuration(json: &Value) -> RTCConfiguration {
    let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
    let servers = json["iceServers"].as_array().into_iter().flatten();
    let servers = servers.map(|server| RTCIceServer {
        urls: server["urls"]
            .as_array()
            .into_iter()
            .flatten()
            .map(text)
            .collect(),
        username: text(&server["username"]),
        credential: text(&server["credential"]),
    });
    let policy = match json["iceTransportPolicy"].as_str() {
        Some("relay") => RTCIceTransportPolicy::Relay,
        _ => RTCIceTransportPolicy::All,
    };
    RTCConfigurationBuilder::new()
        .with_ice_servers(servers.collect())
        .with_ice_transport_policy(policy)
        .build()
}

/// Whether `message` has everything that `pattern` has.
fn matches(message: &Value, pattern: &Value) -> bool {
    match pattern.as_object() {
        Some(fields) => fields.iter().all(|(k, v)| matches(&message[k], v)),
        None => message == pattern,
    }
}
