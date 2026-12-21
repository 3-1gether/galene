//! The server's settings, from its command line, and the ICE servers it hands out.

use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::OnceLock;

use galene_ice::{Holder, IceConfig, IceServer};
use parking_lot::Mutex;
use serde_json::Value;
use webrtc::peer_connection::RTCIceServer;

use crate::media::PeerConnectionConfig;

/// The running server's settings, from Galène's command-line flags.
///
/// [`main`](crate::main) makes the one the process runs, and [`server`] returns it. It is shared
/// by every task and thread; the fields don't change once it is made.
pub struct Server {
    /// The data directory (`-data`): `config.json`, `ice-servers.json`, the TLS certificate and
    /// key (`cert.pem`, `key.pem`), and the tokens in `var/tokens.jsonl`.
    pub data_dir: PathBuf,
    /// The groups directory (`-groups`): the group `name` is described by `name.json` in it.
    pub groups_dir: PathBuf,
    /// The recordings directory (`-recordings`): a group's recordings are in the directory of its
    /// name, served under `/recordings/`.
    pub recordings_dir: PathBuf,
    /// Serve the web UI from this directory instead of the built-in one (`-static`).
    pub static_dir: Option<PathBuf>,
    /// Serve plain HTTP rather than HTTPS (`-insecure`).
    pub insecure: bool,
    /// The UDP ports to choose from, one per connection (`-udp-range`); any if `None`.
    pub udp_ports: Option<RangeInclusive<u16>>,
    /// The ICE servers of `ice-servers.json`, and the built-in TURN server (`-turn`).
    pub ice: IceConfig,
    /// The ICE getters are async; sessions read this snapshot synchronously. Without the built-in
    /// TURN server, whose entry each holder gets with a credential of their own.
    pub(crate) ice_cache: Mutex<IceCache>,
}

#[derive(Default)]
pub(crate) struct IceCache {
    /// For the server's own peer connections.
    servers: Vec<IceServer>,
    /// The `RTCConfiguration` for browsers.
    browser: Value,
}

pub(crate) static SERVER: OnceLock<Server> = OnceLock::new();

/// The server the process runs.
///
/// # Panics
///
/// If nothing has made it yet: [`main`](crate::main) does, before it serves anything, and
/// `init_test_server` does in tests.
pub fn server() -> &'static Server {
    SERVER.get().expect("server initialised in main")
}

impl Server {
    /// What the server's own peer connections need: `codecs` (Galène's names; empty for VP8 and
    /// Opus), the ICE servers with the server's own TURN credential, the transport policy
    /// (`-relay-only`) and the UDP ports (`-udp-range`).
    pub fn peer_connection_config(&self, codecs: Vec<String>) -> PeerConnectionConfig {
        PeerConnectionConfig {
            codecs,
            ice_servers: self
                .ice_servers(Holder::Server)
                .into_iter()
                .map(|s| RTCIceServer {
                    urls: s.urls,
                    username: s.username,
                    credential: s.credential,
                })
                .collect(),
            transport_policy: self.ice.transport_policy(),
            udp_ports: self.udp_ports.clone(),
        }
    }

    /// The ICE servers for `who`: the built-in TURN server's entry carries a credential of their
    /// own.
    pub fn ice_servers(&self, who: Holder) -> Vec<IceServer> {
        let mut servers = self.ice_cache.lock().servers.clone();
        servers.extend(self.ice.turn_server().credential(who));
        servers
    }

    /// The `RTCConfiguration` for the client `id` of the user `username`: the built-in TURN
    /// server's credential names the user, so that a person's clients share their relays, or the
    /// client if it has no username.
    pub fn browser_ice(&self, username: &str, id: &str) -> Value {
        let who = if username.is_empty() {
            Holder::Client(id)
        } else {
            Holder::User(username)
        };
        let mut conf = self.ice_cache.lock().browser.clone();
        if let (Some(turn), Some(conf)) =
            (self.ice.turn_server().credential(who), conf.as_object_mut())
            && let Value::Array(servers) = conf.entry("iceServers").or_insert(Value::Array(vec![]))
        {
            servers.push(turn.to_json());
        }
        conf
    }

    pub(crate) async fn refresh_ice(&self) {
        let servers = self.ice.servers().await;
        let browser = self.ice.browser_configuration().await;
        *self.ice_cache.lock() = IceCache { servers, browser };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::net::UdpSocket;

    use galene_ice::TransportPolicy;

    /// Each client gets the built-in TURN server with a credential of its own, that names its
    /// user, or itself without one; the server's own connections get another; the file's servers
    /// come first, as they are.
    #[tokio::test(flavor = "multi_thread")]
    async fn each_client_gets_a_turn_credential_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("ice-servers.json"),
            r#"[{"urls": ["stun:stun.example.org"]}]"#,
        )
        .unwrap();
        let port = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let srv = Server {
            data_dir: dir.path().into(),
            groups_dir: dir.path().into(),
            recordings_dir: dir.path().into(),
            static_dir: None,
            insecure: true,
            udp_ports: None,
            ice: IceConfig::new(
                dir.path(),
                &format!("127.0.0.1:{port}"),
                TransportPolicy::Relay,
            ),
            ice_cache: Mutex::default(),
        };
        srv.ice.update().await;
        srv.refresh_ice().await;
        let stun =
            serde_json::json!({"credentialType": "password", "urls": ["stun:stun.example.org"]});
        let tag = |user: &str| user.split_once(':').unwrap().1.to_owned();
        let turn = |username, id| {
            let conf = srv.browser_ice(username, id);
            assert_eq!(conf["iceTransportPolicy"], "relay");
            let servers = conf["iceServers"].as_array().unwrap().clone();
            assert_eq!((servers.len(), &servers[0]), (2, &stun));
            assert_eq!(servers[1]["urls"][0], format!("turn:127.0.0.1:{port}"));
            tag(servers[1]["username"].as_str().unwrap())
        };
        let (alice, again, bob, anonymous) = (
            turn("alice", "c1"),
            turn("alice", "c2"),
            turn("bob", "c1"),
            turn("", "c1"),
        );
        assert_eq!(alice, again, "the user's, whichever client");
        assert!(alice != bob && alice != anonymous && bob != anonymous);
        assert_ne!(
            turn("", "c1"),
            turn("", "c2"),
            "a client's own, without a username"
        );
        let own = srv.peer_connection_config(vec![]).ice_servers;
        assert_eq!(own.len(), 2);
        assert_eq!(own[0].urls, ["stun:stun.example.org"]);
        assert!(
            ![&alice, &bob, &anonymous].contains(&&tag(&own[1].username)),
            "the server's own"
        );
        let whip = srv.ice_servers(Holder::Client("w1"));
        assert_eq!(tag(&whip[1].username), turn("", "w1"));
        srv.ice.turn_server().stop().await.unwrap();
        assert_eq!(
            srv.browser_ice("alice", "c1")["iceServers"]
                .as_array()
                .unwrap()
                .len(),
            1,
            "stopped: none"
        );
    }
}
