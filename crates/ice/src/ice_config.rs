//! The ICE configuration: `ice-servers.json` and the built-in TURN server.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{fs, io};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use parking_lot::Mutex;
use ring::hmac;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use webrtc::peer_connection::RTCIceTransportPolicy;

use crate::{AutoTurn, TurnServer};

/// The type of an ICE server's credential.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialType {
    /// A long-term password.
    #[default]
    Password,
    /// An OAuth token (RFC 7635).
    Oauth,
}

impl CredentialType {
    /// The name used in JSON and in WHIP `Link` headers.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            CredentialType::Password => "password",
            CredentialType::Oauth => "oauth",
        }
    }
}

/// An ICE server, as used by the server's own peer connections.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "an entry of Galène's ice-servers.json; Galène's tests build it with struct update \
              syntax"
)]
pub struct IceServer {
    /// STUN or TURN URLs.
    pub urls: Vec<String>,
    /// Username, empty if none.
    pub username: String,
    /// Credential, empty if none.
    pub credential: String,
    /// How to interpret `credential`.
    pub credential_type: CredentialType,
}

impl IceServer {
    /// The entry of a browser's `RTCConfiguration`, as Galène serialises it.
    #[must_use]
    pub fn to_json(&self) -> Value {
        Server::from(self.clone()).to_json()
    }
}

/// An entry of `ice-servers.json` (Galène's `ice.Server`).
#[derive(Clone, Debug, Default, Deserialize)]
struct FileServer {
    urls: Option<Vec<String>>,
    username: Option<String>,
    credential: Option<Value>,
    #[serde(rename = "credentialType")]
    credential_type: Option<String>,
}

/// An ICE server after credential conversion (pion's `webrtc.ICEServer`).
#[derive(Clone, Debug, Default, PartialEq)]
struct Server {
    urls: Option<Vec<String>>,
    username: String,
    credential: Option<Value>,
    credential_type: CredentialType,
}

impl Server {
    /// Serialises like pion's `ICEServer.MarshalJSON` (a map, hence
    /// sorted keys).
    fn to_json(&self) -> Value {
        let mut m = Map::new();
        if let Some(c) = &self.credential {
            m.insert("credential".into(), c.clone());
        }
        m.insert(
            "credentialType".into(),
            self.credential_type.as_str().into(),
        );
        m.insert("urls".into(), json!(self.urls));
        if !self.username.is_empty() {
            m.insert("username".into(), self.username.clone().into());
        }
        Value::Object(m)
    }

    /// Converts to the plain form; `None` if the credential is not a string.
    fn to_ice_server(&self) -> Option<IceServer> {
        let credential = match &self.credential {
            None => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(_) => return None,
        };
        Some(IceServer {
            urls: self.urls.clone().unwrap_or_default(),
            username: self.username.clone(),
            credential,
            credential_type: self.credential_type,
        })
    }
}

impl From<IceServer> for Server {
    fn from(s: IceServer) -> Self {
        Server {
            urls: Some(s.urls),
            username: s.username,
            credential: Some(Value::String(s.credential)),
            credential_type: s.credential_type,
        }
    }
}

/// Converts a file entry, computing time-limited credentials for
/// `hmac-sha1` (the TURN REST API used by coturn's `use-auth-secret`).
fn get_server(server: FileServer) -> Result<Server, &'static str> {
    let mut s = Server {
        urls: server.urls,
        username: server.username.unwrap_or_default(),
        credential: server.credential,
        credential_type: CredentialType::Password,
    };
    match server.credential_type.as_deref().unwrap_or("") {
        "" | "password" => {}
        "oauth" => s.credential_type = CredentialType::Oauth,
        "hmac-sha1" => {
            let Some(Value::String(cred)) = &s.credential else {
                return Err("credential is not a string");
            };
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let ts = now.as_secs() + 86400;
            let username = if s.username.is_empty() {
                ts.to_string()
            } else {
                format!("{ts}:{}", s.username)
            };
            let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, cred.as_bytes());
            s.credential = Some(Value::String(rest_password(&key, &username)));
            s.username = username;
        }
        _ => return Err("unsupported credential type"),
    }
    Ok(s)
}

/// The TURN REST API's password for `username`: base64 of its HMAC-SHA1 with the shared secret.
pub(crate) fn rest_password(secret: &hmac::Key, username: &str) -> String {
    STANDARD.encode(hmac::sign(secret, username.as_bytes()).as_ref())
}

/// Reads the ICE servers file; `None` if it doesn't exist, in which case
/// the built-in TURN server is used by default.
fn read_servers(filename: &Path) -> Option<Vec<Server>> {
    let data = match fs::read(filename) {
        Ok(data) => data,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => {
            log::warn!("Open {}: {e}", filename.display());
            return Some(vec![]);
        }
    };
    let servers: Vec<FileServer> = serde_json::from_slice(&data).unwrap_or_else(|e| {
        log::warn!("Get ICE configuration: {e}");
        vec![]
    });
    let servers = servers
        .into_iter()
        .filter_map(|s| {
            get_server(s)
                .inspect_err(|e| log::warn!("parse ICE server: {e}"))
                .ok()
        })
        .collect();
    Some(servers)
}

/// The servers from the file.
struct Configuration {
    servers: Vec<Server>,
    timestamp: Instant,
}

/// The ICE transport policy of peer connections (the `iceTransportPolicy` of
/// WebRTC's `RTCConfiguration`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportPolicy {
    /// Any candidates.
    #[default]
    All,
    /// Relay candidates only, through TURN servers (Galène's `-relay-only` flag).
    Relay,
}

impl From<TransportPolicy> for RTCIceTransportPolicy {
    fn from(p: TransportPolicy) -> Self {
        match p {
            TransportPolicy::All => RTCIceTransportPolicy::All,
            TransportPolicy::Relay => RTCIceTransportPolicy::Relay,
        }
    }
}

struct Inner {
    filename: PathBuf,
    policy: TransportPolicy,
    turn: TurnServer,
    conf: Mutex<Option<Arc<Configuration>>>,
}

/// The ICE configuration: servers from `ice-servers.json`, to be followed
/// by the built-in TURN server's entry for each holder, if it runs.  Cheap
/// to clone.
#[derive(Clone)]
pub struct IceConfig(Arc<Inner>);

impl IceConfig {
    /// Creates a configuration reading `data_dir/ice-servers.json`, with
    /// a built-in TURN server controlled by `turn_address` (the `-turn`
    /// flag) and the transport `policy` of peer connections (the
    /// `-relay-only` flag).  Nothing is read or started until the first
    /// [`update`](Self::update) or query.
    #[must_use]
    pub fn new(data_dir: &Path, turn_address: &str, policy: TransportPolicy) -> Self {
        IceConfig(Arc::new(Inner {
            filename: data_dir.join("ice-servers.json"),
            policy,
            turn: TurnServer::new(turn_address),
            conf: Mutex::new(None),
        }))
    }

    /// Like [`new`](Self::new), but reads the ICE servers from `filename`
    /// (Galène's `ice.ICEFilename`), relay-only if `relay_only`.  For
    /// Galène's tests.
    #[doc(hidden)]
    #[must_use]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "Galène's tests call it with relay_only"
    )]
    pub fn with_filename(filename: &Path, turn_address: &str, relay_only: bool) -> Self {
        IceConfig(Arc::new(Inner {
            filename: filename.to_owned(),
            policy: if relay_only {
                TransportPolicy::Relay
            } else {
                TransportPolicy::All
            },
            turn: TurnServer::new(turn_address),
            conf: Mutex::new(None),
        }))
    }

    /// Re-reads the ICE servers file and starts or stops the built-in
    /// TURN server as required.  Call it at startup.
    pub async fn update(&self) {
        self.reload().await;
    }

    async fn reload(&self) -> Arc<Configuration> {
        let now = Instant::now();
        let servers = read_servers(&self.0.filename);
        let auto = if servers.is_none() {
            AutoTurn::Start
        } else {
            AutoTurn::Stop
        };
        if let Err(e) = self.0.turn.start_stop(auto).await {
            log::warn!("TURN: {e}");
        }
        let conf = Arc::new(Configuration {
            servers: servers.unwrap_or_default(),
            timestamp: now,
        });
        *self.0.conf.lock() = Some(conf.clone());
        conf
    }

    async fn configuration(&self) -> Arc<Configuration> {
        let conf = self.0.conf.lock().clone();
        match conf {
            Some(c) if c.timestamp.elapsed() <= Duration::from_secs(120) => c,
            Some(c) if c.timestamp.elapsed() <= Duration::from_secs(300) => {
                let this = self.clone();
                tokio::spawn(async move { this.reload().await });
                c
            }
            _ => self.reload().await,
        }
    }

    /// The `RTCConfiguration` sent to browsers, serialised as Galène does,
    /// but without the built-in TURN server: each client gets its own entry
    /// of it ([`TurnServer::credential`]), appended to `iceServers`.
    pub async fn browser_configuration(&self) -> Value {
        let conf = self.configuration().await;
        let mut m = Map::new();
        if !conf.servers.is_empty() {
            let servers = conf.servers.iter().map(Server::to_json).collect();
            m.insert("iceServers".into(), Value::Array(servers));
        }
        if self.0.policy == TransportPolicy::Relay {
            m.insert("iceTransportPolicy".into(), "relay".into());
        }
        Value::Object(m)
    }

    /// The ICE servers from the file, for the server's own peer connections
    /// and WHIP, to be followed by the built-in TURN server's entry for each
    /// holder ([`TurnServer::credential`]).  Entries whose credential is not
    /// a string (e.g. OAuth objects) are omitted.
    pub async fn servers(&self) -> Vec<IceServer> {
        let conf = self.configuration().await;
        conf.servers
            .iter()
            .filter_map(Server::to_ice_server)
            .collect()
    }

    /// The ICE transport policy of peer connections.
    #[must_use]
    pub fn transport_policy(&self) -> TransportPolicy {
        self.0.policy
    }

    /// The built-in TURN server; stop it at shutdown.
    #[must_use]
    pub fn turn_server(&self) -> &TurnServer {
        &self.0.turn
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, process};

    fn file_server(credential_type: &str) -> FileServer {
        FileServer {
            urls: Some(vec!["turn:turn.example.org".into()]),
            username: Some("jch".into()),
            credential: Some("secret".into()),
            credential_type: Some(credential_type.into()),
        }
    }

    #[test]
    fn password() {
        let expected = Server {
            urls: Some(vec!["turn:turn.example.org".into()]),
            username: "jch".into(),
            credential: Some("secret".into()),
            credential_type: CredentialType::Password,
        };
        assert_eq!(get_server(file_server("")).unwrap(), expected);
        assert_eq!(get_server(file_server("password")).unwrap(), expected);
    }

    #[test]
    fn hmac_sha1() {
        let s = get_server(file_server("hmac-sha1")).unwrap();
        assert!(s.username.ends_with(":jch"), "username is {}", s.username);
        let ts: u64 = s.username.strip_suffix(":jch").unwrap().parse().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(ts >= now + 86400 - 5 && ts <= now + 86400);

        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, b"secret");
        let mac = STANDARD.encode(hmac::sign(&key, s.username.as_bytes()).as_ref());
        assert_eq!(s.credential, Some(Value::String(mac)));
        assert_eq!(s.credential_type, CredentialType::Password);
        assert_eq!(s.urls, Some(vec!["turn:turn.example.org".into()]));
    }

    #[test]
    fn hmac_sha1_errors() {
        let mut s = file_server("hmac-sha1");
        s.username = None;
        assert!(get_server(s).unwrap().username.parse::<u64>().is_ok());

        let mut s = file_server("hmac-sha1");
        s.credential = Some(json!(42));
        assert!(get_server(s).is_err());
        assert!(get_server(file_server("bogus")).is_err());
    }

    #[tokio::test]
    async fn ice_configuration() {
        let ice = IceConfig::new(Path::new("/tmp/no/such/dir"), "", TransportPolicy::All);
        let conf = ice.configuration().await;
        let conf2 = ice.configuration().await;
        assert!(Arc::ptr_eq(&conf, &conf2));
        assert!(conf.servers.is_empty());
        assert_eq!(ice.browser_configuration().await, json!({}));
        assert!(ice.servers().await.is_empty());

        let ice = IceConfig::new(Path::new("/tmp/no/such/dir"), "", TransportPolicy::Relay);
        assert_eq!(
            ice.browser_configuration().await,
            json!({"iceTransportPolicy": "relay"})
        );
    }

    #[tokio::test]
    async fn ice_servers_file() {
        let dir = env::temp_dir().join(format!("galene-ice-test-{}", process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("ice-servers.json"),
            r#"[
                {"urls": ["stun:stun.example.org"]},
                {"urls": ["turn:turn.example.org:443"], "username": "galene",
                 "credential": "secret", "credentialType": "hmac-sha1"},
                {"urls": ["turn:o.example.org"], "credential": {"accessToken": "t"},
                 "credentialType": "oauth"},
                {"urls": ["turn:bad.example.org"], "credentialType": "bogus"}
            ]"#,
        )
        .unwrap();
        // the file exists, so "auto" doesn't start the built-in server
        let ice = IceConfig::new(&dir, "auto", TransportPolicy::Relay);
        let conf = ice.browser_configuration().await;
        fs::remove_dir_all(&dir).unwrap();

        let servers = conf["iceServers"].as_array().unwrap();
        assert_eq!(servers.len(), 3);
        assert_eq!(
            servers[0],
            json!({"credentialType": "password", "urls": ["stun:stun.example.org"]})
        );
        assert!(
            servers[1]["username"]
                .as_str()
                .unwrap()
                .ends_with(":galene")
        );
        assert_eq!(servers[1]["credentialType"], "password");
        assert_eq!(
            servers[2],
            json!({"credential": {"accessToken": "t"}, "credentialType": "oauth",
                   "urls": ["turn:o.example.org"]})
        );
        assert_eq!(conf["iceTransportPolicy"], "relay");
        // keys are sorted, as with Go's encoding/json
        assert_eq!(
            serde_json::to_string(&servers[0]).unwrap(),
            r#"{"credentialType":"password","urls":["stun:stun.example.org"]}"#
        );

        let plain = ice.servers().await;
        assert_eq!(plain.len(), 2);
        assert_eq!(plain[0].urls, ["stun:stun.example.org"]);
        assert_eq!(plain[0].credential, "");
        assert_eq!(plain[1].credential, servers[1]["credential"]);
    }

    #[test]
    fn send_sync() {
        fn check<T: Send + Sync>() {}
        check::<IceConfig>();
        check::<TurnServer>();
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/ice/ice_test.rs"]
mod galene_ice_test;
