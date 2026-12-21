//! The built-in TURN server, a port of Galène's `turnserver` package.

use std::any::Any;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use parking_lot::Mutex as SyncMutex;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{self, TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio::time;
use turn::allocation::AllocationInfo;
use turn::auth::{self, AuthHandler};
use turn::relay::RelayAddressGenerator;
use turn::relay::relay_none::RelayAddressGeneratorNone;
use turn::relay::relay_static::RelayAddressGeneratorStatic;
use turn::server::Server;
use turn::server::config::{ConnConfig, ServerConfig};
use webrtc_util::vnet::net::Net;
use webrtc_util::{Conn, ifaces};

use super::guard::{Guard, Guarded, Transport};
use crate::{CredentialType, IceServer, ice_config};

pub(super) const REALM: &str = "galene.org";
/// How long a credential lasts once handed out: a day, as Galène's hmac-sha1 ones. A relay given
/// for it outlives it: the crate keeps the key of an allocation, so its `Refresh`, `CreatePermission`
/// and `ChannelBind` requests go on, but no new relay is given for it.
const CREDENTIAL_LIFETIME: u64 = 24 * 3600;
/// A TCP client that sends nothing for this long is dropped: a relay in use is never this quiet,
/// and a phone that vanished without closing would hold its connection for ever.
const TCP_IDLE: Duration = Duration::from_secs(5 * 60);
/// TCP clients one address may have that hold no relay: a household's phones open one for each
/// of their calls' connections at once, and are given a relay on it a moment later. Past them its
/// new ones are refused, so that no address takes the others' places. As many clients as there can
/// be relays are served at once, so that they can't use up the server's open files: when all are,
/// the one connected longest that holds no relay makes room. The home network is never counted.
const TCP_WITHOUT_RELAY: usize = 64;
/// Bytes queued for one TCP client beyond what its socket takes: past them, frames for a client
/// that reads slowly or not at all are dropped, as UDP would drop them. 256 frames, as many as
/// 64 KiB each, were queued before.
const TCP_QUEUE: usize = 256 * 1024;
/// What a TCP client's socket takes, which the kernel doubles: left to the kernel, it grows to
/// megabytes for a client that stops reading. 256 KiB in flight carry 10 Mbit/s at 200 ms.
const TCP_SEND_BUFFER: u32 = 128 * 1024;
/// Relays held at once over all listeners: each holds a UDP port and a task. Past it the crate
/// answers an Allocate with 508 (Insufficient Capacity).
const MAX_RELAYS: usize = 1024;

/// Galène's built-in TURN server (IPv4 only, UDP and TCP).
///
/// The server is configured by the value of Galène's `-turn` flag:
/// `""` disables it, `":port"` listens on all public IPv4 addresses of
/// the host, `"ip:port"` listens on all addresses but advertises `ip`,
/// and `"auto"` behaves like `":1194"` when started (whether it is
/// started is decided by [`crate::IceConfig`]).
pub struct TurnServer {
    address: String,
    running: Mutex<Option<Running>>,
    /// While it runs, whom it gives credentials and its URLs: read for each client that joins.
    pub(super) issuer: SyncMutex<Option<(Arc<Issuer>, Vec<String>)>>,
    max_relays: usize,
}

struct Running {
    server: Server,
    /// The TCP listeners' accept loops, and the reader of the crate's notices of relays it
    /// dropped, stopped with the server.
    tasks: Vec<AbortHandle>,
}

/// Whom a credential of the built-in server is for: the relays given for it count against its
/// tag, and one tag may hold at most an eighth of the server's relays.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum Holder<'name> {
    /// A user, by username: a person's clients share their limit.
    User(&'name str),
    /// A client without a username, or a WHIP session, by its id.
    Client(&'name str),
    /// This server's own connections, held only to the server's cap. Never send it to a client.
    Server,
}

/// What `-turn auto` does to the built-in server: Galène starts it unless
/// `ice-servers.json` gives servers of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AutoTurn {
    /// Start it.
    Start,
    /// Stop it.
    Stop,
}

/// The built-in server's credentials, made as the TURN REST API makes them (coturn's
/// use-auth-secret): the username `"<expiry>:<tag>"`, where the tag is a keyed hash naming the
/// holder, and as password an HMAC of the username. TURN runs in the clear: the tag shows no name.
/// Both keys are made at each start and kept in memory only. Not in Go Galène, which gives every
/// client the same credential.
pub(crate) struct Issuer {
    secret: hmac::Key,
    tags: hmac::Key,
    /// The tags it gave credentials for, so that a made-up one costs a flood no hashing: `None`
    /// past `MAX_TAGS` (anonymous Galène users get a tag per client), when every username of the
    /// right form is hashed.
    issued: SyncMutex<Option<HashSet<String>>>,
    /// The expiry and key of each username it issued, so that a request costs one HMAC, its
    /// integrity's, not three: forgotten all at once past `MAX_TAGS`, when they are made again for
    /// each request until their holders are given new ones.
    pub(super) keys: SyncMutex<HashMap<String, (u64, Vec<u8>)>>,
}

/// Tags kept, about 5 MB, and usernames, about 8 MB.
const MAX_TAGS: usize = 65536;

impl Issuer {
    pub(crate) fn try_new() -> io::Result<Self> {
        let failed = |_| io::Error::other("couldn't generate the TURN secret");
        let mut secret = [0u8; 32];
        let rng = SystemRandom::new();
        rng.fill(&mut secret).map_err(failed)?;
        let tags = hmac::Key::generate(hmac::HMAC_SHA256, &rng).map_err(failed)?;
        let secret = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
        Ok(Issuer {
            secret,
            tags,
            issued: SyncMutex::new(Some(HashSet::new())),
            keys: SyncMutex::default(),
        })
    }

    /// The tag of `who`: 16 bytes of a keyed hash, prefixed so that no client can be named as a
    /// user or as the server.
    pub(crate) fn tag(&self, who: Holder) -> String {
        use base64::Engine;

        let (kind, name) = match who {
            Holder::User(name) => ("u", name),
            Holder::Client(id) => ("c", id),
            Holder::Server => ("s", ""),
        };
        let mut mac = hmac::Context::with_key(&self.tags);
        mac.update(kind.as_bytes());
        mac.update(name.as_bytes());
        URL_SAFE_NO_PAD.encode(&mac.sign().as_ref()[..16])
    }

    /// A username and password for `who`, valid until `expiry` (Unix time, in seconds).
    pub(crate) fn issue(&self, who: Holder, expiry: u64) -> (String, String) {
        let tag = self.tag(who);
        let username = format!("{expiry}:{tag}");
        let mut issued = self.issued.lock();
        if let Some(tags) = issued.as_mut()
            && !tags.contains(&tag)
        {
            if tags.len() < MAX_TAGS {
                tags.insert(tag);
            } else {
                *issued = None;
            }
        }
        let password = ice_config::rest_password(&self.secret, &username);
        let mut keys = self.keys.lock();
        if keys.len() >= MAX_TAGS {
            keys.clear();
        }
        keys.insert(
            username.clone(),
            (expiry, auth::generate_auth_key(&username, REALM, &password)),
        );
        (username, password)
    }

    /// The expiry and long-term key of `username`, if it has the form of those issued and names
    /// a holder given one: only the request's integrity shows whether it was issued.
    pub(crate) fn key(&self, username: &str) -> Option<(u64, Vec<u8>)> {
        let (expiry, tag) = username.split_once(':')?;
        let well_formed = !expiry.is_empty()
            && expiry.bytes().all(|b| b.is_ascii_digit())
            && tag.len() == 22
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        let expiry = expiry.parse().ok().filter(|_| well_formed)?;
        if let Some(key) = self.keys.lock().get(username) {
            return Some(key.clone());
        }
        if self
            .issued
            .lock()
            .as_ref()
            .is_some_and(|tags| !tags.contains(tag))
        {
            return None;
        }
        Some((
            expiry,
            auth::generate_auth_key(
                username,
                REALM,
                &ice_config::rest_password(&self.secret, username),
            ),
        ))
    }
}

/// The time, as credentials give it.
pub(super) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl TurnServer {
    /// Creates a stopped TURN server controlled by `address`, the value
    /// of Galène's `-turn` flag.
    pub fn new(address: &str) -> Self {
        TurnServer {
            address: address.to_owned(),
            running: Mutex::new(None),
            issuer: SyncMutex::new(None),
            max_relays: MAX_RELAYS,
        }
    }

    /// Starts the server, with fresh secrets for its credentials.  Does
    /// nothing if it is already running.
    ///
    /// It listens over UDP and TCP on the `-turn` port: with `"ip:port"` on
    /// all IPv4 addresses, advertising `ip`; with `":port"` or `"auto"` (port
    /// 1194) on each public IPv4 address of the host.
    ///
    /// # Errors
    ///
    /// If the server is disabled (an empty `-turn` address), its address
    /// can't be resolved to an IPv4 one, the host has no public IPv4 address
    /// (with `":port"` or `"auto"`), neither UDP nor TCP can listen on the
    /// port, or its secrets or the turn crate's server can't be made.
    pub async fn start(&self) -> io::Result<()> {
        let mut running = self.running.lock().await;
        if running.is_some() {
            return Ok(());
        }
        if self.address.is_empty() {
            return Err(io::Error::other("built-in TURN server disabled"));
        }
        let ad = if self.address == "auto" {
            ":1194"
        } else {
            &self.address
        };
        let addr = resolve_udp4(ad).await?;
        let issuer = Arc::new(Issuer::try_new()?);

        // (listen address, advertised relay address)
        let listen: Vec<(Ipv4Addr, Option<Ipv4Addr>)> = if !addr.ip().is_unspecified() {
            vec![(Ipv4Addr::UNSPECIFIED, Some(*addr.ip()))]
        } else {
            let addrs = public_addresses()?;
            if addrs.is_empty() {
                return Err(io::Error::other("no public addresses"));
            }
            addrs.into_iter().map(|a| (a, None)).collect()
        };
        let own = listen
            .iter()
            .map(|&(a, relay)| relay.unwrap_or(a).into())
            .collect();
        let guard = Arc::new(Guard::new(issuer.clone(), own, self.max_relays));
        let guarded = |conn, listener, transport| -> Arc<dyn Conn + Send + Sync> {
            Arc::new(Guarded {
                conn,
                guard: guard.clone(),
                listener,
                transport,
            })
        };
        let relays = Arc::new(Semaphore::new(self.max_relays));

        let mut conn_configs = Vec::new();
        let mut urls = Vec::new();
        let mut tasks = Vec::new();
        for (a, relay) in listen {
            let s = SocketAddrV4::new(a, addr.port());
            let advertised = SocketAddrV4::new(relay.unwrap_or(a), addr.port());
            match UdpSocket::bind(s).await {
                Ok(conn) => {
                    conn_configs.push(ConnConfig {
                        conn: guarded(Arc::new(conn), conn_configs.len(), Transport::Udp),
                        relay_addr_generator: own_only(
                            relay_generator(a, relay),
                            *advertised.ip(),
                            relays.clone(),
                        ),
                    });
                    urls.push(format!("turn:{advertised}"));
                }
                Err(e) => log::warn!("TURN: listenPacket(port {}): {e}", s.port()),
            }
            match tcp_listener(s) {
                Ok(listener) => {
                    let (guard, i) = (guard.clone(), conn_configs.len());
                    let conn = TcpConn::try_new(
                        listener,
                        self.max_relays,
                        Box::new(move |a| guard.keeps(i, a)),
                    )?;
                    tasks.push(conn.accept.abort_handle());
                    conn_configs.push(ConnConfig {
                        conn: guarded(Arc::new(conn), conn_configs.len(), Transport::Tcp),
                        relay_addr_generator: own_only(
                            relay_generator(a, relay),
                            *advertised.ip(),
                            relays.clone(),
                        ),
                    });
                    urls.push(format!("turn:{advertised}?transport=tcp"));
                }
                Err(e) => log::warn!("TURN: listen(port {}): {e}", s.port()),
            }
        }
        if conn_configs.is_empty() {
            return Err(io::Error::other("couldn't establish any listeners"));
        }

        // as many as there can be relays, so that the crate never waits to send one
        let (closed, mut notices) = mpsc::channel::<AllocationInfo>(self.max_relays);
        tasks.push(
            tokio::spawn(async move {
                while let Some(relay) = notices.recv().await {
                    guard.closed(relay.five_tuple.src_addr, relay.relay_addr);
                }
            })
            .abort_handle(),
        );

        log::info!("Starting built-in TURN server on port {}", addr.port()); // never the address
        let server = Server::new(ServerConfig {
            conn_configs,
            realm: REALM.to_owned(),
            auth_handler: Arc::new(Auth(issuer.clone())),
            channel_bind_timeout: Duration::ZERO,
            alloc_close_notify: Some(closed),
        })
        .await
        .map_err(io::Error::other)?;

        *self.issuer.lock() = Some((issuer, urls));
        *running = Some(Running { server, tasks });
        Ok(())
    }

    /// Stops the server if it is running; its credentials are no longer
    /// given out.
    ///
    /// # Errors
    ///
    /// If the turn crate fails to close its listeners; the server is stopped
    /// all the same.
    pub async fn stop(&self) -> io::Result<()> {
        let Some(running) = self.running.lock().await.take() else {
            return Ok(());
        };
        log::info!("Stopping built-in TURN server");
        self.issuer.lock().take();
        for task in &running.tasks {
            task.abort();
        }
        running.server.close().await.map_err(io::Error::other)
    }

    /// Starts or stops the server according to the `-turn` flag: with
    /// `"auto"` as `auto` says, with `""` it is stopped, and with an
    /// explicit address it is started.
    ///
    /// # Errors
    ///
    /// As [`TurnServer::start`] or [`TurnServer::stop`].
    pub async fn start_stop(&self, auto: AutoTurn) -> io::Result<()> {
        match (self.address.as_str(), auto) {
            ("auto", AutoTurn::Start) => self.start().await,
            ("auto", AutoTurn::Stop) | ("", _) => self.stop().await,
            _ => self.start().await,
        }
    }

    /// The ICE server entry that `who` uses to reach this server, with one
    /// URL per listener (UDP then TCP, for each address) and a credential
    /// of their own that lasts a day; `None` if it is not running.
    ///
    /// The username is `"<expiry>:<tag>"`, the expiry in Unix seconds and the
    /// tag a keyed hash naming the holder, and the password the base64
    /// HMAC-SHA1 of the username (the TURN REST API's form). A holder's tag is
    /// the same until the server restarts, so the relays of a person's
    /// clients count together.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::UdpSocket;
    ///
    /// use galene_ice::{Holder, TurnServer};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
    /// // A free port, advertised on loopback.
    /// let port = UdpSocket::bind("127.0.0.1:0")?.local_addr()?.port();
    /// let turn = TurnServer::new(&format!("127.0.0.1:{port}"));
    /// turn.start().await?;
    ///
    /// let user = turn.credential(Holder::User("user")).ok_or("not running")?;
    /// assert_eq!(user.urls[0], format!("turn:127.0.0.1:{port}"));
    /// let tag = |username: &str| username.split_once(':').map(|(_, tag)| tag.to_owned());
    /// let again = turn.credential(Holder::User("user")).ok_or("not running")?;
    /// // One tag for all of a user's clients.
    /// assert_eq!(tag(&user.username), tag(&again.username));
    /// let client = turn.credential(Holder::Client("client-id")).ok_or("not running")?;
    /// assert_ne!(tag(&user.username), tag(&client.username));
    ///
    /// turn.stop().await?;
    /// assert!(turn.credential(Holder::User("user")).is_none());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// # })?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn credential(&self, who: Holder) -> Option<IceServer> {
        let issuer = self.issuer.lock();
        let (issuer, urls) = issuer.as_ref()?;
        let (username, credential) = issuer.issue(who, unix_now() + CREDENTIAL_LIFETIME);
        Some(IceServer {
            urls: urls.clone(),
            username,
            credential,
            credential_type: CredentialType::Password,
        })
    }
}

/// Resolves `addr` like Go's `net.ResolveUDPAddr("udp4", addr)`; an empty
/// host means the unspecified address.
async fn resolve_udp4(addr: &str) -> io::Result<SocketAddrV4> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid address");
    let (host, port) = addr.rsplit_once(':').ok_or_else(invalid)?;
    if host.is_empty() {
        let port = port.parse().map_err(|_| invalid())?;
        return Ok(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port));
    }
    net::lookup_host(addr)
        .await?
        .find_map(|a| match a {
            SocketAddr::V4(a) => Some(a),
            SocketAddr::V6(_) => None,
        })
        .ok_or_else(|| io::Error::other("no suitable address"))
}

/// Returns the public IPv4 addresses of the host: global unicast and not
/// in RFC 1918 space.
fn public_addresses() -> io::Result<Vec<Ipv4Addr>> {
    let ifaces = ifaces::ifaces().map_err(io::Error::other)?;
    Ok(ifaces
        .into_iter()
        .filter_map(|i| match i.addr?.ip() {
            IpAddr::V4(a) => Some(a),
            IpAddr::V6(a) => a.to_ipv4_mapped(),
        })
        .filter(|a| {
            !(a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || a.is_link_local()
                || a.is_broadcast()
                || a.is_private())
        })
        .collect())
}

fn relay_generator(
    address: Ipv4Addr,
    relay: Option<Ipv4Addr>,
) -> Box<dyn RelayAddressGenerator + Send + Sync> {
    let net = Arc::new(Net::new(None));
    match relay {
        Some(relay) => Box::new(RelayAddressGeneratorStatic {
            relay_address: relay.into(),
            address: address.to_string(),
            net,
        }),
        None => Box::new(RelayAddressGeneratorNone {
            address: address.to_string(),
            net,
        }),
    }
}

/// Relays only to this host (Galène, the only peer its clients need) and to the address the relay
/// advertises: every client gets a TURN credential, and without this anyone with one could use
/// the server to reach its local network, its loopback services, or any host. Other packets are
/// dropped, as UDP may drop them. Each relay takes one of `relays` until the crate drops it. Not
/// in Go Galène.
fn own_only(
    inner: Box<dyn RelayAddressGenerator + Send + Sync>,
    advertised: Ipv4Addr,
    relays: Arc<Semaphore>,
) -> Box<dyn RelayAddressGenerator + Send + Sync> {
    Box::new(OwnOnly {
        inner,
        advertised: advertised.into(),
        relays,
    })
}

struct OwnOnly {
    inner: Box<dyn RelayAddressGenerator + Send + Sync>,
    advertised: IpAddr,
    relays: Arc<Semaphore>,
}

#[async_trait]
impl RelayAddressGenerator for OwnOnly {
    fn validate(&self) -> Result<(), turn::Error> {
        self.inner.validate()
    }

    fn supports_family(&self, use_ipv4: bool) -> bool {
        self.inner.supports_family(use_ipv4)
    }

    async fn allocate_conn(
        &self,
        use_ipv4: bool,
        requested_port: u16,
    ) -> Result<(Arc<dyn Conn + Send + Sync>, SocketAddr), turn::Error> {
        let Ok(relay) = self.relays.clone().try_acquire_owned() else {
            return Err(turn::Error::Other("too many relays".into()));
        };
        let (conn, addr) = self.inner.allocate_conn(use_ipv4, requested_port).await?;
        let filtered: Arc<dyn Conn + Send + Sync> = Arc::new(OwnOnlyConn {
            conn,
            advertised: self.advertised,
            _relay: relay,
        });
        Ok((filtered, addr))
    }
}

/// Whether the relay may send to `ip`: the advertised address, or one of this host's own
/// (loopback only if that's what it advertises, as in tests).
fn may_relay_to(ip: IpAddr, advertised: IpAddr, own: &[IpAddr]) -> bool {
    let ip = ip.to_canonical();
    ip == advertised.to_canonical()
        || (!ip.is_loopback() && own.iter().any(|o| o.to_canonical() == ip))
}

/// This host's addresses, read for each packet's check: they change (DHCP, interfaces up and down).
fn own_addresses() -> Vec<IpAddr> {
    ifaces::ifaces()
        .map(|ifaces| {
            ifaces
                .into_iter()
                .filter_map(|i| Some(i.addr?.ip()))
                .collect()
        })
        .unwrap_or_default()
}

struct OwnOnlyConn {
    conn: Arc<dyn Conn + Send + Sync>,
    advertised: IpAddr,
    /// Given back when the conn goes: the port is only freed then.
    _relay: OwnedSemaphorePermit,
}

#[async_trait]
impl Conn for OwnOnlyConn {
    async fn connect(&self, addr: SocketAddr) -> webrtc_util::Result<()> {
        self.conn.connect(addr).await
    }
    async fn recv(&self, buf: &mut [u8]) -> webrtc_util::Result<usize> {
        self.conn.recv(buf).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> webrtc_util::Result<(usize, SocketAddr)> {
        self.conn.recv_from(buf).await
    }
    async fn send(&self, buf: &[u8]) -> webrtc_util::Result<usize> {
        match self.conn.remote_addr() {
            Some(a) if may_relay_to(a.ip(), self.advertised, &own_addresses()) => {
                self.conn.send(buf).await
            }
            _ => Ok(buf.len()),
        }
    }
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> webrtc_util::Result<usize> {
        if !may_relay_to(target.ip(), self.advertised, &own_addresses()) {
            return Ok(buf.len());
        }
        self.conn.send_to(buf, target).await
    }
    fn local_addr(&self) -> webrtc_util::Result<SocketAddr> {
        self.conn.local_addr()
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        self.conn.remote_addr()
    }
    async fn close(&self) -> webrtc_util::Result<()> {
        self.conn.close().await
    }
    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

/// The key of a credential the server issued that hasn't expired. The crate asks for it to give a
/// relay, and for requests of clients without one; the key of a forged credential fails their
/// integrity check.
pub(super) struct Auth(pub(super) Arc<Issuer>);

impl AuthHandler for Auth {
    fn auth_handle(
        &self,
        username: &str,
        realm: &str,
        _src_addr: SocketAddr,
    ) -> Result<Vec<u8>, turn::Error> {
        match self.0.key(username) {
            Some((expiry, key)) if realm == REALM && expiry > unix_now() => Ok(key),
            _ => Err(turn::Error::ErrNoSuchUser),
        }
    }
}

/// Reads one STUN or `ChannelData` message from a TCP stream (RFC 8656
/// section 12.5: `ChannelData` is padded to a multiple of four over TCP).
pub(crate) async fn read_frame(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    r.read_exact(&mut header).await?;
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let total = match header[0] >> 6 {
        0 => 20 + len,
        1 => 4 + len.next_multiple_of(4),
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let mut buf = vec![0; total];
    buf[..4].copy_from_slice(&header);
    r.read_exact(&mut buf[4..]).await?;
    Ok(buf)
}

/// A TCP listener on `addr`: the connections it accepts take its send buffer's size, which the
/// kernel then leaves as it is.
fn tcp_listener(addr: SocketAddrV4) -> io::Result<TcpListener> {
    let socket = TcpSocket::new_v4()?;
    socket.set_reuseaddr(true)?;
    socket.set_send_buffer_size(TCP_SEND_BUFFER)?;
    socket.bind(addr.into())?;
    socket.listen(1024)
}

/// A TCP client being served: its queue of frames to write, each frame holding its bytes of the
/// client's room, when it connected, and its task.
struct TcpClient {
    queue: mpsc::Sender<(Vec<u8>, OwnedSemaphorePermit)>,
    room: Arc<Semaphore>,
    since: Instant,
    task: AbortHandle,
}

/// The TCP clients, by address.
type Writers = Arc<SyncMutex<BTreeMap<SocketAddr, TcpClient>>>;
/// Whether the TCP client at an address is kept when room is wanted.
type Kept = Box<dyn Fn(SocketAddr) -> bool + Send + Sync>;

/// A TCP listener presented to the TURN server as a packet connection:
/// messages from all accepted connections are delivered by `recv_from`,
/// and `send_to` writes to the connection with the given remote address.
struct TcpConn {
    local_addr: SocketAddr,
    incoming: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    writers: Writers,
    accept: JoinHandle<()>,
}

impl TcpConn {
    /// Serves at most `max` clients at once.
    fn try_new(listener: TcpListener, max: usize, kept: Kept) -> io::Result<Self> {
        let local_addr = listener.local_addr()?;
        let (tx, incoming) = mpsc::channel(256);
        let writers = Writers::default();
        let accept = tokio::spawn(accept_loop(listener, tx, writers.clone(), max, kept));
        Ok(TcpConn {
            local_addr,
            incoming: Mutex::new(incoming),
            writers,
            accept,
        })
    }
}

impl Drop for TcpConn {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

async fn accept_loop(
    listener: TcpListener,
    tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    writers: Writers,
    max: usize,
    kept: Kept,
) {
    // dropped when this task is aborted, which aborts all connections
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            r = listener.accept() => match r {
                Ok((stream, addr)) => {
                    let mut clients = writers.lock();
                    // else dropped, which closes it
                    if make_room(&mut clients, addr, max, &kept) {
                        let (queue, rx) = mpsc::channel(256);
                        let task = connections.spawn(serve_tcp(stream, addr, tx.clone(), rx, writers.clone()));
                        let room = Arc::new(Semaphore::new(TCP_QUEUE));
                        clients.insert(addr, TcpClient { queue, room, since: Instant::now(), task });
                    }
                }
                Err(e) => {
                    log::warn!("TURN: accept: {e}");
                    time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = connections.join_next() => {}
        }
    }
}

/// Whether a TCP client at `addr` may be served with `clients`, which may be `max`: its address may
/// have `TCP_WITHOUT_RELAY` that aren't `kept`, and when all are taken, the one of those connected
/// longest is dropped.
fn make_room(
    clients: &mut BTreeMap<SocketAddr, TcpClient>,
    addr: SocketAddr,
    max: usize,
    kept: &Kept,
) -> bool {
    let unkept = |c: &(&SocketAddr, &TcpClient)| !kept(*c.0);
    let same = SocketAddr::new(addr.ip(), 0)..=SocketAddr::new(addr.ip(), u16::MAX);
    if clients.range(same).filter(unkept).count() >= TCP_WITHOUT_RELAY {
        return false;
    }
    if clients.len() < max {
        return true;
    }
    let oldest = clients
        .iter()
        .filter(unkept)
        .min_by_key(|c| c.1.since)
        .map(|c| *c.0);
    oldest
        .and_then(|a| clients.remove(&a))
        .inspect(|c| c.task.abort())
        .is_some()
}

async fn serve_tcp(
    stream: TcpStream,
    addr: SocketAddr,
    tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    mut queue: mpsc::Receiver<(Vec<u8>, OwnedSemaphorePermit)>,
    writers: Writers,
) {
    let (mut r, mut w) = stream.into_split();
    let write = async {
        // a frame's bytes of room are given back once it is written
        while let Some((buf, _room)) = queue.recv().await {
            if w.write_all(&buf).await.is_err() {
                break;
            }
        }
    };
    let read = async {
        while let Ok(Ok(frame)) = time::timeout(TCP_IDLE, read_frame(&mut r)).await {
            if tx.send((frame, addr)).await.is_err() {
                break;
            }
        }
    };
    tokio::select! {
        _ = write => {}
        _ = read => {}
    }
    writers.lock().remove(&addr);
}

#[async_trait]
impl Conn for TcpConn {
    async fn connect(&self, _addr: SocketAddr) -> webrtc_util::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported).into())
    }

    async fn recv(&self, _buf: &mut [u8]) -> webrtc_util::Result<usize> {
        Err(io::Error::from(io::ErrorKind::Unsupported).into())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> webrtc_util::Result<(usize, SocketAddr)> {
        let (frame, addr) = self
            .incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or(webrtc_util::Error::ErrClosedListener)?;
        let n = frame.len().min(buf.len());
        buf[..n].copy_from_slice(&frame[..n]);
        Ok((n, addr))
    }

    async fn send(&self, _buf: &[u8]) -> webrtc_util::Result<usize> {
        Err(io::Error::from(io::ErrorKind::Unsupported).into())
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> webrtc_util::Result<usize> {
        // like UDP, drop rather than fail when the client has gone (an error would be logged for
        // each one that left), or block the server or queue without end when it is slow
        let client = self
            .writers
            .lock()
            .get(&target)
            .map(|c| (c.queue.clone(), c.room.clone()));
        let Some((writer, room)) = client else {
            return Ok(buf.len());
        };
        let room = u32::try_from(buf.len())
            .ok()
            .and_then(|n| room.try_acquire_many_owned(n).ok());
        if room.is_none_or(|room| writer.try_send((buf.to_vec(), room)).is_err()) {
            log::debug!("TURN: dropping a packet for a slow client");
        }
        Ok(buf.len())
    }

    fn local_addr(&self) -> webrtc_util::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }

    /// Nothing: the TURN server calls this whenever one client's allocation ends, and the
    /// listener serves them all. [`TurnServer::stop`] and `Drop` stop it.
    async fn close(&self) -> webrtc_util::Result<()> {
        Ok(())
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
    use turn::client::{Client, ClientConfig};

    use super::*;
    use std::net;

    /// Client side of a TURN-over-TCP connection.
    struct TcpClientConn {
        local: SocketAddr,
        peer: SocketAddr,
        r: Mutex<OwnedReadHalf>,
        w: Mutex<OwnedWriteHalf>,
    }

    #[async_trait]
    impl Conn for TcpClientConn {
        async fn connect(&self, _: SocketAddr) -> webrtc_util::Result<()> {
            Ok(())
        }
        async fn recv(&self, buf: &mut [u8]) -> webrtc_util::Result<usize> {
            Ok(self.recv_from(buf).await?.0)
        }
        async fn recv_from(&self, buf: &mut [u8]) -> webrtc_util::Result<(usize, SocketAddr)> {
            let frame = read_frame(&mut *self.r.lock().await).await?;
            buf[..frame.len()].copy_from_slice(&frame);
            Ok((frame.len(), self.peer))
        }
        async fn send(&self, buf: &[u8]) -> webrtc_util::Result<usize> {
            self.w.lock().await.write_all(buf).await?;
            Ok(buf.len())
        }
        async fn send_to(&self, buf: &[u8], _: SocketAddr) -> webrtc_util::Result<usize> {
            self.send(buf).await
        }
        fn local_addr(&self) -> webrtc_util::Result<SocketAddr> {
            Ok(self.local)
        }
        fn remote_addr(&self) -> Option<SocketAddr> {
            Some(self.peer)
        }
        async fn close(&self) -> webrtc_util::Result<()> {
            Ok(())
        }
        fn as_any(&self) -> &(dyn Any + Send + Sync) {
            self
        }
    }

    /// A port free for UDP and for TCP: one taken for TCP (say by a connection in `TIME_WAIT`)
    /// would leave the server without its TCP side.
    fn free_port() -> u16 {
        loop {
            let u = net::UdpSocket::bind("0.0.0.0:0").unwrap();
            let port = u.local_addr().unwrap().port();
            if net::TcpListener::bind(("0.0.0.0", port)).is_ok() {
                return port;
            }
        }
    }

    /// A listening client of `server`, on 127.0.0.1:`port`, over `conn`.
    async fn turn_client(
        conn: Arc<dyn Conn + Send + Sync>,
        server: &IceServer,
        port: u16,
    ) -> Client {
        let client = Client::new(ClientConfig {
            stun_serv_addr: String::new(),
            turn_serv_addr: format!("127.0.0.1:{port}"),
            username: server.username.clone(),
            password: server.credential.clone(),
            realm: String::new(),
            software: String::new(),
            rto_in_ms: 0,
            conn,
            vnet: None,
        })
        .await
        .unwrap();
        client.listen().await.unwrap();
        client
    }

    /// Allocates a relay through `conn` and moves data both ways between
    /// the relay and a plain UDP peer.
    async fn relay_roundtrip(conn: Arc<dyn Conn + Send + Sync>, server: &IceServer, port: u16) {
        let client = turn_client(conn, server, port).await;
        let relay = client.allocate().await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        assert_eq!(relay_addr.ip(), Ipv4Addr::LOCALHOST);

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let mut buf = vec![0u8; 1500];
        let timeout = Duration::from_secs(5);

        relay.send_to(b"hello", peer_addr).await.unwrap();
        let (n, from) = time::timeout(timeout, peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(from.port(), relay_addr.port());

        peer.send_to(b"world", relay_addr).await.unwrap();
        let (n, from) = time::timeout(timeout, relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"world");
        assert_eq!(from, peer_addr);

        relay.close().await.unwrap();
        client.close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn relay_over_udp_and_tcp() {
        let port = free_port();
        let ts = TurnServer::new(&format!("127.0.0.1:{port}"));
        assert!(ts.credential(Holder::User("alice")).is_none());
        ts.start_stop(AutoTurn::Stop).await.unwrap(); // explicit address: starts anyway
        let server = &ts.credential(Holder::User("alice")).unwrap();
        assert_eq!(
            server.urls,
            [
                format!("turn:127.0.0.1:{port}"),
                format!("turn:127.0.0.1:{port}?transport=tcp"),
            ]
        );
        // "<expiry>:<tag>", a day from now, and its HMAC-SHA1
        let (expiry, tag) = server.username.split_once(':').unwrap();
        assert!(expiry.parse::<u64>().unwrap().abs_diff(unix_now() + 86400) <= 5);
        assert_eq!(tag.len(), 22);
        assert_eq!(server.credential.len(), 28, "160 bits");

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        relay_roundtrip(Arc::new(udp), server, port).await;

        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (local, peer) = (stream.local_addr().unwrap(), stream.peer_addr().unwrap());
        let (r, w) = stream.into_split();
        let tcp = TcpClientConn {
            local,
            peer,
            r: Mutex::new(r),
            w: Mutex::new(w),
        };
        relay_roundtrip(Arc::new(tcp), server, port).await;

        ts.stop().await.unwrap();
        assert!(ts.credential(Holder::User("alice")).is_none());
        // the ports are released, so the server can be restarted, with secrets of its own
        ts.start().await.unwrap();
        let again = ts.credential(Holder::User("alice")).unwrap();
        assert_ne!(again.username.split_once(':').unwrap().1, tag);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(
            turn_client(Arc::new(udp), server, port)
                .await
                .allocate()
                .await
                .is_err(),
            "the last one's credential"
        );
        ts.stop().await.unwrap();
    }

    /// Credentials name their holders by a keyed hash, and the server takes only those it issued
    /// that haven't expired.
    #[test]
    fn credentials() {
        let issuer = Issuer::try_new().unwrap();
        let tags = [
            Holder::User("alice"),
            Holder::User("bob"),
            Holder::Client("alice"),
            Holder::Server,
        ]
        .map(|h| issuer.tag(h));
        assert!(tags.iter().all(|t| t.len() == 22 && !t.contains("alice")));
        assert_eq!(tags.iter().collect::<HashSet<_>>().len(), 4);
        assert_eq!(
            issuer.tag(Holder::User("alice")),
            tags[0],
            "the same at each join"
        );
        assert_ne!(
            Issuer::try_new().unwrap().tag(Holder::User("alice")),
            tags[0],
            "but not after a restart"
        );

        let auth = Auth(Arc::new(issuer));
        let issuer = &auth.0;
        let key = |user: &str, password: &str| auth::generate_auth_key(user, REALM, password);
        let at = "192.0.2.1:9".parse().unwrap();
        let (user, password) = issuer.issue(Holder::User("alice"), unix_now() + 60);
        assert_eq!(
            auth.auth_handle(&user, REALM, at).unwrap(),
            key(&user, &password)
        );
        assert_eq!(
            issuer.keys.lock()[&user].1,
            key(&user, &password),
            "kept, made once"
        );
        assert!(auth.auth_handle(&user, "other.example", at).is_err());
        let (expired, _) = issuer.issue(Holder::User("alice"), unix_now());
        assert!(auth.auth_handle(&expired, REALM, at).is_err(), "expired");
        let tag = &user[user.len() - 22..];
        for malformed in [
            "galene",
            "",
            ":",
            &format!(":{tag}"),
            &format!("+1{tag}"),
            &format!("x:{tag}"),
            &user[..user.len() - 1],
        ] {
            assert!(
                auth.auth_handle(malformed, REALM, at).is_err(),
                "{malformed}"
            );
        }
        // forged: of the right form, so a key is given, but not the issued one, so the request's
        // integrity check fails
        let forged = format!("{}:{tag}", unix_now() + 3600);
        assert_ne!(
            auth.auth_handle(&forged, REALM, at).unwrap(),
            key(&forged, &password)
        );
        // with a tag never issued: refused before any hashing, until there are too many to keep
        let unknown = format!(
            "{}:{}",
            unix_now() + 3600,
            issuer.tag(Holder::User("mallory"))
        );
        assert!(auth.auth_handle(&unknown, REALM, at).is_err());
        for i in 0..MAX_TAGS {
            issuer.issue(Holder::Client(&i.to_string()), unix_now() + 60);
        }
        assert!(
            auth.auth_handle(&unknown, REALM, at).is_ok(),
            "past MAX_TAGS"
        );
        assert!(
            !issuer.keys.lock().contains_key(&user),
            "forgotten past MAX_TAGS"
        );
        assert_eq!(
            auth.auth_handle(&user, REALM, at).unwrap(),
            key(&user, &password),
            "made again"
        );
    }

    /// A relay outlives its credential, as the crate keeps its key; the credential gets no new one.
    #[tokio::test(flavor = "multi_thread")]
    async fn relays_outlive_their_credential() {
        let port = free_port();
        let ts = TurnServer::new(&format!("127.0.0.1:{port}"));
        ts.start().await.unwrap();
        let mut server = ts.credential(Holder::User("alice")).unwrap();
        let issuer = ts.issuer.lock().as_ref().unwrap().0.clone();
        (server.username, server.credential) = issuer.issue(Holder::User("alice"), unix_now() + 2);
        let client = turn_client(
            Arc::new(UdpSocket::bind("127.0.0.2:0").await.unwrap()),
            &server,
            port,
        )
        .await;
        let relay = client.allocate().await.unwrap();
        time::sleep(Duration::from_secs(3)).await;
        // its permission asked for with the credential that expired
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        relay
            .send_to(b"hello", peer.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let got = time::timeout(Duration::from_secs(5), peer.recv_from(&mut buf)).await;
        assert_eq!(&buf[..got.unwrap().unwrap().0], b"hello");
        let other = turn_client(
            Arc::new(UdpSocket::bind("127.0.0.2:0").await.unwrap()),
            &server,
            port,
        )
        .await;
        assert!(other.allocate().await.is_err(), "a new relay");
        relay.close().await.unwrap();
        for c in [client, other] {
            c.close().await.unwrap();
        }
        ts.stop().await.unwrap();
    }

    #[tokio::test]
    async fn start_stop_modes() {
        let ts = TurnServer::new("");
        assert!(ts.start().await.is_err());
        ts.start_stop(AutoTurn::Start).await.unwrap();
        assert!(ts.credential(Holder::Server).is_none());

        let ts = TurnServer::new("auto");
        ts.start_stop(AutoTurn::Stop).await.unwrap();
        assert!(ts.credential(Holder::Server).is_none());

        assert!(TurnServer::new("nonsense").start().await.is_err());
    }

    #[tokio::test]
    async fn resolve() {
        let a = resolve_udp4(":1194").await.unwrap();
        assert_eq!(a, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1194));
        let a = resolve_udp4("203.0.113.1:1194").await.unwrap();
        assert_eq!(a, SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 1194));
        assert!(resolve_udp4("[::1]:1194").await.is_err());
    }

    #[test]
    fn relays_only_to_this_host() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (public, own) = (
            ip("203.0.113.1"),
            [ip("192.168.1.10"), ip("127.0.0.1"), ip("fe80::1")],
        );
        assert!(may_relay_to(public, public, &own), "the advertised address");
        assert!(
            may_relay_to(ip("192.168.1.10"), public, &own),
            "this host on its network"
        );
        assert!(may_relay_to(ip("::ffff:192.168.1.10"), public, &own));
        assert!(
            !may_relay_to(ip("127.0.0.1"), public, &own),
            "its loopback services"
        );
        assert!(!may_relay_to(ip("192.168.1.1"), public, &own), "the router");
        assert!(!may_relay_to(ip("198.51.100.7"), public, &own), "any host");
        assert!(!may_relay_to(ip("224.0.0.251"), public, &own), "multicast");
        let lo = ip("127.0.0.1");
        assert!(
            may_relay_to(lo, lo, &own),
            "loopback when that's what it advertises"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn relay_drops_packets_for_other_hosts() {
        // Listens on every address, advertises a public one: a peer on loopback isn't this host's
        // Galène, so nothing reaches it.
        let port = free_port();
        let ts = TurnServer::new(&format!("203.0.113.1:{port}"));
        ts.start_stop(AutoTurn::Stop).await.unwrap();
        let server = &ts.credential(Holder::User("alice")).unwrap();
        let client = turn_client(
            Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            server,
            port,
        )
        .await;
        let relay = client.allocate().await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        relay
            .send_to(b"hello", peer.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let got = time::timeout(Duration::from_millis(800), peer.recv_from(&mut buf)).await;
        assert!(got.is_err(), "relayed to loopback");
        relay.close().await.unwrap();
        client.close().await.unwrap();
        ts.stop().await.unwrap();
    }

    #[tokio::test]
    async fn frames() {
        // a STUN header, then padded ChannelData with 5 bytes of payload
        let mut data = vec![0x00, 0x01, 0x00, 0x00];
        data.extend([0u8; 16]);
        data.extend([0x40, 0x00, 0x00, 0x05, 1, 2, 3, 4, 5, 0, 0, 0]);
        let mut r = &data[..];
        assert_eq!(read_frame(&mut r).await.unwrap().len(), 20);
        assert_eq!(read_frame(&mut r).await.unwrap().len(), 12);
        assert!(r.is_empty());
        assert!(read_frame(&mut &[0xc0u8, 0, 0, 0][..]).await.is_err());
    }

    async fn tcp_client(port: u16) -> Arc<TcpClientConn> {
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (local, peer) = (stream.local_addr().unwrap(), stream.peer_addr().unwrap());
        let (r, w) = stream.into_split();
        Arc::new(TcpClientConn {
            local,
            peer,
            r: Mutex::new(r),
            w: Mutex::new(w),
        })
    }

    /// The TURN server closes its socket whenever an allocation ends: the TCP listener, which
    /// serves every client, must outlive that.
    #[tokio::test(flavor = "multi_thread")]
    async fn tcp_serves_clients_one_after_another() {
        let port = free_port();
        let ts = TurnServer::new(&format!("127.0.0.1:{port}"));
        ts.start().await.unwrap();
        let server = &ts.credential(Holder::User("alice")).unwrap();
        for _ in 0..3 {
            relay_roundtrip(tcp_client(port).await, server, port).await;
        }
        ts.stop().await.unwrap();
        let mut stopped = false;
        for _ in 0..40 {
            stopped = TcpStream::connect(("127.0.0.1", port)).await.is_err();
            if stopped {
                break;
            }
            time::sleep(Duration::from_millis(50)).await;
        }
        assert!(stopped, "still listening after stop");
    }

    #[tokio::test(start_paused = true)]
    async fn silent_tcp_clients_are_dropped() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conn = TcpConn::try_new(listener, 1, Box::new(|_| false)).unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[0u8; 20]).await.unwrap(); // an empty STUN message: it is being served
        let mut buf = [0u8; 64];
        assert_eq!(conn.recv_from(&mut buf).await.unwrap().0, 20);
        assert_eq!(conn.writers.lock().len(), 1);
        time::sleep(TCP_IDLE + Duration::from_secs(1)).await;
        assert_eq!(
            client.read(&mut buf).await.unwrap(),
            0,
            "not closed by the server"
        );
        assert!(conn.writers.lock().is_empty());
    }

    /// An Allocate without credentials, 20 bytes, as in a flood.
    fn bare_allocate(i: u32) -> [u8; 20] {
        let mut m = [
            0, 3, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        m[8..12].copy_from_slice(&i.to_be_bytes());
        m
    }

    /// Requests without credentials from one address get no more answers over UDP than its burst
    /// and rate, while a client at another address allocates and relays. Over TCP, where addresses
    /// can't be forged, all are answered.
    #[tokio::test(flavor = "multi_thread")]
    async fn floods_are_dropped_unanswered() {
        let port = free_port();
        let ts = TurnServer::new(&format!("127.0.0.1:{port}"));
        ts.start().await.unwrap();
        let server = ts.credential(Holder::User("alice")).unwrap();

        let flooder = Arc::new(UdpSocket::bind("127.0.0.3:0").await.unwrap());
        flooder.connect(("127.0.0.1", port)).await.unwrap();
        let answers = tokio::spawn({
            let flooder = flooder.clone();
            async move {
                let (mut n, mut buf) = (0, [0u8; 1500]);
                while let Ok(Ok(_)) =
                    time::timeout(Duration::from_secs(1), flooder.recv(&mut buf)).await
                {
                    n += 1;
                }
                n
            }
        });
        let flood = tokio::spawn({
            let flooder = flooder.clone();
            async move {
                // ~20,000 a second, until aborted: the server keeps up, so only the guard drops them
                for i in 0..u32::MAX {
                    let _ = flooder.send(&bare_allocate(i)).await;
                    if i % 100 == 0 {
                        time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
        });
        let started = Instant::now();
        time::sleep(Duration::from_millis(200)).await;
        relay_roundtrip(
            Arc::new(UdpSocket::bind("127.0.0.2:0").await.unwrap()),
            &server,
            port,
        )
        .await;
        flood.abort();
        let secs = started.elapsed().as_secs_f64();
        let answers = answers.await.unwrap();
        // the burst, and four a second meanwhile
        assert!(
            answers >= 64 && f64::from(answers) <= 65.0 + 4.0 * secs,
            "{answers} answers in {secs} s"
        );

        let tcp = TcpSocket::new_v4().unwrap();
        tcp.bind("127.0.0.3:0".parse().unwrap()).unwrap();
        let mut tcp = tcp
            .connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .await
            .unwrap();
        for i in 0..200 {
            tcp.write_all(&bare_allocate(i)).await.unwrap();
        }
        let mut tcp_answers = 0;
        while let Ok(Ok(_)) = time::timeout(Duration::from_secs(1), read_frame(&mut tcp)).await {
            tcp_answers += 1;
        }
        assert_eq!(tcp_answers, 200);
        ts.stop().await.unwrap();
    }

    /// A TCP client that stops reading has at most `TCP_QUEUE` bytes queued for it, and what its
    /// socket takes: more are dropped, and the room comes back as it reads.
    #[tokio::test(flavor = "multi_thread")]
    async fn tcp_queues_are_bounded() {
        let listener = tcp_listener(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let conn = TcpConn::try_new(listener, 1, Box::new(|_| false)).unwrap();
        let client = TcpSocket::new_v4().unwrap();
        client.set_recv_buffer_size(4096).unwrap(); // so that the kernel holds little of it
        let mut client = client.connect(addr).await.unwrap();
        client.write_all(&[0u8; 20]).await.unwrap();
        let mut buf = vec![0u8; 1 << 16];
        let (_, from) = conn.recv_from(&mut buf).await.unwrap();
        // 60 MB, as from relays of its own it never reads from, in frames of 60,000 bytes
        for _ in 0..1000 {
            conn.send_to(&[9u8; 60_000], from).await.unwrap();
        }
        time::sleep(Duration::from_millis(500)).await;
        let room = conn.writers.lock()[&from].room.clone();
        assert!(room.available_permits() < TCP_QUEUE, "nothing queued");
        let mut got = 0;
        while let Ok(Ok(n @ 1..)) =
            time::timeout(Duration::from_secs(1), client.read(&mut buf)).await
        {
            got += n;
        }
        // the queue, the server's socket (twice TCP_SEND_BUFFER) and the client's: 15 MB before,
        // and 2 MB on loopback with the kernel's send buffer
        assert!(
            (60_000..=TCP_QUEUE + 3 * TCP_SEND_BUFFER as usize).contains(&got),
            "{got} bytes"
        );
        assert_eq!(room.available_permits(), TCP_QUEUE, "room not given back");
    }

    /// One address can't take every TCP client's place: it may have only so many that hold no
    /// relay, and when the server is full the one of those connected longest makes room.
    #[tokio::test(flavor = "multi_thread")]
    async fn tcp_clients_without_relays_make_room() {
        let listener = tcp_listener(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let relays = Arc::new(SyncMutex::new(HashSet::new()));
        let kept = relays.clone();
        let conn =
            TcpConn::try_new(listener, 100, Box::new(move |a| kept.lock().contains(&a))).unwrap();
        // the address of the next client served, which sent a frame
        let served = async || {
            let next = time::timeout(Duration::from_secs(5), conn.recv_from(&mut [0u8; 64])).await;
            next.expect("none served").unwrap().1
        };
        // a client at 127.0.0.`host` that sent a frame
        let connect = async |host| {
            let socket = TcpSocket::new_v4().unwrap();
            socket
                .bind(SocketAddr::from(([127, 0, 0, host], 0)))
                .unwrap();
            let mut client = socket.connect(addr).await.unwrap();
            client.write_all(&[0u8; 20]).await.unwrap();
            client
        };
        let closed = async |client: &mut TcpStream| {
            let read = time::timeout(Duration::from_secs(5), client.read(&mut [0u8; 64])).await;
            matches!(read, Ok(Ok(0) | Err(_)))
        };
        let mut mallory = Vec::new();
        for _ in 0..TCP_WITHOUT_RELAY {
            mallory.push(connect(30).await);
            assert_eq!(
                served().await,
                mallory.last().unwrap().local_addr().unwrap()
            );
        }
        assert!(
            closed(&mut connect(30).await).await,
            "one more without a relay"
        );
        relays.lock().insert(mallory[1].local_addr().unwrap());
        mallory.push(connect(30).await);
        assert_eq!(
            served().await,
            mallory.last().unwrap().local_addr().unwrap()
        );
        // the rest of the hundred, from others
        let mut others = Vec::new();
        for _ in 0..100 - TCP_WITHOUT_RELAY - 1 {
            others.push(connect(31).await);
            served().await;
        }
        // full: mallory's first, the longest connected without a relay, makes room
        let alice = connect(10).await;
        assert_eq!(served().await, alice.local_addr().unwrap());
        assert!(closed(&mut mallory[0]).await);
        assert_eq!(conn.writers.lock().len(), 100);
        // with all holding relays, none does
        relays.lock().extend(conn.writers.lock().keys().copied());
        assert!(closed(&mut connect(11).await).await);
    }

    /// Past the cap an allocation is refused, until a relay is released: even for the server's own
    /// connections, which have no smaller share.
    #[tokio::test(flavor = "multi_thread")]
    async fn relays_are_capped() {
        let port = free_port();
        let mut ts = TurnServer::new(&format!("127.0.0.1:{port}"));
        ts.max_relays = 2;
        ts.start().await.unwrap();
        let server = &ts.credential(Holder::Server).unwrap();
        let client = async || {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            turn_client(Arc::new(udp), server, port).await
        };
        let (first, second, third) = (client().await, client().await, client().await);
        let relay = first.allocate().await.unwrap();
        let kept = second.allocate().await.unwrap();
        assert!(third.allocate().await.is_err(), "a third relay");
        relay.close().await.unwrap();
        // released when the crate drops the allocation, just after
        let mut again = None;
        for _ in 0..40 {
            let c = client().await;
            if let Ok(relay) = c.allocate().await {
                again = Some((c, relay));
                break;
            }
            c.close().await.unwrap();
            time::sleep(Duration::from_millis(50)).await;
        }
        let (c, relay) = again.expect("no relay after one was released");
        for r in [relay, kept] {
            r.close().await.unwrap();
        }
        for c in [first, second, third, c] {
            c.close().await.unwrap();
        }
        ts.stop().await.unwrap();
    }
}
