//! The built-in TURN server, a port of Galène's `turnserver` package.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use turn::auth::{AuthHandler, generate_auth_key};
use turn::relay::RelayAddressGenerator;
use turn::relay::relay_none::RelayAddressGeneratorNone;
use turn::relay::relay_static::RelayAddressGeneratorStatic;
use turn::server::Server;
use turn::server::config::{ConnConfig, ServerConfig};
use webrtc_util::Conn;
use webrtc_util::vnet::net::Net;

use crate::{CredentialType, IceServer};

const USERNAME: &str = "galene";
const REALM: &str = "galene.org";
/// A TCP client that sends nothing for this long is dropped: a relay in use is never this quiet,
/// and a phone that vanished without closing would hold its connection for ever.
const TCP_IDLE: Duration = Duration::from_secs(5 * 60);
/// TCP clients served at once; more are refused, so they can't use up the server's open files.
const MAX_TCP: usize = 1024;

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
}

struct Running {
    server: Server,
    ice_server: IceServer,
    /// The TCP listeners' accept loops, stopped with the server.
    tcp: Vec<AbortHandle>,
}

impl TurnServer {
    /// Creates a stopped TURN server controlled by `address`, the value
    /// of Galène's `-turn` flag.
    pub fn new(address: &str) -> Self {
        TurnServer {
            address: address.to_owned(),
            running: Mutex::new(None),
        }
    }

    /// Starts the server, generating fresh credentials.  Does nothing if
    /// it is already running.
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

        let mut buf = [0u8; 6];
        SystemRandom::new()
            .fill(&mut buf)
            .map_err(|_| io::Error::other("couldn't generate TURN password"))?;
        let password = STANDARD_NO_PAD.encode(buf);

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

        let mut conn_configs = Vec::new();
        let mut urls = Vec::new();
        let mut tcp = Vec::new();
        for (a, relay) in listen {
            let s = SocketAddrV4::new(a, addr.port());
            let advertised = SocketAddrV4::new(relay.unwrap_or(a), addr.port());
            match UdpSocket::bind(s).await {
                Ok(conn) => {
                    conn_configs.push(ConnConfig {
                        conn: Arc::new(conn),
                        relay_addr_generator: own_only(relay_generator(a, relay), *advertised.ip()),
                    });
                    urls.push(format!("turn:{advertised}"));
                }
                Err(e) => log::warn!("TURN: listenPacket(port {}): {e}", s.port()),
            }
            match TcpListener::bind(s).await {
                Ok(listener) => {
                    let conn = TcpConn::new(listener)?;
                    tcp.push(conn.accept.abort_handle());
                    conn_configs.push(ConnConfig {
                        conn: Arc::new(conn),
                        relay_addr_generator: own_only(relay_generator(a, relay), *advertised.ip()),
                    });
                    urls.push(format!("turn:{advertised}?transport=tcp"));
                }
                Err(e) => log::warn!("TURN: listen(port {}): {e}", s.port()),
            }
        }
        if conn_configs.is_empty() {
            return Err(io::Error::other("couldn't establish any listeners"));
        }

        log::info!("Starting built-in TURN server on port {}", addr.port()); // never the address
        let server = Server::new(ServerConfig {
            conn_configs,
            realm: REALM.to_owned(),
            auth_handler: Arc::new(Auth(generate_auth_key(USERNAME, REALM, &password))),
            channel_bind_timeout: Duration::ZERO,
            alloc_close_notify: None,
        })
        .await
        .map_err(io::Error::other)?;

        *running = Some(Running {
            server,
            ice_server: IceServer {
                urls,
                username: USERNAME.to_owned(),
                credential: password,
                credential_type: CredentialType::Password,
            },
            tcp,
        });
        Ok(())
    }

    /// Stops the server if it is running.
    pub async fn stop(&self) -> io::Result<()> {
        let Some(running) = self.running.lock().await.take() else {
            return Ok(());
        };
        log::info!("Stopping built-in TURN server");
        running.tcp.iter().for_each(AbortHandle::abort);
        running.server.close().await.map_err(io::Error::other)
    }

    /// Starts or stops the server according to the `-turn` flag: with
    /// `"auto"` the server is started if `start` is true and stopped
    /// otherwise, with `""` it is stopped, and with an explicit address
    /// it is started.
    pub async fn start_stop(&self, start: bool) -> io::Result<()> {
        match self.address.as_str() {
            "auto" if start => self.start().await,
            "auto" | "" => self.stop().await,
            _ => self.start().await,
        }
    }

    /// Returns the ICE servers that clients should use to reach this
    /// server: empty if it is not running, otherwise a single entry with
    /// one URL per listener (UDP then TCP, for each address).
    pub async fn ice_servers(&self) -> Vec<IceServer> {
        let running = self.running.lock().await;
        running.iter().map(|r| r.ice_server.clone()).collect()
    }
}

/// Resolves `addr` like Go's `net.ResolveUDPAddr("udp4", addr)`; an empty
/// host means the unspecified address.
async fn resolve_udp4(addr: &str) -> io::Result<SocketAddrV4> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid address",
        )
    };
    let (host, port) = addr.rsplit_once(':').ok_or_else(invalid)?;
    if host.is_empty() {
        let port = port.parse().map_err(|_| invalid())?;
        return Ok(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port));
    }
    tokio::net::lookup_host(addr)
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
    let ifaces = webrtc_util::ifaces::ifaces().map_err(io::Error::other)?;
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
/// advertises: every client gets the TURN credential, and without this anyone with it could use
/// the server to reach its local network, its loopback services, or any host. Other packets are
/// dropped, as UDP may drop them. Not in Go Galène.
fn own_only(
    inner: Box<dyn RelayAddressGenerator + Send + Sync>,
    advertised: Ipv4Addr,
) -> Box<dyn RelayAddressGenerator + Send + Sync> {
    Box::new(OwnOnly { inner, advertised: advertised.into() })
}

struct OwnOnly {
    inner: Box<dyn RelayAddressGenerator + Send + Sync>,
    advertised: IpAddr,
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
        let (conn, addr) = self.inner.allocate_conn(use_ipv4, requested_port).await?;
        let filtered: Arc<dyn Conn + Send + Sync> = Arc::new(OwnOnlyConn { conn, advertised: self.advertised });
        Ok((filtered, addr))
    }
}

/// Whether the relay may send to `ip`: the advertised address, or one of this host's own
/// (loopback only if that's what it advertises, as in tests).
fn may_relay_to(ip: IpAddr, advertised: IpAddr, own: &[IpAddr]) -> bool {
    let ip = ip.to_canonical();
    ip == advertised.to_canonical() || (!ip.is_loopback() && own.iter().any(|o| o.to_canonical() == ip))
}

/// This host's addresses, read for each packet's check: they change (DHCP, interfaces up and down).
fn own_addresses() -> Vec<IpAddr> {
    webrtc_util::ifaces::ifaces()
        .map(|ifaces| ifaces.into_iter().filter_map(|i| Some(i.addr?.ip())).collect())
        .unwrap_or_default()
}

struct OwnOnlyConn {
    conn: Arc<dyn Conn + Send + Sync>,
    advertised: IpAddr,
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
            Some(a) if may_relay_to(a.ip(), self.advertised, &own_addresses()) => self.conn.send(buf).await,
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
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}

struct Auth(Vec<u8>);

impl AuthHandler for Auth {
    fn auth_handle(
        &self,
        username: &str,
        realm: &str,
        _src_addr: SocketAddr,
    ) -> Result<Vec<u8>, turn::Error> {
        if username != USERNAME || realm != REALM {
            return Err(turn::Error::ErrNoSuchUser);
        }
        Ok(self.0.clone())
    }
}

/// Reads one STUN or ChannelData message from a TCP stream (RFC 8656
/// section 12.5: ChannelData is padded to a multiple of four over TCP).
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

type Writers = Arc<StdMutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>;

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
    fn new(listener: TcpListener) -> io::Result<Self> {
        let local_addr = listener.local_addr()?;
        let (tx, incoming) = mpsc::channel(256);
        let writers = Writers::default();
        let accept = tokio::spawn(accept_loop(listener, tx, writers.clone()));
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
) {
    // dropped when this task is aborted, which aborts all connections
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            r = listener.accept() => match r {
                // over the limit: dropped, which closes it
                Ok((stream, addr)) if connections.len() < MAX_TCP => {
                    connections.spawn(serve_tcp(stream, addr, tx.clone(), writers.clone()));
                }
                Ok(_) => {}
                Err(e) => {
                    log::warn!("TURN: accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = connections.join_next() => {}
        }
    }
}

async fn serve_tcp(
    stream: TcpStream,
    addr: SocketAddr,
    tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    writers: Writers,
) {
    let (mut r, mut w) = stream.into_split();
    let (wtx, mut wrx) = mpsc::channel::<Vec<u8>>(256);
    writers.lock().unwrap().insert(addr, wtx);
    let write = async {
        while let Some(buf) = wrx.recv().await {
            if w.write_all(&buf).await.is_err() {
                break;
            }
        }
    };
    let read = async {
        while let Ok(Ok(frame)) = tokio::time::timeout(TCP_IDLE, read_frame(&mut r)).await {
            if tx.send((frame, addr)).await.is_err() {
                break;
            }
        }
    };
    tokio::select! {
        _ = write => {}
        _ = read => {}
    }
    writers.lock().unwrap().remove(&addr);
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
        // each one that left), or block the server when it is slow
        let Some(writer) = self.writers.lock().unwrap().get(&target).cloned() else { return Ok(buf.len()) };
        if writer.try_send(buf.to_vec()).is_err() {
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

    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
    use turn::client::{Client, ClientConfig};

    use super::*;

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
        fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
            self
        }
    }

    fn free_port() -> u16 {
        let u = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        u.local_addr().unwrap().port()
    }

    /// Allocates a relay through `conn` and moves data both ways between
    /// the relay and a plain UDP peer.
    async fn relay_roundtrip(conn: Arc<dyn Conn + Send + Sync>, server: &IceServer, port: u16) {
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
        let relay = client.allocate().await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        assert_eq!(relay_addr.ip(), Ipv4Addr::LOCALHOST);

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let mut buf = vec![0u8; 1500];
        let timeout = Duration::from_secs(5);

        relay.send_to(b"hello", peer_addr).await.unwrap();
        let (n, from) = tokio::time::timeout(timeout, peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(from.port(), relay_addr.port());

        peer.send_to(b"world", relay_addr).await.unwrap();
        let (n, from) = tokio::time::timeout(timeout, relay.recv_from(&mut buf))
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
        assert!(ts.ice_servers().await.is_empty());
        ts.start_stop(false).await.unwrap(); // explicit address: starts anyway
        let servers = ts.ice_servers().await;
        assert_eq!(servers.len(), 1);
        let server = &servers[0];
        assert_eq!(
            server.urls,
            [
                format!("turn:127.0.0.1:{port}"),
                format!("turn:127.0.0.1:{port}?transport=tcp"),
            ]
        );
        assert_eq!(server.username, "galene");
        assert_eq!(server.credential.len(), 8);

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
        assert!(ts.ice_servers().await.is_empty());
        // the ports are released, so the server can be restarted
        ts.start().await.unwrap();
        assert_ne!(ts.ice_servers().await[0].credential, "");
        ts.stop().await.unwrap();
    }

    #[tokio::test]
    async fn start_stop_modes() {
        let ts = TurnServer::new("");
        assert!(ts.start().await.is_err());
        ts.start_stop(true).await.unwrap();
        assert!(ts.ice_servers().await.is_empty());

        let ts = TurnServer::new("auto");
        ts.start_stop(false).await.unwrap();
        assert!(ts.ice_servers().await.is_empty());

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
        let (public, own) = (ip("203.0.113.1"), [ip("192.168.1.10"), ip("127.0.0.1"), ip("fe80::1")]);
        assert!(may_relay_to(public, public, &own), "the advertised address");
        assert!(may_relay_to(ip("192.168.1.10"), public, &own), "this host on its network");
        assert!(may_relay_to(ip("::ffff:192.168.1.10"), public, &own));
        assert!(!may_relay_to(ip("127.0.0.1"), public, &own), "its loopback services");
        assert!(!may_relay_to(ip("192.168.1.1"), public, &own), "the router");
        assert!(!may_relay_to(ip("198.51.100.7"), public, &own), "any host");
        assert!(!may_relay_to(ip("224.0.0.251"), public, &own), "multicast");
        let lo = ip("127.0.0.1");
        assert!(may_relay_to(lo, lo, &own), "loopback when that's what it advertises");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn relay_drops_packets_for_other_hosts() {
        // Listens on every address, advertises a public one: a peer on loopback isn't this host's
        // Galène, so nothing reaches it.
        let port = free_port();
        let ts = TurnServer::new(&format!("203.0.113.1:{port}"));
        ts.start_stop(false).await.unwrap();
        let server = &ts.ice_servers().await[0];
        let client = Client::new(ClientConfig {
            stun_serv_addr: String::new(),
            turn_serv_addr: format!("127.0.0.1:{port}"),
            username: server.username.clone(),
            password: server.credential.clone(),
            realm: String::new(),
            software: String::new(),
            rto_in_ms: 0,
            conn: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            vnet: None,
        })
        .await
        .unwrap();
        client.listen().await.unwrap();
        let relay = client.allocate().await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        relay.send_to(b"hello", peer.local_addr().unwrap()).await.unwrap();
        let mut buf = [0u8; 64];
        let got = tokio::time::timeout(Duration::from_millis(800), peer.recv_from(&mut buf)).await;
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
        Arc::new(TcpClientConn { local, peer, r: Mutex::new(r), w: Mutex::new(w) })
    }

    /// The TURN server closes its socket whenever an allocation ends: the TCP listener, which
    /// serves every client, must outlive that.
    #[tokio::test(flavor = "multi_thread")]
    async fn tcp_serves_clients_one_after_another() {
        let port = free_port();
        let ts = TurnServer::new(&format!("127.0.0.1:{port}"));
        ts.start().await.unwrap();
        let server = &ts.ice_servers().await[0];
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
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(stopped, "still listening after stop");
    }

    #[tokio::test(start_paused = true)]
    async fn silent_tcp_clients_are_dropped() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conn = TcpConn::new(listener).unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[0u8; 20]).await.unwrap(); // an empty STUN message: it is being served
        let mut buf = [0u8; 64];
        assert_eq!(conn.recv_from(&mut buf).await.unwrap().0, 20);
        assert_eq!(conn.writers.lock().unwrap().len(), 1);
        tokio::time::sleep(TCP_IDLE + Duration::from_secs(1)).await;
        assert_eq!(client.read(&mut buf).await.unwrap(), 0, "not closed by the server");
        assert!(conn.writers.lock().unwrap().is_empty());
    }
}
