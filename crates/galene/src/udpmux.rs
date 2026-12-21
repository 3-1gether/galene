//! Single-port UDP mode (`-udp-range 8443`, Galène's `UDPMux`).
//!
//! webrtc-rs binds one socket per connection and keys its candidates on that socket's
//! port, so the mux sits in front: each connection listens on a private loopback port (so
//! it cannot reach peers except through the mux), its loopback candidate is replaced by
//! the host's interface addresses with the shared port, and the shared socket routes each
//! remote address to its connection by the ICE username of its first STUN request, then
//! relays both ways through a per-remote proxy socket.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use std::{io, str};

use parking_lot::Mutex;
use rtc::shared::ifaces;
use tokio::net::UdpSocket;
use tokio::time;

const IDLE: Duration = Duration::from_secs(60);

/// The shared UDP socket of single-port mode, and the routes from it to the connections'
/// private ports.
pub struct UdpMux {
    socket: Arc<UdpSocket>,
    port: u16,
    /// The addresses advertised in host candidates.
    ips: Vec<IpAddr>,
    /// Local ICE ufrag → the connection's private loopback port.
    ufrags: Mutex<HashMap<String, u16>>,
    /// Remote address → proxy socket talking to the connection.
    peers: Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>,
}

static MUX: OnceLock<Arc<UdpMux>> = OnceLock::new();

/// The mux, once [`start`] has made it; `None` if single-port mode is off.
pub fn get() -> Option<&'static Arc<UdpMux>> {
    MUX.get()
}

/// Starts single-port mode on UDP `port`, all addresses, IPv4 and IPv6.
///
/// Host candidates will carry the host's interface addresses, read now (but loopback and
/// link-local ones), or 127.0.0.1 if it has none. Only the first call makes the mux that
/// [`get`] returns.
///
/// # Errors
///
/// If the port can't be bound.
pub async fn start(port: u16) -> io::Result<()> {
    // [::] is dual-stack on Linux: IPv4 peers show up as ::ffff:a.b.c.d.
    let socket = Arc::new(UdpSocket::bind(("::", port)).await?);
    // shortcut: interfaces are read once at startup; restart after an address change.
    let mut ips: Vec<IpAddr> = ifaces::ifaces()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| i.addr.map(|a| a.ip()))
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified() && !is_link_local(ip))
        .collect();
    ips.dedup();
    if ips.is_empty() {
        ips.push(Ipv4Addr::LOCALHOST.into());
    }
    let mux = Arc::new(UdpMux {
        socket,
        port,
        ips,
        ufrags: Mutex::default(),
        peers: Mutex::default(),
    });
    let _ = MUX.set(mux.clone());
    tokio::spawn(mux.run());
    Ok(())
}

fn is_link_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    }
}

/// The local ufrag of a STUN binding request ("local:remote" in USERNAME).
fn stun_local_ufrag(b: &[u8]) -> Option<&str> {
    if b.len() < 20 || b[0] & 0xc0 != 0 || b[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return None;
    }
    let mut i = 20;
    while i + 4 <= b.len() {
        let typ = u16::from_be_bytes([b[i], b[i + 1]]);
        let len = usize::from(u16::from_be_bytes([b[i + 2], b[i + 3]]));
        let value = b.get(i + 4..i + 4 + len)?;
        if typ == 0x0006 {
            return str::from_utf8(value).ok()?.split(':').next();
        }
        i += 4 + len.div_ceil(4) * 4;
    }
    None
}

/// The ICE username fragment (`a=ice-ufrag`) of an SDP.
#[must_use]
pub fn sdp_username_fragment(sdp: &str) -> Option<&str> {
    sdp.lines()
        .find_map(|l| l.trim_end().strip_prefix("a=ice-ufrag:"))
}

impl UdpMux {
    async fn run(self: Arc<Self>) {
        let mut buf = vec![0u8; 2048];
        loop {
            let Ok((n, from)) = self.socket.recv_from(&mut buf).await else {
                continue;
            };
            let known = self.peers.lock().get(&from).cloned();
            let proxy = match known {
                Some(p) => p,
                None => match self.connect(from, &buf[..n]).await {
                    Some(p) => p,
                    None => continue,
                },
            };
            let _ = proxy.send(&buf[..n]).await;
        }
    }

    /// A new remote: find its connection from the STUN username and start relaying.
    async fn connect(self: &Arc<Self>, from: SocketAddr, first: &[u8]) -> Option<Arc<UdpSocket>> {
        let ufrag = stun_local_ufrag(first)?;
        let port = *self.ufrags.lock().get(ufrag)?;
        let proxy = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.ok()?);
        proxy.connect((Ipv4Addr::LOCALHOST, port)).await.ok()?;
        self.peers.lock().insert(from, proxy.clone());
        let me = self.clone();
        let p = proxy.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok(Ok(n)) = time::timeout(IDLE, p.recv(&mut buf)).await {
                let _ = me.socket.send_to(&buf[..n], from).await;
            }
            me.peers.lock().remove(&from);
        });
        Some(proxy)
    }

    /// Routes STUN requests for `ufrag` to the connection on `port`.
    pub fn register(&self, ufrag: &str, port: u16) {
        self.ufrags.lock().insert(ufrag.to_owned(), port);
    }

    /// Forgets the routes to the connection on `port`, once it is closed.
    pub fn unregister(&self, port: u16) {
        self.ufrags.lock().retain(|_, p| *p != port);
    }

    /// Our loopback host candidate becomes one candidate per interface address on the
    /// shared port; anything else is left alone.
    pub fn rewrite_candidate(&self, candidate: &str, port: u16) -> Vec<String> {
        let f: Vec<&str> = candidate.split(' ').collect();
        // candidate:<foundation> <component> <transport> <priority> <address> <port> typ host ...
        let ours = f.len() >= 8
            && f[2].eq_ignore_ascii_case("udp")
            && f[5] == port.to_string()
            && f[7] == "host";
        if !ours {
            return vec![candidate.to_owned()];
        }
        self.ips
            .iter()
            .enumerate()
            .map(|(i, ip)| {
                let mut g: Vec<String> = f.iter().map(ToString::to_string).collect();
                g[0] = format!("{}{i}", f[0]);
                g[4] = ip.to_string();
                g[5] = self.port.to_string();
                g.join(" ")
            })
            .collect()
    }

    /// Rewrites the candidates inside an SDP.
    pub fn rewrite_sdp(&self, sdp: &str, port: u16) -> String {
        let mut out = String::with_capacity(sdp.len());
        for line in sdp.split_inclusive('\n') {
            match line.strip_prefix("a=") {
                Some(c) if c.starts_with("candidate:") => {
                    let end = &line[line.trim_end().len()..];
                    for c in self.rewrite_candidate(c.trim_end(), port) {
                        out.push_str("a=");
                        out.push_str(&c);
                        out.push_str(end);
                    }
                }
                _ => out.push_str(line),
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net;

    #[tokio::test]
    async fn routes_by_ufrag_and_rewrites_candidates() {
        // A fake "connection" on a private loopback port, and the mux on another.
        let pc = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pc_port = pc.local_addr().unwrap().port();
        let shared = net::UdpSocket::bind("[::]:0").unwrap();
        let mux_port = shared.local_addr().unwrap().port();
        drop(shared);
        start(mux_port).await.unwrap();
        let mux = get().unwrap();

        let cand = format!("candidate:1 1 udp 2130706431 127.0.0.1 {pc_port} typ host");
        let out = mux.rewrite_candidate(&cand, pc_port);
        assert_eq!(out.len(), mux.ips.len());
        assert!(
            out.iter()
                .all(
                    |c| c.contains(&format!(" {mux_port} typ host")) && !c.contains("127.0.0.1")
                        || mux.ips == [IpAddr::from(Ipv4Addr::LOCALHOST)]
                )
        );
        let relay = format!("candidate:2 1 udp 1 10.0.0.1 {pc_port} typ relay");
        assert_eq!(mux.rewrite_candidate(&relay, pc_port), vec![relay]);
        mux.register("srv", pc_port);

        // A STUN binding request with USERNAME "srv:cli".
        let mut stun = vec![0, 1, 0, 12, 0x21, 0x12, 0xa4, 0x42];
        stun.extend_from_slice(&[7; 12]);
        stun.extend_from_slice(&[0, 6, 0, 7]);
        stun.extend_from_slice(b"srv:cli\0");
        assert_eq!(stun_local_ufrag(&stun), Some("srv"));

        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        remote
            .send_to(&stun, ("127.0.0.1", mux_port))
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let (n, proxy) = time::timeout(Duration::from_secs(2), pc.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], &stun[..]);
        pc.send_to(b"reply", proxy).await.unwrap();
        let (n, from) = time::timeout(Duration::from_secs(2), remote.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"reply");
        assert_eq!(from.port(), mux_port);

        let sdp = format!("v=0\r\na=ice-ufrag:srv\r\na={cand}\r\n");
        assert_eq!(sdp_username_fragment(&sdp), Some("srv"));
        assert_eq!(
            mux.rewrite_sdp(&sdp, pc_port)
                .matches(&format!(" {mux_port} typ host\r\n"))
                .count(),
            mux.ips.len()
        );
    }
}
