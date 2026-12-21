//! Port of Galène's `ice.RelayTest`.

use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{future, io};

use async_trait::async_trait;
use tokio::sync::mpsc;
use tokio::time;
use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::error::Error;
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder,
    RTCIceCandidateInit, RTCIceServer, RTCIceTransportPolicy, RTCPeerConnectionIceEvent,
    SettingEngineBuilder,
};

use crate::{CredentialType, Holder, IceConfig};

struct Handler {
    candidates: mpsc::UnboundedSender<RTCIceCandidateInit>,
    messages: mpsc::UnboundedSender<()>,
}

#[async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        if let Ok(c) = event.candidate.to_json() {
            let _ = self.candidates.send(c);
        }
    }

    async fn on_data_channel(&self, dc: Arc<dyn DataChannel>) {
        let messages = self.messages.clone();
        tokio::spawn(async move {
            while let Some(event) = dc.poll().await {
                if let DataChannelEvent::OnMessage(_) = event {
                    let _ = messages.send(());
                }
            }
        });
    }
}

async fn forward(
    mut candidates: mpsc::UnboundedReceiver<RTCIceCandidateInit>,
    pc: &impl PeerConnection,
) {
    while let Some(c) = candidates.recv().await {
        let _ = pc.add_ice_candidate(c).await;
    }
    future::pending().await
}

impl IceConfig {
    /// Checks that the configured TURN servers work by connecting two
    /// local peer connections, one of them relay-only, and sending a
    /// message over a data channel (Galène's `RelayTest`).  Returns the
    /// one-way delay. It takes up to `timeout`, and needs the network to
    /// reach the TURN servers.
    ///
    /// # Errors
    ///
    /// An error of kind [`io::ErrorKind::TimedOut`] if no message got through
    /// within `timeout`, as always without a TURN server that takes a
    /// password; another one if a peer connection can't be made or
    /// negotiated, or the data channel closes.
    pub async fn relay_test(&self, timeout: Duration) -> io::Result<Duration> {
        let mut servers = self.servers().await;
        servers.extend(self.turn_server().credential(Holder::Server));
        let servers: Vec<RTCIceServer> = servers
            .into_iter()
            .filter(|s| s.credential_type == CredentialType::Password)
            .map(|s| RTCIceServer {
                urls: s.urls,
                username: s.username,
                credential: s.credential,
            })
            .collect();
        // pion accepts relay-only without TURN servers, gathers no candidates
        // and times out; webrtc-rs refuses to build it, so do as pion does.
        let has_turn = servers
            .iter()
            .flat_map(|s| &s.urls)
            .any(|u| u.starts_with("turn:") || u.starts_with("turns:"));
        if !has_turn {
            time::sleep(timeout).await;
            return Err(io::ErrorKind::TimedOut.into());
        }
        let (c1tx, c1rx) = mpsc::unbounded_channel();
        let (c2tx, c2rx) = mpsc::unbounded_channel();
        let (mtx, mut mrx) = mpsc::unbounded_channel();
        let build = |policy, candidates| {
            let configuration = RTCConfigurationBuilder::new()
                .with_ice_servers(servers.clone())
                .with_ice_transport_policy(policy)
                .build();
            let settings = SettingEngineBuilder::new()
                .with_host_acceptance_min_wait(Some(Duration::ZERO))
                .with_srflx_acceptance_min_wait(Some(Duration::ZERO))
                .with_prflx_acceptance_min_wait(Some(Duration::ZERO))
                .with_relay_acceptance_min_wait(Some(Duration::ZERO))
                .build();
            PeerConnectionBuilder::new()
                .with_configuration(configuration)
                .with_setting_engine(settings)
                .with_handler(Arc::new(Handler {
                    candidates,
                    messages: mtx.clone(),
                }))
                .with_udp_addrs(vec!["0.0.0.0:0"])
                .build()
        };
        let pc1 = build(RTCIceTransportPolicy::Relay, c1tx)
            .await
            .map_err(io::Error::other)?;
        let pc2 = build(self.transport_policy().into(), c2tx)
            .await
            .map_err(io::Error::other)?;

        let result = async {
            let d1 = pc1.create_data_channel("loopback", None).await?;
            let offer = pc1.create_offer(None).await?;
            pc1.set_local_description(offer).await?;
            if let Some(offer) = pc1.local_description().await {
                pc2.set_remote_description(offer).await?;
            }
            let answer = pc2.create_answer(None).await?;
            pc2.set_local_description(answer).await?;
            if let Some(answer) = pc2.local_description().await {
                pc1.set_remote_description(answer).await?;
            }
            Ok::<_, Error>(d1)
        }
        .await
        .map_err(io::Error::other);

        let result = match result {
            Err(e) => Err(e),
            Ok(d1) => {
                let exchange = async {
                    while let Some(event) = d1.poll().await {
                        if let DataChannelEvent::OnOpen = event {
                            let sent = Instant::now();
                            d1.send_text("loopback").await.map_err(io::Error::other)?;
                            mrx.recv().await;
                            return Ok(sent.elapsed());
                        }
                    }
                    Err(io::Error::other("data channel closed"))
                };
                let run = async {
                    tokio::select! {
                        _ = forward(c1rx, &pc2) => unreachable!(),
                        _ = forward(c2rx, &pc1) => unreachable!(),
                        r = exchange => r,
                    }
                };
                time::timeout(timeout, run)
                    .await
                    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            }
        };
        let _ = pc1.close().await;
        let _ = pc2.close().await;
        result
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::TransportPolicy;
    use std::net::UdpSocket;

    #[tokio::test(flavor = "multi_thread")]
    async fn relay_test_without_servers_fails() {
        // no TURN server: times out, as with pion
        let ice = IceConfig::new(Path::new("/tmp/no/such/dir"), "", TransportPolicy::All);
        assert!(ice.relay_test(Duration::from_millis(200)).await.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn relay_test_through_builtin_server() {
        let port = UdpSocket::bind("0.0.0.0:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let ice = IceConfig::new(
            Path::new("/tmp/no/such/dir"),
            &format!("127.0.0.1:{port}"),
            TransportPolicy::All,
        );
        let d = ice.relay_test(Duration::from_secs(10)).await;
        ice.turn_server().stop().await.unwrap();
        assert!(d.unwrap() < Duration::from_secs(10));
    }
}
