//! The media plane: peer connections, and the RTP forwarding between them.
//!
//! As in Galène, every stream has its own `PeerConnection`: an *up* connection carries what a
//! client publishes (the client offers, we answer), a *down* connection carries one published
//! stream to one subscriber (we offer).

use std::collections::{HashMap, HashSet, VecDeque};
use std::mem;
use std::net::UdpSocket;
use std::ops::RangeInclusive;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
use std::sync::{Arc, LazyLock, OnceLock, Weak};
use std::time::{Duration, Instant};

use galene_ice::TransportPolicy;
use galene_rtputil::codecs::{self, Flags};
use galene_rtputil::packetmap;
use parking_lot::Mutex;
use rtc::interceptor::{
    Attribute, Interceptor, NackGeneratorBuilder, NackResponderBuilder, Packet, Slot, StreamInfo,
    TaggedPacket,
};
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::RTCOfferOptions;
use rtc::peer_connection::configuration::interceptor_registry;
use rtc::rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtc::rtcp::payload_feedbacks::receiver_estimated_maximum_bitrate::ReceiverEstimatedMaximumBitrate;
use rtc::rtcp::receiver_report::ReceiverReport;
use rtc::rtcp::sender_report::SenderReport;
use rtc::rtp::extension::abs_send_time_extension::AbsSendTimeExtension;
use rtc::rtp_transceiver::rtp_sender::{
    RTCPFeedback, RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters,
    RTCRtpEncodingParameters, RTCRtpHeaderExtensionCapability, RtpCodecKind,
};
use rtc::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtc::sansio::Protocol;
use rtc::sdp::extmap::ABS_SEND_TIME_URI;
use rtc::shared::marshal::Marshal;
use rtc::{rtcp, rtp};
use tokio::sync::{Notify, broadcast, watch};
use tokio::task::JoinHandle;
use tokio::time;
use webrtc::error::{Error, Result};
use webrtc::media_stream::track_local::static_rtp::TrackLocalStaticRTP;
use webrtc::media_stream::track_local::{TrackLocal, TrackLocalEvent};
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::peer_connection::{
    MediaEngine, PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler,
    RTCConfigurationBuilder, RTCIceCandidateInit, RTCIceConnectionState, RTCIceGatheringState,
    RTCIceServer, RTCPeerConnectionIceEvent, RTCPeerConnectionState, RTCSessionDescription,
    Registry,
};
use webrtc::rtp_transceiver::RtpSender;

use crate::udpmux;

/// The bitrate asked of a publisher for its low simulcast layer (`l`), in bits per second.
pub const LOW_BITRATE: u64 = 100 * 1024;
/// The least bitrate asked of a publisher for a video track, whatever its subscribers can take,
/// in bits per second.
pub const MIN_BITRATE: u64 = LOW_BITRATE * 2;
/// The most bitrate asked of a publisher for a whole stream, in bits per second.
pub const MAX_BITRATE: u64 = 1024 * 1024 * 1024;
const REPORT_TIMEOUT: Duration = Duration::from_secs(30);
const KEYFRAME_INTERVAL: Duration = Duration::from_millis(300);
/// Media sections a published stream may have; a camera has two. webrtc keeps a transceiver
/// (some 12 kB) for each, so without a limit one offer could take tens of megabytes. Go has none.
const MAX_SECTIONS: usize = 16;
/// A browser's ICE candidate is a line of a hundred bytes or so, one of a handful. rtc keeps up to
/// 256 a connection however long they are, and a connection waiting for its answer keeps all that
/// come: without limits, whatever a client sends. Go has none.
const MAX_CANDIDATE_LEN: usize = 1024;
const MAX_PENDING_CANDIDATES: usize = 64;
/// A browser's offer or answer for a camera is some 5 kB in 160 lines, none near a kilobyte.
/// webrtc keeps what it parses of one for the connection's life, some twenty times the text when
/// lines are short, and the candidates in it among its 256. Go has none.
const MAX_SDP_LEN: usize = 32 * 1024;
const MAX_SDP_LINES: usize = 1024;

static NEXT_SSRC: AtomicU32 = AtomicU32::new(0x6761_0000);

/// Everything a peer connection needs from the server and the group.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct PeerConnectionConfig {
    /// The codecs to negotiate, by Galène's names (`vp8`, `opus`, ...); empty for VP8 and Opus.
    pub codecs: Vec<String>,
    /// The ICE servers the connection may use, with the server's own TURN credential.
    pub ice_servers: Vec<RTCIceServer>,
    /// `Relay` to use TURN relays only (`-relay-only`), which also keeps the connection off the
    /// single-port mux.
    pub transport_policy: TransportPolicy,
    /// The UDP ports to choose from, one per connection; any if `None`.
    pub udp_ports: Option<RangeInclusive<u16>>,
}

/// What a connection tells its owner (the client session).
#[non_exhaustive]
pub enum PeerConnectionEvent {
    /// A local ICE candidate, for the client (Galène's `ice` message).
    Ice {
        /// The id of the stream the connection carries.
        id: String,
        /// The candidate, as the browser's `RTCIceCandidateInit`.
        candidate: RTCIceCandidateInit,
    },
    /// ICE failed: a down connection restarts it, a client renegotiates an up one.
    Failed {
        /// The id of the stream the connection carries.
        id: String,
    },
}

/// Where a connection's events go. It is called from the connection's tasks, so it returns at
/// once.
pub type EventSink = Arc<dyn Fn(PeerConnectionEvent) + Send + Sync>;

// ---------- codecs (group/group.go) ----------

pub(crate) fn fmtp_value<'fmtp>(fmtp: &'fmtp str, key: &str) -> &'fmtp str {
    fmtp.split(';')
        .find_map(|f| f.trim().strip_prefix(key)?.strip_prefix('='))
        .unwrap_or("")
}

/// Galène's fixed payload type for the codec `mime` with the format parameters `fmtp`, so that
/// every leg uses the same numbers; `None` for a codec Galène doesn't forward.
///
/// # Examples
///
/// ```
/// use galene::media::codec_payload_type;
///
/// assert_eq!(codec_payload_type("video/VP8", ""), Some(96));
/// assert_eq!(codec_payload_type("video/VP9", "profile-id=2"), Some(100));
/// assert_eq!(codec_payload_type("video/H264", "profile-level-id=42e01f"), Some(108));
/// assert_eq!(codec_payload_type("video/H265", ""), None);
/// ```
#[must_use]
pub fn codec_payload_type(mime: &str, fmtp: &str) -> Option<u8> {
    match mime.to_ascii_lowercase().as_str() {
        "video/vp8" => Some(96),
        "video/vp9" => match fmtp_value(fmtp, "profile-id") {
            "" | "0" => Some(98),
            "2" => Some(100),
            _ => None,
        },
        "video/av1" => Some(35),
        "video/h264" => match fmtp_value(fmtp, "profile-level-id") {
            "" => Some(102),
            p if p.len() < 4 => None,
            p => match p[..4].to_ascii_lowercase().as_str() {
                "4200" => Some(102),
                "42e0" => Some(108),
                _ => None,
            },
        },
        "audio/opus" => Some(111),
        "audio/red" => Some(63),
        "audio/g722" => Some(9),
        "audio/pcmu" => Some(0),
        "audio/pcma" => Some(8),
        _ => None,
    }
}

fn feedback(kind: RtpCodecKind) -> Vec<RTCPFeedback> {
    if kind != RtpCodecKind::Video {
        return vec![];
    }
    [
        ("goog-remb", ""),
        ("nack", ""),
        ("nack", "pli"),
        ("ccm", "fir"),
    ]
    .into_iter()
    .map(|(typ, parameter)| RTCPFeedback {
        typ: typ.into(),
        parameter: parameter.into(),
    })
    .collect()
}

pub(crate) fn codecs_from_name(name: &str) -> Vec<RTCRtpCodec> {
    let c = |mime: &str, clock_rate, channels, fmtp: &str| RTCRtpCodec {
        mime_type: mime.into(),
        clock_rate,
        channels,
        sdp_fmtp_line: fmtp.into(),
        rtcp_feedback: feedback(if mime.starts_with("video/") {
            RtpCodecKind::Video
        } else {
            RtpCodecKind::Audio
        }),
    };
    match name {
        "vp8" => vec![c("video/VP8", 90000, 0, "")],
        "vp9" => vec![
            c("video/VP9", 90000, 0, "profile-id=0"),
            c("video/VP9", 90000, 0, "profile-id=2"),
        ],
        "av1" => vec![c("video/AV1", 90000, 0, "")],
        "h264" => vec![c(
            "video/H264",
            90000,
            0,
            "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f",
        )],
        "opus" => vec![c(
            "audio/opus",
            48000,
            2,
            "minptime=10;useinbandfec=1;stereo=1;sprop-stereo=1",
        )],
        // Audio redundancy (RFC 2198): each packet also carries the previous Opus frame (111), so
        // speech survives heavy loss. Not a Galène codec name; listed before "opus" to be preferred.
        "red" => vec![c("audio/red", 48000, 2, "111/111")],
        "g722" => vec![c("audio/G722", 8000, 1, "")],
        "pcmu" => vec![c("audio/PCMU", 8000, 1, "")],
        "pcma" => vec![c("audio/PCMA", 8000, 1, "")],
        _ => vec![],
    }
}

pub(crate) fn media_engine(names: &[String]) -> Result<MediaEngine> {
    let default = ["vp8".to_string(), "opus".to_string()];
    let names = if names.is_empty() {
        &default[..]
    } else {
        names
    };
    let mut m = MediaEngine::default();
    for name in names {
        for codec in codecs_from_name(name) {
            let Some(payload_type) = codec_payload_type(&codec.mime_type, &codec.sdp_fmtp_line)
            else {
                continue;
            };
            let kind = if codec.mime_type.starts_with("audio/") {
                RtpCodecKind::Audio
            } else {
                RtpCodecKind::Video
            };
            m.register_codec(
                RTCRtpCodecParameters {
                    rtp_codec: codec,
                    payload_type,
                },
                kind,
            )?;
        }
    }
    interceptor_registry::configure_simulcast_extension_headers(&mut m)?;
    Ok(m)
}

// ---------- RTCP to the application ----------

/// Hands keyframe requests, REMB and reports to the application; inbound RTCP otherwise
/// stops at the end of the interceptor chain.
struct RtcpToApp {
    read: VecDeque<TaggedPacket>,
    write: VecDeque<TaggedPacket>,
}

fn wanted_rtcp(p: &dyn rtcp::Packet) -> bool {
    let a = p.as_any();
    a.is::<PictureLossIndication>()
        || a.is::<FullIntraRequest>()
        || a.is::<ReceiverEstimatedMaximumBitrate>()
        || a.is::<ReceiverReport>()
        || a.is::<SenderReport>()
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for RtcpToApp {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, mut msg: TaggedPacket) -> Result<()> {
        if let Packet::Rtcp(packets) = &msg.message.packet {
            let keep: Vec<Box<dyn rtcp::Packet>> = packets
                .iter()
                .filter(|p| wanted_rtcp(p.as_ref()))
                .cloned()
                .collect();
            if keep.is_empty() {
                return Ok(());
            }
            msg.message.packet = Packet::Rtcp(keep);
            msg.message.add(Attribute::DeliverToApplication);
        }
        self.read.push_back(msg);
        Ok(())
    }
    fn poll_read(&mut self) -> Option<TaggedPacket> {
        self.read.pop_front()
    }
    fn handle_write(&mut self, msg: TaggedPacket) -> Result<()> {
        self.write.push_back(msg);
        Ok(())
    }
    fn poll_write(&mut self) -> Option<TaggedPacket> {
        self.write.pop_front()
    }
}

impl Interceptor for RtcpToApp {
    fn bind_local_stream(&mut self, _: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _: &StreamInfo) {}
}

/// What a receiver report says of a stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Reception {
    /// The fraction of packets lost, out of 256.
    pub fraction_lost: u8,
    /// The interarrival jitter, in RTP timestamp units.
    pub jitter: u32,
}

/// What the server last reported to a publisher about each of its streams (receiver reports),
/// by SSRC. For the stats.
#[derive(Clone, Debug, Default)]
pub struct Reports(Arc<Mutex<HashMap<u32, Reception>>>);

impl Reports {
    /// The last report about the stream `ssrc`.
    #[must_use]
    pub fn get(&self, ssrc: u32) -> Option<Reception> {
        self.0.lock().get(&ssrc).copied()
    }
}

/// Notes the receiver reports leaving for the publisher; everything passes through unchanged.
/// Below the report generator (`10_000`), which writes towards the wire.
struct ReportTap {
    reports: Reports,
    read: VecDeque<TaggedPacket>,
    write: VecDeque<TaggedPacket>,
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for ReportTap {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> Result<()> {
        self.read.push_back(msg);
        Ok(())
    }
    fn poll_read(&mut self) -> Option<TaggedPacket> {
        self.read.pop_front()
    }
    fn handle_write(&mut self, msg: TaggedPacket) -> Result<()> {
        if let Packet::Rtcp(packets) = &msg.message.packet {
            for p in packets {
                if let Some(rr) = p.as_any().downcast_ref::<ReceiverReport>() {
                    let mut reports = self.reports.0.lock();
                    for r in &rr.reports {
                        let reception = Reception {
                            fraction_lost: r.fraction_lost,
                            jitter: r.jitter,
                        };
                        reports.insert(r.ssrc, reception);
                    }
                }
            }
        }
        self.write.push_back(msg);
        Ok(())
    }
    fn poll_write(&mut self) -> Option<TaggedPacket> {
        self.write.pop_front()
    }
}

impl Interceptor for ReportTap {
    fn bind_local_stream(&mut self, _: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _: &StreamInfo) {}
}

/// Stamps every video packet with the time it leaves for the subscriber (abs-send-time), resent
/// ones too. Without it Chromium compares arrivals with the pictures' own times, takes a large
/// picture that was sent spread out for a slow link, and asks for less than the link carries.
struct SendTime {
    start: Instant,
    /// The extension's id for each stream sent (by SSRC) whose subscriber accepted it.
    ids: HashMap<u32, u8>,
    read: VecDeque<TaggedPacket>,
    write: VecDeque<TaggedPacket>,
}

impl SendTime {
    fn new() -> Self {
        SendTime {
            start: Instant::now(),
            ids: HashMap::new(),
            read: VecDeque::new(),
            write: VecDeque::new(),
        }
    }
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for SendTime {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> Result<()> {
        self.read.push_back(msg);
        Ok(())
    }
    fn poll_read(&mut self) -> Option<TaggedPacket> {
        self.read.pop_front()
    }
    fn handle_write(&mut self, mut msg: TaggedPacket) -> Result<()> {
        if let Packet::Rtp(p) = &mut msg.message.packet
            && let Some(&id) = self.ids.get(&p.header.ssrc)
        {
            let stamp = abs_send_time(self.start.elapsed()).marshal()?;
            p.header.set_extension(id, stamp.freeze())?;
        }
        self.write.push_back(msg);
        Ok(())
    }
    fn poll_write(&mut self) -> Option<TaggedPacket> {
        self.write.pop_front()
    }
}

impl Interceptor for SendTime {
    fn bind_local_stream(&mut self, info: &StreamInfo) {
        let accepted = info
            .rtp_header_extensions
            .iter()
            .find(|e| e.uri == ABS_SEND_TIME_URI);
        // An id above 14 would need the two-byte header form.
        if let Some(id) = accepted.and_then(|e| u8::try_from(e.id).ok())
            && (1..=14).contains(&id)
        {
            self.ids.insert(info.ssrc, id);
        }
    }
    fn unbind_local_stream(&mut self, info: &StreamInfo) {
        self.ids.remove(&info.ssrc);
    }
    fn bind_remote_stream(&mut self, _: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _: &StreamInfo) {}
}

/// The published tracks a subscriber's connection sends, by the SSRC sent, for [`CaptureTime`].
type Sources = Arc<Mutex<HashMap<u32, Weak<UpTrack>>>>;

/// Makes the sender reports for a subscriber say when the publisher captured what it receives, as
/// the publisher's own reports do; until the publisher's first, there are none. A browser plays
/// sound and picture together by these. rtc's say when each passed the server instead: when a
/// publisher's link gets slow its pictures wait longer than its sound, and the lips came late.
struct CaptureTime {
    sources: Sources,
    read: VecDeque<TaggedPacket>,
    write: VecDeque<TaggedPacket>,
}

impl CaptureTime {
    /// `report` with the publisher's clock, or None if that isn't known yet.
    fn correct(&self, report: &SenderReport) -> Option<SenderReport> {
        let source = self.sources.lock().get(&report.ssrc)?.upgrade()?;
        let offset = (*source.sender_report.lock())?;
        let (ntp, rtp) = offset.after(offset.received.elapsed(), source.codec.clock_rate);
        Some(SenderReport {
            ntp_time: ntp,
            rtp_time: rtp,
            ..report.clone()
        })
    }
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for CaptureTime {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> Result<()> {
        self.read.push_back(msg);
        Ok(())
    }
    fn poll_read(&mut self) -> Option<TaggedPacket> {
        self.read.pop_front()
    }
    fn handle_write(&mut self, mut msg: TaggedPacket) -> Result<()> {
        if let Packet::Rtcp(packets) = &mut msg.message.packet {
            packets.retain_mut(|p| {
                let Some(report) = p.as_any().downcast_ref::<SenderReport>() else {
                    return true;
                };
                let corrected = self.correct(report);
                let known = corrected.is_some();
                if let Some(report) = corrected {
                    *p = Box::new(report);
                }
                known
            });
            if packets.is_empty() {
                return Ok(());
            }
        }
        self.write.push_back(msg);
        Ok(())
    }
    fn poll_write(&mut self) -> Option<TaggedPacket> {
        self.write.pop_front()
    }
}

impl Interceptor for CaptureTime {
    fn bind_local_stream(&mut self, _: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _: &StreamInfo) {}
}

/// A time as abs-send-time has it: seconds in 24 bits, 18 of them the fraction, so it wraps
/// every 64 seconds. Only differences count, whatever the start.
fn abs_send_time(since: Duration) -> AbsSendTimeExtension {
    let fraction = (u64::from(since.subsec_nanos()) << 18) / 1_000_000_000;
    AbsSendTimeExtension {
        timestamp: ((since.as_secs() & 0x3F) << 18) | fraction,
    }
}

// ---------- PeerConnection construction ----------

/// rtc's `configure_nack` with a smaller send buffer. Its default keeps 1024 packets per sent
/// video track, close to a minute of video at low rates; 256 is still a second at 2.5 Mbit/s,
/// above the 128 packets Galène's cache usually holds.
fn configure_nack(registry: Registry, media: &mut MediaEngine) -> Registry {
    for parameter in ["", "pli"] {
        media.register_feedback(
            RTCPFeedback {
                typ: "nack".into(),
                parameter: parameter.into(),
            },
            RtpCodecKind::Video,
        );
    }
    registry
        .with(
            Slot::NackResponder,
            NackResponderBuilder::new().with_size(256).build(),
        )
        .with(Slot::NackGenerator, NackGeneratorBuilder::new().build())
}

struct Handler {
    id: String,
    sink: EventSink,
    /// Set once the connection is made; never for a down connection.
    up: Arc<OnceLock<Weak<UpConn>>>,
    /// Set once media can flow; until then webrtc takes packets to send and drops them.
    connected: Arc<AtomicBool>,
    gathered: watch::Sender<bool>,
    /// The connection's private UDP port when the single-port mux is on.
    mux_port: Option<u16>,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        if let Ok(candidate) = event.candidate.to_json() {
            if let (Some(mux), Some(port)) = (udpmux::get(), self.mux_port) {
                for c in mux.rewrite_candidate(&candidate.candidate, port) {
                    let candidate = RTCIceCandidateInit {
                        candidate: c,
                        ..candidate.clone()
                    };
                    (self.sink)(PeerConnectionEvent::Ice {
                        id: self.id.clone(),
                        candidate,
                    });
                }
                return;
            }
            (self.sink)(PeerConnectionEvent::Ice {
                id: self.id.clone(),
                candidate,
            });
        }
    }
    async fn on_ice_connection_state_change(&self, state: RTCIceConnectionState) {
        if state == RTCIceConnectionState::Failed {
            (self.sink)(PeerConnectionEvent::Failed {
                id: self.id.clone(),
            });
        }
    }
    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        if state == RTCPeerConnectionState::Connected {
            self.connected.store(true, Relaxed);
        }
    }
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            let _ = self.gathered.send(true);
        }
    }
    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        if let Some(up) = self.up.get().and_then(Weak::upgrade) {
            tokio::spawn(read_loop(up, track));
        }
    }
}

/// A connection's address behind the mux, and its port: loopback only, since the mux is its
/// sole way in and out.
fn mux_addrs() -> (Vec<String>, u16) {
    let port = UdpSocket::bind(("127.0.0.1", 0))
        .and_then(|s| s.local_addr())
        .map_or(0, |a| a.port());
    (vec![format!("127.0.0.1:{port}")], port)
}

/// Picks a UDP port in the configured range that is free right now.
fn udp_addrs(ports: Option<&RangeInclusive<u16>>) -> (Vec<String>, u16) {
    let port = match ports {
        None => 0,
        Some(ports) => {
            let (lo, hi) = (*ports.start(), *ports.end());
            let span = u32::from(hi - lo) + 1;
            let start = NEXT_SSRC.load(Relaxed) % span;
            // shortcut: probe-then-bind can race with another process; Galène's range mode has the same window.
            (0..span)
                .map(|i| lo + ((start + i) % span) as u16)
                .find(|p| UdpSocket::bind(("0.0.0.0", *p)).is_ok())
                .unwrap_or(0)
        }
    };
    (
        vec![format!("0.0.0.0:{port}"), format!("[::]:{port}")],
        port,
    )
}

/// Our side of an offer/answer as handed out: behind the mux, its ufrag is registered and
/// its candidates carry the shared port.
fn sdp_out(mux_port: Option<u16>, sdp: String) -> String {
    match (udpmux::get(), mux_port) {
        (Some(mux), Some(port)) => {
            if let Some(ufrag) = udpmux::sdp_username_fragment(&sdp) {
                mux.register(ufrag, port);
            }
            mux.rewrite_sdp(&sdp, port)
        }
        _ => sdp,
    }
}

fn mux_release(mux_port: Option<u16>) {
    if let (Some(mux), Some(port)) = (udpmux::get(), mux_port) {
        mux.unregister(port);
    }
}

/// Refuses an offer or answer bigger than a browser's (see [`MAX_SDP_LEN`]), before webrtc
/// parses it; no line may be longer than a candidate.
fn check_sdp(sdp: &str) -> Result<()> {
    if sdp.len() > MAX_SDP_LEN
        || sdp.lines().count() > MAX_SDP_LINES
        || sdp.lines().any(|l| l.len() > MAX_CANDIDATE_LEN)
    {
        return Err(Error::Other("session description too long".into()));
    }
    Ok(())
}

/// Refuses an offer bigger than a browser's, one with a section other than audio or video, or one
/// that would leave a stream with more than [`MAX_SECTIONS`] media sections, before anything is
/// made of it: webrtc creates a transceiver for each section whose mid it hasn't seen, and keeps
/// them all. `mids`: those of the stream's `have` transceivers.
fn check_offer(have: usize, mids: &[String], offer: &str) -> Result<()> {
    check_sdp(offer)?;
    // Each section's mid, the first as webrtc reads it; one without counts as new.
    let mut sections: Vec<Option<&str>> = vec![];
    for line in offer.lines().map(str::trim) {
        if let Some(media) = line.strip_prefix("m=") {
            // webrtc would answer data channels too (m=application), and keep up to 256 messages
            // on each channel nobody reads, which here is every one.
            if !matches!(media.split_whitespace().next(), Some("audio" | "video")) {
                return Err(Error::Other("only audio and video may be published".into()));
            }
            sections.push(None);
        } else if let (Some(mid), Some(last)) = (line.strip_prefix("a=mid:"), sections.last_mut())
            && last.is_none()
        {
            *last = Some(mid);
        }
    }
    let new = sections
        .iter()
        .filter(|m| !m.is_some_and(|m| mids.iter().any(|h| h == m)))
        .count();
    if have + new > MAX_SECTIONS {
        return Err(Error::Other("too many media sections".into()));
    }
    Ok(())
}

/// Refuses a candidate longer than a browser's, or one more than a connection waiting for its
/// answer keeps (it has `pending`).
fn check_candidate(c: &RTCIceCandidateInit, pending: usize) -> Result<()> {
    let len = c.candidate.len()
        + [&c.sdp_mid, &c.username_fragment, &c.url]
            .into_iter()
            .flatten()
            .map(String::len)
            .sum::<usize>();
    if len > MAX_CANDIDATE_LEN || pending >= MAX_PENDING_CANDIDATES {
        return Err(Error::Other("ICE candidate refused".into()));
    }
    Ok(())
}

/// Which way a connection carries media.
enum Direction {
    /// From a publisher, whose receiver reports are noted here.
    Up(Reports),
    /// To a subscriber, from these published tracks.
    Down(Sources),
}

/// A publisher's connection also reports packet arrivals (transport-cc) so the publisher's
/// delay-based congestion control lowers its bitrate before queues build up. A subscriber's
/// connection tells it when each packet left, for its browser's estimate of the link (see
/// [`SendTime`]), and when it was captured (see [`CaptureTime`]).
async fn new_peer_connection(
    cfg: &PeerConnectionConfig,
    mut handler: Handler,
    direction: Direction,
) -> Result<(Arc<dyn PeerConnection>, Option<u16>)> {
    // Relay-only connections must reach the TURN server themselves, so they skip the mux.
    let relay_only = cfg.transport_policy == TransportPolicy::Relay;
    let mux = udpmux::get().is_some() && !relay_only;
    let (addrs, port) = if mux {
        mux_addrs()
    } else {
        udp_addrs(cfg.udp_ports.as_ref())
    };
    let mux_port = (mux && port != 0).then_some(port);
    handler.mux_port = mux_port;
    let mut media = media_engine(&cfg.codecs)?;
    let mut registry =
        interceptor_registry::configure_rtcp_reports(configure_nack(Registry::new(), &mut media))
            .with(
                Slot::from(14_000),
                RtcpToApp {
                    read: VecDeque::new(),
                    write: VecDeque::new(),
                },
            );
    registry = match direction {
        Direction::Up(reports) => {
            interceptor_registry::configure_twcc_receiver_only(registry, &mut media)?.with(
                Slot::from(9_500),
                ReportTap {
                    reports,
                    read: VecDeque::new(),
                    write: VecDeque::new(),
                },
            )
        }
        Direction::Down(sources) => {
            media.register_header_extension(
                RTCRtpHeaderExtensionCapability {
                    uri: ABS_SEND_TIME_URI.to_owned(),
                },
                RtpCodecKind::Video,
                None,
            )?;
            registry
                // Below the report generator (11_000), which writes towards the network.
                .with(
                    Slot::from(10_500),
                    CaptureTime {
                        sources,
                        read: VecDeque::new(),
                        write: VecDeque::new(),
                    },
                )
                // Next to the network, below the NACK responder (4_000), so that resent packets
                // get the time they are resent.
                .with(Slot::from(1_500), SendTime::new())
        }
    };
    let mut config = RTCConfigurationBuilder::new().with_ice_servers(cfg.ice_servers.clone());
    if relay_only {
        config = config.with_ice_transport_policy(cfg.transport_policy.into());
    }
    let pc = PeerConnectionBuilder::new()
        .with_configuration(config.build())
        .with_media_engine(media)
        .with_interceptor_registry(registry)
        .with_handler(Arc::new(handler))
        .with_udp_addrs(addrs)
        .build()
        .await?;
    Ok((Arc::new(pc), mux_port))
}

// ---------- rates ----------

#[derive(Default)]
struct Timed(Mutex<Option<(u64, Instant)>>);

impl Timed {
    fn set(&self, v: u64) {
        *self.0.lock() = Some((v, Instant::now()));
    }
    /// The value, or `u64::MAX` if there has been no report recently (bitrate.Get in Go).
    fn get(&self) -> u64 {
        match *self.0.lock() {
            Some((v, t)) if t.elapsed() <= REPORT_TIMEOUT => v,
            _ => u64::MAX,
        }
    }
}

/// Bytes per second over roughly the last second.
#[derive(Default)]
pub struct RateEstimator(Mutex<Rate>);

#[derive(Default)]
struct Rate {
    /// When the current interval started.
    start: Option<Instant>,
    /// Bytes so far in the current interval.
    bytes: u64,
    /// Bytes per second in the last one.
    rate: u64,
}

impl RateEstimator {
    /// Counts `bytes` (of RTP payload) received or sent now.
    pub fn accumulate(&self, bytes: usize) {
        let mut s = self.0.lock();
        let now = Instant::now();
        let start = *s.start.get_or_insert(now);
        let elapsed = now.duration_since(start);
        if elapsed >= Duration::from_secs(1) {
            s.rate = (s.bytes as f64 / elapsed.as_secs_f64()) as u64;
            (s.start, s.bytes) = (Some(now), 0);
        }
        s.bytes += bytes as u64;
    }
    /// The rate, in bytes per second, over the last interval of a second or so; 0 if nothing was
    /// counted for two seconds.
    pub fn estimate(&self) -> u64 {
        let s = self.0.lock();
        match s.start {
            Some(t) if t.elapsed() < Duration::from_secs(2) => s.rate,
            _ => 0,
        }
    }
}

/// Saturating addition (sadd in Go).
fn sadd(x: u64, y: u64) -> u64 {
    x.saturating_add(y)
}

/// The layers of a down track (layerInfo in Go).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LayerInfo {
    /// The spatial layer forwarded now.
    pub sid: u8,
    /// The spatial layer to switch to, when the stream allows it (a keyframe).
    pub wanted_sid: u8,
    /// The highest spatial layer seen.
    pub max_sid: u8,
    /// The temporal layer forwarded now.
    pub tid: u8,
    /// The temporal layer to switch to, when the stream allows it (a sync point).
    pub wanted_tid: u8,
    /// The highest temporal layer seen.
    pub max_tid: u8,
    /// Whether only the lowest spatial layer is forwarded ([`SpatialLayers::Lowest`]).
    pub limit_sid: bool,
}

/// Per-subscriber feedback for one forwarded track (the shared state of rtpDownTrack in Go).
#[derive(Default)]
pub struct DownStats {
    /// Loss-based estimate.
    max_bitrate: Timed,
    max_remb_bitrate: Timed,
    /// A shared screen: the subscriber's own estimate doesn't limit it (see `bitrate_limit`).
    screen: bool,
    /// The rate sent to the subscriber.
    pub rate: RateEstimator,
    /// The subscriber's last receiver report.
    pub reception: Mutex<Reception>,
    rtt: AtomicU64,
    sr: AtomicU64,
    sr_ntp: AtomicU64,
    remote_ntp: AtomicU64,
    remote_rtp: AtomicU32,
    layer_info: AtomicU32,
}

/// What a subscriber can take of a track, and the layers it gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BitrateLimit {
    /// In bits per second.
    pub bitrate: u64,
    /// The current spatial layer.
    pub sid: u8,
    /// The current temporal layer.
    pub tid: u8,
}

impl DownStats {
    /// The bitrate the subscriber can take, and the current spatial and temporal layers
    /// (rtpDownTrack.GetMaxBitrate in Go).
    #[must_use]
    pub fn bitrate_limit(&self) -> BitrateLimit {
        let layer = self.layer_info();
        let mut r = self.max_bitrate.get();
        if r == u64::MAX {
            r = 512 * 1024;
        }
        // A browser's estimate follows what it receives, and a screen sends next to nothing
        // while it is still: taken as a limit, it held every change of a shared screen to
        // MIN_BITRATE on any link (two frames a second, two seconds late). Loss still limits it.
        let rr = self.max_remb_bitrate.get();
        if !self.screen && rr != 0 && rr < r {
            r = rr;
        }
        BitrateLimit {
            bitrate: r,
            sid: layer.sid,
            tid: layer.tid,
        }
    }

    /// [`bitrate_limit`](Self::bitrate_limit) as a tuple.
    #[deprecated(since = "0.4.0", note = "use `bitrate_limit`, whose fields are named")]
    #[must_use]
    pub fn get_max_bitrate(&self) -> (u64, u8, u8) {
        let limit = self.bitrate_limit();
        (limit.bitrate, limit.sid, limit.tid)
    }

    /// The layers forwarded to the subscriber, as its packets were last processed.
    #[must_use]
    pub fn layer_info(&self) -> LayerInfo {
        let info = self.layer_info.load(Relaxed);
        LayerInfo {
            sid: (info & 0xF) as u8,
            wanted_sid: ((info >> 4) & 0xF) as u8,
            max_sid: ((info >> 8) & 0xF) as u8,
            limit_sid: ((info >> 12) & 1) != 0,
            tid: ((info >> 16) & 0xF) as u8,
            wanted_tid: ((info >> 20) & 0xF) as u8,
            max_tid: ((info >> 24) & 0xF) as u8,
        }
    }

    /// The layers forwarded; see [`layer_info`](Self::layer_info).
    #[deprecated(since = "0.4.0", note = "use `layer_info`")]
    #[must_use]
    pub fn get_layer_info(&self) -> LayerInfo {
        self.layer_info()
    }

    /// Stores the layers forwarded; each layer number keeps its low four bits.
    pub fn set_layer_info(&self, info: LayerInfo) {
        let l = if info.limit_sid { 1 << 12 } else { 0 };
        self.layer_info.store(
            u32::from(info.sid & 0xF)
                | u32::from(info.wanted_sid & 0xF) << 4
                | u32::from(info.max_sid & 0xF) << 8
                | l
                | u32::from(info.tid & 0xF) << 16
                | u32::from(info.wanted_tid & 0xF) << 20
                | u32::from(info.max_tid & 0xF) << 24,
            Relaxed,
        );
    }

    /// Loss-based estimate from receiver reports (rtpDownTrack.updateRate in Go).
    fn update_rate(&self, loss: u8) {
        const MIN: u64 = 9600;
        const INIT: u64 = 512 * 1000;
        const MAX: u64 = 1 << 30;
        let mut rate = self.max_bitrate.get();
        if !(MIN..=MAX).contains(&rate) {
            rate = INIT;
        }
        if loss < 5 {
            if 8 * self.rate.estimate() >= rate * 3 / 4 {
                rate = (rate * 269 / 256).min(MAX);
            }
        } else if loss > 25 {
            rate = (rate * (512 - u64::from(loss)) / 512).max(MIN);
        }
        self.max_bitrate.set(rate);
    }
}

// shortcut: Galène sends its own sender reports to subscribers and derives the RTT from
// them with these; here the rtc interceptor sends sender reports, so nothing uses them yet.
// Galène's test calls them by their Go names.
#[allow(
    dead_code,
    reason = "nothing reads the time offset yet: see the shortcut above"
)]
impl DownStats {
    pub(crate) fn set_time_offset(&self, ntp: u64, rtp: u32) {
        self.remote_ntp.store(ntp, Relaxed);
        self.remote_rtp.store(rtp, Relaxed);
    }

    pub(crate) fn get_time_offset(&self) -> (u64, u32) {
        (self.remote_ntp.load(Relaxed), self.remote_rtp.load(Relaxed))
    }

    pub(crate) fn get_rtt(&self) -> u64 {
        self.rtt.load(Relaxed)
    }

    pub(crate) fn set_rtt(&self, rtt: u64) {
        self.rtt.store(rtt, Relaxed);
    }

    pub(crate) fn get_sr_time(&self) -> (u64, u64) {
        (self.sr.load(Relaxed), self.sr_ntp.load(Relaxed))
    }

    pub(crate) fn set_sr_time(&self, tm: u64, ntp: u64) {
        self.sr.store(tm, Relaxed);
        self.sr_ntp.store(ntp, Relaxed);
    }
}

// ---------- up connections ----------

/// What a sender report says: RTP time `rtp` is NTP time `ntp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TimeOffset {
    /// The NTP time, in NTP's 64-bit format: seconds since 1900 in the high 32 bits, and the
    /// fraction of a second in the low ones.
    pub ntp: u64,
    /// The RTP timestamp at that time, in the track's clock-rate units.
    pub rtp: u32,
    /// When the report came, by this computer's clock.
    pub received: Instant,
}

impl TimeOffset {
    /// The NTP time and RTP timestamp `since` later, for a track of `clock_rate`.
    fn after(&self, since: Duration, clock_rate: u32) -> (u64, u32) {
        let ntp = (since.as_nanos() << 32) / 1_000_000_000;
        let rtp = since.as_nanos() * u128::from(clock_rate) / 1_000_000_000;
        // Both wrap, NTP's 64 bits in 2036.
        (
            self.ntp.wrapping_add(ntp as u64),
            self.rtp.wrapping_add(rtp as u32),
        )
    }
}

/// One received track, or one simulcast layer of it.
pub struct UpTrack {
    /// Audio or video.
    pub kind: RtpCodecKind,
    /// The codec negotiated for it: MIME type, clock rate, channels and `fmtp` line.
    pub codec: RTCRtpCodec,
    /// The SSRC its packets carry.
    pub ssrc: u32,
    /// The simulcast rid ("h", "l"), empty without simulcast.
    pub rid: String,
    /// The publisher's media stream id (`msid`), or empty; a subscriber gets the stream's label
    /// instead of an empty one.
    pub stream_id: String,
    /// The publisher's track id, or empty; a subscriber gets the track's kind instead of an empty
    /// one.
    pub track_id: String,
    remote: Arc<dyn TrackRemote>,
    /// VP8 or VP9: subscribers select layers and rewrite seqnos.
    layered: bool,
    /// The subscribers; the read loop writes every packet to each of them.
    sinks: Mutex<Vec<Arc<DownSink>>>,
    /// Every packet, for the recorder; created when it first subscribes.
    packets: OnceLock<broadcast::Sender<rtp::Packet>>,
    last_keyframe_request: Mutex<Option<Instant>>,
    locals: Mutex<Vec<Weak<DownStats>>>,
    /// Wakes the connection's [`remb_loop`] when a subscriber can take less than before.
    slower: Arc<Notify>,
    /// Latest sender report, for recording.
    pub sender_report: Mutex<Option<TimeOffset>>,
    /// The rate received from the publisher.
    pub rate: RateEstimator,
    /// Packets since the start of the last keyframe, so a new subscriber can start
    /// decoding at once (packetcache keyframe + sendSequence in Go).
    keyframe: Mutex<Vec<rtp::Packet>>,
}

/// Galène replays the cached keyframe only if it is less than this many packets old.
const KEYFRAME_CACHE: usize = 40;

impl UpTrack {
    fn cache_packet(&self, p: &rtp::Packet) {
        if self.kind != RtpCodecKind::Video {
            return;
        }
        let start = codecs::keyframe(&self.codec.mime_type, &p.payload) == Some(true);
        let mut cache = self.keyframe.lock();
        if start
            && cache
                .first()
                .is_none_or(|f| f.header.timestamp != p.header.timestamp)
        {
            cache.clear();
            cache.push(p.clone());
        } else if !cache.is_empty() {
            if cache.len() < KEYFRAME_CACHE {
                cache.push(p.clone());
            } else {
                cache.clear();
            }
        }
    }

    /// The cached keyframe sequence up to and including `last`, if `last` is in it.
    fn keyframe_until(&self, last: u16) -> Option<Vec<rtp::Packet>> {
        let cache = self.keyframe.lock();
        let end = cache
            .iter()
            .position(|p| p.header.sequence_number == last)?;
        Some(cache[..=end].to_vec())
    }

    /// Asks the publisher for a keyframe (an RTCP PLI), at most once every 300 ms; nothing for
    /// audio. It is sent from a task, so this is called within a tokio runtime.
    pub fn request_keyframe(&self) {
        if self.kind != RtpCodecKind::Video {
            return;
        }
        {
            let mut last = self.last_keyframe_request.lock();
            if last.is_some_and(|t| t.elapsed() < KEYFRAME_INTERVAL) {
                return;
            }
            *last = Some(Instant::now());
        }
        let (remote, ssrc) = (self.remote.clone(), self.ssrc);
        tokio::spawn(async move {
            let pli: Vec<Box<dyn rtcp::Packet>> = vec![Box::new(PictureLossIndication {
                sender_ssrc: 0,
                media_ssrc: ssrc,
            })];
            let _ = remote.write_rtcp(pli).await;
        });
    }

    /// Writes one packet to every subscriber (the writer goroutines in Go). Its layer flags
    /// are parsed once here rather than per subscriber.
    fn fan_out(&self, p: &rtp::Packet) {
        let sinks = self.sinks.lock();
        if sinks.is_empty() {
            return;
        }
        let flags = if self.layered { self.flags(p) } else { None };
        for sink in sinks.iter() {
            sink.push(self, p, flags);
        }
    }

    /// Every packet from now on, for the recorder.
    pub fn subscribe(&self) -> broadcast::Receiver<rtp::Packet> {
        self.packets
            .get_or_init(|| broadcast::channel(1024).0)
            .subscribe()
    }

    /// None if the packet can't be parsed.
    fn flags(&self, p: &rtp::Packet) -> Option<Flags> {
        let header = codecs::Header {
            seqno: p.header.sequence_number,
            marker: p.header.marker,
        };
        codecs::payload_flags(&self.codec.mime_type, header, &p.payload).ok()
    }

    fn add_local(&self, stats: &Arc<DownStats>) {
        let mut locals = self.locals.lock();
        locals.retain(|w| w.strong_count() > 0);
        locals.push(Arc::downgrade(stats));
    }

    /// maxUpBitrate in Go: what the slowest subscriber can take, within reason.
    pub fn max_up_bitrate(&self) -> u64 {
        let mut minrate = u64::MAX;
        let mut maxrate = MIN_BITRATE;
        let (mut maxsid, mut maxtid) = (0, 0);
        for stats in self.locals.lock().iter().filter_map(Weak::upgrade) {
            let limit = stats.bitrate_limit();
            maxsid = maxsid.max(limit.sid);
            maxtid = maxtid.max(limit.tid);
            let r = limit.bitrate.max(MIN_BITRATE);
            minrate = minrate.min(r);
            maxrate = maxrate.max(r);
        }
        // assume that lower spatial layers take up 1/5 of the throughput
        if maxsid > 0 {
            maxrate = sadd(maxrate, maxrate / 4);
        }
        // assume that each layer takes two times less throughput than the higher one
        for _ in 0..maxtid {
            minrate = sadd(minrate, minrate);
        }
        minrate.min(maxrate)
    }
}

/// [`new_up_conn`]'s `on_push` callback.
pub type OnPush = Box<dyn Fn(&Arc<UpConn>) + Send + Sync>;

/// A stream a client publishes.
pub struct UpConn {
    /// The stream's id, chosen by the client, and held by this connection while it is open
    /// ([`Claim`]).
    pub id: String,
    /// The stream's label: `camera`, `screenshare`, `video`, ...
    pub label: String,
    /// The id of the client publishing it.
    pub client_id: String,
    /// That client's username, or empty.
    pub username: String,
    /// The WebRTC connection the stream arrives on.
    pub peer_connection: Arc<dyn PeerConnection>,
    tracks: Mutex<Vec<Arc<UpTrack>>>,
    replace: Mutex<String>,
    pushed: AtomicBool,
    /// Set by [`UpConn::close`].
    pub closed: AtomicBool,
    claim: Mutex<Option<Claim>>,
    pending_ice: Mutex<Option<Vec<RTCIceCandidateInit>>>,
    on_push: OnPush,
    gathered: watch::Receiver<bool>,
    mux_port: Option<u16>,
    /// Wakes [`remb_loop`].
    slower: Arc<Notify>,
    /// What the server last reported to the publisher about each track.
    pub reports: Reports,
}

impl UpConn {
    /// The tracks received so far: audio first, then video, the best simulcast layer first.
    pub fn tracks(&self) -> Vec<Arc<UpTrack>> {
        self.tracks.lock().clone()
    }

    /// The id of the stream this one replaces, if any.
    pub fn replace(&self) -> String {
        self.replace.lock().clone()
    }

    /// [`replace`](Self::replace), cleared.
    pub fn take_replace(&self) -> String {
        mem::take(&mut *self.replace.lock())
    }

    /// Notes that this stream replaces the stream `id` (an `offer`'s `replace`).
    pub fn set_replace(&self, id: &str) {
        id.clone_into(&mut self.replace.lock());
    }

    /// Tell everyone about this stream 200ms from now, so tracks arriving together are
    /// announced once (pushConn in Go).
    fn schedule_push(self: &Arc<Self>) {
        self.schedule_push_after(Duration::from_millis(200));
    }

    fn schedule_push_after(self: &Arc<Self>, delay: Duration) {
        self.pushed.store(false, Relaxed);
        let me = self.clone();
        tokio::spawn(async move {
            time::sleep(delay).await;
            if !me.pushed.swap(true, Relaxed) && !me.closed.load(Relaxed) {
                (me.on_push)(&me);
            }
        });
    }

    /// Adds an ICE candidate from the client; one that comes before the answer is made waits for
    /// it.
    ///
    /// # Errors
    ///
    /// If the candidate is longer than a browser's (1 kB), if 64 already wait for the answer, or
    /// if webrtc refuses it.
    pub async fn add_ice_candidate(&self, candidate: RTCIceCandidateInit) -> Result<()> {
        if let Some(pending) = self.pending_ice.lock().as_mut() {
            check_candidate(&candidate, pending.len())?;
            pending.push(candidate);
            return Ok(());
        }
        check_candidate(&candidate, 0)?;
        self.peer_connection.add_ice_candidate(candidate).await
    }

    /// Closes the connection, and frees its stream id and its port on the mux.
    pub async fn close(&self) {
        self.closed.store(true, Relaxed);
        self.claim.lock().take(); // the id is free again
        mux_release(self.mux_port);
        let _ = self.peer_connection.close().await;
    }

    /// Our local description once ICE gathering has finished, for peers that don't trickle (WHIP).
    pub async fn gathered_description(&self, timeout: Duration) -> Option<String> {
        let mut gathered = self.gathered.clone();
        let _ = time::timeout(timeout, gathered.wait_for(|done| *done)).await;
        self.peer_connection
            .local_description()
            .await
            .map(|d| sdp_out(self.mux_port, d.sdp))
    }

    /// Re-answers a new offer on the same connection (renegotiation, ICE restart).
    ///
    /// # Errors
    ///
    /// If the offer is bigger than a browser's, has a section other than audio or video, or
    /// would give the stream more than sixteen media sections; or if webrtc can't apply it or
    /// answer it.
    pub async fn renegotiate(&self, offer: String) -> Result<String> {
        let transceivers = self.peer_connection.get_transceivers().await;
        let mut mids = vec![];
        for t in &transceivers {
            mids.extend(t.mid().await?);
        }
        check_offer(transceivers.len(), &mids, &offer)?;
        self.peer_connection
            .set_remote_description(RTCSessionDescription::offer(offer)?)
            .await?;
        let answer = self.peer_connection.create_answer(None).await?;
        let sdp = answer.sdp.clone();
        self.peer_connection.set_local_description(answer).await?;
        Ok(sdp_out(self.mux_port, sdp))
    }

    /// The client's current offer, once applied.
    pub async fn remote_sdp(&self) -> Option<String> {
        self.peer_connection
            .remote_description()
            .await
            .map(|d| d.sdp)
    }
}

/// The stream ids being published: an id is one connection's until it closes that stream, so
/// nobody can publish under another's id (and so replace their stream on everyone's screens, or
/// close it). Go doesn't check. Ids are random, so one set for all groups.
static PUBLISHERS: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);

/// A stream id held by the [`UpConn`] publishing it, free again when this is dropped.
///
/// Whoever holds it is the owner: clients choose their own ids, so those can't tell two
/// connections apart. There is one set of ids for all groups.
///
/// # Examples
///
/// ```
/// use galene::media::Claim;
///
/// let first = Claim::new("s1");
/// assert!(first.is_some());
/// assert!(Claim::new("s1").is_none(), "s1 is published already");
/// drop(first);
/// assert!(Claim::new("s1").is_some());
/// ```
pub struct Claim(String);

impl Claim {
    /// Claims stream `id`: `None` while a connection publishes it.
    pub fn new(id: &str) -> Option<Claim> {
        PUBLISHERS
            .lock()
            .insert(id.to_owned())
            .then(|| Claim(id.to_owned()))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        PUBLISHERS.lock().remove(&self.0);
    }
}

/// An up connection made from a client's offer, and our answer.
#[non_exhaustive]
pub struct Answered {
    /// The new connection.
    pub conn: Arc<UpConn>,
    /// Our answer's SDP.
    pub answer: String,
}

/// Builds an up connection from the client's offer and returns it with our answer.
///
/// `id` and `label` name the stream, `client_id` and `username` its publisher. `sink` gets the
/// connection's events. `on_push` is called 200 ms after its tracks arrive, once for tracks that
/// arrive together, or after two seconds if none do, to offer the stream to the group.
///
/// # Errors
///
/// If the offer is bigger than a browser's (32 kB, 1024 lines, or a line over 1 kB), has a
/// section other than audio or video or more than sixteen, if another connection publishes
/// `id`, or if webrtc can't make the connection or answer the offer.
#[allow(
    clippy::too_many_arguments,
    reason = "the stream's names, its offer and its two callbacks"
)]
pub async fn new_up_conn(
    cfg: &PeerConnectionConfig,
    id: &str,
    label: &str,
    client_id: &str,
    username: &str,
    offer: String,
    sink: EventSink,
    on_push: OnPush,
) -> Result<Answered> {
    check_offer(0, &[], &offer)?;
    let claim =
        Claim::new(id).ok_or_else(|| Error::Other("this stream id is someone else's".into()))?;
    let slot = Arc::new(OnceLock::new());
    let (gathered_tx, gathered) = watch::channel(false);
    let handler = Handler {
        id: id.to_owned(),
        sink,
        up: slot.clone(),
        connected: Arc::default(),
        gathered: gathered_tx,
        mux_port: None,
    };
    let reports = Reports::default();
    let (pc, mux_port) = new_peer_connection(cfg, handler, Direction::Up(reports.clone())).await?;
    let up = Arc::new(UpConn {
        id: id.to_owned(),
        label: label.to_owned(),
        client_id: client_id.to_owned(),
        username: username.to_owned(),
        peer_connection: pc.clone(),
        tracks: Mutex::new(vec![]),
        replace: Mutex::new(String::new()),
        pushed: AtomicBool::new(false),
        closed: AtomicBool::new(false),
        claim: Mutex::new(Some(claim)),
        pending_ice: Mutex::new(Some(vec![])),
        on_push,
        gathered,
        mux_port,
        slower: Arc::default(),
        reports,
    });
    let _ = slot.set(Arc::downgrade(&up));

    let answer = async {
        for line in offer.lines() {
            let kind = match line.split_whitespace().next() {
                Some("m=audio") => RtpCodecKind::Audio,
                Some("m=video") => RtpCodecKind::Video,
                _ => continue,
            };
            let init = RTCRtpTransceiverInit {
                direction: RTCRtpTransceiverDirection::Recvonly,
                ..Default::default()
            };
            pc.add_transceiver_from_kind(kind, Some(init)).await?;
        }
        pc.set_remote_description(RTCSessionDescription::offer(offer)?)
            .await?;
        let answer = pc.create_answer(None).await?;
        let sdp = answer.sdp.clone();
        pc.set_local_description(answer).await?;
        Ok::<_, Error>(sdp_out(mux_port, sdp))
    }
    .await;
    let answer = match answer {
        Ok(sdp) => sdp,
        Err(e) => {
            up.close().await;
            return Err(e);
        }
    };
    let pending = up.pending_ice.lock().take().unwrap_or_default();
    for c in pending {
        let _ = pc.add_ice_candidate(c).await;
    }
    // Announced once its tracks arrive (200 ms after each); this fallback only matters if
    // none ever do, so that subscribers still drop the stream it replaces.
    up.schedule_push_after(Duration::from_secs(2));
    tokio::spawn(remb_loop(Arc::downgrade(&up), up.slower.clone()));
    Ok(Answered { conn: up, answer })
}

/// rid ordering: highest quality first, as Galène expects ("video" takes the first,
/// "video-low" the last).
fn rid_rank(rid: &str) -> u8 {
    match rid {
        "" | "h" | "f" => 0,
        "l" | "q" => 2,
        _ => 1,
    }
}

async fn read_loop(up: Arc<UpConn>, remote: Arc<dyn TrackRemote>) {
    let mut layers: HashMap<u32, Arc<UpTrack>> = HashMap::new();
    let kind = remote.kind().await;
    while let Some(event) = remote.poll().await {
        match event {
            TrackRemoteEvent::OnRtpPacket(p) => {
                let ssrc = p.header.ssrc;
                let layer = match layers.get(&ssrc) {
                    Some(l) => l.clone(),
                    None => {
                        let Some(codec) = remote.codec(ssrc).await else {
                            continue;
                        };
                        let rid = remote.rid(ssrc).await.unwrap_or_default();
                        let layered = ["video/vp8", "video/vp9"]
                            .iter()
                            .any(|c| codec.mime_type.eq_ignore_ascii_case(c));
                        let track = Arc::new(UpTrack {
                            kind,
                            codec,
                            ssrc,
                            rid,
                            stream_id: remote.stream_id().await,
                            track_id: remote.track_id().await,
                            remote: remote.clone(),
                            layered,
                            sinks: Mutex::new(vec![]),
                            packets: Default::default(),
                            last_keyframe_request: Mutex::new(None),
                            locals: Mutex::new(vec![]),
                            slower: up.slower.clone(),
                            sender_report: Mutex::new(None),
                            rate: RateEstimator::default(),
                            keyframe: Mutex::new(vec![]),
                        });
                        layers.insert(ssrc, track.clone());
                        {
                            let mut tracks = up.tracks.lock();
                            tracks.push(track.clone());
                            tracks
                                .sort_by_key(|t| (t.kind != RtpCodecKind::Audio, rid_rank(&t.rid)));
                        }
                        up.schedule_push();
                        track
                    }
                };
                layer.rate.accumulate(p.payload.len());
                layer.cache_packet(&p);
                layer.fan_out(&p);
                if let Some(recorder) = layer.packets.get() {
                    let _ = recorder.send(p);
                }
            }
            TrackRemoteEvent::OnRtcpPacket(packets) => {
                for p in packets {
                    if let Some(sr) = p.as_any().downcast_ref::<SenderReport>()
                        && let Some(l) = layers.get(&sr.ssrc)
                    {
                        *l.sender_report.lock() = Some(TimeOffset {
                            ntp: sr.ntp_time,
                            rtp: sr.rtp_time,
                            received: Instant::now(),
                        });
                    }
                }
            }
            TrackRemoteEvent::OnEnded => break,
            TrackRemoteEvent::OnOpen(_)
            | TrackRemoteEvent::OnError
            | TrackRemoteEvent::OnEnding
            | TrackRemoteEvent::OnMute
            | TrackRemoteEvent::OnUnmute
            | _ => {}
        }
    }
}

/// Tells the publisher how much its subscribers can take (sendUpRTCP in Go): every second, and
/// at once when that falls, since what is sent too fast until then waits in a queue on the
/// subscriber's link, with the sound behind it. At most ten times a second.
async fn remb_loop(up: Weak<UpConn>, slower: Arc<Notify>) {
    loop {
        time::sleep(Duration::from_millis(100)).await;
        let _ = time::timeout(Duration::from_millis(900), slower.notified()).await;
        let Some(up) = up.upgrade() else { return };
        if up.closed.load(Relaxed) {
            return;
        }
        let tracks = up.tracks();
        let mut ssrcs = vec![];
        let mut rate: u64 = 0;
        for t in &tracks {
            ssrcs.push(t.ssrc);
            rate = sadd(
                rate,
                if t.kind == RtpCodecKind::Audio {
                    100 * 1024
                } else if t.rid == "l" {
                    LOW_BITRATE
                } else {
                    t.max_up_bitrate()
                },
            );
        }
        let Some(first) = tracks.iter().find(|t| t.kind == RtpCodecKind::Video) else {
            continue;
        };
        let remb: Vec<Box<dyn rtcp::Packet>> = vec![Box::new(ReceiverEstimatedMaximumBitrate {
            sender_ssrc: 0,
            bitrate: rate.min(MAX_BITRATE) as f32,
            ssrcs,
        })];
        let _ = first.remote.write_rtcp(remb).await;
    }
}

// ---------- down connections ----------

/// Which spatial layers of an SVC stream a subscriber gets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpatialLayers {
    /// As many as its bitrate allows.
    #[default]
    All,
    /// The lowest only ("video-low" with no simulcast layer to pick).
    Lowest,
}

impl SpatialLayers {
    fn of(limit_sid: &AtomicBool) -> Self {
        if limit_sid.load(Relaxed) {
            SpatialLayers::Lowest
        } else {
            SpatialLayers::All
        }
    }
}

/// What a down connection needs from its next offer; when requests pile up, the greater wins.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Negotiation {
    /// No new offer.
    Unneeded,
    /// A new offer, for tracks added or removed.
    Needed,
    /// A new offer that restarts ICE, after it failed.
    RestartIce,
}

/// One published stream sent to one subscriber; owned by the subscriber's session.
pub struct DownConn {
    /// The stream's id, the published connection's.
    pub id: String,
    /// The published stream it carries.
    pub remote: Arc<UpConn>,
    /// The WebRTC connection to the subscriber.
    pub peer_connection: Arc<dyn PeerConnection>,
    connected: Arc<AtomicBool>,
    /// The tracks sent, in the order they were added.
    pub tracks: Vec<DownTrack>,
    sources: Sources,
    /// What the subscriber asked of this stream in a `requestStream` (`audio`, `video`,
    /// `video-low`); `None` for what it asks of every stream (`request`).
    pub requested: Option<Vec<String>>,
    /// The offer to make once the subscriber answers the one in flight.
    pub negotiation: Negotiation,
    have_local_offer: bool,
    pending_ice: Option<Vec<RTCIceCandidateInit>>,
    mux_port: Option<u16>,
}

/// One published track sent to one subscriber; dropping it stops the forwarding.
pub struct DownTrack {
    /// The published track it forwards.
    pub remote: Arc<UpTrack>,
    sender: Arc<dyn RtpSender>,
    sink: Arc<DownSink>,
    /// Handles the subscriber's feedback.
    task: JoinHandle<()>,
    /// The subscriber's feedback on it, and the layers it gets.
    pub stats: Arc<DownStats>,
    /// "video-low" on an SVC stream: only forward the lowest spatial layer.
    limit_sid: Arc<AtomicBool>,
}

impl Drop for DownTrack {
    fn drop(&mut self) {
        self.task.abort();
        self.remote
            .sinks
            .lock()
            .retain(|s| !Arc::ptr_eq(s, &self.sink));
    }
}

impl DownConn {
    /// A connection to send the stream `remote` to a subscriber, without tracks yet:
    /// [`DownConn::replace_tracks`] adds them, and [`DownConn::negotiate`] makes the offer. `sink`
    /// gets the connection's events.
    ///
    /// # Errors
    ///
    /// If webrtc can't make the connection.
    pub async fn try_new(
        cfg: &PeerConnectionConfig,
        remote: Arc<UpConn>,
        sink: EventSink,
    ) -> Result<Self> {
        let gathered = watch::channel(false).0;
        let connected = Arc::<AtomicBool>::default();
        let handler = Handler {
            id: remote.id.clone(),
            sink,
            up: Arc::default(),
            connected: connected.clone(),
            gathered,
            mux_port: None,
        };
        let sources = Sources::default();
        let (pc, mux_port) =
            new_peer_connection(cfg, handler, Direction::Down(sources.clone())).await?;
        Ok(DownConn {
            id: remote.id.clone(),
            remote,
            peer_connection: pc,
            connected,
            tracks: vec![],
            sources,
            requested: None,
            negotiation: Negotiation::Unneeded,
            have_local_offer: false,
            pending_ice: Some(vec![]),
            mux_port,
        })
    }

    /// Makes this connection carry exactly `wanted`, with these spatial layers of an SVC
    /// stream; true if anything changed, and a new offer is then needed.
    ///
    /// # Errors
    ///
    /// If a track's codec isn't one of Galène's, or webrtc can't add or remove a track.
    pub async fn replace_tracks(
        &mut self,
        wanted: &[Arc<UpTrack>],
        layers: SpatialLayers,
    ) -> Result<bool> {
        let changed = self.replace_tracks_inner(wanted).await?;
        for t in &self.tracks {
            t.limit_sid.store(layers == SpatialLayers::Lowest, Relaxed);
        }
        Ok(changed)
    }

    async fn replace_tracks_inner(&mut self, wanted: &[Arc<UpTrack>]) -> Result<bool> {
        let mut changed = false;
        let mut i = 0;
        while i < self.tracks.len() {
            if wanted
                .iter()
                .any(|w| Arc::ptr_eq(w, &self.tracks[i].remote))
            {
                i += 1;
                continue;
            }
            let t = self.tracks.remove(i);
            self.sources.lock().remove(&t.sink.ssrc);
            self.peer_connection.remove_track(&t.sender).await?;
            changed = true;
        }
        for w in wanted {
            if self.tracks.iter().any(|t| Arc::ptr_eq(&t.remote, w)) {
                continue;
            }
            self.add_track(w.clone()).await?;
            changed = true;
        }
        Ok(changed)
    }

    async fn add_track(&mut self, remote: Arc<UpTrack>) -> Result<()> {
        let codec = RTCRtpCodec {
            rtcp_feedback: feedback(remote.kind),
            ..remote.codec.clone()
        };
        let pt = codec_payload_type(&codec.mime_type, &codec.sdp_fmtp_line)
            .ok_or_else(|| Error::Other(format!("unsupported codec {}", codec.mime_type)))?;
        let ssrc = NEXT_SSRC.fetch_add(1, Relaxed);
        let stream_id = if remote.stream_id.is_empty() || remote.stream_id == "-" {
            self.remote.label.clone()
        } else {
            remote.stream_id.clone()
        };
        let track_id = if remote.track_id.is_empty() {
            format!("{:?}", remote.kind).to_lowercase()
        } else {
            remote.track_id.clone()
        };
        let encoding = RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(ssrc),
                ..Default::default()
            },
            codec,
            ..Default::default()
        };
        let local = Arc::new(TrackLocalStaticRTP::new(MediaStreamTrack::new(
            stream_id,
            track_id.clone(),
            track_id,
            remote.kind,
            vec![encoding],
        )));
        let init = RTCRtpTransceiverInit {
            direction: RTCRtpTransceiverDirection::Sendonly,
            ..Default::default()
        };
        let transceiver = self
            .peer_connection
            .add_transceiver_from_track(local.clone(), Some(init))
            .await?;
        // RED carries Opus frames: offered alone, the subscriber would refuse the section.
        if remote.codec.mime_type.eq_ignore_ascii_case("audio/red") {
            let prefs = codecs_from_name("red")
                .into_iter()
                .chain(codecs_from_name("opus"))
                .filter_map(|c| {
                    let payload_type = codec_payload_type(&c.mime_type, &c.sdp_fmtp_line)?;
                    Some(RTCRtpCodecParameters {
                        rtp_codec: c,
                        payload_type,
                    })
                })
                .collect();
            transceiver.set_codec_preferences(prefs).await?;
        }
        let sender = transceiver
            .sender()
            .await?
            .ok_or(Error::ErrRTPSenderNotExisted)?;
        let stats = Arc::new(DownStats {
            screen: self.remote.label == "screenshare",
            ..Default::default()
        });
        remote.add_local(&stats);
        let limit_sid = Arc::new(AtomicBool::new(false));
        let sink = Arc::new(DownSink {
            out: local,
            ssrc,
            pt,
            stats: stats.clone(),
            limit_sid: limit_sid.clone(),
            connected: self.connected.clone(),
            state: Mutex::new(SinkState::default()),
            bound: Notify::new(),
        });
        self.sources.lock().insert(ssrc, Arc::downgrade(&remote));
        remote.sinks.lock().push(sink.clone());
        let task = tokio::spawn(read_feedback(remote.clone(), sink.clone()));
        self.tracks.push(DownTrack {
            remote,
            sender,
            sink,
            task,
            stats,
            limit_sid,
        });
        Ok(())
    }

    /// Returns an offer to send, restarting ICE if `want` is [`Negotiation::RestartIce`], or None
    /// if one is already in flight (the answer will trigger the next round).
    ///
    /// # Errors
    ///
    /// If webrtc can't make the offer or set it as the local description.
    pub async fn negotiate(&mut self, want: Negotiation) -> Result<Option<String>> {
        if self.have_local_offer {
            self.negotiation = self.negotiation.max(want);
            return Ok(None);
        }
        self.negotiation = Negotiation::Unneeded;
        let offer = self
            .peer_connection
            .create_offer(Some(RTCOfferOptions {
                ice_restart: want == Negotiation::RestartIce,
            }))
            .await?;
        let sdp = offer.sdp.clone();
        self.peer_connection.set_local_description(offer).await?;
        self.have_local_offer = true;
        Ok(Some(sdp_out(self.mux_port, sdp)))
    }

    /// Applies the subscriber's answer `sdp` to the offer in flight, then the ICE candidates that
    /// came before it.
    ///
    /// # Errors
    ///
    /// If the answer is bigger than a browser's (32 kB, 1024 lines, or a line over 1 kB), or
    /// webrtc can't apply it.
    pub async fn got_answer(&mut self, sdp: String) -> Result<()> {
        check_sdp(&sdp)?;
        self.peer_connection
            .set_remote_description(RTCSessionDescription::answer(sdp)?)
            .await?;
        self.have_local_offer = false;
        for c in self.pending_ice.take().unwrap_or_default() {
            let _ = self.peer_connection.add_ice_candidate(c).await;
        }
        Ok(())
    }

    /// Adds an ICE candidate from the subscriber; one that comes before its first answer waits
    /// for it.
    ///
    /// # Errors
    ///
    /// If the candidate is longer than a browser's (1 kB), if 64 already wait for the answer, or
    /// if webrtc refuses it.
    pub async fn add_ice_candidate(&mut self, candidate: RTCIceCandidateInit) -> Result<()> {
        check_candidate(&candidate, self.pending_ice.as_ref().map_or(0, Vec::len))?;
        if let Some(pending) = self.pending_ice.as_mut() {
            pending.push(candidate);
            return Ok(());
        }
        self.peer_connection.add_ice_candidate(candidate).await
    }

    /// Closes the connection, and frees its port on the mux.
    pub async fn close(self) {
        let pc = self.peer_connection.clone();
        mux_release(self.mux_port);
        drop(self);
        let _ = pc.close().await;
    }
}

/// Spatial/temporal layer selection for one subscriber of a VP8/VP9 track
/// (layerInfo, rtpDownTrack.Write and adjustLayer in Go).
#[derive(Default)]
struct Layers {
    map: packetmap::Map,
    sid: u8,
    wanted_sid: u8,
    max_sid: u8,
    tid: u8,
    wanted_tid: u8,
    max_tid: u8,
}

impl Layers {
    /// Steps one layer towards what the subscriber can take; prefers temporal layers.
    fn adjust(&mut self, layers: SpatialLayers, max: u64, rate: u64) {
        let limit_sid = layers == SpatialLayers::Lowest;
        if rate < max * 7 / 8 {
            if limit_sid && self.wanted_sid != 0 {
                self.wanted_sid = 0;
            } else if !limit_sid && self.sid < self.max_sid {
                self.wanted_sid = self.sid + 1;
            } else if self.tid < self.max_tid {
                self.wanted_tid = self.tid + 1;
            }
        } else if rate > max * 3 / 2 {
            if self.tid > 0 {
                self.wanted_tid = self.tid - 1;
            } else if self.sid > 0 {
                self.wanted_sid = if limit_sid { 0 } else { self.sid - 1 };
            }
        }
    }

    fn info(&self, layers: SpatialLayers) -> LayerInfo {
        LayerInfo {
            sid: self.sid,
            wanted_sid: self.wanted_sid,
            max_sid: self.max_sid,
            tid: self.tid,
            wanted_tid: self.wanted_tid,
            max_tid: self.max_tid,
            limit_sid: layers == SpatialLayers::Lowest,
        }
    }

    /// Filters and rewrites one packet; None if it must not be sent. Publishes the
    /// resulting layers to `stats`.
    /// `f` is the packet's flags, None if it couldn't be parsed.
    fn process(
        &mut self,
        f: Option<Flags>,
        p: rtp::Packet,
        up: &UpTrack,
        stats: &DownStats,
        layers: SpatialLayers,
    ) -> Option<rtp::Packet> {
        let p = self.process_inner(f, p, up, stats, layers);
        stats.set_layer_info(self.info(layers));
        p
    }

    fn process_inner(
        &mut self,
        f: Option<Flags>,
        mut p: rtp::Packet,
        up: &UpTrack,
        stats: &DownStats,
        layers: SpatialLayers,
    ) -> Option<rtp::Packet> {
        let limit_sid = layers == SpatialLayers::Lowest;
        if limit_sid {
            self.wanted_sid = 0;
        }
        // Unparseable packets (e.g. Chrome's padding-only probes) are dropped, as Galène does: forwarding
        // them unmapped could reuse a seqno the packet map has given to a real packet.
        let f = f?;

        if f.tid > self.max_tid || f.sid > self.max_sid {
            if f.tid > self.max_tid {
                if self.tid == self.max_tid {
                    self.wanted_tid = f.tid;
                    self.tid = f.tid;
                }
                self.max_tid = f.tid;
            }
            if f.sid > self.max_sid {
                if self.sid == self.max_sid && !limit_sid {
                    self.wanted_sid = f.sid;
                    self.sid = f.sid;
                }
                self.max_sid = f.sid;
            }
            self.adjust(
                layers,
                stats.bitrate_limit().bitrate,
                stats.rate.estimate() * 8,
            );
        }
        if f.start && self.tid != self.wanted_tid {
            if f.keyframe || self.wanted_tid < self.tid {
                self.tid = self.wanted_tid;
            } else if f.tid_up_sync && f.tid <= self.wanted_tid {
                self.tid = f.tid;
            }
        }
        if f.start && self.sid != self.wanted_sid {
            if f.keyframe {
                self.sid = self.wanted_sid;
            } else {
                up.request_keyframe();
            }
        }
        if (f.tid > self.tid || f.sid > self.sid || (f.sid < self.sid && f.sid_non_reference))
            && self.map.drop_packet(f.seqno, f.pid)
        {
            return None;
        }
        let (seqno, pid_delta) = self.map.map(f.seqno, f.pid)?;
        let set_marker = f.sid == self.sid && f.end && !f.marker;
        if set_marker {
            p.header.marker = true;
        }
        p.header.sequence_number = seqno;
        if pid_delta != 0 {
            // rewrite_packet wants a whole packet; a bare 12-byte header is all it reads.
            let mut buf = Vec::with_capacity(12 + p.payload.len());
            buf.extend_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            buf.extend_from_slice(&p.payload);
            if codecs::rewrite_packet(&up.codec.mime_type, &mut buf, false, seqno, pid_delta)
                .is_ok()
            {
                p.payload = buf.split_off(12).into();
            }
        }
        Some(p)
    }
}

/// One published track as sent to one subscriber. The publisher's read loop writes to it
/// directly and never waits: a packet the subscriber's connection has no room for is dropped.
struct DownSink {
    out: Arc<TrackLocalStaticRTP>,
    ssrc: u32,
    pt: u8,
    stats: Arc<DownStats>,
    limit_sid: Arc<AtomicBool>,
    /// The connection's (see [`Handler`]).
    connected: Arc<AtomicBool>,
    state: Mutex<SinkState>,
    /// Signalled when writes start succeeding, so that `read_feedback` starts reading.
    bound: Notify,
}

#[derive(Default)]
struct SinkState {
    layers: Layers,
    bound: bool,
}

impl DownSink {
    /// Hands one packet to the subscriber's connection; false if the track isn't bound
    /// yet or the connection is backed up.
    fn write(&self, mut p: rtp::Packet) -> bool {
        use futures_util::FutureExt;

        p.header.ssrc = self.ssrc;
        p.header.payload_type = self.pt;
        // Header extension ids belong to the publisher's leg.
        p.header.extension = false;
        p.header.extensions.clear();
        p.header.extensions_padding = 0;
        let len = p.payload.len();
        let ok = matches!(self.out.write_rtp(p).now_or_never(), Some(Ok(())));
        if ok {
            self.stats.rate.accumulate(len);
        }
        ok
    }

    fn push(&self, up: &UpTrack, p: &rtp::Packet, flags: Option<Flags>) {
        let mut st = self.state.lock();
        let layers = SpatialLayers::of(&self.limit_sid);
        if !st.bound {
            // Until the subscriber's connection is there, what is written is lost.
            if !self.connected.load(Relaxed) {
                return;
            }
            // Until the subscriber's transceiver is bound, writes fail. Probe with
            // the start of the cached keyframe so the subscriber can decode at once.
            let backlog = up.keyframe_until(p.header.sequence_number);
            let probe = backlog.as_ref().map_or(p, |b| &b[0]).clone();
            if !self.write(probe) {
                return;
            }
            st.bound = true;
            st.layers = Layers::default();
            self.bound.notify_one();
            match backlog {
                Some(b) => {
                    for q in b.into_iter().skip(1) {
                        let q = if up.layered {
                            st.layers.process(up.flags(&q), q, up, &self.stats, layers)
                        } else {
                            Some(q)
                        };
                        if let Some(q) = q {
                            self.write(q);
                        }
                    }
                }
                None => up.request_keyframe(),
            }
            return;
        }
        let q = if up.layered {
            st.layers.process(flags, p.clone(), up, &self.stats, layers)
        } else {
            Some(p.clone())
        };
        if let Some(q) = q
            && !self.write(q)
        {
            up.request_keyframe();
        }
    }
}

/// Handles one subscriber's feedback about one track while it is bound.
async fn read_feedback(up: Arc<UpTrack>, sink: Arc<DownSink>) {
    let ssrc = sink.ssrc;
    let stats = &sink.stats;
    let mut last_fir: Option<u8> = None;
    loop {
        sink.bound.notified().await;
        while let Some(event) = sink.out.poll().await {
            let TrackLocalEvent::OnRtcpPacket(rtcp) = event else {
                continue;
            };
            let mut adjust = false;
            for p in rtcp {
                let a = p.as_any();
                if a.is::<PictureLossIndication>() {
                    up.request_keyframe();
                } else if let Some(fir) = a.downcast_ref::<FullIntraRequest>() {
                    if let Some(e) = fir.fir.iter().find(|e| e.ssrc == ssrc)
                        && last_fir != Some(e.sequence_number)
                    {
                        last_fir = Some(e.sequence_number);
                        up.request_keyframe();
                    }
                } else if let Some(remb) = a.downcast_ref::<ReceiverEstimatedMaximumBitrate>() {
                    let before = stats.bitrate_limit().bitrate;
                    stats.max_remb_bitrate.set((remb.bitrate + 0.5) as u64);
                    if stats.bitrate_limit().bitrate < before {
                        up.slower.notify_one();
                    }
                } else if let Some(rr) = a.downcast_ref::<ReceiverReport>() {
                    for r in &rr.reports {
                        if r.ssrc != ssrc {
                            continue;
                        }
                        *stats.reception.lock() = Reception {
                            fraction_lost: r.fraction_lost,
                            jitter: r.jitter,
                        };
                        stats.update_rate(r.fraction_lost);
                        adjust = true;
                    }
                }
            }
            if adjust && up.layered {
                let layers = SpatialLayers::of(&sink.limit_sid);
                let mut st = sink.state.lock();
                st.layers.adjust(
                    layers,
                    stats.bitrate_limit().bitrate,
                    stats.rate.estimate() * 8,
                );
                stats.set_layer_info(st.layers.info(layers));
            }
        }
        // Unbound (renegotiated away): the next packet probes again.
        sink.state.lock().bound = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtc::interceptor::{AttributedPacket, RTPHeaderExtension};
    use rtc::shared::TransportContext;
    use rtc::shared::marshal::Unmarshal;
    use std::thread;

    #[test]
    fn payload_types_match_galene() {
        assert_eq!(codec_payload_type("video/VP8", ""), Some(96));
        assert_eq!(codec_payload_type("video/VP9", "profile-id=2"), Some(100));
        assert_eq!(
            codec_payload_type("video/H264", "packetization-mode=1;profile-level-id=42e01f"),
            Some(108)
        );
        assert_eq!(
            codec_payload_type("video/H264", "profile-level-id=640c1f"),
            None
        );
        assert_eq!(codec_payload_type("audio/opus", ""), Some(111));
        assert!(media_engine(&["vp8".into(), "vp9".into(), "h264".into(), "opus".into()]).is_ok());
    }

    #[test]
    fn a_time_offset_goes_on_at_the_clock_rate_and_wraps() {
        let offset = TimeOffset {
            ntp: 5 << 32,
            rtp: u32::MAX - 44_999,
            received: Instant::now(),
        };
        // One and a half seconds of video: 135,000 ticks of 1/90,000 s, past the wrap at 45,000.
        assert_eq!(
            offset.after(Duration::from_millis(1_500), 90_000),
            ((6 << 32) + (1 << 31), 90_000)
        );
        assert_eq!(
            offset.after(Duration::ZERO, 48_000),
            (offset.ntp, offset.rtp)
        );
        // A day without another report: RTP time wraps many times.
        let day = 24 * 3_600;
        assert_eq!(
            offset.after(Duration::from_secs(day), 90_000).0,
            (5 + day) << 32
        );
    }

    #[test]
    fn no_sender_report_before_the_publishers_own() {
        let mut capture = CaptureTime {
            sources: Sources::default(),
            read: VecDeque::new(),
            write: VecDeque::new(),
        };
        let mut sent = |packets: Vec<Box<dyn rtcp::Packet>>| {
            capture
                .handle_write(TaggedPacket {
                    now: Instant::now(),
                    transport: TransportContext::default(),
                    message: AttributedPacket::new(Packet::Rtcp(packets)),
                })
                .unwrap();
            capture.poll_write().map(|m| match m.message.packet {
                Packet::Rtcp(packets) => packets.len(),
                Packet::Rtp(_) | _ => unreachable!("RTCP stays RTCP"),
            })
        };
        let report = || Box::new(SenderReport::default());
        assert_eq!(sent(vec![report()]), None);
        // What else is in the packet goes on.
        let pli = Box::new(PictureLossIndication::default());
        assert_eq!(sent(vec![report(), pli]), Some(1));
    }

    #[test]
    fn send_times_wrap_every_64_seconds() {
        let stamp = |millis| abs_send_time(Duration::from_millis(millis)).timestamp;
        assert_eq!(stamp(0), 0);
        assert_eq!(stamp(1_500), 3 << 17);
        assert_eq!(stamp(63_999), (64 << 18) - 263);
        assert_eq!(stamp(64_000), 0);
        assert_eq!(stamp(65_500), stamp(1_500));
    }

    #[test]
    fn a_video_packet_leaves_with_its_send_time_if_the_subscriber_takes_it() {
        let info = |ssrc, uri: &str, id| StreamInfo {
            ssrc,
            rtp_header_extensions: vec![RTPHeaderExtension {
                uri: uri.to_owned(),
                id,
            }],
            ..Default::default()
        };
        let mut send_time = SendTime::new();
        send_time.bind_local_stream(&info(1, ABS_SEND_TIME_URI, 5));
        send_time.bind_local_stream(&info(2, "urn:ietf:params:rtp-hdrext:sdes:mid", 5));
        send_time.bind_local_stream(&info(3, ABS_SEND_TIME_URI, 15));

        let mut sent = |ssrc| {
            let packet = rtp::Packet {
                header: rtp::Header {
                    ssrc,
                    ..Default::default()
                },
                ..Default::default()
            };
            send_time
                .handle_write(TaggedPacket {
                    now: Instant::now(),
                    transport: TransportContext::default(),
                    message: AttributedPacket::new(Packet::Rtp(packet)),
                })
                .unwrap();
            let Packet::Rtp(p) = send_time.poll_write().unwrap().message.packet else {
                unreachable!("a media packet stays one")
            };
            let stamp = p.header.get_extension(5);
            stamp.map(|mut b| AbsSendTimeExtension::unmarshal(&mut b).unwrap().timestamp)
        };
        let first = sent(1).unwrap();
        thread::sleep(Duration::from_millis(5));
        // The same packet again, as the NACK responder resends it: a new time.
        assert!(sent(1).unwrap() > first);
        assert_eq!(sent(2), None);
        assert_eq!(sent(3), None);
        assert_eq!(sent(4), None);
    }

    #[test]
    fn a_viewers_estimate_limits_a_camera_not_a_screen() {
        let camera = DownStats::default();
        camera.max_remb_bitrate.set(150_000);
        assert_eq!(camera.bitrate_limit().bitrate, 150_000);
        let screen = DownStats {
            screen: true,
            ..Default::default()
        };
        screen.max_remb_bitrate.set(150_000);
        assert_eq!(screen.bitrate_limit().bitrate, 512 * 1024);
        // Loss still does: 20 % lost takes a tenth off.
        screen.update_rate(51);
        assert_eq!(screen.bitrate_limit().bitrate, 512_000 * (512 - 51) / 512);
    }

    #[test]
    fn sections_count_as_webrtc_reads_them() {
        let mids = ["0".to_string()];
        let fits = |offer: &str| check_offer(MAX_SECTIONS, &mids, offer).is_ok();
        // A stream as full as can be: its sections may come again, a new one may not.
        assert!(fits("v=0\r\nm=audio 9 x 0\r\na=mid:0\r\n"));
        assert!(!fits("v=0\r\nm=audio 9 x 0\r\na=mid:1\r\n"));
        // webrtc reads a section's first mid; one without is new, and so is a line new_up_conn counts.
        assert!(!fits("v=0\r\nm=audio 9 x 0\r\na=mid:1\r\na=mid:0\r\n"));
        assert!(!fits("v=0\r\nm=audio 9 x 0\r\n"));
        assert!(!fits("v=0\r\n m=audio 9 x 0\r\n"));
    }

    #[test]
    fn only_audio_and_video_sections() {
        let ok = |offer: &str| check_offer(0, &[], offer).is_ok();
        assert!(ok(
            "v=0\r\nm=audio 9 x 0\r\na=mid:0\r\nm=video 0 x 96\r\na=mid:1\r\n"
        ));
        // A data channel, as webrtc would read it: after a bare \r, or with more spaces.
        for application in [
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
            "\rm=application 9 x y",
            "m=  application 9 x y",
        ] {
            assert!(
                !ok(&format!(
                    "v=0\r\nm=audio 9 x 0\r\na=mid:0\r\n{application}\r\na=mid:1\r\n"
                )),
                "{application:?}"
            );
        }
        for other in ["m=text 9 x 0", "m=Audio 9 x 0", "m=", "m=audiovideo 9 x 0"] {
            assert!(!ok(&format!("v=0\r\n{other}\r\n")), "{other:?}");
        }
    }

    #[test]
    fn sdp_no_bigger_than_a_browsers() {
        let fits = |sdp: String| check_sdp(&sdp).is_ok();
        // As many lines as can be, split at \n as webrtc does: a bare \r joins lines into a long one.
        assert!(fits("a=x\r\n".repeat(MAX_SDP_LINES)));
        assert!(!fits(format!("{}a=x", "a=x\r\n".repeat(MAX_SDP_LINES))));
        assert!(!fits("a=x\r".repeat(MAX_SDP_LINES)));
        // As long as can be, no line longer than a candidate.
        let line = format!("a=candidate:{}\r\n", "f".repeat(MAX_CANDIDATE_LEN - 12));
        assert!(fits(line.repeat(MAX_SDP_LEN / line.len())));
        assert!(!fits(line.repeat(MAX_SDP_LEN / line.len() + 1)));
        assert!(!fits(line.replace("candidate:", "candidate:f")));
    }

    #[test]
    fn simulcast_layers_sort_high_first() {
        let mut rids = vec!["l", "h"];
        rids.sort_by_key(|r| rid_rank(r));
        assert_eq!(rids, ["h", "l"]);
    }
}

#[cfg(test)]
#[path = "../../../tests/galene/rtpconn/rtpconn_test.rs"]
#[expect(
    deprecated,
    reason = "Galène's test calls get_max_bitrate and get_layer_info, as Go's GetMaxBitrate"
)]
mod galene_rtpconn_test;
