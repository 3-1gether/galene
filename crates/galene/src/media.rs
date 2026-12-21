//! Media plane. As in Galène, every stream has its own PeerConnection: an *up*
//! connection carries what a client publishes (the client offers, we answer), a *down*
//! connection carries one published stream to one subscriber (we offer).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, OnceLock, Weak};
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use galene_rtputil::codecs::Flags;
use parking_lot::Mutex;
use rtc::interceptor::{
    Attribute, Interceptor, NackGeneratorBuilder, NackResponderBuilder, Packet, Slot, StreamInfo,
    TaggedPacket,
};
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::interceptor_registry::{
    configure_rtcp_reports, configure_simulcast_extension_headers, configure_twcc_receiver_only,
};
use rtc::peer_connection::configuration::{RTCIceTransportPolicy, RTCOfferOptions};
use rtc::rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtc::rtcp::payload_feedbacks::receiver_estimated_maximum_bitrate::ReceiverEstimatedMaximumBitrate;
use rtc::rtcp::receiver_report::ReceiverReport;
use rtc::rtcp::sender_report::SenderReport;
use rtc::rtp_transceiver::rtp_sender::{
    RTCPFeedback, RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters,
    RTCRtpEncodingParameters, RtpCodecKind,
};
use rtc::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtc::sansio::Protocol;
use rtc::{rtcp, rtp};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use webrtc::error::{Error, Result};
use webrtc::media_stream::track_local::static_rtp::TrackLocalStaticRTP;
use webrtc::media_stream::track_local::{TrackLocal, TrackLocalEvent};
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::peer_connection::{
    MediaEngine, PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler,
    RTCConfigurationBuilder, RTCIceCandidateInit, RTCIceConnectionState, RTCIceGatheringState,
    RTCIceServer, RTCPeerConnectionIceEvent, RTCSessionDescription, Registry,
};
use webrtc::rtp_transceiver::RtpSender;

pub const LOW_BITRATE: u64 = 100 * 1024;
pub const MIN_BITRATE: u64 = LOW_BITRATE * 2;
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

/// Everything a PeerConnection needs from the server and the group.
#[derive(Clone, Default)]
pub struct PcConfig {
    pub codecs: Vec<String>,
    pub ice_servers: Vec<RTCIceServer>,
    pub relay_only: bool,
    pub udp_range: Option<(u16, u16)>,
}

/// What a connection tells its owner (the client session).
pub enum PcEvent {
    Ice {
        id: String,
        candidate: RTCIceCandidateInit,
    },
    Failed {
        id: String,
    },
}
pub type EventSink = Arc<dyn Fn(PcEvent) + Send + Sync>;

// ---------- codecs (group/group.go) ----------

pub(crate) fn fmtp_value<'a>(fmtp: &'a str, key: &str) -> &'a str {
    fmtp.split(';')
        .find_map(|f| f.trim().strip_prefix(key)?.strip_prefix('='))
        .unwrap_or("")
}

/// Galène's fixed payload types, so that every leg uses the same numbers.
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

fn feedback(video: bool) -> Vec<RTCPFeedback> {
    if !video {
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
        rtcp_feedback: feedback(mime.starts_with("video/")),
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
    configure_simulcast_extension_headers(&mut m)?;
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

/// What the server last reported to a publisher about each of its streams (receiver reports):
/// SSRC → (fraction lost out of 256, jitter in RTP timestamp units). For the stats.
pub type Reports = Arc<Mutex<HashMap<u32, (u8, u32)>>>;

/// Notes the receiver reports leaving for the publisher; everything passes through unchanged.
/// Below the report generator (10_000), which writes towards the wire.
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
                    let mut reports = self.reports.lock();
                    for r in &rr.reports {
                        reports.insert(r.ssrc, (r.fraction_lost, r.jitter));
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

// ---------- PeerConnection construction ----------

/// rtc's configure_nack with a smaller send buffer. Its default keeps 1024 packets per sent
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
    gathered: tokio::sync::watch::Sender<bool>,
    /// The connection's private UDP port when the single-port mux is on.
    mux_port: Option<u16>,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        if let Ok(candidate) = event.candidate.to_json() {
            if let (Some(mux), Some(port)) = (crate::udpmux::get(), self.mux_port) {
                for c in mux.rewrite_candidate(&candidate.candidate, port) {
                    let candidate = RTCIceCandidateInit {
                        candidate: c,
                        ..candidate.clone()
                    };
                    (self.sink)(PcEvent::Ice {
                        id: self.id.clone(),
                        candidate,
                    });
                }
                return;
            }
            (self.sink)(PcEvent::Ice {
                id: self.id.clone(),
                candidate,
            });
        }
    }
    async fn on_ice_connection_state_change(&self, state: RTCIceConnectionState) {
        if state == RTCIceConnectionState::Failed {
            (self.sink)(PcEvent::Failed {
                id: self.id.clone(),
            });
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

/// Picks a UDP port in the configured range that is free right now.
fn udp_addrs(range: Option<(u16, u16)>, mux: bool) -> (Vec<String>, u16) {
    if mux {
        // Loopback only: the mux is this connection's sole way in and out.
        let port = std::net::UdpSocket::bind(("127.0.0.1", 0))
            .and_then(|s| s.local_addr())
            .map_or(0, |a| a.port());
        return (vec![format!("127.0.0.1:{port}")], port);
    }
    let port = match range {
        None => 0,
        Some((lo, hi)) => {
            let span = u32::from(hi - lo) + 1;
            let start = NEXT_SSRC.load(Relaxed) % span;
            // shortcut: probe-then-bind can race with another process; Galène's range mode has the same window.
            (0..span)
                .map(|i| lo + ((start + i) % span) as u16)
                .find(|p| std::net::UdpSocket::bind(("0.0.0.0", *p)).is_ok())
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
    match (crate::udpmux::get(), mux_port) {
        (Some(mux), Some(port)) => {
            if let Some(ufrag) = crate::udpmux::sdp_ufrag(&sdp) {
                mux.register(ufrag, port);
            }
            mux.rewrite_sdp(&sdp, port)
        }
        _ => sdp,
    }
}

fn mux_release(mux_port: Option<u16>) {
    if let (Some(mux), Some(port)) = (crate::udpmux::get(), mux_port) {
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

/// `up`: a publisher's connection (with where to note its receiver reports), which also reports
/// packet arrivals (transport-cc) so the publisher's delay-based congestion control lowers its
/// bitrate before queues build up.
async fn new_pc(
    cfg: &PcConfig,
    mut handler: Handler,
    up: Option<Reports>,
) -> Result<(Arc<dyn PeerConnection>, Option<u16>)> {
    // Relay-only connections must reach the TURN server themselves, so they skip the mux.
    let mux = crate::udpmux::get().is_some() && !cfg.relay_only;
    let (addrs, port) = udp_addrs(cfg.udp_range, mux);
    let mux_port = (mux && port != 0).then_some(port);
    handler.mux_port = mux_port;
    let mut media = media_engine(&cfg.codecs)?;
    let mut registry = configure_rtcp_reports(configure_nack(Registry::new(), &mut media)).with(
        Slot::from(14_000),
        RtcpToApp {
            read: VecDeque::new(),
            write: VecDeque::new(),
        },
    );
    if let Some(reports) = up {
        registry = configure_twcc_receiver_only(registry, &mut media)?.with(
            Slot::from(9_500),
            ReportTap {
                reports,
                read: VecDeque::new(),
                write: VecDeque::new(),
            },
        );
    }
    let mut config = RTCConfigurationBuilder::new().with_ice_servers(cfg.ice_servers.clone());
    if cfg.relay_only {
        config = config.with_ice_transport_policy(RTCIceTransportPolicy::Relay);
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
    /// The value, or u64::MAX if there has been no report recently (bitrate.Get in Go).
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
pub struct LayerInfo {
    /// current sid, desired sid, and max sid seen
    pub sid: u8,
    pub wanted_sid: u8,
    pub max_sid: u8,
    /// current tid, desired tid, and max tid seen
    pub tid: u8,
    pub wanted_tid: u8,
    pub max_tid: u8,
    /// if true, stick to sid 0
    pub limit_sid: bool,
}

/// Per-subscriber feedback for one forwarded track (the shared state of rtpDownTrack in Go).
#[derive(Default)]
pub struct DownStats {
    /// Loss-based estimate.
    max_bitrate: Timed,
    max_remb_bitrate: Timed,
    /// A shared screen: the subscriber's own estimate doesn't limit it (see `get_max_bitrate`).
    screen: bool,
    pub rate: RateEstimator,
    pub loss: Mutex<(u8, u32)>,
    rtt: AtomicU64,
    sr: AtomicU64,
    sr_ntp: AtomicU64,
    remote_ntp: AtomicU64,
    remote_rtp: AtomicU32,
    layer_info: AtomicU32,
}

impl DownStats {
    /// The bitrate the subscriber can take, and the current spatial and temporal layers
    /// (rtpDownTrack.GetMaxBitrate in Go).
    pub fn get_max_bitrate(&self) -> (u64, u8, u8) {
        let layer = self.get_layer_info();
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
        (r, layer.sid, layer.tid)
    }

    pub fn get_layer_info(&self) -> LayerInfo {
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
#[allow(
    dead_code,
    reason = "nothing reads the time offset yet: see the shortcut above"
)]
impl DownStats {
    pub fn set_time_offset(&self, ntp: u64, rtp: u32) {
        self.remote_ntp.store(ntp, Relaxed);
        self.remote_rtp.store(rtp, Relaxed);
    }

    pub fn get_time_offset(&self) -> (u64, u32) {
        (self.remote_ntp.load(Relaxed), self.remote_rtp.load(Relaxed))
    }

    pub fn get_rtt(&self) -> u64 {
        self.rtt.load(Relaxed)
    }

    pub fn set_rtt(&self, rtt: u64) {
        self.rtt.store(rtt, Relaxed);
    }

    pub fn get_sr_time(&self) -> (u64, u64) {
        (self.sr.load(Relaxed), self.sr_ntp.load(Relaxed))
    }

    pub fn set_sr_time(&self, tm: u64, ntp: u64) {
        self.sr.store(tm, Relaxed);
        self.sr_ntp.store(ntp, Relaxed);
    }
}

// ---------- up connections ----------

/// One received track, or one simulcast layer of it.
pub struct UpTrack {
    pub kind: RtpCodecKind,
    pub codec: RTCRtpCodec,
    pub ssrc: u32,
    /// The simulcast rid ("h", "l"), empty without simulcast.
    pub rid: String,
    pub stream_id: String,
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
    /// Latest sender report (ntp, rtp), for recording.
    pub sender_report: Mutex<Option<(u64, u32)>>,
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
        let start =
            galene_rtputil::codecs::keyframe(&self.codec.mime_type, &p.payload) == Some(true);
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
        galene_rtputil::codecs::payload_flags(
            &self.codec.mime_type,
            p.header.sequence_number,
            p.header.marker,
            &p.payload,
        )
        .ok()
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
            let (r, sid, tid) = stats.get_max_bitrate();
            maxsid = maxsid.max(sid);
            maxtid = maxtid.max(tid);
            let r = r.max(MIN_BITRATE);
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
    pub id: String,
    pub label: String,
    pub client_id: String,
    pub username: String,
    pub pc: Arc<dyn PeerConnection>,
    tracks: Mutex<Vec<Arc<UpTrack>>>,
    replace: Mutex<String>,
    pushed: AtomicBool,
    pub closed: AtomicBool,
    claim: Mutex<Option<Claim>>,
    pending_ice: Mutex<Option<Vec<RTCIceCandidateInit>>>,
    on_push: OnPush,
    gathered: tokio::sync::watch::Receiver<bool>,
    mux_port: Option<u16>,
    pub reports: Reports,
}

impl UpConn {
    pub fn tracks(&self) -> Vec<Arc<UpTrack>> {
        self.tracks.lock().clone()
    }

    /// The id of the stream this one replaces, if any.
    pub fn replace(&self) -> String {
        self.replace.lock().clone()
    }

    /// [`replace`](Self::replace), cleared.
    pub fn take_replace(&self) -> String {
        std::mem::take(&mut *self.replace.lock())
    }

    pub fn set_replace(&self, id: &str) {
        *self.replace.lock() = id.to_owned();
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
            tokio::time::sleep(delay).await;
            if !me.pushed.swap(true, Relaxed) && !me.closed.load(Relaxed) {
                (me.on_push)(&me);
            }
        });
    }

    pub async fn add_ice_candidate(&self, candidate: RTCIceCandidateInit) -> Result<()> {
        if let Some(pending) = self.pending_ice.lock().as_mut() {
            check_candidate(&candidate, pending.len())?;
            pending.push(candidate);
            return Ok(());
        }
        check_candidate(&candidate, 0)?;
        self.pc.add_ice_candidate(candidate).await
    }

    pub async fn close(&self) {
        self.closed.store(true, Relaxed);
        self.claim.lock().take(); // the id is free again
        mux_release(self.mux_port);
        let _ = self.pc.close().await;
    }

    /// Our local description once ICE gathering has finished, for peers that don't trickle (WHIP).
    pub async fn gathered_description(&self, timeout: Duration) -> Option<String> {
        let mut gathered = self.gathered.clone();
        let _ = tokio::time::timeout(timeout, gathered.wait_for(|done| *done)).await;
        self.pc
            .local_description()
            .await
            .map(|d| sdp_out(self.mux_port, d.sdp))
    }

    /// Re-answers a new offer on the same connection (renegotiation, ICE restart).
    pub async fn renegotiate(&self, offer: String) -> Result<String> {
        let transceivers = self.pc.get_transceivers().await;
        let mut mids = vec![];
        for t in &transceivers {
            mids.extend(t.mid().await?);
        }
        check_offer(transceivers.len(), &mids, &offer)?;
        self.pc
            .set_remote_description(RTCSessionDescription::offer(offer)?)
            .await?;
        let answer = self.pc.create_answer(None).await?;
        let sdp = answer.sdp.clone();
        self.pc.set_local_description(answer).await?;
        Ok(sdp_out(self.mux_port, sdp))
    }

    pub async fn remote_sdp(&self) -> Option<String> {
        self.pc.remote_description().await.map(|d| d.sdp)
    }
}

/// The stream ids being published: an id is one connection's until it closes that stream, so
/// nobody can publish under another's id (and so replace their stream on everyone's screens, or
/// close it). Go doesn't check. Ids are random, so one set for all groups.
static PUBLISHERS: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);

/// A stream id held by the [`UpConn`] publishing it, free again when this is dropped. Whoever
/// holds it is the owner: clients choose their own ids, so those can't tell two connections apart.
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

/// Builds an up connection from the client's offer and returns it with our answer.
#[allow(
    clippy::too_many_arguments,
    reason = "the stream's names, its offer and its two callbacks"
)]
pub async fn new_up_conn(
    cfg: &PcConfig,
    id: &str,
    label: &str,
    client_id: &str,
    username: &str,
    offer: String,
    sink: EventSink,
    on_push: OnPush,
) -> Result<(Arc<UpConn>, String)> {
    check_offer(0, &[], &offer)?;
    let claim =
        Claim::new(id).ok_or_else(|| Error::Other("this stream id is someone else's".into()))?;
    let slot = Arc::new(OnceLock::new());
    let (gathered_tx, gathered) = tokio::sync::watch::channel(false);
    let handler = Handler {
        id: id.to_owned(),
        sink,
        up: slot.clone(),
        gathered: gathered_tx,
        mux_port: None,
    };
    let reports = Reports::default();
    let (pc, mux_port) = new_pc(cfg, handler, Some(reports.clone())).await?;
    let up = Arc::new(UpConn {
        id: id.to_owned(),
        label: label.to_owned(),
        client_id: client_id.to_owned(),
        username: username.to_owned(),
        pc: pc.clone(),
        tracks: Mutex::new(vec![]),
        replace: Mutex::new(String::new()),
        pushed: AtomicBool::new(false),
        closed: AtomicBool::new(false),
        claim: Mutex::new(Some(claim)),
        pending_ice: Mutex::new(Some(vec![])),
        on_push,
        gathered,
        mux_port,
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
    tokio::spawn(remb_loop(Arc::downgrade(&up)));
    Ok((up, answer))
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
                        let rid = remote
                            .rid(ssrc)
                            .await
                            .map(|r| r.to_string())
                            .unwrap_or_default();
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
                        *l.sender_report.lock() = Some((sr.ntp_time, sr.rtp_time));
                    }
                }
            }
            TrackRemoteEvent::OnEnded => break,
            _ => {}
        }
    }
}

/// Every second, tell the publisher how much its subscribers can take (sendUpRTCP in Go).
async fn remb_loop(up: Weak<UpConn>) {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Negotiation {
    Unneeded,
    Needed,
    RestartIce,
}

/// One published stream sent to one subscriber; owned by the subscriber's session.
pub struct DownConn {
    pub id: String,
    pub remote: Arc<UpConn>,
    pub pc: Arc<dyn PeerConnection>,
    pub tracks: Vec<DownTrack>,
    pub requested: Option<Vec<String>>,
    pub negotiation: Negotiation,
    have_local_offer: bool,
    pending_ice: Option<Vec<RTCIceCandidateInit>>,
    mux_port: Option<u16>,
}

pub struct DownTrack {
    pub remote: Arc<UpTrack>,
    sender: Arc<dyn RtpSender>,
    sink: Arc<DownSink>,
    /// Handles the subscriber's feedback.
    task: JoinHandle<()>,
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
    pub async fn new(cfg: &PcConfig, remote: Arc<UpConn>, sink: EventSink) -> Result<Self> {
        let gathered = tokio::sync::watch::channel(false).0;
        let handler = Handler {
            id: remote.id.clone(),
            sink,
            up: Arc::default(),
            gathered,
            mux_port: None,
        };
        let (pc, mux_port) = new_pc(cfg, handler, None).await?;
        Ok(DownConn {
            id: remote.id.clone(),
            remote,
            pc,
            tracks: vec![],
            requested: None,
            negotiation: Negotiation::Unneeded,
            have_local_offer: false,
            pending_ice: Some(vec![]),
            mux_port,
        })
    }

    /// Makes this connection carry exactly `wanted`; true if anything changed.
    pub async fn replace_tracks(
        &mut self,
        wanted: &[Arc<UpTrack>],
        limit_sid: bool,
    ) -> Result<bool> {
        let changed = self.replace_tracks_inner(wanted).await?;
        for t in &self.tracks {
            t.limit_sid.store(limit_sid, Relaxed);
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
            self.pc.remove_track(&t.sender).await?;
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
            rtcp_feedback: feedback(remote.kind == RtpCodecKind::Video),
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
            .pc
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
            state: Mutex::new(SinkState::default()),
            bound: tokio::sync::Notify::new(),
        });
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
    pub async fn negotiate(&mut self, want: Negotiation) -> Result<Option<String>> {
        if self.have_local_offer {
            self.negotiation = self.negotiation.max(want);
            return Ok(None);
        }
        self.negotiation = Negotiation::Unneeded;
        let offer = self
            .pc
            .create_offer(Some(RTCOfferOptions {
                ice_restart: want == Negotiation::RestartIce,
            }))
            .await?;
        let sdp = offer.sdp.clone();
        self.pc.set_local_description(offer).await?;
        self.have_local_offer = true;
        Ok(Some(sdp_out(self.mux_port, sdp)))
    }

    pub async fn got_answer(&mut self, sdp: String) -> Result<()> {
        check_sdp(&sdp)?;
        self.pc
            .set_remote_description(RTCSessionDescription::answer(sdp)?)
            .await?;
        self.have_local_offer = false;
        for c in self.pending_ice.take().unwrap_or_default() {
            let _ = self.pc.add_ice_candidate(c).await;
        }
        Ok(())
    }

    pub async fn add_ice_candidate(&mut self, candidate: RTCIceCandidateInit) -> Result<()> {
        check_candidate(&candidate, self.pending_ice.as_ref().map_or(0, Vec::len))?;
        if let Some(pending) = self.pending_ice.as_mut() {
            pending.push(candidate);
            return Ok(());
        }
        self.pc.add_ice_candidate(candidate).await
    }

    pub async fn close(self) {
        let pc = self.pc.clone();
        mux_release(self.mux_port);
        drop(self);
        let _ = pc.close().await;
    }
}

/// Spatial/temporal layer selection for one subscriber of a VP8/VP9 track
/// (layerInfo, rtpDownTrack.Write and adjustLayer in Go).
#[derive(Default)]
struct Layers {
    map: galene_rtputil::packetmap::Map,
    sid: u8,
    wanted_sid: u8,
    max_sid: u8,
    tid: u8,
    wanted_tid: u8,
    max_tid: u8,
}

impl Layers {
    /// Steps one layer towards what the subscriber can take; prefers temporal layers.
    fn adjust(&mut self, limit_sid: bool, max: u64, rate: u64) {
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

    fn info(&self, limit_sid: bool) -> LayerInfo {
        LayerInfo {
            sid: self.sid,
            wanted_sid: self.wanted_sid,
            max_sid: self.max_sid,
            tid: self.tid,
            wanted_tid: self.wanted_tid,
            max_tid: self.max_tid,
            limit_sid,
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
        limit_sid: bool,
    ) -> Option<rtp::Packet> {
        let p = self.process_inner(f, p, up, stats, limit_sid);
        stats.set_layer_info(self.info(limit_sid));
        p
    }

    fn process_inner(
        &mut self,
        f: Option<Flags>,
        mut p: rtp::Packet,
        up: &UpTrack,
        stats: &DownStats,
        limit_sid: bool,
    ) -> Option<rtp::Packet> {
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
                limit_sid,
                stats.get_max_bitrate().0,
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
            if galene_rtputil::codecs::rewrite_packet(
                &up.codec.mime_type,
                &mut buf,
                false,
                seqno,
                pid_delta,
            )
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
    state: Mutex<SinkState>,
    /// Signalled when writes start succeeding, so that `read_feedback` starts reading.
    bound: tokio::sync::Notify,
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
        let limit_sid = self.limit_sid.load(Relaxed);
        if !st.bound {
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
                            st.layers
                                .process(up.flags(&q), q, up, &self.stats, limit_sid)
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
            st.layers
                .process(flags, p.clone(), up, &self.stats, limit_sid)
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
                    stats.max_remb_bitrate.set((remb.bitrate + 0.5) as u64);
                } else if let Some(rr) = a.downcast_ref::<ReceiverReport>() {
                    for r in rr.reports.iter().filter(|r| r.ssrc == ssrc) {
                        *stats.loss.lock() = (r.fraction_lost, r.jitter);
                        stats.update_rate(r.fraction_lost);
                        adjust = true;
                    }
                }
            }
            if adjust && up.layered {
                let limit_sid = sink.limit_sid.load(Relaxed);
                let mut st = sink.state.lock();
                st.layers.adjust(
                    limit_sid,
                    stats.get_max_bitrate().0,
                    stats.rate.estimate() * 8,
                );
                stats.set_layer_info(st.layers.info(limit_sid));
            }
        }
        // Unbound (renegotiated away): the next packet probes again.
        sink.state.lock().bound = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn a_viewers_estimate_limits_a_camera_not_a_screen() {
        let camera = DownStats::default();
        camera.max_remb_bitrate.set(150_000);
        assert_eq!(camera.get_max_bitrate().0, 150_000);
        let screen = DownStats {
            screen: true,
            ..Default::default()
        };
        screen.max_remb_bitrate.set(150_000);
        assert_eq!(screen.get_max_bitrate().0, 512 * 1024);
        // Loss still does: 20 % lost takes a tenth off.
        screen.update_rate(51);
        assert_eq!(screen.get_max_bitrate().0, 512_000 * (512 - 51) / 512);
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
        assert!(!fits("a=x\r\n".repeat(MAX_SDP_LINES) + "a=x"));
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
mod galene_rtpconn_test;
