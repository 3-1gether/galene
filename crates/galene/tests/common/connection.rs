//! A browser's end of a WebRTC connection: one that sends a camera or a screen, and one that
//! shows what somebody else sends.

use std::collections::VecDeque;
use std::mem;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use galene_rtputil::codecs;
use parking_lot::Mutex;
use rtc::interceptor::{Attribute, Interceptor, Packet as AnyPacket, Slot};
use rtc::interceptor::{StreamInfo, TaggedPacket};
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::RTCOfferOptions;
use rtc::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtc::rtcp;
use rtc::rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtc::rtcp::payload_feedbacks::receiver_estimated_maximum_bitrate::ReceiverEstimatedMaximumBitrate;
use rtc::rtcp::receiver_report::ReceiverReport;
use rtc::rtcp::reception_report::ReceptionReport;
use rtc::rtp;
use rtc::rtp::extension::HeaderExtension;
use rtc::rtp_transceiver::rtp_sender::{
    RTCPFeedback, RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters,
    RTCRtpEncodingParameters, RTCRtpHeaderExtensionCapability, RtpCodecKind,
};
use rtc::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtc::sansio::Protocol;
use rtc::sdp::extmap::{ABS_SEND_TIME_URI, SDES_MID_URI, SDES_RTP_STREAM_ID_URI};
use rtc::shared::error::{Error, Result};
use rtc::shared::marshal::{Marshal, MarshalSize};
use tokio::sync::{mpsc, watch};
use tokio::time;
use webrtc::media_stream::track_local::static_rtp::TrackLocalStaticRTP;
use webrtc::media_stream::track_local::{TrackLocal, TrackLocalEvent};
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::peer_connection::{
    MediaEngine, PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler,
    RTCConfiguration, RTCIceCandidateInit, RTCPeerConnectionIceEvent, RTCPeerConnectionState,
    RTCSessionDescription, Registry,
};
use webrtc::rtp_transceiver::RtpTransceiver;

use super::footage::{Codec, Footage, Picture};
use super::wait;

/// The candidates a browser finds, to be passed on to the other end.
pub type Candidates = mpsc::UnboundedReceiver<RTCIceCandidateInit>;

/// What sending and showing have in common.
struct Peer {
    connection: Arc<dyn PeerConnection>,
    /// Candidates that came before the other end's description.
    early: Mutex<Vec<RTCIceCandidateInit>>,
    state: watch::Receiver<RTCPeerConnectionState>,
}

impl Peer {
    async fn new(
        configuration: RTCConfiguration,
        codecs: &[Codec],
        shown: Shown,
    ) -> (Self, Candidates) {
        let (found, candidates) = mpsc::unbounded_channel();
        let (changed, state) = watch::channel(RTCPeerConnectionState::New);
        let mut media = media_engine(codecs);
        let registry = register_default_interceptors(Registry::new(), &mut media)
            .unwrap()
            // Outermost, where what came from the network is handed on.
            .with(Slot::from(14_000), Reports::default());
        let connection = PeerConnectionBuilder::new()
            .with_configuration(configuration)
            .with_media_engine(media)
            .with_interceptor_registry(registry)
            .with_handler(Arc::new(Events {
                found,
                changed,
                shown,
            }))
            .with_udp_addrs(vec!["0.0.0.0:0"])
            .build()
            .await
            .unwrap();
        let peer = Peer {
            connection: Arc::new(connection),
            early: Mutex::default(),
            state,
        };
        (peer, candidates)
    }

    async fn remote_description(&self, description: RTCSessionDescription) {
        self.connection
            .set_remote_description(description)
            .await
            .unwrap();
        let early = mem::take(&mut *self.early.lock());
        for candidate in early {
            self.connection.add_ice_candidate(candidate).await.unwrap();
        }
    }

    async fn remote_candidate(&self, candidate: RTCIceCandidateInit) {
        if self.connection.remote_description().await.is_none() {
            self.early.lock().push(candidate);
        } else {
            self.connection.add_ice_candidate(candidate).await.unwrap();
        }
    }
}

struct Events {
    found: mpsc::UnboundedSender<RTCIceCandidateInit>,
    changed: watch::Sender<RTCPeerConnectionState>,
    shown: Shown,
}

#[async_trait]
impl PeerConnectionEventHandler for Events {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        let _ = self.found.send(event.candidate.to_json().unwrap());
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        self.changed.send_replace(state);
    }

    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        tokio::spawn(show(track, self.shown.clone()));
    }
}

fn media_engine(codecs: &[Codec]) -> MediaEngine {
    let mut media = MediaEngine::default();
    for &codec in codecs {
        let parameters = RTCRtpCodecParameters {
            rtp_codec: rtp_codec(codec),
            payload_type: codec.payload_type(),
        };
        media.register_codec(parameters, kind(codec)).unwrap();
    }
    let send_time = RTCRtpHeaderExtensionCapability {
        uri: ABS_SEND_TIME_URI.to_owned(),
    };
    media
        .register_header_extension(send_time, RtpCodecKind::Video, None)
        .unwrap();
    media
}

fn kind(codec: Codec) -> RtpCodecKind {
    if codec.is_sound() {
        RtpCodecKind::Audio
    } else {
        RtpCodecKind::Video
    }
}

fn rtp_codec(codec: Codec) -> RTCRtpCodec {
    let feedback = |(typ, parameter): (&str, &str)| RTCPFeedback {
        typ: typ.to_owned(),
        parameter: parameter.to_owned(),
    };
    let feedbacks = [
        ("goog-remb", ""),
        ("transport-cc", ""),
        ("ccm", "fir"),
        ("nack", ""),
        ("nack", "pli"),
    ];
    RTCRtpCodec {
        mime_type: codec.mime_type().to_owned(),
        clock_rate: codec.clock_rate(),
        channels: if codec.is_sound() { 2 } else { 0 },
        sdp_fmtp_line: codec.parameters().to_owned(),
        rtcp_feedback: if codec.is_sound() {
            vec![]
        } else {
            feedbacks.map(feedback).to_vec()
        },
    }
}

/// Hands on what the other end reports, which a browser acts on by itself.
#[derive(Default)]
struct Reports {
    read: VecDeque<TaggedPacket>,
    write: VecDeque<TaggedPacket>,
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for Reports {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, mut packet: TaggedPacket) -> Result<()> {
        if matches!(packet.message.packet, AnyPacket::Rtcp(_)) {
            packet.message.add(Attribute::DeliverToApplication);
        }
        self.read.push_back(packet);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<TaggedPacket> {
        self.read.pop_front()
    }

    fn handle_write(&mut self, packet: TaggedPacket) -> Result<()> {
        self.write.push_back(packet);
        Ok(())
    }

    fn poll_write(&mut self) -> Option<TaggedPacket> {
        self.write.pop_front()
    }
}

impl Interceptor for Reports {
    fn bind_local_stream(&mut self, _: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _: &StreamInfo) {}
}

/// The end that sends a camera or a screen.
pub struct Sending {
    peer: Peer,
    asked: Arc<Asked>,
}

/// What the other end asks of the one that sends.
#[derive(Default)]
struct Asked {
    /// A whole picture, as somebody can't show the changes alone.
    whole_picture: AtomicBool,
    /// At most so many bits a second.
    bitrate: Mutex<Option<f32>>,
}

/// One track, and what it is sent as.
struct Outgoing {
    track: Arc<TrackLocalStaticRTP>,
    transceiver: Arc<dyn RtpTransceiver>,
    codec: Codec,
    /// For each size its name, its SSRC and the last sequence number.
    streams: Vec<(&'static str, u32, u16)>,
}

impl Outgoing {
    /// Sends a sound or a picture of the size `i`.
    async fn send(&mut self, i: usize, timestamp: u32, payloads: Vec<Vec<u8>>) {
        let (size, ssrc, number) = &mut self.streams[i];
        let Ok(Some(mid)) = self.transceiver.mid().await else {
            return; // closed meanwhile
        };
        // How the other end tells the streams apart (RFC 8843, RFC 8852).
        let mut names = vec![named(SDES_MID_URI, mid)];
        if !size.is_empty() {
            names.push(named(SDES_RTP_STREAM_ID_URI, (*size).to_owned()));
        }
        let last = payloads.len() - 1;
        for (i, payload) in payloads.into_iter().enumerate() {
            *number = number.wrapping_add(1);
            let packet = rtp::Packet {
                header: rtp::Header {
                    version: 2,
                    marker: i == last && !self.codec.is_sound(),
                    payload_type: self.codec.payload_type(),
                    sequence_number: *number,
                    timestamp,
                    ssrc: *ssrc,
                    ..Default::default()
                },
                payload: payload.into(),
            };
            // Closed meanwhile, at worst.
            let _ = self.track.write_rtp_with_extensions(packet, &names).await;
        }
    }
}

fn named(uri: &'static str, name: String) -> HeaderExtension {
    HeaderExtension::Custom {
        uri: uri.into(),
        extension: Box::new(Name(name)),
    }
}

/// The value of a header extension that is a name.
#[derive(Debug)]
struct Name(String);

impl MarshalSize for Name {
    fn marshal_size(&self) -> usize {
        self.0.len()
    }
}

impl Marshal for Name {
    fn marshal_to(&self, buffer: &mut [u8]) -> Result<usize> {
        buffer[..self.0.len()].copy_from_slice(self.0.as_bytes());
        Ok(self.0.len())
    }
}

impl Sending {
    /// Gets ready to send `footage`, which starts once the other end is connected; and the
    /// candidates to give it.
    ///
    /// # Panics
    ///
    /// If it can't.
    pub async fn new(configuration: RTCConfiguration, footage: Footage) -> (Self, Candidates) {
        let codecs: Vec<_> = [footage.sound, footage.pictures]
            .into_iter()
            .flatten()
            // Opus is offered with RED, whose packets are of it.
            .flat_map(|codec| [Some(codec), (codec == Codec::Red).then_some(Codec::Opus)])
            .flatten()
            .collect();
        let (peer, candidates) = Peer::new(configuration, &codecs, Shown::default()).await;
        let asked = Arc::<Asked>::default();
        let mut sound = None;
        let mut pictures = None;
        for (codec, sizes, track) in [
            (footage.sound, &[""][..], &mut sound),
            (footage.pictures, footage.sizes(), &mut pictures),
        ] {
            let Some(codec) = codec else { continue };
            let streams: Vec<_> = sizes.iter().map(|&s| (s, rand::random(), 0)).collect();
            let local = Arc::new(TrackLocalStaticRTP::new(MediaStreamTrack::new(
                "stream".to_owned(),
                if codec.is_sound() {
                    "sound"
                } else {
                    "pictures"
                }
                .to_owned(),
                String::new(),
                kind(codec),
                streams
                    .iter()
                    .map(|&(s, ssrc, _)| coding(codec, s, ssrc))
                    .collect(),
            )));
            let direction = RTCRtpTransceiverInit {
                direction: RTCRtpTransceiverDirection::Sendonly,
                streams: vec![],
                send_encodings: vec![],
            };
            let transceiver = peer
                .connection
                .add_transceiver_from_track(
                    Arc::clone(&local) as Arc<dyn TrackLocal>,
                    Some(direction),
                )
                .await
                .unwrap();
            *track = Some(Outgoing {
                track: local,
                transceiver,
                codec,
                streams,
            });
        }
        tokio::spawn(film(
            footage,
            sound,
            pictures,
            peer.state.clone(),
            Arc::clone(&asked),
        ));
        (Sending { peer, asked }, candidates)
    }

    /// The offer for the other end.
    ///
    /// # Panics
    ///
    /// If there is none to make.
    pub async fn offer(&self) -> String {
        self.offer_with(RTCOfferOptions::default()).await
    }

    /// An offer that looks for another way to the other end (an ICE restart), as when the
    /// computer changes networks.
    ///
    /// # Panics
    ///
    /// As [`offer`](Self::offer).
    pub async fn restart(&self) -> String {
        let options = RTCOfferOptions { ice_restart: true };
        self.offer_with(options).await
    }

    async fn offer_with(&self, options: RTCOfferOptions) -> String {
        let connection = &self.peer.connection;
        let offer = connection.create_offer(Some(options)).await.unwrap();
        let sdp = offer.sdp.clone();
        connection.set_local_description(offer).await.unwrap();
        sdp
    }

    /// Takes the other end's answer.
    ///
    /// # Panics
    ///
    /// If it is wrong.
    pub async fn answered(&self, sdp: String) {
        let answer = RTCSessionDescription::answer(sdp).unwrap();
        self.peer.remote_description(answer).await;
    }

    /// Takes a candidate of the other end.
    ///
    /// # Panics
    ///
    /// If it is wrong.
    pub async fn remote_candidate(&self, candidate: RTCIceCandidateInit) {
        self.peer.remote_candidate(candidate).await;
    }

    /// Waits until the connection is `state`.
    pub async fn is(&self, state: RTCPeerConnectionState) {
        let current = self.peer.state.clone();
        wait::until(&format!("the sending connection to be {state}"), || {
            (*current.borrow() == state).then_some(())
        })
        .await;
    }

    /// Waits until the server asks for at most `bits` bits a second.
    pub async fn is_asked_for_at_most(&self, bits: f32) {
        wait::until(&format!("a request for at most {bits} bit/s"), || {
            self.asked
                .bitrate
                .lock()
                .is_some_and(|b| b <= bits)
                .then_some(())
        })
        .await;
    }

    /// Stops sending, without a word, as when a browser is closed.
    ///
    /// # Panics
    ///
    /// If it can't.
    pub async fn stop(&self) {
        self.peer.connection.close().await.unwrap();
    }
}

fn coding(codec: Codec, size: &str, ssrc: u32) -> RTCRtpEncodingParameters {
    RTCRtpEncodingParameters {
        rtp_coding_parameters: RTCRtpCodingParameters {
            rid: size.to_owned(),
            ssrc: Some(ssrc),
            ..Default::default()
        },
        codec: rtp_codec(codec),
        ..Default::default()
    }
}

/// Notes what the other end asks for.
async fn listen(track: Arc<TrackLocalStaticRTP>, asked: Arc<Asked>) {
    while let Some(TrackLocalEvent::OnRtcpPacket(packets)) = track.poll().await {
        for packet in packets {
            let packet = packet.as_any();
            if packet.is::<PictureLossIndication>() || packet.is::<FullIntraRequest>() {
                asked.whole_picture.store(true, Relaxed);
            }
            if let Some(estimate) = packet.downcast_ref::<ReceiverEstimatedMaximumBitrate>() {
                *asked.bitrate.lock() = Some(estimate.bitrate);
            }
        }
    }
}

/// Sends sound every 20 ms and a picture every 40 ms. A whole picture comes first, and then only
/// when somebody asks for one, as browsers do it.
async fn film(
    footage: Footage,
    mut sound: Option<Outgoing>,
    mut pictures: Option<Outgoing>,
    mut state: watch::Receiver<RTCPeerConnectionState>,
    asked: Arc<Asked>,
) {
    let connected = |s: &RTCPeerConnectionState| *s == RTCPeerConnectionState::Connected;
    if state.wait_for(connected).await.is_err() {
        return;
    }
    for outgoing in [&sound, &pictures].into_iter().flatten() {
        tokio::spawn(listen(Arc::clone(&outgoing.track), Arc::clone(&asked)));
    }
    let mut kind = Picture::Whole;
    let mut ticks = time::interval(Duration::from_millis(20));
    for tick in 0_u32.. {
        ticks.tick().await;
        if *state.borrow() == RTCPeerConnectionState::Closed {
            return;
        }
        if let Some(sound) = &mut sound {
            sound.send(0, tick * 960, vec![footage.sound()]).await;
        }
        if let (0, Some(pictures)) = (tick % 2, &mut pictures) {
            if asked.whole_picture.swap(false, Relaxed) {
                kind = Picture::Whole;
            }
            for (i, size) in footage.sizes().iter().enumerate() {
                let payloads = footage.picture(size, (tick / 2) as u16, kind);
                pictures.send(i, tick * 1800, payloads).await;
            }
            kind = Picture::Change;
        }
    }
}

/// The end that shows what somebody sends.
pub struct Showing {
    peer: Peer,
    shown: Shown,
}

/// A packet that arrived.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Arrived {
    /// Its codec's MIME type.
    pub codec: String,
    /// What it carries.
    pub payload: Vec<u8>,
    /// Its place in the stream.
    pub sequence_number: u16,
    /// Of which sound or picture it is.
    pub timestamp: u32,
}

impl Arrived {
    /// Whether it begins a picture (in VP8) that can be shown without those before it.
    #[must_use]
    pub fn is_whole_picture(&self) -> bool {
        codecs::keyframe(&self.codec, &self.payload) == Some(true)
    }

    /// Whether it is of footage with the text `text`.
    #[must_use]
    pub fn carries(&self, text: &str) -> bool {
        self.payload
            .windows(text.len())
            .any(|part| part == text.as_bytes())
    }
}

/// What has arrived, and what the browser says about the line.
#[derive(Clone, Default)]
struct Shown {
    packets: Arc<Mutex<Vec<Arrived>>>,
    line: Arc<Mutex<Line>>,
}

/// A line to the internet, as a browser measures it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
#[non_exhaustive]
pub enum Line {
    /// Nothing to complain about.
    #[default]
    Good,
    /// It takes at most so many bits a second.
    Slow(f32),
    /// It loses such a part of the packets.
    Lossy(f32),
}

impl Showing {
    /// Gets ready to show a stream; and the candidates to give the other end.
    pub async fn new(configuration: RTCConfiguration) -> (Self, Candidates) {
        let shown = Shown::default();
        let (peer, candidates) = Peer::new(configuration, &Codec::ALL, shown.clone()).await;
        (Showing { peer, shown }, candidates)
    }

    /// Takes an offer, and returns the answer.
    ///
    /// # Panics
    ///
    /// If the offer is wrong.
    pub async fn answer(&self, sdp: String) -> String {
        let offer = RTCSessionDescription::offer(sdp).unwrap();
        self.peer.remote_description(offer).await;
        let connection = &self.peer.connection;
        let answer = connection.create_answer(None).await.unwrap();
        let sdp = answer.sdp.clone();
        connection.set_local_description(answer).await.unwrap();
        sdp
    }

    /// Takes a candidate of the other end.
    ///
    /// # Panics
    ///
    /// If it is wrong.
    pub async fn remote_candidate(&self, candidate: RTCIceCandidateInit) {
        self.peer.remote_candidate(candidate).await;
    }

    /// Waits until sound with `text` arrives from now on.
    pub async fn hears(&self, text: &str) -> Arrived {
        self.next("audio/", text).await
    }

    /// Waits until a picture with `text` arrives from now on.
    pub async fn sees(&self, text: &str) -> Arrived {
        self.next("video/", text).await
    }

    async fn next(&self, kind: &str, text: &str) -> Arrived {
        self.next_that(&format!("{kind} with {text:?}"), |p| {
            p.codec.starts_with(kind) && p.carries(text)
        })
        .await
    }

    async fn next_that(&self, what: &str, is_it: impl Fn(&Arrived) -> bool) -> Arrived {
        let before = self.shown.packets.lock().len();
        wait::until(what, || {
            let packets = self.shown.packets.lock();
            packets[before..].iter().find(|p| is_it(p)).cloned()
        })
        .await
    }

    /// Waits until a picture arrives from now on that can be shown without those before it.
    pub async fn sees_a_whole_picture(&self) -> Arrived {
        self.next_that("a whole picture", Arrived::is_whole_picture)
            .await
    }

    /// Everything that arrived so far.
    #[must_use]
    pub fn arrived(&self) -> Vec<Arrived> {
        self.shown.packets.lock().clone()
    }

    /// Has the browser find the line to be so, from now on.
    pub fn has_line(&self, line: Line) {
        *self.shown.line.lock() = line;
    }

    /// Closes it.
    ///
    /// # Panics
    ///
    /// If it can't.
    pub async fn close(&self) {
        self.peer.connection.close().await.unwrap();
    }
}

/// Keeps what arrives on `track`, and reports on the line.
async fn show(track: Arc<dyn TrackRemote>, shown: Shown) {
    let pictures = track.kind().await == RtpCodecKind::Video;
    let mut ticks = time::interval(Duration::from_millis(200));
    loop {
        tokio::select! {
            event = track.poll() => match event {
                Some(TrackRemoteEvent::OnRtpPacket(packet)) => {
                    let codec = track.codec(packet.header.ssrc).await;
                    shown.packets.lock().push(Arrived {
                        codec: codec.map(|c| c.mime_type).unwrap_or_default(),
                        payload: packet.payload.to_vec(),
                        sequence_number: packet.header.sequence_number,
                        timestamp: packet.header.timestamp,
                    });
                }
                Some(_) => {}
                None => return,
            },
            _ = ticks.tick(), if pictures => {
                let line = *shown.line.lock();
                let ssrcs = track.ssrcs().await;
                if let Some(report) = report(line, ssrcs) {
                    // Closed meanwhile, at worst.
                    let _ = track.write_rtcp(vec![report]).await;
                }
            }
        }
    }
}

fn report(line: Line, ssrcs: Vec<u32>) -> Option<Box<dyn rtcp::Packet>> {
    match line {
        Line::Good => None,
        Line::Slow(bitrate) => Some(Box::new(ReceiverEstimatedMaximumBitrate {
            bitrate,
            ssrcs,
            ..Default::default()
        })),
        Line::Lossy(part) => Some(Box::new(ReceiverReport {
            reports: ssrcs
                .into_iter()
                .map(|ssrc| ReceptionReport {
                    ssrc,
                    fraction_lost: (part * 256.0) as u8,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        })),
    }
}
