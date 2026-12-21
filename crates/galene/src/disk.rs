//! The recorder (diskwriter/diskwriter.go): a group member that writes every published
//! stream to a WebM file under -recordings.

use std::collections::HashMap;
use std::future;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use galene_diskwriter::{Action, Kind, Recorder, StreamRecorder, TrackSpec};
use parking_lot::Mutex;
use rtc::rtp;
use rtc::rtp_transceiver::rtp_sender::RtpCodecKind;
use serde_json::{Map, Value};
use tokio::sync::{broadcast, oneshot};
use tokio::task;

use crate::group::{self, Client, Group, JoinError};
use crate::media::{TimeOffset, UpConn, UpTrack};

/// The recorder of one group: a member named `RECORDING`, with the `system` permission, that
/// writes the streams it is sent to files under the recordings directory.
///
/// Of each stream it records the first audio track and the best video layer, into
/// `<recordings>/<group>/`. It leaves the group when kicked, as by the `unrecord` group action.
pub struct DiskClient {
    id: String,
    group: Arc<Group>,
    recorder: Recorder,
    me: Weak<DiskClient>,
    /// One stop signal per recorded stream; dropping it ends the recording.
    conns: Mutex<Option<HashMap<String, oneshot::Sender<()>>>>,
}

/// Adds a recorder to the group `g`.
///
/// It records what the group's members send it: they are asked to with
/// [`Client::request_conns`], as the `record` group action does, and new streams reach it as
/// they reach every member.
///
/// # Errors
///
/// Those of [`group::add_client`]: [`JoinError::NotFound`] if the group's file is gone, and
/// [`JoinError::Internal`] if it can't be read.
pub fn start(g: &Arc<Group>) -> Result<Arc<dyn Client>, JoinError> {
    let client = Arc::new_cyclic(|me| DiskClient {
        id: hex_id(),
        group: g.clone(),
        recorder: Recorder::new(crate::server().recordings_dir.clone()),
        me: me.clone(),
        conns: Mutex::new(Some(HashMap::new())),
    });
    group::add_client(&g.name, client.clone(), None)?;
    Ok(client)
}

fn hex_id() -> String {
    rand::random::<[u8; 16]>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Client for DiskClient {
    fn id(&self) -> String {
        self.id.clone()
    }
    fn username(&self) -> String {
        "RECORDING".into()
    }
    fn permissions(&self) -> Vec<String> {
        vec!["system".into()]
    }
    fn data(&self) -> Map<String, Value> {
        Map::new()
    }
    fn addr(&self) -> Option<SocketAddr> {
        None
    }
    fn init(&self, _: String, _: Vec<String>) {}
    fn push_client(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &[String],
        _: &Map<String, Value>,
    ) {
    }
    fn request_conns(&self, _: Arc<dyn Client>, _: &Arc<Group>, _: &str) {}
    fn joined(&self, _: &str, _: &str) {}
    fn is_recorder(&self) -> bool {
        true
    }

    fn push_conn(
        &self,
        g: &Arc<Group>,
        id: &str,
        up: Option<Arc<UpConn>>,
        tracks: Vec<Arc<UpTrack>>,
        replace: &str,
    ) {
        if !Arc::ptr_eq(g, &self.group) {
            return;
        }
        let mut conns = self.conns.lock();
        let Some(conns) = conns.as_mut() else { return };
        if !replace.is_empty() {
            conns.remove(replace);
        }
        conns.remove(id);
        let Some(up) = up else { return };
        // The first audio track and the best video layer (tracks are sorted best first).
        let chosen: Vec<Arc<UpTrack>> = [RtpCodecKind::Audio, RtpCodecKind::Video]
            .iter()
            .filter_map(|k| tracks.iter().find(|t| t.kind == *k).cloned())
            .collect();
        let specs: Vec<TrackSpec> = chosen
            .iter()
            .map(|t| TrackSpec {
                kind: if t.kind == RtpCodecKind::Audio {
                    Kind::Audio
                } else {
                    Kind::Video
                },
                mime_type: t.codec.mime_type.clone(),
                clock_rate: t.codec.clock_rate,
                channels: t.codec.channels,
                fmtp: t.codec.sdp_fmtp_line.clone(),
            })
            .collect();
        // Told from a task of its own: a WHIP client calls this under its lock, which a join takes
        // under the group's, as wall_ops does.
        let warn = |warnings: Vec<String>| {
            let g = g.clone();
            tokio::spawn(async move {
                for w in &warnings {
                    g.wall_ops(w);
                }
            });
        };
        let rec = match self.recorder.open(&g.name, &up.username, &specs) {
            Ok(r) => r,
            Err(e) => return warn(vec![format!("Write to disk: {e}")]),
        };
        warn(rec.warnings().to_vec());
        let (stop, stopped) = oneshot::channel();
        conns.insert(up.id.clone(), stop);
        tokio::spawn(record(rec, chosen, stopped, g.clone()));
    }

    fn kick(&self, _: &str, _: Option<&str>, _: &str) {
        self.close();
        if let Some(me) = self.me.upgrade() {
            group::delete_client(&self.group, me.as_ref());
        }
    }

    fn close(&self) {
        // Dropping the senders stops every recording task.
        self.conns.lock().take();
    }
}

async fn recv(rx: &mut Option<broadcast::Receiver<rtp::Packet>>) -> Option<rtp::Packet> {
    let Some(r) = rx else {
        return future::pending().await;
    };
    loop {
        match r.recv().await {
            Ok(p) => return Some(p),
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => return None,
        }
    }
}

async fn record(
    mut rec: StreamRecorder,
    tracks: Vec<Arc<UpTrack>>,
    mut stopped: oneshot::Receiver<()>,
    g: Arc<Group>,
) {
    let mut rx: Vec<Option<broadcast::Receiver<rtp::Packet>>> =
        tracks.iter().map(|t| Some(t.subscribe())).collect();
    rx.resize_with(2, || None);
    let mut reports: Vec<Option<TimeOffset>> = vec![None; tracks.len()];
    for t in &tracks {
        if t.kind == RtpCodecKind::Video {
            t.request_keyframe();
        }
    }
    let [a, b] = &mut rx[..] else {
        unreachable!("two slots")
    };
    loop {
        let (index, packet) = tokio::select! {
            _ = &mut stopped => break,
            p = recv(a) => (0, p),
            p = recv(b) => (1, p),
        };
        let Some(packet) = packet else { break };
        let track = &tracks[index];
        let report = *track.sender_report.lock();
        if report != reports[index] {
            reports[index] = report;
            if let Some(offset) = report {
                rec.set_time_offset(index, offset.ntp, offset.rtp);
            }
        }
        // Small blocking file writes; keep them off the other tasks on this thread.
        match task::block_in_place(|| rec.write_rtp(index, &packet)) {
            Ok(Action::RequestKeyframe) => track.request_keyframe(),
            Ok(Action::None | _) => {}
            Err(e) => g.wall_ops(&format!("Write to disk: {e}")),
        }
    }
    if let Err(e) = task::spawn_blocking(move || rec.close())
        .await
        .unwrap_or(Ok(()))
    {
        g.wall_ops(&format!("Write to disk: {e}"));
    }
}
