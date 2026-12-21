//! Connection statistics served at /galene-api/v0/.stats (stats/stats.go).

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::time;
use webrtc::peer_connection::{PeerConnection, RTCStatsReportEntry, StatsSelector};

use crate::group;
use crate::media::{DownConn, UpConn};

/// Jitter in milliseconds from RTP timestamp units.
fn jitter_ms(jitter: u32, clock_rate: u32) -> f64 {
    if clock_rate == 0 {
        0.0
    } else {
        f64::from(jitter) * 1000.0 / f64::from(clock_rate)
    }
}

/// The round-trip time in ms of a connection's selected ICE candidate pair (its STUN consent
/// checks), if measured: the RTCP-based one Galène reports isn't computed here (media.rs).
async fn rtt(pc: &dyn PeerConnection) -> Option<f64> {
    let report = pc.get_stats(Instant::now(), StatsSelector::None).await;
    let RTCStatsReportEntry::IceCandidatePair(p) =
        report.get(&report.transport()?.selected_candidate_pair_id)?
    else {
        return None;
    };
    (p.current_round_trip_time > 0.0).then_some(p.current_round_trip_time * 1000.0)
}

/// The statistics of a published stream, as JSON.
///
/// They are its id, and for each track its bitrate and the most its subscribers can take (in
/// bits per second), the loss the server last reported to the publisher (a fraction), its jitter
/// in milliseconds, and the connection's round-trip time in milliseconds when measured.
pub async fn up(c: &UpConn) -> Value {
    let rtt = rtt(c.peer_connection.as_ref()).await;
    let tracks: Vec<Value> = c
        .tracks()
        .iter()
        .map(|t| {
            // What the server last reported to the publisher (its receiver reports).
            let reception = c.reports.get(t.ssrc).unwrap_or_default();
            let mut v = json!({
                "bitrate": t.rate.estimate() * 8,
                "maxBitrate": t.max_up_bitrate(),
                "loss": f64::from(reception.fraction_lost) / 256.0,
                "codec": t.codec.mime_type,
            });
            let j = jitter_ms(reception.jitter, t.codec.clock_rate);
            if j > 0.0 {
                v["jitter"] = j.into();
            }
            if let Some(rtt) = rtt {
                v["rtt"] = rtt.into();
            }
            v
        })
        .collect();
    json!({ "id": c.id, "tracks": tracks })
}

/// The statistics of a stream sent to a subscriber, as JSON: as [`up`]'s, with the
/// subscriber's reports and the bitrate it can take.
pub async fn down(c: &DownConn) -> Value {
    let rtt = rtt(c.peer_connection.as_ref()).await;
    let tracks: Vec<Value> = c
        .tracks
        .iter()
        .map(|t| {
            let reception = *t.stats.reception.lock();
            let mut v = json!({
                "bitrate": t.stats.rate.estimate() * 8,
                "maxBitrate": t.stats.bitrate_limit().bitrate,
                "loss": f64::from(reception.fraction_lost) / 256.0,
                "codec": t.remote.codec.mime_type,
            });
            let j = jitter_ms(reception.jitter, t.remote.codec.clock_rate);
            if j > 0.0 {
                v["jitter"] = j.into();
            }
            if let Some(rtt) = rtt {
                v["rtt"] = rtt.into();
            }
            v
        })
        .collect();
    json!({ "id": c.id, "tracks": tracks })
}

/// stats.GetGroups: every group, sorted by name, with its clients' connections.
pub async fn groups() -> Value {
    let mut names = group::names();
    names.sort();
    let mut out = vec![];
    for name in &names {
        let Some(g) = group::get(name) else {
            continue;
        };
        let mut clients = vec![];
        for c in g.clients(None) {
            let Some(rx) = c.stats() else { continue };
            if let Ok(Ok(v)) = time::timeout(Duration::from_secs(2), rx).await {
                clients.push(v);
            }
        }
        clients.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        let mut v = json!({ "name": g.name });
        if !clients.is_empty() {
            v["clients"] = clients.into();
        }
        out.push(v);
    }
    Value::Array(out)
}
