//! A meeting that is recorded, and what becomes of the recording.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::common::connection::Sending;
use crate::common::footage::{Codec, Footage, SIZE};
use crate::common::http::{self, Method};
use crate::common::participant::Participant;
use crate::common::server::{Files, Server};
use crate::common::wait;

/// Alice, who may record the meeting, and Bob, whom she records.
async fn alice_and_bob(
    server: &Server,
    footage: Footage,
) -> (Participant, Participant, Arc<Sending>) {
    let alice = Participant::watch(server, "meeting", "alice", "wonderland").await;
    let bob = Participant::join(server, "meeting", "bob", "hello").await;
    let camera = bob.send_stream("b1", "camera", footage).await;
    alice.stream("bob", "camera").await;
    (alice, bob, camera)
}

/// The files recorded, by name.
fn recorded(server: &Server) -> Vec<PathBuf> {
    let files = fs::read_dir(server.files.path("recordings/meeting"));
    let mut files: Vec<_> = files
        .into_iter()
        .flatten()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    files
}

/// Waits until some of the meeting is on disk.
async fn has_recorded_a_while(server: &Server) {
    wait::until("something to be recorded", || {
        let written = |path: &PathBuf| fs::metadata(path).is_ok_and(|m| m.len() > 50_000);
        recorded(server).iter().any(written).then_some(())
    })
    .await;
}

async fn stop_recording(alice: &Participant) {
    alice.group_action("unrecord", &Value::Null);
    alice
        .receives(&json!({"type": "user", "kind": "delete", "username": "RECORDING"}))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn alice_records_downloads_and_deletes() {
    let server = Server::start(Files::meeting(json!({"allow-recording": true})));
    let footage = Footage::camera("this is bob");
    let (alice, bob, _camera) = alice_and_bob(&server, footage).await;

    alice.group_action("record", &Value::Null);
    // Everybody sees that it is recorded.
    for who in [&alice, &bob] {
        who.receives(&json!({"type": "user", "kind": "add", "username": "RECORDING"}))
            .await;
    }
    alice.group_action("record", &Value::Null);
    alice
        .receives(&json!({"type": "usermessage", "kind": "error", "value": "already recording"}))
        .await;
    has_recorded_a_while(&server).await;
    stop_recording(&alice).await;
    bob.receives(&json!({"type": "user", "kind": "delete", "username": "RECORDING"}))
        .await;

    // Bob may not have the recording, nor may somebody who doesn't know alice's password.
    let page = "/recordings/meeting/";
    let get = |path: &str| server.request(Method::GET, path);
    for authorization in [
        String::new(),
        http::basic("bob", "hello"),
        http::basic("alice", "guess"),
    ] {
        let request = get(page).header("Authorization", authorization);
        let reply = http::send(request.body(()).unwrap());
        assert_eq!(reply.status, 401);
        let how = reply.header("WWW-Authenticate").to_lowercase();
        assert!(how.starts_with("basic "), "{how}");
    }
    let alices = http::basic("alice", "wonderland");
    let as_alice =
        |path: &str| http::send(get(path).header("Authorization", &alices).body(()).unwrap());

    // She finds it on the group's page of recordings, and downloads it.
    let list = as_alice(page);
    assert_eq!(list.status, 200, "{list:?}");
    let files = recorded(&server);
    assert_eq!(files.len(), 1, "{files:?}");
    let name = files[0].file_name().unwrap().to_str().unwrap();
    assert!(name.ends_with("-bob.webm"), "{name}");
    assert!(list.text().contains(name), "{}", list.text());
    let path = format!("{page}{name}");
    let download = as_alice(&path);
    assert_eq!(download.header("Content-Type"), "video/webm");
    let video = Video::read(&download.body);
    assert_eq!(video.format, "webm");
    assert_eq!(video.codecs, ["A_OPUS", "V_VP8"]);
    assert_eq!(video.size, SIZE);
    assert!(video.has("this is bob"), "not what bob showed");
    assert!(video.seconds > 0.4, "{} s", video.seconds);
    // A browser plays it from the middle.
    let part = get(&path)
        .header("Authorization", &alices)
        .header("Range", "bytes=1000-1999");
    let part = http::send(part.body(()).unwrap());
    assert_eq!(part.status, 206);
    assert_eq!(part.body, download.body[1000..2000]);
    assert_eq!(as_alice("/recordings/meeting/other.webm").status, 404);
    // Links to the page work without the last slash, too.
    for (short, to) in [
        ("/recordings", "/recordings/"),
        ("/recordings/meeting", page),
    ] {
        let reply = as_alice(short);
        assert_eq!(
            (reply.status, reply.header("Location")),
            (308, to.to_owned())
        );
    }

    // She deletes it with the button next to it.
    let press = |authorization: &str, form: &str| {
        let request = server
            .request(Method::POST, page)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Origin", server.url(""))
            .header("Authorization", authorization);
        http::send(request.body(form).unwrap())
    };
    let delete = format!("q=delete&filename={name}");
    assert_eq!(press(&http::basic("bob", "hello"), &delete).status, 401);
    for (mistake, status) in [
        ("q=rename", 400),
        ("q=delete", 400),
        ("q=delete&filename=../meeting.json", 400),
        ("q=delete&filename=other.webm", 404),
    ] {
        assert_eq!(press(&alices, mistake).status, status, "{mistake}");
    }
    assert_eq!(recorded(&server), files);
    let deleted = press(&alices, &delete);
    assert_eq!(deleted.status, 303);
    assert_eq!(deleted.header("Location"), page);
    assert!(!as_alice(page).text().contains(name), "still on the page");
    assert!(recorded(&server).is_empty(), "still on disk");
}

#[tokio::test(flavor = "multi_thread")]
async fn bob_records_and_changes_his_camera() {
    let server = Server::start(Files::meeting(json!({"allow-recording": true})));
    let footage = Footage::camera("the front camera");
    let (alice, bob, _camera) = alice_and_bob(&server, footage).await;
    bob.group_action("record", &Value::Null);
    bob.receives(&json!({"type": "usermessage", "kind": "error", "value": "not authorised"}))
        .await;
    // Only a moderator may record, so alice makes him one.
    alice.user_action("op", "bob", &Value::Null);
    bob.receives(&json!({"type": "joined", "kind": "change"}))
        .await;
    bob.group_action("record", &Value::Null);
    alice
        .receives(&json!({"type": "user", "kind": "add", "username": "RECORDING"}))
        .await;
    has_recorded_a_while(&server).await;
    bob.replace_stream("b1", "b2", Footage::camera("the back camera"))
        .await;
    let long = |path: &PathBuf| fs::metadata(path).is_ok_and(|m| m.len() > 50_000);
    wait::until("both cameras to be recorded", || {
        (recorded(&server).iter().filter(|p| long(p)).count() == 2).then_some(())
    })
    .await;
    stop_recording(&alice).await;
    let videos: Vec<_> = recorded(&server)
        .iter()
        .map(|path| Video::read(&fs::read(path).unwrap()))
        .collect();
    for camera in ["the front camera", "the back camera"] {
        let with_it = videos.iter().filter(|v| v.has(camera)).count();
        assert_eq!(with_it, 1, "{camera}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cameras_of_every_kind() {
    let server = Server::start(Files::meeting(json!({
        "allow-recording": true, "codecs": ["vp8", "vp9", "h264", "opus", "pcmu"],
    })));
    let (alice, bob, _camera) = alice_and_bob(&server, Footage::voice("the voice")).await;
    alice.group_action("record", &Value::Null);
    alice
        .receives(&json!({"type": "user", "kind": "add", "username": "RECORDING"}))
        .await;
    // They join in while it is being recorded.
    bob.send_stream(
        "b2",
        "video",
        Footage::camera("the vp9").in_codec(Codec::Vp9),
    )
    .await;
    bob.send_stream(
        "b3",
        "video",
        Footage::screen("the h264").in_codec(Codec::H264),
    )
    .await;
    let texts = ["the voice", "the vp9", "the h264"];
    wait::until("the pictures to be recorded", || {
        let files = recorded(&server);
        let long = |path: &&PathBuf| fs::metadata(path).is_ok_and(|m| m.len() > 50_000);
        (files.len() == 3 && files.iter().filter(long).count() == 2).then_some(())
    })
    .await;
    // The meeting is over when the operator stops the server; what is recorded can be played.
    let mut server = server;
    assert!(server.stop().success(), "{}", server.log());

    let mut found = BTreeMap::new();
    for path in recorded(&server) {
        let video = Video::read(&fs::read(&path).unwrap());
        assert!(video.seconds > 0.0, "{path:?} has no length");
        let text = texts.iter().find(|t| video.has(t)).unwrap();
        let extension = path.extension().unwrap().to_str().unwrap().to_owned();
        if video.codecs.iter().any(|c| c == "V_VP9") {
            assert_eq!(video.size, SIZE);
        }
        found.insert(*text, (extension, video.format, video.codecs));
    }
    let kind = |extension: &str, format: &str, codecs: &[&str]| {
        let codecs: Vec<_> = codecs.iter().map(|c| (*c).to_owned()).collect();
        (extension.to_owned(), format.to_owned(), codecs)
    };
    assert_eq!(found["the voice"], kind("webm", "webm", &["A_OPUS"]));
    assert_eq!(found["the vp9"], kind("webm", "webm", &["A_OPUS", "V_VP9"]));
    assert_eq!(
        found["the h264"],
        kind("mkv", "matroska", &["V_MPEG4/ISO/AVC"])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn where_recording_is_not_allowed() {
    let server = Server::start(Files::meeting(json!({})));
    let alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
    alice.group_action("record", &Value::Null);
    alice
        .receives(&json!({"type": "usermessage", "kind": "error", "value": "not authorised"}))
        .await;
    alice.group_action("unrecord", &Value::Null);
    alice
        .receives(&json!({"type": "usermessage", "kind": "error", "value": "not authorised"}))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_or_read_only_disk() {
    let files = Files::meeting(json!({"allow-recording": true}));
    // Where the group's recordings should go, there is a file.
    files.write("recordings/meeting", "");
    let server = Server::start(files);
    let (alice, bob, _camera) = alice_and_bob(&server, Footage::camera("bob")).await;
    alice.group_action("record", &Value::Null);
    let warning = alice
        .receives(&json!({"type": "usermessage", "kind": "warning"}))
        .await;
    assert!(
        warning["value"].as_str().unwrap().contains("Write to disk"),
        "{warning}"
    );
    // The meeting goes on.
    alice
        .stream("bob", "camera")
        .await
        .showing
        .sees("bob")
        .await;
    let warned = json!({"type": "usermessage", "kind": "warning"});
    assert!(
        !bob.has_received(&warned).await,
        "it is no concern of bob's"
    );
}

/// What a video player finds in a WebM or Matroska file (RFC 9559).
struct Video {
    /// `webm` or `matroska`.
    format: String,
    codecs: Vec<String>,
    /// Width and height.
    size: (u16, u16),
    seconds: f64,
    frames: Vec<Vec<u8>>,
}

impl Video {
    /// Reads `file`, which may still grow.
    fn read(file: &[u8]) -> Self {
        // The elements that contain others which matter here: EBML, Segment, Info, Tracks,
        // TrackEntry, Video and Cluster.
        const CONTAINERS: [u64; 7] = [
            0x1A45_DFA3,
            0x1853_8067,
            0x1549_A966,
            0x1654_AE6B,
            0xAE,
            0xE0,
            0x1F43_B675,
        ];
        let mut video = Video {
            format: String::new(),
            codecs: vec![],
            size: (0, 0),
            seconds: 0.0,
            frames: vec![],
        };
        let text = |data: &[u8]| String::from_utf8(data.to_vec()).unwrap();
        let number = |data: &[u8]| data.iter().fold(0, |n, &b| n << 8 | u64::from(b));
        let mut rest = file;
        // An element is its id and its size, whose first bytes tell how long they are, and its
        // data.
        while let Some(id_length) = rest.first().map(|b| b.leading_zeros() as usize + 1)
            && let Some(size_length) = rest.get(id_length).map(|b| b.leading_zeros() as usize + 1)
            && let Some((header, after)) = rest.split_at_checked(id_length + size_length)
        {
            let (id, size) = header.split_at(id_length);
            let id = number(id);
            rest = after;
            if CONTAINERS.contains(&id) {
                continue;
            }
            let size = number(size) & !(1 << (7 * size_length));
            let Some((data, after)) = rest.split_at_checked(size as usize) else {
                break;
            };
            rest = after;
            match id {
                0x4282 => video.format = text(data),
                0x86 => video.codecs.push(text(data)),
                0xB0 => video.size.0 = number(data) as u16,
                0xBA => video.size.1 = number(data) as u16,
                0x4489 => {
                    video.seconds = f64::from_be_bytes(data.try_into().unwrap()) / 1000.0;
                }
                // After the track, the time and the flags.
                0xA3 => video.frames.push(data[4..].to_vec()),
                _ => {}
            }
        }
        video
    }

    /// Whether it shows or says `what`.
    fn has(&self, what: &str) -> bool {
        let has = |frame: &Vec<u8>| frame.windows(what.len()).any(|w| w == what.as_bytes());
        self.frames.iter().any(has)
    }
}
