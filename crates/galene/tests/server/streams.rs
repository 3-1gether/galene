//! Cameras, microphones and screens, and those who watch them.

use std::collections::HashSet;

use serde_json::{Value, json};
use tokio::runtime::{Builder, Runtime};
use webrtc::peer_connection::RTCPeerConnectionState::Connected;

use crate::common::connection::{Line, Showing};
use crate::common::footage::{Codec, Footage};
use crate::common::participant::Participant;
use crate::common::server::{Files, Server};
use crate::common::wait;

/// Waits until `showing` gets pictures with `text`, and no more with `other`.
async fn switches(showing: &Showing, text: &str, other: &str) {
    loop {
        showing.sees(text).await;
        let before = showing.arrived().len();
        for _ in 0..10 {
            showing.sees(text).await;
        }
        let since = &showing.arrived()[before..];
        if !since.iter().any(|p| p.carries(other)) {
            return;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call() {
    let server = Server::start(Files::meeting(json!({})));
    let alice = Participant::watch(&server, "meeting", "alice", "wonderland").await;
    let bob = Participant::watch(&server, "meeting", "bob", "hello").await;

    alice
        .send_stream("a1", "camera", Footage::camera("this is alice"))
        .await;
    bob.send_stream("b1", "camera", Footage::camera("this is bob"))
        .await;
    let alices = bob.stream("alice", "camera").await.showing;
    let bobs = alice.stream("bob", "camera").await.showing;
    tokio::join!(
        alices.hears("this is alice"),
        alices.sees("this is alice"),
        bobs.hears("this is bob"),
        bobs.sees("this is bob"),
    );

    // Alice shows her screen as well, next to her camera.
    alice
        .send_stream("a2", "screenshare", Footage::screen("some slides"))
        .await;
    let screen = bob.stream("alice", "screenshare").await.showing;
    tokio::join!(screen.sees("some slides"), alices.sees("this is alice"));

    // Carol comes late. She gets a whole picture, without which her browser could show none, and
    // everything after it.
    let carol = Participant::watch(&server, "meeting", "carol", "hello").await;
    let late = carol.stream("alice", "camera").await.showing;
    let whole = late.sees_a_whole_picture().await;
    late.sees("this is alice").await;
    let mut numbers: Vec<_> = late
        .arrived()
        .iter()
        .filter(|p| p.codec == "video/VP8")
        .map(|p| p.sequence_number.wrapping_sub(whole.sequence_number))
        .filter(|&n| n < 0x8000)
        .collect();
    numbers.sort_unstable();
    assert!(
        numbers.iter().copied().eq(0..numbers.len() as u16),
        "gaps: {numbers:?}"
    );

    // The slides are over, and bob closes his browser.
    alice.stop_stream("a2").await;
    bob.stream_ends("alice", "screenshare").await;
    alices.sees("this is alice").await;
    drop(bob);
    alice.stream_ends("bob", "camera").await;
    carol.stream_ends("bob", "camera").await;
    late.hears("this is alice").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn everybody_chooses_what_to_watch() {
    let server = Server::start(Files::meeting(json!({})));
    let alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
    alice
        .send_stream("a1", "camera", Footage::camera("alice").in_two_sizes())
        .await;
    alice
        .send_stream("a2", "screenshare", Footage::screen("slides"))
        .await;

    // Bob has turned the video off, carol has a small window, and dave wants only the slides.
    let bob = Participant::join(&server, "meeting", "bob", "hello").await;
    bob.request(&json!({"": ["audio"]}));
    let carol = Participant::join(&server, "meeting", "carol", "hello").await;
    carol.request(&json!({"camera": ["audio", "video-low"], "": ["audio", "video"]}));
    let dave = Participant::join(&server, "meeting", "dave", "hello").await;
    dave.request(&json!({"screenshare": ["video"]}));

    let bobs = bob.stream("alice", "camera").await.showing;
    bobs.hears("alice").await;
    let carols = carol.stream("alice", "camera").await;
    carols.showing.hears("alice").await;
    switches(&carols.showing, "alice, small", "alice, large").await;
    let slides = dave.stream("alice", "screenshare").await.showing;
    slides.sees("slides").await;
    let videos = bobs.arrived();
    assert!(
        !videos.iter().any(|p| p.codec == "video/VP8"),
        "bob gets video"
    );
    assert!(
        !dave
            .has_received(&json!({"type": "offer", "label": "camera"}))
            .await,
        "dave too"
    );

    // Carol makes the window larger, and later turns the video off.
    let stream = |request| json!({"type": "requestStream", "id": carols.id, "request": request});
    carol.send(&stream(json!(["audio", "video"])));
    switches(&carols.showing, "alice, large", "alice, small").await;
    carol.send(&stream(json!(["audio"])));
    carols.showing.hears("alice").await;
    // Dave has seen enough.
    dave.request(&json!({}));
    dave.stream_ends("alice", "screenshare").await;
    // Bob turns the video on.
    bob.request(&json!({"": ["audio", "video"]}));
    bob.stream("alice", "screenshare")
        .await
        .showing
        .sees("slides")
        .await;
    let camera = bob.stream("alice", "camera").await.showing;
    switches(&camera, "alice, large", "alice, small").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn on_a_slow_line() {
    let server = Server::start(Files::meeting(json!({"codecs": ["vp8", "h264", "opus"]})));
    let alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
    alice
        .send_stream("a1", "camera", Footage::camera("alice"))
        .await;
    let bob = Participant::watch(&server, "meeting", "bob", "hello").await;
    let carol = Participant::watch(&server, "meeting", "carol", "hello").await;
    let bobs = bob.stream("alice", "camera").await.showing;
    let carols = carol.stream("alice", "camera").await.showing;
    tokio::join!(bobs.sees("alice"), carols.sees("alice"));

    // Bob's line gets slow: he gets fewer pictures than carol, and still hears everything.
    let pictures_since = |showing: &Showing, n: usize| {
        let arrived = showing.arrived();
        let pictures = arrived[n..].iter().filter(|p| p.codec == "video/VP8");
        pictures.map(|p| p.timestamp).collect::<HashSet<_>>().len()
    };
    let compare = async || {
        let (bob, carol) = (bobs.arrived().len(), carols.arrived().len());
        while pictures_since(&carols, carol) < 25 {
            carols.sees("alice").await;
        }
        (pictures_since(&bobs, bob), pictures_since(&carols, carol))
    };
    bobs.has_line(Line::Slow(200_000.0));
    loop {
        let (bobs, carols) = compare().await;
        if bobs * 3 < carols * 2 {
            break;
        }
    }
    bobs.hears("alice").await;
    // It gets better.
    bobs.has_line(Line::Slow(5_000_000.0));
    loop {
        let (bobs, carols) = compare().await;
        if bobs * 10 > carols * 9 {
            break;
        }
    }

    // Dave's camera sends pictures that can't be left out (H.264), so he is asked to send less,
    // and even less when much of it gets lost.
    let dave = Participant::join(&server, "meeting", "dave", "hello").await;
    let footage = Footage::camera("dave").in_codec(Codec::H264);
    let camera = dave.send_stream("d1", "camera", footage).await;
    let daves = bob.stream("dave", "camera").await.showing;
    daves.sees("dave").await;
    daves.has_line(Line::Slow(250_000.0));
    camera.is_asked_for_at_most(360_000.0).await;
    daves.has_line(Line::Lossy(0.3));
    camera.is_asked_for_at_most(310_000.0).await;
    daves.sees("dave").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cameras_of_every_kind() {
    let files = Files::meeting(json!({"codecs": ["vp9", "h264", "vp8", "red", "opus"]}));
    let server = Server::start(files);
    let alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
    let bob = Participant::watch(&server, "meeting", "bob", "hello").await;
    let mut red = Footage::voice("twice");
    red.sound = Some(Codec::Red);
    for (label, footage) in [
        ("h264", Footage::camera("h264").in_codec(Codec::H264)),
        ("vp9", Footage::camera("vp9").in_codec(Codec::Vp9)),
    ] {
        alice.send_stream(label, label, footage).await;
        let shown = bob.stream("alice", label).await.showing;
        shown.sees(label).await;
        shown.hears(label).await;
    }
    alice.send_stream("red", "red", red).await;
    let twice = bob
        .stream("alice", "red")
        .await
        .showing
        .hears("twice")
        .await;
    assert_eq!(twice.codec, "audio/red");

    // VP9 comes in layers: a small window needs only the coarse one, and a slow line takes no
    // more.
    let vp9 = bob.stream("alice", "vp9").await;
    vp9.showing.sees("fine vp9").await;
    bob.send(&json!({"type": "requestStream", "id": vp9.id, "request": ["audio", "video-low"]}));
    switches(&vp9.showing, "coarse vp9", "fine vp9").await;
    bob.send(&json!({"type": "requestStream", "id": vp9.id, "request": ["audio", "video"]}));
    vp9.showing.sees("fine vp9").await;
    vp9.showing.has_line(Line::Slow(100_000.0));
    switches(&vp9.showing, "coarse vp9", "fine vp9").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn alice_changes_her_camera() {
    let server = Server::start(Files::meeting(json!({})));
    let alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
    let bob = Participant::watch(&server, "meeting", "bob", "hello").await;
    let front = alice
        .send_stream("a1", "camera", Footage::camera("front"))
        .await;
    let first = bob.stream("alice", "camera").await;
    first.showing.sees("front").await;

    // Her computer goes to another network: the web client offers the same stream again.
    let sdp = front.restart().await;
    alice.send(&json!({"type": "offer", "id": "a1", "label": "camera", "sdp": sdp}));
    alice.receives(&json!({"type": "answer", "id": "a1"})).await;
    alice.receives(&json!({"type": "answer", "id": "a1"})).await;
    front.is(Connected).await;
    first.showing.sees("front").await;

    // Bob's does, too: his asks for another offer.
    bob.send(&json!({"type": "renegotiate", "id": first.id}));
    bob.receives(&json!({"type": "offer", "id": first.id}))
        .await;
    bob.receives(&json!({"type": "offer", "id": first.id}))
        .await;
    first.showing.sees("front").await;

    // She takes the other camera, which takes the place of the first.
    alice
        .replace_stream("a1", "a2", Footage::camera("back"))
        .await;
    let offer = bob
        .receives(&json!({"type": "offer", "replace": first.id}))
        .await;
    let second = bob.stream("alice", "camera").await;
    assert_eq!(second.id, offer["id"].as_str().unwrap());
    second.showing.sees("back").await;
}

/// Alice and bob sit in a train, where everything of theirs stops for half a minute. Carol, at
/// home, sees alice again afterwards, and bob sees carol again, without anybody doing anything.
#[test]
fn in_a_tunnel() {
    let home = Runtime::new().unwrap();
    let server = Server::start(Files::meeting(json!({})));
    let carol = home.block_on(async {
        let carol = Participant::watch(&server, "meeting", "carol", "hello").await;
        carol
            .send_stream("c1", "camera", Footage::camera("carol"))
            .await;
        carol
    });
    // One thread, so that nothing goes on while it waits.
    let train = Builder::new_current_thread().enable_all().build().unwrap();
    let (alice, _bob, bobs, carols) = train.block_on(async {
        let alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
        alice
            .send_stream("a1", "camera", Footage::camera("alice"))
            .await;
        let bob = Participant::watch(&server, "meeting", "bob", "hello").await;
        let bobs = bob.stream("carol", "camera").await;
        bobs.showing.sees("carol").await;
        let carols = carol.stream("alice", "camera").await;
        carols.showing.sees("alice").await;
        (alice, bob, bobs, carols)
    });

    // The tunnel is long enough for the server to give up on both connections.
    let line = |who: &str, kind: &str, id: &str| format!("{who} <- {kind}  id={id}");
    let offer = line("bob", "offer", &bobs.id);
    let offers = |log: &str| log.matches(&offer).count();
    let before = offers(&server.log());
    let last_picture = || {
        let arrived = bobs.showing.arrived();
        let pictures = arrived.iter().filter(|p| p.codec == "video/VP8");
        pictures.map(|p| p.timestamp).next_back().unwrap()
    };
    let entered = last_picture();
    wait::until_blocking("the server to give up on them", || {
        let log = server.log();
        let alices = log.contains(&line("alice", "renegotiate", "a1"));
        (alices && offers(&log) > before).then_some(())
    });

    train.block_on(async {
        // Pictures of now (they count 90,000 a second), not some that were still on their way.
        wait::until("carol's pictures", || {
            (last_picture() - entered > 25 * 90_000).then_some(())
        })
        .await;
        for _ in 0..2 {
            alice.receives(&json!({"type": "answer", "id": "a1"})).await;
        }
        carols.showing.sees("alice").await;
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn bob_can_not_play_it() {
    let server = Server::start(Files::meeting(json!({})));
    let alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
    alice
        .send_stream("a1", "camera", Footage::camera("alice"))
        .await;
    let bob = Participant::watch(&server, "meeting", "bob", "hello").await;
    let carol = Participant::watch(&server, "meeting", "carol", "hello").await;
    let stream = bob.stream("alice", "camera").await;
    // His browser says so, and gets nothing more of it; the others do.
    bob.send(&json!({"type": "abort", "id": stream.id}));
    bob.stream_ends("alice", "camera").await;
    let shown = carol.stream("alice", "camera").await.showing;
    shown.sees("alice").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn who_may_not_show_anything() {
    let server = Server::start(Files::meeting(json!({
        "wildcard-user": {"password": "hello", "permissions": "present"},
        "users": {
            "alice": {"password": "wonderland", "permissions": "op"},
            "olga": {"password": "o", "permissions": "observe"},
        },
    })));
    let alice = Participant::watch(&server, "meeting", "alice", "wonderland").await;
    let olga = Participant::join(&server, "meeting", "olga", "o").await;
    olga.send_stream("o1", "camera", Footage::camera("olga"))
        .await;
    olga.receives(&json!({"type": "abort", "id": "o1"})).await;
    olga.receives(&json!({"type": "usermessage", "kind": "error", "value": "not authorised"}))
        .await;

    // Bob may, until alice takes it back.
    let bob = Participant::join(&server, "meeting", "bob", "hello").await;
    bob.send_stream("b1", "camera", Footage::camera("bob"))
        .await;
    alice
        .stream("bob", "camera")
        .await
        .showing
        .sees("bob")
        .await;
    alice.user_action("unpresent", "bob", &Value::Null);
    bob.receives(&json!({"type": "abort", "id": "b1"})).await;
    alice.stream_ends("bob", "camera").await;
    alice.user_action("present", "bob", &Value::Null);
    bob.receives(
        &json!({"type": "joined", "kind": "change", "permissions": ["message", "present"]}),
    )
    .await;
    bob.send_stream("b2", "camera", Footage::camera("bob"))
        .await;
    alice
        .stream("bob", "camera")
        .await
        .showing
        .sees("bob")
        .await;

    // Something that no browser sends doesn't disturb the others.
    bob.send(&json!({"type": "offer", "id": "b3", "label": "camera", "sdp": "nonsense"}));
    bob.receives(&json!({"type": "abort", "id": "b3"})).await;
    // Nor do more cameras than anybody has.
    for i in 0..8 {
        let id = format!("more{i}");
        bob.send_stream(&id, "camera", Footage::voice("bob")).await;
    }
    bob.receives(&json!({"type": "usermessage", "kind": "error"}))
        .await;
    alice.stream("bob", "camera").await;
}
