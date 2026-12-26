//! A program built on the library, with pages and rules of its own: what its users see.
//!
//! This file is that program, too: the test starts itself with the server's flags.

#![allow(
    clippy::unwrap_used,
    clippy::missing_assert_message,
    reason = "a test, though it has a main function"
)]

#[allow(dead_code, reason = "the tests of the server use the rest")]
mod common;

use std::borrow::Cow;
use std::env;

use axum::Router;
use axum::routing;
use galene::App;
use rust_embed::{EmbeddedFile, Metadata};
use serde_json::json;
use tokio::runtime::Runtime;
#[cfg(feature = "whip")]
use webrtc::peer_connection::RTCConfiguration;

#[cfg(feature = "whip")]
use common::connection::Sending;
use common::footage::{Codec, Footage};
use common::http::{self, Method};
use common::participant::Participant;
use common::server::{Files, Server};

fn main() {
    // The test harness passes options such as --nocapture, and never this one.
    if env::args().any(|arg| arg == "-http") {
        galene::main(App {
            name: "myapp",
            asset,
            routes: || Router::new().route("/hello", routing::get(|| async { "Hello!" })),
            home: Some("/app/"),
            codecs: |group| match group {
                "films" => vec!["h264".to_owned(), "opus".to_owned()],
                _ => vec![],
            },
            joinable: |group| group != "accounts",
            init: |_| log::info!(target: "myapp", "ready for visitors"),
        });
    } else {
        Runtime::new().unwrap().block_on(visitors());
        println!("visitors of the app ... ok");
    }
}

/// The app's web pages, built into it.
fn asset(path: &str) -> Option<EmbeddedFile> {
    let (page, kind) = match path {
        "app/index.html" => ("<title>My app</title>", "text/html"),
        "404.html" => ("<title>Lost?</title>", "text/html"),
        _ => return None,
    };
    Some(EmbeddedFile {
        data: Cow::Borrowed(page.as_bytes()),
        metadata: Metadata::__rust_embed_new([7; 32], None, None, kind),
    })
}

async fn visitors() {
    let files = Files::new();
    let anybody = json!({
        "wildcard-user": {"password": {"type": "wildcard"}, "permissions": "present"},
    });
    files.group("accounts", &anybody);
    files.group("films", &anybody);
    let program = env::current_exe().unwrap();
    let mut server = Server::start_program(&program, files, &["-insecure", "-turn", ""]);
    let get = |path: &str| http::send(server.request(Method::GET, path).body(()).unwrap());

    // The front page is the app's, and so are the pages it adds.
    let front = get("/");
    assert_eq!(front.header("Location"), "/app/", "{front:?}");
    let page = get("/app/");
    assert_eq!(page.text(), "<title>My app</title>");
    assert_eq!(page.header("Content-Type"), "text/html");
    let again = server
        .request(Method::GET, "/app/")
        .header("If-None-Match", page.header("ETag"));
    assert_eq!(http::send(again.body(()).unwrap()).status, 304);
    assert_eq!(get("/app").header("Location"), "/app/");
    assert_eq!(get("/hello").text(), "Hello!");
    let lost = get("/elsewhere/");
    assert_eq!(
        (lost.status, lost.text()),
        (404, "<title>Lost?</title>".to_owned())
    );

    // A group that only holds accounts seems not to be there.
    let bob = Participant::connect(&server, "bob").await;
    bob.ask_to_join("accounts", "bob", "");
    bob.receives(&json!({
        "type": "joined", "kind": "fail", "value": "group does not exist",
    }))
    .await;

    // Films are sent in the format that the app chose for them, from the page and by
    // broadcasting software.
    let film = |text: &str| Footage::camera(text).in_codec(Codec::H264);
    let watcher = Participant::watch(&server, "films", "watcher", "").await;
    bob.ask_to_join("films", "bob", "");
    bob.receives(&json!({"type": "joined", "kind": "join"}))
        .await;
    bob.send_stream("b1", "video", film("a film")).await;
    let shown = watcher.stream("bob", "video").await.showing;
    assert_eq!(shown.sees("a film").await.codec, Codec::H264.mime_type());
    #[cfg(feature = "whip")]
    {
        let (sending, _candidates) =
            Sending::new(RTCConfiguration::default(), film("another film")).await;
        let offer = server
            .request(Method::POST, "/group/films/.whip")
            .header("Content-Type", "application/sdp");
        let answer = http::send(offer.body(sending.offer().await).unwrap());
        assert_eq!(answer.status, 201, "{}", answer.text());
        sending.answered(answer.text()).await;
        let shown = watcher.stream("whip", "").await.showing;
        assert_eq!(
            shown.sees("another film").await.codec,
            Codec::H264.mime_type()
        );
    }

    assert!(server.stop().success(), "{}", server.log());
    let log = server.log();
    assert!(log.contains("myapp listening on http port"), "{log}");
    assert!(log.contains("ready for visitors"), "{log}");
}
