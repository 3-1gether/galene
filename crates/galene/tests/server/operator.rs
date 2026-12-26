//! The operator, who starts the server, looks after it and stops it.

use std::fs;
use std::process::ExitStatus;

use nix::sys::signal::Signal;
use rcgen::CertifiedKey;
use serde_json::json;

use crate::common::footage::Footage;
use crate::common::http::{self, Method};
use crate::common::participant::Participant;
use crate::common::server::{self, Files, Server};
use crate::common::wait;

/// A call on `server`: whoever comes second sees and hears the first.
async fn a_call_works(server: &Server) {
    let alice = Participant::join(server, "meeting", "alice", "wonderland").await;
    alice
        .send_stream("a1", "camera", Footage::camera("alice"))
        .await;
    let bob = Participant::watch(server, "meeting", "bob", "hello").await;
    let shown = bob.stream("alice", "camera").await.showing;
    tokio::join!(shown.sees("alice"), shown.hears("alice"));
}

/// Where the server offers to take media: the ports and the kinds of its ICE candidates.
async fn offered(server: &Server) -> Vec<(u16, String)> {
    let carol = Participant::join(server, "meeting", "carol", "hello").await;
    carol
        .send_stream("c1", "camera", Footage::voice("carol"))
        .await;
    let ice = json!({"type": "ice", "id": "c1"});
    carol.receives(&ice).await;
    let candidates = carol.received(&ice).await.into_iter().map(|message| {
        // "candidate:<foundation> <component> <protocol> <priority> <address> <port> typ <kind>"
        let candidate = message["candidate"]["candidate"].as_str().unwrap();
        let fields: Vec<_> = candidate.split(' ').collect();
        (fields[5].parse().unwrap(), fields[7].to_owned())
    });
    candidates.collect()
}

#[test]
fn mistakes_on_the_command_line() {
    let code = |status: ExitStatus| status.code().unwrap();
    let (_, help) = server::run(&["-help"]);
    for flag in [
        "-http",
        "-insecure",
        "-data",
        "-groups",
        "-recordings",
        "-static",
        "-udp-range",
        "-turn",
        "-relay-only",
        "-mdns",
    ] {
        assert!(help.contains(flag), "{flag} isn't explained:\n{help}");
    }
    for (flags, complaint) in [
        (
            &["-htp", ":8443"][..],
            "flag provided but not defined: -htp",
        ),
        (&["-http"], "flag needs an argument: -http"),
        (&["-insecure=perhaps"], "invalid boolean value"),
        (&["now"], "unexpected argument now"),
    ] {
        let (status, output) = server::run(flags);
        assert_eq!(code(status), 2, "{flags:?}");
        assert!(output.contains(complaint), "{flags:?}: {output}");
        assert!(output.contains("Usage of galene"), "{flags:?}: {output}");
    }
    for range in ["high", "4000-3000", "0-10", "1-2-3"] {
        let (status, output) = server::run(&["-udp-range", range]);
        assert_eq!(code(status), 1, "{range}");
        assert!(output.contains("UDP"), "{range}: {output}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_servers_on_one_port() {
    let first = Server::start(Files::new());
    let address = format!("127.0.0.1:{}", first.port);
    let files = Files::new();
    let data = files.path("data").display().to_string();
    let (status, output) =
        server::run(&["-insecure", "-turn", "", "-data", &data, "-http", &address]);
    assert_eq!(status.code(), Some(1));
    assert!(output.contains("in use"), "{output}");
    let mux = Server::start_with(
        Files::new(),
        &[
            "-insecure",
            "-turn",
            "",
            "-udp-range",
            &first.port.to_string(),
        ],
    );
    let (status, output) = server::run(&["-udp-range", &first.port.to_string()]);
    assert_eq!(status.code(), Some(1));
    assert!(output.contains("UDP"), "{output}");
    drop(mux);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_stops_during_a_meeting() {
    for signal in [Signal::SIGINT, Signal::SIGTERM] {
        let mut server = Server::start(Files::meeting(json!({})));
        let alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
        assert!(server.signal(signal).success(), "{}", server.log());
        alice
            .receives(&json!({
                "type": "usermessage", "kind": "kicked", "value": "server is shutting down",
            }))
            .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_change_while_the_server_runs() {
    let files = Files::new();
    // Its files are elsewhere, with flags as Go programs take them, too.
    files.write("etc/config.json", "{}");
    let flags = [
        "--insecure=true",
        "-turn=",
        "-groups=here",
        "-data",
        "etc",
        "-recordings",
        "there",
        "-mdns",
        "-cpuprofile",
        "cpu.prof",
    ];
    let server = Server::start_with(files, &flags);
    let bob = Participant::connect(&server, "bob").await;
    let join = async |kind: &str| {
        bob.ask_to_join("new", "bob", "hello");
        let answer = bob
            .receives(&json!({"type": "joined", "kind": kind, "group": "new"}))
            .await;
        if kind == "join" {
            bob.send(&json!({"type": "join", "kind": "leave", "group": "new"}));
            bob.receives(&json!({"type": "joined", "kind": "leave"}))
                .await;
        }
        answer
    };
    join("fail").await;

    let group = |permissions: &str| {
        json!({"wildcard-user": {"password": "hello", "permissions": permissions}}).to_string()
    };
    server.files.write("here/new.json", group("observe"));
    let permissions = join("join").await["permissions"].take();
    assert!(permissions.is_null(), "{permissions}");
    server.files.write("here/new.json", group("present"));
    let permissions = join("join").await["permissions"].take();
    assert!(
        permissions.as_array().unwrap().contains(&json!("present")),
        "{permissions}"
    );
    // Those who are there learn that it has another name now as soon as somebody else comes.
    let alice = Participant::join(&server, "new", "alice", "hello").await;
    let renamed = json!({"displayName": "The choir", "wildcard-user": {"password": "hello"}});
    server.files.write("here/new.json", renamed.to_string());
    join("join").await;
    alice
        .receives(&json!({
            "type": "joined", "kind": "change", "status": {"displayName": "The choir"},
        }))
        .await;
    drop(alice);
    // A mistake in it: nobody gets in until it is corrected.
    server.files.write("here/new.json", "{\"wildcard-user\": ");
    join("fail").await;
    server.files.write("here/new.json", group("present"));
    join("join").await;
    fs::remove_file(server.files.path("here/new.json")).unwrap();
    join("fail").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn over_https() {
    let front = |server: &Server| server.request(Method::GET, "/").body(()).unwrap();
    let certificate = |name: &str| rcgen::generate_simple_self_signed([name.to_owned()]).unwrap();

    // Without a certificate, the server makes one up, which browsers warn of.
    let flags = ["-turn", "", "-static", "static"];
    let files = Files::new();
    files.write("static/index.html", "secure");
    let server = Server::start_with(files, &flags);
    assert_eq!(http::send(front(&server)).text(), "secure");
    let CertifiedKey { cert, signing_key } = certificate("localhost");
    assert!(
        http::send_trusting(&cert.pem(), front(&server)).is_err(),
        "not the same"
    );

    // With the operator's own, they don't.
    let files = Files::new();
    files.write("static/index.html", "secure");
    files.write("data/cert.pem", cert.pem());
    files.write("data/key.pem", signing_key.serialize_pem());
    let server = Server::start_with(files, &flags);
    let reply = http::send_trusting(&cert.pem(), front(&server)).unwrap();
    assert_eq!(reply.text(), "secure");

    // With a key that belongs to another, it says so rather than start.
    let files = Files::new();
    files.write("cert.pem", "not a certificate");
    files.write("key.pem", signing_key.serialize_pem());
    let data = files.path("").display().to_string();
    let address = format!("127.0.0.1:{}", server::free_port());
    let (status, output) = server::run(&["-turn", "", "-data", &data, "-http", &address]);
    assert_eq!(status.code(), Some(1), "{output}");
    assert!(output.contains("Server:"), "{output}");
}

#[tokio::test(flavor = "multi_thread")]
async fn all_media_on_one_port() {
    let port = server::free_port();
    let flags = ["-insecure", "-turn", "", "-udp-range", &port.to_string()];
    let server = Server::start_with(Files::meeting(json!({})), &flags);
    a_call_works(&server).await;
    let offered = offered(&server).await;
    assert!(offered.iter().all(|(p, _)| *p == port), "{offered:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn media_on_a_range_of_ports() {
    let first = server::free_port();
    let range = first..=first + 20;
    let flag = format!("{}-{}", range.start(), range.end());
    let flags = ["-insecure", "-turn", "", "-udp-range", &flag];
    let server = Server::start_with(Files::meeting(json!({})), &flags);
    a_call_works(&server).await;
    let offered = offered(&server).await;
    assert!(
        offered.iter().all(|(p, _)| range.contains(p)),
        "{offered:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn all_media_through_the_relay() {
    let relay = format!("127.0.0.1:{}", server::free_port());
    let flags = ["-insecure", "-turn", &relay, "-relay-only"];
    let server = Server::start_with(Files::meeting(json!({})), &flags);
    wait::until("the relay to be tested", || {
        server.log().contains("Relay test successful").then_some(())
    })
    .await;
    a_call_works(&server).await;
    let offered = offered(&server).await;
    assert!(
        offered.iter().all(|(_, kind)| kind == "relay"),
        "{offered:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn relays_of_somebody_else() {
    let files = Files::meeting(json!({}));
    // Nobody is there; it only matters what browsers are told.
    let relay = format!("127.0.0.1:{}", server::free_port());
    let servers = json!([
        {"urls": [format!("stun:{relay}")]},
        {
            "urls": [format!("turn:{relay}"), format!("turn:{relay}?transport=tcp")],
            "username": "galene", "credential": "secret",
        },
    ]);
    files.write("data/ice-servers.json", servers.to_string());
    let server = Server::start_with(files, &["-insecure"]);
    let alice = Participant::connect(&server, "alice").await;
    alice.ask_to_join("meeting", "alice", "wonderland");
    let joined = alice
        .receives(&json!({"type": "joined", "kind": "join"}))
        .await;
    let told = joined["rtcConfiguration"]["iceServers"].as_array().unwrap();
    assert_eq!(told.len(), 2, "{told:?}");
    for (server, told) in servers.as_array().unwrap().iter().zip(told) {
        for field in ["urls", "username", "credential"] {
            assert_eq!(told[field], server[field], "{told}");
        }
    }
    // The operator finds out that the relay doesn't work.
    wait::until("the relay to be tested", || {
        let log = server.log();
        log.contains("Relay test failed").then_some(())
    })
    .await;
}
