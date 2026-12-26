//! Broadcasting software such as OBS, which sends to a group by WHIP (RFC 9725).

use serde_json::{Value, json};
use webrtc::peer_connection::RTCConfiguration;

use crate::common::connection::{Candidates, Sending};
use crate::common::footage::Footage;
use crate::common::http::{self, Method, Reply};
use crate::common::participant::Participant;
use crate::common::server::{Files, Server};

const ENDPOINT: &str = "/group/meeting/.whip";

/// The broadcast of a program that has the URL and the token its user gave it.
struct Broadcast {
    sending: Sending,
    candidates: Candidates,
    /// The part of the offer that candidates come with.
    credentials: String,
    answer: String,
    /// Where it is managed.
    resource: String,
    etag: String,
    token: String,
}

fn post(server: &Server, token: &str, content_type: &str, offer: &str) -> Reply {
    let request = server
        .request(Method::POST, ENDPOINT)
        .header("Content-Type", content_type)
        .header("Authorization", format!("Bearer {token}"));
    http::send(request.body(offer).unwrap())
}

impl Broadcast {
    async fn start(server: &Server, token: &str) -> Self {
        let footage = Footage::camera("the broadcast");
        let (sending, candidates) = Sending::new(RTCConfiguration::default(), footage).await;
        let offer = sending.offer().await;
        let reply = post(server, token, "application/sdp", &offer);
        assert_eq!(reply.status, 201, "{}", reply.text());
        assert_eq!(reply.header("Content-Type"), "application/sdp", "an answer");
        sending.answered(reply.text()).await;
        Broadcast {
            sending,
            candidates,
            credentials: credentials(&offer),
            answer: reply.text(),
            resource: reply.header("Location"),
            etag: reply.header("ETag"),
            token: token.to_owned(),
        }
    }

    /// Sends `body` to where the broadcast is managed.
    fn manage(&self, server: &Server, method: Method, etag: &str, body: &str) -> Reply {
        let request = server
            .request(method, &self.resource)
            .header("Content-Type", "application/trickle-ice-sdpfrag")
            .header("Authorization", format!("Bearer {}", self.token))
            .header("If-Match", etag);
        http::send(request.body(body).unwrap())
    }
}

/// The lines of `sdp` that start with one of `names`, each once.
fn lines(sdp: &str, names: &[&str]) -> Vec<String> {
    let mut found = vec![];
    for line in sdp.lines() {
        if names.iter().any(|name| line.starts_with(name)) && !found.iter().any(|l| l == line) {
            found.push(line.to_owned());
        }
    }
    found
}

/// What an SDP fragment (RFC 8840) with the candidates for `sdp` begins with.
fn credentials(sdp: &str) -> String {
    let mut lines = lines(sdp, &["a=ice-ufrag:", "a=ice-pwd:"]);
    lines.extend(["m=audio 9 UDP/TLS/RTP/SAVPF 111", "a=mid:0"].map(str::to_owned));
    format!("{}\r\n", lines.join("\r\n"))
}

/// An invitation to broadcast, as alice makes it.
async fn invitation(alice: &Participant, permissions: Value) -> String {
    alice.group_action(
        "maketoken",
        &json!({
            "group": "meeting", "permissions": permissions, "expires": "2999-01-01T00:00:00Z",
        }),
    );
    let made = alice
        .receives(&json!({"type": "usermessage", "kind": "token"}))
        .await;
    made["value"]["token"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_broadcast() {
    let server = Server::start(Files::meeting(json!({})));
    let alice = Participant::watch(&server, "meeting", "alice", "wonderland").await;
    let token = invitation(&alice, json!(["present"])).await;
    let mut broadcast = Broadcast::start(&server, &token).await;

    // The program finds out little by little how it can be reached.
    let mut fragment = broadcast.credentials.clone();
    let candidate = broadcast.candidates.recv().await.unwrap().candidate;
    let candidate = candidate.trim_start_matches("candidate:");
    fragment += &format!("a=candidate:{candidate}\r\na=end-of-candidates\r\n");
    let reply = broadcast.manage(&server, Method::PATCH, &broadcast.etag, &fragment);
    assert_eq!(reply.status, 204, "{}", reply.text());

    let shown = alice.stream("whip", "").await.showing;
    tokio::join!(shown.sees("the broadcast"), shown.hears("the broadcast"));
    alice
        .receives(&json!({"type": "user", "kind": "add", "username": "whip"}))
        .await;

    // Bob comes later.
    let bob = Participant::watch(&server, "meeting", "bob", "hello").await;
    let late = bob.stream("whip", "").await.showing;
    late.sees("the broadcast").await;

    // Its computer changes networks: it asks for new credentials, and goes on.
    let offer = broadcast.sending.restart().await;
    let reply = broadcast.manage(&server, Method::PATCH, "*", &credentials(&offer));
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(
        reply.header("Content-Type"),
        "application/trickle-ice-sdpfrag"
    );
    assert_ne!(reply.header("ETag"), broadcast.etag);
    let mut answer = broadcast.answer.clone();
    let names = ["a=ice-ufrag:", "a=ice-pwd:"];
    for (old, new) in lines(&answer, &names)
        .iter()
        .zip(lines(&reply.text(), &names))
    {
        assert_ne!(*old, new);
        answer = answer.replace(old, &new);
    }
    broadcast.sending.answered(answer).await;
    shown.sees("the broadcast").await;
    // What it says about the old ones comes too late.
    let late = broadcast.manage(&server, Method::PATCH, &broadcast.etag, &fragment);
    assert_eq!(late.status, 412);
    let etag = reply.header("ETag");

    // Somebody else, who has only seen where it is managed, can't end it.
    broadcast.token = "guess".to_owned();
    assert_eq!(
        broadcast.manage(&server, Method::DELETE, "*", "").status,
        403
    );
    broadcast.token = token;
    assert_eq!(
        broadcast.manage(&server, Method::DELETE, &etag, "").status,
        200
    );
    alice.stream_ends("whip", "").await;
    alice
        .receives(&json!({"type": "user", "kind": "delete", "username": "whip"}))
        .await;
    assert_eq!(
        broadcast.manage(&server, Method::DELETE, "*", "").status,
        404
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn alice_ends_a_broadcast() {
    let server = Server::start(Files::meeting(json!({})));
    let alice = Participant::watch(&server, "meeting", "alice", "wonderland").await;
    let token = invitation(&alice, json!(["present"])).await;
    let broadcast = Broadcast::start(&server, &token).await;
    alice.stream("whip", "").await;
    let whip = alice
        .receives(&json!({"type": "user", "kind": "add", "username": "whip"}))
        .await;
    alice.user_action("kick", whip["id"].as_str().unwrap(), &json!("over"));
    alice.stream_ends("whip", "").await;
    assert_eq!(
        broadcast.manage(&server, Method::DELETE, "*", "").status,
        404
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_broadcast_set_up_wrongly() {
    let files = Files::meeting(json!({}));
    files.config(&json!({"allowOrigin": ["https://studio.example.org"]}));
    let server = Server::start(files);
    let alice = Participant::watch(&server, "meeting", "alice", "wonderland").await;
    let token = invitation(&alice, json!(["present"])).await;
    let listener = invitation(&alice, json!([])).await;
    let (sending, _candidates) = Sending::new(
        RTCConfiguration::default(),
        Footage::camera("the broadcast"),
    )
    .await;
    let offer = sending.offer().await;
    let sdp = "application/sdp";

    // Without the token, with a wrong one, and with one that doesn't let it broadcast.
    assert_eq!(post(&server, "", sdp, &offer).status, 401);
    assert_eq!(post(&server, "guess", sdp, &offer).status, 401);
    assert_eq!(post(&server, &listener, sdp, &offer).status, 403);
    // By a program that doesn't speak WHIP.
    let other = post(&server, &token, "application/json", "{}");
    assert_eq!(
        (other.status, other.header("Accept")),
        (415, sdp.to_owned())
    );
    assert!(post(&server, &token, sdp, "nonsense").status >= 400);
    // A byte more than the 1 MiB that fits; the server hangs up on those who go on sending.
    assert_eq!(
        post(&server, &token, sdp, &"x".repeat(1024 * 1024 + 1)).status,
        413
    );
    let request = |method, path| http::send(server.request(method, path).body(()).unwrap());
    let get = request(Method::GET, ENDPOINT);
    assert_eq!(
        (get.status, get.header("Allow")),
        (405, "OPTIONS, POST".to_owned())
    );
    // In a group that isn't there.
    assert_eq!(request(Method::POST, "/group/nowhere/.whip").status, 404);
    assert_eq!(
        request(Method::DELETE, "/group/meeting/.whip/nothing").status,
        404
    );
    // None of that is seen in the meeting.
    let shown = json!({"type": "offer"});
    assert!(!alice.has_received(&shown).await, "something was shown");

    // A studio in a web page asks first whether it may.
    let preflight = |path: &str| {
        let request = server.request(Method::OPTIONS, path);
        let request = request
            .header("Origin", "https://studio.example.org")
            .header("Authorization", format!("Bearer {token}"));
        http::send(request.body(()).unwrap())
    };
    let may = preflight(ENDPOINT);
    assert!(may.status < 300, "{may:?}");
    let origin = "Access-Control-Allow-Origin";
    let methods = "Access-Control-Allow-Methods";
    assert_eq!(may.header(origin), "https://studio.example.org");
    assert!(may.header(methods).contains("POST"), "{may:?}");
    let broadcast = Broadcast::start(&server, &token).await;
    let may = preflight(&broadcast.resource);
    assert_eq!(may.header(origin), "https://studio.example.org");
    assert!(may.header(methods).contains("PATCH"), "{may:?}");

    // Its program makes mistakes later on, which don't end it.
    let wrong =
        |method, etag: &str, body: &str| broadcast.manage(&server, method, etag, body).status;
    assert_eq!(wrong(Method::GET, "*", ""), 405);
    assert_eq!(wrong(Method::PATCH, "\"old\"", ""), 412);
    assert!(wrong(Method::PATCH, "*", "nonsense") >= 400);
    assert_eq!(wrong(Method::PATCH, "*", "a=mid:0\r\n"), 400);
    let json = server
        .request(Method::PATCH, &broadcast.resource)
        .header("Authorization", format!("Bearer {token}"));
    assert_eq!(http::send(json.body("{}").unwrap()).status, 415);
    assert_eq!(wrong(Method::DELETE, "*", ""), 200);
}
