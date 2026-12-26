//! Programs that administer the server through its API, as `galenectl` does.

use serde_json::{Value, json};

use crate::common::footage::Footage;
use crate::common::http::{self, Method, Reply};
use crate::common::participant::Participant;
use crate::common::server::{Files, Server};
use crate::common::wait;

/// The files of a server that root, whose password is `toor`, administers.
fn with_an_admin(files: Files) -> Files {
    files.config(&json!({
        "users": {
            "root": {"password": "toor", "permissions": "admin"},
            "guest": {"password": "guest", "permissions": "present"},
        },
        "writableGroups": true,
        "allowAdminOrigin": ["https://admin.example.org"],
    }));
    files
}

/// Root's program.
struct Admin<'server> {
    server: &'server Server,
    authorization: String,
}

impl<'server> Admin<'server> {
    fn new(server: &'server Server) -> Self {
        Admin {
            server,
            authorization: http::basic("root", "toor"),
        }
    }

    /// Sends a request with `headers` and `body` for `path` in the API.
    fn ask(&self, method: Method, path: &str, headers: &[(&str, &str)], body: &str) -> Reply {
        let mut request = self
            .server
            .request(method, &format!("/galene-api/v0/{path}"))
            .header("Authorization", &self.authorization);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        http::send(request.body(body).unwrap())
    }

    fn get(&self, path: &str) -> Reply {
        self.ask(Method::GET, path, &[], "")
    }

    /// Creates or changes what is at `path`.
    fn put(&self, path: &str, value: &Value) -> Reply {
        let json = [("Content-Type", "application/json")];
        self.ask(Method::PUT, path, &json, &value.to_string())
    }

    fn delete(&self, path: &str) -> Reply {
        self.ask(Method::DELETE, path, &[], "")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn root_sets_up_a_group() {
    let server = Server::start(with_an_admin(Files::new()));
    let admin = Admin::new(&server);
    let group = ".groups/club/chess";

    // Only if there is no such group yet.
    let new = [("Content-Type", "application/json"), ("If-None-Match", "*")];
    let description = json!({"displayName": "Chess club", "max-clients": 10}).to_string();
    let create = || admin.ask(Method::PUT, group, &new, &description).status;
    assert_eq!(create(), 201);
    assert_eq!(create(), 412);
    assert_eq!(admin.get(".groups/").json(), json!(["club/chess"]));

    let post = |user: &str, password: &str| {
        let path = format!("{group}/{user}/.password");
        let text = [("Content-Type", "text/plain")];
        admin.ask(Method::POST, &path, &text, password).status
    };
    let users = format!("{group}/.users/");
    let alice = format!("{group}/.users/alice");
    assert_eq!(admin.put(&alice, &json!({"permissions": "op"})).status, 201);
    assert_eq!(post(".users/alice", "wonderland"), 204);
    let wildcard = format!("{group}/.wildcard-user");
    assert_eq!(
        admin
            .put(&wildcard, &json!({"permissions": "present"}))
            .status,
        201
    );
    let anything = json!({"type": "wildcard"});
    assert_eq!(
        admin
            .put(&format!("{wildcard}/.password"), &anything)
            .status,
        204
    );
    assert_eq!(admin.get(&users).json(), json!(["alice"]));

    // Everybody can join at once.
    let member = Participant::join(&server, "club/chess", "alice", "wonderland").await;
    let bob = Participant::join(&server, "club/chess", "bob", "whatever").await;

    // Two people change the group at the same time: the second must look again.
    let seen = admin.get(group);
    assert_eq!(
        seen.json(),
        json!({"displayName": "Chess club", "max-clients": 10})
    );
    let etag = seen.header("ETag");
    let json = "application/json";
    let change = |name: &str| {
        let headers = [("Content-Type", json), ("If-Match", &*etag)];
        let description = json!({"displayName": name}).to_string();
        admin.ask(Method::PUT, group, &headers, &description).status
    };
    assert_eq!(change("Chess and go"), 204);
    assert_eq!(change("Chess and cards"), 412);
    let unchanged = [("If-None-Match", &*admin.get(group).header("ETag"))];
    assert_eq!(admin.ask(Method::GET, group, &unchanged, "").status, 304);
    assert_eq!(admin.get(group).json()["displayName"], "Chess and go");
    // The users are still there, and never shown with their passwords.
    let shown = admin.get(&alice);
    assert_eq!(shown.json(), json!({"permissions": "op"}));

    // Alice changes her own password, which bob can't.
    let own = |user: &str, password: &str| {
        let request = server
            .request(Method::POST, &format!("/galene-api/v0/{alice}/.password"))
            .header("Content-Type", "text/plain")
            .header("Authorization", http::basic(user, password));
        http::send(request.body("looking glass").unwrap()).status
    };
    assert_eq!(own("bob", "whatever"), 401);
    assert_eq!(own("alice", "wonderland"), 204);
    drop(member);
    let again = Participant::connect(&server, "again").await;
    again.ask_to_join("club/chess", "alice", "wonderland");
    again
        .receives(&json!({"type": "joined", "kind": "fail"}))
        .await;
    again.ask_to_join("club/chess", "alice", "looking glass");
    again
        .receives(&json!({"type": "joined", "kind": "join"}))
        .await;

    // The end of the club.
    assert_eq!(admin.delete(&format!("{alice}/.password")).status, 204);
    assert_eq!(admin.delete(&alice).status, 204);
    assert_eq!(admin.delete(&wildcard).status, 204);
    assert_eq!(admin.get(&users).json(), json!([]));
    assert_eq!(admin.delete(group).status, 204);
    assert_eq!(admin.get(group).status, 404);
    let late = Participant::connect(&server, "late").await;
    late.ask_to_join("club/chess", "bob", "whatever");
    late.receives(&json!({"type": "joined", "kind": "fail"}))
        .await;
    drop(bob);
}

#[tokio::test(flavor = "multi_thread")]
async fn root_makes_invitations() {
    let server = Server::start(with_an_admin(Files::meeting(json!({}))));
    let admin = Admin::new(&server);
    let tokens = ".groups/meeting/.tokens/";
    let json = [("Content-Type", "application/json")];
    let invitation = json!({
        "username": "guest", "permissions": ["present"], "expires": "2999-01-01T00:00:00Z",
    });
    let made = admin.ask(Method::POST, tokens, &json, &invitation.to_string());
    assert_eq!(made.status, 201, "{}", made.text());
    let location = made.header("Location");
    let token = location.rsplit('/').next().unwrap();
    assert_eq!(admin.get(tokens).json(), json!([token]));

    let join = json!({"type": "join", "kind": "join", "group": "meeting", "token": token});
    let guest = Participant::connect(&server, "guest").await;
    guest.send(&join);
    guest
        .receives(&json!({"type": "joined", "kind": "join", "username": "guest"}))
        .await;

    // It is changed as a whole, and only if nobody else has changed it meanwhile.
    let path = format!("{tokens}{token}");
    let shown = admin.get(&path);
    let mut changed = shown.json();
    changed["expires"] = json!("2001-01-01T00:00:00Z");
    let etag = shown.header("ETag");
    let put = |etag: &str| {
        let headers = [("Content-Type", "application/json"), ("If-Match", etag)];
        admin
            .ask(Method::PUT, &path, &headers, &changed.to_string())
            .status
    };
    assert_eq!(put("\"other\""), 412);
    assert_eq!(put(&etag), 204);
    let late = Participant::connect(&server, "late").await;
    late.send(&join);
    late.receives(&json!({"type": "joined", "kind": "fail"}))
        .await;
    assert_eq!(admin.delete(&path).status, 204);
    assert_eq!(admin.get(&path).status, 404);

    // Keys for invitations that another server signs.
    let keys = json!({"keys": [{"kty": "oct", "alg": "HS256", "k": "MYz3IfCq4Yq-UmPdNqWEOdPl4C_m9imHHs9uveDUJGQ"}]}).to_string();
    let set = [("Content-Type", "application/jwk-set+json")];
    let path = ".groups/meeting/.keys";
    assert_eq!(admin.ask(Method::PUT, path, &set, &keys).status, 204);
    assert!(admin.ask(Method::PUT, path, &set, "{").status >= 400);
    assert_eq!(admin.delete(path).status, 204);
}

#[tokio::test(flavor = "multi_thread")]
async fn root_watches_the_server() {
    let server = Server::start(with_an_admin(Files::meeting(json!({}))));
    let admin = Admin::new(&server);
    assert_eq!(admin.get(".stats").json(), json!([]));

    let alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
    alice
        .send_stream("a1", "camera", Footage::camera("alice"))
        .await;
    let bob = Participant::watch(&server, "meeting", "bob", "hello").await;
    bob.stream("alice", "camera")
        .await
        .showing
        .sees("alice")
        .await;
    // How much goes in and out for whom.
    let rate = |track: &Value| track["bitrate"].as_u64().unwrap();
    let clients = wait::until("the bitrates of two streams", || {
        let stats = admin.get(".stats").json();
        assert_eq!(stats[0]["name"], "meeting");
        let clients = stats[0]["clients"].as_array().unwrap().clone();
        let up = clients[0]["up"][0]["tracks"].as_array()?.clone();
        let down = clients[1]["down"][0]["tracks"].as_array()?.clone();
        let known = |t: &Value| rate(t) > 0 && t["rtt"].as_f64().is_some_and(|ms| ms > 0.0);
        let both = up.len() == 2 && down.len() == 2;
        (both && up.iter().chain(&down).all(known)).then_some((up, down))
    })
    .await;
    for tracks in [clients.0, clients.1] {
        let pictures = tracks.iter().find(|t| t["codec"] == "video/VP8").unwrap();
        // Some 2 kB, 25 times a second.
        assert!((200_000..800_000).contains(&rate(pictures)), "{pictures}");
        assert!(pictures["loss"].as_f64().unwrap() < 0.5, "{pictures}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn not_everybody_administers() {
    let server = Server::start(with_an_admin(Files::meeting(json!({}))));
    let mut admin = Admin::new(&server);
    for authorization in [
        String::new(),
        http::basic("nobody", "toor"),
        http::basic("guest", "guest"),
        "Bearer guess".to_owned(),
    ] {
        admin.authorization = authorization;
        for path in [
            ".stats",
            ".groups/",
            ".groups/meeting",
            ".groups/meeting/.tokens/",
        ] {
            let reply = admin.get(path);
            assert_eq!(reply.status, 401, "{path} with {}", admin.authorization);
        }
        assert_eq!(admin.delete(".groups/meeting").status, 401);
    }

    // Root's browser shows pages of other sites, which may not use his password.
    let admin = Admin::new(&server);
    let from = |origin: &str, method: Method| {
        admin.ask(method, ".groups/meeting", &[("Origin", origin)], "")
    };
    let origin = "Access-Control-Allow-Origin";
    assert_eq!(from("https://example.org", Method::DELETE).status, 403);
    let trusted = "https://admin.example.org";
    assert_eq!(from(trusted, Method::OPTIONS).header(origin), trusted);
    assert_eq!(from(trusted, Method::GET).status, 200);

    // What makes no sense changes nothing.
    let text = [("Content-Type", "text/plain")];
    let put = |path: &str, body: &str| admin.ask(Method::PUT, path, &text, body).status;
    assert_eq!(put(".groups/meeting", "{}"), 415);
    assert_eq!(put(".groups/meeting/.users/alice", "{}"), 415);
    assert_eq!(put(".groups/meeting/.keys", "{}"), 415);
    assert!(
        admin
            .put(".groups/meeting", &json!({"max-clients": "ten"}))
            .status
            >= 400
    );
    let strange = json!({"permissions": "king"});
    assert_eq!(
        admin.put(".groups/meeting/.users/alice", &strange).status,
        400
    );
    let everything = json!({"users": {"eve": {"permissions": "op"}}});
    assert!(admin.put(".groups/meeting", &everything).status >= 400);
    for path in [
        ".groups/nowhere",
        ".groups/nowhere/.users/",
        ".groups/nowhere/.tokens/",
        ".groups/meeting/.users/nobody",
        ".groups/meeting/.other",
        ".other",
        "",
    ] {
        assert_eq!(admin.get(path).status, 404, "{path}");
    }
    for path in [".stats", ".groups/", ".groups/meeting/.users/"] {
        assert_eq!(admin.delete(path).status, 405, "{path}");
    }
    Participant::join(&server, "meeting", "alice", "wonderland").await;
}

/// After five wrong passwords, whoever sent them waits; root, who works elsewhere, doesn't.
#[tokio::test(flavor = "multi_thread")]
async fn somebody_guesses_the_password() {
    let server = Server::start(with_an_admin(Files::meeting(json!({}))));
    // The server is behind a proxy, which says where a request comes from.
    let stats = |address: &str, password: &str| {
        let request = server
            .request(Method::GET, "/galene-api/v0/.stats")
            .header("X-Forwarded-For", address)
            .header("Authorization", http::basic("root", password));
        http::send(request.body(()).unwrap()).status
    };
    for guess in ["root", "password", "secret", "123456", "qwerty"] {
        assert_eq!(stats("192.0.2.1", guess), 401);
    }
    assert_eq!(
        stats("192.0.2.1", "toor"),
        401,
        "found it, with the sixth guess"
    );
    assert_eq!(stats("198.51.100.7", "toor"), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_that_only_the_operator_changes() {
    let files = Files::meeting(json!({}));
    files.config(&json!({"users": {"root": {"password": "toor", "permissions": "admin"}}}));
    let server = Server::start(files);
    let admin = Admin::new(&server);
    assert_eq!(admin.get(".groups/meeting").status, 200);
    assert!(admin.put(".groups/other", &json!({})).status >= 400);
    let user = ".groups/meeting/.users/eve";
    assert!(admin.put(user, &json!({"permissions": "op"})).status >= 400);

    // A mistake in the configuration locks root out rather than let everybody in.
    server.files.write("data/config.json", "{\"users\": ");
    assert!(admin.get(".groups/meeting").status >= 400);
    Participant::join(&server, "meeting", "bob", "hello").await;
}
