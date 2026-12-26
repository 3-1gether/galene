//! Web pages: what a browser gets from the server before a meeting starts.

use serde_json::{Value, json};

use crate::common::http::{self, Method, Reply};
#[cfg(feature = "group-pages")]
use crate::common::participant::Participant;
use crate::common::server::{Files, Server};

const FRONT: &str = "<title>Front page</title>";
const CLIENT: &str = "<title>The web client</title>";

/// The files of a web client, as the operator puts them in the folder for `-static`.
fn with_pages(files: Files) -> Files {
    files.write("static/index.html", FRONT);
    files.write("static/galene.html", CLIENT);
    files.write("static/404.html", "<title>Not here</title>");
    files.write("static/common.css", "body {}");
    files.write("static/third-party/font.css", "a {}");
    files.write("static/help/index.html", "<title>Help</title>");
    files
}

fn start(files: Files) -> Server {
    let flags = ["-insecure", "-turn", "", "-static", "static"];
    Server::start_with(with_pages(files), &flags)
}

fn get(server: &Server, path: &str) -> Reply {
    http::send(server.request(Method::GET, path).body(()).unwrap())
}

/// Where a visitor of `path` is sent.
fn leads_to(server: &Server, path: &str) -> String {
    let reply = get(server, path);
    assert!((300..400).contains(&reply.status), "{path}: {reply:?}");
    reply.header("Location")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_visitor_looks_around() {
    let files = Files::meeting(json!({"displayName": "The meeting"}));
    files.write("secret", "a secret");
    let server = start(files);
    let front = get(&server, "/");
    assert_eq!((front.status, front.text()), (200, FRONT.to_owned()));
    assert!(
        front.header("Content-Type").starts_with("text/html"),
        "{front:?}"
    );
    // The page may load nothing from elsewhere.
    let policy = front.header("Content-Security-Policy");
    assert!(policy.contains("default-src 'self'"), "{policy}");

    // The browser asks whether its copy of a file is still good.
    let style = get(&server, "/common.css");
    assert!(
        style.header("Content-Type").starts_with("text/css"),
        "{style:?}"
    );
    assert_eq!(style.header("Cache-Control"), "no-cache");
    let again = server
        .request(Method::GET, "/common.css")
        .header("If-Modified-Since", style.header("Last-Modified"));
    assert_eq!(http::send(again.body(()).unwrap()).status, 304);
    let kept = get(&server, "/third-party/font.css").header("Cache-Control");
    assert!(kept.starts_with("max-age"), "{kept}");

    // Every page has one address.
    assert_eq!(leads_to(&server, "/help"), "/help/");
    assert_eq!(get(&server, "/help/").text(), "<title>Help</title>");
    assert_eq!(leads_to(&server, "//common.css?v=1"), "/common.css?v=1");
    assert_eq!(get(&server, "/third-party/").status, 403);
    for nowhere in ["/nowhere.html", "/nowhere/", "/../secret", "/%2e%2e/secret"] {
        let reply = get(&server, nowhere);
        assert_eq!(reply.status, 404, "{nowhere}");
        assert!(
            reply.text().contains("Not here"),
            "{nowhere}: {}",
            reply.text()
        );
    }
}

#[cfg(feature = "group-pages")]
#[tokio::test(flavor = "multi_thread")]
async fn the_page_of_a_group() {
    let files = Files::meeting(json!({
        "displayName": "The meeting", "description": "Every Monday", "public": true,
        "authServer": "https://auth.example.org", "auto-subgroups": true,
    }));
    files.group(
        "moved",
        &json!({"redirect": "https://example.org/group/new/"}),
    );
    files.group("quiet/one", &json!({"displayName": "Not listed"}));
    files.write("groups/broken.json", "{");
    let server = start(files);

    let page = get(&server, "/group/meeting/");
    assert_eq!((page.status, page.text()), (200, CLIENT.to_owned()));
    // It may ask the group's authorisation server.
    let policy = page.header("Content-Security-Policy");
    assert!(policy.contains("https://auth.example.org"), "{policy}");
    assert_eq!(leads_to(&server, "/group/meeting"), "/group/meeting/");
    assert_eq!(
        leads_to(&server, "/group/moved/"),
        "https://example.org/group/new/"
    );
    assert_eq!(get(&server, "/group/meeting/hall/").status, 200);
    for nowhere in [
        "/group/nowhere/",
        "/group/",
        "/group/.hidden/",
        "/group/meeting/.other",
    ] {
        assert_eq!(get(&server, nowhere).status, 404, "{nowhere}");
    }
    assert_eq!(get(&server, "/group/broken/").status, 500);

    // What the page finds out about the group before anybody joins.
    let status = |path: &str| get(&server, path).json();
    let _alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
    let meeting = status("/group/meeting/.status");
    let expected = json!({
        "name": "meeting",
        "location": server.url("/group/meeting/"),
        "endpoint": server.url("/ws").replacen("http", "ws", 1),
        "displayName": "The meeting",
        "description": "Every Monday",
        "authServer": "https://auth.example.org",
        "clientCount": 1,
    });
    assert_eq!(meeting, expected);
    assert_eq!(
        leads_to(&server, "/group/meeting/.status.json"),
        "/group/meeting/.status"
    );
    assert_eq!(
        status("/group/quiet/one/.status")["displayName"],
        "Not listed"
    );
    assert_eq!(get(&server, "/group/nowhere/.status").status, 404);

    // The front page lists the public ones.
    assert_eq!(status("/public-groups.json"), json!([expected]));
}

#[cfg(feature = "group-pages")]
#[tokio::test(flavor = "multi_thread")]
async fn behind_a_proxy_and_under_one_name() {
    let files = Files::meeting(json!({"public": true}));
    files.config(&json!({"proxyURL": "https://example.org/meet/"}));
    let server = start(files);
    let meeting = get(&server, "/group/meeting/.status").json();
    assert_eq!(
        meeting["location"],
        "https://example.org/meet/group/meeting/"
    );
    assert_eq!(meeting["endpoint"], "wss://example.org/meet/ws");
    drop(server);

    let files = Files::meeting(json!({}));
    files.config(&json!({"canonicalHost": "example.org"}));
    let server = start(files);
    for path in ["/", "/group/meeting/", "/common.css"] {
        assert_eq!(
            leads_to(&server, path),
            format!("https://example.org{path}")
        );
    }
    let under_its_name = server
        .request(Method::GET, "/group/meeting/")
        .header("Host", "example.org");
    assert_eq!(http::send(under_its_name.body(()).unwrap()).status, 200);
}

/// The `galene` program has no pages of its own.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_web_client() {
    let server = Server::start(Files::meeting(Value::Null));
    for path in ["/", "/index.html", "/group/meeting/"] {
        let reply = get(&server, path);
        assert_eq!(reply.status, 404, "{path}");
        assert!(
            reply.text().contains("Not found"),
            "{path}: {}",
            reply.text()
        );
    }
}
