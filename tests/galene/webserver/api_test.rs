// Port of galene/webserver/api_test.go. Do not modify: see tests/galene/README.md.
//
// Go starts the web server on localhost:1234 and talks HTTP to it; here the requests go
// to the server's router in-process. group.Directory/DataDirectory and the token file are
// set with config::init.

use super::*;

use std::path::Path;
use std::sync::Once;

use axum::body::Body;
use base64::Engine;
use galene_config::token::Stateful;
use time::OffsetDateTime;
use tower::ServiceExt;

static SETUP_ONCE: Once = Once::new();

fn setup() {
    SETUP_ONCE.call_once(|| {
        // Insecure = true; StaticRoot = os.TempDir(); Serve("localhost:1234", "")
        crate::init_test_server(true, &std::env::temp_dir());
    });
}

fn setup_test(dir: &Path, datadir: &Path) -> std::io::Result<()> {
    setup();

    // group.Directory = dir; group.DataDirectory = datadir; token.SetStatefulFilename(...)
    crate::config::init(dir, datadir);
    let config = r#"{
    "writableGroups": true,
    "users": {
        "root": {
            "password": "pw",
            "permissions": "admin"
        }
    }
}"#;
    std::fs::write(datadir.join("config.json"), config)?;
    Ok(())
}

fn marshal_to_string<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

async fn send(req: axum::http::request::Builder, body: &str) -> Response {
    let req = req.body(Body::from(body.to_owned())).unwrap();
    match crate::web::router().oneshot(req).await {
        Ok(r) => r,
        Err(e) => match e {},
    }
}

fn basic_auth(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

/// `do` in TestApi.
async fn do_request(
    method: &str,
    path: &str,
    ctype: &str,
    im: &str,
    inm: &str,
    body: &str,
) -> Response {
    let mut req = Request::builder()
        .method(method)
        .uri(format!("http://localhost:1234{path}"));
    if !ctype.is_empty() {
        req = req.header("Content-Type", ctype);
    }
    if !im.is_empty() {
        req = req.header("If-Match", im);
    }
    if !inm.is_empty() {
        req = req.header("If-None-Match", inm);
    }
    req = req.header("Authorization", basic_auth("root", "pw"));
    send(req, body).await
}

async fn get_json<T: DeserializeOwned>(path: &str) -> Result<T, String> {
    let resp = do_request("GET", path, "", "", "", "").await;
    if resp.status() != StatusCode::OK {
        return Err(format!("Status is {}", resp.status()));
    }
    let ctype = resp
        .headers()
        .get("Content-Type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let ctype = ctype.split(';').next().unwrap_or_default().trim();
    if !ctype.eq_ignore_ascii_case("application/json") {
        return Err("Unexpected content-type".into());
    }
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&body).map_err(|e| e.to_string())
}

#[tokio::test]
async fn test_api() {
    let _serial = crate::SERIAL.lock().await;
    let (dir, datadir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    if let Err(e) = setup_test(dir.path(), datadir.path()) {
        panic!("{e}");
    }

    let groups = get_json::<Vec<String>>("/galene-api/v0/.groups/").await;
    assert!(
        groups.as_ref().is_ok_and(|g| g.is_empty()),
        "Get groups: {groups:?}"
    );

    let resp = do_request(
        "PUT",
        "/galene-api/v0/.groups/test/",
        "application/json",
        "\"foo\"",
        "",
        "{}",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::PRECONDITION_FAILED,
        "Create group (bad ETag): {}",
        resp.status()
    );

    let resp = do_request(
        "PUT",
        "/galene-api/v0/.groups/test/",
        "text/plain",
        "",
        "",
        "Hello, world!",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "Create group (bad content-type): {}",
        resp.status()
    );

    let resp = do_request(
        "PUT",
        "/galene-api/v0/.groups/test/",
        "application/json",
        "",
        "*",
        "{}",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "Create group: {}",
        resp.status()
    );

    let desc = get_json::<Description>("/galene-api/v0/.groups/test/").await;
    assert!(
        desc.as_ref()
            .is_ok_and(|d| d.users.as_ref().is_none_or(|u| u.is_empty())),
        "Get group: {:?}",
        desc.err()
    );

    let resp = do_request(
        "PUT",
        "/galene-api/v0/.groups/test/",
        "application/json",
        "",
        "*",
        "{}",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::PRECONDITION_FAILED,
        "Create group (bad ETag): {}",
        resp.status()
    );

    let resp = do_request("DELETE", "/galene-api/v0/.groups/test/", "", "", "*", "").await;
    assert_eq!(
        resp.status(),
        StatusCode::PRECONDITION_FAILED,
        "Delete group (bad ETag): {}",
        resp.status()
    );

    let groups = get_json::<Vec<String>>("/galene-api/v0/.groups/").await;
    assert!(
        groups
            .as_ref()
            .is_ok_and(|g| g.len() == 1 && g[0] == "test"),
        "Get groups: {groups:?}"
    );

    let resp = do_request(
        "PUT",
        "/galene-api/v0/.groups/test/.keys",
        "application/jwk-set+json",
        "",
        "",
        r#"{"keys": [{
                            "kty": "oct", "alg": "HS256",
                            "k": "4S9YZLHK1traIaXQooCnPfBw_yR8j9VEPaAMWAog_YQ"
                 }]}"#,
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::NO_CONTENT,
        "Set key: {}",
        resp.status()
    );

    let groups = get_json::<Vec<String>>("/galene-api/v0/.groups/test/.users/").await;
    assert!(
        groups.as_ref().is_ok_and(|g| g.is_empty()),
        "Get users: {groups:?}"
    );

    let resp = do_request(
        "PUT",
        "/galene-api/v0/.groups/test/.users/jch",
        "text/plain",
        "",
        "*",
        "hello, world!",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "Create user (bad content-type): {}",
        resp.status()
    );

    let resp = do_request(
        "PUT",
        "/galene-api/v0/.groups/test/.users/jch",
        "application/json",
        "",
        "*",
        r#"{"permissions": "present"}"#,
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "Create user: {}",
        resp.status()
    );

    let users = get_json::<Vec<String>>("/galene-api/v0/.groups/test/.users/").await;
    assert!(
        users.as_ref().is_ok_and(|u| u.len() == 1 && u[0] == "jch"),
        "Get users: {users:?}"
    );

    let resp = do_request(
        "PUT",
        "/galene-api/v0/.groups/test/.users/jch",
        "application/json",
        "",
        "*",
        r#"{"permissions": "present"}"#,
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::PRECONDITION_FAILED,
        "Create user (bad ETag): {}",
        resp.status()
    );

    let resp = do_request(
        "PUT",
        "/galene-api/v0/.groups/test/.users/jch/.password",
        "application/json",
        "",
        "",
        r#""toto""#,
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::NO_CONTENT,
        "Set password (PUT): {}",
        resp.status()
    );

    let resp = do_request(
        "POST",
        "/galene-api/v0/.groups/test/.users/jch/.password",
        "text/plain",
        "",
        "",
        "toto",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::NO_CONTENT,
        "Set password (POST): {}",
        resp.status()
    );

    let user = get_json::<UserDescription>("/galene-api/v0/.groups/test/.users/jch").await;
    let user = user.unwrap_or_else(|e| panic!("Get user: {e}"));
    assert!(
        !(!user.password.kind.is_empty() && user.password.key.is_some()),
        "User not sanitised properly"
    );

    let desc = store().get_description("test");
    let desc = desc.unwrap_or_else(|e| panic!("GetDescription: {e}"));

    let users = desc.users.clone().unwrap_or_default();
    assert_eq!(users.len(), 1, "Users: {users:?}");

    assert_eq!(
        users["jch"].password.kind, "bcrypt",
        "Password.Type: {}",
        users["jch"].password.kind
    );

    let resp = do_request(
        "DELETE",
        "/galene-api/v0/.groups/test/.users/jch",
        "",
        "",
        "",
        "",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::NO_CONTENT,
        "Delete group: {}",
        resp.status()
    );

    let desc = store().get_description("test");
    let desc = desc.unwrap_or_else(|e| panic!("GetDescription: {e}"));

    let users = desc.users.clone().unwrap_or_default();
    assert_eq!(users.len(), 0, "Users (after delete): {users:?}");

    let resp = do_request(
        "PUT",
        "/galene-api/v0/.groups/test/.wildcard-user",
        "application/json",
        "",
        "*",
        r#"{"permissions": "present"}"#,
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "Create wildcard user: {}",
        resp.status()
    );

    let user = get_json::<UserDescription>("/galene-api/v0/.groups/test/.wildcard-user").await;
    let user = user.unwrap_or_else(|e| panic!("Get wildcard user: {e}"));

    let desc = store().get_description("test");
    let desc = desc.unwrap_or_else(|e| panic!("GetDescription: {e}"));

    assert!(
        Some(&user) == desc.wildcard_user.as_ref(),
        "Got {:?}, expected {user:?}",
        desc.wildcard_user
    );

    let resp = do_request(
        "DELETE",
        "/galene-api/v0/.groups/test/.wildcard-user",
        "",
        "",
        "",
        "",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::NO_CONTENT,
        "Delete wildcard user: {}",
        resp.status()
    );

    let desc = store().get_description("test");
    let desc = desc.unwrap_or_else(|e| panic!("GetDescription: {e}"));

    assert!(
        desc.wildcard_user.is_none(),
        "Got {:?}, expected nil",
        desc.wildcard_user
    );

    let nkeys = desc.auth_keys.as_ref().map_or(0, Vec::len);
    assert_eq!(nkeys, 1, "Keys: {nkeys}");

    let resp = do_request(
        "POST",
        "/galene-api/v0/.groups/test/.tokens/",
        "application/json",
        "",
        "",
        r#"{"group":"bad"}"#,
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "Create token (bad group): {}",
        resp.status()
    );

    let resp = do_request(
        "POST",
        "/galene-api/v0/.groups/test/.tokens/",
        "application/json",
        "",
        "",
        "{}",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "Create token: {}",
        resp.status()
    );

    let resp = do_request(
        "POST",
        "/galene-api/v0/.groups/.tokens/",
        "application/json",
        "",
        "",
        "{\"includeSubgroups\": true}",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "Create global token: {}",
        resp.status()
    );

    let toknames = get_json::<Vec<String>>("/galene-api/v0/.groups/test/.tokens/").await;
    assert!(
        toknames.as_ref().is_ok_and(|t| t.len() == 1),
        "Get tokens: {toknames:?}"
    );
    let tokname = toknames.unwrap()[0].clone();

    let global_toknames = get_json::<Vec<String>>("/galene-api/v0/.groups/test/.tokens/").await;
    assert!(
        global_toknames.as_ref().is_ok_and(|t| t.len() == 1),
        "Get global tokens: {global_toknames:?}"
    );

    let list = tokens().list("test");
    assert!(
        list.as_ref()
            .is_ok_and(|(t, _)| t.len() == 1 && t[0].token == tokname),
        "token.List: {list:?}"
    );
    let (tokens_list, etag) = list.unwrap();

    let tokenpath = format!("/galene-api/v0/.groups/test/.tokens/{tokname}");
    let tok = get_json::<Stateful>(&tokenpath).await;
    let mut tok = tok.unwrap_or_else(|e| panic!("Get token: {e}"));

    assert!(
        tok.token.is_empty() && tok.group.is_empty(),
        "Get token: {} {}",
        tok.token,
        tok.group
    );

    let e = OffsetDateTime::now_utc() + time::Duration::hours(1);
    tok.expires = Some(e);
    let resp = do_request(
        "PUT",
        &tokenpath,
        "application/json",
        &etag,
        "",
        &marshal_to_string(&tok),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::NO_CONTENT,
        "Update token: {}",
        resp.status()
    );

    tok.token = tokens_list[0].token.clone();
    let resp = do_request(
        "PUT",
        &tokenpath,
        "application/json",
        "",
        "",
        &marshal_to_string(&tok),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "Update token with name: {}",
        resp.status()
    );

    tok.token = String::new();
    tok.group = "test".into();
    let resp = do_request(
        "PUT",
        &tokenpath,
        "application/json",
        "",
        "",
        &marshal_to_string(&tok),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "Update token with group: {}",
        resp.status()
    );

    let tok = get_json::<Stateful>(&tokenpath).await;
    assert!(
        tok.as_ref().is_ok_and(|t| t.expires == Some(e)),
        "Got {tok:?}, expected {e}"
    );

    let resp = do_request(
        "PUT",
        "/galene-api/v0/.groups/test2",
        "application/json",
        "",
        "*",
        "{}",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "Create test2: {}",
        resp.status()
    );

    let tokenpath2 = format!("/galene-api/v0/.groups/test2/.tokens/{tokname}");
    let resp = do_request("GET", &tokenpath2, "", "", "", "").await;
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "Get token in bad group: {}",
        resp.status()
    );

    let resp = do_request("PUT", &tokenpath2, "application/json", "", "", "{}").await;
    assert_eq!(
        resp.status(),
        StatusCode::CONFLICT,
        "Put token in bad group: {}",
        resp.status()
    );

    let resp = do_request("DELETE", &tokenpath, "", "", "", "").await;
    assert_eq!(
        resp.status(),
        StatusCode::NO_CONTENT,
        "Update token: {}",
        resp.status()
    );
    let list = tokens().list("test");
    assert!(
        list.as_ref().is_ok_and(|(t, _)| t.is_empty()),
        "Token list: {list:?}"
    );

    let resp = do_request(
        "DELETE",
        "/galene-api/v0/.groups/test/.keys",
        "",
        "",
        "",
        "",
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::NO_CONTENT,
        "Delete keys: {}",
        resp.status()
    );

    let resp = do_request("DELETE", "/galene-api/v0/.groups/test/", "", "", "", "").await;
    assert_eq!(
        resp.status(),
        StatusCode::NO_CONTENT,
        "Delete group: {}",
        resp.status()
    );

    let r = store().get_description("test");
    assert!(
        matches!(r, Err(Error::NotFound)),
        "Group exists after delete"
    );
}

#[tokio::test]
async fn test_api_bad_auth() {
    let _serial = crate::SERIAL.lock().await;
    let (dir, datadir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    if let Err(e) = setup_test(dir.path(), datadir.path()) {
        panic!("{e}");
    }

    let do_ = |method: &'static str, path: &'static str| async move {
        let req = Request::builder()
            .method(method)
            .uri(format!("http://localhost:1234{path}"))
            .header("Authorization", basic_auth("root", "badpw"));
        let resp = send(req, "").await;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path}: {}",
            resp.status()
        );
    };

    do_("GET", "/galene-api/v0/.stats").await;
    do_("GET", "/galene-api/v0/.groups/").await;
    do_("PUT", "/galene-api/v0/.groups/test/").await;

    let f = dir.path().join("test.json");
    if let Err(e) = std::fs::write(
        &f,
        r#"{
            "users": {"jch": {"permissions": "present", "password": "pw"}}
        }\n"#,
    ) {
        panic!("Create(test.json): {e}");
    }

    do_("PUT", "/galene-api/v0/.groups/test/").await;
    do_("DELETE", "/galene-api/v0/.groups/test/").await;
    do_("GET", "/galene-api/v0/.groups/test/.users/").await;
    do_("GET", "/galene-api/v0/.groups/test/.users/jch").await;
    do_("GET", "/galene-api/v0/.groups/test/.users/jch").await;
    do_("PUT", "/galene-api/v0/.groups/test/.users/jch").await;
    do_("DELETE", "/galene-api/v0/.groups/test/.users/jch").await;
    do_("GET", "/galene-api/v0/.groups/test/.users/not-jch").await;
    do_("PUT", "/galene-api/v0/.groups/test/.users/not-jch").await;
    do_("PUT", "/galene-api/v0/.groups/test/.users/jch/.password").await;
    do_("POST", "/galene-api/v0/.groups/test/.users/jch/.password").await;
    do_("GET", "/galene-api/v0/.groups/test/.tokens/").await;
    do_("POST", "/galene-api/v0/.groups/test/.tokens/").await;
    do_("GET", "/galene-api/v0/.groups/test/.tokens/token").await;
    do_("PUT", "/galene-api/v0/.groups/test/.tokens/token").await;
    do_("DELETE", "/galene-api/v0/.groups/test/.tokens/token").await;
}
