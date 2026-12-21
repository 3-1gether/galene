//! The administrative API under /galene-api/v0/ (webserver/api.go): group, user,
//! password, key and token management, and statistics.

use std::net::IpAddr;

use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use galene_config::token::Stateful;
use galene_config::{Description, Error, JsonObject, NotAuthorised, Password, UserDescription};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::{Creds, conf, store, tokens};
use crate::precondition;
use crate::web::{basic_auth, bearer, origin_allowed, sender};

const MAX_MESSAGE: usize = 1024 * 1024;

type Res = Result<Response, Response>;

fn plain(code: StatusCode, msg: &'static str) -> Response {
    (code, msg).into_response()
}

fn not_found() -> Response {
    plain(StatusCode::NOT_FOUND, "404 page not found")
}

/// httpError in Go.
fn http_error(e: Error) -> Response {
    match e {
        Error::NotFound => crate::web::not_found(),
        Error::UnknownPermission => plain(StatusCode::BAD_REQUEST, "unknown permission"),
        Error::NotAuthorised(_) => {
            log::info!("HTTP server error: {e}");
            plain(StatusCode::UNAUTHORIZED, "not authorised")
        }
        Error::TagMismatch => plain(StatusCode::PRECONDITION_FAILED, "precondition failed"),
        e => {
            log::info!("HTTP server error: {e}");
            plain(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
        }
    }
}

fn method_not_allowed(methods: &str) -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, format!("OPTIONS, {methods}"))],
        "method not allowed",
    )
        .into_response()
}

fn fail_authentication() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "basic realm=\"/galene-api/\"")],
        "Haha!",
    )
        .into_response()
}

/// globalAdminMatch in Go: a user in config.json with the admin permission. Wrong passwords
/// count for everyone.
pub fn global_admin_match(username: &str, password: &str) -> Result<bool, Error> {
    global_admin_match_from(username, password, None)
}

/// [`global_admin_match`], with wrong passwords counted against `sender`.
fn global_admin_match_from(
    username: &str,
    password: &str,
    sender: Option<IpAddr>,
) -> Result<bool, Error> {
    let conf = store().configuration()?;
    let Some(u) = conf.users.get(username) else {
        return Ok(false);
    };
    Ok(
        galene_config::throttle::matches("", username, &u.password, password, sender)?
            && u.permissions.permissions(None).iter().any(|p| p == "admin"),
    )
}

/// checkGlobalAdminToken in Go.
fn global_admin_token(tok: &str) -> bool {
    let Ok(t) = galene_config::token::parse(tok, &[], &tokens()) else {
        return false;
    };
    t.check(&conf().canonical_host, "")
        .is_ok_and(|(_, perms)| perms.iter().any(|p| p == "admin"))
}

/// isAdminOrExplicitPassword in Go.
fn is_admin_or_explicit_password(group: &str, user: &str, creds: &Creds) -> bool {
    if let Some(u) = &creds.username {
        match global_admin_match_from(u, &creds.password, creds.sender) {
            Ok(true) => return true,
            Ok(false) => {}
            Err(e) => {
                log::info!("Read config file: {e}");
                return false;
            }
        }
    }
    if group.is_empty() {
        return !creds.token.is_empty() && global_admin_token(&creds.token);
    }
    let Ok(desc) = store().get_description(group) else {
        return false;
    };
    if !user.is_empty()
        && let Some(u) = desc.users.as_ref().and_then(|us| us.get(user))
        && galene_config::throttle::matches(group, user, &u.password, &creds.password, creds.sender)
            .unwrap_or(false)
    {
        return true;
    }
    match desc.get_permission(group, creds, &conf().canonical_host, &tokens()) {
        Ok((_, perms)) => perms.iter().any(|p| p == "admin"),
        Err(Error::NotAuthorised(NotAuthorised::NoSuchUsername)) => false,
        Err(e) => {
            log::info!("Get permission ({group}): {e}");
            false
        }
    }
}

fn credentials(headers: &HeaderMap, sender: Option<IpAddr>) -> Creds {
    let mut creds = Creds {
        token: bearer(headers),
        sender,
        ..Default::default()
    };
    if let Some((u, p)) = basic_auth(headers) {
        creds.username = Some(u);
        creds.password = p;
    }
    creds
}

/// Whether the request's credentials (`headers`) are an administrator's of `group`, or `user`'s;
/// wrong passwords count against `sender` ([`crate::web::sender`]). Password hashing is slow; the
/// check runs off the async threads, and the future needs nothing borrowed from the request.
pub fn check_admin(
    headers: &HeaderMap,
    sender: Option<IpAddr>,
    group: &str,
    user: &str,
) -> impl Future<Output = Result<(), Response>> + Send + 'static {
    let creds = credentials(headers, sender);
    let (group, user) = (group.to_owned(), user.to_owned());
    let check = move || is_admin_or_explicit_password(&group, &user, &creds);
    async move {
        let ok = tokio::task::spawn_blocking(check).await.unwrap_or(false);
        if ok {
            Ok(())
        } else {
            Err(fail_authentication())
        }
    }
}

fn send_json(method: &Method, v: &impl Serialize, etag: Option<&str>) -> Response {
    let mut res = if *method == Method::HEAD {
        ().into_response()
    } else {
        match serde_json::to_string(v) {
            Ok(s) => format!("{s}\n").into_response(),
            Err(_) => return plain(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error"),
        }
    };
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Some(e) = etag.filter(|e| !e.is_empty())
        && let Ok(v) = HeaderValue::from_str(e)
    {
        res.headers_mut().insert(header::ETAG, v);
    }
    res
}

fn content_type_is(headers: &HeaderMap, want: &str) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(';').next().unwrap_or_default().trim())
        .is_some_and(|t| t.eq_ignore_ascii_case(want))
}

async fn body_of(req: Request, ctype: &'static str) -> Result<axum::body::Bytes, Response> {
    if !content_type_is(req.headers(), ctype) {
        return Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            [(header::ACCEPT, ctype)],
            "unsupported content type",
        )
            .into_response());
    }
    axum::body::to_bytes(req.into_body(), MAX_MESSAGE)
        .await
        .map_err(|_| plain(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large"))
}

async fn json_body<T: DeserializeOwned>(req: Request, ctype: &'static str) -> Result<T, Response> {
    let body = body_of(req, ctype).await?;
    serde_json::from_slice(&body).map_err(|e| {
        let e = Error::from(e);
        if matches!(e, Error::UnknownPermission) {
            http_error(e)
        } else {
            plain(StatusCode::BAD_REQUEST, "bad request")
        }
    })
}

fn precondition(req: &Request, etag: &str) -> Result<(), Response> {
    match precondition::check(req.method(), req.headers(), etag) {
        Some(code) => Err(code.into_response()),
        None => Ok(()),
    }
}

/// CORS for the admin API; Some(response) for a preflight request.
fn cors_preflight(req: &Request, methods: &str) -> Option<Response> {
    (req.method() == Method::OPTIONS).then(|| {
        (
            [
                (
                    header::ACCESS_CONTROL_ALLOW_METHODS,
                    format!("OPTIONS, {methods}"),
                ),
                (
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    "Authorization, Content-Type".to_owned(),
                ),
            ],
            "",
        )
            .into_response()
    })
}

fn split_path(p: &str) -> (&str, &str, &str) {
    let Some(i) = p.find("/.") else {
        return (p, "", "");
    };
    match p[i + 1..].find('/') {
        None => (&p[..i], &p[i + 1..], ""),
        Some(j) => (&p[..i], &p[i + 1..i + 1 + j], &p[i + 1 + j..]),
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f)
        .await
        .expect("blocking task panicked")
}

/// The percent-decoded path, as Go's `URL.Path` (usernames may contain spaces etc.).
fn decode_path(p: &str) -> String {
    let (b, mut out, mut i) = (p.as_bytes(), Vec::with_capacity(p.len()), 0);
    let hex = |j: usize| b.get(j).and_then(|&c| (c as char).to_digit(16));
    while i < b.len() {
        match (b[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (c, _, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub async fn handle(req: Request) -> Response {
    let headers = req.headers().clone();
    let path = decode_path(req.uri().path());
    // A browser sends the Basic credentials it has cached with any site's requests: changes only
    // from allowed origins (or no browser at all). Go doesn't check.
    let changes = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let mut res = if changes && origin_allowed(&headers, true).is_none() {
        plain(StatusCode::FORBIDDEN, "origin not allowed")
    } else {
        match dispatch(&path, req).await {
            Ok(r) | Err(r) => r,
        }
    };
    res.headers_mut()
        .append(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(Some(origin)) = origin_allowed(&headers, true)
        && let Ok(v) = HeaderValue::from_str(&origin)
    {
        res.headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
    }
    res
}

async fn dispatch(path: &str, req: Request) -> Res {
    let Some(rest) = path.strip_prefix("/galene-api") else {
        return Err(not_found());
    };
    let (first, kind, rest) = split_path(rest);
    if first != "/v0" {
        return Err(not_found());
    }
    match kind {
        ".stats" => {
            if !rest.is_empty() {
                return Err(not_found());
            }
            if let Some(r) = cors_preflight(&req, "HEAD, GET") {
                return Ok(r);
            }
            check_admin(req.headers(), sender(&req), "", "").await?;
            if req.method() != Method::HEAD && req.method() != Method::GET {
                return Err(method_not_allowed("HEAD, GET"));
            }
            let stats = crate::stats::groups().await;
            let mut res = send_json(req.method(), &stats, None);
            res.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            Ok(res)
        }
        ".groups" => groups(rest, req).await,
        _ => Err(not_found()),
    }
}

async fn groups(path: &str, req: Request) -> Res {
    let (first, kind, rest) = split_path(path);
    let g = first.strip_prefix('/').unwrap_or(first).to_owned();
    if g.is_empty() && kind.is_empty() {
        if let Some(r) = cors_preflight(&req, "HEAD, GET") {
            return Ok(r);
        }
        check_admin(req.headers(), sender(&req), "", "").await?;
        if req.method() != Method::HEAD && req.method() != Method::GET {
            return Err(method_not_allowed("HEAD, GET"));
        }
        let names = blocking(|| store().description_names()).await;
        return Ok(send_json(req.method(), &names, None));
    }
    match kind {
        ".users" => return users(&g, rest, req).await,
        ".empty-user" | ".wildcard-user" => {
            let wildcard = kind == ".wildcard-user";
            return match rest {
                "" => user(&g, String::new(), wildcard, req).await,
                "/.password" => password(&g, String::new(), wildcard, req).await,
                _ => {
                    check_admin(req.headers(), sender(&req), &g, "").await?;
                    Err(crate::web::not_found())
                }
            };
        }
        ".keys" if rest.is_empty() => return keys(&g, req).await,
        ".tokens" => return token_handler(&g, rest, req).await,
        "" => {}
        _ => {
            check_admin(req.headers(), sender(&req), &g, "").await?;
            return Err(crate::web::not_found());
        }
    }

    if let Some(r) = cors_preflight(&req, "HEAD, GET, PUT, DELETE") {
        return Ok(r);
    }
    check_admin(req.headers(), sender(&req), &g, "").await?;
    let method = req.method().clone();
    if method == Method::HEAD || method == Method::GET {
        let gg = g.clone();
        let (desc, etag) = blocking(move || store().get_sanitised_description(&gg))
            .await
            .map_err(http_error)?;
        precondition(&req, &etag)?;
        Ok(send_json(&method, &desc, Some(&etag)))
    } else if method == Method::PUT {
        let gg = g.clone();
        let etag = match blocking(move || store().description_tag(&gg)).await {
            Ok(e) => e,
            Err(Error::NotFound) => String::new(),
            Err(e) => return Err(http_error(e)),
        };
        precondition(&req, &etag)?;
        let desc: Description = json_body(req, "application/json").await?;
        let tag = etag.clone();
        blocking(move || store().update_description(&g, &tag, &desc))
            .await
            .map_err(http_error)?;
        Ok(if etag.is_empty() {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        }
        .into_response())
    } else if method == Method::DELETE {
        let gg = g.clone();
        let etag = blocking(move || store().description_tag(&gg))
            .await
            .map_err(http_error)?;
        precondition(&req, &etag)?;
        blocking(move || store().delete_description(&g, &etag))
            .await
            .map_err(http_error)?;
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Err(method_not_allowed("HEAD, GET, PUT, DELETE"))
    }
}

async fn users(g: &str, path: &str, req: Request) -> Res {
    if path.is_empty() {
        return Err(not_found());
    }
    if path == "/" {
        if let Some(r) = cors_preflight(&req, "HEAD, GET") {
            return Ok(r);
        }
        check_admin(req.headers(), sender(&req), g, "").await?;
        if req.method() != Method::HEAD && req.method() != Method::GET {
            return Err(method_not_allowed("HEAD, GET"));
        }
        let gg = g.to_owned();
        let (users, etag) = blocking(move || store().get_users(&gg))
            .await
            .map_err(http_error)?;
        precondition(&req, &etag)?;
        return Ok(send_json(req.method(), &users, Some(&etag)));
    }
    let (first, kind, rest) = split_path(path);
    let name = first.strip_prefix('/').unwrap_or_default().to_owned();
    if !first.is_empty() && kind.is_empty() {
        return user(g, name, false, req).await;
    }
    if !first.is_empty() && kind == ".password" && rest.is_empty() {
        return password(g, name, false, req).await;
    }
    check_admin(req.headers(), sender(&req), g, "").await?;
    Err(crate::web::not_found())
}

async fn user(g: &str, user: String, wildcard: bool, req: Request) -> Res {
    if let Some(r) = cors_preflight(&req, "HEAD, GET, PUT, DELETE") {
        return Ok(r);
    }
    check_admin(req.headers(), sender(&req), g, "").await?;
    let method = req.method().clone();
    let (g, u) = (g.to_owned(), user);
    if method == Method::HEAD || method == Method::GET {
        let (desc, etag) = blocking(move || store().get_sanitised_user(&g, &u, wildcard))
            .await
            .map_err(http_error)?;
        precondition(&req, &etag)?;
        Ok(send_json(&method, &desc, Some(&etag)))
    } else if method == Method::PUT {
        let (gg, uu) = (g.clone(), u.clone());
        let etag = match blocking(move || store().get_user_tag(&gg, &uu, wildcard)).await {
            Ok(e) => e,
            Err(Error::NotFound) => String::new(),
            Err(e) => return Err(http_error(e)),
        };
        precondition(&req, &etag)?;
        let desc: UserDescription = json_body(req, "application/json").await?;
        let tag = etag.clone();
        blocking(move || store().update_user(&g, &u, wildcard, &tag, &desc))
            .await
            .map_err(http_error)?;
        Ok(if etag.is_empty() {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        }
        .into_response())
    } else if method == Method::DELETE {
        let (gg, uu) = (g.clone(), u.clone());
        let etag = blocking(move || store().get_user_tag(&gg, &uu, wildcard))
            .await
            .map_err(http_error)?;
        precondition(&req, &etag)?;
        blocking(move || store().delete_user(&g, &u, wildcard, &etag))
            .await
            .map_err(http_error)?;
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Err(method_not_allowed("HEAD, GET, PUT, DELETE"))
    }
}

async fn password(g: &str, user: String, wildcard: bool, req: Request) -> Res {
    if let Some(r) = cors_preflight(&req, "PUT, POST, DELETE") {
        return Ok(r);
    }
    // Users may change their own password if they log in with it.
    check_admin(
        req.headers(),
        sender(&req),
        g,
        if wildcard { "" } else { &user },
    )
    .await?;
    let method = req.method().clone();
    let pw: Password = if method == Method::PUT {
        json_body(req, "application/json").await?
    } else if method == Method::POST {
        let body = body_of(req, "text/plain").await?;
        let text = String::from_utf8_lossy(&body).into_owned();
        blocking(move || Password::bcrypt(&text, 8))
            .await
            .map_err(http_error)?
    } else if method == Method::DELETE {
        Password::default()
    } else {
        return Err(method_not_allowed("PUT, POST, DELETE"));
    };
    let g = g.to_owned();
    blocking(move || store().set_user_password(&g, &user, wildcard, pw))
        .await
        .map_err(http_error)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(serde::Deserialize)]
struct JwkSet {
    keys: Vec<JsonObject>,
}

async fn keys(g: &str, req: Request) -> Res {
    if let Some(r) = cors_preflight(&req, "PUT, DELETE") {
        return Ok(r);
    }
    check_admin(req.headers(), sender(&req), g, "").await?;
    let g = g.to_owned();
    if req.method() == Method::PUT {
        let set: JwkSet = json_body(req, "application/jwk-set+json").await?;
        blocking(move || store().set_keys(&g, Some(set.keys)))
            .await
            .map_err(http_error)?;
    } else if req.method() == Method::DELETE {
        blocking(move || store().set_keys(&g, None))
            .await
            .map_err(http_error)?;
    } else {
        return Err(method_not_allowed("PUT, DELETE"));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn token_handler(g: &str, path: &str, req: Request) -> Res {
    if path.is_empty() {
        return Err(not_found());
    }
    if let Some(r) = cors_preflight(&req, "HEAD, GET, POST, PUT, DELETE") {
        return Ok(r);
    }
    check_admin(req.headers(), sender(&req), g, "").await?;
    if !g.is_empty() {
        let gg = g.to_owned();
        blocking(move || store().get_description(&gg))
            .await
            .map_err(http_error)?;
    }
    let method = req.method().clone();
    let g = g.to_owned();
    if path == "/" {
        if method == Method::HEAD || method == Method::GET {
            let (list, etag) = tokens().list(&g).map_err(http_error)?;
            let names: Vec<&str> = list.iter().map(|t| t.token.as_str()).collect();
            return Ok(send_json(&method, &names, Some(&etag)));
        }
        if method == Method::POST {
            let mut t: Stateful = json_body(req, "application/json").await?;
            if !t.token.is_empty() || !t.group.is_empty() {
                return Err(plain(StatusCode::BAD_REQUEST, "overspecified token"));
            }
            t.token = crate::protocol::random_id();
            t.group = g;
            let new = tokens().update(t, "").map_err(http_error)?;
            return Ok((StatusCode::CREATED, [(header::LOCATION, new.token)]).into_response());
        }
        return Err(method_not_allowed("HEAD, GET, POST"));
    }
    let Some(t) = path.strip_prefix('/') else {
        return Err(not_found());
    };
    if method == Method::HEAD || method == Method::GET {
        let (old, etag) = tokens().get(t).map_err(http_error)?;
        if old.group != g {
            return Err(not_found());
        }
        let tok = Stateful {
            token: String::new(),
            group: String::new(),
            ..old
        };
        precondition(&req, &etag)?;
        Ok(send_json(&method, &tok, Some(&etag)))
    } else if method == Method::PUT {
        let (old_group, etag) = match tokens().get(t) {
            Ok((old, etag)) => (Some(old.group), etag),
            Err(Error::NotFound) => (None, String::new()),
            Err(e) => return Err(http_error(e)),
        };
        if old_group.as_ref().is_some_and(|og| *og != g) {
            return Err(plain(
                StatusCode::CONFLICT,
                "token exists in different group",
            ));
        }
        precondition(&req, &etag)?;
        let t = t.to_owned();
        let mut new: Stateful = json_body(req, "application/json").await?;
        if !new.group.is_empty() || !new.token.is_empty() {
            return Err(plain(StatusCode::BAD_REQUEST, "overspecified token"));
        }
        new.group = g;
        new.token = t;
        tokens().update(new, &etag).map_err(http_error)?;
        Ok(if etag.is_empty() {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        }
        .into_response())
    } else if method == Method::DELETE {
        let (old, etag) = tokens().get(t).map_err(http_error)?;
        if old.group != g {
            return Err(not_found());
        }
        precondition(&req, &etag)?;
        tokens().delete(t, &etag).map_err(http_error)?;
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Err(method_not_allowed("HEAD, GET, PUT, DELETE"))
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_path, split_path};

    #[test]
    fn decoded_paths() {
        assert_eq!(
            decode_path("/v0/.groups/g/.users/a%20b"),
            "/v0/.groups/g/.users/a b"
        );
        assert_eq!(decode_path("/Jos%C3%A9/%2e%2Fx"), "/José/./x");
        assert_eq!(decode_path("/100%/%zz%4"), "/100%/%zz%4");
    }

    #[test]
    fn api_paths() {
        assert_eq!(
            split_path("/v0/.groups/a/b/.users/"),
            ("/v0", ".groups", "/a/b/.users/")
        );
        assert_eq!(split_path("/a/b/.users/"), ("/a/b", ".users", "/"));
        assert_eq!(split_path("/bob/.password"), ("/bob", ".password", ""));
    }
}

#[cfg(test)]
#[cfg(feature = "admin-api")] // through the router's /galene-api/
#[path = "../../../tests/galene/webserver/api_test.rs"]
mod galene_api_test;
