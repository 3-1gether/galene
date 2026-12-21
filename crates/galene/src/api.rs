//! The administrative API under /galene-api/v0/ (webserver/api.go): group, user,
//! password, key and token management, and statistics.

use std::net::IpAddr;

use axum::body::{self, Bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use galene_config::token::{self, Stateful};
use galene_config::{
    Description, Error, JsonObject, NotAuthorised, Password, Tagged, UserDescription, UserRef,
    throttle,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::task;

use crate::config::{self, ClientCredentials};
#[cfg(all(test, feature = "admin-api"))]
use crate::config::{store, tokens}; // Galène's test calls them bare
use crate::web::{self, Origins};
use crate::{precondition, protocol, stats};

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
        Error::NotFound => web::not_found(),
        Error::UnknownPermission => plain(StatusCode::BAD_REQUEST, "unknown permission"),
        Error::NotAuthorised(_) => {
            log::info!("HTTP server error: {e}");
            plain(StatusCode::UNAUTHORIZED, "not authorised")
        }
        Error::TagMismatch => plain(StatusCode::PRECONDITION_FAILED, "precondition failed"),
        e @ (Error::UsernameRequired | Error::Io(_) | Error::Json(_) | Error::Other(_) | _) => {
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

/// Whether `username` and `password` are a global administrator's (globalAdminMatch in Go): a
/// user of `config.json` with the `admin` permission.
///
/// Wrong passwords count for everyone ([`galene_config::throttle`]), and hashing a password
/// blocks the thread for a while.
///
/// # Errors
///
/// If `config.json` can't be read ([`Error::NotFound`] if there is none), if the user's password
/// entry is malformed, and while the account waits after wrong passwords
/// ([`NotAuthorised::BadPassword`]).
pub fn global_admin_match(username: &str, password: &str) -> Result<bool, Error> {
    global_admin_match_from(username, password, None)
}

/// [`global_admin_match`], with wrong passwords counted against `sender`.
fn global_admin_match_from(
    username: &str,
    password: &str,
    sender: Option<IpAddr>,
) -> Result<bool, Error> {
    let conf = config::store().configuration()?;
    let Some(u) = conf.users.get(username) else {
        return Ok(false);
    };
    Ok(
        throttle::matches("", username, &u.password, password, sender)?
            && u.permissions.permissions(None).iter().any(|p| p == "admin"),
    )
}

/// checkGlobalAdminToken in Go.
fn global_admin_token(tok: &str) -> bool {
    let Ok(t) = token::parse(tok, &[], &config::tokens()) else {
        return false;
    };
    t.grant(&config::configuration().canonical_host, "")
        .is_ok_and(|grant| grant.permissions.iter().any(|p| p == "admin"))
}

/// isAdminOrExplicitPassword in Go.
fn is_admin_or_explicit_password(group: &str, user: &str, creds: &ClientCredentials) -> bool {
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
    let Ok(desc) = config::store().description(group) else {
        return false;
    };
    if !user.is_empty()
        && let Some(u) = desc.users.as_ref().and_then(|us| us.get(user))
        && throttle::matches(group, user, &u.password, &creds.password, creds.sender)
            .unwrap_or(false)
    {
        return true;
    }
    match desc.authenticate(
        group,
        creds,
        &config::configuration().canonical_host,
        &config::tokens(),
    ) {
        Ok(grant) => grant.permissions.iter().any(|p| p == "admin"),
        Err(Error::NotAuthorised(NotAuthorised::NoSuchUsername)) => false,
        Err(e) => {
            log::info!("Get permission ({group}): {e}");
            false
        }
    }
}

fn credentials(headers: &HeaderMap, sender: Option<IpAddr>) -> ClientCredentials {
    let mut creds = ClientCredentials {
        token: web::bearer(headers),
        sender,
        ..Default::default()
    };
    if let Some(auth) = web::basic_auth(headers) {
        creds.username = Some(auth.username);
        creds.password = auth.password;
    }
    creds
}

/// Checks that the request's credentials (`headers`) are an administrator's of `group`, or give
/// the password of its user `user`.
///
/// A global administrator passes for any group; with an empty `group`, only one does, by
/// password or token. Wrong passwords count against `sender` ([`crate::web::sender`]). Password
/// hashing is slow: the check runs off the async threads, and the future needs nothing borrowed
/// from the request.
///
/// # Errors
///
/// The future resolves to the response to send instead, `401 Unauthorized` with a Basic
/// challenge, if the credentials don't pass.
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
        let ok = task::spawn_blocking(check).await.unwrap_or(false);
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

async fn body_of(req: Request, ctype: &'static str) -> Result<Bytes, Response> {
    if !content_type_is(req.headers(), ctype) {
        return Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            [(header::ACCEPT, ctype)],
            "unsupported content type",
        )
            .into_response());
    }
    body::to_bytes(req.into_body(), MAX_MESSAGE)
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

fn check_precondition(req: &Request, etag: &str) -> Result<(), Response> {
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
    task::spawn_blocking(f)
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

/// Answers a request under `/galene-api/`: `/galene-api/v0/.stats`, and the groups, their users,
/// passwords, keys and tokens under `/galene-api/v0/.groups/`, as Galène's API does.
///
/// Requests that change something are refused from the pages of origins that `config.json`
/// doesn't allow (`allowAdminOrigin`), as a browser sends its cached Basic credentials with them.
pub async fn handle(req: Request) -> Response {
    let headers = req.headers().clone();
    let path = decode_path(req.uri().path());
    // A browser sends the Basic credentials it has cached with any site's requests: changes only
    // from allowed origins (or no browser at all). Go doesn't check.
    let changes = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let mut res = if changes && web::origin_allowed(&headers, Origins::Admin).is_none() {
        plain(StatusCode::FORBIDDEN, "origin not allowed")
    } else {
        match dispatch(&path, req).await {
            Ok(r) | Err(r) => r,
        }
    };
    res.headers_mut()
        .append(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(Some(origin)) = web::origin_allowed(&headers, Origins::Admin)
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
            check_admin(req.headers(), web::sender(&req), "", "").await?;
            if req.method() != Method::HEAD && req.method() != Method::GET {
                return Err(method_not_allowed("HEAD, GET"));
            }
            let stats = stats::groups().await;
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
        check_admin(req.headers(), web::sender(&req), "", "").await?;
        if req.method() != Method::HEAD && req.method() != Method::GET {
            return Err(method_not_allowed("HEAD, GET"));
        }
        let names = blocking(|| config::store().description_names()).await;
        return Ok(send_json(req.method(), &names, None));
    }
    match kind {
        ".users" => return users(&g, rest, req).await,
        ".empty-user" | ".wildcard-user" => {
            let entry = if kind == ".wildcard-user" {
                Entry::Wildcard
            } else {
                Entry::Named(String::new())
            };
            return match rest {
                "" => user(&g, entry, req).await,
                "/.password" => password(&g, entry, req).await,
                _ => {
                    check_admin(req.headers(), web::sender(&req), &g, "").await?;
                    Err(web::not_found())
                }
            };
        }
        ".keys" if rest.is_empty() => return keys(&g, req).await,
        ".tokens" => return token_handler(&g, rest, req).await,
        "" => {}
        _ => {
            check_admin(req.headers(), web::sender(&req), &g, "").await?;
            return Err(web::not_found());
        }
    }

    if let Some(r) = cors_preflight(&req, "HEAD, GET, PUT, DELETE") {
        return Ok(r);
    }
    check_admin(req.headers(), web::sender(&req), &g, "").await?;
    let method = req.method().clone();
    if method == Method::HEAD || method == Method::GET {
        let gg = g.clone();
        let desc = blocking(move || config::store().sanitised_description(&gg))
            .await
            .map_err(http_error)?;
        check_precondition(&req, &desc.etag)?;
        Ok(send_json(&method, &desc.value, Some(&desc.etag)))
    } else if method == Method::PUT {
        let gg = g.clone();
        let etag = match blocking(move || config::store().description_tag(&gg)).await {
            Ok(e) => e,
            Err(Error::NotFound) => String::new(),
            Err(e) => return Err(http_error(e)),
        };
        check_precondition(&req, &etag)?;
        let desc: Description = json_body(req, "application/json").await?;
        let tag = etag.clone();
        blocking(move || config::store().update_description(&g, &tag, &desc))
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
        let etag = blocking(move || config::store().description_tag(&gg))
            .await
            .map_err(http_error)?;
        check_precondition(&req, &etag)?;
        blocking(move || config::store().delete_description(&g, &etag))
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
        check_admin(req.headers(), web::sender(&req), g, "").await?;
        if req.method() != Method::HEAD && req.method() != Method::GET {
            return Err(method_not_allowed("HEAD, GET"));
        }
        let gg = g.to_owned();
        let users = blocking(move || config::store().users(&gg))
            .await
            .map_err(http_error)?;
        check_precondition(&req, &users.etag)?;
        return Ok(send_json(req.method(), &users.value, Some(&users.etag)));
    }
    let (first, kind, rest) = split_path(path);
    let name = first.strip_prefix('/').unwrap_or_default().to_owned();
    if !first.is_empty() && kind.is_empty() {
        return user(g, Entry::Named(name), req).await;
    }
    if !first.is_empty() && kind == ".password" && rest.is_empty() {
        return password(g, Entry::Named(name), req).await;
    }
    check_admin(req.headers(), web::sender(&req), g, "").await?;
    Err(web::not_found())
}

/// A user entry of a group, as a path names it.
#[derive(Clone)]
enum Entry {
    /// The user of this name; `.empty-user` names the one with the empty name.
    Named(String),
    /// `.wildcard-user`.
    Wildcard,
}

impl Entry {
    fn user_ref(&self) -> UserRef<'_> {
        match self {
            Entry::Named(name) => UserRef::Named(name),
            Entry::Wildcard => UserRef::Wildcard,
        }
    }
}

async fn user(g: &str, entry: Entry, req: Request) -> Res {
    if let Some(r) = cors_preflight(&req, "HEAD, GET, PUT, DELETE") {
        return Ok(r);
    }
    check_admin(req.headers(), web::sender(&req), g, "").await?;
    let method = req.method().clone();
    let (g, u) = (g.to_owned(), entry);
    if method == Method::HEAD || method == Method::GET {
        let desc = blocking(move || config::store().sanitised_user(&g, u.user_ref()))
            .await
            .map_err(http_error)?;
        check_precondition(&req, &desc.etag)?;
        Ok(send_json(&method, &desc.value, Some(&desc.etag)))
    } else if method == Method::PUT {
        let (gg, uu) = (g.clone(), u.clone());
        let etag = match blocking(move || config::store().user_tag(&gg, uu.user_ref())).await {
            Ok(e) => e,
            Err(Error::NotFound) => String::new(),
            Err(e) => return Err(http_error(e)),
        };
        check_precondition(&req, &etag)?;
        let desc: UserDescription = json_body(req, "application/json").await?;
        let tag = etag.clone();
        blocking(move || config::store().set_user(&g, u.user_ref(), &tag, &desc))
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
        let etag = blocking(move || config::store().user_tag(&gg, uu.user_ref()))
            .await
            .map_err(http_error)?;
        check_precondition(&req, &etag)?;
        blocking(move || config::store().delete_user(&g, u.user_ref(), &etag))
            .await
            .map_err(http_error)?;
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Err(method_not_allowed("HEAD, GET, PUT, DELETE"))
    }
}

async fn password(g: &str, entry: Entry, req: Request) -> Res {
    if let Some(r) = cors_preflight(&req, "PUT, POST, DELETE") {
        return Ok(r);
    }
    // Users may change their own password if they log in with it.
    check_admin(
        req.headers(),
        web::sender(&req),
        g,
        match &entry {
            Entry::Named(name) => name,
            Entry::Wildcard => "",
        },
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
    blocking(move || config::store().set_password(&g, entry.user_ref(), pw))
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
    check_admin(req.headers(), web::sender(&req), g, "").await?;
    let g = g.to_owned();
    if req.method() == Method::PUT {
        let set: JwkSet = json_body(req, "application/jwk-set+json").await?;
        blocking(move || config::store().set_keys(&g, Some(set.keys)))
            .await
            .map_err(http_error)?;
    } else if req.method() == Method::DELETE {
        blocking(move || config::store().set_keys(&g, None))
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
    check_admin(req.headers(), web::sender(&req), g, "").await?;
    if !g.is_empty() {
        let gg = g.to_owned();
        blocking(move || config::store().description(&gg))
            .await
            .map_err(http_error)?;
    }
    let method = req.method().clone();
    let g = g.to_owned();
    if path == "/" {
        if method == Method::HEAD || method == Method::GET {
            let list = config::tokens().group_tokens(&g).map_err(http_error)?;
            let names: Vec<&str> = list.value.iter().map(|t| t.token.as_str()).collect();
            return Ok(send_json(&method, &names, Some(&list.etag)));
        }
        if method == Method::POST {
            let mut t: Stateful = json_body(req, "application/json").await?;
            if !t.token.is_empty() || !t.group.is_empty() {
                return Err(plain(StatusCode::BAD_REQUEST, "overspecified token"));
            }
            t.token = protocol::random_id();
            t.group = g;
            let new = config::tokens().update(t, "").map_err(http_error)?;
            return Ok((StatusCode::CREATED, [(header::LOCATION, new.token)]).into_response());
        }
        return Err(method_not_allowed("HEAD, GET, POST"));
    }
    let Some(t) = path.strip_prefix('/') else {
        return Err(not_found());
    };
    if method == Method::HEAD || method == Method::GET {
        let Tagged {
            value: old, etag, ..
        } = config::tokens().token(t).map_err(http_error)?;
        if old.group != g {
            return Err(not_found());
        }
        let tok = Stateful {
            token: String::new(),
            group: String::new(),
            ..old
        };
        check_precondition(&req, &etag)?;
        Ok(send_json(&method, &tok, Some(&etag)))
    } else if method == Method::PUT {
        let (old_group, etag) = match config::tokens().token(t) {
            Ok(old) => (Some(old.value.group), old.etag),
            Err(Error::NotFound) => (None, String::new()),
            Err(e) => return Err(http_error(e)),
        };
        if old_group.as_ref().is_some_and(|og| *og != g) {
            return Err(plain(
                StatusCode::CONFLICT,
                "token exists in different group",
            ));
        }
        check_precondition(&req, &etag)?;
        let t = t.to_owned();
        let mut new: Stateful = json_body(req, "application/json").await?;
        if !new.group.is_empty() || !new.token.is_empty() {
            return Err(plain(StatusCode::BAD_REQUEST, "overspecified token"));
        }
        new.group = g;
        new.token = t;
        config::tokens().update(new, &etag).map_err(http_error)?;
        Ok(if etag.is_empty() {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        }
        .into_response())
    } else if method == Method::DELETE {
        let Tagged {
            value: old, etag, ..
        } = config::tokens().token(t).map_err(http_error)?;
        if old.group != g {
            return Err(not_found());
        }
        check_precondition(&req, &etag)?;
        config::tokens().delete(t, &etag).map_err(http_error)?;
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
#[expect(
    clippy::absolute_paths,
    clippy::doc_markdown,
    clippy::redundant_closure_for_method_calls,
    reason = "Galène's test, kept as ported"
)]
#[expect(
    deprecated,
    reason = "Galène's test calls get_description and list, as Go's GetDescription and List"
)]
mod galene_api_test;
