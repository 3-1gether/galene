//! HTTP(S) front end (webserver/webserver.go): static files, group pages, status, the
//! WebSocket endpoint, recordings, the admin API and WHIP.

#[cfg(feature = "recording")]
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
#[cfg(feature = "recording")]
use std::time::SystemTime;
use std::{fmt, fs, io};

#[cfg(feature = "recording")]
use axum::body;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Request};
#[cfg(feature = "recording")]
use axum::http::Method;
use axum::http::request::Parts;
use axum::http::{self, Extensions, HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Router, middleware, routing};
use axum_server::tls_rustls::RustlsConfig;
use base64::engine::general_purpose::STANDARD;
use tokio::net::{self, TcpListener};
#[cfg(any(feature = "group-pages", feature = "recording"))]
use tokio::task;
use tokio::time;
use tower::ServiceExt;
use tower_http::services::ServeFile;
#[cfg(feature = "recording")]
use url::form_urlencoded;

#[cfg(feature = "admin-api")]
use crate::api;
#[cfg(feature = "group-pages")]
use crate::group::{self, JoinError, StatusFor};
#[cfg(feature = "whip")]
use crate::whip;
use crate::{client, config};

/// The server's HTTP routes, as [`serve`] serves them.
///
/// They are `/ws` (Galène's protocol), those of the features built (`/group/...`,
/// `/public-groups.json`, `/galene-api/...`, `/recordings/...`), the [`App`](crate::App)'s, and
/// the static files for any other path.
///
/// # Panics
///
/// If one of the app's routes has the same path as one of Galène's, as axum's `Router::merge`
/// does.
pub fn router() -> Router {
    #[allow(unused_mut, reason = "with no optional parts")]
    let mut r = Router::new().route("/ws", routing::any(ws));
    #[cfg(feature = "group-pages")]
    {
        r = r.route("/public-groups.json", routing::get(public_groups));
    }
    #[cfg(feature = "recording")]
    {
        r = r
            .route(
                "/recordings",
                routing::any(|| async { Redirect::permanent("/recordings/") }),
            )
            .route("/recordings/", routing::any(recordings))
            .route("/recordings/{*rest}", routing::any(recordings));
    }
    #[cfg(any(feature = "group-pages", feature = "whip"))]
    {
        r = r
            .route("/group/", routing::any(group_page))
            .route("/group/{*rest}", routing::any(group_page));
    }
    #[cfg(feature = "admin-api")]
    {
        r = r.route("/galene-api/{*rest}", routing::any(api::handle));
    }
    r.merge((crate::app().routes)())
        .fallback(static_files)
        .layer(middleware::map_request(host_from_authority))
}

/// Who sent `req`, for [`galene_config::throttle`]: someone guessing a password then makes only
/// themselves wait.
///
/// `None` without the peer's address (a request made in-process), which counts for everyone.
/// Behind a reverse proxy on this host, it is the last address in `X-Forwarded-For`, which the
/// proxy must set. Compared, never stored or logged.
pub fn sender<B>(req: &http::Request<B>) -> Option<IpAddr> {
    sender_in(req.extensions(), req.headers())
}

fn sender_in(extensions: &Extensions, headers: &HeaderMap) -> Option<IpAddr> {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| sender_of(c.0, headers))
}

/// [`sender`], as an extractor for a handler.
#[derive(Clone, Copy)]
#[expect(
    clippy::exhaustive_structs,
    reason = "an extractor that handlers destructure in their arguments, as axum's own"
)]
pub struct Sender(pub Option<IpAddr>);

impl<S: Sync> FromRequestParts<S> for Sender {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Infallible> {
        Ok(Sender(sender_in(&parts.extensions, &parts.headers)))
    }
}

/// The address a request came from: the peer's, or behind a reverse proxy on this host the one
/// it reports, the last in X-Forwarded-For (the proxy adds that one; a client can write the rest).
fn sender_of(peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    let peer = peer.ip().to_canonical();
    if !peer.is_loopback() {
        return peer;
    }
    let reported = headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|v| v.to_str().ok());
    reported
        .and_then(|v| v.rsplit(',').next())
        .and_then(|a| a.trim().parse().ok())
        .unwrap_or(peer)
}

/// Serves [`router`] on `addr` (`-http`: `host:port`, or `:port` for every address) until it
/// fails: over HTTPS, or over HTTP with `-insecure`.
///
/// HTTPS uses `cert.pem` and `key.pem` from the data directory, reloaded when they change, or a
/// self-signed certificate for `localhost` if they aren't there.
///
/// # Errors
///
/// If `addr` can't be resolved or bound, the certificate can't be read, or serving fails.
pub async fn serve(addr: &str) -> io::Result<()> {
    let make = router().into_make_service_with_connect_info::<SocketAddr>();
    let addr = resolve(addr).await?;
    // The port, never the address: logs are kept.
    log::info!(
        "{} listening on {} port {}",
        crate::app().name,
        if crate::server().insecure {
            "http"
        } else {
            "https"
        },
        addr.port()
    );
    if crate::server().insecure {
        let listener = TcpListener::bind(addr).await?;
        axum::serve(listener, make).await
    } else {
        let tls = tls_config().await?;
        axum_server::bind_rustls(addr, tls).serve(make).await
    }
}

/// HTTP/2 carries the host in the URI (`:authority`), not in a Host header.
async fn host_from_authority(mut req: Request) -> Request {
    if !req.headers().contains_key(header::HOST)
        && let Some(v) = req
            .uri()
            .authority()
            .and_then(|a| HeaderValue::from_str(a.as_str()).ok())
    {
        req.headers_mut().insert(header::HOST, v);
    }
    req
}

/// Go accepts ":8443" for "all interfaces".
async fn resolve(addr: &str) -> io::Result<SocketAddr> {
    let addr = if addr.starts_with(':') {
        format!("[::]{addr}")
    } else {
        addr.to_owned()
    };
    net::lookup_host(&addr)
        .await?
        .next()
        .ok_or_else(|| io::Error::other(format!("cannot resolve {addr}")))
}

/// data/cert.pem and data/key.pem, reloaded when they change; a self-signed certificate
/// when they don't exist (as jech/cert does).
async fn tls_config() -> io::Result<RustlsConfig> {
    use axum_server::tls_rustls::RustlsConfig;
    let cert = crate::server().data_dir.join("cert.pem");
    let key = crate::server().data_dir.join("key.pem");
    if cert.exists() && key.exists() {
        let config = RustlsConfig::from_pem_file(&cert, &key).await?;
        let reloading = config.clone();
        tokio::spawn(async move {
            let mtime = |p: &Path| fs::metadata(p).and_then(|m| m.modified()).ok();
            let mut seen = (mtime(&cert), mtime(&key));
            loop {
                time::sleep(Duration::from_secs(60)).await;
                let now = (mtime(&cert), mtime(&key));
                if now != seen {
                    seen = now;
                    if let Err(e) = reloading.reload_from_pem_file(&cert, &key).await {
                        log::info!("Reload certificate: {e}");
                    }
                }
            }
        });
        return Ok(config);
    }
    log::info!(
        "No certificate in {}, using a self-signed one",
        crate::server().data_dir.display()
    );
    let names = vec!["localhost".to_string()];
    let generated = rcgen::generate_simple_self_signed(names).map_err(io::Error::other)?;
    RustlsConfig::from_pem(
        generated.cert.pem().into_bytes(),
        generated.signing_key.serialize_pem().into_bytes(),
    )
    .await
}

// ---------- helpers ----------

/// Content-Security-Policy and friends, as Galène sends them.
pub fn csp(headers: &mut HeaderMap, connect: &str) {
    let connect = if connect.is_empty() {
        String::new()
    } else {
        format!("{connect} ")
    };
    let value = format!(
        "connect-src {connect}ws: wss: 'self'; img-src 'self' data: blob:; media-src blob: 'self'; \
         script-src 'unsafe-eval' 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; style-src 'self' 'unsafe-inline'; default-src 'self'"
    );
    if let Ok(v) = HeaderValue::from_str(&value) {
        headers.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}

/// A 404 response: the web UI's `404.html`, or a line of text if it has none.
#[must_use]
pub fn not_found() -> Response {
    let body = asset("404.html")
        .map(|(b, _)| b)
        .unwrap_or_else(|| b"<p>Not found</p>".to_vec());
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body,
    )
        .into_response()
}

fn host(headers: &HeaderMap) -> String {
    headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// Redirects to the canonical host name if one is configured.
#[must_use]
pub fn canonical_redirect(headers: &HeaderMap, path: &str) -> Option<Response> {
    let canonical = config::configuration().canonical_host;
    if canonical.is_empty() || host(headers).eq_ignore_ascii_case(&canonical) {
        return None;
    }
    Some(Redirect::permanent(&format!("https://{canonical}{path}")).into_response())
}

/// The server's external URL. Unlike `url::Url` (and like Go's `url.URL`), an empty path
/// stays empty.
#[non_exhaustive]
pub struct BaseUrl {
    /// `http` or `https`.
    pub scheme: String,
    /// The host, and the port if any, as the request or the proxy URL names them.
    pub host: String,
    /// The path the server is served under, from the proxy URL; empty for the root.
    pub path: String,
}

impl fmt::Display for BaseUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}{}", self.scheme, self.host, self.path)
    }
}

/// Go's url.Parse, as far as a proxy URL needs it: (scheme, host, path); None if it has
/// no scheme before its colon.
fn parse_url(s: &str) -> Option<(&str, &str, &str)> {
    let s = s.split('#').next().unwrap_or_default();
    let s = s.split('?').next().unwrap_or_default();
    let (scheme, rest) = match s.find(|c: char| !(c.is_ascii_alphanumeric() || "+-.".contains(c))) {
        Some(0) if s.starts_with(':') => return None,
        Some(i) if s[i..].starts_with(':') && s.starts_with(|c: char| c.is_ascii_alphabetic()) => {
            (&s[..i], &s[i + 1..])
        }
        _ => ("", s),
    };
    if !scheme.is_empty() && !rest.is_empty() && !rest.starts_with('/') {
        return Some((scheme, "", "")); // opaque
    }
    match rest.strip_prefix("//") {
        Some(authority) if !scheme.is_empty() || !rest.starts_with("///") => {
            let (host, path) = authority.split_at(authority.find('/').unwrap_or(authority.len()));
            Some((scheme, host.rsplit_once('@').map_or(host, |(_, h)| h), path))
        }
        _ => Some((scheme, "", rest)),
    }
}

/// The server's external URL, from the request and proxyURL (baseURL in Go).
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "Galène's test calls it as Go's baseURL"
)]
#[must_use]
pub fn base_url(tls: bool, host: &str) -> Option<BaseUrl> {
    let proxy = config::configuration().proxy_url;
    let mut base = BaseUrl {
        scheme: if tls { "https" } else { "http" }.into(),
        host: host.into(),
        path: String::new(),
    };
    if !proxy.is_empty() {
        let (scheme, host, path) = parse_url(&proxy)?;
        if !scheme.is_empty() {
            base.scheme = scheme.into();
        }
        if !host.is_empty() {
            base.host = host.into();
        }
        base.path = path.into();
    }
    Some(base)
}

/// [`base_url`] for a request to this server.
#[must_use]
pub fn request_base_url(headers: &HeaderMap) -> Option<BaseUrl> {
    base_url(!crate::server().insecure, &host(headers))
}

/// The token of an `Authorization: Bearer` header (parseBearerToken in Go), or empty.
///
/// # Examples
///
/// ```
/// use galene::web::parse_bearer_token;
///
/// assert_eq!(parse_bearer_token("Bearer abc123"), "abc123");
/// assert_eq!(parse_bearer_token("Basic dXNlcjpwYXNz"), "");
/// ```
#[must_use]
pub fn parse_bearer_token(auth: &str) -> String {
    auth.split(',')
        .find_map(
            |a| match a.trim_matches([' ', '\t']).split(' ').collect::<Vec<_>>()[..] {
                [s, t] if s.eq_ignore_ascii_case("bearer") => Some(t.to_owned()),
                _ => None,
            },
        )
        .unwrap_or_default()
}

/// The token of the request's `Authorization: Bearer` header, or empty.
pub fn bearer(headers: &HeaderMap) -> String {
    parse_bearer_token(
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
    )
}

/// The origins a request may come from besides the server's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Origins {
    /// Those of `allowOrigin`, for the client's requests.
    Clients,
    /// Those of `allowAdminOrigin`, for the administrative API.
    Admin,
}

/// CORS check (`CheckOrigin` in Go): same host, or listed in `allowOrigin` / `allowAdminOrigin`.
/// `None` if refused, else the origin to allow in the response, if the request named one.
#[must_use]
pub fn origin_allowed(headers: &HeaderMap, origins: Origins) -> Option<Option<String>> {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|o| o.to_str().ok()) else {
        return Some(None);
    };
    let same_host = url::Url::parse(origin).ok().and_then(|u| {
        let h = u.host_str()?.to_owned();
        Some(match u.port() {
            Some(p) => format!("{h}:{p}"),
            None => h,
        })
    });
    let conf = config::configuration();
    let allow = match origins {
        Origins::Clients => conf.allow_origin,
        Origins::Admin => conf.allow_admin_origin,
    };
    let ok = same_host.is_some_and(|h| h.eq_ignore_ascii_case(&host(headers)))
        || allow.iter().any(|a| a.eq_ignore_ascii_case(origin));
    ok.then(|| Some(origin.to_owned()))
}

/// No "..", no absolute paths: the path stays inside its root.
fn safe_join(root: &Path, rel: &str) -> Option<PathBuf> {
    let rel = Path::new(rel.trim_start_matches('/'));
    rel.components()
        .all(|c| matches!(c, Component::Normal(_)))
        .then(|| root.join(rel))
}

/// A UI file, from -static if given, else built in.
fn asset(path: &str) -> Option<(Vec<u8>, String)> {
    if let Some(dir) = &crate::server().static_dir {
        let p = safe_join(dir, path)?;
        let data = fs::read(&p).ok()?;
        let mime = mime_guess::from_path(&p)
            .first_or_octet_stream()
            .to_string();
        return Some((data, mime));
    }
    let file = (crate::app().asset)(path.trim_start_matches('/'))?;
    Some((file.data.into_owned(), file.metadata.mimetype().to_owned()))
}

/// Serves the UI file at `path` (relative to the UI's root) from `-static` or the built-in UI, as
/// an answer to `req`.
///
/// Galène caches them for 30 minutes; ours change together on an upgrade, and a page must not
/// mix old and new files (an app's web view may keep its cache), so they are revalidated every
/// time, which the ETag (or, with `-static`, Last-Modified) makes a 304. Files under
/// `third-party/` are cached for a day.
pub async fn serve_asset(path: &str, req: Request) -> Response {
    let cache = if path.starts_with("third-party/") {
        "max-age=86400"
    } else {
        "no-cache"
    };
    if let Some(dir) = &crate::server().static_dir {
        let Some(p) = safe_join(dir, path) else {
            return not_found();
        };
        if !p.is_file() {
            return not_found();
        }
        let mut res = ServeFile::new(p)
            .oneshot(req)
            .await
            .map(IntoResponse::into_response)
            .unwrap_or_else(|e| match e {});
        res.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
        return res;
    }
    let Some(file) = (crate::app().asset)(path) else {
        return not_found();
    };
    let etag = format!(
        "\"{}\"",
        file.metadata
            .sha256_hash()
            .iter()
            .take(12)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    if req
        .headers()
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        == Some(etag.as_str())
    {
        return (StatusCode::NOT_MODIFIED, [(header::ETAG, etag)]).into_response();
    }
    (
        [
            (header::CONTENT_TYPE, file.metadata.mimetype().to_owned()),
            (header::ETAG, etag),
            (header::CACHE_CONTROL, cache.to_owned()),
        ],
        file.data.into_owned(),
    )
        .into_response()
}

// ---------- handlers ----------

async fn static_files(req: Request) -> Response {
    let path = req.uri().path().to_owned();
    if let Some(r) = canonical_redirect(req.headers(), &path) {
        return r;
    }
    // One spelling for a file: "//page.html" would be the same file as "/page.html" here, but
    // not the same route, so an app's own route for a page (and its headers) could be got round.
    if path.starts_with("//") {
        let query = req
            .uri()
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        return Redirect::permanent(&format!("/{}{query}", path.trim_start_matches('/')))
            .into_response();
    }
    let mut rel = path.trim_start_matches('/').to_owned();
    let is_dir = rel.is_empty()
        || rel.ends_with('/')
        || match &crate::server().static_dir {
            Some(dir) => safe_join(dir, &rel).is_some_and(|p| p.is_dir()),
            None => (crate::app().asset)(&format!("{rel}/index.html")).is_some(),
        };
    if is_dir {
        if !rel.is_empty() && !rel.ends_with('/') {
            return Redirect::permanent(&format!("{path}/")).into_response();
        }
        let dir = rel.clone();
        rel.push_str("index.html");
        if asset(&rel).is_none() {
            if let Some(home) = crate::app().home.filter(|_| rel == "index.html") {
                return Redirect::to(home).into_response();
            }
            // A directory that is there without an index is forbidden, as in Go; one that isn't
            // there is not found (as /group/<name>/ is, without the group pages).
            let there = crate::server()
                .static_dir
                .as_ref()
                .is_some_and(|d| safe_join(d, &dir).is_some_and(|p| p.is_dir()));
            return if there {
                (StatusCode::FORBIDDEN, "Forbidden").into_response()
            } else {
                not_found()
            };
        }
    }
    let mut res = serve_asset(&rel, req).await;
    csp(res.headers_mut(), "");
    res
}

/// "/group/a/b/.status/rest" → ("/group/a/b", ".status", "/rest") (splitPath in Go).
#[cfg(any(feature = "group-pages", feature = "whip"))]
fn split_path(p: &str) -> (&str, &str, &str) {
    let Some(i) = p.find("/.") else {
        return (p, "", "");
    };
    match p[i + 1..].find('/') {
        None => (&p[..i], &p[i + 1..], ""),
        Some(j) => (&p[..i], &p[i + 1..i + 1 + j], &p[i + 1 + j..]),
    }
}

/// The group name in the path `p` after `prefix`, cleaned like Go's `path.Clean`; `None` if `p`
/// doesn't start with `prefix`, or the name is empty or starts with a dot.
///
/// # Examples
///
/// ```
/// use galene::web::parse_group_name;
///
/// assert_eq!(parse_group_name("/group/", "/group/a/b/").as_deref(), Some("a/b"));
/// assert_eq!(parse_group_name("/group/", "/group/a/../b").as_deref(), Some("b"));
/// assert_eq!(parse_group_name("/group/", "/group/.status"), None);
/// ```
#[must_use]
pub fn parse_group_name(prefix: &str, p: &str) -> Option<String> {
    let name = p.strip_prefix(prefix)?;
    if name.is_empty() || name.starts_with('.') {
        return None;
    }
    let mut parts: Vec<&str> = vec![];
    for c in name.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

#[cfg(feature = "group-pages")]
fn group_error(e: JoinError) -> Response {
    match e {
        JoinError::NotFound => not_found(),
        JoinError::User(m) | JoinError::Protocol(m) => (StatusCode::BAD_REQUEST, m).into_response(),
        other @ (JoinError::NeedUsername(_)
        | JoinError::DuplicateUsername(_)
        | JoinError::NotAuthorised(_)
        | JoinError::Internal(_)) => {
            log::info!("group: {other:?}");
            (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error").into_response()
        }
    }
}

#[cfg(any(feature = "group-pages", feature = "whip"))]
async fn group_page(req: Request) -> Response {
    let path = req.uri().path().to_owned();
    if let Some(r) = canonical_redirect(req.headers(), &path) {
        return r;
    }
    let (dir, kind, rest) = split_path(&path);
    match (kind, rest) {
        #[cfg(feature = "group-pages")]
        (".status", "") => group_status(dir, req.headers()).await,
        #[cfg(feature = "group-pages")]
        (".status.json", "") => Redirect::permanent(&format!("{dir}/.status")).into_response(),
        #[cfg(feature = "whip")]
        (".whip", _) => whip::handle(dir, rest, req).await,
        #[cfg(feature = "group-pages")]
        ("", _) => page(&path, req).await,
        _ => not_found(),
    }
}

/// Galène's web client for a group.
#[cfg(feature = "group-pages")]
async fn page(path: &str, req: Request) -> Response {
    let Some(name) = parse_group_name("/group/", path) else {
        return not_found();
    };
    let g = match task::spawn_blocking({
        let name = name.clone();
        move || group::peek(&name)
    })
    .await
    {
        Ok(Ok(g)) => g,
        Ok(Err(e)) => return group_error(e),
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error").into_response();
        }
    };
    let canonical = format!("/group/{name}/");
    if path != canonical {
        return Redirect::permanent(&canonical).into_response();
    }
    let redirect = g.description().redirect.clone();
    if !redirect.is_empty() {
        return Redirect::permanent(&redirect).into_response();
    }
    let auth_server = g.description().auth_server.clone();
    let mut res = serve_asset("galene.html", req).await;
    csp(res.headers_mut(), &auth_server);
    res
}

#[cfg(feature = "group-pages")]
fn json_response(v: &serde_json::Value) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        format!("{v}\n"),
    )
        .into_response()
}

#[cfg(feature = "group-pages")]
async fn group_status(dir: &str, headers: &HeaderMap) -> Response {
    let Some(name) = parse_group_name("/group/", dir) else {
        return not_found();
    };
    match task::spawn_blocking(move || group::peek(&name)).await {
        Ok(Ok(g)) => {
            json_response(&g.status(StatusFor::Anyone, request_base_url(headers).as_ref()))
        }
        Ok(Err(e)) => group_error(e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error").into_response(),
    }
}

#[cfg(feature = "group-pages")]
async fn public_groups(headers: HeaderMap) -> Response {
    let base = request_base_url(&headers);
    json_response(&serde_json::Value::Array(group::public(base.as_ref())))
}

async fn ws(req: Request) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let sender = peer.map(|p| sender_of(p, req.headers()));
    let addr = peer.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    if origin_allowed(req.headers(), Origins::Clients).is_none() {
        return (StatusCode::FORBIDDEN, "origin not allowed").into_response();
    }
    match WebSocketUpgrade::from_request(req, &()).await {
        Ok(upgrade) => upgrade
            .max_message_size(1 << 20)
            .on_upgrade(move |socket| client::serve(socket, addr, sender)),
        Err(e) => e.into_response(),
    }
}

/// Basic-auth check that the user may record in `group` (checkRecordPermission in Go).
#[cfg(feature = "recording")]
fn record_permission(headers: &HeaderMap, sender: Option<IpAddr>, group: &str) -> bool {
    let Some(auth) = basic_auth(headers) else {
        return false;
    };
    config::has_permission_with_password(group, &auth.username, &auth.password, "record", sender)
}

/// The credentials of an `Authorization: Basic` header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BasicAuth {
    /// The username: what comes before the first colon.
    pub username: String,
    /// The password: what comes after it.
    pub password: String,
}

/// The credentials of the request's `Authorization: Basic` header, if it has well-formed ones.
#[must_use]
pub fn basic_auth(headers: &HeaderMap) -> Option<BasicAuth> {
    use base64::Engine;
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = v
        .strip_prefix("Basic ")
        .or_else(|| v.strip_prefix("basic "))?;
    let decoded = STANDARD.decode(encoded.trim()).ok()?;
    let s = String::from_utf8(decoded).ok()?;
    let (username, password) = s.split_once(':')?;
    Some(BasicAuth {
        username: username.to_owned(),
        password: password.to_owned(),
    })
}

#[cfg(feature = "recording")]
fn fail_authentication(realm: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, format!("basic realm=\"{realm}\""))],
        "Haha!",
    )
        .into_response()
}

#[cfg(feature = "recording")]
async fn recordings(req: Request) -> Response {
    use tokio::fs;

    let path = req.uri().path().to_owned();
    if let Some(r) = canonical_redirect(req.headers(), &path) {
        return r;
    }
    let p = path.trim_start_matches("/recordings/");
    if p.is_empty() {
        return (StatusCode::BAD_REQUEST, "Bad group name").into_response();
    }
    let root = crate::server().recordings_dir.clone();
    let Some(full) = safe_join(&root, p.trim_end_matches('/')) else {
        return (StatusCode::BAD_REQUEST, "Bad character in filename").into_response();
    };
    let Ok(meta) = fs::metadata(&full).await else {
        return not_found();
    };
    let (group, filename) = if meta.is_dir() {
        (parse_group_name("", p.trim_end_matches('/')), String::new())
    } else {
        let (g, f) = p.rsplit_once('/').unwrap_or(("", p));
        (parse_group_name("", g), f.to_owned())
    };
    let Some(group) = group else {
        return (StatusCode::BAD_REQUEST, "Bad group name").into_response();
    };
    let canonical = format!("/recordings/{group}/{filename}");
    if path != canonical {
        return Redirect::permanent(&canonical).into_response();
    }
    let (headers, who) = (req.headers().clone(), sender(&req));
    let allowed = task::spawn_blocking({
        let group = group.clone();
        move || record_permission(&headers, who, &group)
    })
    .await
    .unwrap_or(false);
    if !allowed {
        return fail_authentication(&format!("recordings/{group}"));
    }
    if filename.is_empty() {
        if req.method() == Method::POST {
            return recordings_action(&group, req).await;
        }
        if req.method() != Method::GET && req.method() != Method::HEAD {
            return (
                StatusCode::METHOD_NOT_ALLOWED,
                [(header::ALLOW, "OPTIONS, HEAD,GET")],
                "method not allowed",
            )
                .into_response();
        }
        return task::spawn_blocking(move || recordings_index(&group, &full))
            .await
            .unwrap_or_else(|_| {
                (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error").into_response()
            });
    }
    // A file still being recorded must not be cached.
    let recent = meta
        .modified()
        .ok()
        .and_then(|m| SystemTime::now().duration_since(m).ok())
        .is_none_or(|d| d < Duration::from_secs(60));
    let mut res = ServeFile::new(full)
        .oneshot(req)
        .await
        .map(IntoResponse::into_response)
        .unwrap_or_else(|e| match e {});
    let cc = if recent { "no-cache" } else { "max-age=1800" };
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(cc));
    res
}

#[cfg(feature = "recording")]
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

#[cfg(feature = "recording")]
fn recordings_index(group: &str, dir: &Path) -> Response {
    let Ok(entries) = fs::read_dir(dir) else {
        return not_found();
    };
    let mut files: Vec<(String, u64)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            m.is_file()
                .then(|| (e.file_name().to_string_lossy().into_owned(), m.len()))
        })
        .collect();
    files.sort();
    let mut html = format!(
        "<!DOCTYPE html>\n<html><head>\n<title>Recordings for group {}</title>\n\
         <script src=\"/theme.js\"></script>\n\
         <link rel=\"stylesheet\" type=\"text/css\" href=\"/common.css\"/></head><body>\n<table>\n",
        html_escape(group)
    );
    let escaped_group: String = form_urlencoded::byte_serialize(group.as_bytes())
        .collect::<String>()
        .replace("%2F", "/");
    for (name, size) in files {
        let n = html_escape(&name);
        html.push_str(&format!(
            "<tr><td><a href=\"./{n}\">{n}</a></td><td>{size}</td><td><form action=\"/recordings/{escaped_group}/\" method=\"post\">\
             <input type=\"hidden\" name=\"filename\" value=\"{n}\"><button type=\"submit\" name=\"q\" value=\"delete\">Delete</button></form></td></tr>\n"
        ));
    }
    html.push_str("</table>\n</body></html>\n");
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        html,
    )
        .into_response()
}

#[cfg(feature = "recording")]
async fn recordings_action(group: &str, req: Request) -> Response {
    use tokio::fs;

    let Ok(body) = body::to_bytes(req.into_body(), 64 * 1024).await else {
        return (StatusCode::BAD_REQUEST, "Couldn't parse request").into_response();
    };
    let form: HashMap<String, String> = form_urlencoded::parse(&body).into_owned().collect();
    match form.get("q").map(String::as_str) {
        Some("delete") => {
            let filename = form.get("filename").cloned().unwrap_or_default();
            if filename.is_empty() {
                return (StatusCode::BAD_REQUEST, "No filename provided").into_response();
            }
            if filename.contains('/') || filename.contains('\\') {
                return (StatusCode::BAD_REQUEST, "Bad character in filename").into_response();
            }
            let Some(path) = safe_join(
                &crate::server().recordings_dir,
                &format!("{group}/{filename}"),
            ) else {
                return (StatusCode::BAD_REQUEST, "Bad character in filename").into_response();
            };
            match fs::remove_file(path).await {
                Ok(()) => (
                    StatusCode::SEE_OTHER,
                    [(header::LOCATION, format!("/recordings/{group}/"))],
                )
                    .into_response(),
                Err(_) => not_found(),
            }
        }
        _ => (StatusCode::BAD_REQUEST, "Unknown query").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        #[cfg(any(feature = "group-pages", feature = "whip"))]
        {
            assert_eq!(
                split_path("/group/a/b/.status"),
                ("/group/a/b", ".status", "")
            );
            assert_eq!(
                split_path("/group/a/.whip/xyz"),
                ("/group/a", ".whip", "/xyz")
            );
            assert_eq!(split_path("/group/a/"), ("/group/a/", "", ""));
        }
        assert_eq!(
            parse_group_name("/group/", "/group/a/b/").as_deref(),
            Some("a/b")
        );
        assert_eq!(parse_group_name("/group/", "/group/.a"), None);
        assert_eq!(
            parse_group_name("/group/", "/group/a/../../x").as_deref(),
            Some("x")
        );
        assert!(safe_join(Path::new("/r"), "a/../../etc/passwd").is_none());
        assert_eq!(
            safe_join(Path::new("/r"), "g/f.webm"),
            Some(PathBuf::from("/r/g/f.webm"))
        );
    }
}

/// What this port does that Go doesn't, against abuse.
#[cfg(test)]
#[cfg(all(feature = "group-pages", feature = "whip", feature = "admin-api"))]
mod hardening_tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::Method;
    use serde_json::{Map, Value};

    use super::*;
    use base64::Engine;
    use galene_config::ClientCredentials;

    use crate::group::Client;
    use crate::media::{UpConn, UpTrack};
    use crate::protocol::Message;
    use galene_config::throttle;
    use std::env;

    fn setup() -> (tempfile::TempDir, tempfile::TempDir) {
        crate::init_test_server(true, &env::temp_dir());
        let (groups, data) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        fs::write(
            data.path().join("config.json"),
            r#"{"users": {"root": {"password": "pw", "permissions": "admin"}}}"#,
        )
        .unwrap();
        fs::write(
            groups.path().join("rooms.json"),
            r#"{"auto-subgroups": true, "users": {"u": {"password": "pw"}}}"#,
        )
        .unwrap();
        config::init(groups.path(), data.path());
        (groups, data)
    }

    async fn send(method: Method, uri: &str, headers: &[(&str, &str)]) -> Response {
        let mut r = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        router()
            .oneshot(r.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn looking_keeps_no_group_and_gives_no_turn_credential() {
        let _serial = crate::SERIAL.lock().await;
        let _dirs = setup();
        for (method, uri) in [
            (Method::GET, "/group/rooms/made-up-1/.status"),
            (Method::GET, "/group/rooms/made-up-2/"),
            (Method::OPTIONS, "/group/rooms/made-up-3/.whip"),
        ] {
            let res = send(method, uri, &[]).await;
            // The page is a 404 here only for want of galene.html (tests serve no UI).
            assert!(
                res.status().is_success() || uri.ends_with("-2/"),
                "{uri}: {}",
                res.status()
            );
            assert!(
                res.headers().get(header::LINK).is_none(),
                "{uri}: ICE servers without authorisation"
            );
        }
        for n in 1..=3 {
            assert!(
                group::get(&format!("rooms/made-up-{n}")).is_none(),
                "made-up-{n} kept"
            );
        }
        assert_eq!(
            send(Method::GET, "/group/nothing/.status", &[])
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    /// A client that is never told anything.
    struct Quiet(String);

    impl Client for Quiet {
        fn id(&self) -> String {
            self.0.clone()
        }
        fn username(&self) -> String {
            String::new()
        }
        fn permissions(&self) -> Vec<String> {
            vec![]
        }
        fn data(&self) -> Map<String, Value> {
            Map::new()
        }
        fn init(&self, _: String, _: Vec<String>) {}
        fn push_client(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &[String],
            _: &Map<String, Value>,
        ) {
        }
        fn push_conn(
            &self,
            _: &Arc<group::Group>,
            _: &str,
            _: Option<Arc<UpConn>>,
            _: Vec<Arc<UpTrack>>,
            _: &str,
        ) {
        }
        fn request_conns(&self, _: Arc<dyn Client>, _: &Arc<group::Group>, _: &str) {}
        fn joined(&self, _: &str, _: &str) {}
        fn kick(&self, _: &str, _: Option<&str>, _: &str) {}
        fn send(&self, _: &Message) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn a_refused_join_keeps_no_group() {
        let _serial = crate::SERIAL.lock().await;
        let _dirs = setup();
        let creds = |pw: &str| {
            Some(ClientCredentials {
                username: Some("u".into()),
                password: pw.into(),
                ..Default::default()
            })
        };
        assert!(
            group::add_client(
                "rooms/refused",
                Arc::new(Quiet("c1".into())),
                creds("wrong")
            )
            .is_err()
        );
        assert!(group::get("rooms/refused").is_none());
        let c2: Arc<dyn Client> = Arc::new(Quiet("c2".into()));
        let g = group::add_client("rooms/accepted", c2.clone(), creds("pw")).unwrap();
        // A refused client doesn't take away a group that was there.
        assert!(
            group::add_client(
                "rooms/accepted",
                Arc::new(Quiet("c3".into())),
                creds("wrong")
            )
            .is_err()
        );
        assert!(group::get("rooms/accepted").is_some());
        group::delete_client(&g, &*c2);
    }

    #[tokio::test]
    async fn admin_api_changes_only_from_allowed_origins() {
        let _serial = crate::SERIAL.lock().await;
        let _dirs = setup();
        let auth = format!("Basic {}", STANDARD.encode("root:pw"));
        let put = |origin: &'static str| {
            let auth = auth.clone();
            async move {
                let mut h = vec![
                    ("Authorization", auth.as_str()),
                    ("Content-Type", "application/json"),
                    ("Host", "localhost"),
                ];
                if !origin.is_empty() {
                    h.push(("Origin", origin));
                }
                send(Method::PUT, "/galene-api/v0/.groups/made/", &h)
                    .await
                    .status()
            }
        };
        assert_eq!(put("https://evil.example").await, StatusCode::FORBIDDEN);
        assert_ne!(put("http://localhost").await, StatusCode::FORBIDDEN);
        assert_ne!(put("").await, StatusCode::FORBIDDEN);
        // Reading isn't a change.
        let h = [
            ("Authorization", auth.as_str()),
            ("Origin", "https://evil.example"),
        ];
        assert_eq!(
            send(Method::GET, "/galene-api/v0/.groups/", &h)
                .await
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn a_file_has_one_address() {
        let _serial = crate::SERIAL.lock().await;
        let _dirs = setup();
        for (asked, to) in [
            ("//index.html", "/index.html"),
            ("///a/b.html?x=1", "/a/b.html?x=1"),
            ("//evil.example/", "/evil.example/"),
        ] {
            let res = send(Method::GET, asked, &[]).await;
            assert_eq!(res.status(), StatusCode::PERMANENT_REDIRECT, "{asked}");
            assert_eq!(res.headers()[header::LOCATION], to, "{asked}");
        }
    }

    /// Wrong passwords count against who sent them, through the router and the thread the check
    /// runs on: a guesser makes only themselves wait, until fifty from all senders make everyone
    /// wait.
    #[tokio::test]
    async fn wrong_passwords_count_against_their_sender() {
        let _serial = crate::SERIAL.lock().await;
        let (_groups, data) = setup();
        fs::write(
            data.path().join("config.json"),
            r#"{"users": {"keeper": {"password": "pw", "permissions": "admin"}}}"#,
        )
        .unwrap();
        throttle::enable();
        let get = |from: [u8; 4], password: &str| {
            let auth = format!("Basic {}", STANDARD.encode(format!("keeper:{password}")));
            let req = Request::builder()
                .uri("/galene-api/v0/.groups/")
                .header("Authorization", auth)
                .extension(ConnectInfo(SocketAddr::from((from, 40000))))
                .body(Body::empty())
                .unwrap();
            async move { router().oneshot(req).await.unwrap().status() }
        };
        let (guesser, owner) = ([203, 0, 113, 5], [203, 0, 113, 6]);
        for _ in 0..5 {
            assert_eq!(get(guesser, "wrong").await, StatusCode::UNAUTHORIZED);
        }
        assert_eq!(
            get(guesser, "pw").await,
            StatusCode::UNAUTHORIZED,
            "the guesser waits"
        );
        assert_eq!(get(owner, "pw").await, StatusCode::OK, "the owner doesn't");
        for i in 0..50 {
            assert_eq!(
                get([198, 51, 100, i], "wrong").await,
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            get(owner, "pw").await,
            StatusCode::UNAUTHORIZED,
            "after fifty from all, everyone waits"
        );
        throttle::reset();
    }

    #[test]
    fn the_sender_is_the_peer_or_what_a_local_proxy_reports() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let from = |peer: &str, forwarded: &[&str]| {
            let mut h = HeaderMap::new();
            for f in forwarded {
                h.append("x-forwarded-for", HeaderValue::from_str(f).unwrap());
            }
            sender_of(SocketAddr::new(ip(peer), 40000), &h)
        };
        assert_eq!(from("203.0.113.5", &[]), ip("203.0.113.5"));
        // Only a proxy on this host is believed: anyone else could write the header.
        assert_eq!(from("203.0.113.5", &["198.51.100.1"]), ip("203.0.113.5"));
        assert_eq!(from("127.0.0.1", &["198.51.100.1"]), ip("198.51.100.1"));
        assert_eq!(from("::1", &["198.51.100.1"]), ip("198.51.100.1"));
        // The last one is the proxy's; those before it are the client's own claim.
        assert_eq!(
            from("127.0.0.1", &["192.0.2.9, 198.51.100.1"]),
            ip("198.51.100.1")
        );
        assert_eq!(
            from("127.0.0.1", &["192.0.2.9", "192.0.2.8, 2001:db8::7"]),
            ip("2001:db8::7")
        );
        assert_eq!(from("127.0.0.1", &["nonsense"]), ip("127.0.0.1"));
        assert_eq!(from("127.0.0.1", &[]), ip("127.0.0.1"));
    }

    #[test]
    fn stream_ids_stay_their_publishers() {
        use crate::media::Claim;
        let dad = Claim::new("hardening-stream").expect("free");
        // Whoever asks: a second connection may give the publisher's own client id.
        assert!(Claim::new("hardening-stream").is_none());
        assert!(
            Claim::new("hardening-stream").is_none(),
            "a refused claim frees nothing"
        );
        drop(dad);
        assert!(
            Claim::new("hardening-stream").is_some(),
            "free once its publisher closes it"
        );
    }
}

#[cfg(test)]
#[cfg(feature = "whip")] // it uses WHIP's helpers
#[path = "../../../tests/galene/webserver/webserver_test.rs"]
#[expect(clippy::absolute_paths, reason = "Galène's test, kept as ported")]
mod galene_webserver_test;

#[cfg(test)]
#[path = "../../../tests/galene/webserver/util_test.rs"]
mod galene_util_test;
