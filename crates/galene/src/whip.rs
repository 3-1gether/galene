//! WHIP ingest (webserver/whip.go, rtpconn/whipclient.go): OBS and friends publish into a
//! group over plain HTTP.

use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Weak};
use std::time::Duration;

use aes::Aes128;
use aes::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use parking_lot::Mutex;
use rtc::sdp::SessionDescription;
use serde_json::{Map, Value};

use galene_ice::{Holder, IceServer};

use crate::config::Creds;
use crate::group::{self, Client, Group, JoinError};
use crate::media::{PcEvent, UpConn, UpTrack, new_up_conn};
use crate::sdpfrag::{self, SdpFrag};
use crate::web::{bearer, origin_allowed, parse_group_name, sender};
use crate::{precondition, server};

const SDP_LIMIT: usize = 1024 * 1024;

/// Session ids are encrypted in URLs so group members, who see client ids, can't guess them.
static CIPHER: LazyLock<Aes128> = LazyLock::new(|| Aes128::new(&rand::random::<[u8; 16]>().into()));

pub(crate) fn new_id() -> String {
    B64.encode(rand::random::<[u8; 16]>())
}

pub(crate) fn crypt(id: &str, encrypt: bool) -> Option<String> {
    let block: [u8; 16] = B64.decode(id).ok()?.try_into().ok()?;
    let mut b = Block::<Aes128>::from(block);
    if encrypt {
        CIPHER.encrypt_block(&mut b)
    } else {
        CIPHER.decrypt_block(&mut b)
    }
    Some(B64.encode(b))
}

#[derive(Default)]
struct State {
    username: String,
    permissions: Vec<String>,
    group: Option<Arc<Group>>,
    conn: Option<Arc<UpConn>>,
    etag: String,
}

pub struct WhipClient {
    id: String,
    token: String,
    addr: Option<SocketAddr>,
    me: Weak<WhipClient>,
    state: Mutex<State>,
}

impl Client for WhipClient {
    fn id(&self) -> String {
        self.id.clone()
    }
    fn username(&self) -> String {
        self.state.lock().username.clone()
    }
    fn permissions(&self) -> Vec<String> {
        self.state.lock().permissions.clone()
    }
    fn data(&self) -> Map<String, Value> {
        Map::new()
    }
    fn addr(&self) -> Option<SocketAddr> {
        self.addr
    }
    fn init(&self, username: String, permissions: Vec<String>) {
        let mut s = self.state.lock();
        s.username = username;
        s.permissions = permissions;
    }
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
        _: &Arc<Group>,
        _: &str,
        _: Option<Arc<UpConn>>,
        _: Vec<Arc<UpTrack>>,
        _: &str,
    ) {
    }
    fn request_conns(&self, target: Arc<dyn Client>, g: &Arc<Group>, _id: &str) {
        let s = self.state.lock();
        if s.group.as_ref().is_some_and(|mine| Arc::ptr_eq(mine, g))
            && let Some(up) = &s.conn
        {
            target.push_conn(g, &up.id, Some(up.clone()), up.tracks(), "");
        }
    }
    fn joined(&self, _: &str, _: &str) {}
    fn kick(&self, _: &str, _: Option<&str>, _: &str) {
        self.close();
    }
    fn close(&self) {
        let (g, conn) = {
            let mut s = self.state.lock();
            (s.group.take(), s.conn.take())
        };
        let Some(g) = g else { return };
        if let Some(conn) = conn {
            for c in g.get_clients(Some(&self.id)) {
                c.push_conn(&g, &conn.id, None, vec![], "");
            }
            tokio::spawn(async move { conn.close().await });
        }
        group::del_client(&g, self);
    }
}

fn cors(headers: &HeaderMap, res: &mut Response) {
    res.headers_mut()
        .append(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(Some(origin)) = origin_allowed(headers, false)
        && let Ok(v) = HeaderValue::from_str(&origin)
    {
        res.headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
    }
}

/// A `Link` header value advertising one URL of an ICE server; empty if it is neither
/// STUN nor TURN (formatICEServer in Go).
pub fn format_ice_server(server: &IceServer, u: &str) -> String {
    let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let Some((scheme, _)) = u.split_once(':') else {
        return String::new();
    };
    if scheme.eq_ignore_ascii_case("stun") {
        format!("<{u}>; rel=\"ice-server\"")
    } else if scheme.eq_ignore_ascii_case("turn") || scheme.eq_ignore_ascii_case("turns") {
        format!(
            "<{u}>; rel=\"ice-server\"; username=\"{}\"; credential=\"{}\"; credential-type=\"{}\"",
            quote(&server.username),
            quote(&server.credential),
            quote(server.credential_type.as_str())
        )
    } else {
        String::new()
    }
}

/// `Link` headers advertising our ICE servers (whipICEServers in Go), with a credential of the
/// built-in TURN server for the session `id`.
fn ice_links(res: &mut Response, id: &str) {
    for s in server().ice_servers(Holder::Client(id)) {
        for u in &s.urls {
            let v = format_ice_server(&s, u);
            if let Ok(v) = HeaderValue::from_str(&v)
                && !v.is_empty()
            {
                res.headers_mut().append(header::LINK, v);
            }
        }
    }
}

fn status(code: StatusCode, msg: &'static str) -> Response {
    (code, msg).into_response()
}

pub async fn handle(dir: &str, rest: &str, req: Request) -> Response {
    let Some(name) = parse_group_name("/group/", dir) else {
        return status(StatusCode::NOT_FOUND, "not found");
    };
    if rest.is_empty() {
        endpoint(name, req).await
    } else {
        resource(name, &rest[1..], req).await
    }
}

async fn endpoint(name: String, req: Request) -> Response {
    // Only whether it exists: a client joins it below.
    {
        let name = name.clone();
        match tokio::task::spawn_blocking(move || group::peek(&name)).await {
            Ok(Ok(_)) => {}
            Ok(Err(JoinError::NotFound)) => return status(StatusCode::NOT_FOUND, "not found"),
            _ => return status(StatusCode::INTERNAL_SERVER_ERROR, "internal server error"),
        }
    }
    let headers = req.headers().clone();
    let mut res = endpoint_inner(&name, req).await;
    cors(&headers, &mut res);
    res
}

async fn endpoint_inner(name: &str, req: Request) -> Response {
    if req.method() == Method::OPTIONS {
        let res = (
            [
                (header::ACCESS_CONTROL_ALLOW_METHODS, "OPTIONS, POST"),
                (
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    "Authorization, Content-Type",
                ),
                (header::ACCESS_CONTROL_EXPOSE_HEADERS, "Link"),
            ],
            "",
        )
            .into_response();
        // No ICE servers here: OPTIONS needs no authorisation, and the TURN credential would go to
        // anyone who asks (Go sends them). The POST's answer has them.
        return res;
    }
    if req.method() != Method::POST {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "OPTIONS, POST")],
            "method not allowed",
        )
            .into_response();
    }
    let ctype = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !ctype.eq_ignore_ascii_case("application/sdp") {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            [(header::ACCEPT, "application/sdp")],
            "bad content type",
        )
            .into_response();
    }
    let (token, sender) = (bearer(req.headers()), sender(&req));
    let addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let path = req.uri().path().trim_end_matches('/').to_owned();
    let Ok(body) = axum::body::to_bytes(req.into_body(), SDP_LIMIT).await else {
        return status(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large");
    };
    let Ok(offer) = String::from_utf8(body.to_vec()) else {
        return status(StatusCode::BAD_REQUEST, "bad request");
    };

    let id = new_id();
    let Some(obfuscated) = crypt(&id, true) else {
        return status(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
    };
    let client = Arc::new_cyclic(|me| WhipClient {
        id: id.clone(),
        token: token.clone(),
        addr,
        me: me.clone(),
        state: Mutex::new(State::default()),
    });
    let creds = Creds {
        username: Some("whip".into()),
        token,
        sender,
        ..Default::default()
    };
    let joined = {
        let (name, client) = (name.to_owned(), client.clone());
        tokio::task::spawn_blocking(move || group::add_client(&name, client, Some(creds))).await
    };
    // The group the client joined: `g` may be one `peek` made and didn't keep.
    let g = match joined {
        Ok(Ok(g)) => g,
        Ok(Err(JoinError::NotAuthorised(why))) => {
            log::info!("WHIP: {why}");
            return status(StatusCode::UNAUTHORIZED, "not authorised");
        }
        Ok(Err(JoinError::NotFound)) => return status(StatusCode::NOT_FOUND, "not found"),
        Ok(Err(e)) => {
            log::info!("WHIP: {e:?}");
            return status(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
        }
        Err(_) => return status(StatusCode::INTERNAL_SERVER_ERROR, "internal server error"),
    };
    client.state.lock().group = Some(g.clone());
    if !client.permissions().iter().any(|p| p == "present") {
        client.close();
        return status(StatusCode::FORBIDDEN, "Forbidden");
    }
    let etag = format!("\"{}\"", new_id());
    client.state.lock().etag = etag.clone();

    let weak = client.me.clone();
    let sink = Arc::new(move |e| {
        if let (PcEvent::Failed { .. }, Some(c)) = (e, weak.upgrade()) {
            c.close();
        }
    });
    let (gg, me) = (g.clone(), id.clone());
    let on_push = Box::new(move |up: &Arc<UpConn>| {
        for c in gg.get_clients(Some(&me)) {
            c.push_conn(&gg, &up.id, Some(up.clone()), up.tracks(), "");
        }
    });
    let cfg = server().pc_config(g.description().codecs.clone());
    let username = client.username();
    let up = match new_up_conn(&cfg, &id, "", &id, &username, offer, sink, on_push).await {
        Ok((up, _)) => up,
        Err(e) => {
            log::info!("WHIP offer: {e}");
            client.close();
            return status(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
        }
    };
    client.state.lock().conn = Some(up.clone());
    let Some(answer) = up.gathered_description(Duration::from_secs(10)).await else {
        client.close();
        return status(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
    };
    let mut res = (
        StatusCode::CREATED,
        [
            (header::LOCATION, format!("{path}/{obfuscated}")),
            (
                header::ACCESS_CONTROL_EXPOSE_HEADERS,
                "Location, Content-Type, Link, ETag".into(),
            ),
            (header::CONTENT_TYPE, "application/sdp".into()),
            (header::ETAG, etag),
        ],
        answer,
    )
        .into_response();
    ice_links(&mut res, &id);
    res
}

async fn resource(name: String, obfuscated: &str, req: Request) -> Response {
    let headers = req.headers().clone();
    let found = crypt(obfuscated, false).and_then(|id| {
        let c = group::get(&name)?.get_client(&id)?;
        let arc: Arc<dyn std::any::Any + Send + Sync> = c;
        arc.downcast::<WhipClient>().ok()
    });
    let Some(c) = found else {
        return status(StatusCode::NOT_FOUND, "not found");
    };
    if !c.token.is_empty() && !galene_config::constant_time_compare(&bearer(&headers), &c.token) {
        return status(StatusCode::FORBIDDEN, "Forbidden");
    }
    let mut res = resource_inner(&c, req).await;
    cors(&headers, &mut res);
    res
}

async fn resource_inner(c: &Arc<WhipClient>, req: Request) -> Response {
    let method = req.method().clone();
    if method == Method::OPTIONS {
        return (
            [
                (
                    header::ACCESS_CONTROL_ALLOW_METHODS,
                    "OPTIONS, DELETE, PATCH",
                ),
                (
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    "Authorization, Content-Type, If-Match, If-None-Match",
                ),
            ],
            "",
        )
            .into_response();
    }
    let etag = c.state.lock().etag.clone();
    if method != Method::DELETE && method != Method::PATCH {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "OPTIONS, DELETE, PATCH")],
            "method not allowed",
        )
            .into_response();
    }
    if let Some(code) = precondition::check(&method, req.headers(), &etag) {
        return code.into_response();
    }
    if method == Method::DELETE {
        c.close();
        return StatusCode::OK.into_response();
    }
    let ctype = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !ctype.eq_ignore_ascii_case("application/trickle-ice-sdpfrag") {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            [(header::ACCEPT, "application/trickle-ice-sdpfrag")],
            "bad content type",
        )
            .into_response();
    }
    let Ok(body) = axum::body::to_bytes(req.into_body(), SDP_LIMIT).await else {
        return status(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
    };
    let mut frag = SdpFrag::default();
    if let Err(e) = frag.unmarshal(&body) {
        log::info!("WHIP trickle ICE: {e}");
        return status(StatusCode::BAD_REQUEST, "bad request");
    }
    let Some(up) = c.state.lock().conn.clone() else {
        return status(StatusCode::NOT_FOUND, "not found");
    };
    let remote = up.remote_sdp().await.and_then(|s| parse_sdp(&s));
    let Some(remote) = remote else {
        return status(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
    };
    if frag.ufrag_pwd() != sdpfrag::sdp_ufrag_pwd(&remote) {
        // ICE restart: the client changed its credentials.
        let (offer, _) = sdpfrag::patch_sdp(remote, &frag);
        let answer = match up.renegotiate(offer.marshal()).await {
            Ok(_) => up
                .gathered_description(Duration::from_secs(10))
                .await
                .and_then(|s| parse_sdp(&s)),
            Err(e) => {
                log::info!("WHIP restart: {e}");
                None
            }
        };
        let Some(answer) = answer else {
            return status(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
        };
        let etag = format!("\"{}\"", new_id());
        c.state.lock().etag = etag.clone();
        return (
            [
                (
                    header::CONTENT_TYPE,
                    "application/trickle-ice-sdpfrag".to_owned(),
                ),
                (header::ETAG, etag),
            ],
            sdpfrag::from_sdp(&answer).marshal(),
        )
            .into_response();
    }
    for init in frag.all_candidates() {
        if let Err(e) = up.add_ice_candidate(init).await {
            log::info!("WHIP candidate: {e}");
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

fn parse_sdp(s: &str) -> Option<SessionDescription> {
    SessionDescription::unmarshal(&mut std::io::Cursor::new(s.as_bytes())).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip() {
        let id = new_id();
        let hidden = crypt(&id, true).unwrap();
        assert_ne!(hidden, id);
        assert_eq!(crypt(&hidden, false).unwrap(), id);
        assert!(crypt("short", false).is_none());
    }

    #[test]
    fn sdpfrag() {
        // The minimal Frag/patch_credentials helpers this test covered were replaced by the
        // sdpfrag module; same fragment, same checks.
        let mut f = SdpFrag::default();
        f.unmarshal(b"a=ice-ufrag:abc\r\na=ice-pwd:secret\r\nm=audio 9 RTP/AVP 0\r\na=mid:0\r\na=candidate:1 1 udp 1 10.0.0.1 5000 typ host\r\n").unwrap();
        assert_eq!(f.ufrag_pwd().0, "abc");
        let candidates = f.all_candidates();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].sdp_mid.as_deref(), Some("0"));
        assert_eq!(candidates[0].candidate, "1 1 udp 1 10.0.0.1 5000 typ host");
        let old = parse_sdp("v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=ice-ufrag:old\r\na=ice-pwd:oldpw\r\na=candidate:x\r\n").unwrap();
        let (patched, restart) = sdpfrag::patch_sdp(old, &f);
        assert!(restart);
        assert_eq!(
            patched.marshal(),
            "v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=ice-ufrag:abc\r\na=ice-pwd:secret\r\n"
        );
        assert_eq!(
            bearer(&{
                let mut h = HeaderMap::new();
                h.insert(
                    header::AUTHORIZATION,
                    HeaderValue::from_static("Basic x, Bearer tok"),
                );
                h
            }),
            "tok"
        );
    }
}
