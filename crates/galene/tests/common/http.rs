//! Requests as browsers, broadcasting tools and `galenectl` make them.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls::crypto::ring;
use serde_json::Value;
use tokio::task;
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsConfigBuilder};
use ureq::{Agent, AsSendBody, http};

pub use ureq::http::Method;
pub use ureq::http::request::Builder as RequestBuilder;

/// How the server is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Scheme {
    /// Plain HTTP (`-insecure`).
    Http,
    /// HTTPS.
    Https,
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        })
    }
}

/// An answer, whatever its status; redirects aren't followed.
#[derive(Debug)]
#[non_exhaustive]
pub struct Reply {
    /// The status code.
    pub status: u16,
    headers: http::HeaderMap,
    /// The body.
    pub body: Vec<u8>,
}

impl Reply {
    /// The header `name`, or empty; several of that name joined by commas.
    #[must_use]
    pub fn header(&self, name: &str) -> String {
        let values: Vec<_> = self
            .headers
            .get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        values.join(", ")
    }

    /// The body as text.
    #[must_use]
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The body as JSON.
    ///
    /// # Panics
    ///
    /// If it isn't.
    #[must_use]
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("{e}: {} {}", self.status, self.text()))
    }
}

/// Sends `request`, trusting any certificate.
///
/// # Panics
///
/// If there is no answer.
pub fn send(request: http::Request<impl AsSendBody>) -> Reply {
    let tls = tls().disable_verification(true).build();
    try_send(tls, request).unwrap()
}

/// Sends `request` as a browser that trusts the certificate `pem`, and no other.
///
/// # Errors
///
/// If there is no answer, as when the server shows another certificate.
pub fn send_trusting(
    pem: &str,
    request: http::Request<impl AsSendBody>,
) -> Result<Reply, ureq::Error> {
    let trusted = Certificate::from_pem(pem.as_bytes())?;
    let roots = RootCerts::new_with_certs(&[trusted]);
    try_send(tls().root_certs(roots).build(), request)
}

fn tls() -> TlsConfigBuilder {
    #[allow(
        deprecated,
        reason = "the non-deprecated provider needs aws-lc; ring keeps the build C-free"
    )]
    let provider = ring::default_provider();
    TlsConfig::builder().unversioned_rustls_crypto_provider(Arc::new(provider))
}

fn try_send(tls: TlsConfig, request: http::Request<impl AsSendBody>) -> Result<Reply, ureq::Error> {
    let agent: Agent = Agent::config_builder()
        .tls_config(tls)
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into();
    // Among participants, whose connections go on meanwhile.
    task::block_in_place(|| {
        let mut response = agent.run(request)?;
        Ok(Reply {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            body: response.body_mut().read_to_vec()?,
        })
    })
}

/// The value of an `Authorization` header with a username and a password.
#[must_use]
pub fn basic(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{username}:{password}"))
    )
}
