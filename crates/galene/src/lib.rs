//! The Galène videoconference server in Rust, as a library.
//!
//! It reads Galène's `groups/` and `data/` files, speaks Galène's WebSocket protocol and admin
//! API, and accepts Galène's command-line flags, so Galène's web client, `galenectl` and WHIP
//! tools such as OBS work with it unchanged. A program runs it with [`main`], given an [`App`]:
//! what the program adds to Galène (routes, a built-in web UI, codecs, the groups clients may
//! join), or nothing.
//!
//! The modules follow Galène's Go packages:
//!
//! - [`group`]: groups in memory, their members ([`group::Client`]) and chat history;
//! - [`client`]: a browser speaking Galène's protocol ([`protocol`]) over WebSocket;
//! - [`media`]: the peer connections, one for each published stream and one for each
//!   subscriber to it, and the RTP forwarding between them; [`sdpfrag`] and [`udpmux`] for ICE;
//! - [`config`]: group descriptions and tokens, read through `galene-config`;
//! - [`web`]: the HTTP routes, with [`api`] (the administrative API), [`precondition`] (its
//!   conditional requests) and [`stats`]; `whip`, WHIP ingest; `disk`, recording.
//!
//! # Features
//!
//! All but `test-support` are on by default. A program that doesn't use a part can leave it out
//! (`default-features = false`): what isn't built isn't served.
//!
//! - `group-pages`: Galène's web client's pages, `/group/<name>/` and its `.status`, and
//!   `/public-groups.json`.
//! - `whip`: WHIP ingest at `/group/<name>/.whip`, for OBS and other WHIP tools.
//! - `admin-api`: the administrative API under `/galene-api/`, which `galenectl` uses.
//! - `recording`: the `record` group action, and the recordings under `/recordings/`.
//! - `test-support`: the helpers `SERIAL`, `serial_test` and `init_test_server`, for the tests
//!   of a program built on this crate.
//!
//! # Examples
//!
//! Galène alone, as the `galene` program runs it. It reads the command line (`-http`, `-data`,
//! ...) and serves until SIGINT or SIGTERM:
//!
//! ```no_run
//! galene::main(galene::App::default());
//! ```
//!
//! [`App`] shows a program with parts of its own.

pub mod api;
mod app;
pub mod client;
pub mod config;
#[cfg(feature = "recording")]
pub mod disk;
mod flags;
pub mod group;
mod logger;
pub mod media;
pub mod precondition;
pub mod protocol;
mod run;
pub mod sdpfrag;
mod server;
pub mod stats;
#[cfg(any(test, feature = "test-support"))]
mod testing;
pub mod udpmux;
pub mod web;
#[cfg(feature = "whip")]
pub mod whip;

pub use app::{App, app, set_app};
pub use run::main;
pub use server::{Server, server};
#[cfg(any(test, feature = "test-support"))]
pub use testing::{SERIAL, init_test_server, serial_test};
