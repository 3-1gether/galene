//! What people see of a running `galene` server: each test starts the real program, and takes
//! part in what happens on it as a person's browser or an operator's tool does.

#![allow(clippy::unwrap_used, reason = "test helpers")]

#[cfg_attr(
    not(all(
        feature = "group-pages",
        feature = "whip",
        feature = "admin-api",
        feature = "recording"
    )),
    allow(dead_code, reason = "the tests of the features left out use the rest")
)]
#[path = "../common/mod.rs"]
mod common;

#[cfg(feature = "admin-api")]
mod admin;
#[cfg(feature = "whip")]
mod broadcast;
mod meeting;
mod operator;
mod pages;
#[cfg(feature = "recording")]
mod recording;
mod streams;
