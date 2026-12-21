//! Port of Galène's `token` package: stateful tokens and JWTs.

pub(crate) mod jwt;
mod parse;
mod stateful;

pub use jwt::Jwt;
pub use parse::{Token, parse};
pub use stateful::{Stateful, TokenStore};

#[cfg(test)]
use crate::JsonObject; // for Galène's test

#[cfg(test)]
#[path = "../../../../tests/galene/token/token_test.rs"]
#[expect(deprecated, reason = "Galène's test checks the token with check")]
mod galene_token_test;
