//! Galène-compatible configuration handling: passwords, group descriptions
//! (`groups/*.json`), the global configuration (`data/config.json`),
//! authorisation, and stateful (`data/var/tokens.jsonl`) and JWT tokens.
//!
//! This is a port of Galène's `group` (configuration parts) and `token`
//! packages.  On-disk formats are byte-compatible with Galène's.
//!
//! A [`GroupStore`] reads and changes the files: a group's [`Description`],
//! its users and keys, and the global [`Configuration`].
//! [`Description::authenticate`] checks a client's [`ClientCredentials`] (a
//! password, or a token from [`token::parse()`]) and returns its [`Grant`]: the
//! username and permissions it joins with. The [`throttle`] limits password
//! guessing, and a [`TokenStore`] keeps the stateful tokens.
//!
//! # Examples
//!
//! ```
//! use galene_config::{ClientCredentials, Description, TokenStore};
//!
//! // As in groups/test.json.
//! let desc: Description = serde_json::from_str(
//!     r#"{
//!         "users": {"admin": {"password": "secret", "permissions": "op"}},
//!         "wildcard-user": {"password": {"type": "wildcard"}, "permissions": "present"}
//!     }"#,
//! )?;
//! let tokens = TokenStore::new(None);
//! let join = |username: &str, password: &str| {
//!     let creds = ClientCredentials {
//!         username: Some(username.into()),
//!         password: password.into(),
//!         ..Default::default()
//!     };
//!     desc.authenticate("test", &creds, "", &tokens)
//! };
//!
//! assert!(join("admin", "secret")?.permissions.iter().any(|p| p == "op"));
//! assert!(join("admin", "guess").is_err());
//! // Anyone else is the wildcard user, whatever their password.
//! assert_eq!(join("visitor", "")?.permissions, ["present", "message"]);
//! # Ok::<(), galene_config::Error>(())
//! ```

mod description;
mod error;
mod files;
mod grant;
mod json;
mod password;
mod store;
mod tagged;
pub mod throttle;
pub mod token;

pub use description::{
    ClientCredentials, ClientPattern, DEFAULT_MAX_HISTORY_AGE, Description, Permissions,
    UserDescription, valid_group_name,
};
pub use error::{Error, NotAuthorised};
pub use grant::Grant;
pub use json::JsonObject;
pub use password::{Password, constant_time_compare};
pub use store::{Configuration, GroupStore, UserRef};
pub use tagged::Tagged;
pub use token::{Stateful, Token, TokenStore};

#[cfg(test)]
use files::private_options; // Galène's token test calls crate::private_options
