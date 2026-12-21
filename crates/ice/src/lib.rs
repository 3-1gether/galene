//! ICE configuration and built-in TURN server, a port of Galène's `ice`
//! and `turnserver` packages.
//!
//! [`IceConfig`] reads `ice-servers.json` from the data directory,
//! re-reading it when the cached configuration is older than two minutes
//! (in the background) or five minutes (synchronously), and starts or
//! stops the built-in [`TurnServer`] accordingly.  The built-in server's
//! entry is not part of it: each holder gets one with a credential of
//! their own from [`TurnServer::credential`].
//!
//! Reading the file and starting or stopping the TURN server are async:
//! they need a Tokio runtime.
//!
//! # Examples
//!
//! ```
//! use std::{env, fs, process};
//!
//! use galene_ice::{Holder, IceConfig, TransportPolicy};
//!
//! let data_dir = env::temp_dir().join(format!("galene-ice-example-{}", process::id()));
//! fs::create_dir_all(&data_dir)?;
//! fs::write(
//!     data_dir.join("ice-servers.json"),
//!     r#"[
//!         {"urls": ["stun:stun.example.org"]},
//!         {"urls": ["turn:turn.example.org"], "username": "galene",
//!          "credential": "shared-secret", "credentialType": "hmac-sha1"}
//!     ]"#,
//! )?;
//!
//! // `-turn auto`: with servers of its own in the file, the built-in one stays off.
//! let ice = IceConfig::new(&data_dir, "auto", TransportPolicy::All);
//! let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
//! let servers = runtime.block_on(ice.servers());
//! assert_eq!(servers[0].urls, ["stun:stun.example.org"]);
//! // An hmac-sha1 entry (coturn's use-auth-secret) gets a password valid for a day.
//! assert!(servers[1].username.ends_with(":galene"));
//! assert_ne!(servers[1].credential, "shared-secret");
//! assert!(ice.turn_server().credential(Holder::Server).is_none());
//! fs::remove_dir_all(&data_dir)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod ice_config;
mod relaytest;
mod turnserver;

pub use ice_config::{CredentialType, IceConfig, IceServer, TransportPolicy};
pub use turnserver::{AutoTurn, Holder, TurnServer};
