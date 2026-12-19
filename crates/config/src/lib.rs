//! Galène-compatible configuration handling: passwords, group descriptions
//! (`groups/*.json`), the global configuration (`data/config.json`),
//! authorisation, and stateful (`data/var/tokens.jsonl`) and JWT tokens.
//!
//! This is a port of Galène's `group` (configuration parts) and `token`
//! packages.  On-disk formats are byte-compatible with Galène's.

mod description;
mod password;
mod store;
pub mod throttle;
pub mod token;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde::de::DeserializeOwned;

pub use description::{
    ClientCredentials, ClientPattern, DEFAULT_MAX_HISTORY_AGE, Description, Permissions,
    UserDescription, valid_group_name,
};
pub use password::{Password, constant_time_compare};
pub use store::{Configuration, GroupStore};
pub use token::{Stateful, Token, TokenStore};

/// A JSON object, as used for JWKs (`authKeys`) and JWT claims.
pub type JsonObject = serde_json::Map<String, serde_json::Value>;

const UNKNOWN_PERMISSION: &str = "unknown permission";

/// Errors returned by this crate.  The variants mirror the Go error values
/// that Galène's server distinguishes.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The group, user, token or file does not exist (Go's `os.ErrNotExist`).
    #[error("file does not exist")]
    NotFound,
    /// The ETag passed to a conditional update doesn't match.
    #[error("tag mismatch")]
    TagMismatch,
    /// A named permission set is not known.
    #[error("unknown permission")]
    UnknownPermission,
    /// A token without a username was used without supplying a username.
    #[error("username required")]
    UsernameRequired,
    /// Authentication failed; the server should answer "not authorised".
    #[error(transparent)]
    NotAuthorised(#[from] NotAuthorised),
    /// An I/O error other than "not found".
    #[error(transparent)]
    Io(io::Error),
    /// A JSON syntax or type error.
    #[error(transparent)]
    Json(serde_json::Error),
    /// Any other error (malformed data, invalid token, etc.).
    #[error("{0}")]
    Other(String),
}

/// The flavours of Go's `NotAuthorisedError`.
#[derive(Debug, thiserror::Error)]
pub enum NotAuthorised {
    /// Group descriptions are not writable (`writableGroups` is false).
    #[error("not authorised")]
    NotWritable,
    /// The user exists but the password doesn't match.
    #[error("not authorised: bad password")]
    BadPassword,
    /// No such user, and the wildcard user doesn't match.
    #[error("not authorised: user not found")]
    NoSuchUsername,
    /// A token without a username was used with a username that belongs
    /// to a declared user.
    #[error("not authorised: this username is taken")]
    DuplicateUsername,
    /// The resulting username is not valid.
    #[error("not authorised: invalid username")]
    InvalidUsername,
    /// The token could not be parsed or failed validation.
    #[error("not authorised: {0}")]
    Token(String),
}

impl Error {
    fn other(s: impl Into<String>) -> Self {
        Error::Other(s.into())
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::NotFound {
            Error::NotFound
        } else {
            Error::Io(e)
        }
    }
}

impl From<serde_json::Error> for Error {
    /// Maps the "unknown permission" error raised while deserialising
    /// [`Permissions`] to [`Error::UnknownPermission`].
    fn from(e: serde_json::Error) -> Self {
        if e.is_data() && e.to_string().starts_with(UNKNOWN_PERMISSION) {
            Error::UnknownPermission
        } else {
            Error::Json(e)
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(i: &i64) -> bool {
    *i == 0
}

/// Serialises like Go's `json.Encoder.Encode`: HTML-safe escaping and a
/// trailing newline.
fn go_json<T: Serialize>(v: &T) -> Result<Vec<u8>, Error> {
    let s = serde_json::to_string(v)?;
    let mut out = String::with_capacity(s.len() + 1);
    // These characters can only occur inside JSON strings.
    for c in s.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out.push('\n');
    Ok(out.into_bytes())
}

/// Decodes the first JSON value in `data`, rejecting unknown fields, like
/// Go's `json.Decoder` with `DisallowUnknownFields`.
fn decode_strict<T: DeserializeOwned>(data: &[u8]) -> Result<T, Error> {
    let mut de = serde_json::Deserializer::from_slice(data);
    let mut unknown = None;
    let v = serde_ignored::deserialize(&mut de, |p| {
        unknown.get_or_insert_with(|| p.to_string());
    })?;
    match unknown {
        Some(f) => Err(Error::Other(format!("json: unknown field \"{f}\""))),
        None => Ok(v),
    }
}

/// Go's `fmt.Sprintf("\"%v-%v\"", size, modTime.UnixNano())`.
fn make_etag(size: u64, mod_time: SystemTime) -> String {
    let nanos = match mod_time.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    };
    format!("\"{size}-{nanos}\"")
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
}

fn private_options() -> OpenOptions {
    let mut o = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o
}

/// Atomically replaces `target` by writing a mode 0600 temporary file named
/// `{prefix}{random}{suffix}` in the same directory and renaming it,
/// like Go's `os.CreateTemp` + `os.Rename`.
fn write_atomic(target: &Path, prefix: &str, suffix: &str, data: &[u8]) -> io::Result<()> {
    let dir = target.parent().unwrap_or(Path::new("."));
    let (temp, mut f) = loop {
        let temp: PathBuf = dir.join(format!("{prefix}{}{suffix}", rand::random::<u32>()));
        match private_options().write(true).create_new(true).open(&temp) {
            Ok(f) => break (temp, f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let r = f.write_all(data).and_then(|_| f.sync_all());
    drop(f);
    let r = r.and_then(|_| fs::rename(&temp, target));
    if r.is_err() {
        let _ = fs::remove_file(&temp);
    }
    r
}

/// Returns a file's contents and metadata, both from the same handle.
fn read_with_metadata(mut f: File) -> io::Result<(Vec<u8>, fs::Metadata)> {
    let meta = f.metadata()?;
    let mut data = Vec::with_capacity(meta.len() as usize);
    io::Read::read_to_end(&mut f, &mut data)?;
    Ok((data, meta))
}
