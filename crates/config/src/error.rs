//! The errors of this crate.

use std::io;

use thiserror::Error as ThisError;

/// The message of the serde error raised for an unknown permission set, which
/// [`Error::from`] maps to [`Error::UnknownPermission`].
pub(crate) const UNKNOWN_PERMISSION: &str = "unknown permission";

/// Errors returned by this crate.  The variants mirror the Go error values
/// that Galène's server distinguishes.
#[derive(Debug, ThisError)]
#[non_exhaustive]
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
#[derive(Debug, ThisError)]
#[non_exhaustive]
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
    pub(crate) fn other(s: impl Into<String>) -> Self {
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
    /// [`Permissions`](crate::Permissions) to [`Error::UnknownPermission`].
    fn from(e: serde_json::Error) -> Self {
        if e.is_data() && e.to_string().starts_with(UNKNOWN_PERMISSION) {
            Error::UnknownPermission
        } else {
            Error::Json(e)
        }
    }
}
