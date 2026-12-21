//! What a token or a password grants.

/// The username and permissions a client is granted in a group, by a token
/// or by its credentials.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Grant {
    /// The username; empty if a token doesn't name one.
    pub username: String,
    /// The permissions, such as `"present"` or `"op"`.
    pub permissions: Vec<String>,
}
