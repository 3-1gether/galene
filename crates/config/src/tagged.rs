//! A value read from a file, with the file's ETag.

/// A value and the ETag of the file it was read from, to pass back to a
/// conditional update or delete.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tagged<T> {
    /// The value.
    pub value: T,
    /// The ETag of the file the value was read from.
    pub etag: String,
}
