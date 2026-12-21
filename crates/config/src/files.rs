//! Files as Galène reads and writes them: private, replaced atomically, tagged by size and time.

use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Go's `fmt.Sprintf("\"%v-%v\"", size, modTime.UnixNano())`.
pub(crate) fn make_etag(size: u64, mod_time: SystemTime) -> String {
    let nanos = match mod_time.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    };
    format!("\"{size}-{nanos}\"")
}

pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut b = DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
}

pub(crate) fn private_options() -> OpenOptions {
    let mut o = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

/// Atomically replaces `target` by writing a mode 0600 temporary file named
/// `{prefix}{random}{suffix}` in the same directory and renaming it,
/// like Go's `os.CreateTemp` + `os.Rename`.
pub(crate) fn write_atomic(
    target: &Path,
    prefix: &str,
    suffix: &str,
    data: &[u8],
) -> io::Result<()> {
    use std::io::Write;

    let dir = target.parent().unwrap_or(Path::new("."));
    let (temp, mut f) = loop {
        let temp: PathBuf = dir.join(format!("{prefix}{}{suffix}", rand::random::<u32>()));
        match private_options().write(true).create_new(true).open(&temp) {
            Ok(f) => break (temp, f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let r = f.write_all(data).and_then(|()| f.sync_all());
    drop(f);
    let r = r.and_then(|()| fs::rename(&temp, target));
    if r.is_err() {
        let _ = fs::remove_file(&temp);
    }
    r
}

/// Returns a file's contents and metadata, both from the same handle.
pub(crate) fn read_with_metadata(mut f: File) -> io::Result<(Vec<u8>, Metadata)> {
    use std::io::Read;

    let meta = f.metadata()?;
    let mut data = Vec::with_capacity(meta.len() as usize);
    f.read_to_end(&mut data)?;
    Ok((data, meta))
}
