use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

use crate::RECORD_MAX_BYTES;
use crate::domain::DomainError;

/// Why a file was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileError {
    /// Not a regular file (a directory, a FIFO, a device).
    NotRegular,
    /// Longer than the limit the caller gave.
    TooLarge { limit: u64 },
    /// The domain the caller gave is not a domain.
    BadDomain(DomainError),
    /// The system refused: the kind and its text.
    Unreadable(io::ErrorKind, String),
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRegular => f.write_str("not a regular file"),
            Self::TooLarge { limit } => write!(f, "larger than {limit} bytes"),
            Self::BadDomain(e) => e.fmt(f),
            Self::Unreadable(_, text) => write!(f, "could not be read: {text}"),
        }
    }
}

impl std::error::Error for FileError {}

pub(crate) fn unreadable(error: io::Error) -> FileError {
    FileError::Unreadable(error.kind(), error.to_string())
}

pub(crate) struct Opened {
    pub(crate) file: File,
    pub(crate) len: u64,
}

fn open_for_read(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    options.open(path)
}

/// The handle must be a regular file, whatever the path said before the open.
pub(crate) fn check_handle(file: File) -> Result<Opened, FileError> {
    let meta = file.metadata().map_err(unreadable)?;
    if !meta.is_file() {
        return Err(FileError::NotRegular);
    }
    Ok(Opened { len: meta.len(), file })
}

/// Metadata first (links followed), then a non-blocking open, then the handle again.
pub(crate) fn open_regular(path: &Path) -> Result<Opened, FileError> {
    let meta = fs::metadata(path).map_err(unreadable)?;
    if !meta.is_file() {
        return Err(FileError::NotRegular);
    }
    check_handle(open_for_read(path).map_err(unreadable)?)
}

/// The detached record's bytes: at most `RECORD_MAX_BYTES + 1` of them, so a caller can tell
/// "too long" without the file being read whole. `Ok(None)` only when `symlink_metadata` says
/// the path is not found; a link that leads nowhere is a refusal.
pub fn read_detached(path: &Path) -> Result<Option<Vec<u8>>, FileError> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(unreadable(e)),
    }
    let opened = open_regular(path)?;
    let limit = RECORD_MAX_BYTES as u64 + 1;
    let want = usize::try_from(opened.len.min(limit)).unwrap_or(RECORD_MAX_BYTES + 1);
    let mut buf = Vec::new();
    buf.try_reserve_exact(want).map_err(|_| FileError::Unreadable(io::ErrorKind::OutOfMemory, "out of memory".into()))?;
    (&opened.file).take(limit).read_to_end(&mut buf).map_err(unreadable)?;
    Ok(Some(buf))
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn a_fifo_swapped_in_after_the_path_check_is_refused_at_once() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("unit-fifo-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let made = std::process::Command::new("mkfifo").arg(&path).status().unwrap();
        assert!(made.success());
        // The open stage alone, as if the path had passed the metadata check a moment before.
        let file = open_for_read(&path).unwrap();
        assert_eq!(check_handle(file).err(), Some(FileError::NotRegular));
        fs::remove_file(&path).unwrap();
    }
}
