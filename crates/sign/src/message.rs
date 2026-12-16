use std::io::{self, Read};
use std::path::Path;

use crate::domain::{self, DomainError};
use crate::files::{self, FileError};

/// The signed bytes: the domain, a zero byte, then the payload, in one buffer, so the payload
/// is read into place and never copied to be signed or verified.
#[derive(Clone)]
pub struct Message {
    buf: Vec<u8>,
    prefix: usize,
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Message").field("domain", &self.domain()).field("payload_len", &self.payload().len()).finish()
    }
}

impl Message {
    pub fn new(domain: &str) -> Result<Self, DomainError> {
        Self::with_capacity(domain, 0)
    }

    /// Reserves room for `payload` bytes, so reading them does not grow the buffer.
    pub fn with_capacity(domain: &str, payload: usize) -> Result<Self, DomainError> {
        domain::check(domain)?;
        let prefix = domain.len() + 1;
        let mut buf = Vec::with_capacity(prefix.saturating_add(payload));
        buf.extend_from_slice(domain.as_bytes());
        buf.push(0);
        Ok(Self { buf, prefix })
    }

    /// Like `with_capacity`, but an allocation that fails is an error and not an abort.
    pub(crate) fn try_with_capacity(domain: &str, payload: usize) -> Result<Self, FileError> {
        domain::check(domain).map_err(FileError::BadDomain)?;
        let prefix = domain.len() + 1;
        let mut buf = Vec::new();
        buf.try_reserve_exact(prefix.saturating_add(payload))
            .map_err(|_| FileError::Unreadable(io::ErrorKind::OutOfMemory, "out of memory".into()))?;
        buf.extend_from_slice(domain.as_bytes());
        buf.push(0);
        Ok(Self { buf, prefix })
    }

    pub fn domain(&self) -> &str {
        // The prefix was checked as printable ASCII; the fallback cannot be reached.
        std::str::from_utf8(self.buf.get(..self.prefix - 1).unwrap_or_default()).unwrap_or_default()
    }

    pub fn payload(&self) -> &[u8] {
        self.buf.get(self.prefix..).unwrap_or_default()
    }

    /// The bytes that are signed: domain, zero byte, payload.
    pub(crate) fn signed_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn push_payload(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Appends at most `max + 1` bytes from `reader` and returns how many it appended, so a
    /// caller sees "over the limit" as a count above `max`.
    pub fn read_payload<R: Read>(&mut self, reader: R, max: u64) -> io::Result<u64> {
        let appended = reader.take(max.saturating_add(1)).read_to_end(&mut self.buf)?;
        Ok(appended as u64)
    }

    /// Reads the file at `path` as the payload: a regular file of at most `max` bytes. The
    /// metadata is checked before the open, the handle after it, and on Unix the open is
    /// non-blocking, so a FIFO or a device swapped in cannot hang the read. The capacity is
    /// reserved once from the length, and at most `max + 1` bytes are read.
    pub fn read_file(domain: &str, path: &Path, max: u64) -> Result<Self, FileError> {
        domain::check(domain).map_err(FileError::BadDomain)?;
        let opened = files::open_regular(path)?;
        if opened.len > max {
            return Err(FileError::TooLarge { limit: max });
        }
        let room = usize::try_from(opened.len.saturating_add(1)).map_err(|_| FileError::TooLarge { limit: max })?;
        let mut message = Self::try_with_capacity(domain, room)?;
        let got = message.read_payload(&opened.file, max).map_err(files::unreadable)?;
        if got > max {
            return Err(FileError::TooLarge { limit: max });
        }
        Ok(message)
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.buf.capacity()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn the_capacity_is_reserved_once_from_the_length() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("craft-sign-cap-{}", std::process::id()));
        std::fs::write(&path, vec![1u8; 70_000]).unwrap();
        let opened = files::open_regular(&path).unwrap();
        let mut m = Message::try_with_capacity("dom", 70_001).unwrap();
        let reserved = m.capacity();
        assert!(reserved >= 4 + 70_001);
        let got = m.read_payload(&opened.file, 70_000).unwrap();
        assert_eq!(got, 70_000);
        assert_eq!(m.capacity(), reserved, "reading did not grow the buffer");
        // And read_file builds exactly that.
        let whole = Message::read_file("dom", &path, 70_000).unwrap();
        assert_eq!(whole.capacity(), reserved);
        std::fs::remove_file(&path).unwrap();
    }
}
