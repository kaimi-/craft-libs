use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

use crate::files::{self, FileError};
use crate::lines::{self, FirstLine};
use crate::{KEY_FILE_MAX_BYTES, LineProblem, Message, PublicKey, Record, b64};

const MAGIC: &[u8] = b"craft-signing-key v";

/// Why a key could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// The system's random source failed.
    Random,
    /// `ring` refused the key it made.
    Rejected,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Random => "the system's random source failed",
            Self::Rejected => "the key was refused",
        })
    }
}

impl std::error::Error for KeyError {}

/// Why key file bytes were refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyFileError {
    /// More than [`KEY_FILE_MAX_BYTES`] bytes.
    TooLong { bytes: usize },
    /// Not UTF-8.
    NotText,
    /// `craft-signing-key v<N>` with N not 1.
    UnknownVersion { found: String },
    /// An algorithm other than `ed25519`.
    UnknownAlgorithm { found: String },
    /// A line is wrong; the line is 1-based.
    Line { line: usize, problem: LineProblem },
    /// The `pkcs8` value is not canonical padded base64.
    BadBase64,
    /// `ring` refuses the key (not an Ed25519 PKCS#8 v2 document).
    Rejected,
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { bytes } => {
                write!(f, "the key file is {bytes} bytes, more than {KEY_FILE_MAX_BYTES}")
            }
            Self::NotText => f.write_str("the key file is not text"),
            Self::UnknownVersion { found } => write!(f, "unknown key file version {found}"),
            Self::UnknownAlgorithm { found } => write!(f, "unknown algorithm {found:?}"),
            Self::Line { line, problem } => write!(f, "line {line}: {problem}"),
            Self::BadBase64 => f.write_str("the key is not canonical padded base64"),
            Self::Rejected => f.write_str("the key was refused"),
        }
    }
}

impl std::error::Error for KeyFileError {}

/// A private key. `Debug` shows the public key only.
pub struct SigningKey {
    pair: Ed25519KeyPair,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey").field("public", &self.public_key()).finish_non_exhaustive()
    }
}

/// The text of a key file. `Debug` and `Display` never show the private key.
pub struct KeyFile {
    text: String,
}

impl fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyFile(<redacted>)")
    }
}

impl fmt::Display for KeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<private key redacted>")
    }
}

impl KeyFile {
    /// Writes the file as a new file, never over an existing one; readable only by its owner
    /// on Unix. A file that was created and could not be written is removed again.
    pub fn write_new(&self, path: &Path) -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        let written = file.write_all(self.text.as_bytes()).and_then(|()| file.sync_all());
        if written.is_err() {
            drop(file);
            let _ = fs::remove_file(path);
        }
        written
    }
}

impl SigningKey {
    /// A new random key and the file that holds it.
    pub fn generate() -> Result<(Self, KeyFile), KeyError> {
        let rng = SystemRandom::new();
        let document = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| KeyError::Random)?;
        let pair = Ed25519KeyPair::from_pkcs8(document.as_ref()).map_err(|_| KeyError::Rejected)?;
        let text = format!("craft-signing-key v1\nalgorithm ed25519\npkcs8 {}\n", b64::encode(document.as_ref()));
        Ok((Self { pair }, KeyFile { text }))
    }

    /// Reads a key file's bytes strictly; the version first, then the size.
    pub fn from_key_file(bytes: &[u8]) -> Result<Self, KeyFileError> {
        match lines::check_version(bytes, MAGIC) {
            Ok(()) => {}
            Err(FirstLine::Unknown(found)) => return Err(KeyFileError::UnknownVersion { found }),
            Err(FirstLine::Malformed(problem)) => return Err(KeyFileError::Line { line: 1, problem }),
        }
        if bytes.len() > KEY_FILE_MAX_BYTES {
            return Err(KeyFileError::TooLong { bytes: bytes.len() });
        }
        let text = std::str::from_utf8(bytes).map_err(|_| KeyFileError::NotText)?;
        if text.contains('\r') {
            return Err(KeyFileError::Line { line: 1, problem: LineProblem::BadSeparator });
        }
        let [_version, algorithm, pkcs8] = lines::split_lines::<3>(text).map_err(|(line, problem)| KeyFileError::Line { line, problem })?;
        let found = lines::value_of(algorithm, "algorithm").and_then(lines::no_space).map_err(|problem| KeyFileError::Line { line: 2, problem })?;
        if found != "ed25519" {
            return Err(KeyFileError::UnknownAlgorithm { found: found.to_owned() });
        }
        let value = lines::value_of(pkcs8, "pkcs8").and_then(lines::no_space).map_err(|problem| KeyFileError::Line { line: 3, problem })?;
        let document = b64::decode(value).ok_or(KeyFileError::BadBase64)?;
        let pair = Ed25519KeyPair::from_pkcs8(&document).map_err(|_| KeyFileError::Rejected)?;
        Ok(Self { pair })
    }

    pub fn public_key(&self) -> PublicKey {
        // Always 32 bytes; the zero key is unreachable and would verify nothing.
        PublicKey::from_bytes(<[u8; 32]>::try_from(self.pair.public_key().as_ref()).unwrap_or([0; 32]))
    }

    /// Signs the domain, a zero byte and the payload.
    pub fn sign(&self, message: &Message) -> Record {
        let signature = self.pair.sign(message.signed_bytes());
        // Always 64 bytes; the zero signature is unreachable and would not verify.
        let signature = <[u8; 64]>::try_from(signature.as_ref()).unwrap_or([0; 64]);
        Record::new(self.public_key(), signature, message.domain().to_owned())
    }
}

/// Reads a key file from `path`: a regular file of at most [`KEY_FILE_MAX_BYTES`] bytes,
/// opened without blocking. Returns its bytes for [`SigningKey::from_key_file`].
pub fn read_key_file(path: &Path) -> Result<Vec<u8>, FileError> {
    let opened = files::open_regular(path)?;
    let limit = KEY_FILE_MAX_BYTES as u64;
    if opened.len > limit {
        return Err(FileError::TooLarge { limit });
    }
    let mut buf = Vec::new();
    (&opened.file).take(limit + 1).read_to_end(&mut buf).map_err(files::unreadable)?;
    if buf.len() as u64 > limit {
        return Err(FileError::TooLarge { limit });
    }
    Ok(buf)
}
