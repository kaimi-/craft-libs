use std::fmt;

use ring::signature::{ED25519, UnparsedPublicKey};

use crate::lines::{self, FirstLine};
use crate::{DomainError, Message, PublicKey, RECORD_MAX_BYTES, b64, domain};

const MAGIC: &[u8] = b"craft-signature v";
const ALGORITHM: &str = "ed25519";

/// What is wrong with a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LineProblem {
    /// The record ends before this line.
    Missing,
    /// More text follows the last line.
    Extra,
    /// The line does not start with the name that belongs here.
    WrongName,
    /// No space between name and value, a doubled space, or a space in a value that has none.
    BadSeparator,
    /// The domain is not a domain.
    BadDomain,
}

impl fmt::Display for LineProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "the line is missing",
            Self::Extra => "there is text after the last line",
            Self::WrongName => "the line has the wrong name",
            Self::BadSeparator => "the name and value are not separated by one space",
            Self::BadDomain => "the domain is not valid",
        })
    }
}

/// Why a record was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordError {
    /// `craft-signature v<N>` with N not 1; read before the size, so a later, larger record
    /// reads as "needs a newer version".
    UnknownVersion { found: String },
    /// More than [`RECORD_MAX_BYTES`] bytes.
    TooLong { bytes: usize },
    /// Not UTF-8.
    NotText,
    /// A carriage return.
    CarriageReturn,
    /// A line is wrong; the line is 1-based.
    Line { line: usize, problem: LineProblem },
    /// An algorithm other than `ed25519`.
    UnknownAlgorithm { found: String },
    /// The value of this field is not canonical padded base64.
    BadBase64 { field: &'static str },
    /// The field decodes to the wrong number of bytes.
    BadLength { field: &'static str, found: usize, expected: usize },
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownVersion { found } => write!(f, "unknown record version {found}"),
            Self::TooLong { bytes } => {
                write!(f, "the record is {bytes} bytes, more than {RECORD_MAX_BYTES}")
            }
            Self::NotText => f.write_str("the record is not text"),
            Self::CarriageReturn => f.write_str("the record has a carriage return"),
            Self::Line { line, problem } => write!(f, "line {line}: {problem}"),
            Self::UnknownAlgorithm { found } => write!(f, "unknown algorithm {found:?}"),
            Self::BadBase64 { field } => write!(f, "the {field} is not canonical padded base64"),
            Self::BadLength { field, found, expected } => {
                write!(f, "the {field} is {found} bytes, not {expected}")
            }
        }
    }
}

impl std::error::Error for RecordError {}

/// Why a record did not verify.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyError {
    /// The record is refused.
    Record(RecordError),
    /// The record is for another domain.
    WrongDomain { found: String },
    /// The signature is not valid for this key and message.
    Mismatch,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Record(e) => e.fmt(f),
            Self::WrongDomain { found } => write!(f, "the signature is for the domain {found:?}"),
            Self::Mismatch => f.write_str("the signature does not verify"),
        }
    }
}

impl std::error::Error for VerifyError {}

impl From<RecordError> for VerifyError {
    fn from(e: RecordError) -> Self {
        Self::Record(e)
    }
}

/// A parsed detached record (format v1): a key, a signature and the domain it names.
#[derive(Clone, PartialEq, Eq)]
pub struct Record {
    key: PublicKey,
    signature: [u8; 64],
    domain: String,
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record").field("key", &self.key).field("domain", &self.domain).finish_non_exhaustive()
    }
}

fn line_error(line: usize, problem: LineProblem) -> RecordError {
    RecordError::Line { line, problem }
}

fn decode_field<const N: usize>(field: &'static str, value: &str) -> Result<[u8; N], RecordError> {
    let bytes = b64::decode(value).ok_or(RecordError::BadBase64 { field })?;
    let found = bytes.len();
    <[u8; N]>::try_from(bytes).map_err(|_| RecordError::BadLength { field, found, expected: N })
}

impl Record {
    #[cfg(feature = "sign")]
    pub(crate) fn new(key: PublicKey, signature: [u8; 64], domain: String) -> Self {
        Self { key, signature, domain }
    }

    /// Reads a record strictly. The first line's version is checked before the size.
    pub fn parse(bytes: &[u8]) -> Result<Self, RecordError> {
        match lines::check_version(bytes, MAGIC) {
            Ok(()) => {}
            Err(FirstLine::Unknown(found)) => return Err(RecordError::UnknownVersion { found }),
            Err(FirstLine::Malformed(problem)) => return Err(line_error(1, problem)),
        }
        if bytes.len() > RECORD_MAX_BYTES {
            return Err(RecordError::TooLong { bytes: bytes.len() });
        }
        let text = std::str::from_utf8(bytes).map_err(|_| RecordError::NotText)?;
        if text.contains('\r') {
            return Err(RecordError::CarriageReturn);
        }
        let [_version, algorithm, domain_line, key_line, signature_line] =
            lines::split_lines::<5>(text).map_err(|(line, problem)| line_error(line, problem))?;

        let found = lines::value_of(algorithm, "algorithm").and_then(lines::no_space).map_err(|p| line_error(2, p))?;
        if found != ALGORITHM {
            return Err(RecordError::UnknownAlgorithm { found: found.to_owned() });
        }
        let domain = lines::value_of(domain_line, "domain").map_err(|p| line_error(3, p))?;
        domain::check(domain).map_err(|_: DomainError| line_error(3, LineProblem::BadDomain))?;
        let key = lines::value_of(key_line, "key").and_then(lines::no_space).map_err(|p| line_error(4, p))?;
        let signature = lines::value_of(signature_line, "signature").and_then(lines::no_space).map_err(|p| line_error(5, p))?;
        Ok(Self {
            key: PublicKey::from_bytes(decode_field("key", key)?),
            signature: decode_field("signature", signature)?,
            domain: domain.to_owned(),
        })
    }

    /// The record's text, ready to be written to a file.
    pub fn to_text(&self) -> String {
        format!(
            "craft-signature v1\nalgorithm {ALGORITHM}\ndomain {}\nkey {}\nsignature {}\n",
            self.domain,
            b64::encode(self.key.as_bytes()),
            b64::encode(&self.signature),
        )
    }

    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    pub fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }
}

/// Parses `record`, checks that it names the message's domain, then verifies Ed25519 over
/// the domain, a zero byte and the payload. Returns the key that signed.
pub fn verify(record: &[u8], message: &Message) -> Result<PublicKey, VerifyError> {
    let record = Record::parse(record)?;
    if record.domain != message.domain() {
        return Err(VerifyError::WrongDomain { found: record.domain });
    }
    UnparsedPublicKey::new(&ED25519, record.key.as_bytes()).verify(message.signed_bytes(), &record.signature).map_err(|_| VerifyError::Mismatch)?;
    Ok(record.key)
}
