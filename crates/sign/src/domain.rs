use std::fmt;

/// The longest domain, in bytes.
pub const DOMAIN_MAX_BYTES: usize = 128;

/// Why a string is not a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DomainError {
    /// No bytes.
    Empty,
    /// More than [`DOMAIN_MAX_BYTES`].
    TooLong { bytes: usize },
    /// A byte outside 0x20 to 0x7E, at this offset.
    BadByte { offset: usize },
    /// A space first or last.
    EdgeSpace,
    /// Two spaces in a row.
    DoubledSpace,
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the domain is empty"),
            Self::TooLong { bytes } => {
                write!(f, "the domain is {bytes} bytes, more than {DOMAIN_MAX_BYTES}")
            }
            Self::BadByte { offset } => {
                write!(f, "the domain has a byte that is not printable ASCII at offset {offset}")
            }
            Self::EdgeSpace => f.write_str("the domain starts or ends with a space"),
            Self::DoubledSpace => f.write_str("the domain has two spaces in a row"),
        }
    }
}

impl std::error::Error for DomainError {}

/// 1 to 128 bytes of 0x20 to 0x7E, no leading, trailing or doubled space.
pub(crate) fn check(domain: &str) -> Result<(), DomainError> {
    let bytes = domain.as_bytes();
    if bytes.is_empty() {
        return Err(DomainError::Empty);
    }
    if bytes.len() > DOMAIN_MAX_BYTES {
        return Err(DomainError::TooLong { bytes: bytes.len() });
    }
    if let Some(offset) = bytes.iter().position(|b| !(0x20..=0x7e).contains(b)) {
        return Err(DomainError::BadByte { offset });
    }
    if bytes.first() == Some(&b' ') || bytes.last() == Some(&b' ') {
        return Err(DomainError::EdgeSpace);
    }
    if bytes.windows(2).any(|w| w == b"  ") {
        return Err(DomainError::DoubledSpace);
    }
    Ok(())
}
