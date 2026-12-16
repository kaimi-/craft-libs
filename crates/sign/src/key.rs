use std::fmt;

use ring::digest;

use crate::b64;

const ALGORITHM: &[u8] = b"ed25519";
const TEXT_PREFIX: &str = "ed25519:";

/// An Ed25519 public key. Any 32 bytes are accepted here; `ring` decides at verification.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `ed25519:` and the key's padded standard base64.
    pub fn to_text(&self) -> String {
        format!("{TEXT_PREFIX}{}", b64::encode(&self.0))
    }

    pub fn from_text(text: &str) -> Result<Self, KeyTextError> {
        let rest = text.strip_prefix(TEXT_PREFIX).ok_or(KeyTextError::Prefix)?;
        let bytes = b64::decode(rest).ok_or(KeyTextError::Base64)?;
        let found = bytes.len();
        <[u8; 32]>::try_from(bytes).map(Self).map_err(|_| KeyTextError::Length { found })
    }

    /// SHA-256 of `ed25519`, a zero byte and the key.
    pub fn fingerprint(&self) -> Fingerprint {
        let mut context = digest::Context::new(&digest::SHA256);
        context.update(ALGORITHM);
        context.update(&[0]);
        context.update(&self.0);
        let mut out = [0u8; 32];
        out.copy_from_slice(context.finish().as_ref());
        Fingerprint(out)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_text())
    }
}

/// The fingerprint of a key. `Display` is the first 16 bytes as eight groups of four lower-case
/// hex digits, for people to compare; programs compare whole keys.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, pair) in self.0[..16].chunks(2).enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            for byte in pair {
                write!(f, "{byte:02x}")?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

/// Why a text is not a key's text form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyTextError {
    /// It does not start with `ed25519:`.
    Prefix,
    /// The rest is not canonical padded standard base64.
    Base64,
    /// The key is not 32 bytes.
    Length { found: usize },
}

impl fmt::Display for KeyTextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prefix => f.write_str("a key starts with \"ed25519:\""),
            Self::Base64 => f.write_str("the key is not canonical padded base64"),
            Self::Length { found } => write!(f, "the key is {found} bytes, not 32"),
        }
    }
}

impl std::error::Error for KeyTextError {}
