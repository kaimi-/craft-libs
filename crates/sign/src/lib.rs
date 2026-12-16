//! Detached Ed25519 signatures, framed over `ring`.
//!
//! This crate frames bytes and holds no cryptography of its own: Ed25519, SHA-256 and random
//! numbers come from `ring`, base64 from the `base64` crate. It holds no application policy.
//!
//! - [`Message`]: the signed bytes, a domain, a zero byte, then the payload, in one buffer.
//! - [`Record`] and [`verify`]: a strict five-line text record and its check.
//! - [`PublicKey`] and [`Fingerprint`]: the key's text form and the fingerprint people compare.
//! - [`read_detached`] and [`Message::read_file`]: bounded reads that cannot block on a FIFO.
//! - With the `sign` feature: `SigningKey`, `KeyFile` and signing.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]
#![forbid(unsafe_code)]

mod b64;
mod domain;
mod files;
mod key;
mod lines;
mod message;
mod record;
#[cfg(feature = "sign")]
mod signing;

pub use domain::{DOMAIN_MAX_BYTES, DomainError};
pub use files::{FileError, read_detached};
pub use key::{Fingerprint, KeyTextError, PublicKey};
pub use message::Message;
pub use record::{LineProblem, Record, RecordError, VerifyError, verify};
#[cfg(feature = "sign")]
pub use signing::{KeyError, KeyFile, KeyFileError, SigningKey, read_key_file};

/// The largest record, in bytes.
pub const RECORD_MAX_BYTES: usize = 512;
/// The largest key file, in bytes.
pub const KEY_FILE_MAX_BYTES: usize = 1024;
