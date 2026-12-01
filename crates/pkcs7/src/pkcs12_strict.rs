//! A strict PKCS #12 reader (RFC 7292, RFC 9879): the same files as [`crate::pkcs12::open`],
//! read the way a caller that treats the file as hostile needs them read.
//!
//! [`open_strict`] refuses what it cannot check completely, charges every limit before the work
//! it limits, and reports *facts* (the key as PKCS #8 bytes with its algorithm, the certificates
//! in file order, what protected the file and what that cost). It makes no policy: which key
//! types are acceptable, whether a legacy scheme is a warning, which certificate belongs to the
//! key and what chain to present are the caller's.
//!
//! What it requires:
//!
//! - A password-integrity MAC, verified before anything is decrypted: HMAC with SHA-1/-256/-384/
//!   -512 over the PKCS #12 key derivation, or PBMAC1 (RFC 9879) with PBKDF2 and an explicit
//!   `keyLength` inside [`StrictLimits::pbmac1_key_len`], whose PRF and MAC are each HMAC with
//!   SHA-1/-256/-384/-512. MACs are compared in constant time (`hmac`'s `verify_slice`).
//! - Every safe and every bag accounted for. Safes are plain data or password-encrypted data;
//!   bags are key, shrouded key, certificate (X.509) or CRL (counted, ignored). Anything else
//!   (enveloped safes, secret bags, nested safe-contents bags, unknown bags) is refused, since
//!   it could hold a key this reader would not see.
//! - Exactly one private key, stored encrypted: a shrouded key bag, or a key bag inside an
//!   encrypted safe.
//! - PBES2 with PBKDF2 or scrypt and AES-CBC or 3DES-CBC, or the legacy
//!   `pbeWithSHAAnd3-KeyTripleDES-CBC` and `pbeWithSHAAnd40BitRC2-CBC`.
//!
//! What it limits ([`StrictLimits`]): the file's size, the nesting of its ASN.1 (checked by a
//! pass that allocates nothing, before any level is parsed), the number of safes and bags, the
//! password's length, the number of key derivations, each derivation's iterations (or scrypt
//! memory and parallelism), the file's total derivation cost, and the bytes of every buffer the
//! decode makes. A derivation's cost is its iterations times its output blocks. The limits are
//! checked, and `cancel` consulted, before each derivation.
//!
//! Nesting counts active constructed elements, the file's outer SEQUENCE being level 1. A BER
//! constructed string is a level while its segments are read; a primitive element is none.
//! A document read out of an element (an OCTET STRING's contents, a decrypted safe or key)
//! continues at the depth of the element that holds it, whether that string was written
//! primitive (DER) or in segments (BER).
//!
//! The password is used as typed: never normalised or trimmed. The PKCS #12 key derivation (the
//! HMAC MAC and the legacy schemes) takes it as a BMPString, UTF-16BE with surrogate pairs for
//! characters outside the BMP and a NUL terminator (RFC 7292 B.1); PBES2 and PBMAC1 take its
//! UTF-8 bytes. When an HMAC MAC fails for a non-ASCII password, the conversion older OpenSSL
//! versions used (each UTF-8 byte as one character) is tried once, charged like any derivation.
//!
//! Secrets are held in [`Zeroizing`] buffers: the password's encodings, derived keys with their
//! intermediate blocks, decrypted safes and the key. What no wiping reaches: the `scrypt`
//! crate's working memory, and the state and stack temporaries inside the hash, MAC and cipher
//! crates beyond what their `zeroize` features cover.
//!
//! The envelope is read as BER, as [`crate::pkcs12::open`] does, so files from exporters that
//! write indefinite lengths or split strings into segments open; [`Protection::ber_used`] says
//! whether this one did.

use std::borrow::Cow;
use std::ops::RangeInclusive;

use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, InnerIvInit, KeyIvInit};
use hmac::Mac;
use sha2::digest::{Digest, DynDigest};
use zeroize::Zeroizing;

use craft_ber as ber;

use crate::der::{Tlv, tag};

/// Limits on one [`open_strict`] call. [`Default`] is the strictest numbers a typical desktop
/// importer needs; a caller may only lower them in practice.
#[derive(Clone, Debug)]
pub struct StrictLimits {
    /// The most bytes of file read.
    pub max_file_bytes: usize,
    /// The most constructed levels of ASN.1 nesting, counted from the file's outer SEQUENCE.
    pub max_nesting: usize,
    /// The most bytes of password (UTF-8).
    pub max_password_bytes: usize,
    /// The most safes (ContentInfo entries of the AuthenticatedSafe).
    pub max_safes: usize,
    /// The most bags, over all safes together, of any type.
    pub max_bags: usize,
    /// The most key derivations: each PKCS #12 or PBKDF2 or scrypt run for one output, so a
    /// legacy scheme's key and IV take two, and a retried password conversion counts again.
    /// A file that would need one more is refused before it runs.
    pub max_derivations: usize,
    /// The most iterations one PBKDF2 or PKCS #12 derivation may ask for.
    pub max_iterations: u64,
    /// The most total cost over the file: iterations times output blocks, and N*r*p for scrypt.
    pub max_total_cost: u64,
    /// The most memory (128*N*r bytes) one scrypt derivation may ask for.
    pub max_scrypt_memory: u64,
    /// The most scrypt parallelism `p`.
    pub max_scrypt_p: u32,
    /// The most bytes of buffers made while decoding (decrypted safes, keys, certificate copies,
    /// password encodings, derived keys with their working blocks, parsed-structure estimates),
    /// charged before each is made. scrypt's working memory is separate.
    pub max_decoded_bytes: usize,
    /// The PBMAC1 `keyLength`s accepted, in bytes. RFC 9879 requires the field; outside this
    /// range, or absent, the MAC is [`StrictError::Pbmac1Malformed`]. The default runs from 20
    /// (SHA-1's output, the shortest MAC key worth having) to 64 (the longest hash output read).
    pub pbmac1_key_len: RangeInclusive<usize>,
}

impl Default for StrictLimits {
    fn default() -> Self {
        StrictLimits {
            max_file_bytes: 256 * 1024,
            max_nesting: 32,
            max_password_bytes: 4096,
            max_safes: 16,
            max_bags: 64,
            max_derivations: 10,
            max_iterations: 1_000_000,
            max_total_cost: 4_000_000,
            max_scrypt_memory: 32 * 1024 * 1024,
            max_scrypt_p: 4,
            max_decoded_bytes: 4 * 1024 * 1024,
            pbmac1_key_len: 20..=64,
        }
    }
}

/// Why [`open_strict`] refused a file. One variant per reason a caller words differently.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StrictError {
    #[error("the file is larger than the limit")]
    FileTooLarge,
    #[error("the password is longer than the limit")]
    PasswordTooLong,
    #[error("not a PKCS #12 file")]
    NotPkcs12,
    #[error("public-key integrity mode is not supported")]
    PublicKeyIntegrity,
    #[error("the file is nested too deeply to be read safely")]
    TooDeep,
    #[error("too many safes")]
    TooManySafes,
    #[error("too many bags")]
    TooManyBags,
    #[error("an enveloped safe (encrypted for a recipient key) is not supported")]
    EnvelopedSafe,
    /// A bag type that cannot be checked: `kind` is "secret", "safe contents", "certificate
    /// (not X.509)" or "unknown ({oid})".
    #[error("a {kind} entry that cannot be checked")]
    UnsupportedBag { kind: String },
    #[error("the file has no integrity check (MAC)")]
    NoMac,
    #[error("the PBMAC1 integrity check is malformed")]
    Pbmac1Malformed,
    #[error("the password is wrong, or the file is damaged")]
    WrongPasswordOrDamaged,
    /// A scheme this reader does not read: its OID, dotted.
    #[error("unsupported scheme {oid}")]
    UnsupportedScheme { oid: String },
    /// A MAC digest, PBMAC1 key derivation, PBMAC1 PRF or PBMAC1 MAC scheme the reader does not
    /// accept (SHA-224, ...): its OID, dotted.
    #[error("unsupported MAC {oid}")]
    UnsupportedMac { oid: String },
    /// A GOST scheme (OID under 1.2.643), named apart because callers say so.
    #[error("GOST scheme {oid}")]
    GostScheme { oid: String },
    #[error("the key-derivation settings are too expensive to open safely")]
    TooExpensive,
    #[error("the file decodes to more data than allowed")]
    DecodedDataBudget,
    #[error("no private key")]
    NoPrivateKey,
    #[error("{count} private keys")]
    TooManyKeys { count: usize },
    #[error("the private key is stored unencrypted")]
    UnencryptedKey,
    #[error("cancelled")]
    Cancelled,
    #[error("malformed: {0}")]
    Malformed(String),
}

type R<T> = Result<T, StrictError>;

fn bad<T>(what: &str) -> R<T> {
    Err(StrictError::Malformed(what.to_string()))
}

fn mal(e: crate::Error) -> StrictError {
    StrictError::Malformed(e.to_string())
}

/// What a successful decode found.
#[derive(Debug)]
pub struct StrictContents {
    pub key: StrictKey,
    /// Every certificate, in file order (safes in order, bags in order).
    pub certificates: Vec<StrictCert>,
    pub protection: Protection,
    pub inventory: Inventory,
}

/// The one private key.
#[non_exhaustive]
pub struct StrictKey {
    /// The key as PKCS #8 `PrivateKeyInfo` DER. Wiped on drop.
    pub pkcs8: Zeroizing<Vec<u8>>,
    /// The algorithm OID, dotted (`1.2.840.113549.1.1.1` RSA, `1.2.840.10045.2.1` EC,
    /// `1.3.101.112` Ed25519, ...).
    pub algorithm: String,
    /// The named curve of an EC key, dotted.
    pub curve: Option<String>,
    /// The RSA modulus's length in bits.
    pub rsa_modulus_bits: Option<u32>,
    /// Whether the file stored the key encrypted under the password. Always true here.
    pub stored_encrypted: bool,
    pub friendly_name: Option<String>,
    pub local_key_id: Option<Vec<u8>>,
}

impl std::fmt::Debug for StrictKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StrictKey").field("algorithm", &self.algorithm).field("pkcs8", &"<redacted>").finish_non_exhaustive()
    }
}

/// One certificate bag's X.509 certificate.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct StrictCert {
    pub der: Vec<u8>,
    /// A label only. Never match a certificate to a key by it.
    pub friendly_name: Option<String>,
    /// A label only.
    pub local_key_id: Option<Vec<u8>>,
}

/// The hashes the file's protection uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn output_len(self) -> usize {
        match self {
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    fn block_len(self) -> usize {
        match self {
            Hash::Sha1 | Hash::Sha256 => 64,
            Hash::Sha384 | Hash::Sha512 => 128,
        }
    }
}

/// How the file's MAC is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacKind {
    /// HMAC keyed by the PKCS #12 key derivation with this hash (RFC 7292 section 4).
    Pkcs12Hmac(Hash),
    /// PBMAC1 (RFC 9879): PBKDF2 with `prf` for a key of `key_len` bytes, then HMAC with `mac`.
    Pbmac1 { prf: Hash, mac: Hash, key_len: usize },
}

/// The file's cipher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CipherKind {
    Aes128Cbc,
    Aes192Cbc,
    Aes256Cbc,
    DesEde3Cbc,
    /// The legacy PKCS #12 `pbeWithSHAAnd3-KeyTripleDES-CBC`.
    LegacyDesEde3,
    /// The legacy PKCS #12 `pbeWithSHAAnd40BitRC2-CBC`.
    LegacyRc2_40,
}

/// A key-derivation function and its settings, as the file asked for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KdfKind {
    /// RFC 7292 Appendix B.
    Pkcs12(Hash),
    Pbkdf2(Hash),
    Scrypt {
        n: u64,
        r: u32,
        p: u32,
    },
}

/// Where a scheme was used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Location {
    /// The safe of this index (0-based, in file order).
    Safe(usize),
    /// A shrouded key bag.
    KeyBag,
}

/// A scheme the file used to encrypt something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemeUse {
    pub location: Location,
    /// True for PBES2, false for the legacy PKCS #12 schemes.
    pub pbes2: bool,
    pub kdf: KdfKind,
    pub cipher: CipherKind,
}

/// What a derivation was for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Mac,
    /// The MAC again, with the legacy password conversion.
    MacRetry,
    Key,
    Iv,
}

/// One derivation, as it was charged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Derivation {
    pub purpose: Purpose,
    pub kdf: KdfKind,
    pub iterations: u64,
    pub output_len: usize,
    /// Output blocks: the output length over the hash's output length, rounded up (1 for scrypt).
    pub blocks: u64,
    /// Iterations times blocks; N*r*p for scrypt.
    pub cost: u64,
    /// scrypt's memory (128*N*r), else 0.
    pub memory: u64,
}

/// How the file was protected, as facts.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Protection {
    pub mac: MacKind,
    /// The MAC's own iterations (PBKDF2's for PBMAC1).
    pub mac_iterations: u64,
    pub schemes: Vec<SchemeUse>,
    /// Every derivation run, in order.
    pub derivations: Vec<Derivation>,
    pub total_cost: u64,
    /// Whether the file used BER (indefinite lengths or segmented strings).
    pub ber_used: bool,
    /// Whether the password verified only under the conversion older OpenSSL versions used
    /// (each UTF-8 byte as one character). The file's legacy schemes use that conversion too.
    pub legacy_password_conversion: bool,
}

/// What the file held.
#[derive(Clone, Debug, Default)]
pub struct Inventory {
    pub safes: Vec<SafeInfo>,
    pub key_bags: usize,
    pub shrouded_key_bags: usize,
    pub cert_bags: usize,
    /// CRL bags: counted and ignored.
    pub crl_bags: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct SafeInfo {
    pub encrypted: bool,
    pub bags: usize,
}

const DATA: &str = "1.2.840.113549.1.7.1";
const SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const ENVELOPED_DATA: &str = "1.2.840.113549.1.7.3";
const ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
const KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
const SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
const CRL_BAG: &str = "1.2.840.113549.1.12.10.1.4";
const SECRET_BAG: &str = "1.2.840.113549.1.12.10.1.5";
const SAFE_CONTENTS_BAG: &str = "1.2.840.113549.1.12.10.1.6";
const X509_CERT: &str = "1.2.840.113549.1.9.22.1";
const FRIENDLY_NAME: &str = "1.2.840.113549.1.9.20";
const LOCAL_KEY_ID: &str = "1.2.840.113549.1.9.21";
const PBES2: &str = "1.2.840.113549.1.5.13";
const PBKDF2: &str = "1.2.840.113549.1.5.12";
const PBMAC1: &str = "1.2.840.113549.1.5.14";
const SCRYPT: &str = "1.3.6.1.4.1.11591.4.11";
const HMAC_SHA1: &str = "1.2.840.113549.2.7";
const HMAC_SHA256: &str = "1.2.840.113549.2.9";
const HMAC_SHA384: &str = "1.2.840.113549.2.10";
const HMAC_SHA512: &str = "1.2.840.113549.2.11";
const AES128_CBC: &str = "2.16.840.1.101.3.4.1.2";
const AES192_CBC: &str = "2.16.840.1.101.3.4.1.22";
const AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";
const DES_EDE3_CBC: &str = "1.2.840.113549.3.7";
const PBE_SHA_3DES: &str = "1.2.840.113549.1.12.1.3";
const PBE_SHA_RC2_40: &str = "1.2.840.113549.1.12.1.6";
const SHA1: &str = "1.3.14.3.2.26";
const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const SHA384: &str = "2.16.840.1.101.3.4.2.2";
const SHA512: &str = "2.16.840.1.101.3.4.2.3";
const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";

/// What the parsed structure of one element costs, for the decoded-data budget: the size of a
/// [`Tlv`] and the `Vec` slot that holds it, rounded up.
const TLV_COST: usize = 64;

fn unsupported(oid: &str) -> StrictError {
    if oid.starts_with("1.2.643.") {
        StrictError::GostScheme { oid: oid.to_string() }
    } else {
        StrictError::UnsupportedScheme { oid: oid.to_string() }
    }
}

fn unsupported_mac(oid: &str) -> StrictError {
    if oid.starts_with("1.2.643.") { StrictError::GostScheme { oid: oid.to_string() } } else { StrictError::UnsupportedMac { oid: oid.to_string() } }
}

fn hash_of_hmac(oid: &str) -> Option<Hash> {
    match oid {
        HMAC_SHA1 => Some(Hash::Sha1),
        HMAC_SHA256 => Some(Hash::Sha256),
        HMAC_SHA384 => Some(Hash::Sha384),
        HMAC_SHA512 => Some(Hash::Sha512),
        _ => None,
    }
}

fn hash_of_digest(oid: &str) -> Option<Hash> {
    match oid {
        SHA1 => Some(Hash::Sha1),
        SHA256 => Some(Hash::Sha256),
        SHA384 => Some(Hash::Sha384),
        SHA512 => Some(Hash::Sha512),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// The nesting pass.

/// What [`scan`] learned about a document.
struct Scan {
    elements: usize,
    /// Indefinite lengths or segmented strings.
    ber: bool,
}

/// Walk the structure of `input` (BER) without allocating, checking every length against what is
/// there and the nesting against `max_depth` before a level is entered. `base` is how many
/// constructed levels already enclose this document. Cost: linear in the input, with a stack of
/// at most `max_depth` entries.
fn scan(input: &[u8], base: usize, max_depth: usize) -> R<Scan> {
    // One entry per open constructed element: where it ends, or None for an indefinite length.
    let mut stack: Vec<Option<usize>> = Vec::new();
    let (mut pos, mut elements, mut ber) = (0usize, 0usize, false);
    loop {
        while let Some(Some(end)) = stack.last().copied() {
            if pos == end {
                stack.pop();
            } else {
                break;
            }
        }
        if stack.is_empty() && pos == input.len() {
            return Ok(Scan { elements, ber });
        }
        // The nearest definite ancestor bounds everything inside it, indefinite children too.
        let limit = stack.iter().rev().find_map(|e| *e).unwrap_or(input.len());
        let Some(rest) = input.get(pos..limit) else { return bad("an element runs past its parent") };
        if matches!(stack.last(), Some(None)) && rest.starts_with(&[0, 0]) {
            stack.pop();
            let Some(next) = pos.checked_add(2) else { return bad("an element runs past the input") };
            pos = next;
            continue;
        }
        let (Some(&tag), Some(&first)) = (rest.first(), rest.get(1)) else { return bad("truncated element") };
        if tag & 0x1F == 0x1F {
            return bad("multi-byte tags are not supported");
        }
        elements = elements.saturating_add(1);
        let constructed = tag & 0x20 != 0;
        // The level this element would enter; refused before it is entered.
        if constructed && base.checked_add(stack.len()).and_then(|d| d.checked_add(1)).is_none_or(|d| d > max_depth) {
            return Err(StrictError::TooDeep);
        }
        if constructed && tag == tag::OCTET_STRING_SEGMENTS {
            ber = true;
        }
        if first == 0x80 {
            if !constructed {
                return bad("an indefinite length on a primitive element");
            }
            ber = true;
            stack.push(None);
            let Some(next) = pos.checked_add(2) else { return bad("an element runs past the input") };
            pos = next;
            continue;
        }
        let (len, header) = if first < 0x80 {
            (usize::from(first), 2usize)
        } else {
            let n = usize::from(first & 0x7F);
            if n > 4 {
                return bad("unsupported length");
            }
            let Some(bytes) = rest.get(2..2 + n) else { return bad("unsupported length") };
            (bytes.iter().fold(0usize, |a, b| (a << 8) | usize::from(*b)), 2 + n)
        };
        let Some(end) = header.checked_add(len).filter(|e| *e <= rest.len()) else { return bad("an element runs past its parent") };
        // `end` fits in `rest`, which starts at `pos`, so these stay inside the input.
        let (Some(whole), Some(inside)) = (pos.checked_add(end), pos.checked_add(header)) else { return bad("an element runs past its parent") };
        if constructed {
            stack.push(Some(whole));
            pos = inside;
        } else {
            pos = whole;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The work: budgets, derivations.

/// Which PKCS #12 derivation: the hash, the password conversion and the purpose byte (1 key,
/// 2 IV, 3 MAC).
#[derive(Clone, Copy)]
struct P12 {
    hash: Hash,
    legacy: bool,
    id: u8,
}

struct Ctx<'a> {
    limits: &'a StrictLimits,
    cancel: &'a dyn Fn() -> bool,
    password: &'a str,
    decoded: usize,
    derivations: Vec<Derivation>,
    total_cost: u64,
    bags: usize,
    ber: bool,
    legacy: bool,
    bmp_std: Option<Zeroizing<Vec<u8>>>,
    bmp_legacy: Option<Zeroizing<Vec<u8>>>,
    schemes: Vec<SchemeUse>,
}

impl Ctx<'_> {
    /// Charge `n` bytes against the decoded-data budget, before they are made.
    fn charge(&mut self, n: usize) -> R<()> {
        match self.decoded.checked_add(n) {
            Some(total) if total <= self.limits.max_decoded_bytes => {
                self.decoded = total;
                Ok(())
            }
            _ => Err(StrictError::DecodedDataBudget),
        }
    }

    /// Account for a document's parsed structures, after [`scan`] counted its elements.
    fn charge_parsed(&mut self, s: &Scan) -> R<()> {
        self.ber |= s.ber;
        self.charge(s.elements.saturating_mul(TLV_COST))
    }

    /// The password as a BMPString with a NUL terminator (RFC 7292 B.1): UTF-16BE, a character
    /// outside the BMP as its surrogate pair, as OpenSSL, GnuTLS and python-cryptography write it.
    /// Or, in the legacy conversion, each UTF-8 byte as one character. Made on first use and
    /// charged then; the buffer is allocated at its final size, so no growth leaves a copy.
    fn bmp(&mut self, legacy: bool) -> R<&[u8]> {
        let have = if legacy { self.bmp_legacy.is_some() } else { self.bmp_std.is_some() };
        if !have {
            let units = if legacy { self.password.len() } else { self.password.encode_utf16().count() };
            let len = units.checked_add(1).and_then(|u| u.checked_mul(2)).ok_or(StrictError::DecodedDataBudget)?;
            self.charge(len)?;
            let mut v = Zeroizing::new(Vec::with_capacity(len));
            if legacy {
                for b in self.password.bytes() {
                    v.extend([0, b]);
                }
            } else {
                for u in self.password.encode_utf16() {
                    v.extend(u.to_be_bytes());
                }
            }
            v.extend([0, 0]);
            if legacy {
                self.bmp_legacy = Some(v);
            } else {
                self.bmp_std = Some(v);
            }
        }
        let slot = if legacy { &self.bmp_legacy } else { &self.bmp_std };
        Ok(slot.as_deref().map_or(&[][..], Vec::as_slice))
    }

    /// Check a derivation against every limit, charge it, check for cancellation, record it.
    /// Nothing has run yet: refusing here costs nothing.
    fn begin(&mut self, purpose: Purpose, kdf: KdfKind, iterations: u64, output_len: usize, working: usize) -> R<()> {
        let l = self.limits;
        if self.derivations.len() >= l.max_derivations {
            return Err(StrictError::TooExpensive);
        }
        // Every product and sum is checked: an overflow refuses, it never wraps or saturates.
        let (blocks, cost, memory) = match kdf {
            KdfKind::Pkcs12(h) | KdfKind::Pbkdf2(h) => {
                if iterations == 0 || iterations > l.max_iterations {
                    return Err(StrictError::TooExpensive);
                }
                let blocks = u64::try_from(output_len.div_ceil(h.output_len()).max(1)).map_err(|_| StrictError::TooExpensive)?;
                (blocks, iterations.checked_mul(blocks).ok_or(StrictError::TooExpensive)?, 0)
            }
            KdfKind::Scrypt { n, r, p } => {
                let memory = 128u64.checked_mul(n).and_then(|m| m.checked_mul(u64::from(r))).ok_or(StrictError::TooExpensive)?;
                if p > l.max_scrypt_p || memory > l.max_scrypt_memory {
                    return Err(StrictError::TooExpensive);
                }
                let cost = n.checked_mul(u64::from(r)).and_then(|c| c.checked_mul(u64::from(p))).ok_or(StrictError::TooExpensive)?;
                (1, cost, memory)
            }
        };
        let total = self.total_cost.checked_add(cost).ok_or(StrictError::TooExpensive)?;
        if total > l.max_total_cost {
            return Err(StrictError::TooExpensive);
        }
        self.charge(output_len.checked_add(working).ok_or(StrictError::DecodedDataBudget)?)?;
        if (self.cancel)() {
            return Err(StrictError::Cancelled);
        }
        self.total_cost = total;
        self.derivations.push(Derivation { purpose, kdf, iterations, output_len, blocks, cost, memory });
        Ok(())
    }

    fn pbkdf2(&mut self, purpose: Purpose, prf: Hash, pw: &[u8], salt: &[u8], iterations: u64, len: usize) -> R<Zeroizing<Vec<u8>>> {
        self.begin(purpose, KdfKind::Pbkdf2(prf), iterations, len, prf.output_len())?;
        let rounds = u32::try_from(iterations).map_err(|_| StrictError::TooExpensive)?;
        let mut out = Zeroizing::new(vec![0u8; len]);
        match prf {
            Hash::Sha1 => pbkdf2::pbkdf2_hmac::<sha1::Sha1>(pw, salt, rounds, &mut out),
            Hash::Sha256 => pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pw, salt, rounds, &mut out),
            Hash::Sha384 => pbkdf2::pbkdf2_hmac::<sha2::Sha384>(pw, salt, rounds, &mut out),
            Hash::Sha512 => pbkdf2::pbkdf2_hmac::<sha2::Sha512>(pw, salt, rounds, &mut out),
        }
        Ok(out)
    }

    /// The PKCS #12 derivation (RFC 7292 Appendix B.2) with the password as BMPString.
    fn pkcs12(&mut self, purpose: Purpose, spec: P12, salt: &[u8], iterations: u64, len: usize) -> R<Zeroizing<Vec<u8>>> {
        let P12 { hash, legacy, id } = spec;
        let plen = self.bmp(legacy)?.len();
        let working = pkcs12_kdf_working(hash, salt.len(), plen).ok_or(StrictError::DecodedDataBudget)?;
        self.begin(purpose, KdfKind::Pkcs12(hash), iterations, len, working)?;
        let rounds = u32::try_from(iterations).map_err(|_| StrictError::TooExpensive)?;
        let pw = if legacy { self.bmp_legacy.as_deref() } else { self.bmp_std.as_deref() };
        pkcs12_kdf(hash, pw.map_or(&[][..], Vec::as_slice), salt, id, rounds, len)
    }

    fn scrypt(&mut self, purpose: Purpose, salt: &[u8], n: u64, r: u32, p: u32, len: usize) -> R<Zeroizing<Vec<u8>>> {
        if n < 2 || !n.is_power_of_two() || r == 0 || p == 0 {
            return bad("scrypt parameters");
        }
        self.begin(purpose, KdfKind::Scrypt { n, r, p }, 1, len, 0)?;
        let params = scrypt::Params::new(n.trailing_zeros() as u8, r, p).map_err(|_| StrictError::Malformed("scrypt parameters".into()))?;
        let mut out = Zeroizing::new(vec![0u8; len]);
        scrypt::scrypt(self.password.as_bytes(), salt, &params, &mut out).map_err(|_| StrictError::Malformed("scrypt output length".into()))?;
        Ok(out)
    }
}

/// The working buffers of [`pkcs12_kdf`] besides its output: I (the salt and the password, each
/// repeated to whole blocks), A (one hash output) and B (one block). None on overflow.
fn pkcs12_kdf_working(hash: Hash, salt_len: usize, password_len: usize) -> Option<usize> {
    let v = hash.block_len();
    let s = salt_len.div_ceil(v).checked_mul(v)?;
    let p = password_len.div_ceil(v).checked_mul(v)?;
    s.checked_add(p)?.checked_add(v)?.checked_add(hash.output_len())
}

/// RFC 7292 Appendix B.2: `n` bytes for purpose `id` (1 key, 2 IV, 3 MAC) from `password` (the
/// BMPString bytes with their terminator) and `salt`. The caller charges it first, with
/// [`pkcs12_kdf_working`] and `n`. Every buffer that holds the password, the salt mix, a hash
/// output or output bytes is a [`Zeroizing`] buffer made once at its final size, so nothing is
/// copied by growth; the rounds reuse one hash state and one output buffer.
fn pkcs12_kdf(hash: Hash, password: &[u8], salt: &[u8], id: u8, iterations: u32, n: usize) -> R<Zeroizing<Vec<u8>>> {
    match hash {
        Hash::Sha1 => kdf_with::<sha1::Sha1>(hash, password, salt, id, iterations, n),
        Hash::Sha256 => kdf_with::<sha2::Sha256>(hash, password, salt, id, iterations, n),
        Hash::Sha384 => kdf_with::<sha2::Sha384>(hash, password, salt, id, iterations, n),
        Hash::Sha512 => kdf_with::<sha2::Sha512>(hash, password, salt, id, iterations, n),
    }
}

fn kdf_with<D: Digest + DynDigest>(hash: Hash, password: &[u8], salt: &[u8], id: u8, iterations: u32, n: usize) -> R<Zeroizing<Vec<u8>>> {
    let (u, v) = (hash.output_len(), hash.block_len());
    let too_big = || StrictError::DecodedDataBudget;
    let s_len = salt.len().div_ceil(v).checked_mul(v).ok_or_else(too_big)?;
    let p_len = password.len().div_ceil(v).checked_mul(v).ok_or_else(too_big)?;
    // 1. D: v copies of the purpose byte.
    let diversifier = [id; 128];
    let diversifier = diversifier.get(..v).ok_or_else(too_big)?;
    // 2 to 4. I = S || P: the salt, then the password, each repeated to whole blocks (an empty one
    // stays empty).
    let mut i = Zeroizing::new(vec![0u8; s_len.checked_add(p_len).ok_or_else(too_big)?]);
    let source = salt.iter().cycle().take(s_len).chain(password.iter().cycle().take(p_len));
    for (dst, src) in i.iter_mut().zip(source) {
        *dst = *src;
    }
    let mut a = Zeroizing::new(vec![0u8; u]);
    let mut b = Zeroizing::new(vec![0u8; v]);
    let mut out = Zeroizing::new(Vec::with_capacity(n));
    let mut h = D::new();
    let digest_failed = || StrictError::Malformed("digest output".into());
    while out.len() < n {
        // 6A. A = H^r(D || I).
        Digest::update(&mut h, diversifier);
        Digest::update(&mut h, i.as_slice());
        DynDigest::finalize_into_reset(&mut h, a.as_mut_slice()).map_err(|_| digest_failed())?;
        for _ in 1..iterations {
            Digest::update(&mut h, a.as_slice());
            DynDigest::finalize_into_reset(&mut h, a.as_mut_slice()).map_err(|_| digest_failed())?;
        }
        // 7. The output is A_1 || A_2 || ..., cut at n bytes.
        let take = n.saturating_sub(out.len()).min(u);
        out.extend_from_slice(a.get(..take).ok_or_else(digest_failed)?);
        if out.len() >= n {
            break;
        }
        // 6B. B = A repeated to v bytes. 6C. Each v-byte block of I becomes (I_j + B + 1) mod 2^v.
        for (dst, src) in b.iter_mut().zip(a.iter().cycle()) {
            *dst = *src;
        }
        for chunk in i.chunks_mut(v) {
            let mut carry = 1u16;
            for (c, bb) in chunk.iter_mut().zip(b.iter()).rev() {
                let [low, high] = (u16::from(*c) + u16::from(*bb) + carry).to_le_bytes();
                *c = low;
                carry = u16::from(high);
            }
        }
    }
    Ok(out)
}

/// Whether HMAC-`hash` over `data` under `key` is `expected`. The comparison is `hmac`'s
/// `verify_slice`: constant time, and a tag of another length is a mismatch.
fn hmac_verifies(hash: Hash, key: &[u8], data: &[u8], expected: &[u8]) -> R<bool> {
    fn run<D: hmac::EagerHash>(key: &[u8], data: &[u8], expected: &[u8]) -> R<bool>
    where
        hmac::Hmac<D>: hmac::KeyInit + Mac,
    {
        let mut m = <hmac::Hmac<D> as hmac::KeyInit>::new_from_slice(key).map_err(|_| StrictError::Malformed("MAC key".into()))?;
        Mac::update(&mut m, data);
        Ok(m.verify_slice(expected).is_ok())
    }
    match hash {
        Hash::Sha1 => run::<sha1::Sha1>(key, data, expected),
        Hash::Sha256 => run::<sha2::Sha256>(key, data, expected),
        Hash::Sha384 => run::<sha2::Sha384>(key, data, expected),
        Hash::Sha512 => run::<sha2::Sha512>(key, data, expected),
    }
}

// ---------------------------------------------------------------------------------------------
// Decryption.

impl CipherKind {
    fn key_len(self) -> usize {
        match self {
            CipherKind::Aes128Cbc => 16,
            CipherKind::Aes192Cbc | CipherKind::DesEde3Cbc | CipherKind::LegacyDesEde3 => 24,
            CipherKind::Aes256Cbc => 32,
            CipherKind::LegacyRc2_40 => 5,
        }
    }

    fn iv_len(self) -> usize {
        match self {
            CipherKind::Aes128Cbc | CipherKind::Aes192Cbc | CipherKind::Aes256Cbc => 16,
            _ => 8,
        }
    }

    /// Decrypt `buf` in place and return the unpadded length, or None for a bad key, IV or
    /// padding (what a wrong password gives).
    fn decrypt(self, key: &[u8], iv: &[u8], buf: &mut [u8]) -> Option<usize> {
        match self {
            CipherKind::Aes128Cbc => cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv).ok()?.decrypt_padded::<Pkcs7>(buf).ok().map(|b| b.len()),
            CipherKind::Aes192Cbc => cbc::Decryptor::<aes::Aes192>::new_from_slices(key, iv).ok()?.decrypt_padded::<Pkcs7>(buf).ok().map(|b| b.len()),
            CipherKind::Aes256Cbc => cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv).ok()?.decrypt_padded::<Pkcs7>(buf).ok().map(|b| b.len()),
            CipherKind::DesEde3Cbc | CipherKind::LegacyDesEde3 => {
                cbc::Decryptor::<des::TdesEde3>::new_from_slices(key, iv).ok()?.decrypt_padded::<Pkcs7>(buf).ok().map(|b| b.len())
            }
            CipherKind::LegacyRc2_40 => {
                let c = rc2::Rc2::new_with_eff_key_len(key, 40);
                cbc::Decryptor::<rc2::Rc2>::inner_iv_slice_init(c, iv).ok()?.decrypt_padded::<Pkcs7>(buf).ok().map(|b| b.len())
            }
        }
    }
}

/// An INTEGER as a u64, as a clear error for anything else.
fn uint(t: &Tlv<'_>, what: &str) -> R<u64> {
    t.u64().map_err(|_| StrictError::Malformed(format!("{what}: not a small non-negative INTEGER")))
}

/// Decrypt `ct` with the scheme `alg` (an AlgorithmIdentifier) under the password.
fn decrypt_with(ctx: &mut Ctx<'_>, alg: &Tlv<'_>, ct: &[u8], location: Location) -> R<Zeroizing<Vec<u8>>> {
    let parts = alg.children().map_err(mal)?;
    let oid = parts.first().ok_or(StrictError::NotPkcs12)?.oid().map_err(mal)?;
    let params = parts.get(1);
    let (key, iv, cipher, kdf_kind, pbes2) = match oid.as_str() {
        PBES2 => {
            let p = params.ok_or(StrictError::NotPkcs12)?.children().map_err(mal)?;
            let [kdf, scheme] = p.as_slice() else { return bad("PBES2 parameters") };
            let sc = scheme.children().map_err(mal)?;
            let cipher_oid = sc.first().ok_or(StrictError::NotPkcs12)?.oid().map_err(mal)?;
            let cipher = match cipher_oid.as_str() {
                AES128_CBC => CipherKind::Aes128Cbc,
                AES192_CBC => CipherKind::Aes192Cbc,
                AES256_CBC => CipherKind::Aes256Cbc,
                DES_EDE3_CBC => CipherKind::DesEde3Cbc,
                other => return Err(unsupported(other)),
            };
            let iv = sc.get(1).ok_or(StrictError::NotPkcs12)?.octets("IV").map_err(mal)?;
            if iv.len() != cipher.iv_len() {
                return bad("the IV has the wrong length");
            }
            let kf = kdf.children().map_err(mal)?;
            let kdf_oid = kf.first().ok_or(StrictError::NotPkcs12)?.oid().map_err(mal)?;
            let kp = kf.get(1).ok_or(StrictError::NotPkcs12)?.children().map_err(mal)?;
            let salt = kp.first().ok_or(StrictError::NotPkcs12)?.octets("salt").map_err(mal)?;
            let (key, kind) = match kdf_oid.as_str() {
                PBKDF2 => {
                    let iterations = uint(kp.get(1).ok_or(StrictError::NotPkcs12)?, "iterations")?;
                    // keyLength is optional here; when present it must say what the cipher needs.
                    let mut rest = kp.iter().skip(2).peekable();
                    if let Some(t) = rest.peek().filter(|t| t.tag == tag::INTEGER) {
                        if uint(t, "keyLength")? != cipher.key_len() as u64 {
                            return bad("keyLength does not match the cipher");
                        }
                        rest.next();
                    }
                    let prf = match rest.next() {
                        None => Hash::Sha1,
                        Some(a) => {
                            let o = a.children().map_err(mal)?.first().ok_or(StrictError::NotPkcs12)?.oid().map_err(mal)?;
                            hash_of_hmac(&o).ok_or_else(|| unsupported(&o))?
                        }
                    };
                    let pw = ctx.password.as_bytes();
                    (ctx.pbkdf2(Purpose::Key, prf, pw, &salt, iterations, cipher.key_len())?, KdfKind::Pbkdf2(prf))
                }
                SCRYPT => {
                    let n = uint(kp.get(1).ok_or(StrictError::NotPkcs12)?, "scrypt N")?;
                    let r = uint(kp.get(2).ok_or(StrictError::NotPkcs12)?, "scrypt r")?;
                    let pp = uint(kp.get(3).ok_or(StrictError::NotPkcs12)?, "scrypt p")?;
                    if let Some(t) = kp.get(4)
                        && uint(t, "keyLength")? != cipher.key_len() as u64
                    {
                        return bad("keyLength does not match the cipher");
                    }
                    let (Ok(r), Ok(pp)) = (u32::try_from(r), u32::try_from(pp)) else { return Err(StrictError::TooExpensive) };
                    (ctx.scrypt(Purpose::Key, &salt, n, r, pp, cipher.key_len())?, KdfKind::Scrypt { n, r, p: pp })
                }
                other => return Err(unsupported(other)),
            };
            (key, Zeroizing::new(iv.into_owned()), cipher, kind, true)
        }
        PBE_SHA_3DES | PBE_SHA_RC2_40 => {
            let p = params.ok_or(StrictError::NotPkcs12)?.children().map_err(mal)?;
            let salt = p.first().ok_or(StrictError::NotPkcs12)?.octets("salt").map_err(mal)?;
            let iterations = uint(p.get(1).ok_or(StrictError::NotPkcs12)?, "iterations")?;
            let cipher = if oid == PBE_SHA_3DES { CipherKind::LegacyDesEde3 } else { CipherKind::LegacyRc2_40 };
            let legacy = ctx.legacy;
            // The key and the IV are two derivations (RFC 7292 Appendix B).
            let key = ctx.pkcs12(Purpose::Key, P12 { hash: Hash::Sha1, legacy, id: 1 }, &salt, iterations, cipher.key_len())?;
            let iv = ctx.pkcs12(Purpose::Iv, P12 { hash: Hash::Sha1, legacy, id: 2 }, &salt, iterations, cipher.iv_len())?;
            (key, iv, cipher, KdfKind::Pkcs12(Hash::Sha1), false)
        }
        other => return Err(unsupported(other)),
    };
    ctx.schemes.push(SchemeUse { location, pbes2, kdf: kdf_kind, cipher });
    ctx.charge(ct.len())?;
    let mut buf = Zeroizing::new(ct.to_vec());
    let n = cipher.decrypt(&key, &iv, &mut buf).ok_or(StrictError::WrongPasswordOrDamaged)?;
    buf.truncate(n);
    Ok(buf)
}

// ---------------------------------------------------------------------------------------------
// The file.

/// An OCTET STRING's contents. Segments are joined into a buffer, charged first (the joined
/// bytes are no more than the encoding's contents).
fn octets<'a>(ctx: &mut Ctx<'_>, t: &Tlv<'a>, what: &str) -> R<Cow<'a, [u8]>> {
    if t.tag == tag::OCTET_STRING_SEGMENTS {
        ctx.charge(t.value.len())?;
    }
    t.octets(what).map_err(mal)
}

struct MacData<'a> {
    kind: MacKind,
    expected: Cow<'a, [u8]>,
    salt: Cow<'a, [u8]>,
    iterations: u64,
    /// PBMAC1: PBKDF2's salt, iterations and key length.
    pbmac1: Option<(Cow<'a, [u8]>, u64, usize)>,
}

fn parse_mac<'a>(mac: &Tlv<'a>, limits: &StrictLimits) -> R<MacData<'a>> {
    let m = mac.children().map_err(mal)?;
    let digest_info = m.first().ok_or(StrictError::NotPkcs12)?.children().map_err(mal)?;
    let alg = digest_info.first().ok_or(StrictError::NotPkcs12)?.children().map_err(mal)?;
    let alg_oid = alg.first().ok_or(StrictError::NotPkcs12)?.oid().map_err(mal)?;
    let expected = digest_info.get(1).ok_or(StrictError::NotPkcs12)?.octets("MAC").map_err(mal)?;
    let salt = m.get(1).ok_or(StrictError::NotPkcs12)?.octets("MAC salt").map_err(mal)?;
    let iterations = m.get(2).map(|i| uint(i, "MAC iterations")).transpose()?.unwrap_or(1);
    if alg_oid != PBMAC1 {
        let hash = hash_of_digest(&alg_oid).ok_or_else(|| unsupported_mac(&alg_oid))?;
        return Ok(MacData { kind: MacKind::Pkcs12Hmac(hash), expected, salt, iterations, pbmac1: None });
    }
    // PBMAC1-params ::= SEQUENCE { keyDerivationFunc, messageAuthScheme } (RFC 9879 section 2).
    let p = alg.get(1).ok_or(StrictError::Pbmac1Malformed)?.children().map_err(|_| StrictError::Pbmac1Malformed)?;
    let [kdf, scheme] = p.as_slice() else { return Err(StrictError::Pbmac1Malformed) };
    let kf = kdf.children().map_err(|_| StrictError::Pbmac1Malformed)?;
    let kdf_oid = kf.first().ok_or(StrictError::Pbmac1Malformed)?.oid().map_err(|_| StrictError::Pbmac1Malformed)?;
    if kdf_oid != PBKDF2 {
        return Err(unsupported_mac(&kdf_oid));
    }
    let kp = kf.get(1).ok_or(StrictError::Pbmac1Malformed)?.children().map_err(|_| StrictError::Pbmac1Malformed)?;
    let pb_salt = kp.first().ok_or(StrictError::Pbmac1Malformed)?.octets("PBMAC1 salt").map_err(|_| StrictError::Pbmac1Malformed)?;
    let pb_iter = kp.get(1).and_then(|t| t.u64().ok()).ok_or(StrictError::Pbmac1Malformed)?;
    // keyLength is optional in RFC 8018 but required by RFC 9879: without it the MAC key's length
    // would be a guess. Its range is checked here, before anything is derived.
    let key_len = kp.get(2).filter(|t| t.tag == tag::INTEGER).and_then(|t| t.u64().ok()).ok_or(StrictError::Pbmac1Malformed)?;
    let key_len = usize::try_from(key_len).ok().filter(|k| limits.pbmac1_key_len.contains(k)).ok_or(StrictError::Pbmac1Malformed)?;
    // prf DEFAULT hmacWithSHA1 (RFC 8018). The PRF and the MAC scheme are checked each on its own.
    let prf_oid = match kp.get(3) {
        None => HMAC_SHA1.to_string(),
        Some(a) => a.children().ok().and_then(|c| c.first().and_then(|o| o.oid().ok())).ok_or(StrictError::Pbmac1Malformed)?,
    };
    let prf = hash_of_hmac(&prf_oid).ok_or_else(|| unsupported_mac(&prf_oid))?;
    let scheme_oid = scheme.children().ok().and_then(|c| c.first().and_then(|o| o.oid().ok())).ok_or(StrictError::Pbmac1Malformed)?;
    let mac = hash_of_hmac(&scheme_oid).ok_or_else(|| unsupported_mac(&scheme_oid))?;
    Ok(MacData { kind: MacKind::Pbmac1 { prf, mac, key_len }, expected, salt, iterations, pbmac1: Some((pb_salt, pb_iter, key_len)) })
}

/// Verify the MAC over `content` before anything is decrypted. Sets `ctx.legacy` when only the
/// legacy password conversion verifies.
fn verify_mac(ctx: &mut Ctx<'_>, mac: &MacData<'_>, content: &[u8]) -> R<()> {
    match mac.kind {
        MacKind::Pkcs12Hmac(hash) => {
            let attempt = |ctx: &mut Ctx<'_>, legacy: bool, purpose: Purpose| -> R<bool> {
                let key = ctx.pkcs12(purpose, P12 { hash, legacy, id: 3 }, &mac.salt, mac.iterations, hash.output_len())?;
                hmac_verifies(hash, &key, content, &mac.expected)
            };
            if attempt(ctx, false, Purpose::Mac)? {
                return Ok(());
            }
            if !ctx.password.is_ascii() && attempt(ctx, true, Purpose::MacRetry)? {
                ctx.legacy = true;
                return Ok(());
            }
            Err(StrictError::WrongPasswordOrDamaged)
        }
        MacKind::Pbmac1 { prf, mac: scheme, .. } => {
            let Some((salt, iterations, key_len)) = &mac.pbmac1 else { return Err(StrictError::Pbmac1Malformed) };
            let pw = ctx.password.as_bytes();
            // Charged from the declared keyLength: its blocks of the PRF's output.
            let key = ctx.pbkdf2(Purpose::Mac, prf, pw, salt, *iterations, *key_len)?;
            if hmac_verifies(scheme, &key, content, &mac.expected)? { Ok(()) } else { Err(StrictError::WrongPasswordOrDamaged) }
        }
    }
}

enum PendingKey {
    Plain(Zeroizing<Vec<u8>>),
    Shrouded { alg: Vec<u8>, ct: Vec<u8> },
}

struct Pending {
    key: PendingKey,
    /// The constructed levels that enclose the key's PrivateKeyInfo: for a key bag, those of its
    /// `[0]`; for a shrouded key bag, those of the EncryptedPrivateKeyInfo whose OCTET STRING holds it.
    base: usize,
    safe_encrypted: bool,
    friendly_name: Option<String>,
    local_key_id: Option<Vec<u8>>,
}

#[derive(Default)]
struct Found {
    keys: Vec<Pending>,
    certs: Vec<StrictCert>,
    inventory: Inventory,
}

/// Read one safe's bags (a SafeContents document) into `found`. `base` is the number of
/// constructed levels that enclose the document: its SEQUENCE is level `base + 1`.
fn read_bags(ctx: &mut Ctx<'_>, doc: &[u8], base: usize, safe: usize, encrypted: bool, found: &mut Found) -> R<()> {
    let s = scan(doc, base, ctx.limits.max_nesting)?;
    ctx.charge_parsed(&s)?;
    let list = Tlv::parse_all_ber(doc).map_err(mal)?.expect(tag::SEQUENCE, "SafeContents").map_err(mal)?.children().map_err(mal)?;
    let mut in_safe = 0usize;
    for bag in list {
        ctx.bags += 1;
        in_safe += 1;
        if ctx.bags > ctx.limits.max_bags {
            return Err(StrictError::TooManyBags);
        }
        let f = bag.children().map_err(mal)?;
        let id = f.first().ok_or(StrictError::NotPkcs12)?.oid().map_err(mal)?;
        let value = f.get(1).filter(|v| v.tag == tag::ctx(0)).ok_or(StrictError::NotPkcs12)?.inner().map_err(mal)?;
        let (mut local_key_id, mut friendly_name) = (None, None);
        if let Some(attrs) = f.get(2) {
            for a in attrs.children().map_err(mal)? {
                let p = a.children().map_err(mal)?;
                let v = p.get(1).and_then(|s| s.children().ok()).and_then(|s| s.into_iter().next());
                match (p.first().and_then(|o| o.oid().ok()).as_deref(), v) {
                    (Some(LOCAL_KEY_ID), Some(v)) => local_key_id = v.octets("local key id").ok().map(Cow::into_owned),
                    (Some(FRIENDLY_NAME), Some(v)) => friendly_name = v.text(),
                    _ => {}
                }
            }
        }
        match id.as_str() {
            KEY_BAG => {
                found.inventory.key_bags += 1;
                ctx.charge(value.raw.len())?;
                found.keys.push(Pending {
                    key: PendingKey::Plain(Zeroizing::new(value.raw.to_vec())),
                    // SafeContents, SafeBag and its `[0]`.
                    base: base + 3,
                    safe_encrypted: encrypted,
                    friendly_name,
                    local_key_id,
                });
            }
            SHROUDED_KEY_BAG => {
                found.inventory.shrouded_key_bags += 1;
                let p = value.children().map_err(mal)?;
                let [alg, data] = p.as_slice() else { return bad("EncryptedPrivateKeyInfo") };
                let ct = octets(ctx, data, "encrypted private key")?;
                ctx.charge(alg.raw.len() + ct.len())?;
                found.keys.push(Pending {
                    key: PendingKey::Shrouded { alg: alg.raw.to_vec(), ct: ct.into_owned() },
                    // SafeContents, SafeBag, its `[0]` and the EncryptedPrivateKeyInfo.
                    base: base + 4,
                    safe_encrypted: true,
                    friendly_name,
                    local_key_id,
                });
            }
            CERT_BAG => {
                found.inventory.cert_bags += 1;
                let p = value.children().map_err(mal)?;
                let cert_id = p.first().ok_or(StrictError::NotPkcs12)?.oid().map_err(mal)?;
                if cert_id != X509_CERT {
                    return Err(StrictError::UnsupportedBag { kind: "certificate (not X.509)".into() });
                }
                let inner = p.get(1).ok_or(StrictError::NotPkcs12)?.inner().map_err(mal)?;
                let raw = octets(ctx, &inner, "certificate")?;
                // The certificate continues below SafeContents, SafeBag, `[0]`, CertBag and `[0]`.
                let s = scan(&raw, base + 5, ctx.limits.max_nesting)?;
                ctx.charge_parsed(&s)?;
                // BER becomes DER (what is DER stays byte for byte); the output is no longer than the input.
                ctx.charge(raw.len())?;
                let der = ber::to_der(&raw).ok_or_else(|| StrictError::Malformed("certificate".into()))?;
                found.certs.push(StrictCert { der, friendly_name, local_key_id });
            }
            CRL_BAG => found.inventory.crl_bags += 1,
            SECRET_BAG => return Err(StrictError::UnsupportedBag { kind: "secret".into() }),
            SAFE_CONTENTS_BAG => return Err(StrictError::UnsupportedBag { kind: "safe contents".into() }),
            other => return Err(StrictError::UnsupportedBag { kind: format!("unknown ({other})") }),
        }
    }
    if let Some(info) = found.inventory.safes.get_mut(safe) {
        info.bags = in_safe;
    }
    Ok(())
}

/// The PKCS #8 facts of a decrypted or plain key.
fn describe_key(ctx: &mut Ctx<'_>, raw: Zeroizing<Vec<u8>>, p: &Pending) -> R<StrictKey> {
    // Exporters that write BER may write the key's PrivateKeyInfo as BER too: it is made DER,
    // which is what a consumer of PKCS #8 reads.
    let s = scan(&raw, p.base, ctx.limits.max_nesting)?;
    ctx.charge_parsed(&s)?;
    ctx.charge(raw.len())?;
    let pkcs8 = Zeroizing::new(ber::to_der(&raw).ok_or_else(|| StrictError::Malformed("PrivateKeyInfo".into()))?);
    drop(raw);
    let (algorithm, curve, bits) = {
        let top = Tlv::parse_all(&pkcs8).map_err(mal)?.expect(tag::SEQUENCE, "PrivateKeyInfo").map_err(mal)?;
        let f = top.children().map_err(mal)?;
        let [_version, alg, key, ..] = f.as_slice() else { return bad("PrivateKeyInfo") };
        let a = alg.children().map_err(mal)?;
        let algorithm = a.first().ok_or(StrictError::NotPkcs12)?.oid().map_err(mal)?;
        let curve = a.get(1).filter(|t| t.tag == tag::OID).and_then(|t| t.oid().ok());
        let mut bits = None;
        if algorithm == RSA_ENCRYPTION {
            // RSAPrivateKey ::= SEQUENCE { version, modulus, ... }, held by the PrivateKeyInfo.
            let s = scan(key.value, p.base + 1, ctx.limits.max_nesting)?;
            ctx.charge_parsed(&s)?;
            let inner = Tlv::parse_all(key.value).map_err(mal)?.children().map_err(mal)?;
            let n = inner.get(1).filter(|t| t.tag == tag::INTEGER).ok_or(StrictError::NotPkcs12)?.uint_bytes();
            let top_byte = n.first().copied().unwrap_or(0);
            let len = n.len().checked_mul(8).and_then(|b| b.checked_sub(top_byte.leading_zeros() as usize));
            bits = Some(len.and_then(|l| u32::try_from(l).ok()).unwrap_or(u32::MAX));
        }
        (algorithm, curve, bits)
    };
    Ok(StrictKey {
        pkcs8,
        algorithm,
        curve,
        rsa_modulus_bits: bits,
        stored_encrypted: true,
        friendly_name: p.friendly_name.clone(),
        local_key_id: p.local_key_id.clone(),
    })
}

/// Open a PKCS #12 file strictly. See the module documentation. `cancel` is consulted before
/// each key derivation; returning true stops the decode with [`StrictError::Cancelled`].
pub fn open_strict(bytes: &[u8], password: &str, limits: &StrictLimits, cancel: &dyn Fn() -> bool) -> Result<StrictContents, StrictError> {
    if bytes.len() > limits.max_file_bytes {
        return Err(StrictError::FileTooLarge);
    }
    if password.len() > limits.max_password_bytes {
        return Err(StrictError::PasswordTooLong);
    }
    let mut ctx = Ctx {
        limits,
        cancel,
        password,
        decoded: 0,
        derivations: Vec::new(),
        total_cost: 0,
        bags: 0,
        ber: false,
        legacy: false,
        bmp_std: None,
        bmp_legacy: None,
        schemes: Vec::new(),
    };
    let s = scan(bytes, 0, limits.max_nesting).map_err(|e| match e {
        StrictError::Malformed(_) => StrictError::NotPkcs12,
        e => e,
    })?;
    ctx.charge_parsed(&s)?;
    let pfx = Tlv::parse_all_ber(bytes).map_err(|_| StrictError::NotPkcs12)?.expect(tag::SEQUENCE, "PFX").map_err(|_| StrictError::NotPkcs12)?;
    let pfx = pfx.children().map_err(|_| StrictError::NotPkcs12)?;
    if pfx.first().and_then(|v| v.u64().ok()) != Some(3) {
        return Err(StrictError::NotPkcs12);
    }
    let auth_safe = pfx.get(1).ok_or(StrictError::NotPkcs12)?.children().map_err(|_| StrictError::NotPkcs12)?;
    match auth_safe.first().map(|o| o.oid()).transpose().map_err(|_| StrictError::NotPkcs12)?.as_deref() {
        Some(DATA) => {}
        Some(SIGNED_DATA) => return Err(StrictError::PublicKeyIntegrity),
        _ => return Err(StrictError::NotPkcs12),
    }
    let content_el = auth_safe.get(1).ok_or(StrictError::NotPkcs12)?.inner().map_err(|_| StrictError::NotPkcs12)?;
    let content = octets(&mut ctx, &content_el, "authSafe")?;
    let mac_el = pfx.get(2).ok_or(StrictError::NoMac)?;
    let mac = parse_mac(mac_el, limits)?;
    verify_mac(&mut ctx, &mac, &content)?;
    let mac_kind = mac.kind;
    let mac_iterations = mac.pbmac1.as_ref().map_or(mac.iterations, |(_, i, _)| *i);

    // The AuthenticatedSafe sits in an OCTET STRING under the PFX, its ContentInfo and the `[0]`.
    // It continues at the depth of the element that holds it: the string is a level only while
    // its BER segments are read, so DER and BER put the document at the same depth.
    const AUTH_BASE: usize = 3;
    let s = scan(&content, AUTH_BASE, limits.max_nesting)?;
    ctx.charge_parsed(&s)?;
    let safes = Tlv::parse_all_ber(&content).map_err(mal)?.expect(tag::SEQUENCE, "AuthenticatedSafe").map_err(mal)?.children().map_err(mal)?;
    if safes.len() > limits.max_safes {
        return Err(StrictError::TooManySafes);
    }
    let mut found = Found::default();
    for (index, ci) in safes.iter().enumerate() {
        let p = ci.children().map_err(mal)?;
        let kind = p.first().ok_or(StrictError::NotPkcs12)?.oid().map_err(mal)?;
        let body = p.get(1).ok_or(StrictError::NotPkcs12)?.inner().map_err(mal)?;
        match kind.as_str() {
            DATA => {
                found.inventory.safes.push(SafeInfo { encrypted: false, bags: 0 });
                let doc = octets(&mut ctx, &body, "SafeContents")?;
                // The AuthenticatedSafe's SEQUENCE, the ContentInfo and its `[0]`.
                read_bags(&mut ctx, &doc, AUTH_BASE + 3, index, false, &mut found)?;
            }
            ENCRYPTED_DATA => {
                found.inventory.safes.push(SafeInfo { encrypted: true, bags: 0 });
                let ed = body.children().map_err(mal)?;
                // EncryptedData ::= SEQUENCE { version, encryptedContentInfo, unprotectedAttrs [1]
                // OPTIONAL } (RFC 5652 section 8): version 0 without attributes, 2 with them. The
                // attributes are inside the MAC-covered AuthenticatedSafe, scanned and charged with
                // it, and hold no bag, so they are read past.
                let version = ed.first().and_then(|v| v.u64().ok());
                match (version, ed.get(2), ed.len()) {
                    (Some(0), None, 2) => {}
                    (Some(2), Some(attrs), 3) if attrs.tag == tag::ctx(1) => {}
                    _ => return bad("EncryptedData version or unprotected attributes"),
                }
                let eci = ed.get(1).ok_or(StrictError::NotPkcs12)?.children().map_err(mal)?;
                if eci.first().map(|o| o.oid()).transpose().map_err(mal)?.as_deref() != Some(DATA) {
                    return bad("encrypted safe content type");
                }
                let alg = eci.get(1).ok_or(StrictError::NotPkcs12)?;
                let ct: Cow<'_, [u8]> = match eci.get(2) {
                    Some(t) if t.tag == tag::ctx_prim(0) => Cow::Borrowed(t.value),
                    Some(t) if t.tag == tag::ctx(0) => {
                        ctx.charge(t.value.len())?;
                        let mut v = Vec::with_capacity(t.value.len());
                        for seg in t.children().map_err(mal)? {
                            v.extend_from_slice(&octets(&mut ctx, &seg, "encryptedContent")?);
                        }
                        Cow::Owned(v)
                    }
                    _ => return bad("encryptedContent"),
                };
                let plain = decrypt_with(&mut ctx, alg, &ct, Location::Safe(index))?;
                // The AuthenticatedSafe, ContentInfo, `[0]`, EncryptedData and EncryptedContentInfo,
                // which holds the ciphertext's `[0]`.
                read_bags(&mut ctx, &plain, AUTH_BASE + 5, index, true, &mut found)?;
            }
            ENVELOPED_DATA => return Err(StrictError::EnvelopedSafe),
            other => return Err(StrictError::Malformed(format!("a safe of content type {other}"))),
        }
    }

    let count = found.keys.len();
    if count == 0 {
        return Err(StrictError::NoPrivateKey);
    }
    if count > 1 {
        return Err(StrictError::TooManyKeys { count });
    }
    let Some(pending) = found.keys.pop() else { return Err(StrictError::NoPrivateKey) };
    let pkcs8 = match &pending.key {
        PendingKey::Plain(k) => {
            if !pending.safe_encrypted {
                return Err(StrictError::UnencryptedKey);
            }
            ctx.charge(k.len())?;
            k.clone()
        }
        PendingKey::Shrouded { alg, ct } => {
            let alg = Tlv::parse_all_ber(alg).map_err(mal)?;
            decrypt_with(&mut ctx, &alg, ct, Location::KeyBag)?
        }
    };
    let key = describe_key(&mut ctx, pkcs8, &pending)?;
    let protection = Protection {
        mac: mac_kind,
        mac_iterations,
        schemes: ctx.schemes,
        derivations: ctx.derivations,
        total_cost: ctx.total_cost,
        ber_used: ctx.ber,
        legacy_password_conversion: ctx.legacy,
    };
    Ok(StrictContents { key, certificates: found.certs, protection, inventory: found.inventory })
}

#[cfg(test)]
mod kdf_differential;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der;

    const NEVER: &dyn Fn() -> bool = &|| false;

    fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut m = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(key).unwrap();
        Mac::update(&mut m, data);
        m.finalize().into_bytes().to_vec()
    }

    fn refs(v: &[Vec<u8>]) -> Vec<&[u8]> {
        v.iter().map(Vec::as_slice).collect()
    }

    fn bag(id: &str, value: &[u8]) -> Vec<u8> {
        der::seq(&[&der::oid(id), &der::explicit(0, value)])
    }

    /// A ContentInfo holding an unencrypted SafeContents.
    fn data_safe(bags: &[Vec<u8>]) -> Vec<u8> {
        der::seq(&[&der::oid(DATA), &der::explicit(0, &der::octets(&der::seq(&refs(bags))))])
    }

    fn bmp(password: &str) -> Vec<u8> {
        let mut v: Vec<u8> = password.encode_utf16().flat_map(u16::to_be_bytes).collect();
        v.extend([0, 0]);
        v
    }

    /// A PFX with a SHA-256 HMAC MAC (one iteration) over `safes`.
    fn pfx(safes: &[Vec<u8>], password: &str) -> Vec<u8> {
        let auth = der::seq(&refs(safes));
        let salt = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let key = pkcs12_kdf(Hash::Sha256, &bmp(password), &salt, 3, 1, 32).unwrap();
        let mac = hmac_sha256(&key, &auth);
        let digest_info = der::seq(&[&der::algorithm(SHA256, Some(&der::null())), &der::octets(&mac)]);
        der::seq(&[
            &der::int(3),
            &der::seq(&[&der::oid(DATA), &der::explicit(0, &der::octets(&auth))]),
            &der::seq(&[&digest_info, &der::octets(&salt), &der::int(1)]),
        ])
    }

    fn open(bytes: &[u8]) -> Result<StrictContents, StrictError> {
        open_strict(bytes, "pw", &StrictLimits::default(), NEVER)
    }

    fn fake_key() -> Vec<u8> {
        der::seq(&[&der::int(0), &der::algorithm("1.3.101.112", None), &der::octets(&[4, 32])])
    }

    #[test]
    fn the_kdf_matches_rfc_7292_test_vectors() {
        // Widely published vectors (OpenSSL's test suite, "smeg" / "queeg"), SHA-1.
        let pw = bmp("smeg");
        let salt = [0x0a, 0x58, 0xCF, 0x64, 0x53, 0x0d, 0x82, 0x3f];
        let key = pkcs12_kdf(Hash::Sha1, &pw, &salt, 1, 1, 24).unwrap();
        assert_eq!(hex(&key), "8aaae6297b6cb04642ab5b077851284eb7128f1a2a7fbca3");
        let iv = pkcs12_kdf(Hash::Sha1, &pw, &salt, 2, 1, 8).unwrap();
        assert_eq!(hex(&iv), "79993dfe048d3b76");
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn nesting_is_counted_before_a_level_is_entered() {
        let mut inner = der::int(1);
        for _ in 0..31 {
            inner = der::seq(&[&inner]);
        }
        assert!(scan(&inner, 0, 32).is_ok(), "31 levels fit");
        assert!(scan(&der::seq(&[&inner]), 0, 32).is_ok(), "32 levels fit");
        assert!(matches!(scan(&der::seq(&[&der::seq(&[&inner])]), 0, 32), Err(StrictError::TooDeep)));
        // Indefinite lengths count the same way, and an unterminated one is an error.
        let mut ind = vec![0x30, 0x80];
        for _ in 0..40 {
            ind.extend([0x30, 0x80]);
        }
        assert!(matches!(scan(&ind, 0, 32), Err(StrictError::TooDeep)));
        assert!(matches!(scan(&[0x30, 0x80, 0x02, 0x01, 0x00], 0, 32), Err(StrictError::Malformed(_))));
        // A child that claims more than its parent holds.
        assert!(matches!(scan(&[0x30, 0x03, 0x04, 0x05, 0x00], 0, 32), Err(StrictError::Malformed(_))));
        // An indefinite child may not outrun a definite parent.
        assert!(matches!(scan(&[0x30, 0x04, 0x30, 0x80, 0x05, 0x00, 0, 0], 0, 32), Err(StrictError::Malformed(_))));
        assert!(scan(&[0x30, 0x06, 0x30, 0x80, 0x05, 0x00, 0, 0], 0, 32).is_ok());
    }

    #[test]
    fn every_bag_that_cannot_be_checked_is_refused() {
        let key = bag(KEY_BAG, &fake_key());
        let cases: [(&str, Vec<u8>, &str); 3] = [
            ("secret", bag(SECRET_BAG, &der::seq(&[])), "secret"),
            ("nested", bag(SAFE_CONTENTS_BAG, &der::seq(&[])), "safe contents"),
            ("unknown", bag("1.2.3.4", &der::seq(&[])), "unknown (1.2.3.4)"),
        ];
        for (name, b, kind) in cases {
            let file = pfx(&[data_safe(&[key.clone(), b])], "pw");
            match open(&file) {
                Err(StrictError::UnsupportedBag { kind: k }) => assert_eq!(k, kind, "{name}"),
                other => panic!("{name}: {other:?}"),
            }
        }
        let not_x509 = bag(CERT_BAG, &der::seq(&[&der::oid("1.2.840.113549.1.9.22.2"), &der::explicit(0, &der::octets(b"x"))]));
        assert!(matches!(open(&pfx(&[data_safe(&[not_x509])], "pw")), Err(StrictError::UnsupportedBag { .. })));
    }

    #[test]
    fn keys_are_counted_and_must_be_encrypted() {
        let key = bag(KEY_BAG, &fake_key());
        assert!(matches!(open(&pfx(&[data_safe(&[])], "pw")), Err(StrictError::NoPrivateKey)));
        assert!(matches!(open(&pfx(&[data_safe(std::slice::from_ref(&key))], "pw")), Err(StrictError::UnencryptedKey)));
        match open(&pfx(&[data_safe(&[key.clone(), key.clone()]), data_safe(&[key])], "pw")) {
            Err(StrictError::TooManyKeys { count }) => assert_eq!(count, 3),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn counts_limits_and_the_kind_of_safe() {
        let crl = bag(CRL_BAG, &der::seq(&[]));
        let many: Vec<Vec<u8>> = (0..65).map(|_| crl.clone()).collect();
        assert!(matches!(open(&pfx(&[data_safe(&many)], "pw")), Err(StrictError::TooManyBags)));
        let safes: Vec<Vec<u8>> = (0..17).map(|_| data_safe(&[])).collect();
        assert!(matches!(open(&pfx(&safes, "pw")), Err(StrictError::TooManySafes)));
        let enveloped = der::seq(&[&der::oid(ENVELOPED_DATA), &der::explicit(0, &der::seq(&[]))]);
        assert!(matches!(open(&pfx(&[enveloped], "pw")), Err(StrictError::EnvelopedSafe)));
        // CRL bags are counted and ignored: the file then fails only for having no key.
        assert!(matches!(open(&pfx(&[data_safe(&[crl])], "pw")), Err(StrictError::NoPrivateKey)));
    }

    #[test]
    fn the_mac_is_required_and_checked_first() {
        let good = pfx(&[data_safe(&[])], "pw");
        assert!(matches!(open_strict(&good, "other", &StrictLimits::default(), NEVER), Err(StrictError::WrongPasswordOrDamaged)));
        let top = Tlv::parse_all(&good).unwrap().children().unwrap();
        let no_mac = der::seq(&[top[0].raw, top[1].raw]);
        assert!(matches!(open(&no_mac), Err(StrictError::NoMac)));
        let signed = der::seq(&[top[0].raw, &der::seq(&[&der::oid(SIGNED_DATA), &der::explicit(0, &der::seq(&[]))])]);
        assert!(matches!(open(&signed), Err(StrictError::PublicKeyIntegrity)));
        let v2 = der::seq(&[&der::int(2), top[1].raw, top[2].raw]);
        assert!(matches!(open(&v2), Err(StrictError::NotPkcs12)));
        assert!(matches!(open(b"hello"), Err(StrictError::NotPkcs12)));
        assert!(matches!(open(&[]), Err(StrictError::NotPkcs12)));
    }

    #[test]
    fn size_and_password_limits_come_first() {
        let limits = StrictLimits { max_file_bytes: 10, ..StrictLimits::default() };
        assert!(matches!(open_strict(&[0u8; 11], "pw", &limits, NEVER), Err(StrictError::FileTooLarge)));
        let long = "a".repeat(4097);
        assert!(matches!(open_strict(b"x", &long, &StrictLimits::default(), NEVER), Err(StrictError::PasswordTooLong)));
        // 4096 bytes are fine; the length is in UTF-8 bytes.
        let max = "é".repeat(2048);
        assert!(!matches!(open_strict(b"x", &max, &StrictLimits::default(), NEVER), Err(StrictError::PasswordTooLong)));
    }

    #[test]
    fn a_non_bmp_password_takes_surrogate_pairs_in_the_pkcs12_derivation() {
        // The test's `bmp` is `encode_utf16`: a surrogate pair for U+1F600.
        let file = pfx(&[data_safe(&[])], "p\u{1F600}");
        assert!(matches!(open_strict(&file, "p\u{1F600}", &StrictLimits::default(), NEVER), Err(StrictError::NoPrivateKey)));
        // BMP characters work, and a wrong password is just wrong (the legacy retry ran).
        let file = pfx(&[data_safe(&[])], "päss");
        assert!(matches!(open_strict(&file, "päss", &StrictLimits::default(), NEVER), Err(StrictError::NoPrivateKey)));
        assert!(matches!(open_strict(&file, "pass", &StrictLimits::default(), NEVER), Err(StrictError::WrongPasswordOrDamaged)));
    }

    #[test]
    fn a_mac_tag_of_another_length_is_a_mismatch() {
        let key = [7u8; 32];
        let tag = hmac_sha256(&key, b"data");
        assert!(hmac_verifies(Hash::Sha256, &key, b"data", &tag).unwrap());
        assert!(!hmac_verifies(Hash::Sha256, &key, b"data", &tag[..31]).unwrap());
        assert!(!hmac_verifies(Hash::Sha256, &key, b"data", &[tag.as_slice(), &[0]].concat()).unwrap());
    }

    #[test]
    fn overflowing_costs_refuse() {
        let limits = StrictLimits { max_iterations: u64::MAX, max_total_cost: u64::MAX, ..StrictLimits::default() };
        let mut ctx = Ctx {
            limits: &limits,
            cancel: NEVER,
            password: "",
            decoded: 0,
            derivations: Vec::new(),
            total_cost: 0,
            bags: 0,
            ber: false,
            legacy: false,
            bmp_std: None,
            bmp_legacy: None,
            schemes: Vec::new(),
        };
        // iterations x blocks past u64.
        assert!(matches!(ctx.begin(Purpose::Key, KdfKind::Pbkdf2(Hash::Sha1), u64::MAX, 40, 0), Err(StrictError::TooExpensive)));
        // 128 x N x r past u64.
        let huge = KdfKind::Scrypt { n: 1 << 62, r: 8, p: 1 };
        assert!(matches!(ctx.begin(Purpose::Key, huge, 1, 32, 0), Err(StrictError::TooExpensive)));
        // A running total that would pass u64.
        ctx.total_cost = u64::MAX - 1;
        assert!(matches!(ctx.begin(Purpose::Key, KdfKind::Pbkdf2(Hash::Sha1), 2, 20, 0), Err(StrictError::TooExpensive)));
        // An output plus working buffers past usize.
        ctx.total_cost = 0;
        assert!(matches!(ctx.begin(Purpose::Key, KdfKind::Pbkdf2(Hash::Sha1), 1, 20, usize::MAX), Err(StrictError::DecodedDataBudget)));
        assert!(ctx.derivations.is_empty(), "nothing refused was recorded");
        assert!(pkcs12_kdf_working(Hash::Sha512, usize::MAX, 1).is_none());
    }

    #[test]
    fn the_legacy_conversion_is_tried_once_and_counted() {
        // A file whose MAC was made with each UTF-8 byte as one character (older OpenSSL).
        let password = "päss";
        let auth = der::seq(&[&data_safe(&[])]);
        let salt = [9u8; 8];
        let mut legacy_pw: Vec<u8> = password.bytes().flat_map(|b| [0, b]).collect();
        legacy_pw.extend([0, 0]);
        let key = pkcs12_kdf(Hash::Sha256, &legacy_pw, &salt, 3, 5, 32).unwrap();
        let mac = hmac_sha256(&key, &auth);
        let digest_info = der::seq(&[&der::algorithm(SHA256, Some(&der::null())), &der::octets(&mac)]);
        let file = der::seq(&[
            &der::int(3),
            &der::seq(&[&der::oid(DATA), &der::explicit(0, &der::octets(&auth))]),
            &der::seq(&[&digest_info, &der::octets(&salt), &der::int(5)]),
        ]);
        // The MAC verifies, so the failure is only the missing key: the retry is not the cause.
        let counted = std::cell::Cell::new(0);
        let cancel = || {
            counted.set(counted.get() + 1);
            false
        };
        assert!(matches!(open_strict(&file, password, &StrictLimits::default(), &cancel), Err(StrictError::NoPrivateKey)));
        assert_eq!(counted.get(), 2, "two MAC derivations: the standard conversion, then the legacy one");
        // With room for one derivation only, the retry is refused, as the budget says.
        let one = StrictLimits { max_derivations: 1, ..StrictLimits::default() };
        assert!(matches!(open_strict(&file, password, &one, NEVER), Err(StrictError::TooExpensive)));
    }

    #[test]
    fn iterations_and_cost_are_charged_before_the_work() {
        // A MAC that asks for ten million iterations is refused without running them.
        let auth = der::seq(&[&data_safe(&[])]);
        let digest_info = der::seq(&[&der::algorithm(SHA256, Some(&der::null())), &der::octets(&[0u8; 32])]);
        let file = der::seq(&[
            &der::int(3),
            &der::seq(&[&der::oid(DATA), &der::explicit(0, &der::octets(&auth))]),
            &der::seq(&[&digest_info, &der::octets(&[1u8; 8]), &der::int(10_000_000)]),
        ]);
        let started = std::time::Instant::now();
        assert!(matches!(open(&file), Err(StrictError::TooExpensive)));
        assert!(started.elapsed().as_millis() < 500);
        // Cost counts output blocks: 1,000,000 iterations of a 64-byte output is two SHA-256
        // blocks, so it is two million: it fits exactly; one more block would not.
        let limits = StrictLimits { max_total_cost: 999_999, ..StrictLimits::default() };
        let one_million = der::seq(&[&digest_info, &der::octets(&[1u8; 8]), &der::int(1_000_000)]);
        let file = der::seq(&[&der::int(3), &der::seq(&[&der::oid(DATA), &der::explicit(0, &der::octets(&auth))]), &one_million]);
        assert!(matches!(open_strict(&file, "pw", &limits, NEVER), Err(StrictError::TooExpensive)));
    }

    #[test]
    fn cancellation_is_checked_before_the_first_derivation() {
        let file = pfx(&[data_safe(&[])], "pw");
        assert!(matches!(open_strict(&file, "pw", &StrictLimits::default(), &|| true), Err(StrictError::Cancelled)));
    }

    #[test]
    fn the_decoded_data_budget_is_charged_before_buffers_are_made() {
        let file = pfx(&[data_safe(&[])], "pw");
        let tiny = StrictLimits { max_decoded_bytes: 16, ..StrictLimits::default() };
        assert!(matches!(open_strict(&file, "pw", &tiny, NEVER), Err(StrictError::DecodedDataBudget)));
    }

    #[test]
    fn key_debug_is_redacted() {
        let k = StrictKey {
            pkcs8: Zeroizing::new(vec![1, 2, 3]),
            algorithm: "1.3.101.112".into(),
            curve: None,
            rsa_modulus_bits: None,
            stored_encrypted: true,
            friendly_name: None,
            local_key_id: None,
        };
        let s = format!("{k:?}");
        assert!(s.contains("redacted") && !s.contains("[1, 2, 3]"));
    }
}
