//! PKCS #12 files made while the tests run, with low iteration counts and fresh random keys, so
//! nothing committed holds key material and no test runs production-strength derivations.
//!
//! The PKCS #12 key derivation here is RustCrypto's (`pkcs12` 0.1.0, a dev-dependency), not the
//! reader's own, so a file made here checks the reader against a second implementation.

use std::hash::{BuildHasher, Hasher};

use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
use craft_pkcs7::der;
use hmac::Mac as _;
use rustcrypto_pkcs12::kdf::{Pkcs12KeyType, derive_key};

pub const DATA: &str = "1.2.840.113549.1.7.1";
pub const ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
pub const KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
pub const SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
pub const CRL_BAG: &str = "1.2.840.113549.1.12.10.1.4";
const X509_CRL: &str = "1.2.840.113549.1.9.23.1";
const PBES2: &str = "1.2.840.113549.1.5.13";
const PBKDF2: &str = "1.2.840.113549.1.5.12";
const PBMAC1: &str = "1.2.840.113549.1.5.14";
const AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";
const PBE_SHA_3DES: &str = "1.2.840.113549.1.12.1.3";
const ED25519: &str = "1.3.101.112";

/// The hashes a file may name. SHA-224 is here to be refused.
#[derive(Clone, Copy, Debug)]
pub enum H {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl H {
    fn digest_oid(self) -> &'static str {
        match self {
            H::Sha1 => "1.3.14.3.2.26",
            H::Sha224 => "2.16.840.1.101.3.4.2.4",
            H::Sha256 => "2.16.840.1.101.3.4.2.1",
            H::Sha384 => "2.16.840.1.101.3.4.2.2",
            H::Sha512 => "2.16.840.1.101.3.4.2.3",
        }
    }

    fn hmac_oid(self) -> &'static str {
        match self {
            H::Sha1 => "1.2.840.113549.2.7",
            H::Sha224 => "1.2.840.113549.2.8",
            H::Sha256 => "1.2.840.113549.2.9",
            H::Sha384 => "1.2.840.113549.2.10",
            H::Sha512 => "1.2.840.113549.2.11",
        }
    }

    pub fn output_len(self) -> usize {
        match self {
            H::Sha1 => 20,
            H::Sha224 => 28,
            H::Sha256 => 32,
            H::Sha384 => 48,
            H::Sha512 => 64,
        }
    }
}

/// Fresh random bytes from the standard library's per-process random hash keys.
pub fn random(n: usize) -> Vec<u8> {
    let state = std::collections::hash_map::RandomState::new();
    let mut out = Vec::with_capacity(n + 8);
    let mut counter = 0u64;
    while out.len() < n {
        let mut h = state.build_hasher();
        h.write_u64(counter);
        out.extend(h.finish().to_le_bytes());
        counter += 1;
    }
    out.truncate(n);
    out
}

/// An Ed25519 PKCS #8 PrivateKeyInfo with a random seed made now.
pub fn ed25519_key() -> Vec<u8> {
    der::seq(&[&der::int(0), &der::algorithm(ED25519, None), &der::octets(&der::octets(&random(32)))])
}

/// The password as the PKCS #12 derivation takes it: a BMPString (UTF-16BE, surrogate pairs) with
/// a NUL terminator, or in the legacy conversion each UTF-8 byte as one character.
pub fn bmp(password: &str, legacy: bool) -> Vec<u8> {
    let mut v: Vec<u8> =
        if legacy { password.bytes().flat_map(|b| [0, b]).collect() } else { password.encode_utf16().flat_map(u16::to_be_bytes).collect() };
    v.extend([0, 0]);
    v
}

pub fn p12_kdf(h: H, password: &[u8], salt: &[u8], id: u8, iterations: u64, n: usize) -> Vec<u8> {
    let id = match id {
        1 => Pkcs12KeyType::EncryptionKey,
        2 => Pkcs12KeyType::Iv,
        _ => Pkcs12KeyType::Mac,
    };
    let rounds = i32::try_from(iterations).unwrap();
    match h {
        H::Sha1 => derive_key::<sha1_v010::Sha1>(password, salt, id, rounds, n),
        H::Sha256 => derive_key::<sha2_v010::Sha256>(password, salt, id, rounds, n),
        H::Sha384 => derive_key::<sha2_v010::Sha384>(password, salt, id, rounds, n),
        H::Sha512 => derive_key::<sha2_v010::Sha512>(password, salt, id, rounds, n),
        H::Sha224 => vec![0; n],
    }
}

fn pbkdf2(h: H, password: &[u8], salt: &[u8], iterations: u64, n: usize) -> Vec<u8> {
    let rounds = u32::try_from(iterations).unwrap();
    let mut out = vec![0u8; n];
    match h {
        H::Sha1 => pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password, salt, rounds, &mut out),
        H::Sha256 => pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password, salt, rounds, &mut out),
        H::Sha384 => pbkdf2::pbkdf2_hmac::<sha2::Sha384>(password, salt, rounds, &mut out),
        H::Sha512 => pbkdf2::pbkdf2_hmac::<sha2::Sha512>(password, salt, rounds, &mut out),
        H::Sha224 => {}
    }
    out
}

/// HMAC; a SHA-224 tag is zeros, as the reader must refuse the file before it gets that far.
fn hmac(h: H, key: &[u8], data: &[u8]) -> Vec<u8> {
    fn run<D: hmac::EagerHash>(key: &[u8], data: &[u8]) -> Vec<u8>
    where
        hmac::Hmac<D>: hmac::KeyInit + hmac::Mac,
    {
        let mut m = <hmac::Hmac<D> as hmac::KeyInit>::new_from_slice(key).unwrap();
        m.update(data);
        m.finalize().into_bytes().to_vec()
    }
    match h {
        H::Sha1 => run::<sha1::Sha1>(key, data),
        H::Sha256 => run::<sha2::Sha256>(key, data),
        H::Sha384 => run::<sha2::Sha384>(key, data),
        H::Sha512 => run::<sha2::Sha512>(key, data),
        H::Sha224 => vec![0; 28],
    }
}

/// How a safe or a key bag is encrypted.
#[derive(Clone, Copy, Debug)]
pub enum Enc {
    /// PBES2: PBKDF2 with this PRF, AES-256-CBC. One derivation, cost iterations x blocks of 32.
    Pbes2 { prf: H, iterations: u64 },
    /// `pbeWithSHAAnd3-KeyTripleDES-CBC`: two PKCS #12 derivations, SHA-1, key (2 blocks) and IV.
    Legacy3Des { iterations: u64, legacy_password: bool },
}

/// The AlgorithmIdentifier and the ciphertext of `plain`.
pub fn encrypt(enc: Enc, password: &str, plain: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let salt = random(8);
    match enc {
        Enc::Pbes2 { prf, iterations } => {
            let key = pbkdf2(prf, password.as_bytes(), &salt, iterations, 32);
            let iv = random(16);
            let ct = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv).unwrap().encrypt_padded_vec::<Pkcs7>(plain);
            let kdf = der::algorithm(
                PBKDF2,
                Some(&der::seq(&[&der::octets(&salt), &der::int(iterations), &der::algorithm(prf.hmac_oid(), Some(&der::null()))])),
            );
            let alg = der::algorithm(PBES2, Some(&der::seq(&[&kdf, &der::algorithm(AES256_CBC, Some(&der::octets(&iv)))])));
            (alg, ct)
        }
        Enc::Legacy3Des { iterations, legacy_password } => {
            let pw = bmp(password, legacy_password);
            let key = p12_kdf(H::Sha1, &pw, &salt, 1, iterations, 24);
            let iv = p12_kdf(H::Sha1, &pw, &salt, 2, iterations, 8);
            let ct = cbc::Encryptor::<des::TdesEde3>::new_from_slices(&key, &iv).unwrap().encrypt_padded_vec::<Pkcs7>(plain);
            let alg = der::algorithm(PBE_SHA_3DES, Some(&der::seq(&[&der::octets(&salt), &der::int(iterations)])));
            (alg, ct)
        }
    }
}

/// A SafeBag, with attributes when `attrs` holds any.
pub fn bag(id: &str, value: &[u8], attrs: &[&[u8]]) -> Vec<u8> {
    if attrs.is_empty() {
        der::seq(&[&der::oid(id), &der::explicit(0, value)])
    } else {
        der::seq(&[&der::oid(id), &der::explicit(0, value), &der::tlv(0x31, &attrs.concat())])
    }
}

/// An attribute of an OID no reader knows, holding `value`.
pub fn odd_attribute(value: &[u8]) -> Vec<u8> {
    der::seq(&[&der::oid("1.3.6.1.4.1.99999.1"), &der::tlv(0x31, value)])
}

pub fn key_bag(pkcs8: &[u8]) -> Vec<u8> {
    bag(KEY_BAG, pkcs8, &[])
}

pub fn shrouded_key_bag(enc: Enc, password: &str, pkcs8: &[u8]) -> Vec<u8> {
    let (alg, ct) = encrypt(enc, password, pkcs8);
    bag(SHROUDED_KEY_BAG, &der::seq(&[&alg, &der::octets(&ct)]), &[])
}

/// A CRL bag holding `value` where the CRL would be. The reader counts it and reads no further.
pub fn crl_bag(value: &[u8]) -> Vec<u8> {
    bag(CRL_BAG, &der::seq(&[&der::oid(X509_CRL), &der::explicit(0, value)]), &[])
}

/// A ContentInfo with an unencrypted SafeContents.
pub fn data_safe(bags: &[Vec<u8>]) -> Vec<u8> {
    let bags: Vec<&[u8]> = bags.iter().map(Vec::as_slice).collect();
    der::seq(&[&der::oid(DATA), &der::explicit(0, &der::octets(&der::seq(&bags)))])
}

/// A ContentInfo with a password-encrypted SafeContents, with `unprotected` as the
/// EncryptedData's `unprotectedAttrs [1]` (and version 2) when given.
pub fn encrypted_safe(enc: Enc, password: &str, bags: &[Vec<u8>], unprotected: Option<&[u8]>) -> Vec<u8> {
    let refs: Vec<&[u8]> = bags.iter().map(Vec::as_slice).collect();
    let (alg, ct) = encrypt(enc, password, &der::seq(&refs));
    let eci = der::seq(&[&der::oid(DATA), &alg, &der::tlv(0x80, &ct)]);
    let ed = match unprotected {
        Some(attrs) => der::seq(&[&der::int(2), &eci, &der::tlv(0xA1, attrs)]),
        None => der::seq(&[&der::int(0), &eci]),
    };
    der::seq(&[&der::oid(ENCRYPTED_DATA), &der::explicit(0, &ed)])
}

/// The file's MAC.
#[derive(Clone, Copy, Debug)]
pub enum MacSpec {
    /// HMAC keyed by the PKCS #12 derivation (cost iterations x 1).
    Hmac { hash: H, iterations: u64, legacy_password: bool },
    /// PBMAC1 (RFC 9879); `key_len` None leaves out the keyLength.
    Pbmac1 { prf: H, mac: H, iterations: u64, key_len: Option<usize> },
}

impl MacSpec {
    pub fn hmac(iterations: u64) -> MacSpec {
        MacSpec::Hmac { hash: H::Sha256, iterations, legacy_password: false }
    }
}

/// What a file is made of, past its safes.
#[derive(Default)]
pub struct Extras<'a> {
    /// The parameters of the MAC's digest AlgorithmIdentifier (NULL when None). An HMAC MAC's
    /// parameters are not read.
    pub mac_params: Option<&'a [u8]>,
    /// Elements after MacData in the PFX.
    pub trailing: &'a [Vec<u8>],
}

/// A PFX over `safes`, its MAC made with `password`.
pub fn pfx(safes: &[Vec<u8>], password: &str, mac: MacSpec) -> Vec<u8> {
    pfx_with(safes, password, mac, &Extras::default())
}

pub fn pfx_with(safes: &[Vec<u8>], password: &str, mac: MacSpec, extras: &Extras<'_>) -> Vec<u8> {
    let refs: Vec<&[u8]> = safes.iter().map(Vec::as_slice).collect();
    let auth = der::seq(&refs);
    let salt = random(8);
    let null = der::null();
    let params = extras.mac_params.unwrap_or(&null);
    let mac_data = match mac {
        MacSpec::Hmac { hash, iterations, legacy_password } => {
            let key = p12_kdf(hash, &bmp(password, legacy_password), &salt, 3, iterations, hash.output_len());
            let digest_info = der::seq(&[&der::algorithm(hash.digest_oid(), Some(params)), &der::octets(&hmac(hash, &key, &auth))]);
            der::seq(&[&digest_info, &der::octets(&salt), &der::int(iterations)])
        }
        MacSpec::Pbmac1 { prf, mac, iterations, key_len } => {
            let len = key_len.unwrap_or(32);
            let key = pbkdf2(prf, password.as_bytes(), &salt, iterations, len);
            let prf_alg = der::algorithm(prf.hmac_oid(), Some(&der::null()));
            let kdf_params = match key_len {
                Some(n) => der::seq(&[&der::octets(&salt), &der::int(iterations), &der::int(n as u64), &prf_alg]),
                None => der::seq(&[&der::octets(&salt), &der::int(iterations), &prf_alg]),
            };
            let pbmac1 = der::seq(&[&der::algorithm(PBKDF2, Some(&kdf_params)), &der::algorithm(mac.hmac_oid(), Some(&der::null()))]);
            let digest_info = der::seq(&[&der::algorithm(PBMAC1, Some(&pbmac1)), &der::octets(&hmac(mac, &key, &auth))]);
            der::seq(&[&digest_info, &der::octets(&salt), &der::int(iterations)])
        }
    };
    let mut parts: Vec<&[u8]> = Vec::new();
    let version = der::int(3);
    let auth_safe = der::seq(&[&der::oid(DATA), &der::explicit(0, &der::octets(&auth))]);
    parts.extend([version.as_slice(), auth_safe.as_slice(), mac_data.as_slice()]);
    parts.extend(extras.trailing.iter().map(Vec::as_slice));
    der::seq(&parts)
}

/// `levels` constructed elements, each made by `wrap` around the one before, around `core` (a
/// primitive).
pub fn nested(levels: usize, core: &[u8], wrap: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let mut v = core.to_vec();
    for _ in 0..levels {
        v = wrap(&v);
    }
    v
}

/// A SEQUENCE in BER's indefinite length form.
pub fn indefinite_seq(body: &[u8]) -> Vec<u8> {
    let mut v = vec![0x30, 0x80];
    v.extend_from_slice(body);
    v.extend([0, 0]);
    v
}

/// A BER constructed OCTET STRING holding `body` as its one segment.
pub fn constructed_string(body: &[u8]) -> Vec<u8> {
    der::tlv(0x24, body)
}
