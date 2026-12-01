//! The strict PKCS #12 reader against files made by OpenSSL 3 (tests/data/README.md), checked
//! against what the lenient reader makes of the same files (feature `formats`).

use craft_pkcs7::der::{self, Tlv};
use craft_pkcs7::pkcs12;
use craft_pkcs7::pkcs12_strict::{CipherKind, Hash, KdfKind, MacKind, StrictError, StrictLimits, open_strict};

fn data(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn strict(bytes: &[u8], password: &str) -> Result<craft_pkcs7::pkcs12_strict::StrictContents, StrictError> {
    open_strict(bytes, password, &StrictLimits::default(), &|| false)
}

#[test]
fn reads_every_openssl_flavour_and_agrees_with_the_lenient_reader() {
    for (file, algorithm, mac, bits) in [
        ("rsa-aes.p12", "1.2.840.113549.1.1.1", MacKind::Pkcs12Hmac(Hash::Sha256), Some(2048)),
        ("rsa-legacy.p12", "1.2.840.113549.1.1.1", MacKind::Pkcs12Hmac(Hash::Sha1), Some(2048)),
        ("ec-p256.p12", "1.2.840.10045.2.1", MacKind::Pkcs12Hmac(Hash::Sha256), None),
        ("ec-legacy.p12", "1.2.840.10045.2.1", MacKind::Pkcs12Hmac(Hash::Sha1), None),
        ("ec-p384.p12", "1.2.840.10045.2.1", MacKind::Pkcs12Hmac(Hash::Sha1), None),
        ("chain.p12", "1.2.840.113549.1.1.1", MacKind::Pkcs12Hmac(Hash::Sha256), Some(2048)),
    ] {
        let bytes = data(file);
        let got = strict(&bytes, "test").unwrap_or_else(|e| panic!("{file}: {e}"));
        let lenient = pkcs12::open(&bytes, "test").unwrap();
        assert_eq!(got.key.pkcs8.as_slice(), lenient.key.pkcs8(), "{file}: the same key");
        assert_eq!(got.key.algorithm, algorithm, "{file}");
        assert_eq!(got.key.rsa_modulus_bits, bits, "{file}");
        assert!(got.key.stored_encrypted);
        assert_eq!(got.protection.mac, mac, "{file}");
        assert!(got.certificates.iter().any(|c| c.der == lenient.certificate.raw), "{file}: the certificate is there");
        assert_eq!(got.certificates.len(), 1 + lenient.chain.len(), "{file}");
        assert!(!got.protection.ber_used && !got.protection.legacy_password_conversion);
        // The cost is the sum of the derivations, each charged iterations times blocks.
        assert_eq!(got.protection.total_cost, got.protection.derivations.iter().map(|d| d.cost).sum::<u64>());
        assert!(matches!(strict(&bytes, "nope"), Err(StrictError::WrongPasswordOrDamaged)), "{file}");
    }
    let curve = strict(&data("ec-p384.p12"), "test").unwrap().key.curve;
    assert_eq!(curve.as_deref(), Some("1.3.132.0.34"));
    assert_eq!(strict(&data("rsa-aes.p12"), "test").unwrap().certificates[0].friendly_name.as_deref(), Some("Test Signer RSA"));
}

#[test]
fn reports_what_protected_the_file() {
    let aes = strict(&data("rsa-aes.p12"), "test").unwrap().protection;
    assert!(aes.schemes.iter().all(|s| s.pbes2 && s.cipher == CipherKind::Aes256Cbc && matches!(s.kdf, KdfKind::Pbkdf2(Hash::Sha256))));
    let legacy = strict(&data("rsa-legacy.p12"), "test").unwrap().protection;
    assert!(legacy.schemes.iter().any(|s| !s.pbes2 && s.cipher == CipherKind::LegacyDesEde3));
    assert!(legacy.schemes.iter().any(|s| !s.pbes2 && s.cipher == CipherKind::LegacyRc2_40));
    // A legacy scheme takes two derivations (key, IV) and a 24-byte key from SHA-1 is two blocks.
    let key = legacy.derivations.iter().find(|d| d.output_len == 24).unwrap();
    assert_eq!((key.blocks, key.cost), (2, 2 * key.iterations));
    assert!(legacy.derivations.len() >= 5, "MAC, then key and IV for each of the safes and the key bag");
}

/// The one test here that runs production-strength derivations: the library's own writer.
#[test]
fn a_file_the_library_writes_opens_strictly() {
    let id = pkcs12::open(&data("ec-p256.p12"), "test").unwrap();
    let file = pkcs12::write(&id, "s3cret-pass").unwrap();
    let got = strict(&file, "s3cret-pass").unwrap();
    assert_eq!(got.key.pkcs8.as_slice(), id.key.pkcs8());
    // The writer's 600,000 rounds, three derivations: inside the default limits.
    assert_eq!(got.protection.derivations.len(), 3);
    assert_eq!(got.protection.total_cost, 3 * 600_000);
}

fn indefinite(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag, 0x80];
    v.extend_from_slice(body);
    v.extend([0, 0]);
    v
}

fn segmented(bytes: &[u8]) -> Vec<u8> {
    let parts: Vec<u8> = bytes.chunks(64).flat_map(der::octets).collect();
    indefinite(0x24, &parts)
}

/// The outer layers in the form Windows writes them: indefinite lengths, and the AuthenticatedSafe
/// in segments. The MAC still covers the same octets.
fn as_windows_writes_it(der: &[u8]) -> Vec<u8> {
    let pfx = Tlv::parse_all(der).unwrap().children().unwrap();
    let auth = pfx[1].children().unwrap();
    let content = auth[1].inner().unwrap().value.to_vec();
    let zero = indefinite(0xA0, &segmented(&content));
    let mut body = pfx[0].raw.to_vec();
    body.extend(indefinite(0x30, &[auth[0].raw, zero.as_slice()].concat()));
    body.extend_from_slice(pfx[2].raw);
    indefinite(0x30, &body)
}

#[test]
fn reads_ber_and_says_so() {
    for file in ["rsa-aes.p12", "rsa-legacy.p12", "chain.p12"] {
        let bytes = data(file);
        let want = strict(&bytes, "test").unwrap();
        let ber = as_windows_writes_it(&bytes);
        let got = strict(&ber, "test").unwrap_or_else(|e| panic!("{file}: {e}"));
        assert!(got.protection.ber_used, "{file}");
        assert!(!want.protection.ber_used, "{file}");
        assert_eq!(got.key.pkcs8.as_slice(), want.key.pkcs8.as_slice());
        assert_eq!(got.certificates.len(), want.certificates.len());
        assert!(matches!(strict(&ber, "nope"), Err(StrictError::WrongPasswordOrDamaged)));
    }
}

#[test]
fn limits_are_charged_and_cancel_is_honoured() {
    let bytes = data("rsa-legacy.p12");
    let ok = strict(&bytes, "test").unwrap();
    let n = ok.protection.derivations.len();
    // One derivation fewer than the file needs.
    let fewer = StrictLimits { max_derivations: n - 1, ..StrictLimits::default() };
    assert!(matches!(open_strict(&bytes, "test", &fewer, &|| false), Err(StrictError::TooExpensive)));
    let exact = StrictLimits { max_derivations: n, ..StrictLimits::default() };
    assert!(open_strict(&bytes, "test", &exact, &|| false).is_ok());
    // Total cost, by one.
    let cost = ok.protection.total_cost;
    let less = StrictLimits { max_total_cost: cost - 1, ..StrictLimits::default() };
    assert!(matches!(open_strict(&bytes, "test", &less, &|| false), Err(StrictError::TooExpensive)));
    let same = StrictLimits { max_total_cost: cost, ..StrictLimits::default() };
    assert!(open_strict(&bytes, "test", &same, &|| false).is_ok());
    // Iterations per derivation.
    let top = ok.protection.derivations.iter().map(|d| d.iterations).max().unwrap();
    let low = StrictLimits { max_iterations: top - 1, ..StrictLimits::default() };
    assert!(matches!(open_strict(&bytes, "test", &low, &|| false), Err(StrictError::TooExpensive)));
    // Cancelled between derivations: the call count says when it stopped.
    let calls = std::cell::Cell::new(0usize);
    let stop_at_third = || {
        calls.set(calls.get() + 1);
        calls.get() == 3
    };
    assert!(matches!(strict_with(&bytes, &stop_at_third), Err(StrictError::Cancelled)));
    assert_eq!(calls.get(), 3, "nothing ran after the cancel");
}

fn strict_with(bytes: &[u8], cancel: &dyn Fn() -> bool) -> Result<craft_pkcs7::pkcs12_strict::StrictContents, StrictError> {
    open_strict(bytes, "test", &StrictLimits::default(), cancel)
}

#[test]
fn the_decoded_data_budget_counts_the_buffers() {
    let bytes = data("chain.p12");
    let limits = StrictLimits { max_decoded_bytes: 512, ..StrictLimits::default() };
    assert!(matches!(open_strict(&bytes, "test", &limits, &|| false), Err(StrictError::DecodedDataBudget)));
}

#[test]
fn a_file_with_no_mac_is_refused_even_when_the_password_would_decrypt_it() {
    // `deep` Windows files drop the MAC; here the same by hand.
    let bytes = data("rsa-aes.p12");
    let pfx = Tlv::parse_all(&bytes).unwrap().children().unwrap();
    let no_mac = der::seq(&[pfx[0].raw, pfx[1].raw]);
    assert!(matches!(strict(&no_mac, "test"), Err(StrictError::NoMac)));
    assert!(pkcs12::open(&no_mac, "test").is_ok(), "the lenient reader opens it");
}

#[test]
fn a_non_bmp_password_is_just_another_password() {
    assert!(matches!(strict(&data("rsa-aes.p12"), "p\u{10348}ss"), Err(StrictError::WrongPasswordOrDamaged)));
}

#[test]
fn hostile_bytes_never_panic() {
    let bytes = data("chain.p12");
    for cut in (0..bytes.len()).step_by(7) {
        let _ = strict(&bytes[..cut], "test");
    }
    for i in (0..bytes.len()).step_by(3) {
        let mut b = bytes.clone();
        b[i] ^= 0xFF;
        let _ = strict(&b, "test");
    }
}
