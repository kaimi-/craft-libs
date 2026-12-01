//! The reader's rules on files made while the tests run: password encodings, PBMAC1, the
//! derivation budget and nesting. Iteration counts are small; the budget's boundaries are tested
//! with limits scaled down in proportion, not with production-strength derivations.

use std::cell::Cell;

use craft_pkcs7::der::{self, Tlv};
use craft_pkcs7::pkcs12_strict::{Hash, MacKind, Purpose, StrictContents, StrictError, StrictLimits, open_strict};

use crate::generate::{self as g, Enc, Extras, H, MacSpec};

fn open(bytes: &[u8], password: &str) -> Result<StrictContents, StrictError> {
    open_strict(bytes, password, &StrictLimits::default(), &|| false)
}

/// Opens with `limits`, counting how often `cancel` was asked: once before each derivation.
fn open_counting(bytes: &[u8], password: &str, limits: &StrictLimits) -> (Result<StrictContents, StrictError>, usize) {
    let asked = Cell::new(0usize);
    let cancel = || {
        asked.set(asked.get() + 1);
        false
    };
    let r = open_strict(bytes, password, limits, &cancel);
    (r, asked.get())
}

const PBES2: Enc = Enc::Pbes2 { prf: H::Sha256, iterations: 10 };

/// A file with its key in an encrypted safe, under `mac`.
fn simple(password: &str, mac: MacSpec) -> Vec<u8> {
    g::pfx(&[g::encrypted_safe(PBES2, password, &[g::key_bag(&g::ed25519_key())], None)], password, mac)
}

// ---------------------------------------------------------------------------------------------
// D2: passwords.

#[test]
fn non_bmp_password_uses_surrogate_pairs() {
    let password = "pw\u{1F600}";
    // The PKCS #12 derivation everywhere: the HMAC MAC and a legacy 3DES key bag.
    let key = g::shrouded_key_bag(Enc::Legacy3Des { iterations: 10, legacy_password: false }, password, &g::ed25519_key());
    let file = g::pfx(&[g::data_safe(&[key])], password, MacSpec::hmac(10));
    let got = open(&file, password).unwrap_or_else(|e| panic!("{e}"));
    assert!(!got.protection.legacy_password_conversion);
    assert!(matches!(open(&file, "pw"), Err(StrictError::WrongPasswordOrDamaged)));
    assert!(matches!(open(&file, "pw\u{1F601}"), Err(StrictError::WrongPasswordOrDamaged)));
}

#[test]
fn password_is_not_normalised() {
    let (nfc, nfd) = ("caf\u{e9}", "cafe\u{301}");
    let pbmac1 = MacSpec::Pbmac1 { prf: H::Sha256, mac: H::Sha256, iterations: 10, key_len: Some(32) };
    for mac in [MacSpec::hmac(10), pbmac1] {
        let file = simple(nfc, mac);
        assert!(open(&file, nfc).is_ok(), "{mac:?}");
        for other in [nfd, "caf\u{e9} ", " caf\u{e9}", "CAF\u{c9}"] {
            assert!(matches!(open(&file, other), Err(StrictError::WrongPasswordOrDamaged)), "{mac:?}: {other:?}");
        }
    }
}

#[test]
fn legacy_retry_shares_the_budget() {
    // A MAC made with each UTF-8 byte as one character, as older OpenSSL versions did.
    let password = "p\u{e4}ss";
    let mac = MacSpec::Hmac { hash: H::Sha256, iterations: 100, legacy_password: true };
    let file =
        g::pfx(&[g::encrypted_safe(Enc::Pbes2 { prf: H::Sha256, iterations: 100 }, password, &[g::key_bag(&g::ed25519_key())], None)], password, mac);
    let got = open(&file, password).unwrap();
    assert!(got.protection.legacy_password_conversion);
    let purposes: Vec<Purpose> = got.protection.derivations.iter().map(|d| d.purpose).collect();
    assert_eq!(purposes, [Purpose::Mac, Purpose::MacRetry, Purpose::Key]);
    // The budget runs out in the retry: the first attempt fits, the second would not.
    let one_and_a_half = StrictLimits { max_total_cost: 150, ..StrictLimits::default() };
    let (r, asked) = open_counting(&file, password, &one_and_a_half);
    assert!(matches!(r, Err(StrictError::TooExpensive)), "{r:?}");
    assert_eq!(asked, 1, "refused before the retry ran");
    // The retry's cost stays charged: what remains after it is too little for the key.
    let short = StrictLimits { max_total_cost: got.protection.total_cost - 1, ..StrictLimits::default() };
    assert!(matches!(open_counting(&file, password, &short).0, Err(StrictError::TooExpensive)));
}

// ---------------------------------------------------------------------------------------------
// D3: PBMAC1.

fn pbmac1(prf: H, mac: H, key_len: Option<usize>) -> Vec<u8> {
    simple("pw", MacSpec::Pbmac1 { prf, mac, iterations: 10, key_len })
}

#[test]
fn pbmac1_sha1_is_reported() {
    let got = open(&pbmac1(H::Sha1, H::Sha256, Some(20)), "pw").unwrap();
    assert_eq!(got.protection.mac, MacKind::Pbmac1 { prf: Hash::Sha1, mac: Hash::Sha256, key_len: 20 });
    let got = open(&pbmac1(H::Sha256, H::Sha1, Some(32)), "pw").unwrap();
    assert_eq!(got.protection.mac, MacKind::Pbmac1 { prf: Hash::Sha256, mac: Hash::Sha1, key_len: 32 });
    assert!(matches!(open(&pbmac1(H::Sha1, H::Sha1, Some(20)), "nope"), Err(StrictError::WrongPasswordOrDamaged)));
}

#[test]
fn pbmac1_key_len_bounds() {
    for len in [19, 65] {
        assert!(matches!(open(&pbmac1(H::Sha256, H::Sha256, Some(len)), "pw"), Err(StrictError::Pbmac1Malformed)), "{len}");
    }
    assert!(matches!(open(&pbmac1(H::Sha256, H::Sha256, None), "pw"), Err(StrictError::Pbmac1Malformed)));
    for len in [20, 64] {
        let got = open(&pbmac1(H::Sha256, H::Sha256, Some(len)), "pw").unwrap_or_else(|e| panic!("{len}: {e}"));
        // The MAC key is charged by its declared length: 64 bytes of SHA-256 are two blocks.
        let mac = got.protection.derivations[0];
        assert_eq!((mac.purpose, mac.output_len, mac.blocks), (Purpose::Mac, len, len.div_ceil(32) as u64));
    }
    // A caller's narrower range is honoured.
    let narrow = StrictLimits { pbmac1_key_len: 32..=32, ..StrictLimits::default() };
    assert!(matches!(open_strict(&pbmac1(H::Sha256, H::Sha256, Some(20)), "pw", &narrow, &|| false), Err(StrictError::Pbmac1Malformed)));
}

#[test]
fn pbmac1_checks_prf_and_mac() {
    for (prf, mac) in [(H::Sha224, H::Sha256), (H::Sha256, H::Sha224)] {
        match open(&pbmac1(prf, mac, Some(32)), "pw") {
            Err(StrictError::UnsupportedMac { oid }) => assert_eq!(oid, "1.2.840.113549.2.8", "{prf:?}, {mac:?}"),
            other => panic!("{prf:?}, {mac:?}: {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// D1: the derivation budget, scaled down a thousandfold: 10 derivations and a total of 4,000.

#[test]
fn default_limits_are_ten_derivations_and_four_million() {
    let d = StrictLimits::default();
    assert_eq!((d.max_derivations, d.max_total_cost, d.max_nesting, d.pbmac1_key_len), (10, 4_000_000, 32, 20..=64));
}

/// The MAC and one PBES2 safe per entry of `safes`, each with its iterations; the key is in the
/// first. Each derivation is one block of SHA-256, so it costs its iterations.
fn budget_file(mac_iterations: u64, safes: &[u64]) -> Vec<u8> {
    let safes: Vec<Vec<u8>> = safes
        .iter()
        .enumerate()
        .map(|(i, it)| {
            let bags = if i == 0 { vec![g::key_bag(&g::ed25519_key())] } else { Vec::new() };
            g::encrypted_safe(Enc::Pbes2 { prf: H::Sha256, iterations: *it }, "pw", &bags, None)
        })
        .collect();
    g::pfx(&safes, "pw", MacSpec::hmac(mac_iterations))
}

#[test]
fn ten_derivations_and_four_million_pass() {
    let scaled = StrictLimits { max_total_cost: 4_000, ..StrictLimits::default() };
    assert_eq!(scaled.max_derivations, 10);
    // 10 derivations costing exactly the total.
    let (r, asked) = open_counting(&budget_file(400, &[400; 9]), "pw", &scaled);
    let got = r.unwrap();
    assert_eq!((got.protection.derivations.len(), got.protection.total_cost, asked), (10, 4_000, 10));
    // 11 derivations, well inside the total: refused before the eleventh runs.
    let (r, asked) = open_counting(&budget_file(300, &[300; 10]), "pw", &scaled);
    assert!(matches!(r, Err(StrictError::TooExpensive)), "{r:?}");
    assert_eq!(asked, 10);
    // A total of 4,001: refused before the derivation that would pass it.
    let mut over = [400; 9];
    over[8] = 401;
    let (r, asked) = open_counting(&budget_file(400, &over), "pw", &scaled);
    assert!(matches!(r, Err(StrictError::TooExpensive)), "{r:?}");
    assert_eq!(asked, 9);
}

// ---------------------------------------------------------------------------------------------
// D4: nesting. The outer SEQUENCE is level 1; each test names the levels its nesting sits under,
// so `deep(k)` reaches level `under + k`. 32 opens, 33 is refused.

fn deep(levels: usize) -> Vec<u8> {
    g::nested(levels, &der::null(), |b| der::seq(&[b]))
}

fn opens_at_32_and_not_33(under: usize, file: impl Fn(usize) -> Vec<u8>) {
    let at = |depth: usize| open(&file(depth - under), "pw");
    let ok = at(32);
    assert!(ok.is_ok(), "32 levels: {ok:?}");
    let refused = at(33);
    assert!(matches!(refused, Err(StrictError::TooDeep)), "33 levels: {refused:?}");
}

/// A good file with `params` as the parameters of the MAC's digest algorithm, which an HMAC MAC
/// does not read: PFX (1), MacData (2), DigestInfo (3), AlgorithmIdentifier (4).
fn with_mac_params(params: &[u8]) -> Vec<u8> {
    let safes = [g::encrypted_safe(PBES2, "pw", &[g::key_bag(&g::ed25519_key())], None)];
    g::pfx_with(&safes, "pw", MacSpec::hmac(10), &Extras { mac_params: Some(params), ..Extras::default() })
}

#[test]
fn nesting_in_der() {
    opens_at_32_and_not_33(4, |k| with_mac_params(&deep(k)));
}

#[test]
fn nesting_in_ber_with_indefinite_lengths() {
    let indefinite = |k: usize| {
        let file = with_mac_params(&g::nested(k, &der::null(), g::indefinite_seq));
        // The PFX itself indefinite too.
        g::indefinite_seq(Tlv::parse_ber(&file).unwrap().0.value)
    };
    let file = indefinite(1);
    assert!(open(&file, "pw").unwrap().protection.ber_used);
    opens_at_32_and_not_33(4, indefinite);
}

#[test]
fn nesting_in_nested_ber_constructed_strings() {
    // Each constructed OCTET STRING is a level while its segments are read.
    opens_at_32_and_not_33(4, |k| with_mac_params(&g::nested(k, &der::octets(b"x"), g::constructed_string)));
}

/// The AuthenticatedSafe in the form Windows writes it: indefinite lengths, and its OCTET STRING
/// in segments. The MAC covers the same octets.
fn as_ber(file: &[u8]) -> Vec<u8> {
    let pfx = Tlv::parse_all(file).unwrap().children().unwrap();
    let auth = pfx[1].children().unwrap();
    let content = auth[1].inner().unwrap().value.to_vec();
    let segments: Vec<u8> = content.chunks(100).flat_map(der::octets).collect();
    let mut string = vec![0x24, 0x80];
    string.extend(segments);
    string.extend([0, 0]);
    let mut zero = vec![0xA0, 0x80];
    zero.extend(string);
    zero.extend([0, 0]);
    let mut body = pfx[0].raw.to_vec();
    body.extend(g::indefinite_seq(&[auth[0].raw, zero.as_slice()].concat()));
    body.extend_from_slice(pfx[2].raw);
    g::indefinite_seq(&body)
}

#[test]
fn nesting_inside_the_embedded_authenticated_safe() {
    // The EncryptedData's unprotected attributes, which the reader does not read: AuthenticatedSafe
    // (4, continuing below the PFX, its ContentInfo and `[0]`), ContentInfo (5), `[0]` (6),
    // EncryptedData (7), `[1]` (8), Attribute (9), its SET (10).
    let file = |k: usize| {
        let attrs = g::odd_attribute(&deep(k));
        let safe = g::encrypted_safe(PBES2, "pw", &[g::key_bag(&g::ed25519_key())], Some(&attrs));
        g::pfx(&[safe], "pw", MacSpec::hmac(10))
    };
    opens_at_32_and_not_33(10, file);
    // The same when the AuthenticatedSafe's OCTET STRING is written in segments: the encoding
    // does not move the document.
    opens_at_32_and_not_33(10, |k| as_ber(&file(k)));
    // A plain safe's SafeContents continues below its OCTET STRING too: SafeContents (7), SafeBag
    // (8), `[0]` (9), CRLBag (10), `[0]` (11).
    let crl = |k: usize| {
        let safes = [g::encrypted_safe(PBES2, "pw", &[g::key_bag(&g::ed25519_key())], None), g::data_safe(&[g::crl_bag(&deep(k))])];
        g::pfx(&safes, "pw", MacSpec::hmac(10))
    };
    opens_at_32_and_not_33(11, crl);
}

#[test]
fn nesting_inside_a_decrypted_safe() {
    // An attribute of the key bag: SafeContents (9, continuing below AuthenticatedSafe,
    // ContentInfo, `[0]`, EncryptedData and EncryptedContentInfo), SafeBag (10), its attributes
    // (11), Attribute (12), its SET (13).
    let file = |k: usize| {
        let attr = g::odd_attribute(&deep(k));
        let bag = g::bag(g::KEY_BAG, &g::ed25519_key(), &[&attr]);
        g::pfx(&[g::encrypted_safe(PBES2, "pw", &[bag], None)], "pw", MacSpec::hmac(10))
    };
    opens_at_32_and_not_33(13, file);
}

#[test]
fn siblings_do_not_add_up() {
    // 10,000 constructed elements side by side at level 2, after the MacData.
    let siblings: Vec<Vec<u8>> = (0..10_000).map(|_| der::seq(&[])).collect();
    let safes = [g::encrypted_safe(PBES2, "pw", &[g::key_bag(&g::ed25519_key())], None)];
    let file = g::pfx_with(&safes, "pw", MacSpec::hmac(10), &Extras { trailing: &siblings, ..Extras::default() });
    let r = open(&file, "pw");
    assert!(r.is_ok(), "{r:?}");
}

#[test]
fn unprotected_attributes_need_encrypted_data_version_2() {
    let attrs = g::odd_attribute(&der::null());
    let safe = g::encrypted_safe(PBES2, "pw", &[g::key_bag(&g::ed25519_key())], Some(&attrs));
    assert!(open(&g::pfx(std::slice::from_ref(&safe), "pw", MacSpec::hmac(10)), "pw").is_ok());
    // The same safe with its version changed: 0 with attributes, and 1, are refused.
    let version_2 = der::int(2);
    let at = safe.windows(version_2.len()).position(|w| w == version_2.as_slice()).unwrap();
    for version in [0u8, 1] {
        let mut bad = safe.clone();
        bad[at + 2] = version;
        let r = open(&g::pfx(&[bad], "pw", MacSpec::hmac(10)), "pw");
        assert!(matches!(r, Err(StrictError::Malformed(_))), "version {version}: {r:?}");
    }
    // Version 2 without attributes is refused too.
    let plain = g::encrypted_safe(PBES2, "pw", &[g::key_bag(&g::ed25519_key())], None);
    let version_0 = der::int(0);
    let at = plain.windows(version_0.len()).position(|w| w == version_0.as_slice()).unwrap();
    let mut bad = plain;
    bad[at + 2] = 2;
    assert!(matches!(open(&g::pfx(&[bad], "pw", MacSpec::hmac(10)), "pw"), Err(StrictError::Malformed(_))));
}
