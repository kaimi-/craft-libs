//! A seeded mutation fuzzer (S-01's): bit flips, byte sets, truncations, length bytes, splices
//! and insertions over files made at the start of the run, with a fixed number of cases. No case
//! may panic, and whatever opens stays inside the limits it was opened with.

use craft_pkcs7::der::Tlv;
use craft_pkcs7::pkcs12_strict::{StrictLimits, open_strict};

use crate::generate::{self as g, Enc, H, MacSpec};

const CASES_PER_SEED: usize = 600;

fn seeds() -> Vec<Vec<u8>> {
    let key = g::ed25519_key();
    let pbes2 = Enc::Pbes2 { prf: H::Sha256, iterations: 3 };
    let legacy = Enc::Legacy3Des { iterations: 3, legacy_password: false };
    let plain = g::pfx(
        &[g::encrypted_safe(pbes2, "pw", &[g::key_bag(&key)], None)],
        "pw",
        MacSpec::Hmac { hash: H::Sha384, iterations: 3, legacy_password: false },
    );
    let ber = {
        let pfx = Tlv::parse_all(&plain).unwrap();
        g::indefinite_seq(pfx.value)
    };
    vec![
        plain,
        ber,
        g::pfx(
            &[g::data_safe(&[g::shrouded_key_bag(legacy, "pw", &key), g::crl_bag(&[0x05, 0x00])])],
            "pw",
            MacSpec::Hmac { hash: H::Sha1, iterations: 3, legacy_password: false },
        ),
        g::pfx(
            &[g::encrypted_safe(pbes2, "pw", &[g::key_bag(&key)], None)],
            "pw",
            MacSpec::Pbmac1 { prf: H::Sha256, mac: H::Sha512, iterations: 3, key_len: Some(64) },
        ),
    ]
}

/// xorshift64, so a failing case can be found again by its number.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

fn mutate(rng: &mut Rng, mut m: Vec<u8>) -> Vec<u8> {
    if m.is_empty() {
        return m;
    }
    match rng.next() % 6 {
        0 => {
            let i = rng.below(m.len());
            m[i] ^= 1 << (rng.next() % 8);
        }
        1 => {
            let i = rng.below(m.len());
            m[i] = rng.next() as u8;
        }
        2 => m.truncate(rng.below(m.len())),
        3 => {
            // A length byte, right after a SEQUENCE, OCTET STRING, `[0]` or SET tag.
            let at: Vec<usize> = (0..m.len() - 1).filter(|i| matches!(m[*i], 0x30 | 0x04 | 0xA0 | 0x31)).collect();
            if !at.is_empty() {
                let i = at[rng.below(at.len())] + 1;
                m[i] = [0x80, 0x81, 0x82, 0xFF, 0x00, 0x7F][rng.below(6)];
            }
        }
        4 => {
            let (a, b) = (rng.below(m.len()), rng.below(m.len()));
            let len = rng.below(64).min(m.len() - a.max(b));
            let chunk = m[a..a + len].to_vec();
            m.splice(b..b + len, chunk);
        }
        _ => {
            let at = rng.below(m.len());
            let extra: Vec<u8> = (0..rng.below(32)).map(|_| rng.next() as u8).collect();
            m.splice(at..at, extra);
        }
    }
    m
}

#[test]
fn mutated_files_never_panic_and_stay_inside_the_limits() {
    // Tight limits keep a mutated iteration count cheap; the checks are the same.
    let limits = StrictLimits { max_total_cost: 50_000, max_iterations: 50_000, ..StrictLimits::default() };
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut opened, mut cases) = (0usize, 0usize);
    for (s, seed) in seeds().iter().enumerate() {
        assert!(open_strict(seed, "pw", &limits, &|| false).is_ok(), "seed {s} opens");
        for _ in 0..CASES_PER_SEED {
            let m = mutate(&mut rng, seed.clone());
            let case = cases;
            cases += 1;
            let r = std::panic::catch_unwind(|| open_strict(&m, "pw", &limits, &|| false));
            let Ok(r) = r else { panic!("case {case} (seed {s}) panicked") };
            let Ok(c) = r else { continue };
            opened += 1;
            let p = &c.protection;
            assert!(p.derivations.len() <= limits.max_derivations, "case {case}");
            assert!(p.total_cost <= limits.max_total_cost, "case {case}");
            assert_eq!(p.total_cost, p.derivations.iter().map(|d| d.cost).sum::<u64>(), "case {case}");
            assert!(p.derivations.iter().all(|d| d.iterations <= limits.max_iterations), "case {case}");
            assert!(c.inventory.safes.len() <= limits.max_safes, "case {case}");
            let bags = c.inventory.key_bags + c.inventory.shrouded_key_bags + c.inventory.cert_bags + c.inventory.crl_bags;
            assert!(bags <= limits.max_bags, "case {case}");
        }
    }
    assert_eq!(cases, 4 * CASES_PER_SEED);
    // Most mutations break the file; some touch only bytes the MAC does not cover.
    assert!(opened < cases);
}
