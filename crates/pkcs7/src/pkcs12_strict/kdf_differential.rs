//! The PKCS #12 key derivation (RFC 7292 Appendix B.2) against a second implementation,
//! RustCrypto's stable `pkcs12` 0.1.0 (`kdf::derive_key`, a dev-dependency only). Both take the
//! password as bytes, so the grid also covers what the reader feeds it: BMPStrings with surrogate
//! pairs, the legacy byte-per-character conversion, and no bytes at all.
//!
//! The grid is S-01's: 4 hashes, 8 passwords, 7 salts, ids 1 to 3, rounds 1, 2, 3, 100 and 2048,
//! and 11 output lengths across one and several hash outputs. The default run takes every hash,
//! id, round count and length, with the passwords and salts in rotation, so each of them is
//! used too; the whole grid (36,960 cases) is `full_grid`, ignored by default for its time in a
//! debug build.

use super::{Hash, pkcs12_kdf};
use rustcrypto_pkcs12::kdf::{Pkcs12KeyType, derive_key};

const HASHES: [Hash; 4] = [Hash::Sha1, Hash::Sha256, Hash::Sha384, Hash::Sha512];
const IDS: [u8; 3] = [1, 2, 3];
const ROUNDS: [u32; 5] = [1, 2, 3, 100, 2048];
const LENGTHS: [usize; 11] = [1, 5, 8, 20, 21, 24, 32, 33, 64, 65, 100];

fn passwords() -> [String; 8] {
    ["", "a", "smeg", "queeg", "p\u{e4}ss", "\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}", "\u{5bc6}\u{7801}", &"x".repeat(200)].map(String::from)
}

fn salts() -> [Vec<u8>; 7] {
    [vec![], vec![7], (1..=8).collect(), (1..=20).collect(), (0..64).collect(), (0..65).collect(), (0..130).collect()]
}

/// A BMPString with its NUL terminator, as RFC 7292 B.1 has it.
fn bmp(password: &str) -> Vec<u8> {
    password.encode_utf16().flat_map(u16::to_be_bytes).chain([0, 0]).collect()
}

fn theirs(hash: Hash, password: &[u8], salt: &[u8], id: u8, rounds: u32, n: usize) -> Vec<u8> {
    let id = match id {
        1 => Pkcs12KeyType::EncryptionKey,
        2 => Pkcs12KeyType::Iv,
        _ => Pkcs12KeyType::Mac,
    };
    let rounds = i32::try_from(rounds).unwrap();
    match hash {
        Hash::Sha1 => derive_key::<sha1_v010::Sha1>(password, salt, id, rounds, n),
        Hash::Sha256 => derive_key::<sha2_v010::Sha256>(password, salt, id, rounds, n),
        Hash::Sha384 => derive_key::<sha2_v010::Sha384>(password, salt, id, rounds, n),
        Hash::Sha512 => derive_key::<sha2_v010::Sha512>(password, salt, id, rounds, n),
    }
}

fn agree(hash: Hash, password: &[u8], salt: &[u8], id: u8, rounds: u32, n: usize) {
    let ours = pkcs12_kdf(hash, password, salt, id, rounds, n).unwrap();
    let want = theirs(hash, password, salt, id, rounds, n);
    assert_eq!(ours.as_slice(), want.as_slice(), "{hash:?}, password {password:02x?}, salt of {}, id {id}, {rounds} rounds, {n} bytes", salt.len());
}

#[test]
fn agrees_with_rustcrypto_over_the_grid_in_rotation() {
    let (passwords, salts) = (passwords(), salts());
    let (mut used_pw, mut used_salt) = ([false; 8], [false; 7]);
    let mut k = 0usize;
    for hash in HASHES {
        for id in IDS {
            for rounds in ROUNDS {
                for n in LENGTHS {
                    let (p, s) = (k % passwords.len(), k % salts.len());
                    used_pw[p] = true;
                    used_salt[s] = true;
                    agree(hash, &bmp(&passwords[p]), &salts[s], id, rounds, n);
                    k += 1;
                }
            }
        }
    }
    assert!(used_pw.iter().chain(&used_salt).all(|u| *u), "the rotation reaches every password and salt");
}

#[test]
fn agrees_on_the_password_forms_the_reader_makes() {
    let salt: Vec<u8> = (1..=20).collect();
    // A character outside the BMP is a surrogate pair; the legacy conversion is a byte per
    // character; and zero bytes (not even a terminator) are a legal input.
    let legacy: Vec<u8> = "p\u{e4}ss".bytes().flat_map(|b| [0, b]).chain([0, 0]).collect();
    for password in [bmp("pw\u{1F600}"), bmp("\u{10348}"), legacy, Vec::new()] {
        for hash in HASHES {
            for n in [20, 24, 64, 100] {
                agree(hash, &password, &salt, 3, 3, n);
            }
        }
    }
}

#[test]
#[ignore = "36,960 cases, minutes in a debug build; run with --ignored"]
fn full_grid() {
    let (passwords, salts) = (passwords(), salts());
    for hash in HASHES {
        for password in &passwords {
            let password = bmp(password);
            for salt in &salts {
                for id in IDS {
                    for rounds in ROUNDS {
                        for n in LENGTHS {
                            agree(hash, &password, salt, id, rounds, n);
                        }
                    }
                }
            }
        }
    }
}
