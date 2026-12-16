use craft_sign::{KeyTextError, PublicKey};

use crate::support::{KEY_B64, constant_key};

#[test]
fn the_fingerprint_of_a_fixed_key_is_a_fixed_text() {
    // The key is the bytes 0x00..0x1f. Expected answer, computed in a shell and not by this
    // crate: `python3 -c 'import sys;sys.stdout.buffer.write(bytes(range(32)))' > k.bin;
    // (printf 'ed25519\0'; cat k.bin) | sha256sum` gives
    // 6c9a98e60055e4d14e5d591d6b7c1104f6075574a5fc763571c39bb31735b54f; the text is its first
    // 16 bytes in groups of four digits.
    let fp = PublicKey::from_bytes(constant_key()).fingerprint();
    assert_eq!(fp.to_string(), "6c9a 98e6 0055 e4d1 4e5d 591d 6b7c 1104");
    assert_eq!(fp.as_bytes()[..4], [0x6c, 0x9a, 0x98, 0xe6], "the first bytes of the whole digest");
}

#[test]
fn a_keys_text_form_carries_the_algorithm() {
    let key = PublicKey::from_bytes(constant_key());
    assert_eq!(key.to_text(), format!("ed25519:{KEY_B64}"));
    assert_eq!(PublicKey::from_text(&key.to_text()).unwrap(), key);
    assert_eq!(PublicKey::from_text(KEY_B64).unwrap_err(), KeyTextError::Prefix);
    assert_eq!(PublicKey::from_text("ed25519:").unwrap_err(), KeyTextError::Length { found: 0 });
    assert_eq!(PublicKey::from_text("ed25519:AAECAwQ=").unwrap_err(), KeyTextError::Length { found: 5 });
    // No padding, and stray bits: the last symbol of a 32-byte key may only be one of A, E, I, ...
    assert_eq!(PublicKey::from_text(&format!("ed25519:{}", KEY_B64.trim_end_matches('='))).unwrap_err(), KeyTextError::Base64);
    let stray = format!("ed25519:{}B=", &KEY_B64[..42]);
    assert_eq!(PublicKey::from_text(&stray).unwrap_err(), KeyTextError::Base64);
    assert_eq!(PublicKey::from_text("ed25519: AAECAwQ=").unwrap_err(), KeyTextError::Base64);
}

#[test]
fn debug_shows_the_text_form() {
    let key = PublicKey::from_bytes(constant_key());
    assert!(format!("{key:?}").contains(KEY_B64));
}
