use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A fresh empty directory under the test target dir; names are unique per process and call.
pub fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// 32 bytes 0x00..0x1f: a public constant, not a secret.
pub fn constant_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = i as u8;
    }
    key
}

pub const KEY_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

/// 64 bytes 0x00..0x3f in base64: grammar-valid, signs nothing.
pub fn signature_b64() -> String {
    let bytes: Vec<u8> = (0..64u8).collect();
    base64_of(&bytes)
}

/// Independent padded base64 for test input, so the tests do not depend on the crate's own.
pub fn base64_of(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub fn record_text(domain: &str, key: &str, signature: &str) -> String {
    format!("craft-signature v1\nalgorithm ed25519\ndomain {domain}\nkey {key}\nsignature {signature}\n")
}

pub fn good_record() -> String {
    record_text("test domain v1", KEY_B64, &signature_b64())
}
