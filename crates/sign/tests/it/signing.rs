use std::fs;

use craft_sign::{KEY_FILE_MAX_BYTES, KeyFileError, LineProblem, Message, Record, SigningKey, VerifyError, read_key_file, verify};

use crate::support::scratch;

const DOMAIN: &str = "craft-sign test v1";

fn signed(payload: &[u8]) -> (SigningKey, Message, String) {
    let (key, _) = SigningKey::generate().unwrap();
    let mut message = Message::new(DOMAIN).unwrap();
    message.push_payload(payload);
    let text = key.sign(&message).to_text();
    (key, message, text)
}

#[test]
fn sign_and_verify_round_trip() {
    let (key, message, text) = signed(b"the package bytes");
    assert_eq!(verify(text.as_bytes(), &message).unwrap(), key.public_key());
    let record = Record::parse(text.as_bytes()).unwrap();
    assert_eq!(record.to_text(), text);
    assert_eq!(record.key(), &key.public_key());
    assert!(text.len() < 512);
}

#[test]
fn one_changed_payload_byte_does_not_verify() {
    let (_, _, text) = signed(b"the package bytes");
    let mut other = Message::new(DOMAIN).unwrap();
    other.push_payload(b"the package byteS");
    assert_eq!(verify(text.as_bytes(), &other).unwrap_err(), VerifyError::Mismatch);
}

#[test]
fn another_key_in_the_record_does_not_verify() {
    let (_, message, text) = signed(b"payload");
    let (other, _) = SigningKey::generate().unwrap();
    let swapped = text.replace(text.lines().nth(3).unwrap(), &format!("key {}", other.public_key().to_text().strip_prefix("ed25519:").unwrap()));
    assert_ne!(swapped, text);
    assert_eq!(verify(swapped.as_bytes(), &message).unwrap_err(), VerifyError::Mismatch);
}

#[test]
fn a_signature_for_one_domain_does_not_verify_for_another() {
    let (key, _) = SigningKey::generate().unwrap();
    let mut a = Message::new("domain a").unwrap();
    a.push_payload(b"x");
    let text = key.sign(&a).to_text();
    let mut b = Message::new("domain b").unwrap();
    b.push_payload(b"x");
    assert!(matches!(verify(text.as_bytes(), &b).unwrap_err(), VerifyError::WrongDomain { .. }));
    // Edit the record's domain line to the other domain: the signature no longer matches.
    let forged = text.replace("domain a", "domain b");
    assert_eq!(verify(forged.as_bytes(), &b).unwrap_err(), VerifyError::Mismatch);
}

#[test]
fn the_domain_is_part_of_the_signed_bytes_with_a_zero_byte() {
    // "ab" + payload "c" and "a" + payload "bc" differ only in where the zero byte falls.
    let (key, _) = SigningKey::generate().unwrap();
    let mut m1 = Message::new("ab").unwrap();
    m1.push_payload(b"c");
    let mut m2 = Message::new("a").unwrap();
    m2.push_payload(b"bc");
    let text = key.sign(&m1).to_text().replace("domain ab", "domain a");
    assert_eq!(verify(text.as_bytes(), &m2).unwrap_err(), VerifyError::Mismatch);
}

#[test]
fn a_file_payload_verifies_like_a_pushed_one() {
    let dir = scratch("sign-file");
    let path = dir.join("pkg");
    fs::write(&path, b"file bytes").unwrap();
    let (key, _) = SigningKey::generate().unwrap();
    let message = Message::read_file(DOMAIN, &path, 1024).unwrap();
    let text = key.sign(&message).to_text();
    let mut pushed = Message::new(DOMAIN).unwrap();
    pushed.push_payload(b"file bytes");
    assert_eq!(verify(text.as_bytes(), &pushed).unwrap(), key.public_key());
}

#[test]
fn a_key_file_round_trips_and_is_written_privately_and_never_over_another() {
    let dir = scratch("keyfile");
    let path = dir.join("k.key");
    let (key, file) = SigningKey::generate().unwrap();
    file.write_new(&path).unwrap();
    let bytes = fs::read(&path).unwrap();
    assert!(bytes.len() <= KEY_FILE_MAX_BYTES);
    assert!(bytes.starts_with(b"craft-signing-key v1\nalgorithm ed25519\npkcs8 "));
    let again = SigningKey::from_key_file(&read_key_file(&path).unwrap()).unwrap();
    assert_eq!(again.public_key(), key.public_key());

    let mut message = Message::new(DOMAIN).unwrap();
    message.push_payload(b"x");
    assert_eq!(verify(again.sign(&message).to_text().as_bytes(), &message).unwrap(), key.public_key());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let (_, other) = SigningKey::generate().unwrap();
    let err = other.write_new(&path).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&path).unwrap(), bytes, "the existing file is untouched");
}

#[test]
fn a_key_file_and_a_signing_key_never_show_the_private_key() {
    let (key, file) = SigningKey::generate().unwrap();
    let dir = scratch("redact");
    let path = dir.join("k.key");
    file.write_new(&path).unwrap();
    let text = String::from_utf8(fs::read(&path).unwrap()).unwrap();
    let secret = text.lines().nth(2).unwrap().strip_prefix("pkcs8 ").unwrap().to_owned();
    for shown in [format!("{file:?}"), format!("{file}"), format!("{key:?}")] {
        assert!(!shown.contains(&secret), "{shown}");
        assert!(!shown.contains(&secret[..20]), "{shown}");
    }
    assert!(format!("{key:?}").contains(&key.public_key().to_text()));
}

#[test]
fn malformed_key_files() {
    let (_, file) = SigningKey::generate().unwrap();
    let dir = scratch("badkeys");
    let path = dir.join("k.key");
    file.write_new(&path).unwrap();
    let good = fs::read_to_string(&path).unwrap();
    let from = |t: &str| SigningKey::from_key_file(t.as_bytes()).unwrap_err();

    assert_eq!(from(&good.replace("v1", "v2")), KeyFileError::UnknownVersion { found: "2".into() });
    // The version is read before the size.
    assert_eq!(from(&format!("craft-signing-key v2\n{}", "x".repeat(2000))), KeyFileError::UnknownVersion { found: "2".into() });
    assert_eq!(from(&format!("{good}{}", "x".repeat(2000))), KeyFileError::TooLong { bytes: good.len() + 2000 });
    assert_eq!(from(&good.replace("ed25519", "rsa")), KeyFileError::UnknownAlgorithm { found: "rsa".into() });
    assert_eq!(from("craft-signing-key v1\nalgorithm ed25519\n"), KeyFileError::Line { line: 3, problem: LineProblem::Missing });
    assert_eq!(from(&format!("{good}extra\n")), KeyFileError::Line { line: 4, problem: LineProblem::Extra });
    assert_eq!(from("craft-signing-key v1\nalgorithm ed25519\nkey AAAA\n"), KeyFileError::Line { line: 3, problem: LineProblem::WrongName });
    assert_eq!(from("craft-signing-key v1\nalgorithm ed25519\npkcs8 !!\n"), KeyFileError::BadBase64);
    assert_eq!(from("craft-signing-key v1\nalgorithm ed25519\npkcs8 AAAA\n"), KeyFileError::Rejected);
    assert_eq!(SigningKey::from_key_file(b"craft-signing-key v1\n\xff\n\n").unwrap_err(), KeyFileError::NotText);
    // A record is not a key file.
    assert!(matches!(from("craft-signature v1\n"), KeyFileError::Line { line: 1, .. }));
}

#[test]
fn a_big_or_special_key_file_is_refused_when_read() {
    let dir = scratch("readkey");
    let big = dir.join("big");
    fs::write(&big, vec![b'x'; 5000]).unwrap();
    assert!(read_key_file(&big).is_err());
    assert!(read_key_file(&dir).is_err());
    assert!(read_key_file(&dir.join("none")).is_err());
}
