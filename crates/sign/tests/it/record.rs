use craft_sign::{LineProblem, Message, Record, RecordError, VerifyError, verify};

use crate::support::{KEY_B64, base64_of, good_record, record_text, signature_b64};

fn line(line: usize, problem: LineProblem) -> RecordError {
    RecordError::Line { line, problem }
}

#[test]
fn a_good_record_parses_and_writes_back_the_same_bytes() {
    let text = good_record();
    let record = Record::parse(text.as_bytes()).unwrap();
    assert_eq!(record.domain(), "test domain v1");
    assert_eq!(record.key().to_text(), format!("ed25519:{KEY_B64}"));
    assert_eq!(record.to_text(), text);
}

#[test]
fn each_record_error_variant() {
    let sig = signature_b64();
    let parse = |t: &str| Record::parse(t.as_bytes()).unwrap_err();

    assert_eq!(parse(&good_record().replace("v1", "v2")), RecordError::UnknownVersion { found: "2".into() });
    assert_eq!(parse(&format!("{}{}", good_record(), "x".repeat(600))), RecordError::TooLong { bytes: good_record().len() + 600 });
    assert_eq!(Record::parse(&[b"craft-signature v1\n".as_slice(), &[0xff, 0xfe, b'\n']].concat()).unwrap_err(), RecordError::NotText);
    assert_eq!(parse(&good_record().replace('\n', "\r\n")), RecordError::CarriageReturn);
    assert_eq!(parse("craft-signature v1\nalgorithm ed25519\n"), line(3, LineProblem::Missing));
    assert_eq!(parse(&format!("{}more\n", good_record())), line(6, LineProblem::Extra));
    assert_eq!(parse(&format!("{}\n", good_record())), line(6, LineProblem::Extra));
    assert_eq!(parse(&good_record().replace("algorithm", "alg")), line(2, LineProblem::WrongName));
    assert_eq!(parse(&good_record().replace("domain ", "domain")), line(3, LineProblem::WrongName));
    assert_eq!(parse(&good_record().replace("algorithm ed25519", "algorithm")), line(2, LineProblem::BadSeparator));
    assert_eq!(parse(&good_record().replace("key AA", "key  AA")), line(4, LineProblem::BadSeparator));
    assert_eq!(parse(&good_record().replace("=\nsig", "= \nsig")), line(4, LineProblem::BadSeparator));
    assert_eq!(parse(&good_record().replace("test domain", "test  domain")), line(3, LineProblem::BadDomain));
    assert_eq!(parse(&good_record().replace("algorithm ed25519", "algorithm rsa")), RecordError::UnknownAlgorithm { found: "rsa".into() });
    assert_eq!(parse(&record_text("d", "@@@@", &sig)), RecordError::BadBase64 { field: "key" });
    assert_eq!(parse(&record_text("d", KEY_B64, "!!")), RecordError::BadBase64 { field: "signature" });
    assert_eq!(parse(&record_text("d", &base64_of(&[1; 31]), &sig)), RecordError::BadLength { field: "key", found: 31, expected: 32 });
    assert_eq!(parse(&record_text("d", KEY_B64, &base64_of(&[1; 65]))), RecordError::BadLength { field: "signature", found: 65, expected: 64 });
}

#[test]
fn the_domain_line_follows_the_domain_rules() {
    for domain in ["a  b", "a ", " a", ""] {
        let text = record_text(domain, KEY_B64, &signature_b64());
        let want = line(3, LineProblem::BadDomain);
        assert_eq!(Record::parse(text.as_bytes()).unwrap_err(), want, "{domain:?}");
    }
    let long = "x".repeat(129);
    assert_eq!(Record::parse(record_text(&long, KEY_B64, &signature_b64()).as_bytes()).unwrap_err(), line(3, LineProblem::BadDomain));
}

#[test]
fn the_size_limit_is_512_and_the_version_is_read_first() {
    let base = good_record();
    // Exactly 512 bytes: not too long (the extra bytes are an extra line instead).
    let exactly = format!("{base}{}", "x".repeat(512 - base.len()));
    assert_eq!(exactly.len(), 512);
    assert_eq!(Record::parse(exactly.as_bytes()).unwrap_err(), line(6, LineProblem::Extra));
    // 513 bytes: too long.
    let over = format!("{base}{}", "x".repeat(513 - base.len()));
    assert_eq!(Record::parse(over.as_bytes()).unwrap_err(), RecordError::TooLong { bytes: 513 });
    // 600 bytes with a first line of v2: an unknown version, not too long.
    let v2 = format!("craft-signature v2\n{}", "x".repeat(600 - 19));
    assert_eq!(v2.len(), 600);
    assert_eq!(Record::parse(v2.as_bytes()).unwrap_err(), RecordError::UnknownVersion { found: "2".into() });
    // A first line longer than what was read is a malformed line, not a version.
    assert_eq!(Record::parse(&[b'a'; 513]).unwrap_err(), line(1, LineProblem::WrongName));
    assert_eq!(Record::parse(b"craft-signature vx\n").unwrap_err(), line(1, LineProblem::BadSeparator));
    assert_eq!(Record::parse(b"craft-signature v\n").unwrap_err(), line(1, LineProblem::BadSeparator));
    assert_eq!(Record::parse(b"").unwrap_err(), line(1, LineProblem::WrongName));
    assert_eq!(Record::parse(b"craft-signature v1").unwrap_err(), line(1, LineProblem::Missing));
}

#[test]
fn base64_must_be_canonical() {
    let sig = signature_b64();
    // No padding.
    assert_eq!(Record::parse(record_text("d", KEY_B64.trim_end_matches('='), &sig).as_bytes()).unwrap_err(), RecordError::BadBase64 { field: "key" });
    // Stray bits: the last symbol of the key before '=' is 'A' (0); 'B' sets a discarded bit.
    let stray = format!("{}B=", &KEY_B64[..42]);
    assert_eq!(Record::parse(record_text("d", &stray, &sig).as_bytes()).unwrap_err(), RecordError::BadBase64 { field: "key" });
    // Too much padding, and a url-safe alphabet.
    assert_eq!(Record::parse(record_text("d", &format!("{KEY_B64}="), &sig).as_bytes()).unwrap_err(), RecordError::BadBase64 { field: "key" });
    let urlsafe = base64_of(&[0xfb; 32]).replace('+', "-").replace('/', "_");
    assert_eq!(Record::parse(record_text("d", &urlsafe, &sig).as_bytes()).unwrap_err(), RecordError::BadBase64 { field: "key" });
}

#[test]
fn a_record_for_another_domain_is_wrong_domain_before_the_signature_is_looked_at() {
    let message = Message::new("other domain").unwrap();
    assert_eq!(verify(good_record().as_bytes(), &message).unwrap_err(), VerifyError::WrongDomain { found: "test domain v1".into() });
}

#[test]
fn a_grammar_valid_record_with_a_made_up_signature_does_not_verify() {
    let message = Message::new("test domain v1").unwrap();
    assert_eq!(verify(good_record().as_bytes(), &message).unwrap_err(), VerifyError::Mismatch);
    assert!(matches!(verify(b"junk", &message).unwrap_err(), VerifyError::Record(RecordError::Line { line: 1, .. })));
}

#[test]
fn every_error_has_display_text() {
    assert_eq!(line(3, LineProblem::Missing).to_string(), "line 3: the line is missing");
    assert!(!VerifyError::Mismatch.to_string().is_empty());
    let boxed: Box<dyn std::error::Error> = Box::new(RecordError::NotText);
    assert!(!boxed.to_string().is_empty());
}
