use craft_sign::{DomainError, Message};

#[test]
fn a_domain_is_one_to_128_printable_bytes_without_edge_or_doubled_spaces() {
    assert!(Message::new("a").is_ok());
    assert!(Message::new("two words v1").is_ok());
    assert!(Message::new(&"x".repeat(128)).is_ok());
    assert_eq!(Message::new("").unwrap_err(), DomainError::Empty);
    assert_eq!(Message::new(&"x".repeat(129)).unwrap_err(), DomainError::TooLong { bytes: 129 });
    assert_eq!(Message::new(" a").unwrap_err(), DomainError::EdgeSpace);
    assert_eq!(Message::new("a ").unwrap_err(), DomainError::EdgeSpace);
    assert_eq!(Message::new(" ").unwrap_err(), DomainError::EdgeSpace);
    assert_eq!(Message::new("a  b").unwrap_err(), DomainError::DoubledSpace);
    assert_eq!(Message::new("a\nb").unwrap_err(), DomainError::BadByte { offset: 1 });
    assert_eq!(Message::new("a\0b").unwrap_err(), DomainError::BadByte { offset: 1 });
    assert_eq!(Message::new("a\x7fb").unwrap_err(), DomainError::BadByte { offset: 1 });
    assert_eq!(Message::new("caf\u{e9}").unwrap_err(), DomainError::BadByte { offset: 3 });
}

#[test]
fn a_message_holds_the_domain_a_zero_byte_and_the_payload() {
    let mut m = Message::with_capacity("d", 4).unwrap();
    m.push_payload(b"ab");
    m.push_payload(b"cd");
    assert_eq!(m.domain(), "d");
    assert_eq!(m.payload(), b"abcd");
}

#[test]
fn read_payload_appends_at_most_max_plus_one() {
    let mut m = Message::new("d").unwrap();
    assert_eq!(m.read_payload(&b"0123456789"[..], 4).unwrap(), 5);
    assert_eq!(m.payload(), b"01234");
    let mut m = Message::new("d").unwrap();
    assert_eq!(m.read_payload(&b"012"[..], 4).unwrap(), 3);
    assert_eq!(m.read_payload(&b""[..], u64::MAX).unwrap(), 0);
}
