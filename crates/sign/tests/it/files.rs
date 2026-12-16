use std::fs;
use std::path::Path;

use craft_sign::{FileError, Message, RECORD_MAX_BYTES, read_detached};

use crate::support::scratch;

#[cfg(unix)]
fn fifo(path: &Path) {
    let made = std::process::Command::new("mkfifo").arg(path).status().unwrap();
    assert!(made.success());
}

#[test]
fn read_file_reads_a_regular_file_with_one_reservation() {
    let dir = scratch("read-file");
    let path = dir.join("p.bin");
    fs::write(&path, vec![7u8; 100_000]).unwrap();
    let m = Message::read_file("dom", &path, 100_000).unwrap();
    assert_eq!(m.payload().len(), 100_000);
    assert!(m.payload().iter().all(|&b| b == 7));
    assert_eq!(m.domain(), "dom");
}

#[test]
fn read_file_refuses_over_the_limit_and_nonregular_and_missing() {
    let dir = scratch("read-file-refusals");
    let path = dir.join("p.bin");
    fs::write(&path, [1u8; 11]).unwrap();
    assert_eq!(Message::read_file("d", &path, 10).unwrap_err(), FileError::TooLarge { limit: 10 });
    assert!(Message::read_file("d", &path, 11).is_ok());
    assert_eq!(Message::read_file("d", &dir, 10).unwrap_err(), FileError::NotRegular);
    assert!(matches!(Message::read_file("d", &dir.join("none"), 10).unwrap_err(), FileError::Unreadable(std::io::ErrorKind::NotFound, _)));
    assert!(matches!(Message::read_file("a  b", &path, 10).unwrap_err(), FileError::BadDomain(_)));
    let empty = dir.join("empty");
    fs::write(&empty, b"").unwrap();
    assert_eq!(Message::read_file("d", &empty, 0).unwrap().payload(), b"");
}

#[cfg(unix)]
#[test]
fn a_fifo_is_refused_at_once() {
    let dir = scratch("fifo");
    let path = dir.join("f");
    fifo(&path);
    assert_eq!(Message::read_file("d", &path, 10).unwrap_err(), FileError::NotRegular);
    assert_eq!(read_detached(&path).unwrap_err(), FileError::NotRegular);
}

#[cfg(unix)]
#[test]
fn a_link_to_a_regular_file_is_read_and_a_dangling_link_is_a_refusal() {
    let dir = scratch("links");
    let target = dir.join("real");
    fs::write(&target, b"abc").unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(Message::read_file("d", &link, 10).unwrap().payload(), b"abc");
    assert_eq!(read_detached(&link).unwrap().unwrap(), b"abc");

    let dangling = dir.join("dangling");
    std::os::unix::fs::symlink(dir.join("nowhere"), &dangling).unwrap();
    assert!(matches!(read_detached(&dangling).unwrap_err(), FileError::Unreadable(std::io::ErrorKind::NotFound, _)));
}

#[test]
fn read_detached_presence_size_and_kind() {
    let dir = scratch("detached");
    assert_eq!(read_detached(&dir.join("missing")).unwrap(), None);
    assert_eq!(read_detached(&dir).unwrap_err(), FileError::NotRegular);
    let path = dir.join("r.sig");
    fs::write(&path, b"short").unwrap();
    assert_eq!(read_detached(&path).unwrap().unwrap(), b"short");
    // An oversize record is returned as 513 bytes, not refused here.
    fs::write(&path, vec![b'x'; 10_000]).unwrap();
    assert_eq!(read_detached(&path).unwrap().unwrap().len(), RECORD_MAX_BYTES + 1);
    fs::write(&path, b"").unwrap();
    assert_eq!(read_detached(&path).unwrap().unwrap(), b"");
}

#[test]
fn a_path_below_a_file_is_not_a_missing_record() {
    let dir = scratch("detached-below");
    let file = dir.join("f");
    fs::write(&file, b"x").unwrap();
    // `f/r.sig`: ENOTDIR, not "not found": a refusal.
    assert!(read_detached(&file.join("r.sig")).is_err());
}
