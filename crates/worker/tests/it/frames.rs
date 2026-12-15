use std::io::Cursor;
use std::sync::{Arc, Mutex};

use craft_worker::{EndReason, Frame, FrameWriter, HEADER_LEN, Item, bounded, run_reader};

use crate::support::bound;

/// A `Write` the test can read back.
#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Shared {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn read_all(bytes: Vec<u8>) -> Vec<Item> {
    let (sink, inbox) = bounded(1024);
    run_reader(Cursor::new(bytes), bound, sink);
    std::iter::from_fn(|| inbox.recv()).collect()
}

fn end_of(items: &[Item]) -> &EndReason {
    match items.last() {
        Some(Item::End(r)) => r,
        other => panic!("no End item: {other:?}"),
    }
}

fn header(len: u32, kind: u8) -> Vec<u8> {
    let mut v = len.to_le_bytes().to_vec();
    v.push(kind);
    v
}

#[test]
fn frames_of_several_kinds_and_sizes_round_trip() {
    let sent: Vec<(u8, Vec<u8>)> =
        vec![(1, Vec::new()), (2, b"x".to_vec()), (3, (0..=255u8).cycle().take(70_000).collect()), (1, vec![0xAB; 1 << 20]), (2, Vec::new())];
    let sink = Shared::default();
    let writer = FrameWriter::new(sink.clone());
    for (kind, payload) in &sent {
        writer.write_frame(*kind, payload).unwrap();
    }
    let bytes = sink.0.lock().unwrap().clone();
    let expected_len: usize = sent.iter().map(|(_, p)| HEADER_LEN + p.len()).sum();
    assert_eq!(bytes.len(), expected_len);
    let items = read_all(bytes);
    assert_eq!(*end_of(&items), EndReason::Clean);
    let got: Vec<(u8, Vec<u8>)> = items
        .into_iter()
        .filter_map(|i| match i {
            Item::Frame(Frame { kind, payload }) => Some((kind, payload)),
            Item::End(_) => None,
        })
        .collect();
    assert_eq!(got, sent);
}

#[test]
fn the_header_is_little_endian_length_then_kind() {
    let sink = Shared::default();
    FrameWriter::new(sink.clone()).write_frame(2, &[9, 8, 7]).unwrap();
    assert_eq!(*sink.0.lock().unwrap(), vec![3, 0, 0, 0, 2, 9, 8, 7]);
}

#[test]
fn an_oversized_length_ends_the_reader_before_any_allocation() {
    // A declared length far above any memory: allocating it would abort, not return.
    let mut bytes = header(u32::MAX - 1, 1);
    bytes.extend_from_slice(b"some payload");
    let (sink, inbox) = bounded(4);
    let bound16 = |kind: u8| (kind == 1).then_some(16 << 20);
    run_reader(Cursor::new(bytes), bound16, sink);
    assert_eq!(inbox.recv(), Some(Item::End(EndReason::Oversized { kind: 1, len: u32::MAX - 1 })));
    assert_eq!(inbox.recv(), None);
}

#[test]
fn an_unknown_kind_ends_the_reader() {
    let mut bytes = Vec::new();
    bytes.extend(header(0, 1));
    bytes.extend(header(0, 200));
    bytes.extend(header(0, 1));
    let items = read_all(bytes);
    assert_eq!(items.len(), 2);
    assert_eq!(*end_of(&items), EndReason::UnknownKind(200));
}

#[test]
fn an_end_inside_a_frame_differs_from_a_clean_end() {
    assert_eq!(*end_of(&read_all(Vec::new())), EndReason::Clean);
    let mut whole = header(0, 1);
    whole.extend(header(4, 2));
    whole.extend_from_slice(b"abcd");
    assert_eq!(*end_of(&read_all(whole.clone())), EndReason::Clean);
    // Cut inside the payload, then inside a header.
    assert_eq!(*end_of(&read_all(whole[..whole.len() - 1].to_vec())), EndReason::Truncated);
    assert_eq!(*end_of(&read_all(whole[..HEADER_LEN + 2].to_vec())), EndReason::Truncated);
}

#[test]
fn an_input_error_is_reported_as_io() {
    struct Failing;
    impl std::io::Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
        }
    }
    let (sink, inbox) = bounded(2);
    run_reader(Failing, bound, sink);
    assert_eq!(inbox.recv(), Some(Item::End(EndReason::Io(std::io::ErrorKind::ConnectionReset))));
}

#[test]
fn a_broken_pipe_is_an_error_and_it_stays_one() {
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }
    let writer = FrameWriter::new(Broken);
    assert!(writer.write_frame(1, b"a").is_err());
    assert!(writer.write_frame(1, b"b").is_err());
}

#[test]
fn a_closed_writer_refuses_frames_and_closing_twice_is_fine() {
    let sink = Shared::default();
    let writer = FrameWriter::new(sink.clone());
    writer.write_frame(1, b"a").unwrap();
    writer.close_input();
    writer.close_input();
    assert!(writer.write_frame(1, b"b").is_err());
    assert_eq!(sink.0.lock().unwrap().len(), HEADER_LEN + 1);
}

#[test]
fn concurrent_writers_never_interleave_frames() {
    let sink = Shared::default();
    let writer = Arc::new(FrameWriter::new(sink.clone()));
    let threads: Vec<_> = (1..=3u8)
        .map(|kind| {
            let w = Arc::clone(&writer);
            std::thread::spawn(move || {
                for _ in 0..200 {
                    w.write_frame(kind, &vec![kind; 10_000]).unwrap();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let items = read_all(sink.0.lock().unwrap().clone());
    assert_eq!(*end_of(&items), EndReason::Clean);
    assert_eq!(items.len(), 601);
    for item in &items {
        if let Item::Frame(f) = item {
            assert!(f.payload.iter().all(|&b| b == f.kind));
        }
    }
}
