use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use craft_worker::{EndReason, Frame, Item, RecvError, bounded, run_reader, spawn_reader};

use crate::support::{GENEROUS, bound};

/// An endless-looking source of `total` one-byte frames that counts how many the reader has begun.
struct Counting {
    total: usize,
    begun: Arc<AtomicUsize>,
    current: Vec<u8>,
    pos: usize,
}

impl Read for Counting {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos == self.current.len() {
            let n = self.begun.load(Ordering::SeqCst);
            if n == self.total {
                return Ok(0);
            }
            self.begun.store(n + 1, Ordering::SeqCst);
            self.current = vec![1, 0, 0, 0, 1, n as u8];
            self.pos = 0;
        }
        let n = buf.len().min(self.current.len() - self.pos);
        buf[..n].copy_from_slice(&self.current[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn a_slow_consumer_holds_the_reader_to_the_capacity() {
    let capacity = 2;
    let total = 40;
    let begun = Arc::new(AtomicUsize::new(0));
    let source = Counting { total, begun: Arc::clone(&begun), current: Vec::new(), pos: 0 };
    let (sink, inbox) = bounded(capacity);
    let reader = spawn_reader(source, bound, sink).unwrap();
    for received in 1..=total {
        // Let the reader run as far ahead as it is allowed to.
        std::thread::sleep(Duration::from_millis(3));
        let Ok(Item::Frame(f)) = inbox.recv_timeout(GENEROUS) else { panic!("frame {received} missing") };
        assert_eq!(f.payload, vec![(received - 1) as u8]);
        assert!(
            begun.load(Ordering::SeqCst) <= received + capacity,
            "the reader began {} frames after {received} were taken",
            begun.load(Ordering::SeqCst)
        );
    }
    assert_eq!(inbox.recv_timeout(GENEROUS), Ok(Item::End(EndReason::Clean)));
    reader.join().unwrap();
}

#[test]
fn dropping_the_inbox_stops_a_blocked_reader() {
    let begun = Arc::new(AtomicUsize::new(0));
    let source = Counting { total: 1_000_000, begun: Arc::clone(&begun), current: Vec::new(), pos: 0 };
    let (sink, inbox) = bounded(2);
    let reader = spawn_reader(source, bound, sink).unwrap();
    crate::support::wait_until("the reader to fill the queue", || begun.load(Ordering::SeqCst) >= 2);
    drop(inbox);
    reader.join().unwrap();
    assert!(begun.load(Ordering::SeqCst) < 1_000_000);
}

#[test]
fn a_closure_sink_can_feed_the_callers_own_bounded_channel() {
    #[derive(Debug, PartialEq)]
    enum Inbound {
        Worker(Item),
    }
    let (tx, rx) = std::sync::mpsc::sync_channel::<Inbound>(2);
    let mut bytes = vec![2, 0, 0, 0, 1, 5, 6];
    bytes.extend_from_slice(&[0, 0, 0, 0, 2]);
    let reader = std::thread::spawn(move || {
        run_reader(std::io::Cursor::new(bytes), bound, move |item| tx.send(Inbound::Worker(item)).is_ok());
    });
    let got: Vec<Inbound> = rx.iter().collect();
    reader.join().unwrap();
    assert_eq!(
        got,
        vec![
            Inbound::Worker(Item::Frame(Frame { kind: 1, payload: vec![5, 6] })),
            Inbound::Worker(Item::Frame(Frame { kind: 2, payload: vec![] })),
            Inbound::Worker(Item::End(EndReason::Clean)),
        ]
    );
}

#[test]
fn recv_timeout_times_out_while_the_reader_lives_and_closes_after() {
    let (sink, inbox) = bounded(2);
    assert_eq!(inbox.recv_timeout(Duration::from_millis(20)), Err(RecvError::Timeout));
    assert_eq!(inbox.try_recv(), None);
    drop(sink);
    assert_eq!(inbox.recv_timeout(GENEROUS), Err(RecvError::Closed));
    assert_eq!(inbox.recv(), None);
}
