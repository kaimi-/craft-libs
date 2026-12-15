use std::collections::VecDeque;
use std::io::{self, Read};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::frame::HEADER_LEN;

/// One frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: u8,
    pub payload: Vec<u8>,
}

/// Why a reader ended. The reader stops after the first of these.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndReason {
    /// End of input at a frame boundary.
    Clean,
    /// End of input inside a frame (header or payload).
    Truncated,
    /// A frame declared more bytes than the bound for its kind. Nothing was allocated for it.
    Oversized { kind: u8, len: u32 },
    /// A frame of a kind the bound function does not know.
    UnknownKind(u8),
    /// The input failed.
    Io(io::ErrorKind),
}

/// What a reader delivers: frames, then one `End`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Frame(Frame),
    End(EndReason),
}

/// Where a reader delivers its items. It may block: that is how a full inbox holds the reader back.
pub trait Sink: Send {
    /// Called before the reader starts on the next frame; blocks until the sink can take one more.
    /// Return `false` to stop the reader. With this, the frames read but not yet taken stay within the
    /// sink's capacity. The default does not wait.
    fn ready(&mut self) -> bool {
        true
    }

    /// Takes an item, blocking while the sink is full. Return `false` to stop the reader.
    fn send(&mut self, item: Item) -> bool;
}

/// A closure is a sink that does not wait in `ready`: it can feed the caller's own bounded channel
/// (`move |item| tx.send(Wrapper::from(item)).is_ok()`), without an extra thread. A reader on such a
/// sink can hold one frame beyond the channel's capacity while `send` blocks.
impl<F: FnMut(Item) -> bool + Send> Sink for F {
    fn send(&mut self, item: Item) -> bool {
        self(item)
    }
}

/// Fills `buf` from `r`; returns the bytes read, fewer only at end of input.
fn fill<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

fn read_one<R: Read, B: Fn(u8) -> Option<u32>>(r: &mut R, bound: &B) -> Item {
    let mut header = [0u8; HEADER_LEN];
    match fill(r, &mut header) {
        Ok(0) => return Item::End(EndReason::Clean),
        Ok(n) if n < HEADER_LEN => return Item::End(EndReason::Truncated),
        Ok(_) => {}
        Err(e) => return Item::End(EndReason::Io(e.kind())),
    }
    let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let kind = header[4];
    let Some(max) = bound(kind) else {
        return Item::End(EndReason::UnknownKind(kind));
    };
    if len > max {
        return Item::End(EndReason::Oversized { kind, len });
    }
    // The length is within the caller's bound, so this allocation is too.
    let mut payload = vec![0u8; len as usize];
    match fill(r, &mut payload) {
        Ok(n) if n == payload.len() => Item::Frame(Frame { kind, payload }),
        Ok(_) => Item::End(EndReason::Truncated),
        Err(e) => Item::End(EndReason::Io(e.kind())),
    }
}

/// Reads frames from `r` on the calling thread until the input ends or the sink refuses, delivering
/// each to `sink` and last an [`Item::End`]. `bound(kind)` is the largest payload for `kind`, or
/// `None` for a kind that does not exist; it is checked before the payload is allocated.
pub fn run_reader<R: Read, B: Fn(u8) -> Option<u32>, S: Sink>(mut r: R, bound: B, mut sink: S) {
    loop {
        if !sink.ready() {
            return;
        }
        let item = read_one(&mut r, &bound);
        let end = matches!(item, Item::End(_));
        if !sink.send(item) || end {
            return;
        }
    }
}

/// [`run_reader`] on a new thread named `craft-worker-reader`.
pub fn spawn_reader<R, B, S>(r: R, bound: B, sink: S) -> io::Result<JoinHandle<()>>
where
    R: Read + Send + 'static,
    B: Fn(u8) -> Option<u32> + Send + 'static,
    S: Sink + 'static,
{
    std::thread::Builder::new().name("craft-worker-reader".into()).spawn(move || run_reader(r, bound, sink))
}

struct State {
    queue: VecDeque<Item>,
    receiver_gone: bool,
    sender_gone: bool,
}

struct Shared {
    state: Mutex<State>,
    changed: Condvar,
    capacity: usize,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A bounded queue between a reader and its consumer: the sink end and the [`Inbox`]. At most
/// `capacity` items (at least 1) wait in it, and the reader starts no new frame while it is full, so
/// a slow consumer holds the reader to `capacity` frames read ahead.
pub fn bounded(capacity: usize) -> (QueueSink, Inbox) {
    let shared = Arc::new(Shared {
        state: Mutex::new(State { queue: VecDeque::new(), receiver_gone: false, sender_gone: false }),
        changed: Condvar::new(),
        capacity: capacity.max(1),
    });
    (QueueSink { shared: Arc::clone(&shared) }, Inbox { shared })
}

/// The sink end of [`bounded`].
pub struct QueueSink {
    shared: Arc<Shared>,
}

impl Sink for QueueSink {
    fn ready(&mut self) -> bool {
        let mut st = self.shared.lock();
        while st.queue.len() >= self.shared.capacity && !st.receiver_gone {
            st = self.shared.changed.wait(st).unwrap_or_else(PoisonError::into_inner);
        }
        !st.receiver_gone
    }

    fn send(&mut self, item: Item) -> bool {
        let mut st = self.shared.lock();
        while st.queue.len() >= self.shared.capacity && !st.receiver_gone {
            st = self.shared.changed.wait(st).unwrap_or_else(PoisonError::into_inner);
        }
        if st.receiver_gone {
            return false;
        }
        st.queue.push_back(item);
        drop(st);
        self.shared.changed.notify_all();
        true
    }
}

impl Drop for QueueSink {
    fn drop(&mut self) {
        self.shared.lock().sender_gone = true;
        self.shared.changed.notify_all();
    }
}

/// Why [`Inbox::recv_timeout`] returned no item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvError {
    Timeout,
    /// The reader is gone and the queue is empty.
    Closed,
}

/// The receiving end of [`bounded`]. Dropping it stops the reader.
pub struct Inbox {
    shared: Arc<Shared>,
}

impl Inbox {
    /// The next item, waiting for one; `None` once the reader is gone and the queue is empty.
    pub fn recv(&self) -> Option<Item> {
        let mut st = self.shared.lock();
        loop {
            if let Some(item) = st.queue.pop_front() {
                drop(st);
                self.shared.changed.notify_all();
                return Some(item);
            }
            if st.sender_gone {
                return None;
            }
            st = self.shared.changed.wait(st).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Like [`recv`](Self::recv), giving up after `timeout`.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<Item, RecvError> {
        let deadline = Instant::now().checked_add(timeout);
        let mut st = self.shared.lock();
        loop {
            if let Some(item) = st.queue.pop_front() {
                drop(st);
                self.shared.changed.notify_all();
                return Ok(item);
            }
            if st.sender_gone {
                return Err(RecvError::Closed);
            }
            let left = match deadline {
                Some(d) => d.saturating_duration_since(Instant::now()),
                None => Duration::from_secs(3600),
            };
            if left.is_zero() {
                return Err(RecvError::Timeout);
            }
            st = self.shared.changed.wait_timeout(st, left).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// An item if one is waiting.
    pub fn try_recv(&self) -> Option<Item> {
        let item = self.shared.lock().queue.pop_front();
        if item.is_some() {
            self.shared.changed.notify_all();
        }
        item
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        self.shared.lock().receiver_gone = true;
        self.shared.changed.notify_all();
    }
}
