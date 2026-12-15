use std::io::{self, BufWriter, Write};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Bytes before a payload: 4 of little-endian length, 1 of kind.
pub const HEADER_LEN: usize = 5;

type Sink = BufWriter<Box<dyn Write + Send>>;

/// Writes whole frames to a pipe. One frame per call, under one lock, through a buffer, flushed per
/// frame, so two threads never interleave frames. After a failed write the stream may hold half a
/// frame, so every later write fails too.
pub struct FrameWriter {
    inner: Mutex<Option<Sink>>,
}

impl FrameWriter {
    /// A writer over `out`.
    pub fn new<W: Write + Send + 'static>(out: W) -> Self {
        let boxed: Box<dyn Write + Send> = Box::new(out);
        FrameWriter { inner: Mutex::new(Some(BufWriter::new(boxed))) }
    }

    fn lock(&self) -> MutexGuard<'_, Option<Sink>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes one frame and flushes it. Blocks while the pipe is full; the lock is held meanwhile,
    /// so [`close_input`](Self::close_input) waits behind a blocked write (`kill` the child to end it).
    /// A broken pipe, a closed writer or a payload over `u32::MAX` bytes is an `Err`.
    pub fn write_frame(&self, kind: u8, payload: &[u8]) -> io::Result<()> {
        let len = u32::try_from(payload.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame payload over u32::MAX bytes"))?;
        let mut guard = self.lock();
        let Some(out) = guard.as_mut() else {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "frame writer closed"));
        };
        let result =
            out.write_all(&len.to_le_bytes()).and_then(|()| out.write_all(&[kind])).and_then(|()| out.write_all(payload)).and_then(|()| out.flush());
        if result.is_err() {
            *guard = None;
        }
        result
    }

    /// Flushes and drops the underlying writer. For a child's input pipe this closes it, which the
    /// child sees as end of input. Later writes fail with `BrokenPipe`. Idempotent.
    pub fn close_input(&self) {
        let taken = self.lock().take();
        if let Some(mut out) = taken {
            let _ = out.flush();
        }
    }
}

impl std::fmt::Debug for FrameWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameWriter").finish_non_exhaustive()
    }
}
