//! The worker's side: frames over its own standard input and output.

use std::io::{self, Read};
use std::thread::JoinHandle;

use crate::frame::FrameWriter;
use crate::reader::{EndReason, Item, Sink, run_reader};

/// A [`FrameWriter`] over this process's standard output. Nothing else may write to standard output.
pub fn output() -> FrameWriter {
    FrameWriter::new(io::stdout())
}

struct ExitOnEnd<S> {
    sink: S,
    eof_code: i32,
    violation_code: i32,
}

impl<S: Sink> Sink for ExitOnEnd<S> {
    fn ready(&mut self) -> bool {
        self.sink.ready()
    }

    fn send(&mut self, item: Item) -> bool {
        match item {
            Item::End(EndReason::Clean | EndReason::Truncated) => std::process::exit(self.eof_code),
            Item::End(_) => std::process::exit(self.violation_code),
            frame => self.sink.send(frame),
        }
    }
}

/// Reads frames from this process's standard input on a new thread and delivers them to `sink`. When
/// the input ends, at a frame boundary or inside a frame, the process exits at once with `eof_code`:
/// that is how a worker dies with its parent, on every platform, without polling. An input that
/// breaks the framing (a length over the bound, an unknown kind, an I/O error) leaves the stream
/// unusable, so the process exits with `violation_code`. The sink only ever receives frames.
///
/// While the sink waits (in `ready` or `send`) the reader does not read, so the end of input, the
/// parent's death, goes unseen until the sink frees up. Use a sink that never waits, for example a
/// closure that treats a full channel as a violation.
pub fn input<B, S>(bound: B, sink: S, eof_code: i32, violation_code: i32) -> io::Result<JoinHandle<()>>
where
    B: Fn(u8) -> Option<u32> + Send + 'static,
    S: Sink + 'static,
{
    input_from(io::stdin(), bound, sink, eof_code, violation_code)
}

fn input_from<R, B, S>(r: R, bound: B, sink: S, eof_code: i32, violation_code: i32) -> io::Result<JoinHandle<()>>
where
    R: Read + Send + 'static,
    B: Fn(u8) -> Option<u32> + Send + 'static,
    S: Sink + 'static,
{
    std::thread::Builder::new().name("craft-worker-input".into()).spawn(move || run_reader(r, bound, ExitOnEnd { sink, eof_code, violation_code }))
}
