//! A worker process and the frames it exchanges with its parent.
//!
//! The parent starts a child program with standard input and output piped ([`spawn`]); the two
//! exchange frames: a 4-byte little-endian payload length, a 1-byte kind, then the payload. The
//! crate owns only the process and the framing; it knows nothing of what a frame means and applies
//! no OS confinement. Standard library only.
//!
//! - [`FrameWriter`] writes whole frames, one lock per frame.
//! - [`run_reader`] and [`spawn_reader`] read frames, check each length against a bound the caller
//!   gives per kind before allocating, and hand the items to a [`Sink`]. [`bounded`] is a sink
//!   with a blocking capacity; a closure can feed the caller's own channel instead.
//! - [`WorkerChild`] is the parent's handle: writer, output, `kill` that never blocks.
//! - [`child`] is the other end: [`child::input`] ends the process when its parent's pipe closes,
//!   which is how a worker dies with its parent on every platform, without polling.
//!
//! No panics and no `unsafe`; every failure is an `io::Error` or an [`EndReason`].

mod frame;
mod parent;
mod reader;

pub mod child;

pub use frame::{FrameWriter, HEADER_LEN};
pub use parent::{Program, SpawnOptions, WorkerChild, spawn};
pub use reader::{EndReason, Frame, Inbox, Item, QueueSink, RecvError, Sink, bounded, run_reader, spawn_reader};
