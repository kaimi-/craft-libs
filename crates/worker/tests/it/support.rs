use std::path::PathBuf;
use std::time::{Duration, Instant};

use craft_worker::{Frame, Inbox, Item, Program, SpawnOptions, WorkerChild, bounded, spawn, spawn_reader};

/// Far longer than any step takes; a bound to give up at, never an expectation.
pub const GENEROUS: Duration = Duration::from_secs(60);

/// Kinds 1 to 3 exist, up to 4 MiB, like the example worker.
pub fn bound(kind: u8) -> Option<u32> {
    (1..=3).contains(&kind).then_some(4 << 20)
}

/// The example worker, which `cargo test` builds beside this binary.
pub fn worker_program(role: &str) -> Program {
    let exe = std::env::current_exe().expect("test binary path");
    let debug_dir = exe.parent().and_then(|deps| deps.parent()).expect("target dir");
    let mut path: PathBuf = debug_dir.join("examples").join("worker_child");
    path.set_extension(std::env::consts::EXE_EXTENSION);
    assert!(path.is_file(), "example worker not built: {}", path.display());
    Program { path, args: vec![role.into()] }
}

pub fn options() -> SpawnOptions {
    SpawnOptions::new(std::env::temp_dir())
}

/// A worker with its output read into an inbox of `capacity`.
pub fn start(role: &str, options: &SpawnOptions, capacity: usize) -> (WorkerChild, Inbox) {
    let child = spawn(&worker_program(role), options).expect("spawn worker");
    let (sink, inbox) = bounded(capacity);
    let out = child.take_output().expect("output");
    spawn_reader(out, bound, sink).expect("reader thread");
    (child, inbox)
}

pub fn next_frame(inbox: &Inbox) -> Frame {
    match inbox.recv_timeout(GENEROUS) {
        Ok(Item::Frame(f)) => f,
        other => panic!("expected a frame, got {other:?}"),
    }
}

pub fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + GENEROUS;
    while !done() {
        assert!(Instant::now() < deadline, "gave up waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}
