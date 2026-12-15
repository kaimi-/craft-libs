# craft-worker

`craft-worker` runs a worker process and carries length-prefixed frames between it and its parent over the child's standard input and output. It owns the process and the framing only: it does not know what a frame means, and it applies no OS confinement. Standard library only, no `unsafe`, no panics. It depends on no app and on no other Craft crate.

## Frames

A 4-byte little-endian payload length `n`, a 1-byte kind, then `n` payload bytes.

- `FrameWriter::write_frame(kind, payload)` writes one whole frame under one lock, through a buffer, and flushes it. It returns an `io::Error` on a broken pipe, and every later write fails too. `close_input` closes the pipe.
- `run_reader` (on the calling thread) and `spawn_reader` (on a new one) read frames. The caller gives `bound: Fn(u8) -> Option<u32>`: the largest payload per kind, `None` for a kind that does not exist. The length is checked against it before anything is allocated, so a declared length of 4 GiB costs nothing. The reader ends with one `Item::End(EndReason)`: `Clean` (end at a frame boundary), `Truncated` (end inside a frame), `Oversized { kind, len }`, `UnknownKind(kind)` or `Io(kind)`.
- A reader delivers into a `Sink`, whose `send` may block. `bounded(capacity)` returns a `QueueSink` and an `Inbox`: the reader starts no new frame while `capacity` items wait, so a slow consumer holds it to `capacity` frames read ahead. To merge into a channel of your own without an extra thread, pass a closure `move |item| tx.send(Wrapper::from(item)).is_ok()`; with a closure the reader can hold one frame beyond the channel's capacity while `send` blocks.

## Parent

`spawn(&Program { path, args }, &SpawnOptions::new(dir).keep("PATH"))` starts the child with standard input and output piped, standard error on the null device, the environment emptied except the variables named by `keep` (copied from the parent when set), `dir` as working directory, and, on Windows, `CREATE_NO_WINDOW`.

`WorkerChild` has `writer()`, `take_output()` (once), `close_input()`, `pid()`, `try_wait()`, `kill()`, `try_kill()` and `wait_after_kill()`. The `Child` is behind a mutex that is held only for `try_wait` and `kill`, never across a blocking call. So `kill` never blocks, even while another thread is blocked writing to a child that does not read; that write then returns an error. `kill` is idempotent and fine after the child has exited. `try_kill` uses `try_lock` and returns `None` when the lock was busy, for a thread that must never wait. `wait_after_kill(within)` kills, then polls `try_wait` (a pause of 0.2 to 10 ms) so it holds no lock while it waits; it returns `Some(status)` once the child is reaped and `None` if it still is not after `within` (the kill was sent; a later `try_wait` can still reap it). Dropping a `WorkerChild` does not kill the child.

The child gets only descriptors 0, 1 and 2 as far as Rust's close-on-exec default goes: a descriptor that the parent opened without it (another library's, or inherited from the shell) is inherited. The test `the_worker_holds_no_descriptor_but_0_1_and_2` shows what its test process passes on.

## Child

`child::input(bound, sink, eof_code, violation_code)` reads standard input on a thread and delivers frames to the sink. When the input ends, at a frame boundary or inside a frame, the process exits at once with `eof_code`. That is how a worker dies with its parent on every platform, without polling: the parent's end of the pipe closes when the parent exits, however it exits (`SIGKILL` too). While the sink waits (in `ready` or `send`) the reader does not read, so the end of input, the parent's death, goes unseen until the sink frees up. Use a sink that never waits, for example a closure that treats a full channel as a violation and exits. An input that breaks the framing leaves the stream unusable; the process exits with `violation_code`. `child::output()` is a `FrameWriter` over standard output; nothing else may write there.

## Tests

`tests/it/` is the one integration binary. It starts `examples/worker_child.rs` as the worker, found beside the test binary. `cargo test -p craft-worker` builds the example; `cargo test --test it` alone does not rebuild it, so rebuild with `cargo build -p craft-worker --examples` after a change to the crate. The parent-death test kills an intermediate process with `SIGKILL` and waits for the worker to go (Unix only). Windows and macOS have not been run.
