use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use crate::frame::FrameWriter;

/// The program to start as a worker: usually the current executable and an argument that selects the
/// worker mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub path: PathBuf,
    pub args: Vec<OsString>,
}

/// How [`spawn`] sets up the child.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpawnOptions {
    /// The child's working directory.
    pub current_dir: PathBuf,
    /// The only environment variables the child gets, each copied from the parent when it is set
    /// there. Everything else is removed.
    pub keep_env: Vec<OsString>,
}

impl SpawnOptions {
    /// Options with an empty environment.
    pub fn new(current_dir: impl Into<PathBuf>) -> Self {
        SpawnOptions { current_dir: current_dir.into(), keep_env: Vec::new() }
    }

    /// Also passes the variable `name` through.
    #[must_use]
    pub fn keep(mut self, name: impl Into<OsString>) -> Self {
        self.keep_env.push(name.into());
        self
    }
}

/// Starts `program` with piped standard input and output, standard error to the null device, an
/// emptied environment but for `options.keep_env`, and `options.current_dir` as working directory.
/// On Windows the child gets no console window.
pub fn spawn(program: &Program, options: &SpawnOptions) -> io::Result<WorkerChild> {
    let mut cmd = Command::new(&program.path);
    cmd.args(&program.args).env_clear().current_dir(&options.current_dir);
    for name in &options.keep_env {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn()?;
    let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other("worker pipes missing"));
    };
    Ok(WorkerChild { pid: child.id(), child: Mutex::new(child), writer: Arc::new(FrameWriter::new(stdin)), output: Mutex::new(Some(stdout)) })
}

/// A running worker. The `Child` sits behind a mutex held only for `try_wait` and `kill`, never
/// across a blocking call, so [`kill`](Self::kill) is safe from any
/// thread at any time. Dropping the handle does not kill the child; closing its input does end it
/// when it uses [`child::input`](crate::child::input).
pub struct WorkerChild {
    pid: u32,
    child: Mutex<Child>,
    writer: Arc<FrameWriter>,
    output: Mutex<Option<ChildStdout>>,
}

impl WorkerChild {
    /// The child's process id.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The writer onto the child's input; clone the `Arc` to share it.
    pub fn writer(&self) -> &Arc<FrameWriter> {
        &self.writer
    }

    /// The child's output, for [`spawn_reader`](crate::spawn_reader). `Some` once; `None` after.
    pub fn take_output(&self) -> Option<ChildStdout> {
        self.output.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    /// Closes the child's input.
    pub fn close_input(&self) {
        self.writer.close_input();
    }

    fn lock(&self) -> MutexGuard<'_, Child> {
        self.child.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Kills the child (SIGKILL, `TerminateProcess`). Does not wait for it to end, so it never blocks,
    /// not even while another thread is blocked writing to the child. Idempotent; fine after the child
    /// has exited. A write blocked on the child's input returns an error once the child is gone.
    pub fn kill(&self) -> io::Result<()> {
        kill_child(&mut self.lock())
    }

    /// [`kill`](Self::kill) if the child lock is free right now; `None` when it was busy. A frame thread
    /// uses this so it never waits.
    pub fn try_kill(&self) -> Option<io::Result<()>> {
        match self.child.try_lock() {
            Ok(mut child) => Some(kill_child(&mut child)),
            Err(TryLockError::Poisoned(p)) => Some(kill_child(&mut p.into_inner())),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    /// The exit status if the child has ended (and is now reaped), else `None`.
    pub fn try_wait(&self) -> io::Result<Option<ExitStatus>> {
        self.lock().try_wait()
    }

    /// Kills the child if it still runs, then waits up to `within` for it to be reaped: `Some(status)`
    /// once it is, `None` if it is still not (the kill was sent; a later `try_wait` can still reap it).
    /// The lock is taken only for each `try_wait`, so a concurrent `kill` is never held up, and a child
    /// that cannot be reaped (for example one in uninterruptible sleep) cannot hold the caller longer
    /// than `within`. Calling it again after the reap returns the status again.
    pub fn wait_after_kill(&self, within: Duration) -> io::Result<Option<ExitStatus>> {
        self.kill()?;
        let deadline = Instant::now().checked_add(within);
        let mut pause = Duration::from_micros(200);
        loop {
            if let Some(status) = self.try_wait()? {
                return Ok(Some(status));
            }
            let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            if left.is_some_and(|l| l.is_zero()) {
                return Ok(None);
            }
            std::thread::sleep(left.map_or(pause, |l| pause.min(l)));
            pause = (pause * 2).min(Duration::from_millis(10));
        }
    }
}

fn kill_child(child: &mut Child) -> io::Result<()> {
    match child.try_wait() {
        Ok(Some(_)) => Ok(()),
        _ => match child.kill() {
            // Raced with the child's own exit.
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(()),
            other => other,
        },
    }
}

impl std::fmt::Debug for WorkerChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerChild").field("pid", &self.pid).finish_non_exhaustive()
    }
}
