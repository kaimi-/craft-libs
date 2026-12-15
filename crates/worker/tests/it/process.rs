use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use craft_worker::{EndReason, Item, WorkerChild, spawn};

use crate::support::{GENEROUS, next_frame, options, start, wait_until, worker_program};

const EOF_CODE: i32 = 7;
const VIOLATION_CODE: i32 = 9;

fn reap(child: &WorkerChild) -> std::process::ExitStatus {
    child.wait_after_kill(GENEROUS).unwrap().expect("the killed worker was reaped within the bound")
}

fn exit_code(child: &WorkerChild) -> Option<i32> {
    wait_until("the worker to exit", || child.try_wait().unwrap().is_some());
    child.try_wait().unwrap().unwrap().code()
}

#[test]
fn frames_go_to_the_worker_and_come_back() {
    let (child, inbox) = start("echo", &options(), 2);
    let big: Vec<u8> = (0..=255u8).cycle().take(300_000).collect();
    // The worker echoes as it reads, so a large frame needs the reply drained meanwhile.
    let writer = Arc::clone(child.writer());
    let big_copy = big.clone();
    let sender = std::thread::spawn(move || {
        writer.write_frame(1, b"hello").unwrap();
        writer.write_frame(2, &[]).unwrap();
        writer.write_frame(3, &big_copy).unwrap();
    });
    let a = next_frame(&inbox);
    assert_eq!((a.kind, a.payload.as_slice()), (1, &b"hello"[..]));
    let b = next_frame(&inbox);
    assert_eq!((b.kind, b.payload.len()), (2, 0));
    let c = next_frame(&inbox);
    assert_eq!((c.kind, c.payload), (3, big));
    sender.join().unwrap();
    reap(&child);
}

#[test]
fn a_worker_exits_by_itself_when_its_input_is_closed() {
    let (child, inbox) = start("echo", &options(), 2);
    assert_eq!(child.try_wait().unwrap(), None, "the worker runs while its input is open");
    child.close_input();
    assert_eq!(exit_code(&child), Some(EOF_CODE));
    assert!(child.writer().write_frame(1, b"late").is_err());
    assert_eq!(inbox.recv_timeout(GENEROUS), Ok(Item::End(EndReason::Clean)));
}

#[test]
fn a_worker_given_a_broken_stream_exits_with_the_violation_code() {
    let (child, _inbox) = start("echo", &options(), 2);
    child.writer().write_frame(200, b"no such kind").unwrap();
    assert_eq!(exit_code(&child), Some(VIOLATION_CODE));
}

#[test]
fn try_wait_before_and_after_exit_and_kill_after_exit_is_fine() {
    let (child, _inbox) = start("echo", &options(), 2);
    assert!(child.pid() > 0);
    assert_eq!(child.try_wait().unwrap(), None);
    child.close_input();
    wait_until("exit", || child.try_wait().unwrap().is_some());
    assert!(child.try_wait().unwrap().is_some());
    child.kill().unwrap();
    child.kill().unwrap();
    assert!(child.try_kill().is_some_and(|r| r.is_ok()));
}

#[test]
fn wait_after_kill_reaps_a_running_worker_and_again_after() {
    let (child, inbox) = start("deaf", &options(), 2);
    let status = reap(&child);
    assert!(!status.success());
    assert_eq!(child.try_wait().unwrap(), Some(status));
    assert_eq!(child.wait_after_kill(GENEROUS).unwrap(), Some(status));
    assert_eq!(inbox.recv_timeout(GENEROUS), Ok(Item::End(EndReason::Clean)), "the output closed with the worker");
}

#[test]
fn try_kill_acts_when_the_lock_is_free() {
    let (child, _inbox) = start("deaf", &options(), 2);
    assert!(child.try_kill().is_some());
    reap(&child);
}

#[test]
fn kill_ends_a_write_blocked_on_a_worker_that_does_not_read() {
    let (child, _inbox) = start("deaf", &options(), 2);
    let writer = Arc::clone(child.writer());
    // Far more than a pipe holds (64 KiB on Linux), and the worker never reads it.
    let blocked = std::thread::spawn(move || writer.write_frame(1, &vec![0u8; 8 << 20]));
    std::thread::sleep(Duration::from_millis(200));
    child.kill().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(blocked.join().unwrap()).ok());
    let result = rx.recv_timeout(GENEROUS).expect("the blocked write returned after kill");
    assert!(result.is_err());
    let status = reap(&child);
    assert!(!status.success());
    assert!(child.writer().write_frame(1, b"x").is_err());
}

#[test]
fn the_output_is_taken_once() {
    let child = spawn(&worker_program("deaf"), &options()).unwrap();
    assert!(child.take_output().is_some());
    assert!(child.take_output().is_none());
    reap(&child);
}

#[test]
fn a_missing_program_is_an_error() {
    let mut program = worker_program("deaf");
    program.path.set_file_name("no-such-worker-program");
    assert!(spawn(&program, &options()).is_err());
}

#[test]
fn the_environment_is_emptied_but_for_the_kept_variables_and_the_directory_is_set() {
    let dir = std::env::temp_dir().canonicalize().unwrap();
    let kept = options().keep("PATH").keep("CRAFT_WORKER_SURELY_UNSET");
    // HOME, USER and LANG are what a worker must not inherit; the test process usually has some.
    let (child, inbox) = start("info", &kept, 2);
    let cwd = next_frame(&inbox);
    let env = next_frame(&inbox);
    let names: BTreeSet<String> = String::from_utf8(env.payload).unwrap().lines().map(str::to_owned).collect();
    let allowed: BTreeSet<String> = ["PATH".to_owned()].into();
    assert!(names.is_subset(&allowed), "the worker saw {names:?}");
    assert_eq!(names.contains("PATH"), std::env::var_os("PATH").is_some());
    assert_eq!(std::path::PathBuf::from(String::from_utf8(cwd.payload).unwrap()).canonicalize().unwrap(), dir);
    reap(&child);

    let (bare, inbox) = start("info", &options(), 2);
    let _ = next_frame(&inbox);
    assert!(next_frame(&inbox).payload.is_empty(), "no variable is kept by default");
    reap(&bare);
}

#[cfg(unix)]
#[test]
fn the_worker_holds_no_descriptor_but_0_1_and_2() {
    // A descriptor the worker inherits is a handle on something of the parent's (a file, a socket) that
    // its confinement would otherwise keep out of reach, so a leak here is a hole.
    let (child, inbox) = start("fds", &options(), 2);
    let list = String::from_utf8(next_frame(&inbox).payload).unwrap();
    assert!(list.is_empty(), "the worker holds descriptors: {list}");
    reap(&child);
}

#[cfg(unix)]
fn process_gone(pid: u32) -> bool {
    if cfg!(target_os = "linux") {
        // A zombie nobody reaped yet is gone for our purpose.
        return match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat.rsplit(')').next().is_some_and(|rest| rest.trim_start().starts_with('Z')),
            Err(_) => true,
        };
    }
    !Command::new("kill").args(["-0", &pid.to_string()]).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

#[cfg(unix)]
#[test]
fn the_worker_exits_when_its_parent_is_killed() {
    // The intermediate process starts an echo worker and prints its pid; SIGKILL leaves it no chance to
    // clean up, so only the closed pipe can end the worker.
    let program = worker_program("spawner");
    let mut middle = Command::new(&program.path).arg("spawner").stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(middle.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let pid: u32 = line.trim().parse().expect("the intermediate printed the worker's pid");
    assert!(!process_gone(pid), "the worker runs while its parent lives");
    middle.kill().unwrap();
    middle.wait().unwrap();
    wait_until("the worker to end after its parent was killed", || process_gone(pid));
}

#[test]
fn a_zero_wait_after_kill_returns_at_once_and_the_reap_still_comes() {
    let (child, _inbox) = start("deaf", &options(), 2);
    // Either already reaped or not yet; the kill was sent in both cases.
    let first = child.wait_after_kill(Duration::ZERO).unwrap();
    let status = reap(&child);
    if let Some(early) = first {
        assert_eq!(early, status);
    }
}
