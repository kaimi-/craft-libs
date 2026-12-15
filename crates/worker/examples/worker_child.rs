//! The worker the integration tests start. Its first argument picks a role. Not an API.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use craft_worker::{Item, Program, SpawnOptions, child, spawn};

const EOF_CODE: i32 = 7;
const VIOLATION_CODE: i32 = 9;

fn bound(kind: u8) -> Option<u32> {
    (1..=3).contains(&kind).then_some(4 << 20)
}

fn park() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn echo() -> ! {
    let out = Arc::new(child::output());
    let back = Arc::clone(&out);
    let sink = move |item: Item| {
        if let Item::Frame(f) = item {
            return back.write_frame(f.kind, &f.payload).is_ok();
        }
        true
    };
    if child::input(bound, sink, EOF_CODE, VIOLATION_CODE).is_err() {
        std::process::exit(2);
    }
    park()
}

fn report(frames: &[(u8, Vec<u8>)]) -> ! {
    let out = child::output();
    for (kind, payload) in frames {
        if out.write_frame(*kind, payload).is_err() {
            std::process::exit(2);
        }
    }
    // Stay up like a worker, until the parent closes the pipe.
    if child::input(bound, |_: Item| true, EOF_CODE, VIOLATION_CODE).is_err() {
        std::process::exit(2);
    }
    park()
}

fn info() -> ! {
    let cwd = std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default();
    let env: Vec<String> = std::env::vars_os().map(|(k, _)| k.to_string_lossy().into_owned()).collect();
    report(&[(1, cwd.into_bytes()), (2, env.join("\n").into_bytes())])
}

fn fds() -> ! {
    // Descriptors other than 0, 1 and 2, leaving out the one this listing opens itself.
    let dir = if cfg!(target_os = "linux") { "/proc/self/fd" } else { "/dev/fd" };
    let mut open = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let target = std::fs::read_link(entry.path()).map(|p| p.display().to_string()).unwrap_or_default();
            let own = target.starts_with("/proc/") || target.starts_with("/dev/fd");
            if !own && name.parse::<u32>().is_ok_and(|n| n > 2) {
                open.push(format!("{name}->{target}"));
            }
        }
    }
    report(&[(1, open.join("\n").into_bytes())])
}

/// Starts an `echo` child, prints its pid and waits to be killed.
fn spawner() -> ! {
    let Ok(path) = std::env::current_exe() else { std::process::exit(2) };
    let program = Program { path, args: vec!["echo".into()] };
    let Ok(worker) = spawn(&program, &SpawnOptions::new(std::env::temp_dir())) else { std::process::exit(2) };
    println!("{}", worker.pid());
    let _ = std::io::stdout().flush();
    park()
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("echo") => echo(),
        Some("deaf") => park(),
        Some("info") => info(),
        Some("fds") => fds(),
        Some("spawner") => spawner(),
        _ => std::process::exit(2),
    }
}
