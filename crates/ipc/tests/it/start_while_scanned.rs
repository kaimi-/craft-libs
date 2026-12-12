//! A server that starts while others look for running instances. Every client scans, and so does
//! every server that starts, so a scan falls into the middle of a start sooner or later. A scan
//! removes what dead instances left behind, and must not take a starting one for dead.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use craft_ipc::client::Client;
use craft_ipc::server::{Activate, Activation, ControlSink, FrameOpen, Frames, Server, ServerConfig};
use craft_ipc::{Discovery, LinkError, RuntimeDir};

struct Answers;
impl ControlSink for Answers {
    fn submit(&self, _method: String, _params: Value) -> Option<Receiver<Value>> {
        let (tx, rx) = channel();
        let _ = tx.send(json!({"ok": true, "result": {}}));
        Some(rx)
    }
}
struct NoActivate;
impl Activate for NoActivate {
    fn activate(&self, _t: Option<String>, _p: Option<u32>, _o: Option<Value>) -> Activation {
        Activation::No
    }
}
struct NoFrames;
impl Frames for NoFrames {
    fn open(&self, _p: &serde_json::Map<String, Value>) -> Result<FrameOpen, LinkError> {
        Err(LinkError::NotReady("no frames".into()))
    }
    fn render(&self, _t: &str, _h: &Value) -> Result<(Value, Vec<u8>), LinkError> {
        Err(LinkError::NotReady("no frames".into()))
    }
    fn close_ticket(&self, _t: &str) {}
}

#[test]
fn a_server_that_starts_while_others_scan_is_found_and_answers() {
    let dir = std::env::temp_dir().join(format!("cl-ipc-scanned-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let runtime = RuntimeDir::at(&dir).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let scanners: Vec<_> = (0..3)
        .map(|_| {
            let (runtime, stop) = (runtime.clone(), Arc::clone(&stop));
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let _ = Discovery::scan(&runtime);
                }
            })
        })
        .collect();
    let mut failures = Vec::new();
    for round in 0..60 {
        let started = Server::start(ServerConfig {
            app: "ec".into(),
            app_version: "0.0.1".into(),
            instance: None,
            runtime: Some(runtime.clone()),
            tcp_port: None,
            sink: Arc::new(Answers),
            activate: Arc::new(NoActivate),
            frames: Arc::new(NoFrames),
        });
        let server = match started {
            Ok(server) => server,
            Err(err) => {
                failures.push(format!("round {round}: the start failed: {err}"));
                continue;
            }
        };
        // Long enough for every scanner to have looked at the finished server.
        std::thread::sleep(Duration::from_millis(20));
        match Discovery::scan(&runtime) {
            Ok(live) if live.len() == 1 => {}
            Ok(live) => failures.push(format!("round {round}: {} instances found", live.len())),
            Err(err) => failures.push(format!("round {round}: the scan failed: {err}")),
        }
        if let Err(err) = Client::connect(server.record()).and_then(|mut client| client.call("anything", json!({}))) {
            failures.push(format!("round {round}: the server cannot be reached: {err}"));
        }
        if let Err(err) = server.shutdown() {
            failures.push(format!("round {round}: the stop failed: {err}"));
        }
    }
    stop.store(true, Ordering::SeqCst);
    for scanner in scanners {
        scanner.join().unwrap();
    }
    // A stop leaves nothing, whoever removed it.
    let until = Instant::now() + Duration::from_secs(5);
    while std::fs::read_dir(&dir).unwrap().next().is_some() && Instant::now() < until {
        let _ = Discovery::scan(&runtime);
    }
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().map(|entry| entry.file_name()).collect();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(failures.is_empty(), "{} failures, the first: {:?}", failures.len(), &failures[..failures.len().min(6)]);
    assert!(left.is_empty(), "{left:?}");
}
