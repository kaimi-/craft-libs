//! `Server::start_sink_only`: the app decides about every request, also the ones this crate
//! answers itself in a full server.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use craft_ipc::client::Client;
use craft_ipc::server::{ControlSink, Limits, Server, SinkConfig};
use craft_ipc::{LinkError, RuntimeDir};

/// Reports what reached the app, and refuses it in the app's own words.
struct Recorder(Mutex<Sender<(String, Value)>>);

impl ControlSink for Recorder {
    fn submit(&self, method: String, params: Value) -> Option<Receiver<Value>> {
        self.0.lock().unwrap().send((method, params)).unwrap();
        let (tx, rx) = channel();
        let _ = tx.send(json!({"ok": false, "error": "the app says no"}));
        Some(rx)
    }
}

struct Rig {
    server: Option<Server>,
    seen: Receiver<(String, Value)>,
    dir: PathBuf,
}

impl Rig {
    fn new(label: &str, limits: Limits) -> Self {
        let dir = std::env::temp_dir().join(format!("so-ipc-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (tx, seen) = channel();
        let server = Server::start_sink_only(
            SinkConfig {
                app: "ic".into(),
                app_version: "0.0.1".into(),
                runtime: Some(RuntimeDir::at(&dir).unwrap()),
                sink: Arc::new(Recorder(Mutex::new(tx))),
            },
            limits,
        )
        .unwrap();
        Self { server: Some(server), seen, dir }
    }

    fn connect(&self) -> Client {
        Client::connect(self.server.as_ref().unwrap().record()).unwrap()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            let _ = server.shutdown();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn every_method_but_the_session_reaches_the_app_unchanged() {
    let rig = Rig::new("all", Limits::default());
    // A full server answers `link.open` itself here: the file is missing, so `media_missing`.
    let missing = rig.dir.join("not-there.mov");
    let timeline = json!({"OTIO_SCHEMA": "ExternalReference.1", "target_url": missing}).to_string();
    let calls = [
        ("link.open", json!({"payload": {"format": "otio-json", "data": timeline}})),
        ("link.open", json!({"payload": "not an object"})),
        ("events.subscribe", json!({"events": ["doc.changed"]})),
        ("events.unsubscribe", json!({})),
        ("app.activate", json!({"token": null, "from_pid": 1, "open": {"asset": "not a moniker"}})),
        ("frames.open", json!({"w": 1})),
        ("bulk.attach", json!({"ticket": "00"})),
        ("link.resolve", json!({"asset": "x"})),
        ("asset.describe", json!({})),
        ("link.refresh", json!({})),
        ("anything.else", json!([1, 2])),
    ];
    let mut client = rig.connect();
    for (method, params) in calls {
        // One connection for all: none of them closes it, not even `bulk.attach`.
        assert_eq!(client.call(method, params.clone()), Err(LinkError::Invalid("the app says no".into())), "{method}");
        assert_eq!(rig.seen.try_recv().unwrap(), (method.to_string(), params));
    }
}

#[test]
fn the_session_methods_are_answered_without_the_app() {
    let rig = Rig::new("session", Limits::default());
    let mut client = rig.connect();
    let hello = client.call("link.hello", json!({"protocol": {"min": 1, "max": 1}})).unwrap();
    assert_eq!(hello["app"], json!("ic"));
    assert_eq!(hello["caps"], json!([]), "it must not offer what it does not answer");
    assert_eq!(client.call("link.bye", json!({})).unwrap(), json!({}));
    assert!(client.call("link.hello", json!({"protocol": {"min": 1, "max": 1}})).is_err(), "bye closes the connection");
    assert!(rig.seen.try_recv().is_err());
}

/// In a full server a subscription keeps a connection open for ever. Here it is the app's to refuse.
#[test]
fn asking_for_events_does_not_keep_a_connection_open() {
    let rig = Rig::new("idle", Limits { idle: Duration::from_millis(300), ..Limits::default() });
    let mut client = rig.connect();
    assert!(client.call("events.subscribe", json!({"events": ["doc.changed"]})).is_err());
    // The timeout only keeps a failure from hanging the test run.
    let closed = client.next_event(Some(Duration::from_secs(60)));
    assert!(closed.is_err(), "the idle limit closes it: {closed:?}");
}
