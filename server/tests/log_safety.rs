//! What a client sends must never reach the server's log as it was sent.
//!
//! Its own test binary, because it installs the process-wide tracing
//! subscriber that captures the log, and only one can be installed.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use runa_server::build_router;
use runa_server::sha2::{Digest, Sha256};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

/// Everything the subscriber writes, kept for the test to read.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn header(room: &str, ft: u8) -> Vec<u8> {
    [0x52u8, 0x55, 0x01, ft]
        .iter()
        .copied()
        .chain(hex::decode(room).unwrap())
        .chain([0u8; 4])
        .chain([1u8, 2, 3, 4])
        .chain([0u8; 4])
        .collect()
}

fn json_frame(room: &str, ft: u8, body: Value) -> Message {
    let mut f = header(room, ft);
    f.extend_from_slice(&serde_json::to_vec(&body).unwrap());
    Message::Binary(f.into())
}

/// A purge request id is chosen by the client, and one alone in a room it
/// made is the whole cohort that acks it (audit S7). It used to be written
/// raw into the log at the deployed level, so a newline in it started a line
/// of the client's own, which journald stores as an entry of its own, and an
/// escape sequence reached whoever read the log in a terminal.
#[tokio::test]
async fn a_purge_request_id_cannot_write_lines_or_escapes_into_the_log() {
    let captured = Captured::default();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_env_filter("runa_server=info")
            .with_ansi(false)
            .with_writer(captured.clone())
            .finish(),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = runa_server::config::Config {
        auth_floor: Duration::from_millis(10),
        dist_dir: "/nonexistent".into(),
        ..Default::default()
    };
    let app = build_router(runa_server::AppState::new(cfg));
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    let server = format!("http://{addr}");

    let mut auth = [0u8; 32];
    getrandom::fill(&mut auth).unwrap();
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).unwrap();
    let verifier: [u8; 32] = Sha256::digest(auth).into();
    let created: Value = reqwest::Client::new()
        .post(format!("{server}/api/rooms/unlisted"))
        .json(&json!({
            "verifier": B64.encode(verifier),
            "kdf": { "m_kib": 65536, "t": 3, "p": 1, "salt": B64.encode(salt) },
            "ttl": { "kind": "idle-peers", "secs": 3600 },
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let room = created["room_id"].as_str().unwrap().to_string();

    let url = format!("ws://{addr}/socket/{room}");
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let join = json!({ "auth_key": B64.encode(auth), "pubkey": B64.encode([7u8; 32]) });
    ws.send(json_frame(&room, 0x01, join)).await.unwrap();

    let forged = "x\n2026-12-19T00:00:00.000000Z  INFO runa_server: FORGED LINE peer=203.0.113.7 \u{1b}[31mred\u{1b}[0m";
    ws.send(json_frame(&room, 0x14, json!({ "request_id": forged }))).await.unwrap();

    // The lone member's ack completes the cohort: the room is purged and the
    // socket closed with 4010.
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(m) = ws.next().await {
            match m {
                Ok(Message::Close(f)) => return f.map(|f| u16::from(f.code)),
                Ok(_) => continue,
                Err(_) => return None,
            }
        }
        None
    })
    .await
    .unwrap();
    assert_eq!(closed, Some(4010), "the purge did not run, so the test proves nothing");

    let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("purging"), "the purge was not logged at all:\n{log}");
    assert!(!log.contains('\u{1b}'), "an escape sequence from the client reached the log:\n{log}");
    for line in log.lines() {
        assert!(!line.contains("FORGED LINE"), "the client wrote a line into the log: {line:?}");
    }
}
