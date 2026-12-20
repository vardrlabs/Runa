//! PROTOCOL.md amendment J: the server's epoch rules, end to end.
use std::net::SocketAddr;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use runa_server::build_router;
use runa_server::sha2::{Digest, Sha256};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

type Ws = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>;

async fn spawn(cfg: runa_server::config::Config) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(runa_server::AppState::new(cfg));
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    format!("http://{addr}")
}

fn cfg_with(overlap_ms: u64, min_ms: u64) -> runa_server::config::Config {
    runa_server::config::Config {
        auth_floor: Duration::from_millis(10),
        dist_dir: "/nonexistent".into(),
        epoch_overlap: Duration::from_millis(overlap_ms),
        epoch_min_interval: Duration::from_millis(min_ms),
        ..Default::default()
    }
}

fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).unwrap();
    b
}

fn rand16() -> [u8; 16] {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).unwrap();
    b
}

struct Keys {
    hex: String,
    auth: [u8; 32],
}

async fn create(server: &str) -> Keys {
    let auth = rand32();
    let h: [u8; 32] = Sha256::digest(auth).into();
    let r = reqwest::Client::new()
        .post(format!("{server}/api/rooms/unlisted"))
        .json(&json!({
            "verifier": B64.encode(h),
            "kdf": {"m_kib": 65536, "t": 3, "p": 1, "salt": B64.encode(rand16())},
            "ttl": {"kind": "idle-peers", "secs": 3600},
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let body: Value = r.json().await.unwrap();
    Keys { hex: body["room_id"].as_str().unwrap().to_string(), auth }
}

fn frame(room_hex: &str, ft: u8, epoch: u32, body: &[u8]) -> Message {
    let mut f: Vec<u8> = vec![0x52, 0x55, 0x01, ft];
    f.extend_from_slice(&hex::decode(room_hex).unwrap());
    f.extend_from_slice(&epoch.to_be_bytes());
    f.extend_from_slice(&[1, 2, 3, 4]);
    f.extend_from_slice(&[0u8; 4]);
    f.extend_from_slice(body);
    Message::Binary(f.into())
}

async fn connect(server: &str, hex: &str) -> Ws {
    let url = format!("{}/socket/{hex}", server.replacen("http://", "ws://", 1));
    tokio_tungstenite::connect_async(url.into_client_request().unwrap()).await.unwrap().0
}

async fn next_ft(ws: &mut Ws, ft: u8) -> Vec<u8> {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timeout")
            .expect("closed")
            .unwrap();
        if let Message::Binary(b) = m {
            if b.len() >= 4 && b[3] == ft {
                return b.to_vec();
            }
        }
    }
}

fn json_body(f: &[u8]) -> Value {
    serde_json::from_slice(&f[32..]).unwrap()
}

fn epoch_of(f: &[u8]) -> u32 {
    u32::from_be_bytes([f[20], f[21], f[22], f[23]])
}

/// Every frame of one type that arrives within `ms`.
async fn frames_of(ws: &mut Ws, ft: u8, ms: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Ok(Some(Ok(Message::Binary(b)))) => {
                if b.len() >= 4 && b[3] == ft {
                    out.push(b.to_vec());
                }
            }
            Ok(Some(Ok(_))) => {}
            _ => return out,
        }
    }
}

/// Joins with a well-formed dummy key-agreement key (the server checks lengths
/// only), so the peer can be handed an epoch key. `extra` overrides any field.
async fn join_with(server: &str, k: &Keys, extra: Value) -> (Ws, Value) {
    let mut body = json!({"kx_pubkey": B64.encode(kx_pub()), "kx_sig": B64.encode([7u8; 64])});
    for (key, v) in extra.as_object().unwrap() {
        body[key] = v.clone();
    }
    join_bare(server, k, body).await
}

/// Joins with exactly the fields given: no key agreement unless `extra` has it.
async fn join_bare(server: &str, k: &Keys, extra: Value) -> (Ws, Value) {
    let mut ws = join_raw(server, k, extra).await;
    let ack = next_ft(&mut ws, 0x02).await;
    (ws, json_body(&ack))
}

/// Sends the JOIN and returns without waiting for the answer.
async fn join_raw(server: &str, k: &Keys, extra: Value) -> Ws {
    let mut ws = connect(server, &k.hex).await;
    let mut body = json!({"auth_key": B64.encode(k.auth), "pubkey": B64.encode(rand32())});
    for (key, v) in extra.as_object().unwrap() {
        body[key] = v.clone();
    }
    ws.send(frame(&k.hex, 0x01, 0, body.to_string().as_bytes())).await.unwrap();
    ws
}

/// The close code the server ends the connection with, skipping other frames.
async fn close_code(ws: &mut Ws) -> u16 {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timeout waiting for a close")
            .expect("stream ended without a close frame")
            .unwrap();
        if let Message::Close(Some(c)) = m {
            return u16::from(c.code);
        }
    }
}

fn kx_pub() -> Vec<u8> {
    let mut p = vec![0x04u8];
    p.extend_from_slice(&rand32());
    p.extend_from_slice(&rand32());
    p
}

#[tokio::test]
async fn join_ack_reports_the_epoch_and_root_epoch() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (_a, ack) = join_with(&s, &k, json!({})).await;
    assert_eq!(ack["epoch"], 0);
    assert_eq!(ack["root_epoch"], 0);
}

#[tokio::test]
async fn an_accepted_step_reaches_every_peer_including_its_sender() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({})).await;
    let (mut b, _) = join_with(&s, &k, json!({})).await;
    a.send(frame(&k.hex, 0x20, 1, b"step-one")).await.unwrap();
    let echo = next_ft(&mut a, 0x20).await;
    let relayed = next_ft(&mut b, 0x20).await;
    assert_eq!(epoch_of(&echo), 1);
    assert_eq!(&echo[48..], b"step-one", "relayed with the 16-byte sender envelope");
    assert_eq!(echo, relayed, "the sender gets the same copy as everyone else");
    let (_c, ack) = join_with(&s, &k, json!({})).await;
    assert_eq!(ack["epoch"], 1);
}

#[tokio::test]
async fn a_step_that_skips_an_epoch_goes_nowhere() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({})).await;
    let (mut b, _) = join_with(&s, &k, json!({})).await;
    a.send(frame(&k.hex, 0x20, 2, b"skip")).await.unwrap();
    assert!(frames_of(&mut b, 0x20, 300).await.is_empty());
    assert!(frames_of(&mut a, 0x20, 100).await.is_empty());
    let (_c, ack) = join_with(&s, &k, json!({})).await;
    assert_eq!(ack["epoch"], 0);
}

#[tokio::test]
async fn steps_closer_than_the_minimum_interval_go_nowhere() {
    let s = spawn(cfg_with(30_000, 5_000)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({})).await;
    let (mut b, _) = join_with(&s, &k, json!({})).await;
    a.send(frame(&k.hex, 0x20, 1, b"one")).await.unwrap();
    let _ = next_ft(&mut b, 0x20).await;
    b.send(frame(&k.hex, 0x20, 2, b"two")).await.unwrap();
    let seen = frames_of(&mut a, 0x20, 300).await;
    assert!(seen.iter().all(|f| epoch_of(f) != 2), "a step inside the interval was relayed");
    let (_c, ack) = join_with(&s, &k, json!({})).await;
    assert_eq!(ack["epoch"], 1);
}

#[tokio::test]
async fn a_handover_reaches_the_others_but_not_its_sender() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({})).await;
    let (mut b, _) = join_with(&s, &k, json!({})).await;
    a.send(frame(&k.hex, 0x20, 0, b"handover")).await.unwrap();
    let got = next_ft(&mut b, 0x20).await;
    assert_eq!(&got[48..], b"handover");
    assert!(frames_of(&mut a, 0x20, 300).await.is_empty());
}

#[tokio::test]
async fn the_previous_epoch_is_accepted_inside_the_overlap() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({"acks": true})).await;
    a.send(frame(&k.hex, 0x20, 1, b"step")).await.unwrap();
    let _ = next_ft(&mut a, 0x20).await;
    a.send(frame(&k.hex, 0x03, 0, &[0u8; 64])).await.unwrap();
    let ack = json_body(&next_ft(&mut a, 0x09).await);
    assert_eq!(ack["ok"], true);
}

#[tokio::test]
async fn stale_frames_are_refused_once_the_overlap_has_passed() {
    let s = spawn(cfg_with(100, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({"acks": true})).await;
    let (mut b, _) = join_with(&s, &k, json!({})).await;
    a.send(frame(&k.hex, 0x20, 1, b"step")).await.unwrap();
    let _ = next_ft(&mut a, 0x20).await;
    let _ = next_ft(&mut b, 0x20).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    a.send(frame(&k.hex, 0x03, 0, &[0u8; 64])).await.unwrap();
    let ack = json_body(&next_ft(&mut a, 0x09).await);
    assert_eq!(ack, json!({"ok": false, "epoch": 1}));

    a.send(frame(&k.hex, 0x06, 0, &[0u8; 64])).await.unwrap();
    let err = json_body(&next_ft(&mut a, 0x30).await);
    assert_eq!(err["code"], 4006);
    assert!(frames_of(&mut b, 0x06, 300).await.is_empty(), "stale presence was relayed");
    assert!(frames_of(&mut b, 0x03, 100).await.is_empty(), "a stale update was relayed");
}

#[tokio::test]
async fn frames_from_an_epoch_the_room_has_not_reached_are_refused() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({"acks": true})).await;
    a.send(frame(&k.hex, 0x03, 5, &[0u8; 64])).await.unwrap();
    let ack = json_body(&next_ft(&mut a, 0x09).await);
    assert_eq!(ack, json!({"ok": false, "epoch": 0}));
}

#[tokio::test]
async fn frames_without_ciphertext_are_never_refused_for_their_epoch() {
    let s = spawn(cfg_with(50, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({"heartbeat": true})).await;
    a.send(frame(&k.hex, 0x20, 1, b"step")).await.unwrap();
    let _ = next_ft(&mut a, 0x20).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    a.send(frame(&k.hex, 0x17, 0, b"{}")).await.unwrap();
    let _pong = next_ft(&mut a, 0x18).await;
}

#[tokio::test]
async fn a_snapshot_from_an_epoch_the_room_has_not_reached_is_refused() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({})).await;
    a.send(frame(&k.hex, 0x20, 1, b"step")).await.unwrap();
    let _ = next_ft(&mut a, 0x20).await;
    let mut body = 0u64.to_be_bytes().to_vec();
    body.extend_from_slice(&[0u8; 64]);
    a.send(frame(&k.hex, 0x21, 5, &body)).await.unwrap();
    let err = json_body(&next_ft(&mut a, 0x30).await);
    assert_eq!(err["code"], 4006);
}

#[tokio::test]
async fn key_agreement_keys_travel_in_the_roster_and_peer_join() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (pa, sa) = (kx_pub(), [9u8; 64]);
    let (mut a, _) = join_with(&s, &k, json!({"kx_pubkey": B64.encode(&pa), "kx_sig": B64.encode(sa)})).await;
    let (pb, sb) = (kx_pub(), [8u8; 64]);
    let (_b, ack) = join_with(&s, &k, json!({"kx_pubkey": B64.encode(&pb), "kx_sig": B64.encode(sb)})).await;
    let first = &ack["roster"][0];
    assert_eq!(first["kx_pubkey"], B64.encode(&pa));
    assert_eq!(first["kx_sig"], B64.encode(sa));
    // A's own PEER_JOIN comes first (it is not excluded); B's is the second.
    let _own = next_ft(&mut a, 0x07).await;
    let join = json_body(&next_ft(&mut a, 0x07).await);
    assert_eq!(join["kx_pubkey"], B64.encode(&pb));
    assert_eq!(join["kx_sig"], B64.encode(sb));
}

#[tokio::test]
async fn malformed_key_agreement_keys_are_dropped() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    // 64 bytes is not an uncompressed point; a 63-byte signature is no signature.
    let (_a, _) = join_with(&s, &k, json!({"kx_pubkey": B64.encode([4u8; 64]), "kx_sig": B64.encode([1u8; 64])})).await;
    let (_b, _) = join_with(&s, &k, json!({"kx_pubkey": B64.encode(kx_pub()), "kx_sig": B64.encode([1u8; 63])})).await;
    let (_c, ack) = join_bare(&s, &k, json!({})).await;
    for entry in ack["roster"].as_array().unwrap() {
        assert!(entry.get("kx_pubkey").is_none(), "kept a malformed key: {entry}");
    }
}

#[tokio::test]
async fn purge_keeps_epoch_zero_after_the_room_has_stepped() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({})).await;
    let (mut b, _) = join_with(&s, &k, json!({})).await;
    a.send(frame(&k.hex, 0x20, 1, b"step-one")).await.unwrap();
    let _ = next_ft(&mut a, 0x20).await;
    let _ = next_ft(&mut b, 0x20).await;

    a.send(frame(&k.hex, 0x14, 1, json!({"request_id": "r1"}).to_string().as_bytes())).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    b.send(frame(&k.hex, 0x14, 1, json!({"request_id": "r1"}).to_string().as_bytes())).await.unwrap();

    let purge = next_ft(&mut a, 0x13).await;
    assert_eq!(&purge[20..24], &[0, 0, 0, 0], "server-authored frames carry epoch 0");
}

#[tokio::test]
async fn a_room_restored_from_a_ticket_keeps_its_epoch() {
    use runa_server::runar::room::{Room, RoomClass, Ttl, TtlKind};
    use runa_server::runar::ticket::{issue, RestartKey};
    let key_bytes = [5u8; 32];
    let mut cfg = cfg_with(30_000, 0);
    cfg.restart_key = Some(RestartKey(key_bytes));
    let s = spawn(cfg).await;

    let auth = rand32();
    let verifier: [u8; 32] = Sha256::digest(auth).into();
    let id = rand16();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let old = Room::new(
        id,
        RoomClass::Unlisted,
        now,
        Ttl { kind: TtlKind::IdlePeers, secs: 3600 },
        false,
        Some(verifier),
        65536,
        3,
        1,
        rand16(),
        None,
        1 << 20,
        5,
        32,
    );
    old.restore_epochs(3, 0);
    let ticket = issue(&RestartKey(key_bytes), &old, now).unwrap();
    let r = reqwest::Client::new()
        .post(format!("{s}/api/rooms/restore"))
        .json(&json!({ "ticket": ticket }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let k = Keys { hex: hex::encode(id), auth };
    let (_a, ack) = join_with(&s, &k, json!({})).await;
    assert_eq!(ack["epoch"], 3);
    assert_eq!(ack["root_epoch"], 0);
}

#[tokio::test]
async fn a_client_without_key_agreement_is_refused_a_rotated_room() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({})).await;
    a.send(frame(&k.hex, 0x20, 1, b"step")).await.unwrap();
    let _ = next_ft(&mut a, 0x20).await;

    let mut old = join_raw(&s, &k, json!({})).await;
    let err = json_body(&next_ft(&mut old, 0x30).await);
    assert_eq!(err["code"], 4005);
    assert_eq!(close_code(&mut old).await, 4005);

    let (_c, ack) = join_with(&s, &k, json!({})).await;
    assert_eq!(ack["roster"].as_array().unwrap().len(), 2, "the refused join was on the roster");
    // Nobody was told the refused client had joined: a sees only c's PEER_JOIN
    // (its own was skipped while waiting for the echo).
    let _c_joined = next_ft(&mut a, 0x07).await;
    assert!(frames_of(&mut a, 0x07, 300).await.is_empty(), "a PEER_JOIN went out for the refused client");
}

#[tokio::test]
async fn a_client_without_key_agreement_still_joins_a_room_that_never_rotated() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (_a, ack) = join_bare(&s, &k, json!({})).await;
    assert_eq!(ack["epoch"], 0);
    let (_b, ack) = join_bare(&s, &k, json!({})).await;
    assert_eq!(ack["roster"].as_array().unwrap().len(), 2);
}

/// Flood review 2 round 2, N1. A page that asks for heartbeats but sends no
/// key-agreement key is a page from before 0.6.0, still open across the
/// upgrade. It does not understand HELD and gives up a connection whose
/// frame waits 10 s for its turn, coming back as a newcomer to any running
/// vote. It is turned away with ERROR 4004 and close 4004, after its key is
/// checked: the 0.5.x page shows that as "your latest edits did not reach
/// anyone. Copy your work out", keeps its text on screen, and keeps trying
/// until it is reloaded (`.superpowers/audit/flood2/v055/old-client.test.ts`).
/// Nothing about it reaches the room. A wrong key is still answered 4001, and
/// a client that asks for no heartbeats is not affected.
#[tokio::test]
async fn a_page_from_before_0_6_is_told_its_edits_do_not_reach_anyone() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({"heartbeat": true})).await;
    let _own = next_ft(&mut a, 0x07).await;

    let mut old = join_raw(&s, &k, json!({"heartbeat": true, "acks": true, "indexed": true, "client_version": "runa/1.0"})).await;
    let err = json_body(&next_ft(&mut old, 0x30).await);
    assert_eq!(err["code"], 4004);
    assert_eq!(close_code(&mut old).await, 4004);
    assert!(frames_of(&mut a, 0x07, 300).await.is_empty(), "a PEER_JOIN went out for the refused page");

    let wrong = Keys { auth: rand32(), hex: k.hex.clone() };
    let mut guess = join_raw(&s, &wrong, json!({"heartbeat": true})).await;
    assert_eq!(json_body(&next_ft(&mut guess, 0x30).await)["code"], 4001, "a wrong key must not learn more");

    let (_raw, ack) = join_bare(&s, &k, json!({})).await;
    assert_eq!(ack["roster"].as_array().unwrap().len(), 2, "a client without heartbeats still joins");
}

/// A page from 0.5.6 on says it understands a reload notice (`reload_notice`
/// in JOIN). Turned away for the same reason, it gets ERROR 4016 and close
/// 4016, which makes it stop trying and ask its user to copy anything recent
/// and reload, instead of 4004's wrong "room is full".
#[tokio::test]
async fn a_page_from_0_5_6_is_asked_to_reload() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({"heartbeat": true})).await;
    let _own = next_ft(&mut a, 0x07).await;

    let mut old = join_raw(&s, &k, json!({"heartbeat": true, "acks": true, "reload_notice": true})).await;
    let err = json_body(&next_ft(&mut old, 0x30).await);
    assert_eq!(err["code"], 4016);
    assert_eq!(close_code(&mut old).await, 4016);
    assert!(frames_of(&mut a, 0x07, 300).await.is_empty(), "a PEER_JOIN went out for the refused page");

    // A 0.6.0 page sends the notice flag too, with its key-agreement key, and joins.
    let (_new, ack) = join_with(&s, &k, json!({"heartbeat": true, "reload_notice": true})).await;
    assert_eq!(ack["roster"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn a_client_without_key_agreement_is_closed_when_a_step_is_accepted() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({})).await;
    let (mut b, _) = join_with(&s, &k, json!({})).await;
    let (mut old, _) = join_bare(&s, &k, json!({})).await;

    a.send(frame(&k.hex, 0x20, 1, b"step")).await.unwrap();
    assert_eq!(epoch_of(&next_ft(&mut a, 0x20).await), 1);
    assert_eq!(epoch_of(&next_ft(&mut b, 0x20).await), 1);
    let err = json_body(&next_ft(&mut old, 0x30).await);
    assert_eq!(err["code"], 4005);
    assert_eq!(close_code(&mut old).await, 4005);

    // It left the roster, and the others were told.
    let _left = next_ft(&mut b, 0x08).await;
    assert!(frames_of(&mut b, 0x08, 300).await.is_empty(), "more than one PEER_LEAVE");
    let (_c, ack) = join_with(&s, &k, json!({})).await;
    assert_eq!(ack["roster"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn a_stale_update_from_a_connection_that_did_not_ask_for_acks_gets_4006() {
    let s = spawn(cfg_with(100, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({})).await;
    a.send(frame(&k.hex, 0x20, 1, b"step")).await.unwrap();
    let _ = next_ft(&mut a, 0x20).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    a.send(frame(&k.hex, 0x03, 0, &[0u8; 64])).await.unwrap();
    let err = json_body(&next_ft(&mut a, 0x30).await);
    assert_eq!(err["code"], 4006);
}

#[tokio::test]
async fn a_snapshot_from_the_epoch_just_left_is_dropped_quietly() {
    let s = spawn(cfg_with(400, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({})).await;
    let (mut b, _) = join_with(&s, &k, json!({})).await;
    a.send(frame(&k.hex, 0x20, 1, b"step")).await.unwrap();
    let _ = next_ft(&mut a, 0x20).await;
    let _ = next_ft(&mut b, 0x20).await;
    let mut body = 0u64.to_be_bytes().to_vec();
    body.extend_from_slice(&[0u8; 64]);

    a.send(frame(&k.hex, 0x21, 0, &body)).await.unwrap();
    assert!(frames_of(&mut a, 0x30, 300).await.is_empty(), "an overlap snapshot got an error");
    assert!(frames_of(&mut b, 0x21, 100).await.is_empty(), "an overlap snapshot was relayed");
    let (_c, ack) = join_with(&s, &k, json!({})).await;
    assert_eq!(ack["has_snapshot"], false, "an overlap snapshot was stored");

    tokio::time::sleep(Duration::from_millis(300)).await;
    a.send(frame(&k.hex, 0x21, 0, &body)).await.unwrap();
    let err = json_body(&next_ft(&mut a, 0x30).await);
    assert_eq!(err["code"], 4006);
}

/// A peer that cannot keep up is dropped when its queue overflows: its
/// connection closes once it has drained what was queued, and the others are
/// told it left. The connection must not outlive its place in the room (a
/// second long-lived sender would keep the writer waiting for more frames
/// forever, leaving a peer that is connected, off the roster, and deaf).
#[tokio::test]
async fn a_backlogged_peer_is_closed_and_announced_as_gone() {
    let mut cfg = cfg_with(30_000, 0);
    cfg.max_queued_bytes_per_conn = 256 * 1024;
    cfg.frames_per_conn_per_sec = 100_000;
    cfg.bytes_per_conn_per_sec = 1 << 30;
    cfg.room_bytes_per_sec = 1 << 30;
    let s = spawn(cfg).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({})).await;
    let (mut b, _) = join_with(&s, &k, json!({})).await;
    let (mut slow, ack) = join_with(&s, &k, json!({})).await;
    let slow_id = ack["peer_id"].as_str().unwrap().to_string();

    // The slow peer reads one frame per 20 ms and then waits for the stream
    // to end, which it only does if the server closes the connection.
    let slow_reader = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(20)).await;
            match slow.next().await {
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                Some(Ok(_)) => {}
            }
        }
    });

    // Edits, which the peer must have. Presence would be skipped for it
    // instead (ADR 0017), and nobody is dropped for presence.
    let hex = k.hex.clone();
    let flood = tokio::spawn(async move {
        let payload = vec![0xAAu8; 32 * 1024];
        for _ in 0..4000 {
            if a.send(frame(&hex, 0x03, 0, &payload)).await.is_err() {
                break;
            }
            // Paced at about 5 ms a frame: far faster than the slow reader
            // drains (one per 20 ms), slow enough that B keeps up even on a
            // loaded runner.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        a
    });

    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let leave = loop {
        match tokio::time::timeout_at(deadline, b.next()).await {
            Ok(Some(Ok(Message::Binary(m)))) if m.len() >= 4 && m[3] == 0x08 => break m,
            Ok(Some(Ok(_))) => {}
            other => panic!("no PEER_LEAVE for the backlogged peer: {other:?}"),
        }
    };
    let gone = json_body(&leave)["peer_id"].as_str().unwrap().to_string();
    assert_eq!(
        gone, slow_id,
        "the wrong peer was closed: {gone} left, but the slow reader is {slow_id}"
    );
    flood.abort();

    let closed = tokio::time::timeout(Duration::from_secs(30), slow_reader).await;
    assert!(closed.is_ok(), "the backlogged peer's connection stayed open");
}

/// Two members step the room to the same next epoch at the same moment, many
/// times over. Whichever the server decides first wins, and every member must
/// see that step first: nobody may be wrapped in the one that lost.
// Multi-threaded so the server and the clients can truly race; still probabilistic.
/// The first EPOCH_KEY for `epoch` that this peer receives. Every peer is
/// sent the winning step, so this waits for it rather than for a fixed time: a
/// fixed 40 ms window per peer, read one peer after another, missed the frame
/// on a loaded CI runner. Frames for older rounds still queued are skipped.
async fn first_step_of(ws: &mut Ws, epoch: u32) -> Option<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Ok(Some(Ok(Message::Binary(b)))) if b.len() >= 24 && b[3] == 0x20 && epoch_of(&b) == epoch => {
                return Some(b.to_vec());
            }
            Ok(Some(Ok(_))) => {}
            _ => return None,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_steps_reach_every_peer_in_the_order_the_server_decided() {
    let s = spawn(cfg_with(30_000, 0)).await;
    let k = create(&s).await;
    let (mut a, _) = join_with(&s, &k, json!({})).await;
    let (mut b, _) = join_with(&s, &k, json!({})).await;
    let (mut c, _) = join_with(&s, &k, json!({})).await;
    for round in 1u32..=60 {
        let (fa, fb) = (
            frame(&k.hex, 0x20, round, format!("{round}-a").as_bytes()),
            frame(&k.hex, 0x20, round, format!("{round}-b").as_bytes()),
        );
        let _ = tokio::join!(a.send(fa), b.send(fb));
        let mut firsts = Vec::new();
        for ws in [&mut a, &mut b, &mut c] {
            let first = first_step_of(ws, round).await;
            let first = first.unwrap_or_else(|| panic!("round {round}: a peer saw no step within 5 s"));
            firsts.push(first[48..].to_vec());
        }
        assert!(
            firsts.iter().all(|f| f == &firsts[0]),
            "round {round}: peers saw different steps first: {firsts:?}"
        );
    }
}

/// A connection the room removes (amendment K) leaves the room's list at the
/// commit, before its writer has sent anything. The writer still sends the
/// ERROR that was queued for it and closes with 4014, and the others are told
/// it left.
#[tokio::test]
async fn an_evicted_connection_gets_its_error_and_4014_after_the_room_lets_it_go() {
    let state = runa_server::AppState::new(cfg_with(30_000, 0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    let s = format!("http://{addr}");
    let k = create(&s).await;
    let a_key = rand32();
    let t_key = rand32();
    let (mut a, a_ack) = join_with(&s, &k, json!({"pubkey": B64.encode(a_key)})).await;
    let (mut t, t_ack) = join_with(&s, &k, json!({"pubkey": B64.encode(t_key)})).await;
    next_ft(&mut a, 0x07).await;
    let id16 = |v: &Value| -> [u8; 16] { B64.decode(v["peer_id"].as_str().unwrap()).unwrap().try_into().unwrap() };
    let (a_id, t_id) = (id16(&a_ack), id16(&t_ack));

    let room_id: [u8; 16] = hex::decode(&k.hex).unwrap().try_into().unwrap();
    let room = state.rooms.get(&room_id).unwrap();
    assert_eq!(room.peer_count(), 2);
    room.note_evict_request(a_id);
    let rr = runa_server::runar::room::ReRoot {
        at_epoch: 0,
        root: 0,
        target: Some(runa_server::runar::evict::Target {
            peer_id: t_id,
            key_digest: runa_server::runar::evict::key_digest(&t_key),
        }),
        voters: vec![(a_id, a_key.to_vec())],
        verifier: Sha256::digest(rand32()).into(),
        salt: rand16(),
        config_blob: None,
    };
    let mut evicted = vec![0x52u8, 0x55, 0x01, 0x30];
    evicted.extend_from_slice(&room_id);
    evicted.extend_from_slice(&[0u8; 12]);
    evicted.extend_from_slice(br#"{"code":4014}"#);
    let commit = {
        let mut f = vec![0x52u8, 0x55, 0x01, 0x23];
        f.extend_from_slice(&room_id);
        f.extend_from_slice(&[0u8; 12]);
        f.extend_from_slice(&[0xC0u8; 8]);
        runa_server::bytes::Bytes::from(f)
    };
    let kx_less = runa_server::bytes::Bytes::from_static(b"unused");
    let at = room
        .commit_eviction(&rr, std::time::Instant::now(), &commit, a_id, &evicted.into(), &kx_less, None)
        .unwrap();
    assert_eq!(at, 1);
    assert_eq!(room.peer_count(), 1, "the evicted connection is still in the room's list");

    let err = next_ft(&mut t, 0x30).await;
    assert_eq!(json_body(&err)["code"], 4014);
    assert_eq!(close_code(&mut t).await, 4014);

    let leave = next_ft(&mut a, 0x08).await;
    assert_eq!(json_body(&leave)["peer_id"], B64.encode(t_id));
    assert_eq!(json_body(&leave)["reason"], 4014);
}
