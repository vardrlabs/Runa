//! Amendments G, H and I: the heartbeat, relayed log indexes, and rooms that
//! outlive a restart.

use std::net::SocketAddr;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use runa_server::build_router;
use runa_server::runar::ticket::RestartKey;
use runa_server::sha2::{Digest, Sha256};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

const KEY: [u8; 32] = [0x42; 32];

fn config(key: Option<[u8; 32]>) -> runa_server::config::Config {
    runa_server::config::Config {
        auth_floor: Duration::from_millis(50),
        dist_dir: "/nonexistent".into(),
        restart_key: key.map(RestartKey),
        ..runa_server::config::Config::default()
    }
}

/// A server that has been up for a while: past the first minute in which a
/// process with a restart key holds names back for restores.
async fn spawn(cfg: runa_server::config::Config) -> (String, runa_server::AppState) {
    let mut state = runa_server::AppState::new(cfg);
    state.names_held_until = None;
    serve_state(state).await
}

/// A process that has just started.
async fn spawn_fresh(cfg: runa_server::config::Config) -> (String, runa_server::AppState) {
    serve_state(runa_server::AppState::new(cfg)).await
}

async fn serve_state(state: runa_server::AppState) -> (String, runa_server::AppState) {
    // With the buffers `main` gives it. Left to size them itself, Linux takes
    // megabytes for a member who is not reading, and none of that backlog can
    // be thrown away for a ticket.
    let (recv, send) = (state.cfg.socket_recv_buffer, state.cfg.socket_send_buffer);
    let listener = runa_server::bifrost::serve::bind_listener("127.0.0.1:0".parse().unwrap(), recv, send).unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    (format!("http://{addr}"), state)
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

struct Keys {
    room: String,
    auth: [u8; 32],
}

fn verifier_for(key: &[u8; 32]) -> String {
    let h: [u8; 32] = Sha256::digest(key).into();
    B64.encode(h)
}

async fn create_room(server: &str, ttl: Value) -> Keys {
    let auth: [u8; 32] = random();
    let resp = reqwest::Client::new()
        .post(format!("{server}/api/rooms/unlisted"))
        .json(&json!({
            "verifier": verifier_for(&auth),
            "kdf": { "m_kib": 65536, "t": 3, "p": 1, "salt": B64.encode(random::<16>()) },
            "ttl": ttl,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let body: Value = resp.json().await.unwrap();
    Keys { room: body["room_id"].as_str().unwrap().to_string(), auth }
}

async fn create_named(server: &str, name: &str) -> Keys {
    let auth: [u8; 32] = random();
    let resp = reqwest::Client::new()
        .post(format!("{server}/api/rooms/named"))
        .json(&json!({
            "name": name,
            "suffix": false,
            "verifier": verifier_for(&auth),
            "kdf": { "m_kib": 65536, "t": 3, "p": 1, "salt": B64.encode(random::<16>()) },
            "ttl": { "kind": "idle-peers", "secs": 3600 },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "named create");
    let body: Value = resp.json().await.unwrap();
    Keys { room: body["room_id"].as_str().unwrap().to_string(), auth }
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

fn join(k: &Keys, pk: u8, caps: Value) -> Message {
    let mut body = json!({ "auth_key": B64.encode(k.auth), "pubkey": B64.encode([pk; 32]) });
    for (name, v) in caps.as_object().unwrap() {
        body[name] = v.clone();
    }
    // A page that asks for heartbeats is a 0.6.0 page, and every 0.6.0 page
    // sends a key-agreement key: one without is a page from before 0.6.0 and
    // is turned away with 4004. The server checks only the key's shape.
    if body["heartbeat"] == true && body.get("kx_pubkey").is_none() {
        body["kx_pubkey"] = json!(B64.encode([4u8; 65]));
        body["kx_sig"] = json!(B64.encode([7u8; 64]));
    }
    json_frame(&k.room, 0x01, body)
}

fn update(room: &str, payload: &[u8]) -> Message {
    let mut f = header(room, 0x03);
    f.extend_from_slice(&7u64.to_be_bytes());
    f.extend_from_slice(payload);
    f.extend_from_slice(&[0xAB; 16]);
    Message::Binary(f.into())
}

async fn connect(server: &str, room: &str) -> Ws {
    let url = format!("{}/socket/{room}", server.replacen("http://", "ws://", 1));
    tokio_tungstenite::connect_async(url.into_client_request().unwrap()).await.unwrap().0
}

/// The next binary frame of type `ft`, skipping others.
async fn next_of(ws: &mut Ws, ft: u8) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.next().await.expect("stream ended").unwrap() {
                Message::Binary(b) if b.len() >= 4 && b[3] == ft => return b.to_vec(),
                Message::Close(c) => panic!("closed ({c:?}) waiting for {ft:#x}"),
                _ => {}
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for frame {ft:#x}"))
}

/// The next PURGE, waiting up to `limit`. A purge that follows a departure
/// is put off until the departure is 30 seconds old (amendment A), longer
/// than `next_of` waits.
async fn next_purge(ws: &mut Ws, limit: Duration) -> Value {
    tokio::time::timeout(limit, async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Binary(f))) if f.len() >= 4 && f[3] == 0x13 => return body_json(&f),
                Some(Ok(_)) => continue,
                other => panic!("stream ended before PURGE: {other:?}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no PURGE within {limit:?}"))
}

fn body_json(frame: &[u8]) -> Value {
    serde_json::from_slice(&frame[32..]).unwrap()
}

async fn joined(server: &str, k: &Keys, pk: u8, caps: Value) -> (Ws, Value) {
    let mut ws = connect(server, &k.room).await;
    ws.send(join(k, pk, caps)).await.unwrap();
    let ack = body_json(&next_of(&mut ws, 0x02).await);
    (ws, ack)
}

async fn close_code(ws: &mut Ws) -> Option<u16> {
    tokio::time::timeout(Duration::from_secs(5), async {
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
    .unwrap_or(None)
}

async fn restore(server: &str, ticket: &str) -> (u16, Value) {
    let r = reqwest::Client::new()
        .post(format!("{server}/api/rooms/restore"))
        .json(&json!({ "ticket": ticket }))
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

// ── H · relayed log indexes ─────────────────────────────────────────────────

/// A snapshot has to say which log index it covers. A client could only
/// count its own stored updates toward that, so the claim fell further behind
/// the more other people typed, and the server refused it outright once a
/// different member became the snapshotter. With the index on every relayed
/// update the client knows exactly what it has.
#[tokio::test]
async fn an_indexed_connection_is_told_each_updates_log_index_live_and_on_replay() {
    let (server, _) = spawn(config(None)).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (mut writer, _) = joined(&server, &k, 1, json!({ "acks": true })).await;
    let (mut indexed, ack) = joined(&server, &k, 2, json!({ "indexed": true })).await;
    assert_eq!(ack["indexed"], true, "the JOIN_ACK says it will send indexes");
    let (mut plain, ack) = joined(&server, &k, 3, json!({})).await;
    assert!(ack.get("indexed").is_none(), "a client that did not ask never sees the field");

    for i in 0..3u8 {
        writer.send(update(&k.room, &[i; 40])).await.unwrap();
        assert_eq!(body_json(&next_of(&mut writer, 0x09).await)["index"], i as u64);
    }
    for i in 0..3u8 {
        let f = next_of(&mut indexed, 0x03).await;
        assert_eq!(u64::from_be_bytes(f[48..56].try_into().unwrap()), i as u64);
        assert_eq!(&f[56 + 8..56 + 8 + 40], &[i; 40], "the body follows the index untouched");
        let g = next_of(&mut plain, 0x03).await;
        assert_eq!(g.len(), f.len() - 8, "the ordinary envelope is unchanged");
        assert_eq!(&g[48 + 8..48 + 8 + 40], &[i; 40]);
    }

    indexed
        .send(json_frame(&k.room, 0x04, json!({ "from_index": 1 })))
        .await
        .unwrap();
    for i in 1..3u8 {
        let f = next_of(&mut indexed, 0x03).await;
        assert_eq!(u64::from_be_bytes(f[48..56].try_into().unwrap()), i as u64, "replay is indexed too");
    }
}

// ── G · heartbeat ───────────────────────────────────────────────────────────

/// A connection that dies while nobody types sent nothing that could go
/// unacknowledged, so it was noticed only at the next keystroke. PONG is
/// what a quiet connection can wait for, and it carries the roster so a view
/// that has drifted is put right on the next beat.
#[tokio::test]
async fn a_ping_is_answered_with_the_current_roster_when_the_join_asked_for_it() {
    let (server, _) = spawn(config(None)).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (mut a, ack) = joined(&server, &k, 1, json!({ "heartbeat": true })).await;
    assert_eq!(ack["heartbeat"], true);
    let (_b, _) = joined(&server, &k, 2, json!({})).await;

    a.send(json_frame(&k.room, 0x17, json!({}))).await.unwrap();
    let pong = next_of(&mut a, 0x18).await;
    assert_eq!(&pong[20..24], &[0u8; 4], "server-authored, epoch 0");
    assert_eq!(body_json(&pong)["roster"].as_array().unwrap().len(), 2);

    let (mut old, _) = joined(&server, &k, 3, json!({})).await;
    old.send(json_frame(&k.room, 0x17, json!({}))).await.unwrap();
    assert_eq!(close_code(&mut old).await, Some(4005), "PING stays unknown to a client that did not ask");
}

// ── I · restart tickets ─────────────────────────────────────────────────────

/// The whole handover: a room open when the process stops comes back on the
/// next one, under its old id and key, with a new and empty log.
#[tokio::test]
async fn a_room_open_at_a_restart_comes_back_on_the_next_process_from_its_ticket() {
    let (old_server, old) = spawn(config(Some(KEY))).await;
    let k = create_room(&old_server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (mut a, first_ack) = joined(&old_server, &k, 1, json!({})).await;
    let (mut b, _) = joined(&old_server, &k, 2, json!({})).await;

    old.begin_restart(Duration::from_secs(30)).await;
    assert_eq!(body_json(&next_of(&mut a, 0x15).await)["handover"], true, "the warning says the room will carry over");
    assert_eq!(old.hand_over().await, 1);
    let ticket = body_json(&next_of(&mut a, 0x16).await)["ticket"].as_str().unwrap().to_string();
    assert_eq!(close_code(&mut a).await, Some(1012), "closed as a restart, after the ticket");
    let _ = next_of(&mut b, 0x16).await;

    let (new_server, _) = spawn(config(Some(KEY))).await;
    let mut probe = connect(&new_server, &k.room).await;
    probe.send(join(&k, 9, json!({}))).await.unwrap();
    assert_eq!(body_json(&next_of(&mut probe, 0x30).await)["code"], 4001, "unknown until restored");

    assert_eq!(restore(&new_server, &ticket).await.0, 201);
    assert_eq!(restore(&new_server, &ticket).await.0, 200, "a second member's ticket finds it back already");

    let (_a2, ack) = joined(&new_server, &k, 1, json!({})).await;
    assert_ne!(ack["log_id"], first_ack["log_id"], "the log is new, and says so");
    assert_eq!(ack["log_len"], 0);
    assert_eq!(ack["ttl"]["kind"], "idle-peers");
    let (_bad, _) = {
        let mut ws = connect(&new_server, &k.room).await;
        let wrong = Keys { room: k.room.clone(), auth: random() };
        ws.send(join(&wrong, 5, json!({}))).await.unwrap();
        assert_eq!(body_json(&next_of(&mut ws, 0x30).await)["code"], 4001, "and only its own key opens it");
        (ws, ())
    };
}

#[tokio::test]
async fn a_named_room_comes_back_under_its_name_unless_someone_took_it_first() {
    let (old_server, old) = spawn(config(Some(KEY))).await;
    let k = create_named(&old_server, "meow-restart-1").await;
    let (mut a, _) = joined(&old_server, &k, 1, json!({})).await;
    old.hand_over().await;
    let ticket = body_json(&next_of(&mut a, 0x16).await)["ticket"].as_str().unwrap().to_string();

    let (new_server, _) = spawn(config(Some(KEY))).await;
    assert_eq!(restore(&new_server, &ticket).await.0, 201);
    let resolved: Value = reqwest::Client::new()
        .post(format!("{new_server}/api/names/resolve"))
        .json(&json!({ "name": "meow-restart-1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resolved["room_id"], k.room, "the name leads to the same room");

    let (squatted, _) = spawn(config(Some(KEY))).await;
    create_named(&squatted, "meow-restart-1").await;
    let (status, body) = restore(&squatted, &ticket).await;
    assert_eq!((status, body["code"].as_u64()), (409, Some(4012)));
}

#[tokio::test]
async fn a_ticket_is_worthless_without_the_same_key() {
    let (old_server, old) = spawn(config(Some(KEY))).await;
    let k = create_room(&old_server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (mut a, _) = joined(&old_server, &k, 1, json!({})).await;
    old.hand_over().await;
    let ticket = body_json(&next_of(&mut a, 0x16).await)["ticket"].as_str().unwrap().to_string();

    let (keyless, _) = spawn(config(None)).await;
    assert_eq!(restore(&keyless, &ticket).await, (410, json!({ "code": "NO_HANDOVER" })));
    let (other_key, _) = spawn(config(Some([7u8; 32]))).await;
    assert_eq!(restore(&other_key, &ticket).await, (400, json!({ "code": "TICKET_INVALID" })));
    let (same_key, _) = spawn(config(Some(KEY))).await;
    let mut forged = ticket.clone();
    forged.insert(3, if forged.as_bytes()[3] == b'A' { 'B' } else { 'A' });
    assert_eq!(restore(&same_key, &forged).await.0, 400);
}

/// A shred must stay a shred. Tickets are issued only at the moment the old
/// process stops, so a room shredded before then has none; one shredded after
/// being brought back is a tombstone in the new process.
#[tokio::test]
async fn a_ticket_cannot_bring_back_a_room_this_process_has_ended() {
    let (old_server, old) = spawn(config(Some(KEY))).await;
    let k = create_room(&old_server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (mut a, _) = joined(&old_server, &k, 1, json!({})).await;
    old.hand_over().await;
    let ticket = body_json(&next_of(&mut a, 0x16).await)["ticket"].as_str().unwrap().to_string();

    let (new_server, new) = spawn(config(Some(KEY))).await;
    assert_eq!(restore(&new_server, &ticket).await.0, 201);
    let id: [u8; 16] = hex::decode(&k.room).unwrap().try_into().unwrap();
    runa_server::surtr::purge(&new.rooms, &id, "shred-consensus").await;
    assert_eq!(restore(&new_server, &ticket).await, (410, json!({ "code": "GONE" })));
}

#[tokio::test]
async fn a_room_whose_time_ran_out_during_the_restart_stays_ended() {
    let room = runa_server::runar::room::Room::new(
        random(),
        runa_server::runar::room::RoomClass::Unlisted,
        runa_server::runar::room::unix_now() - 7200,
        runa_server::runar::room::Ttl { kind: runa_server::runar::room::TtlKind::Absolute, secs: 3600 },
        false,
        Some(random()),
        65536,
        3,
        1,
        random(),
        None,
        1 << 20,
        5,
        8,
    );
    let ticket = runa_server::runar::ticket::issue(&RestartKey(KEY), &room, runa_server::runar::room::unix_now())
        .unwrap();
    let (server, _) = spawn(config(Some(KEY))).await;
    assert_eq!(restore(&server, &ticket).await, (410, json!({ "code": "EXPIRED" })));
}

#[tokio::test]
async fn without_a_restart_key_no_tickets_are_issued_and_the_warning_says_so() {
    let (server, state) = spawn(config(None)).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (mut a, _) = joined(&server, &k, 1, json!({})).await;
    state.begin_restart(Duration::from_secs(30)).await;
    assert_eq!(body_json(&next_of(&mut a, 0x15).await)["handover"], false);
    assert_eq!(state.hand_over().await, 0);
    a.send(json_frame(&k.room, 0x04, json!({ "from_index": 0 }))).await.unwrap();
    let got = tokio::time::timeout(Duration::from_millis(400), a.next()).await;
    assert!(
        !matches!(got, Ok(Some(Ok(Message::Close(_))))),
        "no ticket, so the connection is left for the process exit to end"
    );
}

// ── Purge cohort ────────────────────────────────────────────────────────────

/// Relayed through the real socket path: the server has to notice the
/// SHRED_REQUEST go by, or someone joining mid-vote still blocks the purge.
#[tokio::test]
async fn a_shred_request_passing_through_decides_who_the_purge_waits_for() {
    let (server, _) = spawn(config(None)).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (mut a, _) = joined(&server, &k, 1, json!({})).await;
    let (mut b, _) = joined(&server, &k, 2, json!({})).await;

    let mut request = header(&k.room, 0x10);
    request.extend_from_slice(&[0x5A; 64]);
    a.send(Message::Binary(request.into())).await.unwrap();
    let _ = next_of(&mut b, 0x10).await;

    let (mut late, _) = joined(&server, &k, 3, json!({})).await;
    for ws in [&mut a, &mut b] {
        ws.send(json_frame(&k.room, 0x14, json!({ "request_id": "consensus" }))).await.unwrap();
    }
    assert_eq!(
        body_json(&next_of(&mut late, 0x13).await)["reason"],
        "shred-consensus",
        "the voters agreed; the newcomer, who never saw the request, does not hold the room open"
    );
}

/// Audit V2: a member who saw the request and then reloaded came back with a
/// new join sequence and a new signing key and was left out of the cohort, so
/// the requester's ack alone purged the room. A connection recorded at the
/// request having gone voids the record, so the purge waits for everyone. B
/// left without acking, so the purge also waits until that is 30 seconds old.
#[tokio::test]
async fn a_member_who_reloads_after_a_shred_request_still_has_to_agree() {
    let (server, _) = spawn(config(None)).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (mut a, _) = joined(&server, &k, 1, json!({})).await;
    let (mut b, _) = joined(&server, &k, 2, json!({})).await;

    let mut request = header(&k.room, 0x10);
    request.extend_from_slice(&[0x5A; 64]);
    a.send(Message::Binary(request.into())).await.unwrap();
    let _ = next_of(&mut b, 0x10).await;

    drop(b);
    let _ = next_of(&mut a, 0x08).await;
    let (mut b_again, _) = joined(&server, &k, 3, json!({})).await;

    a.send(json_frame(&k.room, 0x14, json!({ "request_id": "consensus" }))).await.unwrap();
    let alone = tokio::time::timeout(Duration::from_millis(600), next_of(&mut b_again, 0x13)).await;
    assert!(alone.is_err(), "the requester's ack alone must not purge the room");

    b_again.send(json_frame(&k.room, 0x14, json!({ "request_id": "consensus" }))).await.unwrap();
    assert_eq!(next_purge(&mut a, Duration::from_secs(40)).await["reason"], "shred-consensus");
}

/// Audit V2 review r2: A drops out of the room (the review pushed A out with
/// a presence flood from M's extra connections, which the room's inbound
/// budget now prevents, so here A's connection simply ends), M sends a junk
/// request while A is out, and acks from all of its connections once A has
/// reconnected. A left in the 30 seconds before the request, so the record is
/// void and the purge waits for A.
#[tokio::test]
async fn a_member_who_pushes_another_out_just_before_a_request_cannot_purge_alone() {
    let (server, _) = spawn(config(None)).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (m, _) = joined(&server, &k, 1, json!({ "heartbeat": true })).await;
    let (a, a_ack) = joined(&server, &k, 2, json!({})).await;
    let a_id = a_ack["peer_id"].as_str().unwrap().to_string();
    let (mut m_tx, mut m_rx) = m.split();
    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(Ok(msg)) = m_rx.next().await {
            if let Message::Binary(b) = msg {
                let _ = seen_tx.send(b.to_vec());
            }
        }
    });
    let mut puppet_tx = Vec::new();
    for i in 0..8u8 {
        let (p, _) = joined(&server, &k, 10 + i, json!({})).await;
        let (mut tx, mut rx) = p.split();
        tokio::spawn(async move { while let Some(Ok(_)) = rx.next().await {} });
        let (ptx, mut prx) = tokio::sync::mpsc::unbounded_channel::<Message>();
        puppet_tx.push(ptx);
        tokio::spawn(async move {
            while let Some(msg) = prx.recv().await {
                let _ = tx.send(msg).await;
            }
        });
    }
    // A's connection ends. M can no longer flood A out with presence (see
    // tests/flood.rs), but a member can still lose its connection to a slow
    // or broken link, or to the connection limits, at a moment M picks.
    drop(a);
    let t0 = std::time::Instant::now();
    'outer: loop {
        assert!(t0.elapsed() < Duration::from_secs(60), "A never dropped");
        tokio::time::sleep(Duration::from_millis(250)).await;
        m_tx.send(json_frame(&k.room, 0x17, json!({}))).await.unwrap();
        loop {
            let f = seen.recv().await.unwrap();
            if f[3] == 0x18 {
                let roster = body_json(&f)["roster"].as_array().unwrap().clone();
                if roster.iter().all(|e| e["peer_id"] != a_id) {
                    break 'outer;
                }
                break;
            }
        }
    }

    let mut request = header(&k.room, 0x10);
    request.extend_from_slice(&[0x5A; 64]);
    m_tx.send(Message::Binary(request.into())).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    // A's client reconnects (same key: a blip) after the request.
    let (mut a_again, _) = joined(&server, &k, 2, json!({})).await;
    for p in &puppet_tx {
        let _ = p.send(json_frame(&k.room, 0x14, json!({ "request_id": "consensus" })));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    m_tx.send(json_frame(&k.room, 0x14, json!({ "request_id": "consensus" }))).await.unwrap();
    let purged = tokio::time::timeout(Duration::from_secs(2), next_of(&mut a_again, 0x13)).await;
    assert!(purged.is_err(), "the requester and its own connections alone must not purge the room");
}

/// Review r3 G2: no request at all. A drops out (by a flood in the review,
/// which the room's inbound budget now prevents; here A's connection ends)
/// and M acks from all of its own connections in the moment before A
/// reconnects. With no record the cohort is everyone connected, which was
/// only M's. A left without acking just before, so the purge waits, and A is
/// let back in.
#[tokio::test]
async fn a_member_who_pushes_the_others_out_cannot_purge_without_a_request() {
    let (server, _) = spawn(config(None)).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (m, _) = joined(&server, &k, 1, json!({ "heartbeat": true })).await;
    let (a, a_ack) = joined(&server, &k, 2, json!({})).await;
    let a_id = a_ack["peer_id"].as_str().unwrap().to_string();
    let (mut m_tx, mut m_rx) = m.split();
    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(Ok(msg)) = m_rx.next().await {
            if let Message::Binary(b) = msg {
                let _ = seen_tx.send(b.to_vec());
            }
        }
    });
    let mut puppet_tx = Vec::new();
    for i in 0..8u8 {
        let (p, _) = joined(&server, &k, 10 + i, json!({})).await;
        let (mut tx, mut rx) = p.split();
        tokio::spawn(async move { while let Some(Ok(_)) = rx.next().await {} });
        let (ptx, mut prx) = tokio::sync::mpsc::unbounded_channel::<Message>();
        puppet_tx.push(ptx);
        tokio::spawn(async move {
            while let Some(msg) = prx.recv().await {
                let _ = tx.send(msg).await;
            }
        });
    }
    // A's connection ends. M can no longer flood A out with presence (see
    // tests/flood.rs), but a member can still lose its connection to a slow
    // or broken link, or to the connection limits, at a moment M picks.
    drop(a);
    let t0 = std::time::Instant::now();
    'outer: loop {
        assert!(t0.elapsed() < Duration::from_secs(60), "A never dropped");
        tokio::time::sleep(Duration::from_millis(250)).await;
        m_tx.send(json_frame(&k.room, 0x17, json!({}))).await.unwrap();
        loop {
            let f = seen.recv().await.unwrap();
            if f[3] == 0x18 {
                let roster = body_json(&f)["roster"].as_array().unwrap().clone();
                if roster.iter().all(|e| e["peer_id"] != a_id) {
                    break 'outer;
                }
                break;
            }
        }
    }
    for p in &puppet_tx {
        let _ = p.send(json_frame(&k.room, 0x14, json!({ "request_id": "consensus" })));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    m_tx.send(json_frame(&k.room, 0x14, json!({ "request_id": "consensus" }))).await.unwrap();
    let purged = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if seen.recv().await.unwrap()[3] == 0x13 {
                return;
            }
        }
    })
    .await;
    assert!(purged.is_err(), "M and its own connections alone must not purge the room");
    // A's client reconnects and finds the room still there.
    let (_a_again, ack) = joined(&server, &k, 2, json!({})).await;
    assert!(ack["peer_id"].is_string());
}

/// The wipe closes each member's socket right after its ack, so the first to
/// ack is often gone before the last ack arrives. That must not hold the
/// purge back.
#[tokio::test]
async fn a_member_closing_right_after_its_ack_does_not_hold_the_purge() {
    let (server, _) = spawn(config(None)).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (mut a, _) = joined(&server, &k, 1, json!({})).await;
    let (mut b, _) = joined(&server, &k, 2, json!({})).await;
    a.send(json_frame(&k.room, 0x14, json!({ "request_id": "consensus" }))).await.unwrap();
    drop(a);
    let _ = next_of(&mut b, 0x08).await;
    b.send(json_frame(&k.room, 0x14, json!({ "request_id": "consensus" }))).await.unwrap();
    let purged = tokio::time::timeout(Duration::from_secs(2), next_of(&mut b, 0x13)).await;
    assert!(purged.is_ok(), "an honest purge with no other departure completes at once");
}

/// Someone leaves without acking just before the others' acks. The purge
/// waits until that departure is 30 seconds old, and then needs everyone
/// connected, so it completes once the member who left is back and has
/// acked too. Takes about 30 seconds of real time: the server's clock.
#[tokio::test]
async fn a_purge_after_someone_left_completes_once_they_are_back_and_ack() {
    let (server, _) = spawn(config(None)).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (mut a, _) = joined(&server, &k, 1, json!({})).await;
    let (mut b, _) = joined(&server, &k, 2, json!({})).await;
    let (c, _) = joined(&server, &k, 3, json!({})).await;
    drop(c);
    let _ = next_of(&mut a, 0x08).await;
    for ws in [&mut a, &mut b] {
        ws.send(json_frame(&k.room, 0x14, json!({ "request_id": "consensus" }))).await.unwrap();
    }
    let early = tokio::time::timeout(Duration::from_secs(2), next_of(&mut a, 0x13)).await;
    assert!(early.is_err(), "not while the member who left may still be on the way back");
    let (mut c_again, _) = joined(&server, &k, 3, json!({})).await;
    c_again.send(json_frame(&k.room, 0x14, json!({ "request_id": "consensus" }))).await.unwrap();
    assert_eq!(next_purge(&mut c_again, Duration::from_secs(40)).await["reason"], "shred-consensus");
}

// ── Cross-site requests ─────────────────────────────────────────────────────

async fn ws_with_origin(server: &str, room: &str, origin: &str) -> Result<Ws, String> {
    let url = format!("{}/socket/{room}", server.replacen("http://", "ws://", 1));
    let mut request = url.into_client_request().unwrap();
    request.headers_mut().insert("origin", origin.parse().unwrap());
    tokio_tungstenite::connect_async(request).await.map(|(ws, _)| ws).map_err(|e| e.to_string())
}

/// Another site could have its visitors' browsers send bad joins to RÚNA,
/// spending those visitors' own guess budget until their real rooms answered
/// "no such room". A page on another site must not reach the socket or the API.
#[tokio::test]
async fn a_page_on_another_site_cannot_reach_the_socket_or_the_api() {
    let (server, _) = spawn(config(None)).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let own = server.clone();

    let refused = ws_with_origin(&server, &k.room, "https://evil.example").await;
    assert!(refused.is_err_and(|e| e.contains("403")), "a cross-site handshake must be refused");
    assert!(ws_with_origin(&server, &k.room, "null").await.is_err(), "an opaque origin is refused too");

    let mut ws = ws_with_origin(&server, &k.room, &own).await.expect("the page's own origin connects");
    ws.send(join(&k, 1, json!({}))).await.unwrap();
    let _ = next_of(&mut ws, 0x02).await;

    let create = |headers: Vec<(&'static str, &'static str)>| {
        let server = server.clone();
        async move {
            let mut req = reqwest::Client::new().post(format!("{server}/api/rooms/unlisted")).json(&json!({
                "verifier": verifier_for(&random::<32>()),
                "kdf": { "m_kib": 65536, "t": 3, "p": 1, "salt": B64.encode(random::<16>()) },
                "ttl": { "kind": "idle-peers", "secs": 60 },
            }));
            for (k, v) in headers {
                req = req.header(k, v);
            }
            req.send().await.unwrap().status().as_u16()
        }
    };
    assert_eq!(create(vec![("origin", "https://evil.example")]).await, 403);
    assert_eq!(create(vec![("sec-fetch-site", "cross-site")]).await, 403);
    assert_eq!(create(vec![("sec-fetch-site", "same-site")]).await, 403);
    assert_eq!(create(vec![("sec-fetch-site", "same-origin")]).await, 201);
    assert_eq!(create(vec![]).await, 201, "a client that is not a browser sends neither header");
}

// ── S6 · the newest ticket wins ─────────────────────────────────────────────

/// A ticket for room `id` whose way in is `auth`, issued `ago` seconds ago,
/// as a process that held the room at that moment would have issued it.
fn ticket_for(id: [u8; 16], auth: &[u8; 32], ago: u64) -> String {
    use runa_server::runar::room::{unix_now, Room, RoomClass, Ttl, TtlKind};
    let room = Room::new(
        id,
        RoomClass::Unlisted,
        unix_now() - 600,
        Ttl { kind: TtlKind::IdlePeers, secs: 3600 },
        false,
        Some(runa_server::heimdall::verifier::hash_auth_key(auth)),
        65536,
        3,
        1,
        random(),
        None,
        1 << 20,
        5,
        8,
    );
    runa_server::runar::ticket::issue(&RestartKey(KEY), &room, unix_now() - ago).unwrap()
}

/// The code of the ERROR a JOIN with `auth` gets, or None for a JOIN_ACK.
async fn join_answer(server: &str, room: &str, auth: [u8; 32]) -> (Option<u64>, Ws) {
    let k = Keys { room: room.to_string(), auth };
    let mut ws = connect(server, room).await;
    ws.send(join(&k, 3, json!({}))).await.unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.next().await.expect("stream ended").unwrap() {
                Message::Binary(b) if b.len() >= 4 && b[3] == 0x02 => return None,
                Message::Binary(b) if b.len() >= 4 && b[3] == 0x30 => return body_json(&b)["code"].as_u64(),
                _ => {}
            }
        }
    })
    .await
    .expect("no answer to the JOIN");
    (answer, ws)
}

/// A ticket from a later stop replaces a room this process brought back from
/// an earlier one (audit S6). Two restarts inside a ticket's lifetime used to
/// let whoever presented the older ticket first keep the room under its older
/// way in: after a removal in between, the removed member could restore the
/// room under the passphrase they were removed from, and everyone holding the
/// new one was refused.
#[tokio::test]
async fn a_newer_ticket_replaces_a_room_restored_from_an_older_one() {
    let id: [u8; 16] = random();
    let room = hex::encode(id);
    let (old_auth, new_auth): ([u8; 32], [u8; 32]) = (random(), random());
    let older = ticket_for(id, &old_auth, 120);
    let newer = ticket_for(id, &new_auth, 30);

    let (server, _) = spawn(config(Some(KEY))).await;
    assert_eq!(restore(&server, &older).await.0, 201);
    let (answer, mut stale) = join_answer(&server, &room, old_auth).await;
    assert_eq!(answer, None, "the older ticket's way in opens the room it restored");

    assert_eq!(restore(&server, &newer).await, (201, json!({ "ok": true, "restored": true })));
    assert_eq!(
        close_code(&mut stale).await,
        Some(1012),
        "a connection joined under the older way in is closed so it joins again with what it holds"
    );
    assert_eq!(join_answer(&server, &room, old_auth).await.0, Some(4001), "the older way in no longer opens it");
    assert_eq!(join_answer(&server, &room, new_auth).await.0, None, "the newer one does");

    assert_eq!(restore(&server, &older).await.0, 200, "the older ticket finds the room live and changes nothing");
    assert_eq!(join_answer(&server, &room, old_auth).await.0, Some(4001));
}

#[tokio::test]
async fn an_older_ticket_cannot_replace_a_room_restored_from_a_newer_one() {
    let id: [u8; 16] = random();
    let room = hex::encode(id);
    let (old_auth, new_auth): ([u8; 32], [u8; 32]) = (random(), random());
    let (server, _) = spawn(config(Some(KEY))).await;
    assert_eq!(restore(&server, &ticket_for(id, &new_auth, 30)).await.0, 201);
    let (_, mut member) = join_answer(&server, &room, new_auth).await;
    assert_eq!(restore(&server, &ticket_for(id, &old_auth, 120)).await.0, 200);
    assert_eq!(join_answer(&server, &room, old_auth).await.0, Some(4001));
    assert_eq!(join_answer(&server, &room, new_auth).await.0, None);
    let quiet = tokio::time::timeout(Duration::from_millis(300), member.next()).await;
    assert!(
        !matches!(quiet, Ok(Some(Ok(Message::Close(_)))) | Ok(None)),
        "a member of the newer room was closed by an older ticket"
    );
}

/// Tickets from one stop all carry the same moment, so an equal one is a
/// fellow member's, and changes nothing.
#[tokio::test]
async fn a_ticket_issued_at_the_same_moment_does_not_replace_the_room() {
    let id: [u8; 16] = random();
    let room = hex::encode(id);
    let (first, second): ([u8; 32], [u8; 32]) = (random(), random());
    let (server, _) = spawn(config(Some(KEY))).await;
    assert_eq!(restore(&server, &ticket_for(id, &first, 60)).await.0, 201);
    assert_eq!(restore(&server, &ticket_for(id, &second, 60)).await.0, 200);
    assert_eq!(join_answer(&server, &room, first).await.0, None);
    assert_eq!(join_answer(&server, &room, second).await.0, Some(4001));
}

/// A room made in this process was never carried over by anyone, so no
/// ticket can replace it.
#[tokio::test]
async fn a_ticket_never_replaces_a_room_created_in_this_process() {
    let (server, _) = spawn(config(Some(KEY))).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let id: [u8; 16] = hex::decode(&k.room).unwrap().try_into().unwrap();
    let other: [u8; 32] = random();
    assert_eq!(restore(&server, &ticket_for(id, &other, 0)).await.0, 200);
    assert_eq!(join_answer(&server, &k.room, k.auth).await.0, None);
    assert_eq!(join_answer(&server, &k.room, other).await.0, Some(4001));
}

/// Destroying a room restored from an older ticket does not stop a newer
/// ticket from bringing it back, or the removed member who restored it first
/// could end it for everyone. A room restored from the newest ticket and
/// destroyed here stays destroyed.
#[tokio::test]
async fn only_a_room_destroyed_under_its_newest_state_stays_destroyed() {
    let id: [u8; 16] = random();
    let (old_auth, new_auth): ([u8; 32], [u8; 32]) = (random(), random());
    let (older, newer) = (ticket_for(id, &old_auth, 120), ticket_for(id, &new_auth, 30));
    let (server, state) = spawn(config(Some(KEY))).await;
    assert_eq!(restore(&server, &older).await.0, 201);
    runa_server::surtr::purge(&state.rooms, &id, "shred-consensus").await;
    assert_eq!(restore(&server, &older).await.0, 410);
    assert_eq!(restore(&server, &newer).await.0, 201);
    runa_server::surtr::purge(&state.rooms, &id, "shred-consensus").await;
    assert_eq!(restore(&server, &newer).await, (410, json!({ "code": "GONE" })));
    assert_eq!(restore(&server, &older).await.0, 410);
}

// ── H1 · the stopping process takes nobody in after the tickets go out ─────

/// Once the tickets are out, the stopping process must not take anyone in
/// (audit H1). It kept serving for up to three seconds while any connection
/// was open, and a page reconnecting after its 1012 joined the frozen room.
/// The JOIN_ACK made it throw its ticket away, the process exited, and the
/// page reached the new process with nothing to present: 4001, room gone.
#[tokio::test]
async fn after_the_handover_a_new_socket_is_closed_as_a_restart_and_never_joins() {
    let (server, state) = spawn(config(Some(KEY))).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (mut a, _) = joined(&server, &k, 1, json!({})).await;
    // A socket that is open before the handover and sends its JOIN after it.
    let mut early = connect(&server, &k.room).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(state.hand_over().await, 1);
    let _ = next_of(&mut a, 0x16).await;

    let mut late = connect(&server, &k.room).await;
    let _ = late.send(join(&k, 2, json!({}))).await;
    early.send(join(&k, 3, json!({}))).await.unwrap();
    for (ws, name) in [(&mut late, "a socket opened after the handover"), (&mut early, "a JOIN sent after the handover")] {
        let outcome = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(m) = ws.next().await {
                match m {
                    Ok(Message::Binary(b)) if b.len() >= 4 && b[3] == 0x02 => return Err("JOIN_ACK"),
                    Ok(Message::Close(f)) => return Ok(f.map(|f| u16::from(f.code))),
                    Ok(_) => continue,
                    Err(_) => return Ok(None),
                }
            }
            Ok(None)
        })
        .await
        .expect("no answer");
        assert_eq!(outcome, Ok(Some(1012)), "{name} was not closed as a restart");
    }
}

/// With no countdown (RUNA_SHUTDOWN_GRACE_SECS=0) the handover runs without
/// a warning first, and the HTTP side must still stop making and restoring
/// rooms once it starts, or a room made in the last seconds would end with
/// the process and nobody would hold a ticket for it.
#[tokio::test]
async fn a_handover_without_a_countdown_still_stops_creating_and_restoring_rooms() {
    let (server, state) = spawn(config(Some(KEY))).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (_a, _) = joined(&server, &k, 1, json!({})).await;
    state.hand_over().await;
    let created = reqwest::Client::new()
        .post(format!("{server}/api/rooms/unlisted"))
        .json(&json!({
            "verifier": B64.encode(random::<32>()),
            "kdf": { "m_kib": 65536, "t": 3, "p": 1, "salt": B64.encode(random::<16>()) },
            "ttl": { "kind": "idle-peers", "secs": 3600 },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 503, "a room was created after the tickets went out");
    let other: [u8; 32] = random();
    assert_eq!(
        restore(&server, &ticket_for(random(), &other, 30)).await,
        (503, json!({ "code": "RESTARTING" }))
    );
}

// ── T2 · the ticket goes ahead of a member's backlog ──────────────────────

/// A member on a slow link behind a backlog (an insider's flood, or a large
/// paste) must still get its ticket at a restart (audit T2). The ticket went
/// to the back of the member's queue, so the process exited before the writer
/// reached it, and the room ended for that member; the handover counted the
/// room as handed over all the same, because the ticket had been queued.
#[tokio::test]
async fn a_member_behind_a_backlog_gets_its_ticket_ahead_of_it() {
    let (server, state) = spawn(config(Some(KEY))).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (mut insider, _) = joined(&server, &k, 1, json!({})).await;
    let (mut slow, _) = joined(&server, &k, 2, json!({})).await;
    // The insider writes about 3 MiB the slow member does not read yet, at
    // the pace the room's budget allows (as in the audit's t2).
    let chunk = vec![7u8; 200 * 1024];
    for _ in 0..15 {
        insider.send(update(&k.room, &chunk)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    let started = tokio::time::Instant::now();
    let handing = tokio::spawn({
        let state = state.clone();
        async move { state.hand_over().await }
    });
    // The slow member now reads at about 400 KiB/s: one relayed update every
    // half second. Behind the whole backlog that is over seven seconds; the
    // stopping process gives it five (two for the tickets, three to close).
    let mut updates = 0;
    let got = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match slow.next().await {
                Some(Ok(Message::Binary(b))) if b.len() >= 4 && b[3] == 0x16 => return true,
                Some(Ok(Message::Binary(b))) if b.len() >= 4 && b[3] == 0x03 => {
                    updates += 1;
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                Some(Ok(_)) => {}
                _ => return false,
            }
        }
    })
    .await;
    assert_eq!(got, Ok(true), "the slow member had no ticket {:?} after the handover began, {updates} updates in", started.elapsed());
    assert_eq!(handing.await.unwrap(), 1, "the room counts as handed over once its member's ticket is written");
    let _ = next_of(&mut insider, 0x16).await;
}

/// A room shredded in the last moments of a countdown, with a member too far
/// behind to have been told: its writer finds the PURGE in the queue and the
/// ticket in its hand. The PURGE goes and the ticket does not, or that member
/// could bring the shredded room back on the next process.
#[tokio::test]
async fn a_member_behind_a_backlog_is_told_of_a_shred_and_not_handed_its_ticket() {
    let (server, state) = spawn(config(Some(KEY))).await;
    let k = create_room(&server, json!({ "kind": "idle-peers", "secs": 3600 })).await;
    let (mut insider, _) = joined(&server, &k, 1, json!({})).await;
    let (mut slow, ack) = joined(&server, &k, 2, json!({})).await;
    let chunk = vec![7u8; 200 * 1024];
    for _ in 0..15 {
        insider.send(update(&k.room, &chunk)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let id: [u8; 16] = hex::decode(&k.room).unwrap().try_into().unwrap();
    let room = state.rooms.get(&id).unwrap();
    let slow_id = B64.decode(ack["peer_id"].as_str().unwrap()).unwrap();
    let tx = room.peers.lock().unwrap().iter().find(|p| p.peer_id[..] == slow_id[..]).unwrap().tx.clone();
    assert!(runa_server::surtr::purge(&state.rooms, &id, "shred-consensus").await);
    let ticket = runa_server::bifrost::restart_ticket(id, "a ticket");
    let handing = tokio::spawn(async move { tx.hand_ticket(ticket, Duration::from_secs(2)).await });

    let mut seen = Vec::new();
    let closed = loop {
        match tokio::time::timeout(Duration::from_secs(10), slow.next()).await.expect("not closed") {
            Some(Ok(Message::Binary(f))) => seen.push(f[3]),
            Some(Ok(Message::Close(c))) => break c.map(|c| u16::from(c.code)),
            Some(Ok(_)) => {}
            _ => break None,
        }
    };
    assert!(seen.iter().filter(|f| **f == 0x03).count() < 15, "there was no backlog, so nothing was tested");
    assert!(!seen.contains(&0x16), "a ticket for a shredded room was handed out");
    assert_eq!(seen.last(), Some(&0x13), "the member was not told of the shred");
    assert_eq!(closed, Some(4010));
    assert!(!handing.await.unwrap(), "the ticket counted as written");
}

// ── Squatting a name at a restart ───────────────────────────────────────────

async fn create_named_status(server: &str, name: &str) -> (u16, Value) {
    let resp = reqwest::Client::new()
        .post(format!("{server}/api/rooms/named"))
        .json(&json!({
            "name": name,
            "suffix": false,
            "verifier": B64.encode(random::<32>()),
            "kdf": { "m_kib": 65536, "t": 3, "p": 1, "salt": B64.encode(random::<16>()) },
            "ttl": { "kind": "idle-peers", "secs": 3600 },
        }))
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(Value::Null))
}

/// Someone who knows a shared room's name could create it on the new process
/// the moment it came up, before the members' pages had presented their
/// tickets (they back off while the server is down), and the members found
/// their room gone (measured 4 of 4 against a 20 ms poller). With a restart
/// key the new process refuses to create named rooms for its first minute,
/// with the answer the page already shows as "try again in a minute", while
/// it restores them from tickets as usual.
#[tokio::test]
async fn a_new_process_holds_names_back_for_restores_in_its_first_minute() {
    let (old_server, old) = spawn(config(Some(KEY))).await;
    let k = create_named(&old_server, "meow-squat-1").await;
    let (mut a, _) = joined(&old_server, &k, 1, json!({})).await;
    old.hand_over().await;
    let ticket = body_json(&next_of(&mut a, 0x16).await)["ticket"].as_str().unwrap().to_string();

    let (fresh, _) = spawn_fresh(config(Some(KEY))).await;
    assert_eq!(
        create_named_status(&fresh, "meow-squat-1").await,
        (503, json!({ "code": "RESTARTING" })),
        "a squatter took the name before the members were back"
    );
    assert_eq!(restore(&fresh, &ticket).await.0, 201, "restores go ahead meanwhile");
    assert_eq!(create_named_status(&fresh, "meow-squat-2").await.0, 503);
    // Unlisted ids are the server's to choose, so nothing is held back there.
    assert_eq!(create_room(&fresh, json!({ "kind": "idle-peers", "secs": 3600 })).await.room.len(), 32);

    // Without a restart key there is nothing to restore, and nothing is held.
    let (keyless, _) = spawn_fresh(config(None)).await;
    assert_eq!(create_named_status(&keyless, "meow-squat-3").await.0, 201);
}
