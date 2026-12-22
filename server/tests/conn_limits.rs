//! The per-connection frame-rate and byte-rate limits, over a real websocket.
//!
//! Both limiters hold a single key in a table of one, and until this was
//! fixed eviction emptied that table on every call: each frame got a full
//! bucket and neither limit ever refused anything. These tests pin that a
//! connection flooding past either limit is closed with 4002, and that one
//! inside its limits is left alone.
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

const FT_JOIN: u8 = 0x01;
const FT_JOIN_ACK: u8 = 0x02;
const FT_PING: u8 = 0x17;
const FT_PONG: u8 = 0x18;
const RATE_LIMITED: u16 = 4002;

async fn spawn(cfg: runa_server::config::Config) -> String {
    spawn_with_state(cfg).await.0
}

async fn spawn_with_state(cfg: runa_server::config::Config) -> (String, runa_server::AppState) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = runa_server::AppState::new(cfg);
    let app = build_router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    (format!("http://{addr}"), state)
}

/// Small limits, so a test can cross them with a few frames: 10 frames a
/// second with a burst of 20, and 16 KiB a second with a burst of 32 KiB.
fn small_limits() -> runa_server::config::Config {
    runa_server::config::Config {
        auth_floor: Duration::from_millis(10),
        dist_dir: "/nonexistent".into(),
        frames_per_conn_per_sec: 10,
        bytes_per_conn_per_sec: 16 * 1024,
        ..Default::default()
    }
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

fn header(room_hex: &str, ft: u8) -> Vec<u8> {
    [0x52u8, 0x55, 0x01, ft]
        .into_iter()
        .chain(hex::decode(room_hex).unwrap())
        .chain([0u8; 4])
        .chain([1u8, 2, 3, 4])
        .chain([0u8; 4])
        .collect()
}

/// A PING padded with `pad` bytes the server ignores, so one frame can cost
/// as many bytes as a test needs.
fn ping(room_hex: &str, pad: usize) -> Message {
    let mut f = header(room_hex, FT_PING);
    f.resize(f.len() + pad, 0);
    Message::Binary(f.into())
}

/// A room's verifier, as the page computes it: SHA-256 of the room's auth
/// key. That key is 32 random bytes here and the output of a key derivation
/// in the page, never a passphrase, so a fast hash is the right one.
fn verifier(auth: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(auth).into()
}

/// Creates a room and joins one peer that asked for PONGs.
async fn joined_peer(server: &str) -> (Ws, String) {
    let (room, auth) = new_room(server).await;
    (join_room(server, &room, &auth).await, room)
}

/// Creates a room, returning its id and auth key.
async fn new_room(server: &str) -> (String, [u8; 32]) {
    let auth: [u8; 32] = rand_bytes();
    let salt: [u8; 16] = rand_bytes();
    let verifier = verifier(&auth);
    let resp = reqwest::Client::new()
        .post(format!("{server}/api/rooms/unlisted"))
        .json(&json!({
            "verifier": B64.encode(verifier),
            "kdf": { "m_kib": 65536, "t": 3, "p": 1, "salt": B64.encode(salt) },
            "ttl": { "kind": "idle-peers", "secs": 3600 },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let body: Value = resp.json().await.unwrap();
    let room = body["room_id"].as_str().unwrap().to_string();

    (room, auth)
}

/// Joins `room` as a peer that asked for PONGs.
async fn join_room(server: &str, room: &str, auth: &[u8; 32]) -> Ws {
    let url = format!("{}/socket/{room}", server.replacen("http://", "ws://", 1));
    let (mut ws, _) =
        tokio_tungstenite::connect_async(url.into_client_request().unwrap()).await.unwrap();
    let mut join = header(room, FT_JOIN);
    let pubkey: [u8; 32] = rand_bytes();
    let body = json!({
        "auth_key": B64.encode(auth),
        "pubkey": B64.encode(pubkey),
        "heartbeat": true,
        // A page that asks for heartbeats is a 0.6.0 page and sends a
        // key-agreement key; without one it is turned away with 4004. The
        // server checks only the key's shape.
        "kx_pubkey": B64.encode([4u8; 65]),
        "kx_sig": B64.encode([7u8; 64]),
    });
    join.extend_from_slice(body.to_string().as_bytes());
    ws.send(Message::Binary(join.into())).await.unwrap();
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timed out waiting for JOIN_ACK")
            .expect("stream ended before JOIN_ACK")
            .unwrap();
        if let Message::Binary(b) = msg {
            assert_eq!(b[3], FT_JOIN_ACK, "expected JOIN_ACK, got {:#x}", b[3]);
            return ws;
        }
    }
}

/// Sends up to `n` padded PINGs one at a time, each after the PONG for the
/// one before, and stops at the first close. Returns the PONG count and the
/// close code.
///
/// Lockstep is still a flood: on loopback a round trip takes well under a
/// millisecond, so this runs at thousands of frames a second. It also means
/// the server never closes with frames of ours still unread, which would make
/// the kernel reset the connection and could discard the close frame before
/// it is read. Waiting for an expected close is bounded by a timeout.
async fn send_and_watch(mut ws: Ws, room: &str, n: usize, pad: usize) -> (usize, Option<u16>) {
    let frame = ping(room, pad);
    let mut pongs = 0;
    for _ in 0..n {
        if ws.send(frame.clone()).await.is_err() {
            break;
        }
        loop {
            match tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
                Err(_) => panic!("neither a PONG nor a close within 5s, after {pongs} PONGs"),
                Ok(Some(Ok(Message::Binary(b)))) if b[3] == FT_PONG => {
                    pongs += 1;
                    break;
                }
                Ok(Some(Ok(Message::Close(c)))) => return (pongs, c.map(|c| u16::from(c.code))),
                Ok(None) | Ok(Some(Err(_))) => return (pongs, None),
                Ok(Some(Ok(_))) => {}
            }
        }
    }
    (pongs, None)
}

#[tokio::test]
async fn a_connection_flooding_past_its_frame_limit_is_closed_with_4002() {
    let server = spawn(small_limits()).await;
    let (ws, room) = joined_peer(&server).await;
    // 200 empty frames: ten times the burst of 20, and 6.4 KB, far under the
    // byte burst, so only the frame limit can be what refuses.
    let (pongs, code) = send_and_watch(ws, &room, 200, 0).await;
    assert_eq!(code, Some(RATE_LIMITED), "flood was not closed as rate limited");
    // The burst is honoured and the flood is cut off early. How many frames
    // past the burst get through depends on how fast the machine refills.
    assert!((20..100).contains(&pongs), "{pongs} of 200 frames answered against a burst of 20");
}

#[tokio::test]
async fn a_connection_flooding_past_its_byte_limit_is_closed_with_4002() {
    let server = spawn(small_limits()).await;
    let (ws, room) = joined_peer(&server).await;
    // Fifteen 4 KiB frames: under the frame burst of 20, and 60 KiB against
    // a byte burst of 32 KiB, so only the byte limit can be what refuses.
    let (pongs, code) = send_and_watch(ws, &room, 15, 4096).await;
    assert_eq!(code, Some(RATE_LIMITED), "byte flood was not closed as rate limited");
    assert!((7..15).contains(&pongs), "{pongs} of 15 frames of 4 KiB answered against a burst of 32 KiB");
}

#[tokio::test]
async fn a_connection_inside_its_limits_is_left_open() {
    let server = spawn(small_limits()).await;
    let (ws, room) = joined_peer(&server).await;
    let (mut sink, mut stream) = ws.split();
    // Fifteen frames of 1 KiB at once, inside both bursts, then a steady
    // five a second for two seconds, half the sustained frame rate and well
    // under the byte rate.
    for _ in 0..15 {
        sink.send(ping(&room, 1024)).await.unwrap();
    }
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        sink.send(ping(&room, 1024)).await.unwrap();
    }
    let mut pongs = 0;
    while pongs < 25 {
        match tokio::time::timeout(Duration::from_secs(5), stream.next()).await {
            Err(_) => panic!("only {pongs} of 25 PONGs arrived"),
            Ok(Some(Ok(Message::Binary(b)))) if b[3] == FT_PONG => pongs += 1,
            Ok(Some(Ok(Message::Close(c)))) => panic!("closed inside its limits: {c:?}"),
            Ok(None) | Ok(Some(Err(_))) => panic!("socket ended inside its limits"),
            Ok(Some(Ok(_))) => {}
        }
    }
    // Nothing more is expected: a fixed window only to show no close comes.
    match tokio::time::timeout(Duration::from_millis(300), stream.next()).await {
        Err(_) => {}
        Ok(Some(Ok(Message::Close(c)))) => panic!("closed inside its limits: {c:?}"),
        Ok(other) => panic!("unexpected frame after the last PONG: {other:?}"),
    }
    drop(sink);
}

/// Waits up to `secs` for the server to close `ws`, answering nothing.
/// Returns the close code, or None if it is still open.
async fn closed_within(ws: &mut Ws, secs: u64) -> Option<Option<u16>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => return None,
            Ok(Some(Ok(Message::Close(c)))) => return Some(c.map(|c| u16::from(c.code))),
            Ok(None) | Ok(Some(Err(_))) => return Some(None),
            Ok(Some(Ok(_))) => {}
        }
    }
}

const IDLE: u16 = 4015;

fn idle_after_one_second() -> runa_server::config::Config {
    runa_server::config::Config { socket_idle_limit: Duration::from_secs(1), ..small_limits() }
}

/// S3: every limit on a connection counts whole messages, and nothing timed
/// a joined connection out, so one could hold an unfinished message of up to
/// the transport cap (2 MiB) for good.
#[tokio::test]
async fn a_joined_connection_that_completes_no_message_is_closed_with_4015() {
    let server = spawn(idle_after_one_second()).await;
    let (mut ws, _room) = joined_peer(&server).await;
    assert_eq!(closed_within(&mut ws, 4).await, Some(Some(IDLE)));
}

#[tokio::test]
async fn a_connection_that_keeps_pinging_is_not_idle() {
    let server = spawn(idle_after_one_second()).await;
    let (ws, room) = joined_peer(&server).await;
    let (mut sink, mut stream) = ws.split();
    let pinger = tokio::spawn(async move {
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(400)).await;
            if sink.send(ping(&room, 0)).await.is_err() {
                return;
            }
        }
    });
    let mut closed = None;
    let _ = tokio::time::timeout(Duration::from_millis(3000), async {
        while let Some(m) = stream.next().await {
            if let Ok(Message::Close(c)) = m {
                closed = Some(c.map(|c| u16::from(c.code)));
                return;
            }
        }
    })
    .await;
    pinger.abort();
    assert_eq!(closed, None, "a connection pinging every 400 ms was closed");
}

/// A message just over the frame limit is still read and refused with 4004;
/// one well over it is cut off by the websocket layer before it is buffered.
#[tokio::test]
async fn the_transport_cap_is_just_over_the_frame_limit() {
    let cfg = small_limits();
    let cap = cfg.transport_message_cap();
    assert!(cap > cfg.max_frame_bytes && cap <= cfg.max_frame_bytes + 64 * 1024, "cap {cap}");
    let server = spawn(runa_server::config::Config { bytes_per_conn_per_sec: 4 << 20, ..cfg }).await;
    let (mut ws, room) = joined_peer(&server).await;
    let _ = ws.send(ping(&room, cap + 1)).await;
    let code = closed_within(&mut ws, 5).await.expect("not closed");
    assert_ne!(code, Some(4004), "a message past the transport cap reached the handler");
}

/// A member that stops reading its socket used to park the connection inside
/// a write for good: the idle timer is only looked at between writes, so its
/// queue, its unfinished inbound message and its slot were held for as long as
/// it liked. A write that takes longer than the idle limit now ends it.
#[tokio::test]
async fn a_member_that_stops_reading_its_socket_is_closed() {
    let (server, state) = spawn_with_state(runa_server::config::Config {
        socket_idle_limit: Duration::from_secs(1),
        frames_per_conn_per_sec: 1000,
        bytes_per_conn_per_sec: 64 << 20,
        // The room's budget at the writer's own rate, which `settle` would
        // set, so the writer is held back by the reader alone.
        room_bytes_per_sec: 64 << 20,
        ..small_limits()
    })
    .await;
    let (room, auth) = new_room(&server).await;
    let mut writer = join_room(&server, &room, &auth).await;
    // The reader joins and then never reads again.
    let reader = join_room(&server, &room, &auth).await;
    // Far more than the kernel's socket buffers hold, sent while the writer
    // keeps its own connection busy enough not to be idle.
    for _ in 0..48 {
        let mut f = header(&room, 0x03);
        f.resize(f.len() + 512 * 1024, 0xAB);
        writer.send(Message::Binary(f.into())).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(writer);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while state.live_connections() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(state.live_connections(), 0, "a member that stopped reading is still connected");
    drop(reader);
}

/// A frame the room's inbound budget holds back waits in its connection's
/// reader, which stops reading that socket until the room can take it. The
/// connection has sent a whole message, so the idle deadline must not close
/// it for that wait, however long, and must still close it once it goes
/// quiet afterwards.
#[tokio::test]
async fn a_frame_held_by_the_rooms_budget_is_not_idleness() {
    let server = spawn(runa_server::config::Config {
        socket_idle_limit: Duration::from_secs(1),
        frames_per_conn_per_sec: 1000,
        bytes_per_conn_per_sec: 64 << 20,
        room_bytes_per_sec: 128 * 1024,
        ..small_limits()
    })
    .await;
    let (mut ws, room) = joined_peer(&server).await;
    let presence = |len: usize| {
        let mut f = header(&room, 0x06);
        f.resize(len, 0x41);
        Message::Binary(f.into())
    };
    // The first frame spends the room's whole burst, one frame's worth; the
    // second then waits about three seconds for the budget to refill at
    // 128 KiB a second, three times the idle limit, and the PING behind it
    // is not read until it has.
    ws.send(presence(1024 * 1024)).await.unwrap();
    ws.send(presence(384 * 1024)).await.unwrap();
    ws.send(ping(&room, 0)).await.unwrap();
    let t0 = tokio::time::Instant::now();
    loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.next()).await {
            Err(_) => panic!("no PONG within 10 s"),
            Ok(Some(Ok(Message::Binary(b)))) if b[3] == FT_PONG => break,
            Ok(Some(Ok(Message::Close(c)))) => panic!("closed after {:?} while its frame was held: {c:?}", t0.elapsed()),
            Ok(None) | Ok(Some(Err(_))) => panic!("dropped after {:?} while its frame was held", t0.elapsed()),
            Ok(Some(Ok(_))) => {}
        }
    }
    assert!(t0.elapsed() > Duration::from_secs(2), "held for only {:?}, too close to the idle limit", t0.elapsed());
    assert_eq!(closed_within(&mut ws, 4).await, Some(Some(IDLE)), "quiet after its hold, and not closed as idle");
}

/// Joins with the room's own key and returns the ERROR's code and when it
/// came after the JOIN was sent, or None once let in.
async fn refused_after(server: &str, room: &str, auth: &[u8; 32], caps: Value) -> Option<(u64, Duration)> {
    let url = format!("{}/socket/{room}", server.replacen("http://", "ws://", 1));
    let (mut ws, _) = tokio_tungstenite::connect_async(url.into_client_request().unwrap()).await.unwrap();
    let mut body = json!({ "auth_key": B64.encode(auth), "pubkey": B64.encode(rand_bytes::<32>()) });
    body.as_object_mut().unwrap().extend(caps.as_object().unwrap().clone());
    let mut join = header(room, FT_JOIN);
    join.extend_from_slice(body.to_string().as_bytes());
    let sent = std::time::Instant::now();
    ws.send(Message::Binary(join.into())).await.unwrap();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("no answer").expect("closed").unwrap() {
            Message::Binary(b) if b[3] == 0x30 => {
                let code = serde_json::from_slice::<Value>(&b[32..]).unwrap()["code"].as_u64().unwrap();
                return Some((code, sent.elapsed()));
            }
            Message::Binary(b) if b[3] == FT_JOIN_ACK => return None,
            _ => {}
        }
    }
}

/// Review C, RC-3. A refusal at a full room costs the room's budget nothing,
/// and it was answered at once, so a hundred sockets that came straight back
/// were refused 20,000 times a second for three cores. Everyone turned away
/// with the right key before anything was paid now waits as long as someone
/// with a wrong one.
#[tokio::test]
async fn a_refusal_with_the_right_key_waits_out_the_floor_too() {
    let floor = Duration::from_millis(400);
    let cfg = runa_server::config::Config {
        auth_floor: floor,
        max_peers_per_room: 1,
        dist_dir: "/nonexistent".into(),
        ..Default::default()
    };
    let server = spawn(cfg).await;
    let (room, auth) = new_room(&server).await;
    let _alone = join_room(&server, &room, &auth).await;
    // The room is full, and then two pages from before 0.6.0.
    for (caps, want) in [
        (json!({}), 4003),
        (json!({ "heartbeat": true }), 4004),
        (json!({ "heartbeat": true, "reload_notice": true }), 4016),
    ] {
        let (code, took) = refused_after(&server, &room, &auth, caps).await.expect("let into a full room");
        assert_eq!(code, want);
        assert!(took >= floor, "{code} came {took:?} after the JOIN, before the floor");
    }
}
