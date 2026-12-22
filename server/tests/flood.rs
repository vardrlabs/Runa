//! One member with extra connections used to be able to knock others off a
//! room: everything sent to a room is copied into every other member's
//! outbound queue, the server drops a member whose queue is full, and each
//! connection had its own inbound limit, so thirty-one connections could send
//! thirty-one bursts at once. With the member out, "who is present" rules
//! (a shred's cohort, a removal's cohort) no longer asked them.
//!
//! The room now has one inbound budget for all of its connections, and
//! presence frames are skipped for a member whose queue is busy instead of
//! dropping the member.
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use runa_server::build_router;
use runa_server::runar::evict;
use runa_server::sha2::{Digest, Sha256};
use serde_json::{json, Value};
use tokio::net::{TcpSocket, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

const FT_JOIN: u8 = 0x01;
const FT_JOIN_ACK: u8 = 0x02;
const FT_DOC_UPDATE: u8 = 0x03;
const FT_AWARENESS: u8 = 0x06;
const FT_DOC_ACK: u8 = 0x09;
const FT_PURGE: u8 = 0x13;
const FT_PURGE_ACK: u8 = 0x14;
const FT_PING: u8 = 0x17;
const FT_PONG: u8 = 0x18;
const FT_EVICT_COMMIT: u8 = 0x23;
const FT_EVICT_REQUEST: u8 = 0x24;
const FT_EVICT_VOTE: u8 = 0x25;

const KIB: usize = 1024;

fn config() -> runa_server::config::Config {
    runa_server::config::Config {
        auth_floor: Duration::from_millis(10),
        dist_dir: "/nonexistent".into(),
        auth_attempts_per_room_per_min: 1000,
        auth_attempts_per_ip_per_min: 1000,
        max_conns_per_ip: 64,
        ..runa_server::config::Config::default()
    }
}

/// Keeps what a flooding client sends in small pieces, on macOS. The kernel
/// there keeps loopback traffic in 16 KiB blocks, about 85 MB of them for the
/// whole machine, and a 4 KiB frame takes a block of its own, so thirty-one
/// connections flooding a server that holds their frames parked up to 66 MB.
/// Two such tests at once used up the blocks, for every program: connects and
/// writes failed with "no buffer space available", and a member reading 2 MiB
/// a second was sent a few KB a second, so the server dropped it for the slow
/// reader it had become. A send buffer of 4 KiB makes the kernel use 4 KiB
/// blocks, of which it has twice as much and wastes none. Asked for before the
/// connection is made, the size is raised again as it completes.
#[cfg(target_os = "macos")]
fn send_small(stream: &TcpStream) {
    use std::os::fd::AsRawFd as _;
    let bytes = 4 * KIB as libc::c_int;
    // SAFETY: the descriptor is open for as long as `stream` is borrowed, and
    // the pointer and length describe `bytes`.
    let set = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&raw const bytes).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
}

/// Linux has no such blocks.
#[cfg(not(target_os = "macos"))]
fn send_small(_: &TcpStream) {}

async fn spawn(cfg: runa_server::config::Config) -> (String, runa_server::AppState) {
    // With the buffers `main` gives it. Left to size them itself, Linux keeps
    // megabytes for a slow reader, who then sees its connection end only once
    // it has read them all.
    let (recv, send) = (cfg.socket_recv_buffer, cfg.socket_send_buffer);
    let listener = runa_server::bifrost::serve::bind_listener("127.0.0.1:0".parse().unwrap(), recv, send).unwrap();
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

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

#[derive(Clone)]
struct Keys {
    room: String,
    id: [u8; 16],
    auth: [u8; 32],
}

async fn create_room(server: &str) -> Keys {
    let auth: [u8; 32] = random();
    let verifier: [u8; 32] = Sha256::digest(auth).into();
    let resp = reqwest::Client::new()
        .post(format!("{server}/api/rooms/unlisted"))
        .json(&json!({
            "verifier": B64.encode(verifier),
            "kdf": { "m_kib": 65536, "t": 3, "p": 1, "salt": B64.encode(random::<16>()) },
            "ttl": { "kind": "idle-peers", "secs": 3600 },
            "config_blob": B64.encode(b"sealed-config"),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let body: Value = resp.json().await.unwrap();
    let room = body["room_id"].as_str().unwrap().to_string();
    let id = hex::decode(&room).unwrap().try_into().unwrap();
    Keys { room, id, auth }
}

fn frame(room: &str, ft: u8, body: &[u8]) -> Message {
    let mut f: Vec<u8> = vec![0x52, 0x55, 0x01, ft];
    f.extend_from_slice(&hex::decode(room).unwrap());
    f.extend_from_slice(&[0u8; 4]);
    f.extend_from_slice(&[1, 2, 3, 4]);
    f.extend_from_slice(&[0u8; 4]);
    f.extend_from_slice(body);
    Message::Binary(f.into())
}

fn json_frame(room: &str, ft: u8, body: Value) -> Message {
    frame(room, ft, &serde_json::to_vec(&body).unwrap())
}

/// A frame of `ft` that is `len` bytes long on the wire, header included.
fn sized(room: &str, ft: u8, len: usize, fill: u8) -> Message {
    frame(room, ft, &vec![fill; len - 32])
}

fn body_json(f: &[u8]) -> Value {
    serde_json::from_slice(&f[32..]).unwrap()
}

async fn connect(server: &str, room: &str) -> Ws {
    connect_on(TcpSocket::new_v4().unwrap(), server, room, None, false).await
}

/// A connection over `sock`, reported by a trusted proxy as `address`'s when
/// one is given. A `flooder` sends in small pieces (`send_small`).
async fn connect_on(sock: TcpSocket, server: &str, room: &str, address: Option<&str>, flooder: bool) -> Ws {
    let addr: SocketAddr = server.trim_start_matches("http://").parse().unwrap();
    let mut req = format!("ws://{addr}/socket/{room}").into_client_request().unwrap();
    if let Some(a) = address {
        req.headers_mut().insert("x-forwarded-for", a.parse().unwrap());
    }
    let stream = sock.connect(addr).await.unwrap();
    if flooder {
        send_small(&stream);
    }
    tokio_tungstenite::client_async(req, tokio_tungstenite::MaybeTlsStream::Plain(stream)).await.unwrap().0
}

/// A connection from `address`, as a trusted proxy in front of the server
/// would report it in `X-Forwarded-For`.
async fn connect_from(server: &str, room: &str, address: &str) -> Ws {
    connect_on(TcpSocket::new_v4().unwrap(), server, room, Some(address), false).await
}

/// A joined connection that sends `make()` as fast as its socket takes it
/// until the returned task is aborted. Its socket is closed with a reset
/// then, so whatever it had sent and the server had not read yet is thrown
/// away and the flood stops at once.
async fn abortive_flooder(server: &str, k: &Keys, key: u8, make: impl Fn() -> Message + Send + 'static) -> tokio::task::JoinHandle<()> {
    let addr: SocketAddr = server.trim_start_matches("http://").parse().unwrap();
    let stream = TcpSocket::new_v4().unwrap().connect(addr).await.unwrap();
    send_small(&stream);
    stream.set_zero_linger().unwrap();
    let url = format!("ws://{addr}/socket/{}", k.room);
    let ws = tokio_tungstenite::client_async(url.into_client_request().unwrap(), tokio_tungstenite::MaybeTlsStream::Plain(stream))
        .await
        .unwrap()
        .0;
    let (ws, _) = join_on(ws, k, &[key; 32], json!({})).await;
    let (mut tx, mut rx) = ws.split();
    tokio::spawn(async move {
        let drain = async move { while let Some(Ok(_)) = rx.next().await {} };
        let send = async move {
            loop {
                if tx.send(make()).await.is_err() {
                    break;
                }
            }
        };
        tokio::join!(drain, send);
    })
}

/// A connection whose own receive buffer is small, so what the server cannot
/// write to it waits in the server's queue for it rather than in the kernel.
/// It stands for a member on a slow downlink.
async fn connect_narrow(server: &str, room: &str) -> Ws {
    let sock = TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(16 * KIB as u32).unwrap();
    connect_on(sock, server, room, None, false).await
}

async fn join_on(mut ws: Ws, k: &Keys, pubkey: &[u8], caps: Value) -> (Ws, Value) {
    let mut body = json!({ "auth_key": B64.encode(k.auth), "pubkey": B64.encode(pubkey) });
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
    ws.send(json_frame(&k.room, FT_JOIN, body)).await.unwrap();
    let ack = body_json(&next_of(&mut ws, FT_JOIN_ACK).await);
    (ws, ack)
}

async fn joined(server: &str, k: &Keys, pubkey: &[u8], caps: Value) -> (Ws, [u8; 16]) {
    let (ws, ack) = join_on(connect(server, &k.room).await, k, pubkey, caps).await;
    (ws, peer_id(&ack))
}

fn peer_id(ack: &Value) -> [u8; 16] {
    B64.decode(ack["peer_id"].as_str().unwrap()).unwrap().try_into().unwrap()
}

/// The next binary frame of type `ft`, skipping others.
async fn next_of(ws: &mut Ws, ft: u8) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(10), async {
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

/// Joins with `auth` on a fresh connection and returns the JOIN_ACK, or the
/// ERROR's code.
async fn try_join(server: &str, k: &Keys, auth: [u8; 32]) -> Result<Value, u64> {
    let mut ws = connect(server, &k.room).await;
    let body = json!({ "auth_key": B64.encode(auth), "pubkey": B64.encode(random::<32>()) });
    ws.send(json_frame(&k.room, FT_JOIN, body)).await.unwrap();
    loop {
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("timeout").expect("closed").unwrap();
        if let Message::Binary(b) = m {
            match b[3] {
                FT_JOIN_ACK => return Ok(body_json(&b)),
                0x30 => return Err(body_json(&b)["code"].as_u64().unwrap()),
                _ => {}
            }
        }
    }
}

/// The room's roster as the server reports it in a PONG.
async fn roster(tx: &mut futures_util::stream::SplitSink<Ws, Message>, seen: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>, room: &str) -> Vec<String> {
    tx.send(json_frame(room, FT_PING, json!({}))).await.expect("the flood pushed M's own connection out");
    loop {
        let f = tokio::time::timeout(Duration::from_secs(5), seen.recv()).await.expect("no PONG").expect("M closed");
        if f[3] == FT_PONG {
            return body_json(&f)["roster"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["peer_id"].as_str().unwrap().to_string())
                .collect();
        }
    }
}

/// Split a connection, and forward every binary frame it receives to a
/// channel. Ends the channel when the connection closes.
fn tap(ws: Ws) -> (futures_util::stream::SplitSink<Ws, Message>, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
    let (tx, mut rx) = ws.split();
    let (seen_tx, seen) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(Ok(msg)) = rx.next().await {
            if let Message::Binary(b) = msg {
                if seen_tx.send(b.to_vec()).is_err() {
                    break;
                }
            }
        }
    });
    (tx, seen)
}

/// What a member who reads at `bytes_per_sec` has received.
#[derive(Default)]
struct Reader {
    bytes: AtomicUsize,
    updates: AtomicUsize,
    presence: AtomicUsize,
    closed: std::sync::atomic::AtomicBool,
}

fn read_at(ws: Ws, bytes_per_sec: usize) -> Arc<Reader> {
    let (tx, rx) = ws.split();
    let seen = read_half_at(rx, bytes_per_sec);
    // Kept open for as long as the reader runs.
    let keep = seen.clone();
    tokio::spawn(async move {
        let _tx = tx;
        while !keep.closed.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    seen
}

/// Reads at `bytes_per_sec` on average: it sleeps only once it is ahead of
/// that rate. It used to sleep after every frame for that frame's share of a
/// second, which the timer rounds up to a millisecond, so a stream of small
/// frames (join and leave notices) was read at a thousand frames a second,
/// well under the rate it claimed, and less under CPU load.
fn read_half_at(mut rx: futures_util::stream::SplitStream<Ws>, bytes_per_sec: usize) -> Arc<Reader> {
    let seen = Arc::new(Reader::default());
    let out = seen.clone();
    tokio::spawn(async move {
        let t0 = tokio::time::Instant::now();
        let mut read = 0usize;
        while let Some(msg) = rx.next().await {
            match msg {
                Ok(Message::Binary(b)) => {
                    out.bytes.fetch_add(b.len(), Ordering::SeqCst);
                    match b[3] {
                        FT_DOC_UPDATE => out.updates.fetch_add(1, Ordering::SeqCst),
                        FT_AWARENESS => out.presence.fetch_add(1, Ordering::SeqCst),
                        _ => 0,
                    };
                    read += b.len();
                    let due = t0 + Duration::from_secs_f64(read as f64 / bytes_per_sec as f64);
                    if due > tokio::time::Instant::now() + Duration::from_millis(2) {
                        tokio::time::sleep_until(due).await;
                    }
                }
                Ok(Message::Close(_)) | Err(_) => break,
                Ok(_) => {}
            }
        }
        out.closed.store(true, Ordering::SeqCst);
    });
    seen
}

async fn wait_for(what: &str, secs: u64, mut done: impl FnMut() -> bool) {
    let t0 = std::time::Instant::now();
    while !done() {
        assert!(t0.elapsed() < Duration::from_secs(secs), "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Waits until `want` edits are acknowledged, or until none has been for
/// three seconds (a connection the flood dropped is never acknowledged).
async fn stored(acks: &AtomicUsize, want: usize) {
    let (mut last, mut since) = (0, std::time::Instant::now());
    loop {
        let now = acks.load(Ordering::SeqCst);
        if now >= want {
            return;
        }
        if now != last {
            (last, since) = (now, std::time::Instant::now());
        } else if since.elapsed() > Duration::from_secs(3) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Extra connections of one member, each under its own signing key, so each
/// is a voter of its own. Every one drains what it is sent.
struct Puppet {
    key: ed25519_dalek::SigningKey,
    id: [u8; 16],
    tx: Option<Sink>,
}

async fn puppets(server: &str, k: &Keys, n: usize, acks: Arc<AtomicUsize>) -> Vec<Puppet> {
    puppets_from(server, k, n, acks, None).await
}

/// `puppets`, every one of them from `address` (as a trusted proxy reports
/// it) when one is given.
async fn puppets_from(server: &str, k: &Keys, n: usize, acks: Arc<AtomicUsize>, address: Option<&str>) -> Vec<Puppet> {
    let mut out = Vec::new();
    for _ in 0..n {
        let key = ed25519_dalek::SigningKey::from_bytes(&random::<32>());
        let ws = connect_on(TcpSocket::new_v4().unwrap(), server, &k.room, address, true).await;
        let (ws, ack) = join_on(ws, k, &key.verifying_key().to_bytes(), json!({ "acks": true })).await;
        let id = peer_id(&ack);
        let (tx, mut rx) = ws.split();
        let acks = acks.clone();
        tokio::spawn(async move {
            while let Some(Ok(msg)) = rx.next().await {
                if let Message::Binary(b) = msg {
                    if b[3] == FT_DOC_ACK && body_json(&b)["ok"] == true {
                        acks.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });
        out.push(Puppet { key, id, tx: Some(tx) });
    }
    out
}

type Sink = futures_util::stream::SplitSink<Ws, Message>;

/// Every puppet sends `count` frames as fast as its socket takes them, all at
/// once, in the background. Each task hands its sink back when it is done.
fn flood(puppets: &mut [Puppet], make: impl Fn() -> Message + Clone + Send + 'static, count: usize) -> Vec<tokio::task::JoinHandle<Sink>> {
    let mut handles = Vec::new();
    for p in puppets.iter_mut() {
        let mut tx = p.tx.take().expect("one flood at a time");
        let make = make.clone();
        handles.push(tokio::spawn(async move {
            // A send fails at once on a closed socket, without yielding, so
            // carrying on would spin a core for good.
            for _ in 0..count {
                if tx.send(make()).await.is_err() {
                    break;
                }
            }
            tx
        }));
    }
    handles
}

/// Review r3 G2, from its proof of concept. M's extra connections flood the
/// room with presence frames while A, on a slow downlink, is not reading.
/// The server used to drop A for the full queue, and with A gone everyone
/// connected was M, so M's connections could purge the room with no shred
/// request at all. A comes back to "this room is gone".
///
/// Presence now waits for room in A's queue or is skipped, and the room's
/// budget holds the flood to one room's worth, so A stays, the purge needs A
/// too, and an edit sent after the flood still reaches A.
#[tokio::test]
async fn a_presence_flood_from_extra_connections_cannot_push_a_member_out_to_purge_without_them() {
    let (server, _) = spawn(config()).await;
    let k = create_room(&server).await;
    let (m, _) = joined(&server, &k, &[1; 32], json!({ "heartbeat": true })).await;
    let (a, a_ack) = join_on(connect_narrow(&server, &k.room).await, &k, &[2; 32], json!({})).await;
    let a_id = a_ack["peer_id"].as_str().unwrap().to_string();
    let (mut m_tx, mut m_seen) = tap(m);

    let acks = Arc::new(AtomicUsize::new(0));
    let mut ps = puppets(&server, &k, 8, acks).await;
    let room = k.room.clone();
    let floods = flood(&mut ps, move || sized(&room, FT_AWARENESS, 512 * KIB, 0x41), 3);
    // The proof of concept saw A gone within a few hundred milliseconds.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        roster(&mut m_tx, &mut m_seen, &k.room).await.contains(&a_id),
        "the flood pushed A out of the room"
    );

    // M and every one of its connections ack a purge nobody asked for.
    for h in floods {
        let room = k.room.clone();
        tokio::spawn(async move {
            let mut tx = h.await.unwrap();
            let _ = tx.send(json_frame(&room, FT_PURGE_ACK, json!({ "request_id": "consensus" }))).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    m_tx.send(json_frame(&k.room, FT_PURGE_ACK, json!({ "request_id": "consensus" }))).await.unwrap();
    let purged = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(f) = m_seen.recv().await {
            if f[3] == FT_PURGE {
                return true;
            }
        }
        false
    })
    .await;
    assert!(!matches!(purged, Ok(true)), "the room was purged without A");

    // An edit sent now reaches A, behind whatever presence fitted.
    m_tx.send(frame(&k.room, FT_DOC_UPDATE, b"after the flood")).await.unwrap();
    let a_reader = read_at(a, 64 * 1024 * 1024);
    wait_for("the edit to reach A", 15, || a_reader.updates.load(Ordering::SeqCst) == 1).await;
    assert!(!a_reader.closed.load(Ordering::SeqCst), "A was closed");
    assert!(roster(&mut m_tx, &mut m_seen, &k.room).await.contains(&a_id));
}

fn kx_caps(mut caps: Value) -> Value {
    let mut p = vec![0x04u8];
    p.extend_from_slice(&random::<32>());
    p.extend_from_slice(&random::<32>());
    caps["kx_pubkey"] = json!(B64.encode(p));
    caps["kx_sig"] = json!(B64.encode([7u8; 64]));
    caps
}

/// An EVICT_COMMIT body for a link change (amendment K), signed by `voters`.
/// Returns it with the key the new verifier is the hash of.
fn link_change(room: &[u8; 16], voters: &[(&ed25519_dalek::SigningKey, [u8; 16])]) -> (Vec<u8>, [u8; 32]) {
    use ed25519_dalek::Signer as _;
    let new_auth: [u8; 32] = random();
    let verifier: [u8; 32] = Sha256::digest(new_auth).into();
    let request_id: [u8; 16] = random();
    let config = b"sealed-again";
    let mut b = Vec::new();
    b.extend_from_slice(&request_id);
    b.extend_from_slice(&[0; 16]);
    b.extend_from_slice(&[0; 32]);
    b.extend_from_slice(&verifier);
    let opening: [u8; 32] = random();
    b.extend_from_slice(&opening);
    b.extend_from_slice(&random::<16>());
    b.extend_from_slice(&(config.len() as u32).to_be_bytes());
    b.extend_from_slice(config);
    b.push(voters.len() as u8);
    let commitment = evict::way_commitment(room, &verifier, &opening);
    for (key, voter) in voters {
        let msg = evict::statement(room, &request_id, 0, None, voter, &commitment);
        b.extend_from_slice(voter);
        b.push(64);
        b.extend_from_slice(&key.sign(&msg).to_bytes());
    }
    b.extend_from_slice(b"opaque tail");
    (b, new_auth)
}

/// Review r4 B2, on main. M's extra connections flood the room with edits,
/// which the server must deliver, while A reads at a steady 2 MiB a second.
/// Six connections send their whole burst each, 12 MiB at once.
/// The server used to drop A for the full queue. M then asked to change the
/// link in the gap, the vote was counted against the connections present,
/// all M's, and the link changed on M's votes alone: A, back as a newcomer,
/// was never asked, and A's link stopped opening the room.
///
/// The room's budget now holds the flood to what one room may send, which A
/// keeps up with, so A is never dropped, is counted in the request's cohort,
/// and a commit without A's vote is refused.
#[tokio::test]
async fn an_edit_flood_from_extra_connections_cannot_push_a_member_out_to_change_the_link_without_them() {
    let (server, _) = spawn(config()).await;
    let k = create_room(&server).await;
    let m_key = ed25519_dalek::SigningKey::from_bytes(&random::<32>());
    let (m, m_id) = joined(&server, &k, &m_key.verifying_key().to_bytes(), kx_caps(json!({ "heartbeat": true }))).await;
    let (a, _) = join_on(connect_narrow(&server, &k.room).await, &k, &[2; 32], kx_caps(json!({}))).await;
    let a_seen = read_at(a, 2 * 1024 * 1024);
    let (mut m_tx, mut m_seen) = tap(m);

    // Six connections flood, each with the whole of its own burst (2 MiB);
    // three more only vote.
    let acks = Arc::new(AtomicUsize::new(0));
    let mut ps = puppets(&server, &k, 9, acks.clone()).await;
    let room = k.room.clone();
    let floods = flood(&mut ps[..6], move || sized(&room, FT_DOC_UPDATE, 256 * KIB, 0x42), 8);
    stored(&acks, 48).await;
    for (p, h) in ps.iter_mut().zip(floods) {
        p.tx = Some(h.await.unwrap());
    }

    // M asks, its puppets answer, and it commits a new link with all of their
    // approvals: everything a commit needs, but for A's. The PONG says that
    // the server has the request, and the votes coming by that it has those.
    m_tx.send(frame(&k.room, FT_EVICT_REQUEST, b"sealed request")).await.unwrap();
    roster(&mut m_tx, &mut m_seen, &k.room).await;
    for p in ps.iter_mut() {
        p.tx.as_mut().unwrap().send(frame(&k.room, FT_EVICT_VOTE, b"sealed vote")).await.expect("a puppet was closed");
    }
    let mut votes = 0;
    while votes < ps.len() {
        let f = tokio::time::timeout(Duration::from_secs(10), m_seen.recv()).await.expect("a vote is missing").expect("M closed");
        votes += usize::from(f[3] == FT_EVICT_VOTE);
    }
    let mut voters = vec![(&m_key, m_id)];
    voters.extend(ps.iter().map(|p| (&p.key, p.id)));
    let (body, _new_auth) = link_change(&k.id, &voters);
    m_tx.send(frame(&k.room, FT_EVICT_COMMIT, &body)).await.unwrap();
    // Answered once the commit has been: a connection's frames go in order.
    roster(&mut m_tx, &mut m_seen, &k.room).await;

    let ack = try_join(&server, &k, k.auth).await;
    assert!(ack.is_ok(), "the link changed without A: old link now answers {ack:?}");
    assert_eq!(ack.unwrap()["root_epoch"], 0);
    wait_for("every flood edit to reach A", 15, || a_seen.updates.load(Ordering::SeqCst) == 48).await;
    assert!(!a_seen.closed.load(Ordering::SeqCst), "A was dropped");
}

/// The budget must not touch an honest room. One person pastes a large
/// document the way the page sends it (parts of at most half the byte rate,
/// paced to half the rate with a burst of one second's worth), while eight
/// others move their cursors at the page's fastest presence rate (one frame
/// every 120 ms, padded to Steady mode's 572 bytes) and someone else reads.
/// Nothing is held back, nobody is closed, and every part is stored and
/// delivered.
#[tokio::test]
async fn an_honest_busy_room_is_never_held_back() {
    let (server, state) = spawn(config()).await;
    let k = create_room(&server).await;
    let (writer, _) = joined(&server, &k, &[1; 32], json!({ "acks": true })).await;
    let (mut w_tx, mut w_seen) = tap(writer);
    let (reader, _) = joined(&server, &k, &[2; 32], json!({})).await;
    let read = read_at(reader, usize::MAX / 2);

    let mut cursors = Vec::new();
    let mut senders = Vec::new();
    for i in 0..8u8 {
        let (ws, _) = joined(&server, &k, &[10 + i; 32], json!({})).await;
        let (mut tx, rx) = ws.split();
        cursors.push(read_half_at(rx, usize::MAX / 2));
        let room = k.room.clone();
        senders.push(tokio::spawn(async move {
            for _ in 0..34 {
                tx.send(sized(&room, FT_AWARENESS, 572, 0x50 + i)).await.unwrap();
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
            tx
        }));
    }

    // Two parts at once (the page's one-second burst), then one a second.
    let part = || sized(&k.room, FT_DOC_UPDATE, 512 * KIB, 0x44);
    for i in 0..5 {
        if i >= 2 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        w_tx.send(part()).await.unwrap();
    }
    let mut acked = 0;
    while acked < 5 {
        let f = tokio::time::timeout(Duration::from_secs(5), w_seen.recv()).await.expect("an ack is late").expect("the writer was closed");
        if f[3] == FT_DOC_ACK {
            assert_eq!(body_json(&f)["ok"], true);
            acked += 1;
        }
    }
    let mut kept = Vec::new();
    for s in senders {
        kept.push(s.await.unwrap());
    }
    wait_for("every part to reach the reader", 10, || read.updates.load(Ordering::SeqCst) == 5).await;
    // Every presence frame arrives too: nobody's queue was ever busy.
    wait_for("everyone's presence to reach the reader", 10, || read.presence.load(Ordering::SeqCst) == 8 * 34).await;
    for c in &cursors {
        wait_for("every part to reach a presence sender", 10, || c.updates.load(Ordering::SeqCst) == 5).await;
        assert!(!c.closed.load(Ordering::SeqCst), "a presence sender was closed");
    }
    assert!(!read.closed.load(Ordering::SeqCst));
    let room = state.rooms.get(&k.id).unwrap();
    assert_eq!(room.inbound_waits(), 0, "an honest frame was held back");
    drop(kept);
}

// ---------------------------------------------------------------------------
// A slow or flooded member is never turned into a missing one (flood review
// F1 to F3, r5 I1).
// ---------------------------------------------------------------------------

const FT_HELD: u8 = 0x19;
const MIB: usize = 1024 * 1024;

/// The shipped deployment: a 1 MiB queue setting, floored to two frames,
/// and 32 people a room. The room's burst is then one whole frame.
fn deployed() -> runa_server::config::Config {
    runa_server::config::Config { max_queued_bytes_per_conn: 2 * MIB, max_peers_per_room: 32, ..config() }
}

/// Everything one connection receives, with when, and how it ended.
#[derive(Default)]
struct Seen {
    frames: std::sync::Mutex<Vec<(std::time::Instant, u8, Vec<u8>)>>,
    closed: std::sync::Mutex<Option<(std::time::Instant, Option<u16>)>>,
}

impl Seen {
    fn first(&self, ft: u8) -> Option<std::time::Instant> {
        self.frames.lock().unwrap().iter().find(|f| f.1 == ft).map(|f| f.0)
    }
    fn all(&self, ft: u8) -> Vec<(std::time::Instant, Vec<u8>)> {
        self.frames.lock().unwrap().iter().filter(|f| f.1 == ft).map(|f| (f.0, f.2.clone())).collect()
    }
    fn close(&self) -> Option<(std::time::Instant, Option<u16>)> {
        *self.closed.lock().unwrap()
    }
}

fn watch(ws: Ws) -> (Sink, Arc<Seen>) {
    let (tx, mut rx) = ws.split();
    let seen = Arc::new(Seen::default());
    let out = seen.clone();
    tokio::spawn(async move {
        let code = loop {
            match rx.next().await {
                Some(Ok(Message::Binary(b))) => {
                    if b.len() >= 4 {
                        out.frames.lock().unwrap().push((std::time::Instant::now(), b[3], b.to_vec()));
                    }
                }
                Some(Ok(Message::Close(c))) => break c.map(|c| u16::from(c.code)),
                Some(Ok(_)) => {}
                Some(Err(_)) | None => break None,
            }
        };
        *out.closed.lock().unwrap() = Some((std::time::Instant::now(), code));
    });
    (tx, seen)
}

async fn until(what: &str, secs: u64, mut done: impl FnMut() -> bool) -> bool {
    let t0 = std::time::Instant::now();
    while !done() {
        if t0.elapsed() > Duration::from_secs(secs) {
            eprintln!("gave up waiting for {what} after {secs} s");
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    true
}

/// Flood review F1. Thirty-one connections of one member flood presence;
/// a 64 KiB frame from someone else, and the heartbeat PING behind it in the
/// same socket, used to wait for as long as the flood ran, so the page gave
/// the connection up and came back as a newcomer to every vote. The room now
/// serves waiting frames in turn, so the wait is about the frame's size
/// times the connections waiting, over the room's rate: two seconds here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_members_large_frame_and_its_ping_wait_their_turn_not_the_whole_flood() {
    let (server, _) = spawn(deployed()).await;
    let k = create_room(&server).await;
    let (v, _) = joined(&server, &k, &[1; 32], json!({ "acks": true, "heartbeat": true })).await;
    let (mut v_tx, v_seen) = watch(v);
    let mut ps = puppets(&server, &k, 31, Arc::new(AtomicUsize::new(0))).await;
    let room = k.room.clone();
    let floods = flood(&mut ps, move || sized(&room, FT_AWARENESS, 4 * KIB, 0x41), usize::MAX);
    tokio::time::sleep(Duration::from_secs(2)).await;

    let t = std::time::Instant::now();
    v_tx.send(sized(&k.room, FT_DOC_UPDATE, 64 * KIB, 0x56)).await.unwrap();
    v_tx.send(json_frame(&k.room, FT_PING, json!({}))).await.unwrap();
    until("V's ack and PONG", 12, || v_seen.first(FT_DOC_ACK).is_some() && v_seen.first(FT_PONG).is_some()).await;
    for h in floods {
        h.abort();
    }
    let acked = v_seen.first(FT_DOC_ACK).map(|at| at - t);
    let ponged = v_seen.first(FT_PONG).map(|at| at - t);
    eprintln!("64 KiB frame acked after {acked:?}, PING answered after {ponged:?}");
    assert!(acked.is_some_and(|d| d < Duration::from_secs(6)), "the frame waited for the flood: {acked:?}");
    assert!(ponged.is_some_and(|d| d < Duration::from_secs(6)), "the PING waited for the flood: {ponged:?}");
    assert!(v_seen.close().is_none(), "V was closed");
}

/// Flood review F1, the shares. Connections are weighted by the address
/// they come from, so thirty-one connections from one address get one
/// address's share between them, and a member on another address who keeps
/// sending gets the other half of the room, where one share in thirty-two
/// would have been about 32 KiB a second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thirty_one_connections_from_one_address_get_one_addresss_share() {
    let (server, _) = spawn(runa_server::config::Config { trusted_proxy: true, ..deployed() }).await;
    let k = create_room(&server).await;
    let (v, _) = join_on(connect_from(&server, &k.room, "198.51.100.2").await, &k, &[1; 32], json!({ "acks": true })).await;
    let (v_tx, v_seen) = watch(v);
    let mut ps = puppets_from(&server, &k, 31, Arc::new(AtomicUsize::new(0)), Some("198.51.100.1")).await;
    let room = k.room.clone();
    let floods = flood(&mut ps, move || sized(&room, FT_AWARENESS, 4 * KIB, 0x41), usize::MAX);
    tokio::time::sleep(Duration::from_secs(2)).await;

    // V sends 64 KiB edits as fast as its socket takes them, for six seconds.
    let t0 = std::time::Instant::now();
    let room = k.room.clone();
    let mine = tokio::spawn(async move {
        let mut v_tx = v_tx;
        loop {
            if v_tx.send(sized(&room, FT_DOC_UPDATE, 64 * KIB, 0x56)).await.is_err() {
                break;
            }
        }
    });
    tokio::time::sleep(Duration::from_secs(6)).await;
    let acked = v_seen.all(FT_DOC_ACK).len();
    mine.abort();
    for h in floods {
        h.abort();
    }
    let by_second = v_seen.all(FT_DOC_ACK).iter().fold([0; 7], |mut n, f| {
        n[(f.0 - t0).as_secs().min(6) as usize] += 1;
        n
    });
    eprintln!("V's 64 KiB edits stored in 6 s against 31 connections from another address: {acked}, by second {by_second:?}");
    // Its half would be 48, and one share in thirty-two is 3.
    assert!(acked >= 12, "V got {acked} edits of 64 KiB through in six seconds, under an eighth of the room");
    assert!(v_seen.close().is_none(), "V was closed");
}

/// Flood review 2, R1. Waiting frames with the same place in line used to go
/// by join order, so a member who joined after the flood's connections waited
/// for one frame from every one of them on every round: with 1 MiB flood
/// frames from 31 /64s, about 25 s to join and 30 s for each typed edit. Now
/// addresses take turns first, and a tie goes to whoever has just started
/// sending, then to the smaller frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_who_joins_mid_flood_does_not_wait_for_the_floods_round() {
    let (server, _) = spawn(runa_server::config::Config { trusted_proxy: true, ..deployed() }).await;
    let k = create_room(&server).await;
    let mut ps = Vec::new();
    for i in 0..31 {
        let address = format!("2001:db8:{}::1", i + 1);
        ps.extend(puppets_from(&server, &k, 1, Arc::new(AtomicUsize::new(0)), Some(&address)).await);
    }
    let room = k.room.clone();
    let floods = flood(&mut ps, move || sized(&room, FT_AWARENESS, MIB - 64, 0x41), usize::MAX);
    tokio::time::sleep(Duration::from_secs(3)).await;

    let t = std::time::Instant::now();
    let ws = connect_from(&server, &k.room, "198.51.100.7").await;
    let (v, _) = tokio::time::timeout(Duration::from_secs(9), join_on(ws, &k, &[1; 32], json!({ "acks": true })))
        .await
        .expect("V's join waited for the flood's round");
    let joined_in = t.elapsed();
    let (mut v_tx, v_seen) = watch(v);
    let mut waits = Vec::new();
    for i in 0..3 {
        let t = std::time::Instant::now();
        v_tx.send(sized(&k.room, FT_DOC_UPDATE, 300, 0x56)).await.unwrap();
        until("V's ack", 12, || v_seen.all(FT_DOC_ACK).len() > i).await;
        waits.push(t.elapsed());
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    for h in floods {
        h.abort();
    }
    eprintln!("V joined in {joined_in:?}; its edits waited {waits:?}");
    assert!(joined_in < Duration::from_secs(3), "V's join waited {joined_in:?}");
    for w in &waits {
        assert!(*w < Duration::from_secs(3), "an edit waited {w:?}");
    }
}

/// second audit, MF-1, end to end. Small presence frames from thirty-one
/// addresses held a 256 KiB edit for over two minutes, past the point where
/// the member's page gives the connection up and comes back as a newcomer to
/// every vote. A removal could then pass without that member. The edit now
/// waits its turn, and is told so meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paste_gets_through_a_flood_of_small_frames_from_many_addresses() {
    let (server, _) = spawn(runa_server::config::Config { trusted_proxy: true, ..deployed() }).await;
    let k = create_room(&server).await;
    let ws = connect_from(&server, &k.room, "198.51.100.7").await;
    let (v, _) = join_on(ws, &k, &[1; 32], json!({ "acks": true })).await;
    let (mut v_tx, v_seen) = watch(v);
    let mut ps = Vec::new();
    for i in 0..31 {
        let address = format!("2001:db8:{}::1", i + 1);
        ps.extend(puppets_from(&server, &k, 1, Arc::new(AtomicUsize::new(0)), Some(&address)).await);
    }
    let room = k.room.clone();
    let floods = flood(&mut ps, move || sized(&room, FT_AWARENESS, 4 * KIB, 0x41), usize::MAX);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let t = std::time::Instant::now();
    v_tx.send(sized(&k.room, FT_DOC_UPDATE, 256 * KIB, 0x56)).await.unwrap();
    until("V's ack", 60, || v_seen.first(FT_DOC_ACK).is_some()).await;
    for h in floods {
        h.abort();
    }
    let acked = v_seen.first(FT_DOC_ACK).map(|at| at - t);
    eprintln!("256 KiB against 31 addresses of small frames: acked after {acked:?}");
    assert!(acked.is_some_and(|d| d < Duration::from_secs(30)), "the edit waited {acked:?}");
}

/// Flood review F1, the page's side. While the room's budget holds a
/// connection's frame for more than a second, the server tells it so with a
/// HELD frame, and again every few seconds, so the page does not give up a
/// connection that is only waiting its turn. A connection that did not ask
/// for heartbeats (an older page) is never sent one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_whose_frame_is_held_is_told_so() {
    let (server, _) = spawn(deployed()).await;
    let k = create_room(&server).await;
    let (v, _) = joined(&server, &k, &[1; 32], json!({ "acks": true, "heartbeat": true })).await;
    let (mut v_tx, v_seen) = watch(v);
    let (w, _) = joined(&server, &k, &[2; 32], json!({ "acks": true })).await;
    let (mut w_tx, w_seen) = watch(w);
    let mut ps = puppets(&server, &k, 30, Arc::new(AtomicUsize::new(0))).await;
    let room = k.room.clone();
    let floods = flood(&mut ps, move || sized(&room, FT_AWARENESS, 4 * KIB, 0x41), usize::MAX);
    tokio::time::sleep(Duration::from_secs(2)).await;

    // A first half megabyte goes in the next turn; the second waits for its
    // sender's share, one part in thirty-two, for well over the seven seconds
    // watched.
    let t = std::time::Instant::now();
    for _ in 0..2 {
        v_tx.send(sized(&k.room, FT_DOC_UPDATE, 512 * KIB, 0x56)).await.unwrap();
        w_tx.send(sized(&k.room, FT_DOC_UPDATE, 512 * KIB, 0x57)).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(7)).await;
    let held = v_seen.all(FT_HELD);
    let w_held = w_seen.all(FT_HELD).len();
    let acks = v_seen.all(FT_DOC_ACK);
    for h in floods {
        h.abort();
    }
    eprintln!(
        "HELD frames in 7 s: {}, first after {:?}; acks after {:?}",
        held.len(),
        held.first().map(|h| h.0 - t),
        acks.iter().map(|a| a.0 - t).collect::<Vec<_>>()
    );
    assert!(held.len() >= 2, "V was told {} time(s) that its frame was held", held.len());
    let ms = body_json(&held[0].1)["held_ms"].as_u64().unwrap();
    assert!(ms >= 1000, "held_ms {ms}");
    assert!(acks.len() < 2 || acks[1].0 > held[1].0, "a notice came after the frame was taken");
    assert_eq!(w_held, 0, "a page that did not ask for heartbeats was sent HELD");
}

/// second audit, MF-3. A connection that did not ask for heartbeats is never
/// told its frame is held, and the time to tell it came and never moved on.
/// One second into a hold its task spun, 12 s of CPU in 6 s for sixteen of
/// them, and wrote nothing of what the others sent it until the hold ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_connection_that_did_not_ask_for_heartbeats_is_still_sent_the_others_edits() {
    let (server, _) = spawn(deployed()).await;
    let k = create_room(&server).await;
    let (w, _) = joined(&server, &k, &[2; 32], json!({ "acks": true })).await;
    let (mut w_tx, w_seen) = watch(w);
    let (e, _) = joined(&server, &k, &[3; 32], json!({ "acks": true })).await;
    let (mut e_tx, _e_seen) = watch(e);
    let mut ps = puppets(&server, &k, 30, Arc::new(AtomicUsize::new(0))).await;
    let room = k.room.clone();
    let floods = flood(&mut ps, move || sized(&room, FT_AWARENESS, 4 * KIB, 0x41), usize::MAX);
    tokio::time::sleep(Duration::from_secs(2)).await;

    // W's whole frame waits its share, one part in thirty-two, for far longer
    // than the six seconds watched.
    let t0 = std::time::Instant::now();
    w_tx.send(sized(&k.room, FT_DOC_UPDATE, MIB - 64, 0x57)).await.unwrap();
    let mut marks = vec![t0];
    while t0.elapsed() < Duration::from_secs(6) {
        e_tx.send(sized(&k.room, FT_DOC_UPDATE, 200, 0x45)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let end = std::time::Instant::now();
    for h in floods {
        h.abort();
    }
    assert!(w_seen.first(FT_DOC_ACK).is_none(), "W's frame was not held, so the test proves nothing");
    marks.extend(w_seen.all(FT_DOC_UPDATE).iter().map(|f| f.0).filter(|at| *at > t0 && *at < end));
    marks.push(end);
    let gap = marks.windows(2).map(|w| w[1] - w[0]).max().unwrap();
    eprintln!("W was sent {} edits in 6 s with its own frame held; longest gap {gap:?}", marks.len() - 2);
    assert!(gap < Duration::from_secs(4), "nothing was written to W for {gap:?} of its hold");
}

/// Flood review F2. Joins used to reach every member outside the room's
/// budget: each join and leave puts a PEER_JOIN and a PEER_LEAVE in every
/// queue, and successful joins were not limited at all, so one address
/// churning connections on top of edits at the room's budget dropped a
/// member who reads faster than that budget. A join now pays for both events
/// out of the room's budget before it is let in, waiting its turn like a
/// frame. The churn's sockets close with a reset so they leave nothing in
/// TIME_WAIT: the test must not use up the machine's loopback ports. The reader paces itself by the bytes it has read (see
/// `read_half_at`), so it keeps up with the room under CPU load too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_churn_cannot_push_out_a_member_who_keeps_up_with_the_room() {
    let (server, _) = spawn(runa_server::config::Config { max_conns_per_ip: 256, ..deployed() }).await;
    let k = create_room(&server).await;
    let (m, _) = joined(&server, &k, &[1; 32], json!({ "heartbeat": true })).await;
    let (mut m_tx, mut m_seen) = tap(m);
    let (v, v_ack) = join_on(connect_narrow(&server, &k.room).await, &k, &[2; 32], json!({})).await;
    let v_id = v_ack["peer_id"].as_str().unwrap().to_string();
    // A little faster than the room may send.
    let v_seen = read_at(v, 51 * MIB / 50);

    let mut ps = puppets(&server, &k, 4, Arc::new(AtomicUsize::new(0))).await;
    let room = k.room.clone();
    let floods = flood(&mut ps, move || sized(&room, FT_DOC_UPDATE, 64 * KIB, 0x41), usize::MAX);
    let churned = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut loops = Vec::new();
    for i in 0..8u8 {
        let (server, k, churned, stop) = (server.clone(), k.clone(), churned.clone(), stop.clone());
        loops.push(tokio::spawn(async move {
            let addr: SocketAddr = server.trim_start_matches("http://").parse().unwrap();
            let url = format!("ws://{addr}/socket/{}", k.room);
            let body = json!({ "auth_key": B64.encode(k.auth), "pubkey": B64.encode([100 + i; 32]) });
            while !stop.load(Ordering::SeqCst) {
                let Ok(stream) = TcpSocket::new_v4().unwrap().connect(addr).await else { continue };
                send_small(&stream);
                stream.set_zero_linger().unwrap();
                let Ok((mut ws, _)) = tokio_tungstenite::client_async(url.as_str(), tokio_tungstenite::MaybeTlsStream::Plain(stream)).await else {
                    continue;
                };
                if ws.send(json_frame(&k.room, FT_JOIN, body.clone())).await.is_err() {
                    continue;
                }
                while let Ok(Some(Ok(m))) = tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
                    if matches!(&m, Message::Binary(b) if b[3] == FT_JOIN_ACK) {
                        churned.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                    if !matches!(m, Message::Binary(_)) {
                        break;
                    }
                }
                drop(ws);
            }
        }));
    }
    tokio::time::sleep(Duration::from_secs(10)).await;
    stop.store(true, Ordering::SeqCst);
    for l in loops {
        let _ = l.await;
    }
    for h in floods {
        h.abort();
    }
    let in_room = roster(&mut m_tx, &mut m_seen, &k.room).await.contains(&v_id);
    eprintln!(
        "{} joins in 10 s; V in the room: {in_room}; V read {:.2} MiB/s",
        churned.load(Ordering::SeqCst),
        v_seen.bytes.load(Ordering::SeqCst) as f64 / 10.0 / MIB as f64
    );
    assert!(in_room, "the churn pushed V out of the room");
    assert!(!v_seen.closed.load(Ordering::SeqCst), "V was closed");
}

/// Flood review F3. While a frame is held, nothing behind it in the socket
/// is read; a page that kept typing at an ordinary pace then arrived as one
/// burst once the hold ended, and the per-connection frame limit closed it
/// with 4002. The limit is now credited with the time the reader was held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_queued_behind_a_hold_do_not_trip_the_frame_limit() {
    let cfg = runa_server::config::Config {
        max_frame_bytes: 512 * KIB,
        bytes_per_conn_per_sec: 512 * KIB as u64,
        room_bytes_per_sec: 512 * KIB as u64,
        ..config()
    };
    let (server, _) = spawn(cfg).await;
    let k = create_room(&server).await;
    let (v, _) = joined(&server, &k, &[1; 32], json!({ "acks": true })).await;
    let (mut v_tx, v_seen) = watch(v);
    let mut floods = Vec::new();
    for i in 0..7 {
        let room = k.room.clone();
        floods.push(abortive_flooder(&server, &k, 10 + i, move || sized(&room, FT_AWARENESS, 4 * KIB, 0x41)).await);
    }
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Two large frames: the second waits several seconds for V's share.
    // Behind them, 320 presence frames at 40 a second, under half the
    // connection's limit.
    v_tx.send(sized(&k.room, FT_DOC_UPDATE, 500 * KIB, 0x55)).await.unwrap();
    v_tx.send(sized(&k.room, FT_DOC_UPDATE, 500 * KIB, 0x56)).await.unwrap();
    for _ in 0..320 {
        v_tx.send(sized(&k.room, FT_AWARENESS, 100, 0x57)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // The flood stops at once: the second frame passes as soon as the budget
    // has refilled for it, and everything V sent behind it arrives together.
    for h in floods {
        h.abort();
    }
    until("V's acks", 30, || v_seen.all(FT_DOC_ACK).len() == 2 || v_seen.close().is_some()).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let acks = v_seen.all(FT_DOC_ACK);
    eprintln!("V's acks after {:?}; V closed: {:?}", acks.iter().map(|a| a.0 - acks[0].0).collect::<Vec<_>>(), v_seen.close().map(|c| c.1));
    assert!(v_seen.close().is_none(), "V was closed: {:?}", v_seen.close().map(|c| c.1));
    assert_eq!(acks.len(), 2, "V's frames were never taken");
}

/// Second review round 2, N3. While a member's downlink stalls (a tunnel, a
/// cell handover) the server's writer waits on it and reads nothing from that
/// member, while its page keeps sending at an ordinary pace. When the link
/// came back, everything it sent arrived at once and the frame limit closed
/// it with 4002. The limits are now credited for time spent stuck writing,
/// as they are for time spent waiting on the room's budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_whose_link_stalls_is_not_closed_for_what_it_sent_meanwhile() {
    let (server, _) = spawn(config()).await;
    let k = create_room(&server).await;
    let (v, _) = join_on(connect_narrow(&server, &k.room).await, &k, &[1; 32], json!({})).await;
    let (mut v_tx, v_rx) = v.split();
    // Another member's presence, 1 MiB at a time: lossy, but it keeps V's
    // writer busy once V stops reading.
    let mut ps = puppets(&server, &k, 1, Arc::new(AtomicUsize::new(0))).await;
    let room = k.room.clone();
    let floods = flood(&mut ps, move || sized(&room, FT_AWARENESS, MIB - 64, 0x41), usize::MAX);

    // V's page sends 24 small frames a second for 20 s and reads nothing.
    for _ in 0..480 {
        v_tx.send(sized(&k.room, FT_AWARENESS, 100, 0x56)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1000 / 24)).await;
    }
    // The link comes back.
    let ws = v_tx.reunite(v_rx).unwrap();
    let (_v_tx, v_seen) = watch(ws);
    tokio::time::sleep(Duration::from_secs(3)).await;
    for h in floods {
        h.abort();
    }
    eprintln!("V closed: {:?}", v_seen.close().map(|c| c.1));
    assert!(v_seen.close().is_none(), "V was closed once its link came back: {:?}", v_seen.close().map(|c| c.1));
}

/// Review r5 I1. A member the room drops for a full queue used to keep its
/// socket while everything queued for it drained, and on a slow link that
/// took longer than the 30 seconds a departure is waited for. Its socket is
/// now closed at once: what was queued is dropped, and the member resyncs
/// when it rejoins anyway.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_dropped_for_a_full_queue_is_closed_at_once() {
    let (server, _) = spawn(runa_server::config::Config { max_log_bytes: 256 * MIB as u64, ..config() }).await;
    let k = create_room(&server).await;
    let (m, _) = joined(&server, &k, &[1; 32], json!({ "heartbeat": true })).await;
    let (mut m_tx, mut m_seen) = tap(m);
    let (a, a_ack) = join_on(connect_narrow(&server, &k.room).await, &k, &[2; 32], json!({})).await;
    let a_id = a_ack["peer_id"].as_str().unwrap().to_string();
    // A reads 200 KB a second; the room sends edits at its budget, 1 MiB a
    // second, so A's 4 MiB queue fills in about five seconds.
    let a_seen = read_at(a, 200 * 1000);
    let mut ps = puppets(&server, &k, 4, Arc::new(AtomicUsize::new(0))).await;
    let room = k.room.clone();
    let floods = flood(&mut ps, move || sized(&room, FT_DOC_UPDATE, 64 * KIB, 0x42), usize::MAX);
    let t0 = std::time::Instant::now();
    let dropped_at = loop {
        assert!(t0.elapsed() < Duration::from_secs(30), "A was never dropped");
        if !roster(&mut m_tx, &mut m_seen, &k.room).await.contains(&a_id) {
            break std::time::Instant::now();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    for h in floods {
        h.abort();
    }
    until("A's socket to end", 40, || a_seen.closed.load(Ordering::SeqCst)).await;
    let took = dropped_at.elapsed();
    eprintln!("A dropped {:.1} s in; its socket ended {took:?} after", (dropped_at - t0).as_secs_f64());
    assert!(took < Duration::from_secs(6), "A's socket stayed open {took:?} after the room dropped it");
}

/// With small frames and a big room, a roster is larger than any frame, and a
/// cap on unsent output taken from the frame size alone dropped the 113th
/// person to join.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_room_with_small_frames_still_takes_everyone_in() {
    let cfg = runa_server::config::Config {
        max_frame_bytes: 16 * KIB,
        max_peers_per_room: 150,
        max_conns_per_ip: 200,
        ..config()
    };
    let (server, _) = spawn(cfg).await;
    let k = create_room(&server).await;
    let mut held = Vec::new();
    for i in 0..150 {
        let (ws, ack) = join_on(connect(&server, &k.room).await, &k, &random::<32>(), kx_caps(json!({ "heartbeat": true }))).await;
        assert_eq!(ack["roster"].as_array().unwrap().len(), i + 1);
        held.push(watch(ws));
    }
}
