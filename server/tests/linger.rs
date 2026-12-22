//! What happens to a connection's socket when the connection ends before its
//! client has taken everything (`bifrost::linger`): one that takes nothing is
//! reset and stops costing the kernel memory, one that is slow gets it all,
//! and their number is bounded without the flood deciding who pays.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use runa_server::bifrost::linger::{self, Lingering};
use runa_server::bifrost::serve::{self, HttpLimits};
use runa_server::sha2::{Digest, Sha256};
use runa_server::{build_router, AppState};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

/// Small enough that the server hands all of it to the kernel whatever the
/// client does, and more than the client's kernel takes before it reads. On
/// macOS that is about 320 KB, whatever receive buffer it asks for.
const ANSWER: usize = if cfg!(target_os = "macos") { 360_000 } else { 30_000 };
const STALL: Duration = Duration::from_millis(600);
const LONG: Duration = Duration::from_secs(60);
/// How long anything here may take on a machine busy with other tests.
const PATIENCE: Duration = Duration::from_secs(20);

fn dist() -> String {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("linger-dist");
    std::fs::create_dir_all(&dir).unwrap();
    // Tests run at once: each writes its own copy and renames it in.
    let tmp = dir.join(format!("{}.tmp", hex::encode(random::<8>())));
    std::fs::write(&tmp, vec![b'x'; ANSWER]).unwrap();
    std::fs::rename(&tmp, dir.join("answer.bin")).unwrap();
    dir.to_string_lossy().into_owned()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

fn cfg() -> runa_server::config::Config {
    runa_server::config::Config { auth_floor: Duration::from_millis(10), dist_dir: dist(), ..Default::default() }
}

/// The clearnet listener as `main` binds it, with `lingering` for its ended
/// connections.
async fn spawn(cfg: runa_server::config::Config, lingering: Arc<Lingering>) -> (SocketAddr, AppState) {
    let state = AppState::new(cfg.clone());
    let listener =
        serve::bind_listener("127.0.0.1:0".parse().unwrap(), cfg.socket_recv_buffer, cfg.socket_send_buffer).unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = HttpLimits { lingering, ..HttpLimits::from_config(&cfg) };
    tokio::spawn(serve::serve(listener, build_router(state.clone()), limits, std::future::pending()));
    (addr, state)
}

/// A connection with a receive buffer as small as an attacker would pick, or
/// a slow link amounts to.
async fn narrow(addr: SocketAddr) -> TcpStream {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    sock.connect(addr).await.unwrap()
}

/// Asks for the answer as `client` (behind a proxy) and reads none of it. The
/// server is done with the connection as soon as it has written it.
async fn unread_answer(addr: SocketAddr, client: &str) -> TcpStream {
    let mut s = narrow(addr).await;
    let ask = format!("GET /answer.bin HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: {client}\r\nConnection: close\r\n\r\n");
    s.write_all(ask.as_bytes()).await.unwrap();
    s
}

/// Reads `s` to its end, `chunk` bytes at a time with `pause` between, and
/// returns how much came and whether it ended as a close and not a reset.
async fn read_all(s: &mut TcpStream, chunk: usize, pause: Duration) -> (usize, bool) {
    let mut buf = vec![0u8; chunk];
    let mut got = 0;
    loop {
        match tokio::time::timeout(PATIENCE, s.read(&mut buf)).await.expect("the connection never ended") {
            Ok(0) => return (got, true),
            Ok(n) => got += n,
            Err(_) => return (got, false),
        }
        tokio::time::sleep(pause).await;
    }
}

async fn until(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < limit, "never happened: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The kernel used to keep such a socket for minutes with everything unsent,
/// and a client could leave as many behind as it liked.
#[tokio::test]
async fn a_client_that_takes_nothing_after_its_connection_ended_is_reset() {
    let lingering = Lingering::new(8, STALL, LONG);
    let (addr, _) = spawn(cfg(), lingering.clone()).await;
    let mut s = unread_answer(addr, "").await;
    until("the ended connection's socket is waiting", PATIENCE, || lingering.count() == 1).await;
    let waiting = Instant::now();
    until("it is given up", PATIENCE, || lingering.count() == 0).await;
    assert!(waiting.elapsed() > STALL / 2, "it had {:?} to take the rest", waiting.elapsed());
    let (got, clean) = read_all(&mut s, 64 * 1024, Duration::ZERO).await;
    assert!(got < ANSWER && !clean, "{got} bytes were still being held for it");
}

#[tokio::test]
async fn a_slow_client_still_gets_everything_after_its_connection_ended() {
    let lingering = Lingering::new(8, PATIENCE, LONG);
    let (addr, _) = spawn(cfg(), lingering.clone()).await;
    let mut s = unread_answer(addr, "").await;
    until("the ended connection's socket is waiting", PATIENCE, || lingering.count() == 1).await;
    let (got, clean) = read_all(&mut s, ANSWER / 24, Duration::from_millis(60)).await;
    assert!(got > ANSWER && clean, "cut off after {got} bytes");
    until("its socket is let go", PATIENCE, || lingering.count() == 0).await;
}

/// Taking a byte now and then does not hold a place for good.
#[tokio::test]
async fn a_client_that_dribbles_is_reset_in_the_end() {
    let lingering = Lingering::new(8, STALL, STALL * 2);
    let (addr, _) = spawn(cfg(), lingering.clone()).await;
    let mut s = unread_answer(addr, "").await;
    until("the ended connection's socket is waiting", PATIENCE, || lingering.count() == 1).await;
    let started = Instant::now();
    let mut got = 0;
    while started.elapsed() < STALL * 3 {
        got += s.read(&mut [0u8; 1024]).await.unwrap_or(0);
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    // The reset may have come in the loop above, and Linux reports it once.
    let (rest, _) = read_all(&mut s, 64 * 1024, Duration::ZERO).await;
    assert!(got + rest < ANSWER, "{} bytes were still being held for it", got + rest);
}

/// A client that floods the places loses its own: not those of someone who
/// has one, even one who is not reading at that moment.
#[tokio::test]
async fn a_flood_of_ended_connections_stays_in_bounds_and_costs_only_itself() {
    let lingering = Lingering::new(4, LONG, LONG);
    let (addr, _) = spawn(runa_server::config::Config { trusted_proxy: true, ..cfg() }, lingering.clone()).await;
    let mut honest = unread_answer(addr, "198.51.100.7").await;
    until("the honest client's socket is waiting", PATIENCE, || lingering.count() == 1).await;
    let mut flood = Vec::new();
    for _ in 0..16 {
        flood.push(unread_answer(addr, "203.0.113.50").await);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(lingering.count() <= 4, "{} sockets are held", lingering.count());
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(lingering.count(), 4);
    let (got, clean) = read_all(&mut honest, ANSWER / 24, Duration::from_millis(5)).await;
    assert!(got > ANSWER && clean, "the honest client was cut off after {got} bytes");
    let mut whole = 0;
    for mut s in flood {
        whole += usize::from(read_all(&mut s, 64 * 1024, Duration::ZERO).await.1);
    }
    assert_eq!(whole, 3, "the flood keeps the places nobody else holds");
}

/// A process that has gone resets a client that sends anything, so a stop
/// gives these sockets a moment, and no more than that.
#[tokio::test]
async fn a_stop_waits_for_a_slow_client_but_not_for_one_that_takes_nothing() {
    for reads in [true, false] {
        let c = cfg();
        let lingering = Lingering::new(8, LONG, LONG);
        let listener = serve::bind_listener("127.0.0.1:0".parse().unwrap(), c.socket_recv_buffer, c.socket_send_buffer).unwrap();
        let addr = listener.local_addr().unwrap();
        let limits = HttpLimits { lingering: lingering.clone(), ..HttpLimits::from_config(&c) };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let served = tokio::spawn(serve::serve(listener, build_router(AppState::new(c)), limits, async move {
            let _ = stopped.await;
        }));
        let mut s = unread_answer(addr, "").await;
        until("the ended connection's socket is waiting", PATIENCE, || lingering.count() == 1).await;
        stop.send(()).unwrap();
        let started = Instant::now();
        if reads {
            let (got, clean) = read_all(&mut s, ANSWER / 24, Duration::from_millis(60)).await;
            assert!(got > ANSWER && clean, "cut off after {got} bytes");
        }
        served.await.unwrap();
        let took = started.elapsed();
        if reads {
            assert!(took < linger::AT_STOP, "it went on waiting for {took:?}");
        } else {
            assert!(took >= linger::AT_STOP && took < linger::AT_STOP + Duration::from_secs(3), "the stop took {took:?}");
            assert_eq!(lingering.count(), 1);
        }
    }
}

/// The times are longer than anything a stopping process still does, so no
/// restart ticket is cut off by them, and there is a place for every
/// websocket there can be.
#[test]
fn a_restart_can_end_every_websocket_at_once() {
    let c = runa_server::config::Config::default();
    let after_the_countdown = runa_server::TICKET_SEND_WAIT + Duration::from_secs(3) + serve::DRAIN_LIMIT + linger::AT_STOP;
    assert!(linger::STALL > after_the_countdown);
    // The longest a stop takes has to fit the unit's own limit, or systemd
    // kills the process in the middle of it.
    let unit = include_str!("../../deploy/runa.service");
    let limit: u64 = unit.lines().find_map(|l| l.strip_prefix("TimeoutStopSec=")).unwrap().parse().unwrap();
    assert!(c.shutdown_grace + after_the_countdown < Duration::from_secs(limit));
    assert!(c.max_lingering_sockets() >= c.max_connections);
}

// ---- websockets ---------------------------------------------------------

type Ws = tokio_tungstenite::WebSocketStream<TcpStream>;

const FT_DOC_UPDATE: u8 = 0x03;

async fn create(addr: SocketAddr) -> (String, [u8; 32]) {
    let auth: [u8; 32] = random();
    let verifier: [u8; 32] = Sha256::digest(auth).into();
    let made: Value = reqwest::Client::new()
        .post(format!("http://{addr}/api/rooms/unlisted"))
        .json(&json!({
            "verifier": B64.encode(verifier),
            "kdf": { "m_kib": 65536, "t": 3, "p": 1, "salt": B64.encode(random::<16>()) },
            "ttl": { "kind": "idle-peers", "secs": 3600 },
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    (made["room_id"].as_str().unwrap().to_string(), auth)
}

fn frame(room: &str, ft: u8, body: &[u8]) -> Message {
    let mut f = vec![0x52, 0x55, 0x01, ft];
    f.extend_from_slice(&hex::decode(room).unwrap());
    f.extend_from_slice(&[0; 4]);
    f.extend_from_slice(&random::<4>());
    f.extend_from_slice(&[0; 4]);
    f.extend_from_slice(body);
    Message::Binary(f.into())
}

async fn join(stream: TcpStream, addr: SocketAddr, room: &str, auth: &[u8; 32]) -> Ws {
    let url = format!("ws://{addr}/socket/{room}");
    let (mut ws, _) = tokio_tungstenite::client_async(url.into_client_request().unwrap(), stream).await.unwrap();
    let body = json!({ "auth_key": B64.encode(auth), "pubkey": B64.encode(random::<32>()) });
    ws.send(frame(room, 0x01, body.to_string().as_bytes())).await.unwrap();
    // JOIN_ACK, then its own PEER_JOIN.
    for ft in [0x02, 0x07] {
        let Some(Ok(Message::Binary(f))) = ws.next().await else { panic!("not joined") };
        assert_eq!(f[3], ft);
    }
    ws
}

/// The way it was found: a member stops reading, the others fill its queue,
/// and the room drops it. Its place comes back at once, and its socket used
/// to stay in the kernel, so the same client could do it again and again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_dropped_for_not_reading_leaves_no_socket_behind() {
    let lingering = Lingering::new(8, STALL, LONG);
    let small = runa_server::config::Config { max_frame_bytes: 64 * 1024, max_queued_bytes_per_conn: 128 * 1024, ..cfg() };
    let (addr, state) = spawn(small, lingering.clone()).await;
    let (room, auth) = create(addr).await;
    let mut stalled = join(narrow(addr).await, addr, &room, &auth).await;
    let writer = join(TcpStream::connect(addr).await.unwrap(), addr, &room, &auth).await;
    let (mut tx, mut rx) = writer.split();
    tokio::spawn(async move { while let Some(Ok(_)) = rx.next().await {} });
    while state.live_connections() == 2 {
        tx.send(frame(&room, FT_DOC_UPDATE, &[7; 16 * 1024])).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    until("the dropped member's socket is waiting", PATIENCE, || lingering.count() == 1).await;
    until("it is given up", PATIENCE, || lingering.count() == 0).await;
    let end = loop {
        match tokio::time::timeout(PATIENCE, stalled.get_mut().read(&mut [0u8; 4096])).await.unwrap() {
            Ok(0) => break "a close",
            Ok(_) => {}
            Err(_) => break "a reset",
        }
    };
    assert_eq!(end, "a reset", "the kernel went on holding what it had not taken");
}

/// What a removed member, or one whose room changed its link, is owed: every
/// frame before its close, and the close itself, however slow its link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_on_a_slow_link_still_gets_its_last_frames_and_its_close() {
    let lingering = Lingering::new(8, PATIENCE, LONG);
    let (addr, _) = spawn(cfg(), lingering.clone()).await;
    let (room, auth) = create(addr).await;
    let mut slow = join(narrow(addr).await, addr, &room, &auth).await;
    let writer = join(TcpStream::connect(addr).await.unwrap(), addr, &room, &auth).await;
    let (mut tx, mut rx) = writer.split();
    tokio::spawn(async move { while let Some(Ok(_)) = rx.next().await {} });
    const EDIT: usize = 6 * 1024;
    const EDITS: usize = ANSWER / EDIT;
    for _ in 0..EDITS {
        tx.send(frame(&room, FT_DOC_UPDATE, &[7; EDIT])).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    // A text message ends the connection with 4005; what it goes on sending
    // meanwhile must not cost it that.
    slow.send(Message::Text("no".into())).await.unwrap();
    until("its socket is waiting", PATIENCE, || lingering.count() == 1).await;
    for _ in 0..4 {
        slow.send(frame(&room, FT_DOC_UPDATE, &[1; 1024])).await.unwrap();
    }
    let raw = slow.get_mut();
    let mut seen = Vec::new();
    let mut buf = [0u8; ANSWER / 24];
    loop {
        match tokio::time::timeout(PATIENCE, raw.read(&mut buf)).await.unwrap() {
            Ok(0) => break,
            Ok(n) => seen.extend_from_slice(&buf[..n]),
            Err(e) => panic!("cut off after {} bytes: {e}", seen.len()),
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert!(seen.len() > EDITS * EDIT, "every edit arrived ({} bytes)", seen.len());
    // A close frame, its length and the code.
    let close = [0x88, 2, (4005u16 >> 8) as u8, 4005u16 as u8];
    assert_eq!(seen[seen.len() - 4..], close, "the close came last");
}
