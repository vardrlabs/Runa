//! The server's own accept loop (`bifrost::serve`), driven the way `main`
//! drives it: request heads that never finish, heads that are too large,
//! idle kept-alive connections, websockets on both listeners, and a restart.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use runa_server::bifrost::onion;
use runa_server::bifrost::serve::{self, HttpLimits};
use runa_server::runar::ticket::RestartKey;
use runa_server::sha2::{Digest, Sha256};
use runa_server::{build_router, AppState};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

const HEADER_TIMEOUT: Duration = Duration::from_millis(400);

fn cfg() -> runa_server::config::Config {
    runa_server::config::Config {
        auth_floor: Duration::from_millis(10),
        dist_dir: "/nonexistent".into(),
        http_header_timeout: HEADER_TIMEOUT,
        ..Default::default()
    }
}

/// The clearnet listener as `main` runs it, stopping when `stop` resolves.
async fn spawn_with<F>(state: AppState, stop: F) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = HttpLimits::from_config(&state.cfg);
    let app = build_router(state);
    let task = tokio::spawn(serve::serve(listener, app, limits, stop));
    (addr, task)
}

async fn spawn(state: AppState) -> SocketAddr {
    spawn_with(state, std::future::pending()).await.0
}

/// The onion listener as `main` runs it.
async fn spawn_onion(state: AppState) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = HttpLimits::from_config(&state.cfg);
    let app = onion::router(build_router(state));
    tokio::spawn(serve::serve(onion::TorListener::new(listener), app, limits, std::future::pending()));
    addr
}

/// Reads until the server closes the connection or `limit` runs out.
/// Returns what arrived and whether the connection was closed.
async fn read_until_closed(s: &mut TcpStream, limit: Duration) -> (Vec<u8>, bool) {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        match tokio::time::timeout_at(deadline, s.read(&mut buf)).await {
            Err(_) => return (got, false),
            Ok(Ok(0)) | Ok(Err(_)) => return (got, true),
            Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
        }
    }
}

#[tokio::test]
async fn an_unfinished_request_head_is_closed_at_the_header_timeout() {
    let addr = spawn(AppState::new(cfg())).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let started = Instant::now();
    s.write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\nX-Slow: ").await.unwrap();
    let (got, closed) = read_until_closed(&mut s, Duration::from_secs(5)).await;
    assert!(closed, "a request head that never ends must not hold the connection");
    assert!(got.is_empty(), "nothing is answered to a head that never ended: {:?}", String::from_utf8_lossy(&got));
    let took = started.elapsed();
    assert!(took >= HEADER_TIMEOUT - Duration::from_millis(50), "closed too early, after {took:?}");
    assert!(took < HEADER_TIMEOUT + Duration::from_secs(2), "closed late, after {took:?}");
}

#[tokio::test]
async fn a_request_head_larger_than_the_buffer_is_refused() {
    let addr = spawn(AppState::new(cfg())).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    // Never finished: the server must refuse it once the buffer is full,
    // not keep reading toward hyper's default of about 400 KB.
    let pad = "a".repeat(serve::MAX_HEAD_BYTES + 4096);
    let head = format!("GET /version HTTP/1.1\r\nHost: localhost\r\nX-Pad: {pad}");
    let _ = s.write_all(head.as_bytes()).await;
    let (got, closed) = read_until_closed(&mut s, Duration::from_secs(5)).await;
    let text = String::from_utf8_lossy(&got);
    assert!(text.starts_with("HTTP/1.1 431"), "got {text:?}");
    assert!(closed);
}

#[tokio::test]
async fn an_ordinary_request_head_is_still_served() {
    let addr = spawn(AppState::new(cfg())).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    // A head of about 8 KiB, more than a browser sends here.
    let pad = "a".repeat(8 * 1024);
    let head = format!("GET /version HTTP/1.1\r\nHost: localhost\r\nX-Pad: {pad}\r\nConnection: close\r\n\r\n");
    s.write_all(head.as_bytes()).await.unwrap();
    let (got, _) = read_until_closed(&mut s, Duration::from_secs(5)).await;
    let text = String::from_utf8_lossy(&got);
    assert!(text.starts_with("HTTP/1.1 200"), "got {text:?}");
}

#[tokio::test]
async fn an_idle_kept_alive_connection_is_closed() {
    let addr = spawn(AppState::new(cfg())).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    for _ in 0..2 {
        s.write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.unwrap().unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"), "{:?}", String::from_utf8_lossy(&buf[..n]));
        // Less than the timeout apart: kept alive between requests.
        tokio::time::sleep(HEADER_TIMEOUT / 4).await;
    }
    let idle_from = Instant::now();
    let (_, closed) = read_until_closed(&mut s, Duration::from_secs(5)).await;
    assert!(closed, "an idle kept-alive connection must not stay open");
    assert!(idle_from.elapsed() < HEADER_TIMEOUT + Duration::from_secs(2));
}

// ---- websockets -------------------------------------------------------

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

struct Keys {
    hex: String,
    auth: [u8; 32],
}

fn create_body() -> (String, [u8; 32]) {
    let auth: [u8; 32] = random();
    let h: [u8; 32] = Sha256::digest(auth).into();
    let body = json!({
        "verifier": B64.encode(h),
        "kdf": {"m_kib": 65536, "t": 3, "p": 1, "salt": B64.encode(random::<16>())},
        "ttl": {"kind": "idle-peers", "secs": 3600},
    });
    (body.to_string(), auth)
}

async fn create(addr: SocketAddr) -> Keys {
    let (body, auth) = create_body();
    let r = reqwest::Client::new()
        .post(format!("http://{addr}/api/rooms/unlisted"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let v: Value = r.json().await.unwrap();
    Keys { hex: v["room_id"].as_str().unwrap().to_string(), auth }
}

fn join_frame(k: &Keys) -> Message {
    let mut f: Vec<u8> = vec![0x52, 0x55, 0x01, 0x01];
    f.extend_from_slice(&hex::decode(&k.hex).unwrap());
    f.extend_from_slice(&[0u8; 4]);
    f.extend_from_slice(&[1, 2, 3, 4]);
    f.extend_from_slice(&[0u8; 4]);
    let body = json!({"auth_key": B64.encode(k.auth), "pubkey": B64.encode([7u8; 32])});
    f.extend_from_slice(body.to_string().as_bytes());
    Message::Binary(f.into())
}

/// The next binary frame of type `ft`, or `None` if the socket closed first.
async fn next_ft<S>(ws: &mut WebSocketStream<S>, ft: u8) -> Option<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("timeout")?;
        match m {
            Ok(Message::Binary(b)) if b.len() >= 4 && b[3] == ft => return Some(b.to_vec()),
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

#[tokio::test]
async fn a_websocket_joins_through_the_accept_loop() {
    let addr = spawn(AppState::new(cfg())).await;
    let k = create(addr).await;
    let url = format!("ws://{addr}/socket/{}", k.hex);
    let (mut ws, _) = tokio_tungstenite::connect_async(url.into_client_request().unwrap()).await.unwrap();
    ws.send(join_frame(&k)).await.unwrap();
    assert!(next_ft(&mut ws, 0x02).await.is_some(), "joined");
    // An upgraded connection is no longer HTTP: the header timeout does not
    // close it however long it is quiet.
    tokio::time::sleep(HEADER_TIMEOUT * 3).await;
    ws.send(Message::Ping(vec![1u8].into())).await.unwrap();
    let pong = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Pong(_))) => return true,
                Some(Ok(_)) => continue,
                _ => return false,
            }
        }
    })
    .await
    .unwrap();
    assert!(pong, "the websocket outlived the header timeout");
}

/// One HTTP exchange over the onion listener, as the Tor daemon delivers it.
async fn via_tor(addr: SocketAddr, circuit: &str, request: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("PROXY TCP6 {circuit} ::1 4000 80\r\n{request}").as_bytes()).await.unwrap();
    let (got, _) = read_until_closed(&mut s, Duration::from_secs(5)).await;
    String::from_utf8_lossy(&got).into_owned()
}

#[tokio::test]
async fn the_onion_listener_reads_the_circuit_and_carries_websockets() {
    let c = runa_server::config::Config { name_lookups_per_ip_per_min: 1, name_lookups_global_per_min: 10_000, ..cfg() };
    let addr = spawn_onion(AppState::new(c)).await;

    // The peer address is the circuit from the PROXY line: one circuit's
    // spent lookup budget does not touch another's.
    let resolve = |circuit: &'static str| async move {
        let body = r#"{"name":"copper-lantern"}"#;
        let req = format!(
            "POST /api/names/resolve HTTP/1.1\r\nHost: x.onion\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let res = via_tor(addr, circuit, &req).await;
        res.split(' ').nth(1).and_then(|c| c.parse::<u16>().ok()).unwrap_or(0)
    };
    assert_ne!(resolve("fc00:dead:beef:4dad::c1").await, 429);
    assert_eq!(resolve("fc00:dead:beef:4dad::c1").await, 429, "one a minute for this circuit");
    assert_ne!(resolve("fc00:dead:beef:4dad::c2").await, 429, "another circuit has its own budget");

    // A room made over Tor, joined over Tor.
    let (body, auth) = create_body();
    let req = format!(
        "POST /api/rooms/unlisted HTTP/1.1\r\nHost: x.onion\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let res = via_tor(addr, "fc00:dead:beef:4dad::c3", &req).await;
    assert!(res.starts_with("HTTP/1.1 201"), "{res}");
    let json_start = res.find("\r\n\r\n").unwrap() + 4;
    let v: Value = serde_json::from_str(&res[json_start..]).unwrap();
    let k = Keys { hex: v["room_id"].as_str().unwrap().to_string(), auth };

    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"PROXY TCP6 fc00:dead:beef:4dad::c3 ::1 4001 80\r\n").await.unwrap();
    let url = format!("ws://x.onion/socket/{}", k.hex);
    let (mut ws, _) = tokio_tungstenite::client_async(url.into_client_request().unwrap(), s).await.unwrap();
    ws.send(join_frame(&k)).await.unwrap();
    assert!(next_ft(&mut ws, 0x02).await.is_some(), "joined over the onion listener");

    // Without the PROXY line nothing is served.
    let mut bare = TcpStream::connect(addr).await.unwrap();
    bare.write_all(b"GET /version HTTP/1.1\r\nHost: x.onion\r\nConnection: close\r\n\r\n").await.unwrap();
    let (got, closed) = read_until_closed(&mut bare, Duration::from_secs(5)).await;
    assert!(closed && got.is_empty(), "{:?}", String::from_utf8_lossy(&got));
}

#[tokio::test]
async fn a_restart_reaches_open_websockets_and_then_new_connections_are_refused() {
    let c = runa_server::config::Config {
        restart_key: Some(RestartKey([0x42; 32])),
        shutdown_grace: Duration::from_secs(1),
        ..cfg()
    };
    let state = AppState::new(c);
    let signal = Arc::new(Notify::new());
    let stop = {
        let signal = signal.clone();
        serve::shutdown_sequence(state.clone(), move || {
            let signal = signal.clone();
            async move { signal.notified().await }
        })
    };
    let (addr, served) = spawn_with(state, stop).await;
    let k = create(addr).await;
    let url = format!("ws://{addr}/socket/{}", k.hex);
    let (mut ws, _) = tokio_tungstenite::connect_async(url.into_client_request().unwrap()).await.unwrap();
    ws.send(join_frame(&k)).await.unwrap();
    assert!(next_ft(&mut ws, 0x02).await.is_some(), "joined");

    signal.notify_one();
    assert!(next_ft(&mut ws, 0x15).await.is_some(), "the open websocket is warned");
    // During the countdown the server still answers.
    let during = reqwest::get(format!("http://{addr}/version")).await.unwrap();
    assert_eq!(during.status(), 200);
    assert!(next_ft(&mut ws, 0x16).await.is_some(), "and handed its room's ticket");

    tokio::time::timeout(Duration::from_secs(10), served)
        .await
        .expect("the server stopped after the handover")
        .unwrap();
    assert!(TcpStream::connect(addr).await.is_err(), "no new connections after the stop");
}

/// A connection that is still sending its request head when the server
/// stops cannot hold the stop open: open connections get the drain limit,
/// then the server returns anyway.
#[tokio::test]
async fn a_stop_is_not_held_open_by_an_unfinished_request() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(runa_server::config::Config { http_header_timeout: Duration::from_secs(60), ..cfg() });
    let limits = HttpLimits { drain_limit: Duration::from_millis(300), ..HttpLimits::from_config(&state.cfg) };
    let stop = Arc::new(Notify::new());
    let served = tokio::spawn(serve::serve(listener, build_router(state), limits, {
        let stop = stop.clone();
        async move { stop.notified().await }
    }));
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    stop.notify_one();
    tokio::time::timeout(Duration::from_secs(5), served)
        .await
        .expect("the server stopped despite the unfinished request")
        .unwrap();
    assert!(TcpStream::connect(addr).await.is_err(), "no new connections after the stop");
}

// ---- answers nobody reads, and how many connections one client holds ----

const WRITE_STALL: Duration = Duration::from_millis(600);

/// A web root holding one large file, under this build's own target folder.
/// The file is larger than any socket buffer, so a client that does not read
/// it leaves the server's write waiting.
fn big_dist() -> (String, usize) {
    const LEN: usize = 8 * 1024 * 1024;
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("serve-dist");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("big.bin");
    if std::fs::metadata(&file).map(|m| m.len() as usize).ok() != Some(LEN) {
        // Tests run at once: each writes its own copy and renames it in.
        let tmp = dir.join(format!("big.bin.{}", hex::encode(random::<8>())));
        std::fs::write(&tmp, vec![b'x'; LEN]).unwrap();
        std::fs::rename(&tmp, &file).unwrap();
    }
    (dir.to_string_lossy().into_owned(), LEN)
}

fn stall_cfg() -> runa_server::config::Config {
    runa_server::config::Config { dist_dir: big_dist().0, http_write_stall: WRITE_STALL, ..cfg() }
}

/// Opens a connection that asks for the large file and never reads.
async fn unread_download(addr: SocketAddr, preface: &str, extra_headers: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("{preface}GET /big.bin HTTP/1.1\r\nHost: localhost\r\n{extra_headers}\r\n").as_bytes())
        .await
        .unwrap();
    s
}

#[tokio::test]
async fn a_download_nobody_reads_is_closed_at_the_write_deadline() {
    let (_, len) = big_dist();
    let addr = spawn(AppState::new(stall_cfg())).await;
    let mut s = unread_download(addr, "", "").await;
    // Not one byte read for several deadlines, then read what is left.
    tokio::time::sleep(WRITE_STALL * 4).await;
    let (got, closed) = read_until_closed(&mut s, Duration::from_secs(5)).await;
    assert!(closed, "a connection whose answer is never read must be closed");
    assert!(got.len() < len, "the server gave up on the answer; it did not finish it ({} bytes)", got.len());
}

#[tokio::test]
async fn pipelined_answers_nobody_reads_are_closed_at_the_write_deadline() {
    let addr = spawn(AppState::new(runa_server::config::Config { http_write_stall: WRITE_STALL, ..cfg() })).await;
    // A small receive buffer, as an attacker would pick, and far more
    // answers than the socket buffers hold. Written from a task of its own:
    // once the server stops reading, this write waits too.
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    let s = sock.connect(addr).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    const REQUESTS: usize = 20_000;
    let writer = tokio::spawn(async move {
        let one = b"GET /version HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let all: Vec<u8> = one.iter().copied().cycle().take(one.len() * REQUESTS).collect();
        wr.write_all(&all).await
    });
    tokio::time::sleep(WRITE_STALL * 4).await;
    let mut got = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let closed = loop {
        match tokio::time::timeout(Duration::from_secs(5), rd.read(&mut buf)).await {
            Err(_) => break false,
            Ok(Ok(0)) | Ok(Err(_)) => break true,
            Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
        }
    };
    let answered = got.windows(12).filter(|w| w == b"HTTP/1.1 200").count();
    assert!(closed, "the connection was not closed");
    assert!(answered < REQUESTS / 2, "{answered} of {REQUESTS} answered: the server never gave up");
    writer.abort();
}

#[tokio::test]
async fn a_slow_reader_that_keeps_reading_gets_the_whole_file() {
    let (_, len) = big_dist();
    let addr = spawn(AppState::new(stall_cfg())).await;
    let mut s = unread_download(addr, "", "Connection: close\r\n").await;
    // Well under the server's pace, for far longer than the deadline in all,
    // but never pausing as long as the deadline.
    let started = Instant::now();
    let mut got = 0usize;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.unwrap() {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) => panic!("cut off after {got} bytes: {e}"),
        }
        tokio::time::sleep(WRITE_STALL / 6).await;
    }
    assert!(got > len, "the whole file and its head arrived ({got} bytes)");
    assert!(started.elapsed() > WRITE_STALL * 2, "the download took longer than the deadline in all");
}

#[tokio::test]
async fn a_websocket_outlives_the_write_deadline() {
    let addr = spawn(AppState::new(runa_server::config::Config { http_write_stall: WRITE_STALL, ..cfg() })).await;
    let k = create(addr).await;
    let url = format!("ws://{addr}/socket/{}", k.hex);
    let (mut ws, _) = tokio_tungstenite::connect_async(url.into_client_request().unwrap()).await.unwrap();
    ws.send(join_frame(&k)).await.unwrap();
    assert!(next_ft(&mut ws, 0x02).await.is_some(), "joined");
    tokio::time::sleep(WRITE_STALL * 3).await;
    ws.send(Message::Ping(vec![1u8].into())).await.unwrap();
    let pong = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Pong(_))) => return true,
                Some(Ok(_)) => continue,
                _ => return false,
            }
        }
    })
    .await
    .unwrap();
    assert!(pong, "the upgraded connection is the websocket layer's to close, not the HTTP deadline's");
}

/// True when the server closes `s` straight away without answering.
async fn refused_at_once(s: &mut TcpStream) -> bool {
    let (got, closed) = read_until_closed(s, Duration::from_millis(300)).await;
    closed && got.is_empty()
}

#[tokio::test]
async fn a_listener_closes_new_connections_past_its_cap() {
    let c = runa_server::config::Config {
        http_header_timeout: Duration::from_secs(30),
        max_http_connections: 4,
        max_http_conns_per_ip: 4,
        ..cfg()
    };
    let addr = spawn(AppState::new(c)).await;
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(TcpStream::connect(addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut extra = TcpStream::connect(addr).await.unwrap();
    assert!(refused_at_once(&mut extra).await, "a fifth connection is closed at once");
    for s in &mut held {
        assert!(!refused_at_once(s).await, "the four already open are left alone");
    }
    // One closes, and its place is free again.
    drop(held.pop());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
    let (got, _) = read_until_closed(&mut s, Duration::from_secs(5)).await;
    assert!(got.starts_with(b"HTTP/1.1 200"), "{:?}", String::from_utf8_lossy(&got));
}

#[tokio::test]
async fn one_address_cannot_take_more_than_its_share_of_a_listener() {
    let c = runa_server::config::Config {
        http_header_timeout: Duration::from_secs(30),
        max_http_connections: 16,
        max_http_conns_per_ip: 2,
        ..cfg()
    };
    let addr = spawn(AppState::new(c)).await;
    let a = TcpStream::connect(addr).await.unwrap();
    let b = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut third = TcpStream::connect(addr).await.unwrap();
    assert!(refused_at_once(&mut third).await, "a third connection from one address is closed at once");
    drop((a, b));
}

#[tokio::test]
async fn one_tor_circuit_cannot_take_more_than_its_share_of_the_onion_listener() {
    let c = runa_server::config::Config {
        http_header_timeout: Duration::from_secs(30),
        max_http_connections: 16,
        max_http_conns_per_ip: 2,
        ..cfg()
    };
    let addr = spawn_onion(AppState::new(c)).await;
    let mut held = Vec::new();
    for port in [4001, 4002] {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(format!("PROXY TCP6 fc00:dead:beef:4dad::d1 ::1 {port} 80\r\n").as_bytes()).await.unwrap();
        held.push(s);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut third = TcpStream::connect(addr).await.unwrap();
    third.write_all(b"PROXY TCP6 fc00:dead:beef:4dad::d1 ::1 4003 80\r\n").await.unwrap();
    assert!(refused_at_once(&mut third).await, "a third stream on one circuit is closed at once");
    let res = via_tor(
        addr,
        "fc00:dead:beef:4dad::d2",
        "GET /version HTTP/1.1\r\nHost: x.onion\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(res.starts_with("HTTP/1.1 200"), "another circuit is served: {res}");
    drop(held);
}

#[tokio::test]
async fn behind_a_proxy_one_forwarded_client_cannot_hold_more_than_its_share() {
    // A write limit long enough that the two held answers are still held
    // when the third request comes, however slow the machine.
    let c = runa_server::config::Config {
        trusted_proxy: true,
        max_http_conns_per_ip: 2,
        http_write_stall: Duration::from_secs(30),
        ..stall_cfg()
    };
    let addr = spawn(AppState::new(c)).await;
    // The proxy is one peer: every connection comes from it. Two answers held
    // unread for one forwarded client.
    let a = unread_download(addr, "", "X-Forwarded-For: 203.0.113.7\r\n").await;
    let b = unread_download(addr, "", "X-Forwarded-For: 203.0.113.7\r\n").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let req = |xff: &str| {
        format!("GET /version HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: {xff}\r\nConnection: close\r\n\r\n")
    };
    let mut third = TcpStream::connect(addr).await.unwrap();
    third.write_all(req("203.0.113.7").as_bytes()).await.unwrap();
    let (got, _) = read_until_closed(&mut third, Duration::from_secs(5)).await;
    assert!(got.starts_with(b"HTTP/1.1 429"), "{:?}", String::from_utf8_lossy(&got));
    let mut other = TcpStream::connect(addr).await.unwrap();
    other.write_all(req("203.0.113.8").as_bytes()).await.unwrap();
    let (got, _) = read_until_closed(&mut other, Duration::from_secs(5)).await;
    assert!(got.starts_with(b"HTTP/1.1 200"), "another client is served: {:?}", String::from_utf8_lossy(&got));
    drop((a, b));
}

#[tokio::test]
async fn an_honest_tor_connection_is_not_delayed_behind_silent_ones() {
    let addr = spawn_onion(AppState::new(cfg())).await;
    // Local connections that never send their PROXY line.
    let mut silent = Vec::new();
    for _ in 0..3 {
        silent.push(TcpStream::connect(addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let started = Instant::now();
    let res = via_tor(
        addr,
        "fc00:dead:beef:4dad::e1",
        "GET /version HTTP/1.1\r\nHost: x.onion\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(res.starts_with("HTTP/1.1 200"), "{res}");
    assert!(started.elapsed() < Duration::from_secs(1), "answered after {:?}", started.elapsed());
    drop(silent);
}

// ---- review fixes: steady readers on Linux, and a full listener ----------

/// A web root with a file of `len` bytes named `name`.
#[cfg(target_os = "linux")]
fn dist_file(name: &str, len: usize) -> String {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("serve-dist");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join(name);
    if std::fs::metadata(&file).map(|m| m.len() as usize).ok() != Some(len) {
        let tmp = dir.join(format!("{name}.{}", hex::encode(random::<8>())));
        std::fs::write(&tmp, vec![b'y'; len]).unwrap();
        std::fs::rename(&tmp, &file).unwrap();
    }
    dir.to_string_lossy().into_owned()
}

/// A reader at a steady 32 KiB every 100 ms, about 320 KB/s, against a 1.5 s
/// write limit. On Linux a socket's writer is woken only once a third of its
/// send buffer has drained, and on loopback that buffer grows to about
/// 2.6 MB, so without a low-water mark on the unsent part this reader goes
/// more than two seconds between writes that move a byte and is cut, though
/// it never stops reading (measured: cut after about 600 KB). With the mark
/// it waits well under a second each time.
///
/// Linux only, where RÚNA is deployed and CI runs: on macOS's loopback a
/// reader this slow is cut now and then with or without the mark (the socket
/// goes several hundred milliseconds without taking a byte while the reader
/// keeps reading), which says nothing about the server.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_reader_at_a_steady_modest_rate_is_never_cut() {
    const LEN: usize = 6 * 1024 * 1024;
    let c = runa_server::config::Config {
        dist_dir: dist_file("mid.bin", LEN),
        http_write_stall: Duration::from_millis(1500),
        ..cfg()
    };
    let addr = spawn(AppState::new(c)).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /mid.bin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut got = 0usize;
    let mut buf = vec![0u8; 32 * 1024];
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    'outer: loop {
        tick.tick().await;
        let mut this_tick = 0;
        while this_tick < buf.len() {
            match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf[this_tick..])).await.unwrap() {
                Ok(0) => {
                    got += this_tick;
                    break 'outer;
                }
                Ok(n) => this_tick += n,
                Err(e) => panic!("cut off after {} bytes: {e}", got + this_tick),
            }
        }
        got += this_tick;
    }
    assert!(got > LEN, "the whole file and its head arrived ({got} bytes)");
}

/// The onion listener with limits of the test's choosing.
async fn spawn_onion_with(state: AppState, limits: HttpLimits) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = onion::router(build_router(state));
    tokio::spawn(serve::serve(onion::TorListener::new(listener), app, limits, std::future::pending()));
    addr
}

/// A small onion listener: room for 8 connections, `per_client` of them for
/// one circuit.
async fn small_onion(per_client: usize) -> SocketAddr {
    let state = AppState::new(runa_server::config::Config {
        http_header_timeout: Duration::from_secs(30),
        dist_dir: big_dist().0,
        ..cfg()
    });
    let limits = HttpLimits { max_connections: 8, max_per_client: per_client, ..HttpLimits::from_config(&state.cfg) };
    spawn_onion_with(state, limits).await
}

/// A connection on circuit `n` that sends its PROXY line and nothing else.
async fn silent_circuit(addr: SocketAddr, n: u32) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("PROXY TCP6 fc00:dead:beef:4dad::{n:x} ::1 {} 80\r\n", 1000 + n).as_bytes())
        .await
        .unwrap();
    s
}

fn circuit(n: u32) -> String {
    format!("fc00:dead:beef:4dad::{n:x}")
}

async fn version_via_tor(addr: SocketAddr, circuit: &str) -> String {
    via_tor(addr, circuit, "GET /version HTTP/1.1\r\nHost: x.onion\r\nConnection: close\r\n\r\n").await
}

/// A connection on circuit `n` that trickles a request head one byte every
/// 100 ms and never finishes it, so a byte is always moving.
fn trickling_head(addr: SocketAddr, n: u32) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut s = silent_circuit(addr, n).await;
        if s.write_all(b"GET /version HTTP/1.1\r\nHost: x.onion\r\nX-Pad: ").await.is_err() {
            return;
        }
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if s.write_all(b"a").await.is_err() {
                return;
            }
        }
    })
}

/// A kept-alive connection on circuit `n` that asks for /version every
/// 100 ms and reads each answer, as a busy ordinary client would.
fn polling(addr: SocketAddr, n: u32) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut s = silent_circuit(addr, n).await;
        let mut buf = [0u8; 4096];
        loop {
            if s.write_all(b"GET /version HTTP/1.1\r\nHost: x.onion\r\n\r\n").await.is_err() {
                return;
            }
            let mut got = Vec::new();
            while !got.ends_with(b"}") {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
}

#[tokio::test]
async fn trickled_heads_cannot_keep_a_newcomer_out_of_a_full_listener() {
    let addr = small_onion(8).await;
    // Two circuits hold the whole listener, four connections each.
    let attack: Vec<_> = (0..8).map(|i| trickling_head(addr, 1 + i % 2)).collect();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let res = version_via_tor(addr, &circuit(0xf1)).await;
    assert!(res.starts_with("HTTP/1.1 200"), "a circuit holding nothing is let in: {res:?}");
    attack.iter().for_each(|t| t.abort());
}

#[tokio::test]
async fn polling_connections_cannot_keep_a_newcomer_out_of_a_full_listener() {
    let addr = small_onion(8).await;
    let attack: Vec<_> = (0..8).map(|i| polling(addr, 1 + i % 2)).collect();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let res = version_via_tor(addr, &circuit(0xf2)).await;
    assert!(res.starts_with("HTTP/1.1 200"), "a circuit holding nothing is let in: {res:?}");
    attack.iter().for_each(|t| t.abort());
}

#[tokio::test]
async fn a_full_listener_closes_the_oldest_connection_of_its_biggest_holder() {
    let addr = small_onion(8).await;
    // Circuit 1 holds five, circuit 2 three; circuit 1's first is the oldest.
    let mut ones = Vec::new();
    for _ in 0..5 {
        ones.push(silent_circuit(addr, 1).await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut twos = Vec::new();
    for _ in 0..3 {
        twos.push(silent_circuit(addr, 2).await);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let res = version_via_tor(addr, &circuit(0xf3)).await;
    assert!(res.starts_with("HTTP/1.1 200"), "{res:?}");
    assert!(read_until_closed(&mut ones[0], Duration::from_millis(300)).await.1, "circuit 1's oldest gave way");
    for s in ones.iter_mut().skip(1).chain(twos.iter_mut()) {
        assert!(!read_until_closed(s, Duration::from_millis(100)).await.1, "only one connection was closed");
    }
}

#[tokio::test]
async fn downloads_nobody_reads_give_way_to_a_newcomer() {
    let addr = small_onion(8).await;
    let mut held = Vec::new();
    for i in 0..8u32 {
        let pre = format!("PROXY TCP6 {} ::1 {} 80\r\n", circuit(1 + i % 2), 100 + i);
        held.push(unread_download(addr, &pre, "").await);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let res = version_via_tor(addr, &circuit(0xf4)).await;
    assert!(res.starts_with("HTTP/1.1 200"), "{res:?}");
    drop(held);
}

#[tokio::test]
async fn a_newcomer_that_would_be_the_biggest_holder_is_turned_away() {
    // Eight circuits hold one each: letting a ninth in would only swap one
    // circuit for another, so it is refused.
    let addr = small_onion(8).await;
    let mut held = Vec::new();
    for n in 1..=8 {
        held.push(silent_circuit(addr, n).await);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let res = version_via_tor(addr, &circuit(0xf5)).await;
    assert!(res.is_empty(), "{res:?}");
    for s in &mut held {
        assert!(!read_until_closed(s, Duration::from_millis(50)).await.1, "nobody was closed");
    }
}

#[tokio::test]
async fn a_client_at_its_share_cannot_make_room_for_itself() {
    let addr = small_onion(2).await;
    let mut held = Vec::new();
    // Circuit 1 holds its share of two; six other circuits fill the rest.
    held.push(silent_circuit(addr, 1).await);
    held.push(silent_circuit(addr, 1).await);
    for n in 2..=7 {
        held.push(silent_circuit(addr, n).await);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut more = silent_circuit(addr, 1).await;
    assert!(read_until_closed(&mut more, Duration::from_millis(500)).await.1, "circuit 1 is at its share");
    let res = version_via_tor(addr, &circuit(0xf6)).await;
    assert!(res.starts_with("HTTP/1.1 200"), "another circuit is served: {res:?}");
    drop(held);
}

#[tokio::test]
async fn a_slow_honest_reader_is_not_the_one_closed() {
    let addr = small_onion(8).await;
    // An honest visitor on circuit 9 reads the large file slowly.
    let mut honest = unread_download(addr, &format!("PROXY TCP6 {} ::1 9 80\r\n", circuit(9)), "").await;
    let reader = tokio::spawn(async move {
        let mut got = 0usize;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match honest.read(&mut buf).await {
                Ok(0) => return Ok(got),
                Ok(n) => got += n,
                Err(e) => return Err(format!("cut off after {got} bytes: {e}")),
            }
            if got > 1024 * 1024 {
                return Ok(got);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    // Two circuits that never stop sending fill the rest of the listener.
    let attack: Vec<_> = (0..7).map(|i| trickling_head(addr, 1 + i % 2)).collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Three newcomers arrive and stay.
    let mut newcomers = Vec::new();
    for n in 0x21..=0x23 {
        newcomers.push(silent_circuit(addr, n).await);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for s in &mut newcomers {
        assert!(!read_until_closed(s, Duration::from_millis(100)).await.1, "each newcomer was let in");
    }
    let got = reader.await.unwrap().expect("the honest reader was never closed");
    assert!(got > 1024 * 1024);
    attack.iter().for_each(|t| t.abort());
}

/// The clearnet listener with limits of the test's choosing.
async fn spawn_limits(state: AppState, limits: HttpLimits) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state);
    tokio::spawn(serve::serve(listener, app, limits, std::future::pending()));
    addr
}

/// The status line of the answer to a request for the large file from
/// `xff`, read without reading the body. The connection is returned open.
async fn status_of_download(addr: SocketAddr, xff: &str) -> (String, TcpStream) {
    let mut s = unread_download(addr, "", &format!("X-Forwarded-For: {xff}\r\n")).await;
    let mut buf = [0u8; 12];
    let line = match tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf)).await {
        Ok(Ok(_)) => String::from_utf8_lossy(&buf).into_owned(),
        other => format!("{other:?}"),
    };
    (line, s)
}

#[tokio::test]
async fn a_classroom_behind_one_address_loads_the_app_at_once() {
    // As Caddy delivers it: every connection from the proxy, every request
    // carrying the school's one address. The shipped limits.
    let c = runa_server::config::Config { trusted_proxy: true, ..stall_cfg() };
    let addr = spawn(AppState::new(c)).await;
    let mut held = Vec::new();
    let mut refused = 0;
    for _ in 0..24 {
        let (line, s) = status_of_download(addr, "198.51.100.20").await;
        if line != "HTTP/1.1 200" {
            refused += 1;
        }
        held.push(s);
    }
    assert_eq!(refused, 0, "24 people behind one address all get the bundle");
}

#[tokio::test]
async fn behind_a_proxy_a_full_listener_makes_room_for_a_smaller_holder() {
    let state = AppState::new(runa_server::config::Config { trusted_proxy: true, ..stall_cfg() });
    let limits = HttpLimits {
        max_connections: 8,
        max_per_client: 8,
        write_stall: Duration::from_secs(30),
        ..HttpLimits::from_config(&state.cfg)
    };
    let addr = spawn_limits(state, limits).await;
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(status_of_download(addr, "203.0.113.50").await);
    }
    assert!(held.iter().all(|(l, _)| l == "HTTP/1.1 200"), "{:?}", held.iter().map(|h| &h.0).collect::<Vec<_>>());
    let (line, _b) = status_of_download(addr, "203.0.113.51").await;
    assert_eq!(line, "HTTP/1.1 200", "an address holding nothing is let in");
    let (line, _a) = status_of_download(addr, "203.0.113.50").await;
    assert_eq!(line, "HTTP/1.1 429", "the biggest holder is not");
}

#[tokio::test]
async fn many_ipv6_64s_in_one_48_count_as_one_holder_behind_a_proxy() {
    let state = AppState::new(runa_server::config::Config { trusted_proxy: true, ..stall_cfg() });
    let limits = HttpLimits {
        max_connections: 8,
        max_per_client: 8,
        write_stall: Duration::from_secs(30),
        ..HttpLimits::from_config(&state.cfg)
    };
    let addr = spawn_limits(state, limits).await;
    // Eight /64s inside one /48, one held download each: every /64 holds
    // one place, but the /48 holds all eight.
    let mut held = Vec::new();
    for n in 1..=8 {
        held.push(status_of_download(addr, &format!("2001:db8:77:{n:x}::1")).await);
    }
    assert!(held.iter().all(|(l, _)| l == "HTTP/1.1 200"));
    let (line, _a) = status_of_download(addr, "203.0.113.60").await;
    assert_eq!(line, "HTTP/1.1 200", "a client outside that /48 is let in");
    let (line, _b) = status_of_download(addr, "2001:db8:77:99::1").await;
    assert_eq!(line, "HTTP/1.1 429", "a ninth /64 of the same /48 is part of the biggest holder");
}

/// Final server review, FR-2. While the room's budget holds a frame, the
/// server does not read that websocket, and Linux grew its receive buffer up
/// to `tcp_rmem` max (6 MiB) for the peer to fill, which nothing counted.
/// Both listeners are now made with a fixed receive buffer, which every
/// socket they accept inherits; a fixed size also turns autotuning off.
#[tokio::test]
async fn accepted_sockets_inherit_the_listeners_bounded_buffers() {
    let want = 64 * 1024;
    let send = 32 * 1024;
    let listener = serve::bind_listener("127.0.0.1:0".parse().unwrap(), want, send).unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    let sock = tokio::net::TcpSocket::from_std_stream(accepted.into_std().unwrap());
    let got = sock.recv_buffer_size().unwrap() as usize;
    let got_send = sock.send_buffer_size().unwrap() as usize;
    // Linux, where RÚNA is deployed, reports twice what was set (the
    // kernel's bookkeeping share) and keeps it there. macOS sizes an accepted
    // socket's receive buffer itself whatever the listener had, so there this
    // only checks that the listener can be made.
    #[cfg(target_os = "linux")]
    {
        assert_eq!(got, 2 * want, "accepted socket's receive buffer is {got}, set {want}");
        assert_eq!(got_send, 2 * send, "accepted socket's send buffer is {got_send}, set {send}");
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (got, got_send);
    drop(client);
}
