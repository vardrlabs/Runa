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
