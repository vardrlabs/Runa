//! What a client can make the process hold, measured, against what
//! `Config::worst_case_bytes` counts for it. Each test asserts the bound the
//! ceiling claims, so a failing one means the published figure is wrong.
//!
//! The allocator below counts live heap bytes as asked for: no malloc header
//! and no fragmentation, which the ceiling allows for separately (it counts
//! history twice). The count
//! is the whole process's, so the tests take turns (`alone`).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use runa_server::bifrost::serve::{self, HttpLimits};
use runa_server::sha2::{Digest, Sha256};
use runa_server::{build_router, AppState};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() {
            LIVE.fetch_add(l.size(), Ordering::Relaxed);
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = System.alloc_zeroed(l);
        if !p.is_null() {
            LIVE.fetch_add(l.size(), Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        LIVE.fetch_sub(l.size(), Ordering::Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = System.realloc(p, l, new);
        if !q.is_null() {
            LIVE.fetch_add(new, Ordering::Relaxed);
            LIVE.fetch_sub(l.size(), Ordering::Relaxed);
        }
        q
    }
}

#[global_allocator]
static A: Counting = Counting;

fn live() -> usize {
    LIVE.load(Ordering::Relaxed)
}
fn mib(n: usize) -> f64 {
    n as f64 / (1024.0 * 1024.0)
}

const FT_JOIN: u8 = 0x01;
const FT_DOC_UPDATE: u8 = 0x03;
const FT_AWARENESS: u8 = 0x06;
const MIB: usize = 1024 * 1024;

/// One test at a time: they all read the same counter.
async fn alone() -> tokio::sync::MutexGuard<'static, ()> {
    static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    TURN.lock().await
}

/// The shipped values, everything else default.
fn prod_cfg() -> runa_server::config::Config {
    let mut c = runa_server::config::Config {
        auth_floor: Duration::from_millis(10),
        dist_dir: "/nonexistent".into(),
        max_total_log_bytes: 256 * 1024 * 1024,
        max_rooms: 512,
        max_connections: 168,
        // Production gives one address 42; this test has one address, where
        // an attacker has four.
        max_conns_per_ip: 168,
        max_queued_bytes_per_conn: 2048 * 1024,
        max_http_connections: 128,
        rooms_created_per_ip_per_hour: 10_000,
        ..Default::default()
    };
    c.settle_and_report();
    c
}

/// The clearnet listener exactly as `main` binds and serves it.
async fn spawn(cfg: runa_server::config::Config) -> (String, AppState) {
    let state = AppState::new(cfg.clone());
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    let listener = serve::bind_listener(addr, cfg.socket_recv_buffer, cfg.socket_send_buffer).unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = HttpLimits::from_config(&cfg);
    let app = build_router(state.clone());
    tokio::spawn(serve::serve(listener, app, limits, std::future::pending()));
    (addr.to_string(), state)
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

async fn new_room(server: &str) -> (String, [u8; 32]) {
    let auth: [u8; 32] = rand_bytes();
    let salt: [u8; 16] = rand_bytes();
    let verifier: [u8; 32] = Sha256::digest(auth).into();
    let resp = reqwest::Client::new()
        .post(format!("http://{server}/api/rooms/unlisted"))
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
    (body["room_id"].as_str().unwrap().to_string(), auth)
}

fn app_frame(room_hex: &str, ft: u8, total_len: usize) -> Vec<u8> {
    let mut f: Vec<u8> = [0x52u8, 0x55, 0x01, ft]
        .into_iter()
        .chain(hex::decode(room_hex).unwrap())
        .chain([0u8; 4])
        .chain([1u8, 2, 3, 4])
        .chain([0u8; 4])
        .collect();
    assert!(total_len >= f.len());
    f.resize(total_len, 0xAB);
    f
}

/// One websocket frame header from a client: masked with an all-zero key, so
/// the payload goes out as it is.
fn ws_header(opcode: u8, fin: bool, len: usize) -> Vec<u8> {
    let mut h = vec![(if fin { 0x80 } else { 0 }) | opcode];
    if len < 126 {
        h.push(0x80 | len as u8);
    } else if len <= 0xFFFF {
        h.push(0x80 | 126);
        h.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        h.push(0x80 | 127);
        h.extend_from_slice(&(len as u64).to_be_bytes());
    }
    h.extend_from_slice(&[0, 0, 0, 0]);
    h
}

fn ws_frame(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
    let mut f = ws_header(opcode, fin, payload.len());
    f.extend_from_slice(payload);
    f
}

/// A raw websocket client: the test decides exactly what is written and
/// whether anything is ever read.
struct Raw {
    s: TcpStream,
}

impl Raw {
    async fn open(server: &str, room: &str) -> Raw {
        let mut s = TcpStream::connect(server).await.unwrap();
        let req = format!(
            "GET /socket/{room} HTTP/1.1\r\nHost: {server}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        let mut b = [0u8; 1];
        while !got.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).await.unwrap();
            got.push(b[0]);
        }
        assert!(got.starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&got));
        Raw { s }
    }

    /// Reads one server frame (unmasked) and returns (opcode, payload).
    async fn read_frame(&mut self) -> (u8, Vec<u8>) {
        let mut h = [0u8; 2];
        self.s.read_exact(&mut h).await.unwrap();
        let mut len = (h[1] & 0x7f) as usize;
        if len == 126 {
            let mut e = [0u8; 2];
            self.s.read_exact(&mut e).await.unwrap();
            len = u16::from_be_bytes(e) as usize;
        } else if len == 127 {
            let mut e = [0u8; 8];
            self.s.read_exact(&mut e).await.unwrap();
            len = u64::from_be_bytes(e) as usize;
        }
        let mut p = vec![0u8; len];
        self.s.read_exact(&mut p).await.unwrap();
        (h[0] & 0x0f, p)
    }

    async fn join(server: &str, room: &str, auth: &[u8; 32]) -> Raw {
        Raw::join_padded(server, room, auth, 0).await
    }

    /// Joins with a JOIN carrying `pad` extra bytes in fields nobody reads.
    async fn join_padded(server: &str, room: &str, auth: &[u8; 32], pad: usize) -> Raw {
        let mut c = Raw::open(server, room).await;
        let mut join = app_frame(room, FT_JOIN, 32);
        let pubkey: [u8; 32] = rand_bytes();
        // No heartbeat, no acks: nothing is ever written back for a frame
        // this connection sends.
        join.extend_from_slice(json!({
            "auth_key": B64.encode(auth),
            "pubkey": B64.encode(pubkey),
            "kx_sig": "A".repeat(pad),
        }).to_string().as_bytes());
        c.s.write_all(&ws_frame(2, true, &join)).await.unwrap();
        let (_, ack) = tokio::time::timeout(Duration::from_secs(5), c.read_frame()).await.expect("JOIN_ACK");
        assert_eq!(ack[3], 0x02, "expected JOIN_ACK");
        // Every connection is sent its own PEER_JOIN.
        let (_, pj) = tokio::time::timeout(Duration::from_secs(5), c.read_frame()).await.expect("PEER_JOIN");
        assert_eq!(pj[3], 0x07, "expected PEER_JOIN");
        c
    }

    async fn send(&mut self, payload: &[u8]) {
        self.s.write_all(&ws_frame(2, true, payload)).await.unwrap();
    }
}


/// Whether the server has closed this connection: reads until the socket
/// ends, for at most `wait`.
async fn ended(c: &mut Raw, wait: Duration) -> bool {
    let mut sink = vec![0u8; 64 * 1024];
    tokio::time::timeout(wait, async {
        loop {
            match c.s.read(&mut sink).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await
    .is_ok()
}

/// The websocket layer answers every Ping with a Pong and, when the socket
/// will not take it, kept it in a buffer with no ceiling. Control frames
/// passed none of the connection's limits, so one joined connection that
/// never read made the process hold about a byte for every byte it sent:
/// 192 MiB of pings left 225 MiB held in under three seconds, on 0.5.6 too,
/// and the service was killed for memory with every room in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_that_never_reads_cannot_grow_the_process_with_pings() {
    let _alone = alone().await;
    let cfg = prod_cfg();
    let counted = cfg.websocket_bytes() as usize;
    let (server, state) = spawn(cfg).await;
    let (room, auth) = new_room(&server).await;
    let mut c = Raw::join(&server, &room, &auth).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = live();

    let ping = ws_frame(9, true, &[0x55u8; 125]);
    let chunk: Vec<u8> = std::iter::repeat_n(ping, 500).flatten().collect();
    let mut sent = 0usize;
    let mut most = 0usize;
    while sent < 64 * MIB {
        // The server closing the connection is the expected end.
        match tokio::time::timeout(Duration::from_secs(2), c.s.write_all(&chunk)).await {
            Ok(Ok(())) => sent += chunk.len(),
            _ => break,
        }
        most = most.max(live().saturating_sub(before));
    }
    assert!(most <= counted, "one websocket made the process hold {:.1} MiB; the ceiling counts {:.1}", mib(most), mib(counted));
    assert!(ended(&mut c, Duration::from_secs(10)).await, "a ping flood of {:.0} MiB left the connection open", mib(sent));
    for _ in 0..100 {
        if state.live_connections() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the flooding connection still holds its place");
}

/// Under the limits, a client's pings are answered as they always were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_pings_now_and_then_is_answered() {
    let _alone = alone().await;
    let (server, _state) = spawn(prod_cfg()).await;
    let (room, auth) = new_room(&server).await;
    let mut c = Raw::join(&server, &room, &auth).await;
    for i in 0..20u8 {
        c.s.write_all(&ws_frame(9, true, &[i; 8])).await.unwrap();
        let (op, body) = tokio::time::timeout(Duration::from_secs(5), c.read_frame()).await.expect("no Pong");
        assert_eq!((op, body), (10, vec![i; 8]));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A JOIN may be as large as any frame. The message and what was parsed out
/// of it used to stay allocated for the connection's whole life, which
/// nothing counted: 1.94 MiB a connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_join_is_not_kept_once_it_has_been_answered() {
    let _alone = alone().await;
    let (server, _state) = spawn(prod_cfg()).await;
    let mut held = [0usize; 2];
    for (i, pad) in [0usize, 900 * 1024].into_iter().enumerate() {
        let before = live();
        let mut conns = Vec::new();
        // Each alone in a room of its own, so nothing is relayed to clients
        // that are not reading.
        for _ in 0..8 {
            let (room, auth) = new_room(&server).await;
            let mut c = Raw::join_padded(&server, &room, &auth, pad).await;
            // Frames of rising size, so both runs have grown the read buffer
            // the ceiling counts as far as it goes, and what is left between
            // them is the JOIN's.
            for n in [900 * 1024, 960 * 1024, MIB] {
                c.send(&app_frame(&room, FT_AWARENESS, n)).await;
            }
            conns.push(c);
        }
        tokio::time::sleep(Duration::from_secs(4)).await;
        held[i] = live().saturating_sub(before) / conns.len();
        drop(conns);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let extra = held[1].saturating_sub(held[0]);
    eprintln!("per connection: small JOIN {:.2} MiB, 900 KiB JOIN {:.2} MiB", mib(held[0]), mib(held[1]));
    assert!(extra < 256 * 1024, "a large JOIN still holds {:.2} MiB of its connection's life", mib(extra));
}

/// The log budget used to count each entry's frame and nothing else, and a
/// DOC_UPDATE may be as short as its header, so a log of tiny entries held
/// 2.75 times what the ceiling was told.
#[tokio::test]
async fn a_log_of_tiny_entries_holds_no_more_than_its_budget_says() {
    let _alone = alone().await;
    use runa_server::bytes::Bytes;
    use runa_server::runar::log::{LogBudget, RoomLog};
    for size in [32usize, 33, 300, 5000] {
        let budget = std::sync::Arc::new(LogBudget::new(u64::MAX));
        let frame = vec![7u8; size];
        let before = live();
        let mut log = RoomLog::with_budget(32 * MIB as u64, budget.clone());
        while log.append([7; 16], FT_DOC_UPDATE, 0, Bytes::copy_from_slice(&frame)).is_ok() {}
        // A replay to a member clones entries, which gives each a shared
        // header of its own.
        let _ = log.tail_from(0);
        let held = live() - before;
        let counted = budget.used() as usize;
        eprintln!("{} entries of {size} B: counted {:.1} MiB, held {:.1} MiB", log.log_len(), mib(counted), mib(held));
        assert!(held <= counted, "entries of {size} B hold {:.1} MiB against {:.1} MiB counted", mib(held), mib(counted));
    }
}

/// A snapshot gives the entries it covers back to the budget. The table they
/// sat in used to keep its size, so a room filled with tiny entries and then
/// compacted went on holding megabytes nothing counted, and the budget it
/// gave back let the next room do the same.
#[tokio::test]
async fn a_compacted_log_gives_its_table_back_too() {
    let _alone = alone().await;
    use runa_server::bytes::Bytes;
    use runa_server::runar::log::{LogBudget, LogEntry, RoomLog};
    let budget = std::sync::Arc::new(LogBudget::new(u64::MAX));
    let before = live();
    let mut log = RoomLog::with_budget(32 * MIB as u64, budget.clone());
    while log.append([7; 16], FT_DOC_UPDATE, 0, Bytes::from_static(&[7; 32])).is_ok() {}
    let covers = log.log_len();
    let snap = LogEntry { sender: [7; 16], frame_type: 0x21, epoch: 0, frame: Bytes::from_static(&[9; 40]) };
    assert!(log.apply_snapshot(covers, snap));
    let held = live().saturating_sub(before);
    eprintln!("after a snapshot of {covers} entries: counted {} B, held {held} B", budget.used());
    assert!(held <= 64 * 1024, "an empty log still holds {:.1} MiB", mib(held));
}

/// What one websocket's transport buffers hold at most, against what the
/// ceiling counts for them. Each is a buffer that grows by doubling and never
/// shrinks, so each can end at twice a frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_websockets_buffers_stay_within_what_is_counted_for_them() {
    let _alone = alone().await;
    let cfg = prod_cfg();
    let cap = cfg.transport_message_cap();
    let counted = cfg.transport_buffer_bytes() as usize;
    let (server, _state) = spawn(cfg).await;
    let (room, auth) = new_room(&server).await;
    let mut a = Raw::join(&server, &room, &auth).await;
    // a's own buffers at their largest first, so only b's are measured.
    for n in [MIB - 576, MIB, MIB] {
        a.send(&app_frame(&room, FT_AWARENESS, n)).await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }
    let mut b = Raw::join(&server, &room, &auth).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), a.read_frame()).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let before = live();
    // Outbound: a frame a little under the largest, then the largest.
    for n in [MIB - 576, MIB] {
        a.send(&app_frame(&room, FT_AWARENESS, n)).await;
        let (_, p) = tokio::time::timeout(Duration::from_secs(10), b.read_frame()).await.expect("relay");
        assert_eq!(p.len(), n + 16);
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }
    // Inbound: a fragmented message that is never finished, sized to double
    // the assembly buffer, then the next fragment's header and nothing more.
    b.s.write_all(&ws_header(2, false, cap - 1)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    b.s.write_all(&vec![0x11u8; cap - 1]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    b.s.write_all(&ws_frame(0, false, &[0x22u8])).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    b.s.write_all(&ws_header(0, false, cap)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    let held = live().saturating_sub(before);
    eprintln!("one websocket's transport buffers hold {:.2} MiB; counted {:.2} MiB", mib(held), mib(counted));
    assert!(held <= counted, "{:.2} MiB held against {:.2} MiB counted", mib(held), mib(counted));
}

/// The rate limiters' tables, every one full, against what is counted.
#[tokio::test]
async fn the_limiter_tables_fit_what_is_counted_for_them() {
    let _alone = alone().await;
    use runa_server::heimdall::ratelimit::RateLimiter;
    let before = live();
    let mut tables = Vec::new();
    // `AppState::new`: guesses, rooms made, named rooms made, name lookups.
    for t in 0..4u32 {
        let rl: RateLimiter<String> = RateLimiter::new(5, Duration::from_secs(3600), 100_000);
        for i in 0..100_000u32 {
            rl.check(&format!("{t:016x}{i:016x}"));
        }
        tables.push(rl);
    }
    let held = live() - before;
    let counted = runa_server::config::LIMITER_TABLES_MIB as usize * MIB;
    assert!(held <= counted, "four full tables hold {:.1} MiB against {:.1} MiB counted", mib(held), mib(counted));
}

/// One frame of plain nested JSON in place of a small control frame used to
/// be built into a tree a hundred times its size: 100 MiB for 1 MiB sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_control_frame_full_of_json_costs_no_more_than_its_own_size() {
    let _alone = alone().await;
    let (server, state) = spawn(prod_cfg()).await;
    let (room, auth) = new_room(&server).await;
    let mut c = Raw::join(&server, &room, &auth).await;
    let mut f = app_frame(&room, 0x04, 32);
    f.push(b'[');
    f.extend(std::iter::repeat_n(b"[],".as_slice(), (MIB - 64) / 3).flatten());
    f.extend_from_slice(b"[]]");
    let peak = std::sync::Arc::new(AtomicUsize::new(0));
    let before = live();
    let watcher = {
        let peak = peak.clone();
        std::thread::spawn(move || {
            let t = std::time::Instant::now();
            while t.elapsed() < Duration::from_secs(4) {
                peak.fetch_max(live().saturating_sub(before), Ordering::Relaxed);
                std::hint::spin_loop();
            }
        })
    };
    for ft in [0x04u8, 0x14, 0x22] {
        f[3] = ft;
        c.send(&f).await;
        tokio::time::sleep(Duration::from_millis(1100)).await;
    }
    watcher.join().unwrap();
    let peak = peak.load(Ordering::Relaxed);
    eprintln!("three 1 MiB control frames of JSON peaked at {:.1} MiB", mib(peak));
    assert!(peak < 12 * MIB, "a 1 MiB control frame made the process hold {:.1} MiB", mib(peak));
    assert_eq!(state.live_connections(), 1);
}
