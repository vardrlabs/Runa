//! PROTOCOL.md amendment K: removing someone and changing the link, as the
//! server enforces it.
use std::net::SocketAddr;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use runa_server::build_router;
use runa_server::runar::evict;
use runa_server::sha2::{Digest, Sha256};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

type Ws = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>;

fn cfg() -> runa_server::config::Config {
    runa_server::config::Config {
        auth_floor: Duration::from_millis(10),
        dist_dir: "/nonexistent".into(),
        ..Default::default()
    }
}

async fn spawn(cfg: runa_server::config::Config) -> String {
    spawn_with_state(cfg).await.0
}

/// The server and its state, for a test that looks inside a room.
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

fn verifier(auth: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(auth).into()
}

struct Keys {
    hex: String,
    id: [u8; 16],
    auth: [u8; 32],
}

impl Keys {
    fn new(room_hex: &str, auth: [u8; 32]) -> Keys {
        Keys { hex: room_hex.to_string(), id: hex::decode(room_hex).unwrap().try_into().unwrap(), auth }
    }
}

async fn create(server: &str) -> Keys {
    let auth = rand32();
    let r = reqwest::Client::new()
        .post(format!("{server}/api/rooms/unlisted"))
        .json(&json!({
            "verifier": B64.encode(verifier(&auth)),
            "kdf": {"m_kib": 65536, "t": 3, "p": 1, "salt": B64.encode(rand16())},
            "ttl": {"kind": "idle-peers", "secs": 3600},
            "config_blob": B64.encode(b"sealed-config"),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let body: Value = r.json().await.unwrap();
    Keys::new(body["room_id"].as_str().unwrap(), auth)
}

async fn create_named(server: &str, name: &str) -> Keys {
    let auth = rand32();
    let r = reqwest::Client::new()
        .post(format!("{server}/api/rooms/named"))
        .json(&json!({
            "name": name,
            "suffix": false,
            "verifier": B64.encode(verifier(&auth)),
            "kdf": {"m_kib": 65536, "t": 3, "p": 1, "salt": B64.encode(rand16())},
            "ttl": {"kind": "idle-peers", "secs": 3600},
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let body: Value = r.json().await.unwrap();
    Keys::new(body["room_id"].as_str().unwrap(), auth)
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

/// Long enough for a commit in these tests to have been checked and refused.
/// A connection earns four signature checks a second from when it joins, so
/// one with four votes sent right after joining waits a second for its turn.
const REFUSED_BY_MS: u64 = 1500;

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

/// A member's signing key: Ed25519, or the ECDSA P-256 fallback. Cloned
/// when a test opens a second connection under the same key.
#[derive(Clone)]
enum Signer {
    Ed(ed25519_dalek::SigningKey),
    P256(p256::ecdsa::SigningKey),
}

impl Signer {
    fn ed() -> Signer {
        Signer::Ed(ed25519_dalek::SigningKey::from_bytes(&rand32()))
    }

    fn p256() -> Signer {
        loop {
            if let Ok(k) = p256::ecdsa::SigningKey::from_slice(&rand32()) {
                return Signer::P256(k);
            }
        }
    }

    fn public(&self) -> Vec<u8> {
        match self {
            Signer::Ed(k) => k.verifying_key().to_bytes().to_vec(),
            Signer::P256(k) => k.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
        }
    }

    /// `high_s` turns a P-256 signature into its high-S twin, the form
    /// WebCrypto produces about half the time.
    fn sign(&self, msg: &[u8], high_s: bool) -> [u8; 64] {
        match self {
            Signer::Ed(k) => {
                use ed25519_dalek::Signer as _;
                k.sign(msg).to_bytes()
            }
            Signer::P256(k) => {
                use p256::ecdsa::signature::Signer as _;
                let s: p256::ecdsa::Signature = k.sign(msg);
                let mut out = [0u8; 64];
                out.copy_from_slice(&s.to_bytes());
                if high_s {
                    to_high_s(&mut out);
                }
                out
            }
        }
    }
}

/// Replace a low s with n - s, so the signature is the high-S one.
fn to_high_s(sig: &mut [u8; 64]) {
    let n = hex::decode("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551").unwrap();
    let s: [u8; 32] = sig[32..].try_into().unwrap();
    let mut neg = [0u8; 32];
    let mut borrow = 0i16;
    for ((out, &ni), &si) in neg.iter_mut().zip(&n).zip(&s).rev() {
        let d = i16::from(ni) - i16::from(si) - borrow;
        borrow = i16::from(d < 0);
        *out = (d + 256 * borrow) as u8;
    }
    if neg > s {
        sig[32..].copy_from_slice(&neg);
    }
}

struct Member {
    ws: Ws,
    id: [u8; 16],
    key: Signer,
}

async fn join(server: &str, k: &Keys, key: Signer) -> Member {
    join_with(server, k, key, json!({})).await
}

/// `join`, asking for what `caps` says as well.
async fn join_with(server: &str, k: &Keys, key: Signer, caps: Value) -> Member {
    join_on(connect(server, &k.hex).await, k, key, caps).await
}

/// `join`, over a connection the test made.
async fn join_over(stream: tokio::net::TcpStream, server: &str, k: &Keys, key: Signer) -> Member {
    let url = format!("{}/socket/{}", server.replacen("http://", "ws://", 1), k.hex);
    let stream = tokio_tungstenite::MaybeTlsStream::Plain(stream);
    let ws = tokio_tungstenite::client_async(url.into_client_request().unwrap(), stream).await.unwrap().0;
    join_on(ws, k, key, json!({})).await
}

async fn join_on(mut ws: Ws, k: &Keys, key: Signer, caps: Value) -> Member {
    let mut body = json!({
        "auth_key": B64.encode(k.auth),
        "pubkey": B64.encode(key.public()),
        "kx_pubkey": B64.encode(kx_pub()),
        "kx_sig": B64.encode([7u8; 64]),
    });
    body.as_object_mut().unwrap().extend(caps.as_object().unwrap().clone());
    ws.send(frame(&k.hex, 0x01, 0, body.to_string().as_bytes())).await.unwrap();
    let ack = json_body(&next_ft(&mut ws, 0x02).await);
    let id = B64.decode(ack["peer_id"].as_str().unwrap()).unwrap().try_into().unwrap();
    Member { ws, id, key }
}

/// Joins with `auth` and returns the JOIN_ACK, or the ERROR's code.
async fn try_join(server: &str, hex: &str, auth: [u8; 32]) -> Result<Value, u64> {
    let mut ws = connect(server, hex).await;
    let body = json!({"auth_key": B64.encode(auth), "pubkey": B64.encode(rand32())});
    ws.send(frame(hex, 0x01, 0, body.to_string().as_bytes())).await.unwrap();
    loop {
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timeout")
            .expect("closed")
            .unwrap();
        if let Message::Binary(b) = m {
            match b[3] {
                0x02 => return Ok(json_body(&b)),
                0x30 => return Err(json_body(&b)["code"].as_u64().unwrap()),
                _ => {}
            }
        }
    }
}

/// The target as the votes name it: the member's peer id and the digest of
/// the signing key it joined with.
fn named(m: &Member) -> Option<evict::Target> {
    Some(evict::Target { peer_id: m.id, key_digest: evict::key_digest(&m.key.public()) })
}

/// What a commit asks for, and the key the new verifier is the hash of.
struct Commit {
    request_id: [u8; 16],
    /// The room's root epoch when the request was made: what every vote
    /// signs. The commit's header carries the room's current epoch instead.
    root: u32,
    target: Option<evict::Target>,
    verifier: [u8; 32],
    /// Opens the commitment to `verifier` that the votes sign.
    opening: [u8; 32],
    salt: [u8; 16],
    config: Vec<u8>,
    new_auth: [u8; 32],
}

impl Commit {
    fn new(root: u32, target: Option<evict::Target>) -> Commit {
        let new_auth = rand32();
        Commit {
            request_id: rand16(),
            root,
            target,
            verifier: verifier(&new_auth),
            opening: rand32(),
            salt: rand16(),
            config: b"sealed-again".to_vec(),
            new_auth,
        }
    }

    fn body(&self, room: &[u8; 16], voters: &[(&Signer, [u8; 16])], high_s: bool) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&self.request_id);
        b.extend_from_slice(&self.target.map_or([0; 16], |t| t.peer_id));
        b.extend_from_slice(&self.target.map_or([0; 32], |t| t.key_digest));
        b.extend_from_slice(&self.verifier);
        b.extend_from_slice(&self.opening);
        b.extend_from_slice(&self.salt);
        b.extend_from_slice(&(self.config.len() as u32).to_be_bytes());
        b.extend_from_slice(&self.config);
        b.push(voters.len() as u8);
        let commitment = evict::way_commitment(room, &self.verifier, &self.opening);
        for (key, voter) in voters {
            let msg = evict::statement(room, &self.request_id, self.root, self.target.as_ref(), voter, &commitment);
            b.extend_from_slice(voter);
            b.push(64);
            b.extend_from_slice(&key.sign(&msg, high_s));
        }
        b.extend_from_slice(b"opaque tail");
        b
    }

    /// Where the first vote's signature starts in `body`: 148 bytes of ids,
    /// the target's key digest, verifier, opening, salt and config length, then the
    /// config, the count, the voter and the signature's length.
    fn first_sig_at(&self) -> usize {
        148 + self.config.len() + 1 + 16 + 1
    }
}

/// The room did not move: nothing was relayed to `sender`, and the old key
/// still opens it at epoch 0.
async fn assert_refused(server: &str, k: &Keys, sender: &mut Member) {
    assert!(frames_of(&mut sender.ws, 0x23, REFUSED_BY_MS).await.is_empty(), "a refused commit was relayed");
    let ack = try_join(server, &k.hex, k.auth).await.expect("the old key still opens the room");
    assert_eq!(ack["epoch"], 0);
    assert_eq!(ack["root_epoch"], 0);
}

/// A vote as the pages run it: `m` sends its EVICT_REQUEST, which the server
/// notes before relaying (the cohort the commit is counted against), and
/// each of `voters` answers once the request has reached it. Ends when `m`
/// has every answer, so the server has seen them all pass.
async fn vote(k: &Keys, m: &mut Member, voters: &mut [&mut Member], epoch: u32) {
    m.ws.send(frame(&k.hex, 0x24, epoch, b"sealed request")).await.unwrap();
    for v in voters {
        next_ft(&mut v.ws, 0x24).await;
        v.ws.send(frame(&k.hex, 0x25, epoch, b"sealed vote")).await.unwrap();
        next_ft(&mut m.ws, 0x25).await;
    }
}

/// `vote`, and then the commit.
async fn propose_and_commit(k: &Keys, m: &mut Member, voters: &mut [&mut Member], epoch: u32, body: &[u8]) {
    vote(k, m, voters, 0).await;
    m.ws.send(frame(&k.hex, 0x23, epoch, body)).await.unwrap();
}

#[tokio::test]
async fn a_commit_removes_the_target_and_swaps_the_way_in() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::p256()).await;
    let mut t = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b], 0, &body).await;

    // Everyone but the target gets it, the sender included, enveloped.
    let to_a = next_ft(&mut a.ws, 0x23).await;
    let to_b = next_ft(&mut b.ws, 0x23).await;
    assert_eq!(&to_a[32..48], &a.id);
    assert_eq!(&to_a[48..], &body[..]);
    assert_eq!(to_a, to_b);
    // The target is told why and closed with 4014, and the others see it leave
    // with that reason.
    assert_eq!(json_body(&next_ft(&mut t.ws, 0x30).await)["code"], 4014);
    assert_eq!(close_code(&mut t.ws).await, 4014);
    assert_eq!(json_body(&next_ft(&mut b.ws, 0x08).await)["reason"], 4014);

    // The old key is refused like a wrong one; the new key opens the room at
    // the new root, with the new salt and config.
    assert_eq!(try_join(&s, &k.hex, k.auth).await.unwrap_err(), 4001);
    let ack = try_join(&s, &k.hex, c.new_auth).await.unwrap();
    assert_eq!(ack["epoch"], 1);
    assert_eq!(ack["root_epoch"], 1);
    assert_eq!(ack["kdf"]["salt"], B64.encode(c.salt));
    assert_eq!(ack["config_blob"], B64.encode(&c.config));
}

/// The reason is the last thing a removed member is sent, so on a slow link it
/// is still in the kernel, behind their backlog, when the server is done with
/// them. They go on typing meanwhile, since their page doesn't know yet, and a
/// socket closed with that unread was reset and took the reason with it.
#[tokio::test]
async fn a_removed_member_on_a_slow_link_who_goes_on_typing_is_still_told_why() {
    use runa_server::bifrost::serve;
    // Through the server's own accept loop, which is what ends the socket.
    let c = cfg();
    let listener = serve::bind_listener("127.0.0.1:0".parse().unwrap(), c.socket_recv_buffer, c.socket_send_buffer).unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = serve::HttpLimits::from_config(&c);
    tokio::spawn(serve::serve(listener, build_router(runa_server::AppState::new(c)), limits, std::future::pending()));
    let s = format!("http://{addr}");
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::p256()).await;
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    let mut t = join_over(sock.connect(addr).await.unwrap(), &s, &k, Signer::ed()).await;
    // More than the member's own side takes unread (about 320 KB on macOS).
    let edits = if cfg!(target_os = "macos") { 64 } else { 5 };
    for _ in 0..edits {
        a.ws.send(frame(&k.hex, 0x03, 0, &[7u8; 5 * 1024])).await.unwrap();
    }
    let c = Commit::new(0, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b], 0, &body).await;
    for _ in 0..4 {
        let _ = t.ws.send(frame(&k.hex, 0x03, 0, &[1u8; 1024])).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The server has let them go; what they were sent is still on its way.
    assert_eq!(json_body(&next_ft(&mut b.ws, 0x08).await)["reason"], 4014);
    let mut seen = 0;
    loop {
        match tokio::time::timeout(Duration::from_secs(5), t.ws.next()).await.unwrap() {
            Some(Ok(Message::Binary(f))) if f[3] == 0x03 => seen += 1,
            Some(Ok(Message::Binary(f))) if f[3] == 0x30 => break assert_eq!(json_body(&f)["code"], 4014),
            Some(Ok(_)) => {}
            end => panic!("cut off after {seen} edits: {end:?}"),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(seen, edits, "the edits sent before the removal arrive first");
    assert_eq!(close_code(&mut t.ws).await, 4014);
}

#[tokio::test]
async fn a_link_change_names_nobody_and_closes_nobody() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, None);
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b], 0, &body).await;
    next_ft(&mut a.ws, 0x23).await;
    next_ft(&mut b.ws, 0x23).await;
    assert!(frames_of(&mut b.ws, 0x08, 300).await.is_empty(), "nobody was closed");
    assert_eq!(try_join(&s, &k.hex, k.auth).await.unwrap_err(), 4001);
    assert_eq!(try_join(&s, &k.hex, c.new_auth).await.unwrap()["root_epoch"], 1);
}

/// second audit SC-1. Everything in the log when the link changes is sealed
/// under a key the new link does not give. JOIN_ACK and PONG say so until a
/// snapshot under the new root covers it, and any member may send that one:
/// here the elected member never does.
#[tokio::test]
async fn the_server_says_when_the_new_link_would_miss_text_and_takes_the_missing_snapshot_from_any_member() {
    async fn pong(k: &Keys, m: &mut Member) -> bool {
        m.ws.send(frame(&k.hex, 0x17, 0, b"{}")).await.unwrap();
        json_body(&next_ft(&mut m.ws, 0x18).await)["older_root"].as_bool().expect("PONG says it")
    }
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join_with(&s, &k, Signer::ed(), json!({"heartbeat": true})).await;
    a.ws.send(frame(&k.hex, 0x03, 0, b"sealed edit")).await.unwrap();
    next_ft(&mut b.ws, 0x03).await;
    assert!(!pong(&k, &mut b).await);
    assert_eq!(try_join(&s, &k.hex, k.auth).await.unwrap()["older_root"], false);

    let c = Commit::new(0, None);
    vote(&k, &mut a, &mut [&mut b], 0).await;
    a.ws.send(frame(&k.hex, 0x23, 0, &c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false))).await.unwrap();
    next_ft(&mut b.ws, 0x23).await;
    assert!(pong(&k, &mut b).await);
    assert_eq!(try_join(&s, &k.hex, c.new_auth).await.unwrap()["older_root"], true);

    let snapshot = |covers: u64| frame(&k.hex, 0x21, 1, &[covers.to_be_bytes().as_slice(), b"sealed state"].concat());
    // One that leaves some of it out is the elected member's to send, and its
    // refusal comes before the PONG for a PING sent after it.
    b.ws.send(snapshot(0)).await.unwrap();
    b.ws.send(frame(&k.hex, 0x17, 0, b"{}")).await.unwrap();
    let mut order = Vec::new();
    while order.len() < 2 {
        let f = match b.ws.next().await.unwrap().unwrap() {
            Message::Binary(f) => f,
            _ => continue,
        };
        if [0x18, 0x30].contains(&f[3]) {
            order.push(f[3]);
        }
    }
    assert_eq!(order, [0x30, 0x18]);
    b.ws.send(snapshot(1)).await.unwrap();
    assert!(!pong(&k, &mut b).await);
    next_ft(&mut a.ws, 0x21).await;
    let ack = try_join(&s, &k.hex, c.new_auth).await.unwrap();
    assert_eq!((&ack["older_root"], &ack["base_index"]), (&json!(false), &json!(1)));
}

#[tokio::test]
async fn metadata_and_name_resolution_serve_the_new_salt() {
    let s = spawn(cfg()).await;
    let k = create_named(&s, "tin-harbour-7f3a").await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, None);
    let body = c.body(&k.id, &[(&a.key, a.id)], false);
    propose_and_commit(&k, &mut a, &mut [], 0, &body).await;
    next_ft(&mut a.ws, 0x23).await;

    let client = reqwest::Client::new();
    let resolved: Value = client
        .post(format!("{s}/api/names/resolve"))
        .json(&json!({ "name": "tin-harbour-7f3a" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resolved["kdf"]["salt"], B64.encode(c.salt));
    let meta: Value = client.get(format!("{s}/api/meta/id/{}", k.hex)).send().await.unwrap().json().await.unwrap();
    assert_eq!(meta["kdf"]["salt"], B64.encode(c.salt));
}

#[tokio::test]
async fn a_high_s_p256_vote_is_accepted() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::p256()).await;
    let mut b = join(&s, &k, Signer::p256()).await;
    let t = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], true);
    propose_and_commit(&k, &mut a, &mut [&mut b], 0, &body).await;
    next_ft(&mut a.ws, 0x23).await;
    next_ft(&mut b.ws, 0x23).await;
}

#[tokio::test]
async fn a_bad_signature_is_refused() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, named(&t));
    let mut body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    body[c.first_sig_at()] ^= 1;
    propose_and_commit(&k, &mut a, &mut [&mut b], 0, &body).await;
    assert_refused(&s, &k, &mut a).await;
}

/// second audit SC-4. The votes sign a commitment to the new verifier, and
/// the commit opens it. One that names another verifier, or another opening,
/// than the one people approved is refused.
#[tokio::test]
async fn a_commit_that_opens_to_another_way_in_than_the_votes_signed_is_refused() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, None);
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    vote(&k, &mut a, &mut [&mut b], 0).await;
    for at in [64, 96] {
        let mut swapped = body.clone();
        swapped[at..at + 32].copy_from_slice(&rand32());
        a.ws.send(frame(&k.hex, 0x23, 0, &swapped)).await.unwrap();
        assert_refused(&s, &k, &mut a).await;
    }
    a.ws.send(frame(&k.hex, 0x23, 0, &body)).await.unwrap();
    next_ft(&mut b.ws, 0x23).await;
}

#[tokio::test]
async fn the_target_cannot_vote() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let mut t = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id), (&t.key, t.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b, &mut t], 0, &body).await;
    assert_refused(&s, &k, &mut a).await;
}

/// The target is every connection holding its key, not only the one named:
/// the server knows the key from the digest every vote signs.
#[tokio::test]
async fn the_targets_other_connections_are_closed_and_do_not_hold_the_vote_down() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    // The target's older connection, still open, and the one a names.
    let key = Signer::p256();
    let mut t0 = join(&s, &k, key.clone()).await;
    let mut t = join(&s, &k, key).await;
    let c = Commit::new(0, named(&t));
    // Counted, t0 would have to vote too, and the target cannot.
    let body = c.body(&k.id, &[(&a.key, a.id)], false);
    propose_and_commit(&k, &mut a, &mut [], 0, &body).await;
    assert_eq!(&next_ft(&mut a.ws, 0x23).await[48..], &body[..]);
    for ws in [&mut t0.ws, &mut t.ws] {
        assert_eq!(json_body(&next_ft(ws, 0x30).await)["code"], 4014);
        assert_eq!(close_code(ws).await, 4014);
    }
    assert_eq!(try_join(&s, &k.hex, c.new_auth).await.unwrap()["root_epoch"], 1);
}

#[tokio::test]
async fn a_connection_under_the_targets_key_cannot_vote() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let key = Signer::ed();
    let t = join(&s, &k, key.clone()).await;
    let mut t2 = join(&s, &k, key).await;
    let c = Commit::new(0, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id), (&t2.key, t2.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b, &mut t2], 0, &body).await;
    assert_refused(&s, &k, &mut a).await;
}

#[tokio::test]
async fn votes_naming_a_key_the_target_does_not_hold_are_refused() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    let wrong = Some(evict::Target { peer_id: t.id, key_digest: evict::key_digest(&Signer::ed().public()) });
    let c = Commit::new(0, wrong);
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b], 0, &body).await;
    assert_refused(&s, &k, &mut a).await;
}

#[tokio::test]
async fn a_voter_counts_once() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let _b = join(&s, &k, Signer::ed()).await;
    let _c = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id), (&a.key, a.id)], false);
    propose_and_commit(&k, &mut a, &mut [], 0, &body).await;
    assert_refused(&s, &k, &mut a).await;
}

#[tokio::test]
async fn one_of_three_others_is_not_enough() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let _b = join(&s, &k, Signer::ed()).await;
    let _c = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id)], false);
    propose_and_commit(&k, &mut a, &mut [], 0, &body).await;
    assert_refused(&s, &k, &mut a).await;
}

#[tokio::test]
async fn votes_for_another_epoch_are_refused() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(1, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b], 1, &body).await;
    assert_refused(&s, &k, &mut a).await;
}

/// Decided 2026-11-06: a target that has left (or reconnected under a new peer
/// id) does not stop the commit. The room re-roots, nobody is closed, and the
/// old key stops working.
#[tokio::test]
async fn a_target_that_has_left_is_still_removed() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    let gone = named(&t);
    drop(t);
    // Wait until the room has seen it go, so the commit meets a room without it.
    next_ft(&mut b.ws, 0x08).await;
    let c = Commit::new(0, gone);
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b], 0, &body).await;
    assert_eq!(&next_ft(&mut a.ws, 0x23).await[48..], &body[..]);
    assert_eq!(&next_ft(&mut b.ws, 0x23).await[48..], &body[..]);
    assert!(frames_of(&mut b.ws, 0x08, 300).await.is_empty(), "nobody else was closed");
    assert_eq!(try_join(&s, &k.hex, k.auth).await.unwrap_err(), 4001);
    let ack = try_join(&s, &k.hex, c.new_auth).await.unwrap();
    assert_eq!(ack["epoch"], 1);
    assert_eq!(ack["root_epoch"], 1);
}

#[tokio::test]
async fn garbage_in_the_clear_part_is_dropped() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    propose_and_commit(&k, &mut a, &mut [], 0, b"not a commit").await;
    assert_refused(&s, &k, &mut a).await;
}

#[tokio::test]
async fn connections_opened_after_the_request_do_not_hold_the_vote_down() {
    let s = spawn(runa_server::config::Config {
        auth_attempts_per_room_per_min: 100,
        auth_attempts_per_ip_per_min: 100,
        max_conns_per_ip: 64,
        ..cfg()
    })
    .await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    // The server notes the request before relaying it, so once b has it the
    // cohort is fixed.
    vote(&k, &mut a, &mut [&mut b], 0).await;
    // The target opens three more connections with the old link. Counted,
    // each of them would have to vote too.
    let mut extra = Vec::new();
    for _ in 0..3 {
        extra.push(join(&s, &k, Signer::ed()).await);
    }
    let c = Commit::new(0, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    a.ws.send(frame(&k.hex, 0x23, 0, &body)).await.unwrap();
    assert_eq!(&next_ft(&mut a.ws, 0x23).await[48..], &body[..]);
    assert_eq!(try_join(&s, &k.hex, c.new_auth).await.unwrap()["root_epoch"], 1);
    drop(extra);
}

/// second audit SC-3 and SR-1. Someone being removed sees the request go by and
/// opens a second connection with the old link. It was neither asked nor given
/// the new link, and it used to stay in the room with a member's powers: it
/// blocked every later vote, and with one key step that wraps for nobody it
/// put the members out for a moment and changed the link on its own approval.
/// Now the commit closes it, and nothing it had on the way lands after.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_opened_during_the_vote_is_closed_by_the_commit_and_can_do_nothing_after_it() {
    let (s, state) = spawn_with_state(runa_server::config::Config { epoch_min_interval: Duration::ZERO, ..cfg() }).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    vote(&k, &mut a, &mut [&mut b], 0).await;
    let mut late = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, named(&t));
    a.ws.send(frame(&k.hex, 0x23, 0, &c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false))).await.unwrap();
    next_ft(&mut b.ws, 0x23).await;

    // On its way before it has read that it is out: a step that wraps for
    // nobody, its own link change with its own approval, and a purge ack.
    let mine = Commit::new(1, None);
    for f in [
        frame(&k.hex, 0x20, 2, b"a step that wraps for nobody"),
        frame(&k.hex, 0x24, 1, b"sealed request"),
        frame(&k.hex, 0x23, 1, &mine.body(&k.id, &[(&late.key, late.id)], false)),
        frame(&k.hex, 0x14, 0, br#"{"request_id":"consensus"}"#),
    ] {
        let _ = late.ws.send(f).await;
    }
    // Its first frame of either kind is the error: the commit, which names
    // the new verifier and salt, is not shown to it.
    let told = loop {
        let m = tokio::time::timeout(Duration::from_secs(5), late.ws.next()).await.expect("it was told nothing").expect("closed").unwrap();
        if let Message::Binary(f) = m {
            assert_ne!(f[3], 0x23, "the commit was sent to a connection that was not asked");
            if f[3] == 0x30 {
                break json_body(&f)["code"].clone();
            }
        }
    };
    assert_eq!(told, 4017);
    assert_eq!(close_code(&mut late.ws).await, 4017);

    let room = state.rooms.get(&k.id).expect("the room is still there");
    assert_eq!((room.epoch(), room.root_epoch()), (1, 1), "something it sent moved the room");
    assert_eq!(room.peer_count(), 2);
    let seen = frames_of(&mut b.ws, 0x08, 300).await;
    assert!(seen.iter().any(|f| json_body(f)["reason"] == 4017 && json_body(f)["peer_id"] == B64.encode(late.id)));
    assert_eq!(try_join(&s, &k.hex, mine.new_auth).await.unwrap_err(), 4001);
    assert_eq!(try_join(&s, &k.hex, c.new_auth).await.unwrap()["root_epoch"], 1);

    // And the members can go on deciding things without it.
    let again = Commit::new(1, None);
    let body = again.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    a.ws.send(frame(&k.hex, 0x24, 1, b"sealed request")).await.unwrap();
    next_ft(&mut b.ws, 0x24).await;
    b.ws.send(frame(&k.hex, 0x25, 1, b"sealed vote")).await.unwrap();
    while next_ft(&mut a.ws, 0x25).await[32..48] != b.id {}
    a.ws.send(frame(&k.hex, 0x23, 1, &body)).await.unwrap();
    next_ft(&mut b.ws, 0x23).await;
    assert_eq!(room.root_epoch(), 2);
}

#[tokio::test]
async fn a_commit_without_its_senders_request_is_refused() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let mut t = join(&s, &k, Signer::ed()).await;
    // Only the target asks; that opens nothing for a.
    t.ws.send(frame(&k.hex, 0x24, 0, b"sealed request")).await.unwrap();
    next_ft(&mut b.ws, 0x24).await;
    let c = Commit::new(0, named(&t));
    a.ws.send(frame(&k.hex, 0x23, 0, &c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false))).await.unwrap();
    assert_refused(&s, &k, &mut a).await;
}

enum Outcome {
    Committed,
    Removed,
}

async fn outcome(ws: &mut Ws) -> Outcome {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timeout")
            .expect("closed")
            .unwrap();
        if let Message::Binary(b) = m {
            if b[3] == 0x23 {
                return Outcome::Committed;
            }
            if b[3] == 0x30 && json_body(&b)["code"] == 4014 {
                return Outcome::Removed;
            }
        }
    }
}

#[tokio::test]
async fn in_a_room_of_two_the_first_commit_wins() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let remove_b = Commit::new(0, named(&b));
    let remove_a = Commit::new(0, named(&a));
    let fa = frame(&k.hex, 0x23, 0, &remove_b.body(&k.id, &[(&a.key, a.id)], false));
    let fb = frame(&k.hex, 0x23, 0, &remove_a.body(&k.id, &[(&b.key, b.id)], false));
    // Both ask first, as proposers do; then both commits race.
    a.ws.send(frame(&k.hex, 0x24, 0, b"sealed request")).await.unwrap();
    b.ws.send(frame(&k.hex, 0x24, 0, b"sealed request")).await.unwrap();
    next_ft(&mut a.ws, 0x24).await;
    next_ft(&mut b.ws, 0x24).await;
    let (ra, rb) = tokio::join!(a.ws.send(fa), b.ws.send(fb));
    ra.unwrap();
    rb.unwrap();
    let (oa, ob) = (outcome(&mut a.ws).await, outcome(&mut b.ws).await);
    assert!(
        matches!((oa, ob), (Outcome::Committed, Outcome::Removed) | (Outcome::Removed, Outcome::Committed)),
        "exactly one of the two must win"
    );
}

#[tokio::test]
async fn evict_frames_are_relayed_to_the_others_and_held_to_the_epoch() {
    let s = spawn(runa_server::config::Config {
        epoch_overlap: Duration::from_millis(1),
        epoch_min_interval: Duration::ZERO,
        ..cfg()
    })
    .await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    for ft in [0x24u8, 0x25, 0x26] {
        a.ws.send(frame(&k.hex, ft, 0, b"sealed")).await.unwrap();
        let got = next_ft(&mut b.ws, ft).await;
        assert_eq!(&got[32..48], &a.id);
        assert_eq!(&got[48..], b"sealed");
    }
    assert!(frames_of(&mut a.ws, 0x24, 300).await.is_empty(), "the sender does not get its own");

    // After a step and the overlap, a vote from the old epoch is refused.
    a.ws.send(frame(&k.hex, 0x20, 1, b"step")).await.unwrap();
    next_ft(&mut b.ws, 0x20).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    b.ws.send(frame(&k.hex, 0x25, 0, b"late-vote")).await.unwrap();
    assert_eq!(json_body(&next_ft(&mut b.ws, 0x30).await)["code"], 4006);
}

/// A smoke test on the runtime the server runs in production: several worker
/// threads, the target writing without pause across the commit. Whatever it
/// got in before the commit was applied is relayed, and nothing after it is.
/// The deterministic tests for this rule are in `bifrost::closing_sender_tests`
/// and `runar::room::evict_tests`; this one checks the wiring end to end.
///
/// It cannot pass with nothing tested. The rate limits are raised so the
/// flood cannot get the target closed for flooding before the commit; the
/// commit goes out only once b has seen the flood arrive; and b must see the
/// target leave with reason 4014 after the commit, which is only true if the
/// target was still connected when the commit was applied.
///
/// The target never reads, but its writer is not what is exercised here: the
/// writer runs in the same `select!` as the reader, so a writer stuck sending
/// stops the reader too, and a reader that keeps going past a stalled writer
/// cannot happen in this loop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_a_removed_connection_sends_after_the_commit_is_relayed() {
    let s = spawn(runa_server::config::Config {
        frames_per_conn_per_sec: 10_000_000,
        bytes_per_conn_per_sec: 1 << 30,
        ..cfg()
    })
    .await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    let t_id = t.id;
    let c = Commit::new(0, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    vote(&k, &mut a, &mut [&mut b], 0).await;
    let (flowing_tx, flowing_rx) = tokio::sync::oneshot::channel::<()>();
    // b reads from the start, so the flood never fills its queue.
    let collector = tokio::spawn(async move {
        let mut flowing = Some(flowing_tx);
        let mut seen: Vec<Vec<u8>> = Vec::new();
        let mut until = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut left = false;
        // Read until the target's departure has been announced, then a little
        // longer for anything still in flight.
        while let Ok(Some(Ok(m))) = tokio::time::timeout_at(until, b.ws.next()).await {
            if let Message::Binary(f) = m {
                if f[3] == 0x03 {
                    if let Some(tx) = flowing.take() {
                        let _ = tx.send(());
                    }
                }
                if f[3] == 0x08 && !left {
                    left = true;
                    until = tokio::time::Instant::now() + Duration::from_millis(500);
                }
                seen.push(f.to_vec());
            }
        }
        seen
    });
    let hex = k.hex.clone();
    let mut tws = t.ws;
    // Paced, not as fast as the socket takes it: a flood that outruns b's
    // reader fills b's outbound queue, the server drops b, and the commit is
    // then refused because a voter has gone. That is a different rule from
    // the one this test is about, and on a slow machine it happened.
    let writer = tokio::spawn(async move {
        for _ in 0..20_000 {
            for ft in [0x03u8, 0x06, 0x24] {
                if tws.send(frame(&hex, ft, 0, b"late")).await.is_err() {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });
    tokio::time::timeout(Duration::from_secs(5), flowing_rx)
        .await
        .expect("the target's flood never reached b")
        .unwrap();
    a.ws.send(frame(&k.hex, 0x23, 0, &body)).await.unwrap();
    let seen = collector.await.unwrap();
    writer.abort();
    let commit_at = seen.iter().position(|f| f[3] == 0x23).unwrap_or_else(|| {
        let kinds: Vec<u8> = seen.iter().map(|f| f[3]).filter(|t| ![0x03, 0x06, 0x24].contains(t)).collect();
        panic!("b never got the commit; besides the flood it saw frame types {kinds:?} in {} frames", seen.len())
    });
    let leave_at = seen
        .iter()
        .position(|f| f[3] == 0x08 && json_body(f)["peer_id"] == B64.encode(t_id))
        .expect("b never saw the target leave");
    assert!(leave_at > commit_at, "the target left before the commit, so nothing was tested");
    assert_eq!(json_body(&seen[leave_at])["reason"], 4014, "the target left for another reason, so nothing was tested");
    assert!(seen[..commit_at].iter().any(|f| f[3] == 0x03), "the flood was live before the commit");
    let late: Vec<u8> = seen[commit_at..]
        .iter()
        .map(|f| f[3])
        .filter(|t| [0x03, 0x06, 0x24].contains(t))
        .collect();
    assert!(late.is_empty(), "frames from a removed connection were relayed after the commit: {late:?}");
}

/// The commit arm's own refusals (review I-3): the config blob limit, an
/// implausible verifier, and a voter who is not connected.
/// The two other members come back with the rest, so their connections stay
/// open until the test ends. Dropped here, they could leave before the server
/// read the commit, and it would then be refused for a voter that had gone,
/// whatever the size of the config.
async fn commit_with_config(len: usize) -> (String, Keys, Member, Commit, (Member, Member)) {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    let mut c = Commit::new(0, named(&t));
    c.config = vec![0x5A; len];
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b], 0, &body).await;
    (s, k, a, c, (b, t))
}

#[tokio::test]
async fn a_config_blob_one_byte_over_the_limit_is_refused() {
    let (s, k, mut a, _, _others) = commit_with_config(4097).await;
    assert_refused(&s, &k, &mut a).await;
}

#[tokio::test]
async fn a_config_blob_at_the_limit_is_accepted() {
    let (s, k, mut a, c, _others) = commit_with_config(4096).await;
    next_ft(&mut a.ws, 0x23).await;
    let ack = try_join(&s, &k.hex, c.new_auth).await.unwrap();
    assert_eq!(ack["root_epoch"], 1);
    assert_eq!(ack["config_blob"], B64.encode(&c.config));
}

#[tokio::test]
async fn an_implausible_new_verifier_is_refused() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    // Every vote signs this verifier, so the signatures are good and only the
    // verifier itself is wrong: nobody could ever present a key it accepts.
    let mut c = Commit::new(0, named(&t));
    c.verifier = [0u8; 32];
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b], 0, &body).await;
    assert_refused(&s, &k, &mut a).await;
}

#[tokio::test]
async fn a_vote_from_someone_no_longer_connected_is_refused() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let b = join(&s, &k, Signer::ed()).await;
    let mut c_member = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    vote(&k, &mut a, &mut [&mut c_member], 0).await;
    let b_key = b.key.clone();
    let b_id = b.id;
    drop(b);
    // Wait until the room has seen b go.
    let left = next_ft(&mut a.ws, 0x08).await;
    assert_eq!(json_body(&left)["peer_id"], B64.encode(b_id));
    // a and c are everyone still here other than the target, so b's vote is
    // the only thing wrong with this commit.
    let c = Commit::new(0, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id), (&b_key, b_id), (&c_member.key, c_member.id)], false);
    a.ws.send(frame(&k.hex, 0x23, 0, &body)).await.unwrap();
    assert!(frames_of(&mut a.ws, 0x23, REFUSED_BY_MS).await.is_empty(), "a commit with an absent voter was applied");
    let without_b = c.body(&k.id, &[(&a.key, a.id), (&c_member.key, c_member.id)], false);
    a.ws.send(frame(&k.hex, 0x23, 0, &without_b)).await.unwrap();
    assert_eq!(&next_ft(&mut a.ws, 0x23).await[48..], &without_b[..]);
}

/// The server requires every member of the cohort, as each member's tab does
/// (amendment K): one of two others is not enough.
#[tokio::test]
async fn one_vote_of_two_others_is_not_enough() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, named(&t));
    let one = c.body(&k.id, &[(&a.key, a.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b], 0, &one).await;
    assert!(frames_of(&mut a.ws, 0x23, REFUSED_BY_MS).await.is_empty(), "one vote of two others was taken");
    // Both of the two is enough, so the room was otherwise ready to commit.
    let both = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    a.ws.send(frame(&k.hex, 0x23, 0, &both)).await.unwrap();
    assert_eq!(&next_ft(&mut a.ws, 0x23).await[48..], &both[..]);
}

/// Two of three others was a majority, which the server used to take. It now
/// requires everyone the request was put to (S2).
#[tokio::test]
async fn two_votes_of_three_others_are_not_enough() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let mut c_member = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, named(&t));
    let two = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b, &mut c_member], 0, &two).await;
    assert!(frames_of(&mut a.ws, 0x23, REFUSED_BY_MS).await.is_empty(), "two votes of three others were taken");
    let all = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id), (&c_member.key, c_member.id)], false);
    a.ws.send(frame(&k.hex, 0x23, 0, &all)).await.unwrap();
    assert_eq!(&next_ft(&mut a.ws, 0x23).await[48..], &all[..]);
}

/// A connection opened after the request passed is outside the cohort: its
/// vote is refused even when everyone inside it voted too.
#[tokio::test]
async fn a_vote_from_outside_the_cohort_is_refused() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    vote(&k, &mut a, &mut [&mut b], 0).await;
    let late = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, named(&t));
    let with_late = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id), (&late.key, late.id)], false);
    a.ws.send(frame(&k.hex, 0x23, 0, &with_late)).await.unwrap();
    assert!(frames_of(&mut a.ws, 0x23, REFUSED_BY_MS).await.is_empty(), "a vote from outside the cohort was taken");
    let cohort = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    a.ws.send(frame(&k.hex, 0x23, 0, &cohort)).await.unwrap();
    assert_eq!(&next_ft(&mut a.ws, 0x23).await[48..], &cohort[..]);
}

/// A member of the cohort who has disconnected no longer has to vote.
#[tokio::test]
async fn a_member_who_has_left_is_no_longer_required() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let gone = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    vote(&k, &mut a, &mut [&mut b], 0).await;
    let gone_id = gone.id;
    drop(gone);
    let left = next_ft(&mut a.ws, 0x08).await;
    assert_eq!(json_body(&left)["peer_id"], B64.encode(gone_id));
    let c = Commit::new(0, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    a.ws.send(frame(&k.hex, 0x23, 0, &body)).await.unwrap();
    assert_eq!(&next_ft(&mut a.ws, 0x23).await[48..], &body[..]);
}

/// Review C1 and H1. The person being removed sees the vote start and steps
/// the room's key. The server holds key changes while the request is open, so
/// the step is dropped, and the commit at the same epoch is applied.
#[tokio::test]
async fn a_step_during_the_vote_is_held_and_the_vote_goes_on() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let mut t = join(&s, &k, Signer::ed()).await;
    vote(&k, &mut a, &mut [&mut b], 0).await;
    next_ft(&mut t.ws, 0x24).await;
    t.ws.send(frame(&k.hex, 0x20, 1, b"step")).await.unwrap();
    assert!(frames_of(&mut a.ws, 0x20, 400).await.is_empty(), "a step was relayed while a request was open");
    assert!(frames_of(&mut b.ws, 0x20, 50).await.is_empty(), "a step was relayed while a request was open");
    let c = Commit::new(0, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    a.ws.send(frame(&k.hex, 0x23, 0, &body)).await.unwrap();
    assert_eq!(&next_ft(&mut a.ws, 0x23).await[48..], &body[..]);
    assert_eq!(&next_ft(&mut b.ws, 0x23).await[48..], &body[..]);
    assert_eq!(json_body(&next_ft(&mut t.ws, 0x30).await)["code"], 4014);
    let ack = try_join(&s, &k.hex, c.new_auth).await.unwrap();
    assert_eq!(ack["epoch"], 1);
    assert_eq!(ack["root_epoch"], 1);
}

/// After a step, a commit whose header still names the epoch before it is
/// dropped; the same votes under the new epoch's header are applied. The step
/// lands before the request: once the request is open, no step would.
#[tokio::test]
async fn a_commit_whose_header_names_the_epoch_before_a_step_is_dropped() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    b.ws.send(frame(&k.hex, 0x20, 1, b"step")).await.unwrap();
    next_ft(&mut a.ws, 0x20).await;
    vote(&k, &mut a, &mut [&mut b], 1).await;
    let c = Commit::new(0, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    a.ws.send(frame(&k.hex, 0x23, 0, &body)).await.unwrap();
    assert!(frames_of(&mut a.ws, 0x23, REFUSED_BY_MS).await.is_empty(), "a commit for the epoch the room left was applied");
    a.ws.send(frame(&k.hex, 0x23, 1, &body)).await.unwrap();
    assert_eq!(&next_ft(&mut a.ws, 0x23).await[48..], &body[..]);
}

/// After a re-root, votes that name the root before it are refused, whatever
/// epoch the header names. Votes that name the new root are applied after a
/// step too.
#[tokio::test]
async fn votes_naming_a_root_the_room_has_left_are_refused() {
    let s = spawn(runa_server::config::Config { epoch_min_interval: Duration::ZERO, ..cfg() }).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    // A link change moves the room to epoch 1 and makes it the root.
    let first = Commit::new(0, None);
    let first_body = first.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b], 0, &first_body).await;
    next_ft(&mut a.ws, 0x23).await;
    next_ft(&mut b.ws, 0x23).await;
    // A step to epoch 2, then a new request at that epoch.
    b.ws.send(frame(&k.hex, 0x20, 2, b"step")).await.unwrap();
    next_ft(&mut a.ws, 0x20).await;
    vote(&k, &mut a, &mut [&mut b], 2).await;
    let old_root = Commit::new(0, None);
    a.ws.send(frame(&k.hex, 0x23, 2, &old_root.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false)))
        .await
        .unwrap();
    assert!(frames_of(&mut a.ws, 0x23, REFUSED_BY_MS).await.is_empty(), "votes naming the old root were taken");
    let new_root = Commit::new(1, None);
    let body = new_root.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    a.ws.send(frame(&k.hex, 0x23, 2, &body)).await.unwrap();
    assert_eq!(&next_ft(&mut a.ws, 0x23).await[48..], &body[..]);
    let ack = try_join(&s, &k.hex, new_root.new_auth).await.unwrap();
    assert_eq!((ack["epoch"].as_u64(), ack["root_epoch"].as_u64()), (Some(3), Some(3)));
}

/// Review I1. A member lists itself 32 times, each with a valid signature.
/// The cheap checks refuse it before a single signature is verified. The
/// count comes from the room, not from a clock.
#[tokio::test]
async fn a_commit_listing_one_voter_many_times_is_refused_before_any_signature_is_checked() {
    let (s, state) = spawn_with_state(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::p256()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    let room = state.rooms.get(&k.id).expect("the room exists");
    let c = Commit::new(0, named(&t));
    let selves: Vec<(&Signer, [u8; 16])> = (0..32).map(|_| (&a.key, a.id)).collect();
    let repeated = c.body(&k.id, &selves, false);
    propose_and_commit(&k, &mut a, &mut [&mut b], 0, &repeated).await;
    assert!(frames_of(&mut a.ws, 0x23, REFUSED_BY_MS).await.is_empty(), "the repeated voter was taken");
    assert_eq!(room.vote_checks(), 0, "signatures were verified for a commit the cheap checks refuse");
    // The control: an honest commit is verified, one signature per voter.
    let honest = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    a.ws.send(frame(&k.hex, 0x23, 0, &honest)).await.unwrap();
    assert_eq!(&next_ft(&mut a.ws, 0x23).await[48..], &honest[..]);
    assert_eq!(room.vote_checks(), 2);
}

// ── T1 · after a commit the members who stayed hold the newest ticket ─────

const RESTART_KEY: [u8; 32] = [0x42; 32];

fn keyed() -> runa_server::config::Config {
    runa_server::config::Config { restart_key: Some(runa_server::runar::ticket::RestartKey(RESTART_KEY)), ..cfg() }
}

/// A ticket for room `id` whose way in is `auth`, issued `ago` seconds ago,
/// as the process before this one would have handed it out as it stopped.
fn earlier_ticket(id: [u8; 16], auth: &[u8; 32], ago: u64) -> String {
    use runa_server::runar::room::{unix_now, Room, RoomClass, Ttl, TtlKind};
    let room = Room::new(
        id,
        RoomClass::Unlisted,
        unix_now() - 600,
        Ttl { kind: TtlKind::IdlePeers, secs: 3600 },
        false,
        Some(verifier(auth)),
        65536,
        3,
        1,
        rand16(),
        None,
        1 << 20,
        5,
        8,
    );
    runa_server::runar::ticket::issue(&runa_server::runar::ticket::RestartKey(RESTART_KEY), &room, unix_now() - ago).unwrap()
}

async fn restore(server: &str, ticket: &str) -> u16 {
    reqwest::Client::new()
        .post(format!("{server}/api/rooms/restore"))
        .json(&json!({ "ticket": ticket }))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

fn ticket_of(frame: &[u8]) -> String {
    json_body(frame)["ticket"].as_str().unwrap().to_string()
}

fn ticket_body(ticket: &str) -> Value {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
    serde_json::from_slice(&B64U.decode(ticket.split_once('.').unwrap().0).unwrap()).unwrap()
}

/// A room a ticket brought back tells whoever joins how long it takes no
/// removal and no link change, so a page need not ask in vain. Any other room
/// leaves the field out.
#[tokio::test]
async fn a_join_in_a_rooms_first_minute_after_a_restart_is_told_how_long_no_removal_is_taken() {
    let room_id = rand16();
    let auth = rand32();
    let (server, _state) = spawn_with_state(keyed()).await;
    assert_eq!(restore(&server, &earlier_ticket(room_id, &auth, 30)).await, 201);
    let ack = try_join(&server, &hex::encode(room_id), auth).await.unwrap();
    let wait = ack["removal_wait_secs"].as_u64().expect("the wait is named");
    assert!((1..=60).contains(&wait), "{wait}");
    let k = create(&server).await;
    let ack = try_join(&server, &k.hex, k.auth).await.unwrap();
    assert!(ack.get("removal_wait_secs").is_none(), "{ack}");
}

/// Audit T1. A room brought back from a ticket can be removed from by a
/// member who still holds that ticket. If the process then stops (or
/// crashes) within the ticket's lifetime, the removed member's ticket used to
/// bring the room back under the way in they were removed from: nothing
/// newer existed after a crash, and members who missed the removal then
/// joined that room and sent it their copy. Now every remaining member is
/// handed a ticket for the room's new state as the commit lands, so the
/// newest ticket is theirs, and a ticket the room itself handed out does not
/// replace it while it is live.
///
/// The removal comes after the room's first minute, in which it takes none
/// (MR-1, below), so this test waits that minute out for real.
#[tokio::test]
async fn after_a_removal_in_a_carried_over_room_the_members_who_stayed_hold_the_newest_ticket() {
    let room_id = rand16();
    let room_hex = hex::encode(room_id);
    let old_auth = rand32();
    let t0 = earlier_ticket(room_id, &old_auth, 30);
    let (p2, p2_state) = spawn_with_state(keyed()).await;
    assert_eq!(restore(&p2, &t0).await, 201);
    let back_at = tokio::time::Instant::now();
    let k = Keys::new(&room_hex, old_auth);
    let mut a = join(&p2, &k, Signer::ed()).await;
    let mut b = join(&p2, &k, Signer::ed()).await;
    let mut gone = join(&p2, &k, Signer::ed()).await;

    let c = Commit::new(0, named(&gone));
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    propose_and_commit(&k, &mut a, &mut [], 0, &body).await;
    assert!(frames_of(&mut b.ws, 0x24, 400).await.is_empty(), "a request was relayed in the room's first minute");
    assert!(frames_of(&mut a.ws, 0x23, 50).await.is_empty(), "a commit was applied in the room's first minute");
    tokio::time::sleep_until(back_at + Duration::from_millis(60_500)).await;
    // The commit alone does not do: the request made in that minute opened
    // nothing.
    a.ws.send(frame(&k.hex, 0x23, 0, &body)).await.unwrap();
    assert!(frames_of(&mut a.ws, 0x23, REFUSED_BY_MS).await.is_empty(), "a request made in the first minute counted after it");
    propose_and_commit(&k, &mut a, &mut [&mut b], 0, &body).await;
    next_ft(&mut a.ws, 0x23).await;
    let to_a = next_ft(&mut a.ws, 0x16).await;
    let to_b = next_ft(&mut b.ws, 0x16).await;
    assert_eq!(to_a, to_b, "everyone who stayed gets the same ticket");
    assert!(frames_of(&mut gone.ws, 0x16, 300).await.is_empty(), "the removed member got the new ticket");
    let m = ticket_of(&to_a);
    let (body_t0, body_m) = (ticket_body(&t0), ticket_body(&m));
    assert!(body_m["issued"].as_u64() > body_t0["issued"].as_u64(), "the new ticket is newer than the one the room came back from");
    assert_eq!(body_m["verifier"], B64.encode(c.verifier), "and it carries the new way in");
    assert_eq!((body_m["epoch"].as_u64(), body_m["root_epoch"].as_u64()), (Some(1), Some(1)));
    // The connections that hold it are not closed by it: it is not a restart.
    let quiet = tokio::time::timeout(Duration::from_millis(300), async {
        loop {
            match a.ws.next().await {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return false,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(quiet.is_err(), "a member was closed after being handed the ticket");

    // In this process neither ticket changes the room: the room's own ticket
    // describes it as it is, and the removed member's describes it as it was.
    assert_eq!(restore(&p2, &m).await, 200, "a member presenting the room's own ticket on a reconnect replaced it");
    assert_eq!(restore(&p2, &t0).await, 200);
    assert_eq!(try_join(&p2, &room_hex, old_auth).await.unwrap_err(), 4001);

    // A second change in the same second still hands out a newer ticket.
    let c2 = Commit::new(1, None);
    let body2 = c2.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b], 1, &body2).await;
    let m2 = ticket_of(&next_ft(&mut a.ws, 0x16).await);
    // Ranked by `issued`, then `seq` (review R1).
    let rank = |b: &Value| (b["issued"].as_u64().unwrap(), b["seq"].as_u64().unwrap_or(0));
    assert!(rank(&ticket_body(&m2)) > rank(&body_m), "two commits in one second gave equal tickets");

    // P2 crashes. On P3 the removed member presents its old ticket first, and
    // its room stands only until a member who stayed presents theirs.
    let (p3, _) = spawn_with_state(keyed()).await;
    assert_eq!(restore(&p3, &t0).await, 201);
    let mut stale = connect(&p3, &room_hex).await;
    stale
        .send(frame(&room_hex, 0x01, 0, json!({"auth_key": B64.encode(old_auth), "pubkey": B64.encode(rand32())}).to_string().as_bytes()))
        .await
        .unwrap();
    next_ft(&mut stale, 0x02).await;
    assert_eq!(restore(&p3, &m2).await, 201, "the newest ticket replaces the removed member's room");
    assert_eq!(close_code(&mut stale).await, 1012);
    assert_eq!(try_join(&p3, &room_hex, old_auth).await.unwrap_err(), 4001, "the old way in no longer opens it");
    assert_eq!(try_join(&p3, &room_hex, c2.new_auth).await.unwrap()["root_epoch"], 2);
    assert_eq!(restore(&p3, &t0).await, 200);

    // In P2, a shred after the change refuses every ticket the room ever had.
    runa_server::surtr::purge(&p2_state.rooms, &room_id, "shred-consensus").await;
    for t in [&t0, &m, &m2] {
        assert_eq!(restore(&p2, t).await, 410);
    }
}

/// second audit MR-1. Someone removed from a room keeps the ticket from the
/// restart before. On the next process they presented it first, joined the
/// room it brought back, and changed its link on their own vote, being the
/// only one there. That commit made the server issue a ticket for their fork
/// at its own clock, above every ticket the members who stayed held, so
/// theirs no longer replaced it: their key was refused and their pages said
/// the room was gone. A room a ticket brought back takes no removal and no
/// link change in its first minute, so the members' newer ticket still wins.
#[tokio::test]
async fn a_removed_person_cannot_make_the_room_their_old_ticket_brings_back_outrank_the_members_ticket() {
    let room_id = rand16();
    let room_hex = hex::encode(room_id);
    let (old_auth, new_auth) = (rand32(), rand32());
    let removed = earlier_ticket(room_id, &old_auth, 120);
    let stayed = earlier_ticket(room_id, &new_auth, 30);
    let (s, state) = spawn_with_state(keyed()).await;
    assert_eq!(restore(&s, &removed).await, 201);
    let k = Keys::new(&room_hex, old_auth);
    let mut m = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, None);
    let body = c.body(&k.id, &[(&m.key, m.id)], false);
    propose_and_commit(&k, &mut m, &mut [], 0, &body).await;
    assert!(frames_of(&mut m.ws, 0x16, 400).await.is_empty(), "the removed person was handed a ticket for their fork");
    assert_eq!(state.rooms.get(&room_id).unwrap().epoch(), 0, "the removed person changed the link alone");

    assert_eq!(restore(&s, &stayed).await, 201, "the members' newer ticket no longer replaces the room");
    assert_eq!(close_code(&mut m.ws).await, 1012);
    assert_eq!(try_join(&s, &room_hex, old_auth).await.unwrap_err(), 4001);
    assert!(try_join(&s, &room_hex, new_auth).await.is_ok(), "a member who stayed is let back in");
}

/// A room made in this process has no earlier ticket anyone could hold, so a
/// commit hands out none: one would only let a crash bring back a room that
/// was shredded after it.
#[tokio::test]
async fn a_commit_in_a_room_never_carried_over_hands_out_no_ticket() {
    let s = spawn(keyed()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let c = Commit::new(0, None);
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    propose_and_commit(&k, &mut a, &mut [&mut b], 0, &body).await;
    next_ft(&mut b.ws, 0x23).await;
    assert!(frames_of(&mut b.ws, 0x16, 300).await.is_empty());
}

/// second audit MR-2. At a handover each member's writer threw away what was
/// queued and sent the ticket. A link change applied moments before was in a
/// slow member's queue: the member got a ticket for the room under the new
/// link, never got the link, and was refused by the very room its ticket
/// brought back. The commit is now sent ahead of the ticket.
#[tokio::test]
async fn a_member_behind_a_backlog_at_a_handover_still_gets_the_link_change_before_its_ticket() {
    let (s, state) = spawn_with_state(keyed()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    vote(&k, &mut a, &mut [&mut b], 0).await;
    // B stops reading. About 3 MiB of edits queue up for it, at the pace the
    // room's budget allows, and then the commit.
    for _ in 0..15 {
        a.ws.send(frame(&k.hex, 0x03, 0, &[7u8; 200 * 1024])).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let c = Commit::new(0, None);
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    a.ws.send(frame(&k.hex, 0x23, 0, &body)).await.unwrap();
    next_ft(&mut a.ws, 0x23).await;

    let handing = tokio::spawn(async move { state.hand_over().await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut seen = Vec::new();
    let mut ticket = String::new();
    let closed = loop {
        match tokio::time::timeout(Duration::from_secs(10), b.ws.next()).await.expect("B was not closed") {
            Some(Ok(Message::Binary(f))) => {
                if f[3] == 0x16 {
                    ticket = ticket_of(&f);
                }
                if f[3] == 0x23 {
                    assert_eq!(&f[48..], &body[..], "the commit arrives whole");
                }
                seen.push(f[3]);
            }
            Some(Ok(Message::Close(c))) => break c.map(|c| u16::from(c.code)),
            Some(Ok(_)) => {}
            _ => break None,
        }
    };
    assert_eq!(closed, Some(1012));
    assert_eq!(handing.await.unwrap(), 1);
    let edits = seen.iter().filter(|f| **f == 0x03).count();
    assert!(edits < 15, "B had no backlog, so nothing was tested");
    let last_two = &seen[seen.len() - 2..];
    assert_eq!(last_two, [0x23, 0x16], "B was sent the commit and then its ticket, and nothing else of its backlog");

    let next = spawn(keyed()).await;
    assert_eq!(restore(&next, &ticket).await, 201);
    assert_eq!(try_join(&next, &k.hex, c.new_auth).await.unwrap()["root_epoch"], 1, "the link B was sent opens the room");
}

/// second audit MP-3, through the wire: a commit whose voter has sent no
/// EVICT_VOTE since the request is dropped, although its signature is good.
#[tokio::test]
async fn a_commit_is_dropped_until_every_voter_has_answered_its_request() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut a = join(&s, &k, Signer::ed()).await;
    let mut b = join(&s, &k, Signer::ed()).await;
    let t = join(&s, &k, Signer::ed()).await;
    // B answers a first request. The approval it gives there is not for the
    // second one.
    vote(&k, &mut a, &mut [&mut b], 0).await;
    let c = Commit::new(0, named(&t));
    let body = c.body(&k.id, &[(&a.key, a.id), (&b.key, b.id)], false);
    propose_and_commit(&k, &mut a, &mut [], 0, &body).await;
    assert_refused(&s, &k, &mut a).await;
    b.ws.send(frame(&k.hex, 0x25, 0, b"sealed vote")).await.unwrap();
    next_ft(&mut a.ws, 0x25).await;
    a.ws.send(frame(&k.hex, 0x23, 0, &body)).await.unwrap();
    assert_eq!(&next_ft(&mut a.ws, 0x23).await[48..], &body[..]);
}

/// Review C, RC-2. The signature checks used to be paid for by the client's
/// address as well, which strangers share: someone alone in a room of their
/// own, sending link changes with a bad signature on a few sockets, stopped
/// every removal at that address, in any room, without a word to anyone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_at_the_same_address_cannot_stop_a_removal_in_another_room() {
    let s = spawn(cfg()).await;
    let mut strangers = Vec::new();
    for _ in 0..8 {
        let s = s.clone();
        strangers.push(tokio::spawn(async move {
            let k = create(&s).await;
            let mut x = join(&s, &k, Signer::ed()).await;
            x.ws.send(frame(&k.hex, 0x24, 0, b"request")).await.unwrap();
            let body = Commit::new(0, None).body(&k.id, &[(&Signer::ed(), x.id)], false);
            // Under the hundred frames a second one connection may send.
            while x.ws.send(frame(&k.hex, 0x23, 0, &body)).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(12)).await;
            }
        }));
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let removals = (0..5).map(|_| async {
        let k = create(&s).await;
        let mut a = join(&s, &k, Signer::ed()).await;
        let mut others = Vec::new();
        for _ in 0..4 {
            others.push(join(&s, &k, Signer::ed()).await);
        }
        let t = join(&s, &k, Signer::ed()).await;
        let c = Commit::new(0, named(&t));
        vote(&k, &mut a, &mut others.iter_mut().collect::<Vec<_>>(), 0).await;
        let mut voters = vec![(&a.key, a.id)];
        voters.extend(others.iter().map(|m| (&m.key, m.id)));
        let body = c.body(&k.id, &voters, false);
        a.ws.send(frame(&k.hex, 0x23, 0, &body)).await.unwrap();
        !frames_of(&mut a.ws, 0x23, 3000).await.is_empty()
    });
    let through = futures_util::future::join_all(removals).await.into_iter().filter(|done| *done).count();
    for x in strangers {
        x.abort();
    }
    assert_eq!(through, 5, "{through} of 5 removals went through with a stranger's sockets at the address");
}

/// A commit whose signatures its connection has not earned the checking of
/// yet waits, and the page is told that its frame is held. It used to be
/// dropped in silence, and the page said fifteen seconds later that the
/// change had not gone through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_sent_right_after_joining_waits_for_its_checks_and_is_not_dropped() {
    let s = spawn(cfg()).await;
    let k = create(&s).await;
    let mut others = Vec::new();
    for _ in 0..7 {
        others.push(join(&s, &k, Signer::ed()).await);
    }
    let mut a = join_with(&s, &k, Signer::ed(), json!({ "heartbeat": true })).await;
    let joined = std::time::Instant::now();
    let c = Commit::new(0, None);
    vote(&k, &mut a, &mut others.iter_mut().collect::<Vec<_>>(), 0).await;
    let mut voters = vec![(&a.key, a.id)];
    voters.extend(others.iter().map(|m| (&m.key, m.id)));
    let body = c.body(&k.id, &voters, false);
    a.ws.send(frame(&k.hex, 0x23, 0, &body)).await.unwrap();
    // What the others send reaches the proposer while its commit waits.
    others[0].ws.send(frame(&k.hex, 0x06, 0, b"presence")).await.unwrap();
    next_ft(&mut a.ws, 0x06).await;
    let held = json_body(&next_ft(&mut a.ws, 0x19).await);
    assert!(held["held_ms"].as_u64().unwrap() >= 900, "{held}");
    assert_eq!(&next_ft(&mut a.ws, 0x23).await[48..], &body[..]);
    let took = joined.elapsed();
    assert!(took >= Duration::from_millis(1900), "eight checks were done {took:?} after joining");
    assert_eq!(try_join(&s, &k.hex, c.new_auth).await.unwrap()["root_epoch"], 1);
}
