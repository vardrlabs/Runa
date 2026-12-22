pub mod frame;
pub mod http;
pub mod limits;
pub mod linger;
pub mod onion;
pub mod router;
pub mod serve;

use std::time::Duration;

use axum::extract::ws::{Message, WebSocket};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::bifrost::frame::*;
use crate::runar::epoch::Admit;
use crate::heimdall::verifier;
use crate::runar::evict;
use crate::runar::room::{PeerKx, TtlKind};
use crate::error::WireCode;
use crate::gjallarhorn;
use crate::heimdall::ratelimit::RateLimiter;
use crate::runar::log::LogEntry;
use crate::runar::room::{
    JoinError, PurgeAckStatus, ReRoot, Room, RoomState,
};
use crate::surtr;
use crate::AppState;

const JOIN_TIMEOUT: Duration = Duration::from_secs(10);

fn json_frame(room_id: [u8; 16], frame_type: u8, body: &impl Serialize) -> Bytes {
    let header = Header::new(frame_type, room_id, 0, [0; 4], 0);
    let mut raw = header.encode();
    raw.extend_from_slice(&serde_json::to_vec(body).expect("json serialisation cannot fail"));
    Bytes::from(raw)
}

/// A server-authored RESTART_NOTICE for one room (amendment F).
pub fn restart_notice(room_id: [u8; 16], body: &serde_json::Value) -> Bytes {
    json_frame(room_id, FT_RESTART_NOTICE, body)
}

pub(crate) fn error_frame(room_id: [u8; 16], code: WireCode) -> Bytes {
    json_frame(room_id, FT_ERROR, &serde_json::json!({ "code": u16::from(code) }))
}

/// The one answer to a join that does not get in before its key is accepted:
/// wait until `answer_at`, the floor after the first message arrived, then
/// ERROR 4001. A missing room, a room mid-purge, a throttled room, a wrong
/// key, a malformed JOIN and a first message that is not a JOIN at all all end
/// here, at the same instant after it arrived, so none of them can be told
/// from another by what was done before the answer.
async fn refuse_join<S>(sink: &mut S, room_id: [u8; 16], answer_at: tokio::time::Instant) -> ConnResult
where
    S: futures_util::Sink<Message> + Unpin,
{
    tokio::time::sleep_until(answer_at).await;
    let _ = sink.send(Message::Binary(error_frame(room_id, WireCode::AuthFailed))).await;
    Err(WireCode::AuthFailed)
}

/// The largest JSON body a joined client's own small frames may carry. Honest
/// ones are under two hundred bytes.
const SMALL_BODY_MAX: usize = 4 * 1024;

/// The small JSON bodies a joined client sends. Each is read into its own
/// type, never into a `serde_json::Value`: building a `Value` from what a
/// client sends is the shape a crafted document can use to exhaust the stack
/// (RUSTSEC-2026-0650), and an ordinary one of 1 MiB of brackets made a
/// hundred times its size of heap. A field of the wrong type is read as
/// absent.
#[derive(Deserialize)]
struct SyncReqBody {
    #[serde(default)]
    from_index: Option<u64>,
}

#[derive(Deserialize)]
struct TtlExtendBody {
    #[serde(default)]
    add_secs: Option<u64>,
}

#[derive(Deserialize)]
struct PurgeAckBody {
    #[serde(default)]
    request_id: Option<String>,
}

/// Reads one of those bodies, or nothing if it is too large to be one.
fn small_body<'a, T: Deserialize<'a>>(data: &'a [u8]) -> Option<T> {
    let body = data.get(HEADER_LEN..)?;
    if body.len() > SMALL_BODY_MAX {
        return None;
    }
    serde_json::from_slice(body).ok()
}

#[derive(Deserialize, Default)]
struct JoinBody {
    #[serde(default)]
    auth_key: Option<String>,
    #[serde(default)]
    pubkey: Option<String>,
    /// Ask for a DOC_ACK after every DOC_UPDATE this connection sends.
    #[serde(default)]
    acks: bool,
    /// Ask for the log index of every DOC_UPDATE relayed to this connection
    /// (amendment H).
    #[serde(default)]
    indexed: bool,
    /// This connection will send PING and wants PONG (amendment G).
    #[serde(default)]
    heartbeat: bool,
    /// This session's ECDH P-256 key and the session's signature over it
    /// (amendment J). Kept only when both are well formed.
    /// This page understands ERROR 4016 (reload required); pages from 0.5.6
    /// on send it.
    #[serde(default)]
    reload_notice: bool,
    #[serde(default)]
    kx_pubkey: Option<String>,
    #[serde(default)]
    kx_sig: Option<String>,
}

/// What one connection negotiated in its JOIN. Each is off for a client that
/// did not ask, which then never receives a frame or field it does not know.
#[derive(Clone, Copy)]
struct Caps {
    acks: bool,
    heartbeat: bool,
}

#[derive(Serialize)]
struct RosterJson {
    peer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pubkey: Option<String>,
    joined_at_seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    kx_pubkey: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kx_sig: Option<String>,
}

/// The limits a connection is held to, sent to a client that resends its
/// backlog so it can pace itself under them. Without this, a client coming
/// back from a long outage with hundreds of queued edits sends them at once,
/// trips the per-connection rate limit, is disconnected, reconnects, and sends
/// them all again, forever.
#[derive(Serialize)]
struct LimitsJson {
    max_frame_bytes: usize,
    frames_per_sec: u32,
    bytes_per_sec: u64,
}

#[derive(Serialize)]
struct JoinAck {
    peer_id: String,
    epoch: u32,
    root_epoch: u32,
    log_len: u64,
    base_index: u64,
    has_snapshot: bool,
    /// The log holds something sealed before the room's latest root, which
    /// the link in use now does not open (amendment K).
    older_root: bool,
    ttl: TtlJson,
    /// How long this room has been alive.
    ///
    /// For an absolute TTL the `ttl.secs` above is the time *remaining*, which
    /// is necessarily less than the duration the room was created with. The
    /// client holds that original duration in its AEAD-protected config blob
    /// and compared the two directly, so every 24-hour room reported the
    /// server as contradicting its own config within seconds of being made.
    ///
    /// With this the client reconstructs the total the server is claiming,
    /// remaining plus elapsed, and compares like with like. It is sent rather
    /// than derived from the client's own clock so that a difference between
    /// the two clocks cannot masquerade as tampering.
    elapsed_secs: u64,
    /// Seconds left in which the room takes no removal and no link change,
    /// after a restart ticket brought it back (amendment I). Left out when it
    /// takes them.
    #[serde(skip_serializing_if = "Option::is_none")]
    removal_wait_secs: Option<u64>,
    ceiling_optout: bool,
    kdf: KdfJson,
    /// True only when the JOIN asked for acks. A client that predates them
    /// never sees the field, and never receives a frame type it does not know.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    acks: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    limits: Option<LimitsJson>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    indexed: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    heartbeat: bool,
    /// Which log this is. A room brought back after a restart keeps its id
    /// and starts a new log, and a member that sees this change sends its
    /// whole copy again instead of resuming (amendment I).
    log_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_blob: Option<String>,
    roster: Vec<RosterJson>,
}

#[derive(Serialize)]
struct TtlJson {
    kind: &'static str,
    secs: u64,
}

#[derive(Serialize)]
struct KdfJson {
    alg: &'static str,
    m_kib: u32,
    t: u32,
    p: u32,
    salt: String,
}

/// Seconds left before the scheduler will sweep this room, from now. For
/// absolute TTLs that is the deadline minus elapsed time; for idle TTLs it is
/// the length of the window the next activity restarts.
fn remaining_secs(room: &Room) -> u64 {
    match room.ttl.kind {
        TtlKind::None => 0,
        TtlKind::Absolute => {
            let elapsed = crate::runar::room::unix_now().saturating_sub(room.created_unix);
            room.effective_ttl_secs().saturating_sub(elapsed)
        }
        _ => room.effective_ttl_secs(),
    }
}

fn ttl_json(room: &Room) -> TtlJson {
    let kind = match room.ttl.kind {
        crate::runar::room::TtlKind::Absolute => "absolute",
        crate::runar::room::TtlKind::IdleEdit => "idle-edit",
        crate::runar::room::TtlKind::IdlePeers => "idle-peers",
        crate::runar::room::TtlKind::None => "none",
    };
    TtlJson { kind, secs: remaining_secs(room) }
}

/// How many EVICT_COMMIT vote signatures one connection earns the checking of
/// each second it is in its room. A full commit's worth takes eight seconds.
const VOTE_CHECKS_PER_SEC: f64 = 4.0;

/// The most it can have saved up: two full commits, so that a proposer whose
/// commit lost to a step can send it again at once (amendment K).
const VOTE_CHECKS_SAVED: f64 = 2.0 * evict::MAX_VOTES as f64;

/// A connection's allowance for vote signatures (review I1). Each signature
/// costs up to about 160 microseconds for P-256, and a commit carries up to
/// 32 of them, so without one a connection could keep a worker busy at the
/// frame rate. A commit is charged one token per vote, after the cheap checks
/// pass and before any signature is verified.
///
/// It starts empty. One that started full was worth coming back for:
/// reconnecting got one address 1,600 checks a second (final sweep, SN-2).
/// The first answer to that was a second budget for the whole address, which
/// strangers there share, and four sockets sending bad commits in a room of
/// their own kept it empty, so nobody else at an office or behind a carrier's
/// NAT could remove anyone (review C, RC-2). Earned only by the time spent in
/// the room, the allowance needs no second budget: whoever connects, however
/// often, the process checks at most `VOTE_CHECKS_PER_SEC` for each live
/// connection on average, and nothing one connection does takes anything from
/// another.
///
/// A commit it cannot pay for yet waits for it, like a frame the room's budget
/// holds, and is never dropped for it: a dropped one was silent, and the
/// proposer's page only said later that the change had not gone through. An
/// honest vote takes longer than the wait anyway, since people have to answer.
struct VoteBudget {
    saved: f64,
    at: std::time::Instant,
}

impl VoteBudget {
    /// For a connection the room takes in `now`.
    fn new(now: std::time::Instant) -> Self {
        VoteBudget { saved: 0.0, at: now }
    }

    /// Pay for `votes` checks (at most `evict::MAX_VOTES`, so it can always be
    /// saved up), or say how long until it can.
    fn take(&mut self, votes: usize, now: std::time::Instant) -> Result<(), Duration> {
        let earned = now.saturating_duration_since(self.at).as_secs_f64() * VOTE_CHECKS_PER_SEC;
        self.saved = (self.saved + earned).min(VOTE_CHECKS_SAVED);
        self.at = self.at.max(now);
        let missing = votes as f64 - self.saved;
        if missing > 0.0 {
            // A little over, so that rounding never makes it ask twice.
            return Err(Duration::from_secs_f64(missing / VOTE_CHECKS_PER_SEC) + Duration::from_millis(1));
        }
        self.saved -= votes as f64;
        Ok(())
    }
}

#[cfg(test)]
impl VoteBudget {
    /// One with all it can save.
    fn full() -> Self {
        VoteBudget { saved: VOTE_CHECKS_SAVED, at: std::time::Instant::now() }
    }
}

/// Why `process_frame` did not act on a frame.
#[derive(Debug, PartialEq, Eq)]
enum Unhandled {
    /// Dropped without a word.
    Ignored,
    /// Its connection is closed with this code.
    Close(WireCode),
    /// Nothing was done yet: hand the same frame over again after this long.
    Later(Duration),
}

struct ConnLimits {
    frames: RateLimiter<()>,
    bytes: RateLimiter<()>,
    frames_per_sec: f64,
    bytes_per_sec: f64,
    held: HoldCredit,
}

/// What the time a connection's socket went unread earns it: held by the
/// room's budget (flood review F3), or stuck writing to a member whose
/// downlink has stalled (second review round 2, N3). Either way nothing
/// behind it in the socket is read, so a page that kept typing at its usual
/// pace arrives as one burst once the wait ends, and the frame limit used to
/// close it with 4002 for a rate it never sent at. Each hold credits the limits with
/// what they would have refilled while it lasted, up to `HOLD_CREDIT_MAX`
/// of it, to be spent before the limits are, and only for as long as the
/// hold lasted (a second at least): it pays for the backlog the hold built,
/// not for a later burst. Frames that reach anyone else are still paced by
/// the room's budget either way.
#[derive(Default)]
struct HoldCredit {
    frames: f64,
    bytes: f64,
    until: Option<std::time::Instant>,
}

/// The most of a hold that earns credit.
const HOLD_CREDIT_MAX: Duration = Duration::from_secs(10);

impl ConnLimits {
    fn new(cfg: &crate::config::Config) -> Self {
        ConnLimits {
            frames: RateLimiter::new(cfg.frames_per_conn_per_sec * 2, Duration::from_secs(2), 1),
            bytes: RateLimiter::new(
                (cfg.bytes_per_conn_per_sec.saturating_mul(2)).min(u32::MAX as u64) as u32,
                Duration::from_secs(2),
                1,
            ),
            frames_per_sec: f64::from(cfg.frames_per_conn_per_sec),
            bytes_per_sec: cfg.bytes_per_conn_per_sec as f64,
            held: HoldCredit::default(),
        }
    }

    fn allow(&mut self, len: usize, now: std::time::Instant) -> bool {
        if let Some(until) = self.held.until {
            if now > until {
                self.held = HoldCredit::default();
            } else if self.held.frames >= 1.0 && self.held.bytes >= len as f64 {
                self.held.frames -= 1.0;
                self.held.bytes -= len as f64;
                return true;
            }
        }
        self.frames.check(&()) && self.bytes.check_n(&(), len.max(1) as u32)
    }

    /// The socket went unread for `held`, ending `now`.
    fn credit_hold(&mut self, held: Duration, now: std::time::Instant) {
        let held = held.min(HOLD_CREDIT_MAX);
        let max = HOLD_CREDIT_MAX.as_secs_f64();
        let h = held.as_secs_f64();
        self.held.frames = (self.held.frames + h * self.frames_per_sec).min(max * self.frames_per_sec);
        self.held.bytes = (self.held.bytes + h * self.bytes_per_sec).min(max * self.bytes_per_sec);
        let until = now + held.max(Duration::from_secs(1));
        self.held.until = Some(self.held.until.map_or(until, |u| u.max(until)));
    }
}

/// How long the room's budget holds a frame before its connection is told
/// so (HELD), and how often it is told again while the hold lasts. The page
/// gives a connection 10 seconds to answer, from the latest HELD.
const HELD_NOTICE_AFTER: Duration = Duration::from_secs(1);
const HELD_NOTICE_EVERY: Duration = Duration::from_secs(3);

/// What a join costs the room's budget: the PEER_JOIN every member's queue
/// takes for it now and the PEER_LEAVE it takes when the connection goes,
/// each with the queue's per-frame charge (flood review F2). Both are
/// bounded: a PEER_JOIN carries a peer id, two keys and a signature, at most
/// 410 bytes, and a PEER_LEAVE a peer id and a close code, at most 84
/// (`charge_tests`).
const JOIN_EVENT_MAX: usize = 512;
const LEAVE_EVENT_MAX: usize = 128;
const JOIN_COST: usize = JOIN_EVENT_MAX + LEAVE_EVENT_MAX + 2 * crate::runar::room::QUEUED_FRAME_OVERHEAD;

/// The largest TTL_EXTEND event the server broadcasts for one TTL_EXTEND:
/// a peer id, three numbers and a kind name, at most 186 bytes
/// (`charge_tests`).
const TTL_EVENT_MAX: usize = 256;

/// What one frame costs the room's budget: what it puts in each queue it
/// reaches. A relayed frame is its own length plus the envelope and the
/// queue's charge; a TTL_EXTEND is answered with a larger server event to
/// every member, so it costs that event (flood review F2).
fn budget_cost(data: &[u8]) -> usize {
    let len = if data.get(3) == Some(&FT_TTL_EXTEND) { data.len().max(TTL_EVENT_MAX) } else { data.len() };
    len + crate::runar::room::RELAY_OVERHEAD
}

/// The longest a connection being closed is given to take its close frame.
/// It keeps its place in the room and its slot until then, so a client that
/// reads nothing must not get the whole write limit for it.
const CLOSE_WRITE_LIMIT: Duration = Duration::from_secs(5);

/// A frame this connection sent that a budget has not taken yet.
struct Held {
    data: Bytes,
    since: tokio::time::Instant,
    /// The room's budget has taken it. It is still held when it is a commit
    /// whose signatures its connection cannot pay for yet (`VoteBudget`).
    taken: bool,
    /// When to ask the budget again.
    retry: tokio::time::Instant,
    /// When to tell the connection it is held (HELD). None for one that did
    /// not ask for heartbeats, which is never told: with a time that came and
    /// never moved on, its task span for as long as the hold lasted and wrote
    /// nothing of what was queued for it (second audit, MF-3).
    notice: Option<tokio::time::Instant>,
}

impl Held {
    /// When the connection's loop has something to do for this frame.
    fn wake(&self) -> tokio::time::Instant {
        self.notice.map_or(self.retry, |n| self.retry.min(n))
    }
}

/// `write`, with the time it took credited to the connection's limits when
/// it was long enough to matter: the socket is not read meanwhile.
async fn credited<F: std::future::Future<Output = Wrote>>(limits: &mut ConnLimits, write: F) -> Wrote {
    let started = std::time::Instant::now();
    let wrote = write.await;
    let took = started.elapsed();
    if took >= Duration::from_millis(10) {
        limits.credit_hold(took, std::time::Instant::now());
    }
    wrote
}

/// What became of a write to the socket.
enum Wrote {
    Ok,
    /// The socket failed, or the room dropped this connection meanwhile.
    Ended,
    /// The write took longer than the write limit.
    Stalled,
    /// The process is stopping and the connection's restart ticket has
    /// arrived: it goes next, and this frame is given up (audit T2), unless
    /// it is an EVICT_COMMIT, which is finished first. What is
    /// left of a frame the socket had begun to take stays in the websocket
    /// layer's buffer and goes out ahead of the ticket, so no frame is cut.
    Preempted,
}

/// Write one frame, giving up after `limit`, or at once if the room drops
/// this connection with no final error queued: what is queued for it then
/// is thrown away rather than drained (review r5 I1), and the member
/// resyncs when it rejoins.
///
/// An EVICT_COMMIT is not given up for a restart ticket. It carries this
/// member's only copy of the room's new link, which nobody sends again, and
/// it goes ahead of the ticket anyway (`run_connection`). Given up here it
/// was lost whenever the ticket was already in: the socket had then never
/// been offered the frame (second audit, MR-2). Nor is a PURGE, which goes
/// instead of the ticket.
async fn write_frame<S>(
    sink: &mut S,
    frame: Bytes,
    limit: Duration,
    dropped: &crate::runar::room::DropFlag,
    ticket: &crate::runar::room::TicketSlot,
    closing: bool,
) -> Wrote
where
    S: futures_util::Sink<Message> + Unpin,
{
    let keep = matches!(frame.get(3), Some(&(FT_EVICT_COMMIT | FT_PURGE)));
    let send = timeout(limit, sink.send(Message::Binary(frame)));
    let result = if closing {
        send.await
    } else {
        tokio::select! {
            biased;
            () = dropped.dropped() => return Wrote::Ended,
            () = ticket.handed(), if !keep => return Wrote::Preempted,
            r = send => r,
        }
    };
    match result {
        Ok(Ok(())) => Wrote::Ok,
        Ok(Err(_)) => Wrote::Ended,
        Err(_) => Wrote::Stalled,
    }
}

/// `groups` is `clientip::socket_groups`: the client's own pseudonym first, then
/// the blocks it is part of.
pub async fn handle_socket(mut socket: WebSocket, state: AppState, room_hex: String, groups: Vec<String>) {
    // The restart tickets are out: this process takes nobody in, whatever the
    // room, so a page reconnecting after its 1012 cannot join the stopping
    // process and throw its ticket away (audit H1). Answered before anything
    // is read and the same for every room id, so it says nothing about any.
    if state.is_handing_over() {
        refuse(&mut socket, WireCode::ServiceRestart).await;
        return;
    }
    // Process-wide first: the per-IP guard bounds one address, not the sum.
    let max = state.cfg.max_connections;
    if state
        .live_conns
        .fetch_update(
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
            |n| (n < max).then_some(n + 1),
        )
        .is_err()
    {
        tracing::warn!(max, "connection ceiling reached; refusing socket");
        refuse(&mut socket, WireCode::ServerFull).await;
        return;
    }
    let _conn_slot = ConnSlot(state.live_conns.clone());

    if let Err(full) = state.conn_guard.acquire_groups(&groups, state.cfg.max_conns_per_block()) {
        let code = match full {
            limits::Refused::Client => WireCode::TooManyConnections,
            // Not this client's doing, and not for it to fix: the part of the
            // server its network may use is taken.
            limits::Refused::Block => WireCode::ServerFull,
        };
        tracing::info!(limit = state.cfg.max_conns_per_ip, ?full, "a connection share is full; refusing socket");
        refuse(&mut socket, code).await;
        return;
    }
    let ip = groups.first().cloned().unwrap_or_default();
    let _address_slot = AddressSlot { guard: state.conn_guard.clone(), groups };
    let result = run_connection(socket, state.clone(), room_hex, cfg_of(&state), ip).await;
    if let Err(code) = result {
        tracing::debug!(closed_by = u16::from(code), "socket closed");
    }
}

/// Close a socket that is being turned away, with a code that says why.
///
/// Both refusals used to return without a word. The browser saw a connection
/// open and drop at once, retried on its backoff forever, and nobody was ever
/// told anything. A close code is the only thing a page can read here:
/// browsers do not expose the status of a refused WebSocket upgrade, which is
/// why the refusal waits until after it.
async fn refuse(socket: &mut WebSocket, code: WireCode) {
    let _ = socket
        .send(Message::Close(Some(axum::extract::ws::CloseFrame {
            code: u16::from(code),
            reason: "".into(),
        })))
        .await;
}

/// Returns the process-wide connection slot on every exit path, including
/// the early returns above.
struct ConnSlot(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.0
            .fetch_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |n| Some(n.saturating_sub(1)),
            )
            .ok();
    }
}

/// Returns the client's own slot on every exit path, a panic included.
struct AddressSlot {
    guard: std::sync::Arc<limits::ConnGuard>,
    groups: Vec<String>,
}

impl Drop for AddressSlot {
    fn drop(&mut self) {
        self.guard.release_groups(&self.groups);
    }
}

fn cfg_of(state: &AppState) -> std::sync::Arc<crate::config::Config> {
    state.cfg.clone()
}

type ConnResult = Result<(), WireCode>;

async fn run_connection(
    socket: WebSocket,
    state: AppState,
    room_hex: String,
    cfg: std::sync::Arc<crate::config::Config>,
    ip: String,
) -> ConnResult {
    let (mut sink, mut stream) = socket.split();
    let Some(room_id) = http::parse_room_hex(&room_hex) else {
        return Err(WireCode::ProtocolError);
    };

    // Nothing before the room lookup below may depend on whether the room
    // exists, and nothing after it may answer differently for a missing room
    // than for a wrong key (audit S1). Every refusal up to the key check is
    // the same: the floor delay, then ERROR 4001, whatever the room. The one
    // exception is a JOIN over the frame limit, which is refused with 4004
    // before the room is looked at, so it says nothing about the room either.
    let first = match timeout(JOIN_TIMEOUT, stream.next()).await {
        Ok(Some(Ok(Message::Binary(b)))) => b,
        // A Ping, a Text frame, a Close, a broken stream or ten seconds of
        // silence. A live room used to drop these at once, without a frame,
        // while a missing room waited out the floor and sent 4001, so any of
        // them told the two apart for free.
        _ => {
            let answer_at = tokio::time::Instant::now() + cfg.auth_floor;
            return refuse_join(&mut sink, room_id, answer_at).await;
        }
    };
    // Every refusal from here to the key check answers at this instant, not
    // a floor after whatever work came before it. A live room parses the JOIN
    // body and decodes its key before refusing, and a missing room does
    // neither, so sleeping the floor after the work let a large body tell
    // the two apart by a few milliseconds.
    let answer_at = tokio::time::Instant::now() + cfg.auth_floor;
    if first.len() > cfg.max_frame_bytes {
        let _ = sink.send(Message::Binary(error_frame(room_id, WireCode::FrameTooLarge))).await;
        return Err(WireCode::FrameTooLarge);
    }
    let is_join = Header::decode(&first)
        .is_some_and(|h| h.version == VERSION && h.frame_type == FT_JOIN && h.room_id == room_id);
    if !is_join {
        return refuse_join(&mut sink, room_id, answer_at).await;
    }

    // Every attempt that gets this far is charged one guess before the room
    // is looked at, and refunded only if it gets in. The charge used to come
    // after the lookup, so a guess at a missing id cost nothing while a guess
    // at a live one cost a token, and an address could read which it had hit
    // from whether its own next join, at a room it made, was refused.
    if !state.auth_per_ip.check(&ip) {
        return refuse_join(&mut sink, room_id, answer_at).await;
    }

    let Some(room) = state.rooms.get(&room_id) else {
        return refuse_join(&mut sink, room_id, answer_at).await;
    };

    // A room mid-purge is, from outside, indistinguishable from one that was
    // never here. Peers already inside learn about the purge over their live
    // socket; a new connection gets the same answer as any bad id.
    match room.current_state() {
        RoomState::Active | RoomState::Draining => {}
        _ => return refuse_join(&mut sink, room_id, answer_at).await,
    }

    let join: JoinBody = serde_json::from_slice(&first[HEADER_LEN..]).unwrap_or_default();
    // The message is as large as the client made it, up to a whole frame, and
    // so is what was parsed out of it. Neither outlives the join (second
    // audit, MF-2): kept for the connection's life, they held up to 2 MiB a
    // connection that nothing counted.
    drop(first);
    let wants_acks = join.acks;
    let indexed = join.indexed;
    let caps = Caps { acks: join.acks, heartbeat: join.heartbeat };

    // A throttled room must not answer differently from a room that does not
    // exist. Returning 4002 here was a clean existence oracle: five bad
    // guesses at a real room id flipped the code to RateLimited, while a
    // missing id answered 4001 forever. Same code, same delay, either way.
    if !room.auth_allowed(&ip) {
        return refuse_join(&mut sink, room_id, answer_at).await;
    }

    let presented = join.auth_key.as_deref().unwrap_or("");
    let presented_bytes = B64.decode(presented).unwrap_or_default();
    // The generation the key was checked at, so a commit between this check
    // and the insert below refuses the join (amendment K).
    let auth = room.check_auth(&presented_bytes);
    let auth_ok = auth.is_some();
    drop(presented_bytes);

    if !auth_ok {
        let backoff = room.record_auth_failure();
        tracing::info!(backoff_secs = backoff.as_secs(), "auth failed");
        return refuse_join(&mut sink, room_id, answer_at).await;
    }
    room.auth_success(&ip);
    // Only guesses count against an address. Charging successful joins too
    // meant that the 31st connection in a minute from one office, school or
    // carrier address (people reconnecting after a network blip, or after a
    // restart) was refused with 4001, which is indistinguishable from "this
    // room does not exist" by design, and so was shown "this room is gone".
    state.auth_per_ip.refund(&ip, 1);

    let session_pubkey: Option<Vec<u8>> = join
        .pubkey
        .as_deref()
        .and_then(|k| B64.decode(k).ok())
        .filter(|v| v.len() == 32 || v.len() == 65);

    let kx = match (join.kx_pubkey.as_deref(), join.kx_sig.as_deref()) {
        (Some(p), Some(s)) => match (B64.decode(p), B64.decode(s)) {
            (Ok(p), Ok(s)) if p.len() == 65 && p[0] == 0x04 && s.len() == 64 => {
                Some(PeerKx { pubkey: p, sig: s })
            }
            _ => None,
        },
        _ => None,
    };

    // A page from before 0.6.0, still open across the upgrade, asks for
    // heartbeats and sends no key-agreement key (every 0.6.0 page sends
    // one). It does not understand HELD, so a frame of its that waits ten
    // seconds for its turn makes it give the connection up and come back as
    // a newcomer to any running vote, which a member flooding the room could
    // use to change the link without it (flood review 2 round 2, N1). It
    // also cannot be handed a rotated key or vote on a removal. A page from
    // 0.5.6 on says it understands a reload notice and gets ERROR 4016: it
    // stops trying, keeps its text on screen and asks its user to copy
    // anything recent and reload. A 0.5.5 page or older knows no answer that
    // asks for a reload; ERROR 4004 makes it say "your latest edits did not
    // reach anyone. Copy your work out", keep its text on screen and keep
    // trying, which is the safest for that text, though the reason it gives
    // is wrong. Its key has been checked, so this says nothing to a guesser.
    let reload_notice = join.reload_notice;
    drop(join);
    if caps.heartbeat && kx.is_none() {
        let code = if reload_notice { WireCode::ReloadRequired } else { WireCode::FrameTooLarge };
        // At the floor, like a refusal at a full room below, and for its
        // reason: nothing has been paid for this one either.
        tokio::time::sleep_until(answer_at).await;
        let _ = sink.send(Message::Binary(error_frame(room_id, code))).await;
        let _ = sink
            .send(Message::Close(Some(axum::extract::ws::CloseFrame { code: u16::from(code), reason: "".into() })))
            .await;
        return Err(code);
    }

    // A join puts a PEER_JOIN in every member's queue now and a PEER_LEAVE
    // when the connection goes. Both are paid for out of the room's budget
    // before the connection is let in, waiting its turn like a frame, so
    // join churn reaches nobody's queue faster than the room may send
    // (flood review F2). It waits rather than fails: the key was right.
    let write_limit = cfg.socket_idle_limit;
    let budget = room.inbound(&cfg);
    let mut flow = budget.flow(&ip);
    // At a full room nothing is paid and nothing waits: `join` refuses it
    // below, and connections kept at the door would otherwise spend the room's
    // budget on joins that never happen.
    while !room.is_full() {
        match budget.take(&mut flow, JOIN_COST, std::time::Instant::now()) {
            Ok(()) => break,
            Err(wait) => tokio::time::sleep(wait).await,
        }
    }
    budget.withdraw(&flow);

    // The real bound on a peer's outbound queue is
    // `max_queued_bytes_per_conn`, enforced by `PeerTx`, which charges every
    // frame a slot's worth of overhead. Slots are sized so they never run out
    // first: with a fixed 512, one member's extra connections could fill them
    // with tiny frames while the byte count looked empty, and the peer was
    // dropped. The channel allocates slots as they are used.
    let (tx, mut rx) =
        mpsc::channel::<Bytes>(crate::runar::room::slots_for(cfg.max_queued_bytes_per_conn));
    let peer_tx = crate::runar::room::PeerTx::new(tx, cfg.max_queued_bytes_per_conn)
        .with_indexes(indexed);
    let queue_meter = peer_tx.meter();
    let final_error = peer_tx.close_flag();
    let dropped = peer_tx.drop_flag();
    let ticket_slot = peer_tx.ticket_slot();
    let generation = auth.expect("checked above");
    let (entry, view) = match room.join(generation, session_pubkey.clone(), kx, peer_tx) {
        Ok(joined) => joined,
        // Not before a wrong key would be answered. A refusal here costs the
        // room's budget nothing, so without the floor someone with the key
        // could ask again the moment they were refused, 20,000 times a second
        // (review C, RC-3). The sockets that wait are counted like any other.
        Err(JoinError::Full) => {
            tokio::time::sleep_until(answer_at).await;
            let _ = sink.send(Message::Binary(error_frame(room_id, WireCode::RoomFull))).await;
            return Err(WireCode::RoomFull);
        }
        // Amendment J: a client that sent no key-agreement key cannot be
        // handed the key of a rotated room, and would write under a key
        // someone who left holds. `add_peer` decides this under the room's
        // locks, so a step on another thread cannot slip between the check
        // and the insert.
        Err(JoinError::Rotated) => {
            let _ = sink.send(Message::Binary(error_frame(room_id, WireCode::ProtocolError))).await;
            let _ = sink
                .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                    code: u16::from(WireCode::ProtocolError),
                    reason: "".into(),
                })))
                .await;
            return Err(WireCode::ProtocolError);
        }
        // The room's link changed between the key check and now: the key
        // this JOIN presented no longer opens it.
        Err(JoinError::Rekeyed) => {
            return refuse_join(&mut sink, room_id, answer_at).await;
        }
        Err(JoinError::AuthLockedOut(_)) => {
            return refuse_join(&mut sink, room_id, answer_at).await;
        }
        // A newer restart ticket replaced the room after it was looked up
        // (audit S6), or the room's ticket has been issued and this process
        // is stopping (audit H1). Closed as a restart, so the client joins
        // again: the room that replaced it, or the next process.
        Err(JoinError::Replaced) | Err(JoinError::HandedOver) => {
            let _ = sink
                .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                    code: u16::from(WireCode::ServiceRestart),
                    reason: "".into(),
                })))
                .await;
            return Err(WireCode::ServiceRestart);
        }
    };
    let peer_id = entry.peer_id;
    flow.let_in();

    {
        // One read guard, dropped before anything else is locked. These three
        // used to be separate `room.log.read()` calls inside the literal below,
        // and temporaries live to the end of the statement, so the first guard
        // was still held when the second was asked for. std's RwLock (futex on
        // Linux, the queue lock on macOS) makes a new reader wait behind a
        // waiting writer, and that writer waits for the first guard: the two
        // worker threads would wait on each other for good, and every later
        // write to the room would take another worker with it. It also held
        // the log lock while `roster_json` took the peers lock.
        let (log_len, base_index, has_snapshot, older_root) = {
            let log = room.log.read().unwrap();
            (log.log_len(), log.base_index(), log.has_snapshot(), log.holds_older_root())
        };
        let ack = JoinAck {
            peer_id: B64.encode(peer_id),
            epoch: view.epoch,
            root_epoch: view.root_epoch,
            log_len,
            base_index,
            has_snapshot,
            older_root,
            ttl: ttl_json(&room),
            elapsed_secs: crate::runar::room::unix_now().saturating_sub(room.created_unix),
            removal_wait_secs: Some(room.removal_wait_secs()).filter(|s| *s > 0),
            ceiling_optout: room.ceiling_optout,
            kdf: KdfJson {
                alg: "argon2id",
                m_kib: room.kdf_m_kib,
                t: room.kdf_t,
                p: room.kdf_p,
                salt: B64.encode(view.salt),
            },
            acks: wants_acks,
            limits: wants_acks.then(|| LimitsJson {
                max_frame_bytes: cfg.max_frame_bytes,
                frames_per_sec: cfg.frames_per_conn_per_sec,
                bytes_per_sec: cfg.bytes_per_conn_per_sec,
            }),
            indexed,
            heartbeat: caps.heartbeat,
            log_id: hex::encode(room.log_id),
            config_blob: view.config_blob.as_ref().map(|b| B64.encode(b)),
            roster: roster_json(&room),
        };
        // Under the same write limit as everything else this connection is
        // sent: a client that never reads would otherwise hold this task, its
        // slot in the room and its queue until TCP gave up.
        let frame = json_frame(room_id, FT_JOIN_ACK, &ack);
        if !matches!(timeout(write_limit, sink.send(Message::Binary(frame))).await, Ok(Ok(()))) {
            room.remove_peer(&peer_id);
            room.connection_ended(&dropped);
            return Err(WireCode::ProtocolError);
        }
    }

    // Joining during a restart countdown: say so at once, rather than let
    // someone start writing into a room with seconds left.
    if let Some(in_secs) = state.restart_in_secs() {
        let notice = restart_notice(room_id, &state.restart_notice_body(in_secs));
        if !matches!(timeout(write_limit, sink.send(Message::Binary(notice))).await, Ok(Ok(()))) {
            room.remove_peer(&peer_id);
            room.connection_ended(&dropped);
            return Err(WireCode::ProtocolError);
        }
    }

    let join_evt = peer_join_event(room_id, peer_id, session_pubkey.as_deref(), entry.joined_at_seq, entry.kx.as_ref());
    room.broadcast_event(&join_evt, None).await;

    let mut limits = ConnLimits::new(&cfg);
    // A frame this connection sent that the room's budget cannot take yet.
    // While one is held this connection's socket is not read, so its own TCP
    // window pushes back on the sender and frames keep their order; what is
    // queued for it is still written out, and so is HELD, which tells a page
    // that asked for heartbeats that its connection is only waiting its turn.
    let mut held: Option<Held> = None;
    let mut conn_ok: ConnResult = Ok(());
    // One sync replay in flight per connection. Each DOC_SYNC_REQ can pull the
    // whole room log, so letting them queue turns one small frame into an
    // unbounded fan-out of spawned tasks and egress.
    let sync_slot = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let mut vote_budget = VoteBudget::new(std::time::Instant::now());
    // Frames answering this connection's own requests: DOC_ACK and PONG.
    let mut direct: Vec<Bytes> = Vec::new();
    // Every limit on a connection counts whole messages, so one that starts a
    // message and never finishes it holds the websocket layer's buffer, up to
    // the transport cap, with nothing to end it. Only a complete binary
    // message counts as progress: control frames may arrive between the
    // fragments of an unfinished message.
    let idle = tokio::time::sleep(cfg.socket_idle_limit);
    tokio::pin!(idle);
    // The idle timer is only looked at between writes, so a client that stops
    // reading its socket would otherwise park this loop inside one write for
    // good, holding its queue, its unfinished inbound message and its slot.
    // A write gets as long as a connection may stay quiet: a full frame
    // still goes out in time over a link of about 6 KB a second.
    let mut write_stalled = false;

    loop {
        let wake = held.as_ref().map_or_else(tokio::time::Instant::now, Held::wake);
        tokio::select! {
            // A message that has arrived is read before the idle deadline is
            // checked, so a connection whose presence frames waited unread
            // behind a slow write is not closed as idle when both are ready.
            biased;
            // The process is stopping and this connection's restart ticket
            // has arrived (audit T2). It goes ahead of everything queued,
            // which is thrown away: the room on the next process starts
            // empty and the member's page sends its whole copy again. Then
            // the connection closes as a restart.
            //
            // Except for a removal or link change still queued: the ticket
            // is for the room after it, and without the commit the member
            // never gets the new link and is refused by the room its own
            // ticket brings back (second audit, MR-2). Those go first, in
            // order. There are few: a commit needs the vote of every member
            // who was there when it was asked for, so all but one of those
            // queued here are ones this member approved. A key step is not
            // kept. One before a commit has been read by a member who voted,
            // since the request came after it and holds further steps, and
            // one after it can be handed over again in the next process. All
            // of it shares the one write limit the ticket had.
            //
            // And a PURGE still queued goes instead of the ticket: the room
            // was shredded after its ticket was issued, and the ticket would
            // bring it back on a process that never heard of the shred.
            () = ticket_slot.handed() => {
                let mut last_frames = Vec::new();
                let mut purge = None;
                while let Ok(queued) = rx.try_recv() {
                    queue_meter.release(queued.len());
                    match queued.get(3) {
                        Some(&FT_EVICT_COMMIT) => last_frames.push(queued),
                        Some(&FT_PURGE) => purge = Some(queued),
                        _ => {}
                    }
                }
                let purged = purge.is_some();
                if let Some(last) = purge.or_else(|| ticket_slot.take()) {
                    last_frames.push(last);
                    let send_all = async {
                        for frame in last_frames {
                            sink.send(Message::Binary(frame)).await?;
                        }
                        Ok::<_, axum::Error>(())
                    };
                    match timeout(write_limit, send_all).await {
                        Ok(Ok(())) if purged => conn_ok = Err(WireCode::Purged),
                        Ok(Ok(())) => {
                            ticket_slot.mark_written();
                            conn_ok = Err(WireCode::ServiceRestart);
                        }
                        Ok(Err(_)) => {}
                        Err(_) => write_stalled = true,
                    }
                }
                break;
            }
            inbound = stream.next(), if held.is_none() => {
                match inbound {
                    Some(Ok(Message::Binary(data))) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + cfg.socket_idle_limit);
                        // This connection's last frame is queued (ERROR 4005,
                        // 4014 or 4017), or the room has dropped it: nothing it
                        // sends now is acted on, so a peer the room has just
                        // removed cannot slip one more edit in under the
                        // epoch it held.
                        if final_error.get().is_some() || dropped.is_set() {
                            continue;
                        }
                        if data.len() > cfg.max_frame_bytes {
                            conn_ok = Err(WireCode::FrameTooLarge);
                            break;
                        }
                        if !limits.allow(data.len(), std::time::Instant::now()) {
                            conn_ok = Err(WireCode::RateLimited);
                            break;
                        }
                        let now = tokio::time::Instant::now();
                        let notice = caps.heartbeat.then(|| now + HELD_NOTICE_AFTER);
                        held = Some(Held { data, since: now, taken: false, retry: now, notice });
                    }
                    Some(Ok(Message::Text(_))) => {
                        conn_ok = Err(WireCode::ProtocolError);
                        break;
                    }
                    // Control frames do not reset the idle deadline, and with the
                    // inbound arm read first a steady stream of them could keep
                    // the deadline arm from ever being polled, so look here too.
                    // They are held to the connection's own limits like any
                    // message. They used to pass none of them, and each Ping
                    // costs a Pong (second audit, MM-1). No browser sends
                    // one from a page.
                    Some(Ok(Message::Ping(p) | Message::Pong(p))) => {
                        if idle.is_elapsed() {
                            conn_ok = Err(WireCode::Idle);
                            break;
                        }
                        if !limits.allow(p.len(), std::time::Instant::now()) {
                            conn_ok = Err(WireCode::RateLimited);
                            break;
                        }
                    }
                    // A Close: the stream ends next.
                    Some(Ok(Message::Close(_))) => {}
                    Some(Err(_)) | None => break,
                }
            }
            // Not while a frame is held: this connection has sent a whole
            // message and its socket is not being read, so nothing it could
            // hold grows, and the room's budget always takes the frame in the
            // end (one frame never costs more than the burst, and waiting
            // frames are served in turn). The deadline starts again once the
            // room takes it, below.
            () = &mut idle, if held.is_none() => {
                conn_ok = Err(WireCode::Idle);
                break;
            }
            _ = tokio::time::sleep_until(wake), if held.is_some() => {}
            outbound = rx.recv() => {
                match outbound {
                    Some(bytes) => {
                        let is_purge = bytes.len() >= HEADER_LEN && bytes[3] == FT_PURGE;
                        let closing = final_error.get();
                        let last = if bytes.len() >= HEADER_LEN && bytes[3] == FT_ERROR { closing } else { None };
                        let n = bytes.len();
                        let wrote = credited(&mut limits, write_frame(&mut sink, bytes, write_limit, &dropped, &ticket_slot, closing.is_some())).await;
                        // Quota returns once the frame is off our hands.
                        queue_meter.release(n);
                        match wrote {
                            Wrote::Ok => {}
                            // The ticket is next, at the top of the loop.
                            Wrote::Preempted => continue,
                            Wrote::Ended => break,
                            Wrote::Stalled => {
                                write_stalled = true;
                                break;
                            }
                        }
                        if is_purge {
                            conn_ok = Err(WireCode::Purged);
                            break;
                        }
                        // The last frame this connection gets: ERROR 4005
                        // for a client that cannot be handed the room's new
                        // key, ERROR 4014 for a peer the room removed, 4017
                        // for one its new link was not given to.
                        if let Some(code) = last {
                            conn_ok = Err(code);
                            break;
                        }
                        // Dropped by the room with no final error to send:
                        // the rest of the queue is not drained (review r5
                        // I1). The member resyncs when it rejoins, and its
                        // page sees the drop now rather than once a slow link
                        // has carried everything that was queued.
                        if dropped.is_set() && closing.is_none() {
                            break;
                        }
                    }
                    // The room dropped this connection, and everything
                    // queued before it was sent. A room replaced by a newer
                    // restart ticket is handled after the loop.
                    None => break,
                }
            }
        }

        let Some(mut h) = held.take() else {
            continue;
        };
        // Closed or dropped while the frame waited: it is dropped like any
        // other frame sent after the last error was queued, and gives up its
        // place in the room's line.
        if final_error.get().is_some() || dropped.is_set() {
            budget.withdraw(&flow);
            continue;
        }
        let now = tokio::time::Instant::now();
        // Held for a while: say so, straight to the socket, at most once
        // every few seconds. Nothing is queued for it, so it is charged to
        // nobody's budget and can never fill a queue.
        if h.notice.is_some_and(|at| now >= at) {
            let body = serde_json::json!({ "held_ms": (now - h.since).as_millis() as u64 });
            match credited(&mut limits, write_frame(&mut sink, json_frame(room_id, FT_HELD, &body), write_limit, &dropped, &ticket_slot, false)).await {
                Wrote::Ok => {}
                // The restart ticket goes next, and the held frame with the
                // rest of what this connection sent is dropped.
                Wrote::Preempted => {
                    budget.withdraw(&flow);
                    continue;
                }
                Wrote::Ended => break,
                Wrote::Stalled => {
                    write_stalled = true;
                    break;
                }
            }
            h.notice = Some(now + HELD_NOTICE_EVERY);
        }
        // The room's inbound budget, shared by all of its connections, for
        // every frame that reaches anyone else (ADR 0017). A frame it cannot
        // take yet is held, never refused: see `heimdall::roombudget`.
        if now < h.retry {
            held = Some(h);
            continue;
        }
        if !h.taken && reaches_others(&h.data) {
            if let Err(wait) = budget.take(&mut flow, budget_cost(&h.data), std::time::Instant::now()) {
                h.retry = now + wait;
                held = Some(h);
                continue;
            }
        }
        h.taken = true;
        let handled = process_frame(&state, &room, peer_id, &h.data, &sync_slot, &mut vote_budget, caps, &mut direct).await;
        // A commit whose signatures this connection cannot pay for yet waits
        // here too, and everything about it is looked at again then.
        if let Err(Unhandled::Later(wait)) = handled {
            h.retry = tokio::time::Instant::now() + wait;
            held = Some(h);
            continue;
        }
        // What queued up behind the hold in the socket may now arrive at
        // once; the per-connection limits are credited for the time it lasted.
        if now - h.since >= Duration::from_millis(10) {
            limits.credit_hold(now - h.since, std::time::Instant::now());
        }
        // The room has taken the frame, which is progress however long it
        // was held: a hold must not leave the deadline nearly spent.
        idle.as_mut().reset(tokio::time::Instant::now() + cfg.socket_idle_limit);
        if let Err(Unhandled::Close(code)) = handled {
            conn_ok = Err(code);
            break;
        }
        // Written straight to this socket, in order, rather than through the
        // peer's outbound queue. That queue refuses a frame when it is full
        // and the peer is dropped, and during a large log replay it is full:
        // a client typing through its own sync would be dropped, reconnect,
        // replay, and be dropped again. Awaiting the write also paces this
        // reader to its own socket, which is the backpressure it should have.
        let mut direct_write_failed = false;
        for frame in direct.drain(..) {
            match credited(&mut limits, write_frame(&mut sink, frame, write_limit, &dropped, &ticket_slot, final_error.get().is_some())).await {
                Wrote::Ok => {}
                // The restart ticket goes first; what this connection asked
                // for no longer matters.
                Wrote::Preempted => break,
                Wrote::Ended => {
                    direct_write_failed = true;
                    break;
                }
                Wrote::Stalled => {
                    write_stalled = true;
                    direct_write_failed = true;
                    break;
                }
            }
        }
        if direct_write_failed {
            break;
        }
    }

    // Dropped by a room a newer restart ticket replaced (audit S6): closed
    // with the restart code, so the client joins again with what it holds
    // and either gets into the room that replaced it or is told its key no
    // longer opens it.
    if conn_ok.is_ok() && dropped.is_set() && room.is_replaced() {
        conn_ok = Err(WireCode::ServiceRestart);
    }
    // A client that is not reading would not take the close frame either.
    if let (Err(code), false) = (conn_ok, write_stalled) {
        let close = sink.send(Message::Close(Some(axum::extract::ws::CloseFrame {
            code: u16::from(code),
            reason: "".into(),
        })));
        let _ = timeout(write_limit.min(CLOSE_WRITE_LIMIT), close).await;
    }

    room.remove_peer(&peer_id);
    room.connection_ended(&dropped);
    let leave = peer_leave_event(room_id, peer_id, conn_ok.err());
    room.broadcast_event(&leave, Some(peer_id)).await;
    conn_ok
}

/// The TTL_EXTEND event every member is sent when one of them extends the
/// room's timer.
fn ttl_extend_event(room_id: [u8; 16], sender: [u8; 16], add: u64, effective: u64, remaining: u64, kind: TtlKind) -> Bytes {
    json_frame(
        room_id,
        FT_TTL_EXTEND,
        &serde_json::json!({
            "added_by": B64.encode(sender),
            "add_secs": add,
            "effective_secs": effective,
            "remaining_secs": remaining,
            "kind": match kind {
                TtlKind::Absolute => "absolute",
                TtlKind::IdleEdit => "idle-edit",
                TtlKind::IdlePeers => "idle-peers",
                TtlKind::None => "none",
            },
        }),
    )
}

/// The PEER_JOIN every member is sent for a new connection.
fn peer_join_event(room_id: [u8; 16], peer_id: [u8; 16], pubkey: Option<&[u8]>, joined_at_seq: u64, kx: Option<&PeerKx>) -> Bytes {
    json_frame(
        room_id,
        FT_PEER_JOIN,
        &serde_json::json!({
            "peer_id": B64.encode(peer_id),
            "pubkey": pubkey.map(|k| B64.encode(k)),
            "joined_at_seq": joined_at_seq,
            "kx_pubkey": kx.map(|k| B64.encode(&k.pubkey)),
            "kx_sig": kx.map(|k| B64.encode(&k.sig)),
        }),
    )
}

/// The PEER_LEAVE every member is sent when a connection goes.
fn peer_leave_event(room_id: [u8; 16], peer_id: [u8; 16], reason: Option<WireCode>) -> Bytes {
    json_frame(
        room_id,
        FT_PEER_LEAVE,
        &serde_json::json!({
            "peer_id": B64.encode(peer_id),
            "reason": reason.map(u16::from),
        }),
    )
}

/// Whether a frame is relayed or answered to anyone but its sender, and so
/// counts against the room's inbound budget. PING, DOC_SYNC_REQ and
/// PURGE_ACK are answered to the sender alone (a purge's PURGE goes out
/// once, to everyone, whoever acked last) and stay under the connection's own
/// limit only, so a liveness check is never held behind someone else's
/// flood. Anything unreadable is counted.
fn reaches_others(data: &[u8]) -> bool {
    !matches!(data.get(3), Some(&(FT_PING | FT_DOC_SYNC_REQ | FT_PURGE_ACK)))
}

/// Frames whose bodies are ciphertext under an epoch's content key. Only these
/// are held to the room's epoch; control frames carry nothing to protect.
fn carries_ciphertext(frame_type: u8) -> bool {
    matches!(
        frame_type,
        FT_DOC_UPDATE
            | FT_SNAPSHOT
            | FT_AWARENESS
            | FT_SHRED_REQUEST
            | FT_SHRED_VOTE
            | FT_SHRED_CANCEL
            | FT_EVICT_REQUEST
            | FT_EVICT_VOTE
            | FT_EVICT_CANCEL
    )
}

#[allow(clippy::too_many_arguments)]
async fn process_frame(
    state: &AppState,
    room: &std::sync::Arc<Room>,
    sender: [u8; 16],
    data: &[u8],
    sync_slot: &std::sync::Arc<tokio::sync::Semaphore>,
    vote_budget: &mut VoteBudget,
    caps: Caps,
    direct: &mut Vec<Bytes>,
) -> Result<(), Unhandled> {
    let Some(header) = Header::decode(data) else {
        return Err(Unhandled::Close(WireCode::ProtocolError));
    };
    if header.version != VERSION || header.room_id != room.id {
        return Err(Unhandled::Close(WireCode::ProtocolError));
    }
    if data.len() < HEADER_LEN {
        return Err(Unhandled::Close(WireCode::ProtocolError));
    }
    // A connection the room has removed or is closing (ERROR 4014 or 4005
    // queued) can still be reading while its last error drains. Nothing it
    // sends is relayed, logged or applied. That is not checked here: a check
    // made on its own lock could pass and then be overtaken by a commit on
    // another worker thread before the frame is acted on. Each action below
    // decides it under the `peers` guard the action itself takes, which is
    // the guard a commit or a step closes a connection under (`live` in
    // room.rs). What a closing connection is still sent directly (an
    // EPOCH_STALE error, a PONG) goes only to itself.
    let frame_bytes = Bytes::copy_from_slice(data);

    // Amendment J: ciphertext from an epoch the room has left is refused once
    // the overlap has passed, and so is ciphertext from one it has not
    // reached. A snapshot rebases history, so it must be current.
    if carries_ciphertext(header.frame_type) {
        let admit = room.admit_epoch(header.epoch, std::time::Instant::now(), state.cfg.epoch_overlap);
        match admit {
            Admit::Current => {}
            // A snapshot rebases history, so it must be current. One from the
            // epoch just left is dropped without an answer: the member that
            // rotated is usually the snapshotter, and must not be made to
            // reconnect for a snapshot sent between its step and the echo.
            Admit::Overlap if header.frame_type == FT_SNAPSHOT => return Ok(()),
            Admit::Overlap => {}
            Admit::Stale => {
                if header.frame_type == FT_DOC_UPDATE && caps.acks {
                    let body = serde_json::json!({ "ok": false, "epoch": room.epoch() });
                    direct.push(json_frame(room.id, FT_DOC_ACK, &body));
                } else {
                    direct.push(error_frame(room.id, WireCode::EpochStale));
                }
                return Ok(());
            }
        }
    }

    match header.frame_type {
        FT_DOC_UPDATE => {
            // Stored and relayed under one `peers` guard with the check that
            // the sender is still a member (`Room::append_update`). None: it
            // was removed or is being closed, so nothing is stored, relayed
            // or acknowledged.
            match room.append_update(&frame_bytes, sender, header.epoch) {
                None => {}
                Some(Ok(index)) => {
                    room.touch();
                    // The client keeps every update until this comes back, and
                    // sends it again on its next connection if it never does.
                    // That is what makes an edit typed into a connection that
                    // has silently died recoverable: the browser reports such
                    // a socket as open until TCP gives up, and nothing sent in
                    // that time arrives anywhere.
                    if caps.acks {
                        let body = serde_json::json!({ "ok": true, "index": index });
                        direct.push(json_frame(room.id, FT_DOC_ACK, &body));
                    }
                }
                Some(Err(_)) => {
                    room.touch();
                    send_direct(room, sender, error_frame(room.id, WireCode::FrameTooLarge));
                    if caps.acks {
                        let body = serde_json::json!({ "ok": false });
                        direct.push(json_frame(room.id, FT_DOC_ACK, &body));
                    }
                }
            }
            Ok(())
        }

        FT_AWARENESS => {
            // Lossy: skipped for a peer whose queue is busy, never a reason
            // to drop it (ADR 0017).
            room.relay_presence(&frame_bytes, sender);
            Ok(())
        }

        FT_SNAPSHOT => {
            if frame_bytes.len() < HEADER_LEN + 8 {
                return Err(Unhandled::Ignored);
            }
            let covers = u64::from_be_bytes([
                data[32], data[33], data[34], data[35], data[36], data[37], data[38], data[39],
            ]);
            // Deterministic election (spec §5.8): only the lowest
            // joined_at_seq peer currently in the room may compact the log.
            // Anything else is refused before it can truncate history. The
            // election, the membership check and the write are one critical
            // section in the room.
            match room.apply_snapshot_from(&frame_bytes, sender, header.epoch, covers) {
                None => {}
                Some(true) => room.touch(),
                // Straight to this socket, in order with the PONG for a PING
                // sent behind it: that is how a member that offered the
                // snapshot a re-root needs knows this error was about it.
                Some(false) => direct.push(error_frame(room.id, WireCode::ProtocolError)),
            }
            Ok(())
        }

        FT_DOC_SYNC_REQ => {
            let from_index: u64 = small_body::<SyncReqBody>(data).and_then(|b| b.from_index).unwrap_or(0);
            // The permit caps this at one replay per connection: without it,
            // a peer could fire sync requests at the frame limit and have the
            // server walk the whole log for each one, even while a replay is
            // still running.
            let Ok(permit) = sync_slot.clone().try_acquire_owned() else {
                return Ok(());
            };
            let Some(tx) = room.sender_for(&sender) else {
                return Ok(());
            };
            // The answer stops at the log's length now. Anything written later
            // reaches this connection live.
            let end = room.log.read().unwrap().log_len();
            let room = room.clone();
            // Spawned off the connection's critical path, so waiting for
            // queue space is real backpressure while the select loop drains
            // the queue.
            tokio::spawn(async move {
                let _permit = permit;
                replay(&room, sender, &tx, from_index, end).await;
            });
            Ok(())
        }

        FT_EPOCH_KEY => {
            let now = std::time::Instant::now();
            // Decision and fan-out are one critical section in the room, so
            // every peer sees steps in the order the server decided them.
            let _ = room.step_epoch(
                header.epoch,
                now,
                state.cfg.epoch_min_interval,
                &frame_bytes,
                sender,
                &error_frame(room.id, WireCode::ProtocolError),
            );
            Ok(())
        }

        FT_SHRED_REQUEST | FT_SHRED_VOTE | FT_SHRED_CANCEL => {
            // A request is relayed and its cohort noted in one critical
            // section with the sender's membership check.
            if header.frame_type == FT_SHRED_REQUEST {
                room.relay_shred_request(&frame_bytes, sender);
            } else {
                gjallarhorn::relay(room, &frame_bytes, sender).await;
            }
            Ok(())
        }

        // Amendment K: sealed under the room's content key and relayed like
        // the shred frames. The server reads none of it; it only notes when a
        // request, a vote or a cancel passed, and the commit is where it
        // checks the votes.
        FT_EVICT_REQUEST | FT_EVICT_VOTE | FT_EVICT_CANCEL => {
            // Before relaying, as for SHRED_REQUEST: who could see this
            // request is the cohort its sender's commit is counted against,
            // and the request holds key changes in the room. A cancel from
            // the same sender ends that hold. A request the room takes no
            // note of (a restart brought it back less than a minute ago) is
            // not relayed either: its commit would be refused, so nobody is
            // asked to vote on it.
            match header.frame_type {
                FT_EVICT_REQUEST => {
                    if !room.note_evict_request(sender) {
                        return Ok(());
                    }
                }
                FT_EVICT_CANCEL => room.note_evict_cancel(sender),
                FT_EVICT_VOTE => room.note_evict_vote(sender),
                _ => {}
            }
            gjallarhorn::relay(room, &frame_bytes, sender).await;
            Ok(())
        }

        // Amendment K. Every refusal is silent, like a refused step: a
        // proposer whose commit is not echoed gives up on its own. One whose
        // signatures its connection cannot pay for yet is not refused: it
        // waits (`VoteBudget`).
        FT_EVICT_COMMIT => {
            let Ok(clear) = evict::parse_commit(&data[HEADER_LEN..]) else {
                return Ok(());
            };
            if clear.config_blob.len() > state.cfg.max_config_blob_bytes
                || !verifier::plausible_verifier(&clear.new_verifier)
            {
                return Ok(());
            }
            // Every cheap check first, under the room's locks: the header
            // epoch, the sender among the voters, its recorded request, and
            // the voters distinct and exactly its cohort. A frame that fails
            // one costs no signature work. This also gives the room's root,
            // which every vote names, and each voter's signing key.
            let now = std::time::Instant::now();
            let voter_ids: Vec<[u8; 16]> = clear.votes.iter().map(|v| v.voter).collect();
            let Ok((root, voters)) = room.admit_commit(header.epoch, clear.target, &voter_ids, &clear.new_verifier, sender, now) else {
                return Ok(());
            };
            // Then the work is paid for, one token per signature, or waits
            // until it can be. The room may move meanwhile, so a commit that
            // waited comes back through every check above.
            if let Err(wait) = vote_budget.take(voters.len(), now) {
                return Err(Unhandled::Later(wait));
            }
            // The votes signed a commitment to the new way in, which the
            // clear part opens: any other verifier or opening gives another
            // commitment, and every signature fails.
            let commitment = evict::way_commitment(&room.id, &clear.new_verifier, &clear.opening);
            // Signatures are checked outside the room's locks, against the
            // keys the voters joined with. `commit_eviction` then checks
            // everything again under the locks, the root among it, and that
            // every voter is still connected with that key, so the room may
            // move while the checks give way to other tasks: 32 of them in
            // one go held a worker for a few milliseconds, and a small
            // server has only one or two.
            for (v, (_, key)) in clear.votes.iter().zip(&voters) {
                // The statement names the target's peer id and key digest
                // exactly as the clear part gives them; the room then treats
                // every connection holding that key as the target.
                let msg = evict::statement(
                    &room.id,
                    &clear.request_id,
                    root,
                    clear.target.as_ref(),
                    &v.voter,
                    &commitment,
                );
                room.count_vote_check();
                if !evict::verify_vote(key, &msg, &v.sig) {
                    return Ok(());
                }
                tokio::task::yield_now().await;
            }
            let reroot = ReRoot {
                at_epoch: header.epoch,
                root,
                target: clear.target,
                voters,
                verifier: clear.new_verifier,
                salt: clear.new_salt,
                config_blob: (!clear.config_blob.is_empty()).then(|| Bytes::copy_from_slice(clear.config_blob)),
            };
            match room.commit_eviction(
                &reroot,
                std::time::Instant::now(),
                &frame_bytes,
                sender,
                &error_frame(room.id, WireCode::Evicted),
                &error_frame(room.id, WireCode::ProtocolError),
                state.cfg.restart_key.as_ref(),
            ) {
                Ok(epoch) => tracing::info!(epoch, "room re-rooted by an eviction or link change"),
                Err(why) => tracing::debug!(?why, "eviction commit refused"),
            }
            Ok(())
        }

        FT_TTL_EXTEND => {
            let add_secs = small_body::<TtlExtendBody>(data).and_then(|b| b.add_secs);
            if let Some(add) = add_secs {
                if !(1..=720 * 3600).contains(&add) {
                    return Err(Unhandled::Ignored);
                }
                // Applied only while the sender is a live member, decided under
                // the `peers` guard with the extension itself.
                if room.extend_ttl_from(sender, add).is_none() {
                    return Ok(());
                }
                room.touch();
                let effective = match room.ttl.kind {
                    TtlKind::None => 0,
                    _ => room.effective_ttl_secs(),
                };
                // The server clamps extensions at a ceiling, so `add_secs` is
                // a request, not a result. Clients must re-anchor on a value
                // the server computed. Otherwise the extender's local clock
                // drifts past the real deadline (and double-counts its own
                // request on top of the broadcast).
                let remaining = remaining_secs(room);
                let evt = ttl_extend_event(room.id, sender, add, effective, remaining, room.ttl.kind);
                room.broadcast_event(&evt, None).await;
            }
            Ok(())
        }

        FT_PURGE_ACK => {
            let request_id = small_body::<PurgeAckBody>(data).and_then(|b| b.request_id);
            if let Some(request_id) = request_id {
                if request_id.len() > crate::runar::room::MAX_PURGE_REQUEST_ID_LEN {
                    return Err(Unhandled::Ignored);
                }
                match room.note_purge_ack(&request_id, sender) {
                    PurgeAckStatus::Pending => {}
                    // The request id is the client's own text, so it is
                    // not logged (audit S7). Written with `%` it put
                    // newlines and terminal escapes into the log as sent, and
                    // a lone member of a room it made is the whole cohort.
                    PurgeAckStatus::AllAcked(_) => {
                        tracing::info!("all connected peers acked; purging");
                        surtr::purge_room(&state.rooms, room, "shred-consensus").await;
                    }
                    // Someone left without acking a moment ago (amendment A).
                    // The members have all acked and are wiping, and none of
                    // them sends another ack, so a timer settles it.
                    PurgeAckStatus::Deferred(id, after) => {
                        tokio::spawn(settle_purge_later(state.clone(), room.clone(), id, after));
                    }
                }
            }
            Ok(())
        }

        // Answered straight to this socket, like DOC_ACK, so a queue full of
        // relay traffic cannot make a live connection look dead. The roster
        // rides along: it is taken here, in the task that writes it, so no
        // earlier view of it can arrive after a later one (amendment G).
        // Only for a live member: a connection the room has dropped or is
        // closing is not answered, so its page's liveness check tells it
        // that it is out (review r5 I1).
        FT_PING if caps.heartbeat => {
            if !room.is_live(&sender) {
                return Ok(());
            }
            // Read before the roster, one lock at a time. Taken after every
            // frame this connection sent before its PING, so a member that
            // sent a snapshot under a new root learns here whether it was
            // taken and left nothing out (amendment K).
            let older_root = room.log.read().unwrap().holds_older_root();
            direct.push(json_frame(
                room.id,
                FT_PONG,
                &serde_json::json!({ "roster": roster_json(room), "older_root": older_root }),
            ));
            Ok(())
        }

        _ => Err(Unhandled::Close(WireCode::ProtocolError)),
    }
}

/// Settle a purge `Deferred` by the room, after its wait, and again for as
/// long as the room keeps putting it off. One timer per set of acks at a time
/// (`PurgeAckSet::scheduled`), so at most `MAX_PURGE_REQUEST_IDS` per room.
async fn settle_purge_later(state: AppState, room: std::sync::Arc<Room>, request_id: String, mut after: std::time::Duration) {
    loop {
        tokio::time::sleep(after).await;
        match room.settle_purge(&request_id) {
            PurgeAckStatus::Pending => return,
            PurgeAckStatus::Deferred(_, again) => after = again,
            // Not logged: the request id is the client's own text (audit S7).
            PurgeAckStatus::AllAcked(_) => {
                tracing::info!("all connected peers acked; purging");
                surtr::purge_room(&state.rooms, &room, "shred-consensus").await;
                return;
            }
        }
    }
}

fn roster_json(room: &Room) -> Vec<RosterJson> {
    room.roster()
        .into_iter()
        .map(|p| RosterJson {
            peer_id: B64.encode(p.peer_id),
            pubkey: p.pubkey.map(|k| B64.encode(k)),
            joined_at_seq: p.joined_at_seq,
            kx_pubkey: p.kx.as_ref().map(|k| B64.encode(&k.pubkey)),
            kx_sig: p.kx.as_ref().map(|k| B64.encode(&k.sig)),
        })
        .collect()
}

/// The frame that carries a room's restart ticket to one of its members, just
/// before the connection is closed (amendment I).
pub fn restart_ticket(room_id: [u8; 16], ticket: &str) -> Bytes {
    json_frame(room_id, FT_RESTART_TICKET, &serde_json::json!({ "ticket": ticket }))
}

fn send_direct(room: &Room, target: [u8; 16], payload: Bytes) {
    let peers = room.peers.lock().unwrap();
    if let Some(p) = peers.iter().find(|p| p.peer_id == target) {
        let _ = p.tx.try_send(payload);
    }
}

/// How long a replay may make no progress, at 20 ms a try, before it decides
/// the reader has stopped draining and gives up.
const REPLAY_PATIENCE: u32 = 600;

/// Sends a DOC_SYNC_REQ's answer from `from_index` up to `end`, reading the
/// log a step at a time and only as much as the connection's queue has room
/// for (`RoomLog::replay_step`). While it waits it holds nothing, so an entry
/// a snapshot drops from the log is freed at once instead of staying alive
/// here outside the budget. It uses only the half of the queue presence may
/// use too (`PeerTx::try_send_lossy`), so an edit or a removal frame relayed
/// while it runs never finds the queue full. Each entry is counted with the
/// most a relayed frame grows by: the queue's per-frame charge, the sender,
/// and the log index for a connection that asked for indexes.
async fn replay(room: &Room, sender: [u8; 16], tx: &crate::runar::room::PeerTx, from_index: u64, end: u64) {
    use crate::runar::log::ReplayStep;
    let mut next = from_index;
    let mut first = true;
    let mut stalled = 0u32;
    loop {
        let step = room.log.read().unwrap().replay_step(next, end, first, tx.lossy_free_bytes(), crate::runar::room::RELAY_OVERHEAD, 64);
        // Read before this check, so nothing in `step` was written after a
        // commit that removed the sender: if the commit had happened first,
        // the sender would not be live here. The log guard is already
        // dropped, as the lock order requires. Checked while waiting too, so
        // a member who has left does not have its queue held open here.
        if !matches!(step, ReplayStep::Done) && room.sender_for(&sender).is_none() {
            return;
        }
        let progressed = match step {
            ReplayStep::Done => return,
            ReplayStep::Wait => false,
            ReplayStep::Snapshot { entry, resume_at } => {
                let sent = tx.try_send_lossy(envelop_entry(&entry, None));
                if sent {
                    next = resume_at;
                    first = false;
                }
                sent
            }
            ReplayStep::Entries { entries, first_index } => {
                let mut sent_any = false;
                for (i, entry) in entries.iter().enumerate() {
                    let at = first_index + i as u64;
                    let index = (tx.indexed && entry.frame_type == FT_DOC_UPDATE).then_some(at);
                    if !tx.try_send_lossy(envelop_entry(entry, index)) {
                        break;
                    }
                    next = at + 1;
                    first = false;
                    sent_any = true;
                }
                sent_any
            }
        };
        if progressed {
            stalled = 0;
            continue;
        }
        stalled += 1;
        if stalled >= REPLAY_PATIENCE || tx.is_closed() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn envelop_entry(entry: &LogEntry, index: Option<u64>) -> Bytes {
    let frame = &entry.frame;
    if frame.len() < HEADER_LEN {
        return frame.clone();
    }
    match index {
        Some(i) => crate::runar::room::envelop_indexed(frame, entry.sender, i),
        None => crate::runar::room::envelop(frame, entry.sender),
    }
}

/// The server's own broadcasts are charged to the room's budget at fixed
/// bounds (flood review F2), so the largest of each must fit its bound.
#[cfg(test)]
mod charge_tests {
    use super::*;

    #[test]
    fn a_person_in_the_roster_fits_what_the_write_cap_allows() {
        let one = RosterJson {
            peer_id: B64.encode([2; 16]),
            pubkey: Some(B64.encode([3; 65])),
            joined_at_seq: u64::MAX,
            kx_pubkey: Some(B64.encode([4; 65])),
            kx_sig: Some(B64.encode([1; 64])),
        };
        let len = serde_json::to_vec(&one).unwrap().len() + 1;
        assert!(len <= crate::config::ROSTER_ENTRY_MAX, "a roster entry is {len} bytes");
    }

    #[test]
    fn the_events_a_join_and_a_ttl_extension_send_fit_what_they_are_charged() {
        let kx = PeerKx { pubkey: vec![4; 65], sig: vec![1; 64] };
        let join = peer_join_event([1; 16], [2; 16], Some(&[3; 65]), u64::MAX, Some(&kx));
        assert!(join.len() <= JOIN_EVENT_MAX, "PEER_JOIN is {} bytes", join.len());
        let leave = peer_leave_event([1; 16], [2; 16], Some(WireCode::Idle));
        assert!(leave.len() <= LEAVE_EVENT_MAX, "PEER_LEAVE is {} bytes", leave.len());
        let ttl = ttl_extend_event([1; 16], [2; 16], 720 * 3600, u64::MAX, u64::MAX, TtlKind::IdlePeers);
        assert!(ttl.len() <= TTL_EVENT_MAX, "TTL_EXTEND's event is {} bytes", ttl.len());
        // A TTL_EXTEND is charged at least its event, whatever its own size.
        let mut frame = Header::new(FT_TTL_EXTEND, [1; 16], 0, [0; 4], 0).encode();
        frame.extend_from_slice(br#"{"add_secs":1}"#);
        assert!(budget_cost(&frame) >= ttl.len() + crate::runar::room::QUEUED_FRAME_OVERHEAD);
    }
}

/// What a connection the room has removed or is closing can still send while
/// its last error drains. These call `process_frame` directly, with no socket
/// and no timing: each state is set up first, then every kind of frame is
/// processed as that sender, and nothing may reach anyone else, the log, the
/// epoch or the room's timers.
#[cfg(test)]
mod refusal_timing_tests {
    use super::*;

    /// A refusal answers at the deadline taken when the first message
    /// arrived, however long the work before it took (audit S1). It used to
    /// sleep the floor after the work, so a live room, which parses the JOIN
    /// body before refusing, answered later than a missing room by however
    /// long a large body took to parse.
    #[tokio::test(start_paused = true)]
    async fn a_refusal_answers_at_its_deadline_whatever_the_work_before_it() {
        let floor = Duration::from_millis(250);
        for work in [Duration::ZERO, Duration::from_millis(3), Duration::from_millis(40)] {
            let arrived = tokio::time::Instant::now();
            let answer_at = arrived + floor;
            tokio::time::sleep(work).await;
            let mut sink = futures_util::sink::drain::<Message>();
            assert_eq!(refuse_join(&mut sink, [0u8; 16], answer_at).await, Err(WireCode::AuthFailed));
            assert_eq!(
                tokio::time::Instant::now() - arrived,
                floor,
                "with {work:?} of work before it, the refusal did not answer at the floor"
            );
        }
    }
}

#[cfg(test)]
mod closing_sender_tests {
    use super::*;
    use crate::config::Config;
    use crate::heimdall::verifier::hash_auth_key;
    use crate::runar::evict::{key_digest, Target};
    use crate::runar::room::{test_salt, unix_now, CloseFlag, PeerTx, RoomClass, Ttl};

    const ROOM: [u8; 16] = [0x7A; 16];

    struct Peer {
        id: [u8; 16],
        flag: CloseFlag,
        rx: mpsc::Receiver<Bytes>,
    }

    fn state() -> AppState {
        // No step interval, so a step the guard missed would be applied and
        // show up as a moved epoch rather than be refused for being early.
        AppState::new(Config { epoch_min_interval: Duration::ZERO, ..Default::default() })
    }

    fn room() -> std::sync::Arc<Room> {
        std::sync::Arc::new(Room::new(
            ROOM,
            RoomClass::Unlisted,
            unix_now(),
            Ttl::default(),
            false,
            Some(hash_auth_key(&[0x11; 32])),
            65536,
            3,
            1,
            test_salt(),
            None,
            1 << 20,
            5,
            32,
        ))
    }

    fn key(n: u8) -> Vec<u8> {
        vec![n; 32]
    }

    fn peer(r: &Room, n: u8, with_kx: bool) -> Peer {
        let (tx, rx) = mpsc::channel(64);
        let tx = PeerTx::new(tx, 1 << 20);
        let flag = tx.close_flag();
        let kx = with_kx.then(|| PeerKx { pubkey: vec![4u8; 65], sig: vec![1u8; 64] });
        let id = r.add_peer(Some(key(n)), kx, tx).unwrap().peer_id;
        Peer { id, flag, rx }
    }

    fn frame(ft: u8, epoch: u32, body: &[u8]) -> Vec<u8> {
        let mut f = Header::new(ft, ROOM, epoch, [1, 2, 3, 4], 0).encode();
        f.extend_from_slice(body);
        f
    }

    async fn process(state: &AppState, r: &std::sync::Arc<Room>, sender: [u8; 16], data: &[u8]) {
        let slot = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let mut direct = Vec::new();
        let caps = Caps { acks: true, heartbeat: true };
        let _ = process_frame(state, r, sender, data, &slot, &mut VoteBudget::full(), caps, &mut direct).await;
    }

    fn drain(p: &mut Peer) -> Vec<Bytes> {
        let mut out = Vec::new();
        while let Ok(f) = p.rx.try_recv() {
            out.push(f);
        }
        out
    }

    fn commit(r: &Room, sender: [u8; 16], voters: &[(&Peer, u8)], target: Option<Target>) -> u32 {
        let rr = ReRoot {
            at_epoch: r.epoch(),
            root: r.root_epoch(),
            target,
            voters: voters.iter().map(|(p, n)| (p.id, key(*n))).collect(),
            verifier: hash_auth_key(&[0x22; 32]),
            salt: [0x33; 16],
            config_blob: None,
        };
        r.note_evict_request(sender);
        for (p, _) in voters {
            r.note_evict_vote(p.id);
        }
        r.commit_eviction(
            &rr,
            std::time::Instant::now(),
            &Bytes::from(frame(FT_EVICT_COMMIT, rr.at_epoch, b"commit")),
            sender,
            &error_frame(ROOM, WireCode::Evicted),
            &error_frame(ROOM, WireCode::ProtocolError),
            None,
        )
        .expect("the commit is applied")
    }

    /// A link change `sender` alone approves, which the room would take from
    /// a member alone in it but for the signature, checked after the sender.
    fn own_commit(r: &Room, sender: [u8; 16]) -> Vec<u8> {
        let clear = evict::CommitClear {
            request_id: [9; 16],
            target: None,
            new_verifier: hash_auth_key(&[0x44; 32]),
            opening: [0x66; 32],
            new_salt: [0x55; 16],
            config_blob: &[],
            votes: vec![evict::Vote { voter: sender, sig: [0; 64] }],
            tail: &[],
        };
        let mut body = evict::encode_clear(&clear);
        body.push(0);
        frame(FT_EVICT_COMMIT, r.epoch(), &body)
    }

    /// Every frame a member can send, at the room's current epoch (a step at
    /// the next), processed as `sender`. Afterwards nobody else has been sent
    /// anything, and the log, the epoch and the room's timer are unchanged.
    async fn assert_nothing_lands(state: &AppState, r: &std::sync::Arc<Room>, sender: [u8; 16], others: &mut [&mut Peer]) {
        let epoch = r.epoch();
        let probes: [(&str, Vec<u8>); 13] = [
            ("DOC_UPDATE", frame(FT_DOC_UPDATE, epoch, b"late edit")),
            ("AWARENESS", frame(FT_AWARENESS, epoch, b"late cursor")),
            ("EVICT_REQUEST", frame(FT_EVICT_REQUEST, epoch, b"late request")),
            ("EVICT_VOTE", frame(FT_EVICT_VOTE, epoch, b"late vote")),
            ("SHRED_REQUEST", frame(FT_SHRED_REQUEST, epoch, b"late shred")),
            ("EVICT_CANCEL", frame(FT_EVICT_CANCEL, epoch, b"late cancel")),
            ("EVICT_COMMIT", own_commit(r, sender)),
            ("SHRED_VOTE", frame(FT_SHRED_VOTE, epoch, b"late shred vote")),
            ("PURGE_ACK", frame(FT_PURGE_ACK, 0, br#"{"request_id":"late"}"#)),
            ("EPOCH_KEY step", frame(FT_EPOCH_KEY, epoch + 1, b"late step")),
            ("EPOCH_KEY handover", frame(FT_EPOCH_KEY, epoch, b"late handover")),
            ("SNAPSHOT", frame(FT_SNAPSHOT, epoch, &0u64.to_be_bytes())),
            ("TTL_EXTEND", frame(FT_TTL_EXTEND, 0, br#"{"add_secs":600}"#)),
        ];
        for (name, data) in probes {
            let (len, snap) = {
                let log = r.log.read().unwrap();
                (log.log_len(), log.has_snapshot())
            };
            let ttl = r.effective_ttl_secs();
            process(state, r, sender, &data).await;
            for o in others.iter_mut() {
                let got = drain(o);
                assert!(got.is_empty(), "{name} from a closing sender reached another member: {} frame(s)", got.len());
            }
            let log = r.log.read().unwrap();
            assert_eq!(log.log_len(), len, "{name} from a closing sender was logged");
            assert_eq!(log.has_snapshot(), snap, "{name} from a closing sender rebased the log");
            drop(log);
            assert_eq!(r.epoch(), epoch, "{name} from a closing sender moved the epoch");
            assert_eq!(r.current_state(), RoomState::Active, "{name} from a closing sender ended the room");
            assert_eq!(r.effective_ttl_secs(), ttl, "{name} from a closing sender extended the room");
        }
    }

    /// The control: the same frames from a member are relayed, so the
    /// assertions above are not passing because nothing is ever relayed.
    #[tokio::test]
    async fn the_probes_from_a_member_do_land() {
        let s = state();
        let r = room();
        let a = peer(&r, 1, true);
        let mut b = peer(&r, 2, true);
        // The request's hold would keep the step below from landing; the
        // sender's own cancel ends it.
        for ft in [FT_DOC_UPDATE, FT_AWARENESS, FT_EVICT_REQUEST, FT_EVICT_CANCEL, FT_SHRED_REQUEST] {
            process(&s, &r, a.id, &frame(ft, 0, b"x")).await;
            assert_eq!(drain(&mut b).len(), 1, "frame {ft:#x} from a member is relayed");
        }
        assert_eq!(r.log.read().unwrap().log_len(), 1);
        process(&s, &r, a.id, &frame(FT_EPOCH_KEY, 1, b"step")).await;
        assert_eq!(r.epoch(), 1);
    }

    /// H1, end to end through the frame handler: an EVICT_REQUEST holds every
    /// step, a handover still passes, and the sender's EVICT_CANCEL lets the
    /// next step through.
    #[tokio::test]
    async fn a_request_holds_steps_until_its_sender_cancels() {
        let s = state();
        let r = room();
        let a = peer(&r, 1, true);
        let mut b = peer(&r, 2, true);
        let t = peer(&r, 3, true);
        process(&s, &r, a.id, &frame(FT_EVICT_REQUEST, 0, b"request")).await;
        drain(&mut b);
        process(&s, &r, t.id, &frame(FT_EPOCH_KEY, 1, b"step")).await;
        assert_eq!(r.epoch(), 0, "a step was applied while a request was open");
        assert!(drain(&mut b).is_empty(), "a held step was relayed");
        process(&s, &r, t.id, &frame(FT_EPOCH_KEY, 0, b"handover")).await;
        assert_eq!(drain(&mut b).len(), 1, "a handover was held");
        // Someone else's cancel does not end a's hold.
        process(&s, &r, t.id, &frame(FT_EVICT_CANCEL, 0, b"cancel")).await;
        process(&s, &r, t.id, &frame(FT_EPOCH_KEY, 1, b"step")).await;
        assert_eq!(r.epoch(), 0);
        process(&s, &r, a.id, &frame(FT_EVICT_CANCEL, 0, b"cancel")).await;
        drain(&mut b);
        process(&s, &r, t.id, &frame(FT_EPOCH_KEY, 1, b"step")).await;
        assert_eq!(r.epoch(), 1);
        assert_eq!(drain(&mut b).len(), 1);
    }

    #[tokio::test]
    async fn after_a_commit_nothing_the_target_sends_lands() {
        let s = state();
        let r = room();
        let mut t = peer(&r, 3, true);
        let mut a = peer(&r, 1, true);
        let mut b = peer(&r, 2, true);
        let target = Some(Target { peer_id: t.id, key_digest: key_digest(&key(3)) });
        assert_eq!(commit(&r, a.id, &[(&a, 1), (&b, 2)], target), 1);
        assert_eq!(drain(&mut a).len(), 1);
        assert_eq!(drain(&mut b).len(), 1, "b has the commit and nothing else");
        assert_eq!(t.flag.get(), Some(WireCode::Evicted));
        assert_eq!(drain(&mut t).len(), 1, "the target has its error");
        assert_nothing_lands(&s, &r, t.id, &mut [&mut a, &mut b]).await;
    }

    /// The same for a connection that joined during the vote (second audit
    /// SR-1), which the commit closes with 4017.
    #[tokio::test]
    async fn after_a_commit_nothing_a_connection_opened_during_the_vote_sends_lands() {
        let s = state();
        let r = room();
        let mut a = peer(&r, 1, true);
        let mut b = peer(&r, 2, true);
        r.note_evict_request(a.id);
        let mut late = peer(&r, 3, true);
        r.note_evict_vote(b.id);
        let rr = ReRoot {
            at_epoch: 0,
            root: 0,
            target: None,
            voters: vec![(a.id, key(1)), (b.id, key(2))],
            verifier: hash_auth_key(&[0x22; 32]),
            salt: [0x33; 16],
            config_blob: None,
        };
        let relayed = Bytes::from(frame(FT_EVICT_COMMIT, 0, b"commit"));
        let none = Bytes::new();
        assert_eq!(r.commit_eviction(&rr, std::time::Instant::now(), &relayed, a.id, &none, &none, None), Ok(1));
        assert_eq!((drain(&mut a).len(), drain(&mut b).len()), (1, 1));
        assert_eq!(late.flag.get(), Some(WireCode::LeftOut));
        let got = drain(&mut late);
        assert_eq!(got.iter().map(|f| f[3]).collect::<Vec<_>>(), [FT_ERROR], "it has its error and not the commit");
        assert_nothing_lands(&s, &r, late.id, &mut [&mut a, &mut b]).await;
    }

    /// The window the review found: the target's close flag is set and it is
    /// still in the room's list. Before the fix, its frames passed a
    /// membership check made on a separate lock and were relayed.
    #[tokio::test]
    async fn a_connection_whose_close_flag_is_set_is_not_heard_while_still_listed() {
        let s = state();
        let r = room();
        // Joined first, so it would also be the one elected to snapshot.
        let t = peer(&r, 3, true);
        let mut a = peer(&r, 1, true);
        let mut b = peer(&r, 2, true);
        t.flag.set(WireCode::Evicted);
        assert!(r.roster().iter().any(|p| p.peer_id == t.id), "the test needs it listed");
        assert_nothing_lands(&s, &r, t.id, &mut [&mut a, &mut b]).await;
    }

    /// Review r5 I1. A connection the room has dropped (a full queue) used
    /// to get its PONG while its socket drained, so the page's liveness check
    /// never told it that it was out of the room. A PING is answered only
    /// for a live member.
    #[tokio::test]
    async fn a_connection_the_room_has_dropped_gets_no_pong() {
        let s = state();
        let r = room();
        let a = peer(&r, 1, true);
        let ping = frame(FT_PING, 0, b"{}");
        let caps = Caps { acks: true, heartbeat: true };
        let slot = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let mut direct = Vec::new();
        let _ = process_frame(&s, &r, a.id, &ping, &slot, &mut VoteBudget::full(), caps, &mut direct).await;
        assert_eq!(direct.len(), 1, "a live member is answered");
        r.remove_peer(&a.id);
        direct.clear();
        let _ = process_frame(&s, &r, a.id, &ping, &slot, &mut VoteBudget::full(), caps, &mut direct).await;
        assert!(direct.is_empty(), "a connection out of the room was answered: {} frame(s)", direct.len());
    }

    #[tokio::test]
    async fn a_peer_a_step_closes_with_4005_is_not_heard_and_leaves_the_roster() {
        let s = state();
        let r = room();
        let mut k = peer(&r, 3, false);
        let mut a = peer(&r, 1, true);
        let mut b = peer(&r, 2, true);
        process(&s, &r, a.id, &frame(FT_EPOCH_KEY, 1, b"step")).await;
        assert_eq!(r.epoch(), 1);
        assert_eq!(k.flag.get(), Some(WireCode::ProtocolError));
        assert!(!drain(&mut k).is_empty(), "the peer without a key has its error");
        drain(&mut a);
        drain(&mut b);
        assert!(!r.roster().iter().any(|p| p.peer_id == k.id), "a peer closed with 4005 is out of the roster at once");
        assert_eq!(r.peer_count(), 2);
        assert_nothing_lands(&s, &r, k.id, &mut [&mut a, &mut b]).await;
    }

    /// A two-vote commit from `a` that passes the cheap checks and stops at
    /// its first signature, which is bad.
    fn bad_commit(r: &Room, a: &Peer, b: &Peer) -> Vec<u8> {
        r.note_evict_request(a.id);
        r.note_evict_vote(b.id);
        let mut new_verifier = [0u8; 32];
        for (i, x) in new_verifier.iter_mut().enumerate() {
            *x = i as u8 + 1;
        }
        let clear = evict::CommitClear {
            request_id: [9; 16],
            target: None,
            new_verifier,
            opening: [4; 32],
            new_salt: [3; 16],
            config_blob: b"",
            votes: vec![evict::Vote { voter: a.id, sig: [0; 64] }, evict::Vote { voter: b.id, sig: [0; 64] }],
            tail: &[],
        };
        let mut body = evict::encode_clear(&clear);
        body.extend_from_slice(b"tail");
        frame(FT_EVICT_COMMIT, 0, &body)
    }

    /// Review I1: a connection pays one token per vote before any signature
    /// is verified. Each of these commits is charged for both its votes, so
    /// all a connection can have saved pays for 32 of them, and the rest are
    /// told to wait.
    #[tokio::test]
    async fn a_connection_pays_for_the_signatures_its_commits_ask_for() {
        let s = state();
        let r = room();
        let a = peer(&r, 1, true);
        let b = peer(&r, 2, true);
        let data = bad_commit(&r, &a, &b);
        let slot = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let caps = Caps { acks: true, heartbeat: true };
        let mut budget = VoteBudget::full();
        let mut waits = 0;
        for _ in 0..200 {
            match process_frame(&s, &r, a.id, &data, &slot, &mut budget, caps, &mut Vec::new()).await {
                Err(Unhandled::Later(wait)) => {
                    assert!(wait <= Duration::from_millis(501), "two checks take half a second to earn, not {wait:?}");
                    waits += 1;
                }
                other => assert_eq!(other, Ok(())),
            }
        }
        let checked = r.vote_checks();
        assert!((32..40).contains(&checked), "{checked} signatures were checked for 200 frames");
        assert!(waits >= 160, "{waits} of 200 frames were told to wait");
        assert_eq!(r.epoch(), 0);
    }

    /// Coming back buys no checks (final sweep, SN-2): a new connection has
    /// saved nothing, however many there are one after another.
    #[tokio::test]
    async fn a_new_connection_has_no_signature_checks_saved_up() {
        let s = state();
        let r = room();
        let started = std::time::Instant::now();
        for n in 0..12u8 {
            let a = peer(&r, n * 2 + 1, true);
            let b = peer(&r, n * 2 + 2, true);
            let data = bad_commit(&r, &a, &b);
            let slot = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
            let caps = Caps { acks: true, heartbeat: true };
            let mut budget = VoteBudget::new(std::time::Instant::now());
            for _ in 0..100 {
                let _ = process_frame(&s, &r, a.id, &data, &slot, &mut budget, caps, &mut Vec::new()).await;
            }
            r.remove_peer(&a.id);
            r.remove_peer(&b.id);
        }
        let earned = started.elapsed().as_secs_f64() * VOTE_CHECKS_PER_SEC;
        let checked = r.vote_checks() as f64;
        assert!(checked <= earned, "{checked} commits were checked for twelve connections in a row, in time that earns {earned:.1}");
    }

    /// The largest commit can always be paid for in the end, the wait named is
    /// long enough, and no time away from it saves up more than the cap.
    #[test]
    fn the_wait_a_commit_is_given_is_what_it_takes_to_pay_for_it() {
        let t0 = std::time::Instant::now();
        for votes in 1..=evict::MAX_VOTES {
            let mut b = VoteBudget::new(t0);
            let wait = b.take(votes, t0).expect_err("a new connection has nothing saved");
            assert!(wait <= Duration::from_millis(8001), "{votes} votes wait {wait:?}, and the page gives up after ten seconds");
            assert_eq!(b.take(votes, t0 + wait), Ok(()), "{votes} votes");
        }
        let mut b = VoteBudget::new(t0);
        let later = t0 + Duration::from_secs(3600);
        assert_eq!([b.take(32, later), b.take(32, later)], [Ok(()), Ok(())], "a commit and the same one again after a step");
        assert!(b.take(1, later).is_err());
    }

    /// A full commit asks for 32 signature checks, a few milliseconds of
    /// work. Done in one go it held the worker for all of it, and the
    /// machines this runs on have one or two. Between checks everything else
    /// that is ready gets its turn.
    #[tokio::test]
    async fn a_commits_signature_checks_let_other_tasks_run_between_them() {
        use ed25519_dalek::Signer as _;
        let s = state();
        let r = room();
        let keys: Vec<_> = (1..=evict::MAX_VOTES as u8).map(|n| ed25519_dalek::SigningKey::from_bytes(&[n; 32])).collect();
        let mut rxs = Vec::new();
        let voters: Vec<[u8; 16]> = keys
            .iter()
            .map(|k| {
                let (tx, rx) = mpsc::channel(64);
                rxs.push(rx);
                let kx = Some(PeerKx { pubkey: vec![4u8; 65], sig: vec![1u8; 64] });
                r.add_peer(Some(k.verifying_key().to_bytes().to_vec()), kx, PeerTx::new(tx, 1 << 20)).unwrap().peer_id
            })
            .collect();
        r.note_evict_request(voters[0]);
        for v in &voters {
            r.note_evict_vote(*v);
        }
        let new_verifier = hash_auth_key(&[0x22; 32]);
        let opening = [0x66; 32];
        let commitment = evict::way_commitment(&ROOM, &new_verifier, &opening);
        let votes = keys
            .iter()
            .zip(&voters)
            .map(|(k, v)| evict::Vote { voter: *v, sig: k.sign(&evict::statement(&ROOM, &[9; 16], 0, None, v, &commitment)).to_bytes() })
            .collect();
        let clear =
            evict::CommitClear { request_id: [9; 16], target: None, new_verifier, opening, new_salt: [3; 16], config_blob: b"", votes, tail: &[] };
        let mut body = evict::encode_clear(&clear);
        body.extend_from_slice(b"tail");

        // What another task on the same worker sees of the checks' progress.
        let seen = std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
        let other = tokio::spawn({
            let (r, seen) = (r.clone(), seen.clone());
            async move {
                loop {
                    seen.lock().unwrap().insert(r.vote_checks());
                    tokio::task::yield_now().await;
                }
            }
        });
        process(&s, &r, voters[0], &frame(FT_EVICT_COMMIT, 0, &body)).await;
        other.abort();
        assert_eq!((r.vote_checks(), r.epoch()), (32, 1), "the commit was checked and applied");
        let turns = seen.lock().unwrap().iter().filter(|n| (1..32).contains(*n)).count();
        assert!(turns >= 30, "another task ran {turns} times between the 32 checks");
    }

    #[tokio::test]
    async fn a_peer_a_commit_closes_with_4005_is_not_heard_and_leaves_the_roster() {
        let s = state();
        let r = room();
        let mut k = peer(&r, 3, false);
        let mut a = peer(&r, 1, true);
        let mut b = peer(&r, 2, true);
        // k is in the cohort, so it votes; the commit then closes it.
        assert_eq!(commit(&r, a.id, &[(&a, 1), (&b, 2), (&k, 3)], None), 1);
        assert_eq!(k.flag.get(), Some(WireCode::ProtocolError));
        assert!(!drain(&mut k).is_empty(), "the peer without a key has its error");
        drain(&mut a);
        drain(&mut b);
        assert!(!r.roster().iter().any(|p| p.peer_id == k.id), "a peer closed with 4005 is out of the roster at once");
        assert_eq!(r.peer_count(), 2);
        assert_nothing_lands(&s, &r, k.id, &mut [&mut a, &mut b]).await;
    }
}

/// What `write_frame` does with the frame in its hand when the restart ticket
/// arrives (audit T2, and second audit MR-2).
#[cfg(test)]
mod preempted_write_tests {
    use super::*;
    use crate::runar::room::PeerTx;

    /// The ticket was already in when the writer took the frame off the
    /// queue: the write was given up before the socket had been offered the
    /// frame, so the frame was gone. An edit may go that way, since the
    /// member sends its whole copy again. A commit may not, and nor may a
    /// PURGE, or the ticket would go out for a shredded room.
    #[tokio::test]
    async fn a_commit_taken_off_the_queue_as_the_ticket_arrives_is_still_written() {
        let (tx, _rx) = mpsc::channel(4);
        let peer = PeerTx::new(tx, 1 << 20);
        assert!(!peer.hand_ticket(Bytes::from_static(b"ticket"), Duration::ZERO).await);
        for (ft, kept) in [(FT_DOC_UPDATE, false), (FT_EVICT_COMMIT, true), (FT_PURGE, true)] {
            let mut written = Vec::new();
            let mut sink = std::pin::pin!(futures_util::sink::unfold(&mut written, |w, m: Message| async move {
                w.push(m);
                Ok::<_, std::convert::Infallible>(w)
            }));
            let frame = Bytes::from(Header::new(ft, [1; 16], 0, [0; 4], 0).encode());
            let wrote = write_frame(&mut sink, frame, Duration::from_secs(1), &peer.drop_flag(), &peer.ticket_slot(), false).await;
            assert_eq!(matches!(wrote, Wrote::Ok), kept, "frame {ft:#x}");
            assert_eq!(written.len(), usize::from(kept), "frame {ft:#x}");
        }
    }
}

/// DOC_SYNC_REQ replays, driven through `process_frame` with a reader whose
/// queue the test drains by hand.
#[cfg(test)]
mod replay_tests {
    use super::*;
    use crate::config::Config;
    use crate::heimdall::verifier::hash_auth_key;
    use crate::runar::room::{test_salt, unix_now, PeerTx, QueueMeter, RoomClass, Ttl};

    const ROOM: [u8; 16] = [0x5E; 16];
    const ENTRY: usize = 16 * 1024;

    struct Reader {
        id: [u8; 16],
        rx: mpsc::Receiver<Bytes>,
        meter: QueueMeter,
    }

    fn room() -> std::sync::Arc<Room> {
        std::sync::Arc::new(Room::new(
            ROOM,
            RoomClass::Unlisted,
            unix_now(),
            Ttl::default(),
            false,
            Some(hash_auth_key(&[0x11; 32])),
            65536,
            3,
            1,
            test_salt(),
            None,
            1 << 24,
            5,
            32,
        ))
    }

    fn frame(ft: u8, body: &[u8]) -> Bytes {
        let mut f = Header::new(ft, ROOM, 0, [1, 2, 3, 4], 0).encode();
        f.extend_from_slice(body);
        Bytes::from(f)
    }

    /// A writer (first in, so the elected snapshotter) and the entries it
    /// stored, each kept so the test can see who else still holds it.
    fn written(r: &Room, n: usize) -> ([u8; 16], Vec<Bytes>) {
        let (tx, rx) = mpsc::channel(512);
        std::mem::forget(rx);
        let writer = r.add_peer(Some(vec![1; 32]), None, PeerTx::new(tx, 1 << 30)).unwrap().peer_id;
        let kept: Vec<Bytes> = (0..n)
            .map(|i| {
                let f = frame(FT_DOC_UPDATE, &vec![i as u8; ENTRY]);
                r.append_update(&f, writer, 0).unwrap().unwrap();
                f
            })
            .collect();
        (writer, kept)
    }

    /// A reader with room for `queue` bytes, which asks for the log from 0.
    async fn replaying(r: &std::sync::Arc<Room>, queue: usize) -> Reader {
        let (tx, rx) = mpsc::channel(512);
        let tx = PeerTx::new(tx, queue).with_indexes(true);
        let meter = tx.meter();
        let id = r.add_peer(Some(vec![2; 32]), None, tx).unwrap().peer_id;
        let state = AppState::new(Config::default());
        let slot = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let mut direct = Vec::new();
        let caps = Caps { acks: false, heartbeat: false };
        let req = frame(FT_DOC_SYNC_REQ, br#"{"from_index":0}"#);
        process_frame(&state, r, id, &req, &slot, &mut VoteBudget::full(), caps, &mut direct).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        Reader { id, rx, meter }
    }

    /// Reads everything the reader is sent until nothing comes for 300 ms,
    /// returning each frame's type and, for an update, its log index.
    async fn drain(reader: &mut Reader) -> Vec<(u8, Option<u64>)> {
        let mut got = Vec::new();
        while let Ok(Some(f)) = tokio::time::timeout(Duration::from_millis(300), reader.rx.recv()).await {
            reader.meter.release(f.len());
            let index = (f[3] == FT_DOC_UPDATE)
                .then(|| u64::from_be_bytes(f[48..56].try_into().unwrap()));
            got.push((f[3], index));
        }
        got
    }

    #[tokio::test]
    async fn a_replay_holds_no_entry_the_log_has_let_go() {
        // S3: the replay cloned the whole tail up front and held every entry
        // it had not sent yet, waiting up to 12 s each for queue space. A
        // snapshot then dropped them from the log and released them from the
        // budget, but the replay kept them alive.
        let r = room();
        let (writer, kept) = written(&r, 16);
        // Four entries fit, with room beside them for the live snapshot.
        let mut reader = replaying(&r, 4 * (ENTRY + 64) + 512).await;
        let snap = frame(FT_SNAPSHOT, &[16u64.to_be_bytes().as_slice(), &[0xCD; 64]].concat());
        assert_eq!(r.apply_snapshot_from(&snap, writer, 0, 16), Some(true));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let held: Vec<usize> = kept.iter().enumerate().filter(|(_, b)| !b.is_unique()).map(|(i, _)| i).collect();
        assert!(held.is_empty(), "entries the log let go of are still held elsewhere: {held:?}");

        // The reader still ends up with the whole document: what it was sent
        // before the snapshot, and the snapshot covering the rest.
        let got = drain(&mut reader).await;
        assert!(got.iter().any(|(ft, _)| *ft == FT_SNAPSHOT), "the snapshot never arrived: {got:?}");
        let indexes: Vec<u64> = got.iter().filter_map(|(_, i)| *i).collect();
        assert_eq!(indexes, (0..indexes.len() as u64).collect::<Vec<_>>(), "updates out of order");
        assert!(r.sender_for(&reader.id).is_some(), "the reader was dropped");
    }

    #[tokio::test]
    async fn a_replay_stops_once_its_member_has_left_the_room() {
        // The room drops a member whose queue is full by forgetting it; the
        // connection ends when nothing holds its queue any more. The old
        // replay held it, so a dropped member stayed connected and was sent
        // the rest of the log.
        let r = room();
        let (_writer, _kept) = written(&r, 16);
        let mut reader = replaying(&r, 3 * (ENTRY + 64)).await;
        r.remove_peer(&reader.id);
        let got = drain(&mut reader).await;
        assert!(got.len() <= 4, "{} frames sent after the member left", got.len());
        let ended = tokio::time::timeout(Duration::from_millis(500), reader.rx.recv()).await;
        assert!(matches!(ended, Ok(None)), "something still holds the departed member's queue");
    }

    #[tokio::test]
    async fn a_replay_waiting_on_a_full_queue_lets_a_departed_members_queue_go() {
        // Nothing drains the queue here, so the replay is waiting for room
        // when the member leaves. It used to look again only once it had
        // something to send, holding the queue open for up to 12 s.
        let r = room();
        let (_writer, _kept) = written(&r, 16);
        let reader = replaying(&r, 3 * (ENTRY + 64)).await;
        r.remove_peer(&reader.id);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(reader.rx.sender_strong_count(), 0, "something still holds the departed member's queue");
    }

    #[tokio::test]
    async fn a_replay_through_a_small_queue_still_sends_every_entry_in_order() {
        let r = room();
        let (_writer, _kept) = written(&r, 40);
        let mut reader = replaying(&r, 3 * (ENTRY + 64)).await;
        let got = drain(&mut reader).await;
        let indexes: Vec<u64> = got.iter().filter_map(|(_, i)| *i).collect();
        assert_eq!(indexes, (0..40).collect::<Vec<_>>());
        assert!(!got.iter().any(|(ft, _)| *ft == FT_SNAPSHOT));
    }

    #[tokio::test]
    async fn a_replay_leaves_the_live_half_of_the_queue_free() {
        // The replay reads from the log only as much as its queue has room
        // for (S3), and only in the half presence may use too (ADR 0017), so
        // an edit relayed while it waits for the reader still fits. Filling
        // the whole queue got the reader dropped by the first live edit.
        let r = room();
        let (writer, _kept) = written(&r, 16);
        let reader = replaying(&r, 4 * (ENTRY + crate::runar::room::RELAY_OVERHEAD)).await;
        for i in 0..2u8 {
            let live = frame(FT_DOC_UPDATE, &vec![0xE0 | i; ENTRY]);
            r.append_update(&live, writer, 0).unwrap().unwrap();
            assert!(r.sender_for(&reader.id).is_some(), "live edit {i} found the queue full and the reader was dropped");
        }
    }

    #[tokio::test]
    async fn a_replay_from_the_snapshot_mark_starts_with_the_snapshot() {
        let r = room();
        let (writer, _kept) = written(&r, 6);
        let snap = frame(FT_SNAPSHOT, &[4u64.to_be_bytes().as_slice(), &[0xCD; 64]].concat());
        assert_eq!(r.apply_snapshot_from(&snap, writer, 0, 4), Some(true));
        let mut reader = replaying(&r, 1 << 20).await;
        let got = drain(&mut reader).await;
        assert_eq!(got, vec![(FT_SNAPSHOT, None), (FT_DOC_UPDATE, Some(4)), (FT_DOC_UPDATE, Some(5))]);
    }
}
