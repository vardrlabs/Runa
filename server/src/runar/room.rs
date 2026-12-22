use std::sync::atomic::{AtomicU64, Ordering};

use crate::runar::epoch::{Admit, EpochState, Offer};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::DashMap;
use secrecy::{ExposeSecret, SecretBox as Secret};
use tokio::sync::mpsc;

use crate::bifrost::frame::{Header, FT_DOC_UPDATE, FT_SNAPSHOT};
use crate::error::WireCode;
use crate::heimdall::roombudget::RoomBudget;
use crate::runar::evict::{decide, PeerView, Refusal, Target};
use crate::runar::log::{AppendError, LogBudget, RoomLog};
use crate::runar::names;

/// The time a room's own bookkeeping reads: when a departure happened, when
/// a request was relayed, when an ack arrived. Always `Instant::now()`,
/// except in a build with the `fuzzing` feature, where a fuzz target may set
/// it (`fuzz_clock::set`) to drive the purge cohort and the removal rules
/// through arbitrary clocks.
fn clock() -> Instant {
    #[cfg(feature = "fuzzing")]
    if let Some(t) = fuzz_clock::get() {
        return t;
    }
    Instant::now()
}

/// The settable clock behind `clock`, per thread, for the fuzz targets only.
#[cfg(feature = "fuzzing")]
pub mod fuzz_clock {
    use std::cell::Cell;
    use std::time::Instant;

    thread_local! {
        static NOW: Cell<Option<Instant>> = const { Cell::new(None) };
    }

    /// What the room reads as the time from now on; None for the real one.
    pub fn set(now: Option<Instant>) {
        NOW.with(|c| c.set(now));
    }

    pub(super) fn get() -> Option<Instant> {
        NOW.with(|c| c.get())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TtlKind {
    Absolute,
    IdleEdit,
    IdlePeers,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ttl {
    pub kind: TtlKind,
    pub secs: u64,
}

impl Default for Ttl {
    fn default() -> Self {
        Ttl { kind: TtlKind::IdlePeers, secs: 3600 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoomClass {
    Unlisted,
    Named(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomState {
    Active,
    Draining,
    Purging,
    Dead,
}

/// A peer's key-agreement key and the peer's signature over it (amendment J).
/// Opaque to the server, which checks only their lengths; peers verify the
/// signature against the peer's signing key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerKx {
    pub pubkey: Vec<u8>,
    pub sig: Vec<u8>,
}

/// Set when the next ERROR frame queued for a connection is its last, with
/// the code to close it with: 4005 for a client that cannot be handed a
/// rotated key, 4014 for a peer the room removed, 4017 for one that was not
/// given the room's new way in. The first code set stays.
/// The connection's writer holds this and never a `PeerTx`: a second
/// `Sender` kept alive for the connection's life would stop `recv()` from
/// returning `None` when the room drops a backlogged peer.
#[derive(Clone, Default)]
pub struct CloseFlag(std::sync::Arc<std::sync::atomic::AtomicU16>);

impl CloseFlag {
    pub fn set(&self, code: WireCode) {
        let _ = self.0.compare_exchange(0, u16::from(code), Ordering::SeqCst, Ordering::SeqCst);
    }

    pub fn get(&self) -> Option<WireCode> {
        match self.0.load(Ordering::SeqCst) {
            0 => None,
            c if c == u16::from(WireCode::Evicted) => Some(WireCode::Evicted),
            c if c == u16::from(WireCode::LeftOut) => Some(WireCode::LeftOut),
            _ => Some(WireCode::ProtocolError),
        }
    }
}

/// Set when the room drops a connection while its socket is still open (a
/// full queue, a step it cannot follow, a room replaced by a restart ticket),
/// so the connection's writer stops at once instead of draining what was
/// queued, and, for a connection that had not acked a purge, so the room
/// knows to count it as departing until its socket has ended (review r5 I1).
/// Shared between the room's `PeerTx` and the connection, like `CloseFlag`.
#[derive(Clone, Default)]
pub struct DropFlag(std::sync::Arc<DropState>);

#[derive(Default)]
struct DropState {
    /// `DROP_LIVE`, `DROP_DROPPED` or `DROP_DEPARTING`.
    state: std::sync::atomic::AtomicU8,
    wake: tokio::sync::Notify,
}

const DROP_LIVE: u8 = 0;
const DROP_DROPPED: u8 = 1;
/// Dropped without having acked, and counted in `Shred::departing`.
const DROP_DEPARTING: u8 = 2;

impl DropFlag {
    /// Whether the room has dropped this connection.
    pub fn is_set(&self) -> bool {
        self.0.state.load(Ordering::SeqCst) != DROP_LIVE
    }

    /// Resolves once the room has dropped this connection.
    pub async fn dropped(&self) {
        loop {
            let wake = self.0.wake.notified();
            if self.is_set() {
                return;
            }
            wake.await;
        }
    }

    /// Mark the connection dropped. True if it is now counted as departing,
    /// which happens once at most.
    fn set(&self, departing: bool) -> bool {
        let to = if departing { DROP_DEPARTING } else { DROP_DROPPED };
        let counted = self.0.state.compare_exchange(DROP_LIVE, to, Ordering::SeqCst, Ordering::SeqCst).is_ok() && departing;
        self.0.wake.notify_waiters();
        counted
    }

    /// Stop counting the connection as departing. True if it was.
    fn end_departing(&self) -> bool {
        self.0
            .state
            .compare_exchange(DROP_DEPARTING, DROP_DROPPED, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }
}

/// The restart ticket a connection is handed as the process stops
/// (amendment I), kept apart from its queue (audit T2). It used to go to the
/// back of the queue, so a member on a slow link behind a backlog (someone's
/// flood, or just a large paste) was still being sent the backlog when the
/// process exited, and never got it. At a handover the backlog is worthless:
/// the room on the next process starts empty and every page sends its whole
/// copy again. So the connection's writer takes the ticket ahead of anything
/// queued but an EVICT_COMMIT, which carries the link the ticket's room opens
/// with, throws the rest of the queue away, and says once the ticket is
/// written, which is what the handover counts. Shared between the room's `PeerTx` and the
/// connection, like `CloseFlag`.
#[derive(Clone, Default)]
pub struct TicketSlot(std::sync::Arc<TicketSlotState>);

#[derive(Default)]
struct TicketSlotState {
    frame: Mutex<Option<Bytes>>,
    /// `SLOT_EMPTY`, `SLOT_PENDING` or `SLOT_WRITTEN`.
    state: std::sync::atomic::AtomicU8,
    wake: tokio::sync::Notify,
}

const SLOT_EMPTY: u8 = 0;
const SLOT_PENDING: u8 = 1;
const SLOT_WRITTEN: u8 = 2;

impl TicketSlot {
    /// Resolves once a ticket has been put in the slot, and at once if one
    /// already has.
    pub async fn handed(&self) {
        loop {
            let wake = self.0.wake.notified();
            if self.0.state.load(Ordering::SeqCst) != SLOT_EMPTY {
                return;
            }
            wake.await;
        }
    }

    /// The ticket, for the writer, once.
    pub fn take(&self) -> Option<Bytes> {
        self.0.frame.lock().unwrap().take()
    }

    /// The writer has written the ticket to the socket.
    pub fn mark_written(&self) {
        self.0.state.store(SLOT_WRITTEN, Ordering::SeqCst);
    }

    /// Whether the writer has written the ticket.
    pub fn is_written(&self) -> bool {
        self.0.state.load(Ordering::SeqCst) == SLOT_WRITTEN
    }

    fn put(&self, frame: Bytes) {
        *self.0.frame.lock().unwrap() = Some(frame);
        let _ = self.0.state.compare_exchange(SLOT_EMPTY, SLOT_PENDING, Ordering::SeqCst, Ordering::SeqCst);
        self.0.wake.notify_waiters();
    }
}

#[derive(Debug, Clone)]
pub struct RosterEntry {
    pub peer_id: [u8; 16],
    /// Raw public key bytes: 32 B Ed25519 or 65 B uncompressed ECDSA P-256.
    pub pubkey: Option<Vec<u8>>,
    pub kx: Option<PeerKx>,
    pub joined_at_seq: u64,
}

pub struct ConnectedPeer {
    pub peer_id: [u8; 16],
    pub pubkey: Option<Vec<u8>>,
    pub kx: Option<PeerKx>,
    pub joined_at_seq: u64,
    pub tx: PeerTx,
    /// The room's `Access::generation` this connection holds the way in for:
    /// the one it joined with, or a later one a commit it approved gave it. A
    /// commit closes every connection it does not give the new one to, so
    /// everyone listed holds the current one; the restart ticket, which holds
    /// the new verifier and salt, asks for it all the same (`ticket_holders`).
    way_in: u64,
    /// When this connection's latest EVICT_VOTE passed, by the room's count
    /// (`Room::evict_order`); 0 for none.
    evict_voted: u64,
}

/// What a peer's queue charges for one frame on top of its bytes: the slot
/// it occupies and its share of the allocation. Charging it means the byte
/// bound also bounds the number of frames, so a flood of tiny frames cannot
/// fill a queue's slots while its bytes look empty, and the channel's slot
/// count (`slots_for`) never binds first.
pub const QUEUED_FRAME_OVERHEAD: usize = 64;

/// The most one relayed frame can cost a peer's queue beyond its own length:
/// the per-frame charge plus the sender envelope and the log index a peer may
/// have asked for (amendments C and H). The room's inbound budget charges
/// this much per frame, so what a room may send is what its peers' queues are
/// charged.
pub const RELAY_OVERHEAD: usize = QUEUED_FRAME_OVERHEAD + 16 + 8;

/// Slots for a channel feeding a queue of `max_bytes`: enough that the byte
/// bound is always reached first.
pub fn slots_for(max_bytes: usize) -> usize {
    max_bytes / QUEUED_FRAME_OVERHEAD + 1
}

/// A peer's outbound queue, bounded in **bytes** rather than frames.
///
/// Half of it is kept for frames a peer must not miss. Presence and log
/// replay (`try_send_lossy`, `lossy_free_bytes`) may only use the other half, so a
/// queue full of either still takes the edits, snapshots, removal and key
/// frames behind them; the room's inbound budget sends about that half at
/// once at most (`Config::room_burst_bytes`).
///
/// A plain 512-slot channel of `Bytes` sounds bounded and is not: each slot
/// may hold a whole `max_frame_bytes` frame, so one peer that stops reading
/// can park 512 × 256 KiB = 128 MiB that no per-room or process log budget
/// accounts for. Frames in flight are not retained history, so the log budget
/// never sees them. Counting bytes here is what makes the process ceiling in
/// `LogBudget` an actual ceiling rather than an estimate.
#[derive(Clone)]
pub struct PeerTx {
    tx: mpsc::Sender<Bytes>,
    queued: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    max_bytes: usize,
    /// This connection asked for the log index of every DOC_UPDATE relayed to
    /// it (amendment H).
    pub indexed: bool,
    /// See `CloseFlag`.
    close: CloseFlag,
    /// See `DropFlag`.
    dropped: DropFlag,
    /// See `TicketSlot`.
    ticket: TicketSlot,
}

impl PeerTx {
    pub fn new(tx: mpsc::Sender<Bytes>, max_bytes: usize) -> Self {
        PeerTx {
            tx,
            queued: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            max_bytes,
            indexed: false,
            close: CloseFlag::default(),
            dropped: DropFlag::default(),
            ticket: TicketSlot::default(),
        }
    }

    /// The slot the restart ticket arrives in, for the connection's writer.
    pub fn ticket_slot(&self) -> TicketSlot {
        self.ticket.clone()
    }

    /// The flag the room sets when it drops this connection, for the
    /// connection's writer.
    pub fn drop_flag(&self) -> DropFlag {
        self.dropped.clone()
    }

    /// Queue `error` and close the connection with `code` once the writer has
    /// sent it.
    pub fn send_final_error(&self, error: Bytes, code: WireCode) -> Result<(), PeerBacklogged> {
        self.close.set(code);
        self.try_send(error)
    }

    /// The flag `send_final_error` sets, for the connection's writer.
    pub fn close_flag(&self) -> CloseFlag {
        self.close.clone()
    }

    /// Relay DOC_UPDATEs to this connection with their log index.
    pub fn with_indexes(mut self, indexed: bool) -> Self {
        self.indexed = indexed;
        self
    }

    /// A handle the reader uses to give bytes back as it drains them.
    pub fn meter(&self) -> QueueMeter {
        QueueMeter { queued: self.queued.clone() }
    }

    /// Non-blocking. `Err` means the peer is not keeping up and should be
    /// dropped, the same contract the raw channel's `try_send` had.
    pub fn try_send(&self, frame: Bytes) -> Result<(), PeerBacklogged> {
        let n = frame.len() + QUEUED_FRAME_OVERHEAD;
        if self.queued.fetch_add(n, Ordering::SeqCst) + n > self.max_bytes {
            self.queued.fetch_sub(n, Ordering::SeqCst);
            return Err(PeerBacklogged);
        }
        if self.tx.try_send(frame).is_err() {
            self.queued.fetch_sub(n, Ordering::SeqCst);
            return Err(PeerBacklogged);
        }
        Ok(())
    }

    /// Queue a frame the peer can do without, in the half of the queue that
    /// is not kept for frames it must have. `false` means it was not queued,
    /// and the peer is not dropped for it. An empty queue takes any frame
    /// that fits, so a frame larger than that half is not refused for good.
    pub fn try_send_lossy(&self, frame: Bytes) -> bool {
        let n = frame.len() + QUEUED_FRAME_OVERHEAD;
        let limit = self.max_bytes - self.max_bytes / 2;
        let max = self.max_bytes;
        let took = self
            .queued
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                (cur + n <= limit || (cur == 0 && n <= max)).then_some(cur + n)
            })
            .is_ok();
        if !took {
            return false;
        }
        if self.tx.try_send(frame).is_err() {
            self.queued.fetch_sub(n, Ordering::SeqCst);
            return false;
        }
        true
    }

    /// Hand this connection its restart ticket, ahead of everything queued
    /// for it (see `TicketSlot`), and wait up to `wait` for its writer to
    /// write it. True once the ticket is written; false if the writer has
    /// gone, or has not got there in time.
    pub async fn hand_ticket(&self, frame: Bytes, wait: Duration) -> bool {
        self.ticket.put(frame);
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if self.ticket.is_written() {
                return true;
            }
            if self.tx.is_closed() || tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Bytes `try_send_lossy` would still take, charge included: what is
    /// left of the lossy half, or the whole queue while it is empty. A log
    /// replay reads only this much of the log at a time
    /// (`bifrost::replay`), so it holds nothing while it waits and never
    /// takes the half kept for frames a peer must have.
    pub fn lossy_free_bytes(&self) -> usize {
        let queued = self.queued.load(Ordering::SeqCst);
        if queued == 0 {
            return self.max_bytes;
        }
        (self.max_bytes - self.max_bytes / 2).saturating_sub(queued)
    }

    /// The connection's writer has gone.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    #[cfg(test)]
    pub fn queued_bytes(&self) -> usize {
        self.queued.load(Ordering::SeqCst)
    }
}

/// The peer is not keeping up and should be dropped.
#[derive(Debug, PartialEq, Eq)]
pub struct PeerBacklogged;

/// Held by the connection's read loop; returns quota as frames are written
/// out to the socket.
pub struct QueueMeter {
    queued: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl QueueMeter {
    /// Give back what a frame of `n` bytes was charged, overhead included.
    pub fn release(&self, n: usize) {
        let n = n + QUEUED_FRAME_OVERHEAD;
        self.queued
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                Some(cur.saturating_sub(n))
            })
            .ok();
    }
}

/// Per-room attempt limiter.
///
/// A sliding window, and deliberately nothing more. `record_failure` computes
/// an escalating backoff that is reported but never armed, and that is the
/// right call rather than an oversight:
///
/// The credential the server checks is SHA-256 over a 32-byte HKDF output, so
/// there is nothing here to brute-force directly. An attacker guessing
/// *passphrases* pays 64 MiB of Argon2id per attempt in their own browser
/// before they can even send one, and the window already caps them at five
/// per minute. An escalating lockout would therefore buy almost nothing
/// against an attacker, while handing anyone who knows a room id a way to
/// lock its actual occupants out for a quarter of an hour by failing auth on
/// purpose. The window is per room, so that cost lands on the wrong people.
/// Per-room authentication throttle, keyed by caller.
///
/// It used to be one sliding window for the whole room, shared by everyone,
/// and it consumed a slot on every attempt rather than only on failures. Five
/// attempts a minute between all comers meant anybody who knew a room's name
/// could spend them and keep every legitimate join failing, indefinitely, for
/// as long as they cared to. Named rooms are the exposed case by construction:
/// the names are readable, shared and often guessable.
///
/// That mattered more here than the shape of it suggests. Established sockets
/// survive such an attack; reconnects do not, and reconnects are constant:
/// switching tabs, a laptop sleeping, a network blip. The symptom would have
/// been "I got dropped and cannot get back in", which is also exactly what a
/// wrong passphrase looks like.
///
/// Keyed by caller, one attacker can only exhaust their own budget. The global
/// per-IP limiter in `AppState` still caps the total across all rooms, and the
/// table is bounded and evicts by fullness, so a flood of fresh keys cannot
/// push a throttled one out and hand it a fresh allowance.
///
/// This does lower the whole-room brute-force ceiling: an attacker with many
/// addresses now gets a budget per address. That is an acceptable trade here
/// and only here, because the verifier is a SHA-256 over a 256-bit
/// random-equivalent value: online guessing was never the threat the room
/// window was holding back, and the threat model says so in as many words.
struct AuthGuard {
    per_caller: crate::heimdall::ratelimit::RateLimiter<String>,
}

/// Enough callers per room that a legitimate crowd never evicts one another,
/// small enough that a room cannot be used as an allocation primitive.
const AUTH_CALLERS_TRACKED: usize = 4096;

impl AuthGuard {
    fn new(max_per_min: u32) -> Self {
        AuthGuard {
            per_caller: crate::heimdall::ratelimit::RateLimiter::new(
                max_per_min,
                Duration::from_secs(60),
                AUTH_CALLERS_TRACKED,
            ),
        }
    }

    fn allow(&self, caller: &str) -> bool {
        self.per_caller.check(&caller.to_string())
    }

    /// Advisory only. Reported so operators can see pressure on a room in the
    /// logs; it gates nothing. A lockout would hand anyone who knows a room id
    /// the power to lock out its occupants, which buys little against an
    /// attacker already paying 64 MiB of Argon2id per guess.
    fn record_failure(&self) -> Duration {
        Duration::from_secs(30)
    }

    fn reset(&self, caller: &str) {
        self.per_caller.reset(&caller.to_string());
    }

    fn sweep(&self) {
        self.per_caller.sweep();
    }
}

/// What lets someone into the room and what they are told when they arrive:
/// the verifier a JOIN is checked against, the KDF salt, and the sealed
/// config. An eviction replaces all three at once (amendment K), so they live
/// beside the epoch they belong to, under the same lock.
struct Access {
    verifier: Option<Secret<[u8; 32]>>,
    salt: [u8; 16],
    config_blob: Option<Bytes>,
    /// Bumped by every re-root. A JOIN is admitted only at the generation its
    /// key was checked against.
    generation: u64,
}

struct Epochs {
    state: EpochState,
    access: Access,
    /// For each peer that has sent an EVICT_REQUEST lately: when the server
    /// relayed it, and the join sequence number the next peer would have had
    /// then. A commit from that peer counts only the peers that joined before
    /// it, and only votes that passed after it (amendment K). The server cannot read a request's id, so this is
    /// that sender's most recent request. Kept per sender, so a request from
    /// someone else (the target, say) cannot move the cohort of a vote already
    /// open. Under this lock because `commit_eviction` reads it beside the
    /// epoch, and lock order stays `epochs`, then `peers`. Only connected
    /// senders are kept (`note_evict_request_at`). A step leaves these alone
    /// and a re-root clears them: a vote names the room's root, so it
    /// survives a step.
    evict_opened: std::collections::HashMap<[u8; 16], EvictOpened>,
    /// For each connected peer whose EVICT_REQUEST started a hold: the holds
    /// it has started lately. While any of them is open the room applies no
    /// EPOCH_KEY step (amendment K): the person being removed could otherwise
    /// send a valid step that leaves one voter out of the new key, and that
    /// voter's reconnect would end the vote. Under this lock because
    /// `step_epoch` decides a step under it and `commit_eviction` ends every
    /// hold under it. Kept only for connected senders, so a room never holds
    /// more entries than it holds connections, and each entry is bounded by
    /// `MAX_HOLDS_PER_SENDER`. A sender's entry goes when it leaves
    /// (`remove_peer`), and all of them go with the room.
    step_holds: std::collections::HashMap<[u8; 16], StepHolds>,
    /// Set once a restart ticket has been issued for the room. A ticket
    /// holds the room's epoch and way in as they were then, so from then on
    /// neither a step nor a commit may move them: the room the ticket brings
    /// back must still open with the key its members hold.
    handed_over: bool,
    /// Until when a room a restart ticket brought back takes no removal and
    /// no link change (`CARRY_OVER_WINDOW`). None for a room made here.
    carried_over_until: Option<Instant>,
}

/// One sender's most recent EVICT_REQUEST, as the server saw it pass.
#[derive(Clone, Copy)]
struct EvictOpened {
    at: Instant,
    /// The join sequence number the next peer would have had.
    seq: u64,
    /// Where it stands among the requests and votes the room has seen
    /// (`Room::evict_order`).
    order: u64,
}

impl Epochs {
    /// Whether the room is still in the first minute after a ticket brought
    /// it back.
    fn carrying_over(&self, now: Instant) -> bool {
        self.carried_over_until.is_some_and(|until| now < until)
    }
}

/// How long a recorded EVICT_REQUEST decides a commit's cohort: the longest
/// vote a client accepts (two minutes), and half a minute for the commit to
/// follow.
const EVICT_REQUEST_WINDOW: Duration = Duration::from_secs(150);

/// How long one EVICT_REQUEST holds key changes in its room, unless the hold
/// ends early: as long as the request's record lasts.
const EVICT_STEP_HOLD: Duration = Duration::from_secs(150);

/// One sender's requests hold the room for at most `EVICT_HOLD_BUDGET` in any
/// `EVICT_HOLD_PERIOD`, so nobody can stop the room's key from changing by
/// asking again and again. A request beyond that is still relayed and
/// recorded, and starts no hold.
const EVICT_HOLD_BUDGET: Duration = Duration::from_secs(300);
const EVICT_HOLD_PERIOD: Duration = Duration::from_secs(900);

/// The most holds remembered for one sender. A hold that ends at once (a
/// request and its cancel) takes almost nothing from the budget, so without
/// this a sender could make the list as long as it liked. Honest members
/// never come near it: a request is a person asking. Once a sender has this
/// many holds that still count, its next request starts no hold.
const MAX_HOLDS_PER_SENDER: usize = 16;

/// The holds one sender's requests have started, as (start, end), oldest
/// first. Only the last can still be open: its end is when it lapses, or the
/// moment it was ended early. Holds are kept only while they can still count
/// toward the bound.
#[derive(Default)]
struct StepHolds {
    spans: std::collections::VecDeque<(Instant, Instant)>,
}

impl StepHolds {
    fn open_at(&self, now: Instant) -> bool {
        self.spans.back().is_some_and(|(start, end)| *start <= now && now < *end)
    }

    /// End the open hold, if there is one, at `now`.
    fn end(&mut self, now: Instant) {
        if let Some((start, end)) = self.spans.back_mut() {
            if now < *end {
                *end = now.max(*start);
            }
        }
    }

    /// Start a hold at `now` if the bound allows it, ending the open one.
    ///
    /// A new hold lasts at most `EVICT_STEP_HOLD`, so the windows of
    /// `EVICT_HOLD_PERIOD` it could push over the budget are those that
    /// contain it. The check below counts what was held in the last
    /// `EVICT_HOLD_PERIOD - EVICT_STEP_HOLD` and allows the new hold only if
    /// that and a full new hold fit in the budget. A window that starts
    /// earlier than that loses as much of the new hold off its end as it
    /// gains of the past at its start, so it stays within the budget too.
    fn start(&mut self, now: Instant) -> bool {
        let from = now.checked_sub(EVICT_HOLD_PERIOD - EVICT_STEP_HOLD);
        // A hold that ended before the lookback can never count again.
        while self.spans.front().is_some_and(|(_, end)| from.is_some_and(|f| *end <= f)) {
            self.spans.pop_front();
        }
        let held: Duration = self
            .spans
            .iter()
            .map(|(start, end)| {
                let s = from.map_or(*start, |f| (*start).max(f));
                (*end).min(now).saturating_duration_since(s)
            })
            .sum();
        let Some(until) = now.checked_add(EVICT_STEP_HOLD) else {
            return false;
        };
        if held + EVICT_STEP_HOLD > EVICT_HOLD_BUDGET || self.spans.len() >= MAX_HOLDS_PER_SENDER {
            return false;
        }
        self.end(now);
        self.spans.push_back((now, until));
        true
    }
}

/// Whether a hold keeps the room from taking a step now: an open hold whose
/// sender is still connected and not being closed. Read under the `epochs`
/// and `peers` guards the caller holds.
fn steps_held(epochs: &Epochs, peers: &[ConnectedPeer], now: Instant) -> bool {
    epochs.step_holds.iter().any(|(id, h)| h.open_at(now) && live(peers, id).is_some())
}

/// The least number of senders' requests remembered. The real bound is the
/// larger of this and the room's `max_peers`: only connected senders are
/// kept, so a room never holds more than that and the cap never has to drop
/// one of theirs.
const MAX_EVICT_REQUESTS: usize = 64;

impl Epochs {
    fn view(&self) -> AccessView {
        AccessView {
            epoch: self.state.epoch(),
            root_epoch: self.state.root_epoch(),
            salt: self.access.salt,
            config_blob: self.access.config_blob.clone(),
        }
    }
}

/// One consistent reading of a room's way in, for JOIN_ACK. It holds no
/// verifier: a restart ticket reads that with `ticket_access`.
pub struct AccessView {
    pub epoch: u32,
    pub root_epoch: u32,
    pub salt: [u8; 16],
    pub config_blob: Option<Bytes>,
}

/// An EVICT_COMMIT whose signatures have been checked against the signing
/// key each voter joined with (amendment K).
pub struct ReRoot {
    /// The commit's header epoch: the room's current epoch when the commit
    /// was sent. The new root is the epoch after it.
    pub at_epoch: u32,
    /// The room's root epoch the votes name. A step does not move it, so a
    /// vote survives a step; a re-root does, so no vote is used twice.
    pub root: u32,
    /// The named connection and the digest of the signing key the votes
    /// name for it; None for a link change.
    pub target: Option<Target>,
    /// Each voter, and the signing key its signature was checked against.
    pub voters: Vec<([u8; 16], Vec<u8>)>,
    pub verifier: [u8; 32],
    pub salt: [u8; 16],
    pub config_blob: Option<Bytes>,
}

pub struct Room {
    pub max_peers: usize,
    pub id: [u8; 16],
    pub class: RoomClass,
    pub state: Mutex<RoomState>,
    pub created_unix: u64,
    pub ttl: Ttl,
    pub ceiling_optout: bool,
    pub last_edit: Mutex<Instant>,
    pub last_peer_left: Mutex<Instant>,
    pub kdf_m_kib: u32,
    pub kdf_t: u32,
    pub kdf_p: u32,
    /// Lock order, everywhere: `epochs`, then `peers`, then `log`. A DOC_UPDATE
    /// or a SNAPSHOT takes the log under the `peers` guard (`append_update`,
    /// `apply_snapshot_from`), so the decision that its sender is still a
    /// member and the write are one critical section against a commit or a
    /// step closing that sender. Nothing may hold the log guard while it
    /// takes `peers` or `epochs`: every other place that locks the log
    /// (JOIN_ACK's counts, DOC_SYNC_REQ's tail, a purge's drain) drops its
    /// guard before locking anything else.
    pub log: std::sync::RwLock<RoomLog>,
    /// See `log` for the lock order. Taken under this guard, and never the
    /// other way round: `last_peer_left`, `shred`, `purge_acks`,
    /// `last_edit` (through `extend_ttl`).
    pub peers: Mutex<Vec<ConnectedPeer>>,
    pub next_seq: AtomicU64,
    /// Counts the EVICT_REQUESTs and EVICT_VOTEs that have passed, so a
    /// commit can tell whether a vote came after its sender's request
    /// (amendment K). A count and not a time: a vote may follow its request
    /// within one tick of the clock.
    evict_order: AtomicU64,
    /// The room's epoch, the epoch of its current root (amendment J), and its
    /// way in (amendment K). Lock order everywhere: this, then `peers`, then
    /// `log`.
    epochs: Mutex<Epochs>,
    pub ttl_extension_secs: AtomicU64,
    /// Random per `Room` value, and so per log. A room brought back after a
    /// restart has the same id and a new, empty log; this is how a member
    /// tells the two apart and knows to send its whole copy again rather than
    /// resume from an index that no longer means anything (amendment I).
    pub log_id: [u8; 8],
    auth_guard: AuthGuard,
    purge_acks: Mutex<std::collections::HashMap<String, PurgeAckSet>>,
    /// What the purge cohort is decided from (amendment A). See `Shred`.
    shred: Mutex<Shred>,
    /// How many EVICT_COMMIT vote signatures have been verified for this
    /// room. Only counted, so a test can show that a commit the cheap checks
    /// refuse costs no signature work at all.
    vote_checks: AtomicU64,
    /// The `issued` of the restart ticket this room was brought back from,
    /// or 0 for a room made in this process (audit S6). A ticket issued later
    /// replaces the room; one issued at the same moment or before does not.
    restored_from: AtomicU64,
    /// The rank (`ticket::rank`: `issued`, then `seq`) of the newest ticket
    /// this room has had: the one it was restored from, and every one this
    /// process has issued for it since, or 0 for a room made here that has
    /// had none (audit T1). A ticket ranked at or below it describes this
    /// room as it was, never a later state, so it neither replaces the room
    /// nor brings it back once it has ended here. Moved only under `epochs`,
    /// so tickets issued for one room are strictly ordered.
    newest_ticket: AtomicU64,
    /// Set once a newer ticket has replaced this room in the registry, or
    /// taken its name for another room. Its connections are closed as a
    /// restart, and nobody can join it again.
    replaced: std::sync::atomic::AtomicBool,
    /// What all of the room's connections may send between them (see
    /// `heimdall::roombudget`). Made by the first connection, from the
    /// process's config. Its lock is a leaf, never taken with another.
    inbound: std::sync::OnceLock<RoomBudget>,
}

/// When a SHRED_REQUEST was relayed, and the connections it reached
/// (amendment A). While every one of them is still connected, they are the
/// purge cohort, and a connection opened after the request, which never saw
/// it, is not waited for. Once any of them has gone, the record is void and
/// everyone connected has to ack: the server cannot tell a departure from a
/// reload or a network blip, and a member who came back under a new
/// connection must not drop out of the vote. Signing keys play no part, since
/// JOIN's key is only a claim. Taken from the peer list, so it never holds
/// more than the room's `max_peers` ids. Only the latest request is kept.
struct ShredOpened {
    at: Instant,
    reached: std::collections::HashSet<[u8; 16]>,
}

/// The latest request's record, and when a connection last left the room
/// other than by a removal (`drop_listed`) without having acked a purge, moved
/// later by each join holding the room's key that is refused for a full room
/// while it still counts (`admit`). A request that passes within
/// `SHRED_DEPARTURE_GRACE` of such a departure is recorded as reaching
/// nobody, which voids it: the member who left was not
/// reached, will come back as a newcomer, and would otherwise not be waited
/// for. A purge that would complete within it waits (`settle`). A connection
/// that has acked is leaving to wipe, as every member does once it acks, and
/// is not coming back. Under one lock, taken under the `peers` guard.
#[derive(Default)]
struct Shred {
    opened: Option<ShredOpened>,
    /// Ahead of the clock in a room a restart ticket has just brought back
    /// (`carried_over`), so it only ever moves later (`note_departure`).
    last_departure: Option<Instant>,
    /// Connections the room dropped without their having acked, whose
    /// sockets are still open (`DropFlag`). Until a socket has ended, its
    /// page has not seen the drop and cannot be back, so each counts as a
    /// departure happening now (review r5 I1). Without this the 30 seconds
    /// ran from when the room dropped it, and a slow link took longer than
    /// that to close.
    departing: usize,
}

impl Shred {
    /// The latest departure that counts at `now`: now itself while a
    /// connection the room dropped is still closing.
    fn departure(&self, now: Instant) -> Option<Instant> {
        if self.departing > 0 {
            Some(self.last_departure.map_or(now, |at| at.max(now)))
        } else {
            self.last_departure
        }
    }

    /// Someone who had not acked left at `at`. Never moves the stamp back: a
    /// member who leaves a second after a restart must not cut short the
    /// minute everyone else has to come back in.
    fn note_departure(&mut self, at: Instant) {
        self.last_departure = Some(self.last_departure.map_or(at, |last| last.max(at)));
    }

    /// The bookkeeping of a room a restart ticket brought back at `now`. The
    /// handover was a departure of everyone, and it counts as still going on
    /// until `SHRED_DEPARTURE_GRACE` before the end of `CARRY_OVER_WINDOW`,
    /// so what it holds back is held for the whole window.
    fn carried_over(now: Instant) -> Shred {
        Shred { last_departure: Some(now + (CARRY_OVER_WINDOW - SHRED_DEPARTURE_GRACE)), ..Shred::default() }
    }
}

/// Acks for one request id, with the instant they were first seen so the
/// ledger can be swept. Unbounded growth here was a remote memory-exhaustion
/// vector: one peer could mint a new entry per frame, forever.
struct PurgeAckSet {
    peers: std::collections::HashSet<[u8; 16]>,
    /// The peers connected when this request's FIRST ack arrived.
    ///
    /// Quorum is measured against this, not against whoever happens to be
    /// connected when the last ack lands. Every peer wipes and disconnects
    /// immediately after acking, so a live-set comparison shrinks as the acks
    /// arrive and is satisfied by whoever happens to ack last, which is one
    /// peer, not consensus. Freezing the cohort also denies the inverse
    /// attack: a hostile peer cannot shrink the denominator by dropping
    /// sockets, because the honest peers are already in the cohort and still
    /// have to ack.
    cohort: std::collections::HashSet<[u8; 16]>,
    opened: Instant,
    /// Everyone connected when the set completes has to have acked too, not
    /// only the cohort. Set from the start when no valid shred request says
    /// who the vote reached: the cohort is then only whoever was connected
    /// at the first ack, and one member's two tabs could ack 30 seconds
    /// apart, the first while everyone else was out for a moment, and purge
    /// the room with them back in it (second audit, MP-1). Set later, on any
    /// set, once someone has left without acking within
    /// `SHRED_DEPARTURE_GRACE` of when it would have completed, so the
    /// member who left, once back, has to agree.
    held: bool,
    /// A timer will settle this set (`settle_purge`). Kept past
    /// `PURGE_ACK_TTL` until it has.
    scheduled: bool,
}

/// Where a set of purge acks stands once an ack has been counted, or once its
/// timer has run (amendment A). `connected` is every live connection, and
/// `last_departure` the latest departure by one that had not acked.
fn settle(
    set: &mut PurgeAckSet,
    connected: &std::collections::HashSet<[u8; 16]>,
    last_departure: Option<Instant>,
    now: Instant,
) -> Settled {
    if set.cohort.is_empty() || !set.cohort.is_subset(&set.peers) {
        return Settled::Pending;
    }
    // Someone left without acking a moment ago. A member who made the server
    // drop everyone else (a queue filled from its own connections) could
    // otherwise ack alone before they reconnected: with no shred request the
    // cohort is everyone connected, which was only its own connections. The
    // client is back within 20 seconds, so the set waits until the departure
    // is 30 seconds old, and then needs everyone connected.
    if let Some(at) = last_departure {
        let since = now.saturating_duration_since(at);
        if since < SHRED_DEPARTURE_GRACE {
            set.held = true;
            if set.scheduled {
                return Settled::Pending;
            }
            set.scheduled = true;
            return Settled::Wait(SHRED_DEPARTURE_GRACE - since);
        }
    }
    if set.held && !connected.is_subset(&set.peers) {
        return Settled::Pending;
    }
    Settled::Done
}

enum Settled {
    Pending,
    Done,
    /// Settle again after this long; a timer has been asked for.
    Wait(Duration),
}

/// Hard caps on the purge-ack ledger. A request id is a client-chosen string;
/// nothing about it is trusted.
pub const MAX_PURGE_REQUEST_IDS: usize = 16;
pub const MAX_PURGE_REQUEST_ID_LEN: usize = 128;
/// How long a partial set of purge acks is kept. Every member acks the moment
/// its own copy of the vote reaches a decision, and they all see the same
/// votes at once, so a real set completes within a round trip or two. One
/// still open after this is stale (a stray ack from a local timer, say), and
/// kept longer it would hold a cohort that no longer matches the room over the
/// next real decision.
const PURGE_ACK_TTL: Duration = Duration::from_secs(30);

/// How long after a SHRED_REQUEST its record of who it reached decides the
/// purge cohort: the longest vote a client accepts (two minutes), and a
/// minute for the acks to follow. A vote that runs longer is not made unsafe
/// by it: its acks find no record, so everyone connected has to ack. It was an
/// hour, and a member alone in the room at a request could purge it alone for
/// that whole hour, with other people's work in it, once they had joined
/// after it.
const SHRED_REQUEST_WINDOW: Duration = Duration::from_secs(180);

/// How long a departure by a connection that had not acked counts (see
/// `Shred`): a request within it of the departure is void, and a purge that
/// would complete within it waits until it has passed. A member who drops (a
/// network blip, or a queue someone filled with their own traffic) is back
/// within the client's longest reconnect delay, 15 seconds plus jitter, under
/// 20 seconds in all, and is then in any cohort counted after that.
const SHRED_DEPARTURE_GRACE: Duration = Duration::from_secs(30);

/// How long after a restart ticket brings a room back its members count as
/// still on their way to it. The handover puts every one of them out at once,
/// by the server's own doing, and their pages come back on a backoff of up to
/// 15 seconds plus jitter from when the process is up. A minute is three of
/// those, which leaves room for a page that has to try more than once.
///
/// Until it is over the first member back is not taken for the whole room:
/// it counts as a departure that is still happening, so a shred waits for the
/// end of it and then needs everyone connected (second audit, MP-2), and the
/// room takes no removal and no link change (MR-1). Someone removed before
/// the restart can bring the room back first, from an older ticket. Alone in
/// it they were everyone their own link change had to ask, and the ticket
/// that change issues ranked above the one the members who stayed hold, so
/// the members' ticket no longer replaced the room. A shared
/// room's name is held for the same minute, for the same members and the same
/// reason (`NAME_HOLD_AFTER_BOOT`).
pub const CARRY_OVER_WINDOW: Duration = Duration::from_secs(60);

// A departure counts for `SHRED_DEPARTURE_GRACE` from its stamp, so the
// window is a stamp that much short of its end (`Shred::carried_over`).
const _: () = assert!(CARRY_OVER_WINDOW.as_secs() >= SHRED_DEPARTURE_GRACE.as_secs());

/// Whether a set of acks is still kept (`PURGE_ACK_TTL`, or a timer will
/// settle it).
fn kept(set: &PurgeAckSet, now: Instant) -> bool {
    set.scheduled || now.saturating_duration_since(set.opened) < PURGE_ACK_TTL
}

/// A room may never be extended past this, no matter how many peers ask.
/// Without it a single peer could pin a room, and its log, in memory
/// forever by replaying TTL_EXTEND, which defeats the entire expiry model.
pub const MAX_TTL_EXTENSION_SECS: u64 = 720 * 3600;

/// Every rule a commit must pass, read under the `epochs` and `peers` guards
/// the caller holds (amendment K). `root` is the root the votes were checked
/// against, or None before any signature has been verified. The cheap rules
/// come first; `decide` checks the voters against the sender's cohort.
#[allow(clippy::too_many_arguments)]
fn check_commit(
    epochs: &Epochs,
    peers: &[ConnectedPeer],
    header_epoch: u32,
    root: Option<u32>,
    target: Option<Target>,
    voters: &[([u8; 16], Vec<u8>)],
    new_verifier: &[u8; 32],
    sender: [u8; 16],
    now: Instant,
) -> Result<(), Refusal> {
    if epochs.handed_over {
        return Err(Refusal::HandedOver);
    }
    if epochs.carrying_over(now) {
        return Err(Refusal::CarriedOver);
    }
    if epochs.state.epoch() != header_epoch {
        return Err(Refusal::WrongEpoch);
    }
    if root.is_some_and(|r| r != epochs.state.root_epoch()) {
        return Err(Refusal::WrongRoot);
    }
    // A commit's removal frees a slot without counting as a departure for
    // the purge cohort (amendment A), because the people it shuts out cannot
    // come back under the old link. That holds only if the link changes.
    if epochs
        .access
        .verifier
        .as_ref()
        .is_some_and(|v| crate::heimdall::verifier::constant_time_eq(v.expose_secret(), new_verifier))
    {
        return Err(Refusal::SameWayIn);
    }
    // Only someone who approved may send the commit. The person being
    // removed, or anyone who arrived during the vote, sees every vote go by
    // and could otherwise send one with no wraps, moving the room to a way
    // in nobody was given.
    if !voters.iter().any(|(v, _)| *v == sender) {
        return Err(Refusal::SenderNotVoter);
    }
    // The cohort: who was in the room when this sender's request was
    // relayed. Connections opened after it neither vote nor are waited for.
    let Some(opened) = epochs
        .evict_opened
        .get(&sender)
        .filter(|o| now.saturating_duration_since(o.at) < EVICT_REQUEST_WINDOW)
    else {
        return Err(Refusal::NoOpenRequest);
    };
    // A connection being closed is not in the cohort, cannot vote and so
    // cannot send a commit (the sender is a voter, checked above).
    let views: Vec<PeerView<'_>> = peers
        .iter()
        .filter(|p| p.tx.close.get().is_none())
        .map(|p| PeerView { peer_id: p.peer_id, pubkey: p.pubkey.as_deref(), joined_at_seq: p.joined_at_seq })
        .collect();
    decide(target, voters, &views, opened.seq)?;
    // Every voter's own EVICT_VOTE passed after this request. An approval is
    // a signature that stays good while the root and the voter's connection
    // do, so the sender could keep one from a vote the room refused and use
    // it once whoever refused had gone (second audit, MP-3). The sender's own
    // approval is inside its request. The server cannot read a vote, so this
    // is the voter's latest answer to anyone's request.
    let answered = |id: &[u8; 16]| live(peers, id).is_some_and(|p| p.evict_voted > opened.order);
    if !voters.iter().all(|(v, _)| *v == sender || answered(v)) {
        return Err(Refusal::VoteNotSeen);
    }
    Ok(())
}

/// The entry for `id` if it is in the room's list and its connection is not
/// being closed. A commit or a step sets a connection's close flag and takes
/// it out of the list under the `peers` guard, so a caller that holds that
/// guard for the whole of what it then does gets an answer that cannot go
/// stale before it acts: either the frame is handled before the commit, or
/// it is dropped. The flag is checked as well as the list so the rule holds
/// for any code path that sets the flag without removing the peer.
fn live<'a>(peers: &'a [ConnectedPeer], id: &[u8; 16]) -> Option<&'a ConnectedPeer> {
    peers.iter().find(|p| p.peer_id == *id && p.tx.close.get().is_none())
}

/// Why `take_out` takes connections out of the list.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Out {
    /// The connection's socket task is ending.
    Left,
    /// The room dropped it while its socket is still open.
    Dropped,
    /// A commit removed it on purpose (amendment K): not a departure.
    Removed,
}

#[derive(Debug, PartialEq, Eq)]
pub enum JoinError {
    Full,
    /// The room has stepped to a new epoch and this peer sent no
    /// key-agreement key, so it cannot be handed the key (amendment J).
    Rotated,
    /// The room changed its way in after this JOIN's key was checked
    /// (amendment K). Answered like a wrong key.
    Rekeyed,
    AuthLockedOut(Duration),
    /// A newer restart ticket replaced the room after this JOIN looked it up
    /// (audit S6). The connection is closed as a restart and joins again.
    Replaced,
    /// The room's restart ticket has been issued and the process is stopping
    /// (audit H1). Closed as a restart, so the client goes to the next one.
    HandedOver,
}

impl Room {
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: [u8; 16],
        class: RoomClass,
        created_unix: u64,
        ttl: Ttl,
        ceiling_optout: bool,
        verifier: Option<[u8; 32]>,
        kdf_m_kib: u32,
        kdf_t: u32,
        kdf_p: u32,
        salt: [u8; 16],
        config_blob: Option<Bytes>,
        log_max_bytes: u64,
        auth_max_per_min: u32,
        max_peers: usize,
    ) -> Self {
        Room::with_budget(
            id, class, created_unix, ttl, ceiling_optout, verifier, kdf_m_kib, kdf_t, kdf_p,
            salt, config_blob, log_max_bytes, auth_max_per_min, max_peers,
            LogBudget::unlimited(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_budget(
        id: [u8; 16],
        class: RoomClass,
        created_unix: u64,
        ttl: Ttl,
        ceiling_optout: bool,
        verifier: Option<[u8; 32]>,
        kdf_m_kib: u32,
        kdf_t: u32,
        kdf_p: u32,
        salt: [u8; 16],
        config_blob: Option<Bytes>,
        log_max_bytes: u64,
        auth_max_per_min: u32,
        max_peers: usize,
        budget: std::sync::Arc<LogBudget>,
    ) -> Self {
        let now = Instant::now();
        Room {
            id,
            class,
            state: Mutex::new(RoomState::Active),
            created_unix,
            ttl,
            ceiling_optout,
            last_edit: Mutex::new(now),
            last_peer_left: Mutex::new(now),
            kdf_m_kib,
            kdf_t,
            kdf_p,
            log: std::sync::RwLock::new(RoomLog::with_budget(log_max_bytes, budget)),
            peers: Mutex::new(Vec::new()),
            max_peers,
            next_seq: AtomicU64::new(1),
            evict_order: AtomicU64::new(0),
            epochs: Mutex::new(Epochs {
                state: EpochState::new(0, 0),
                access: Access {
                    verifier: verifier.map(|v| Secret::new(Box::new(v))),
                    salt,
                    config_blob,
                    generation: 0,
                },
                evict_opened: std::collections::HashMap::new(),
                step_holds: std::collections::HashMap::new(),
                handed_over: false,
                carried_over_until: None,
            }),
            ttl_extension_secs: AtomicU64::new(0),
            log_id: {
                let mut b = [0u8; 8];
                getrandom::fill(&mut b).expect("system RNG unavailable");
                b
            },
            auth_guard: AuthGuard::new(auth_max_per_min),
            purge_acks: Mutex::new(std::collections::HashMap::new()),
            shred: Mutex::new(Shred::default()),
            vote_checks: AtomicU64::new(0),
            restored_from: AtomicU64::new(0),
            newest_ticket: AtomicU64::new(0),
            replaced: std::sync::atomic::AtomicBool::new(false),
            inbound: std::sync::OnceLock::new(),
        }
    }

    /// The room's shared inbound budget, sized from `cfg` the first time.
    pub fn inbound(&self, cfg: &crate::config::Config) -> &RoomBudget {
        self.inbound.get_or_init(|| {
            RoomBudget::new(cfg.room_bytes_per_sec, cfg.room_burst_bytes(), Instant::now())
        })
    }

    /// How many times a frame sent to this room has had to wait for its
    /// inbound budget. Zero for a room no connection has sent anything to.
    pub fn inbound_waits(&self) -> u64 {
        self.inbound.get().map_or(0, RoomBudget::waits)
    }

    /// The `issued` of the ticket this room was restored from, 0 if none.
    pub fn restored_from(&self) -> u64 {
        self.restored_from.load(Ordering::SeqCst)
    }

    /// The rank of the newest ticket this room has had, 0 if none.
    pub fn newest_ticket(&self) -> u64 {
        self.newest_ticket.load(Ordering::SeqCst)
    }

    /// The `issued` and `seq` for a ticket this room hands out now, ranked
    /// above every ticket it has had (`ticket::next_after`), without setting
    /// `issued` ahead of the clock (review R1). Call under the `epochs`
    /// guard (`_epochs` is the proof), so tickets for one room are ordered
    /// as the states they describe.
    fn next_ticket_issued(&self, _epochs: &Epochs, now: u64) -> (u64, u32) {
        let (issued, seq) = crate::runar::ticket::next_after(self.newest_ticket(), now);
        self.newest_ticket.store(crate::runar::ticket::rank(issued, seq), Ordering::SeqCst);
        (issued, seq)
    }

    /// Whether a ticket this room has had could still be presented at `now`
    /// on some process: one issued at most `TICKET_LIFETIME_SECS` ago, with
    /// a minute for a next process whose clock is behind this one's. Only
    /// then can someone the room has since removed hold one, and only then
    /// does a commit hand the members who stayed a newer one (audit T1).
    fn ticket_outstanding(&self, now: u64) -> bool {
        let newest = self.newest_ticket();
        newest != 0
            && now < crate::runar::ticket::rank_issued(newest).saturating_add(crate::runar::ticket::TICKET_LIFETIME_SECS + 60)
    }

    /// Whether a newer ticket has replaced this room (audit S6).
    pub fn is_replaced(&self) -> bool {
        self.replaced.load(Ordering::SeqCst)
    }

    /// End this room after a newer ticket replaced it in the registry: refuse
    /// every join from now on, drop every connection (each writer then closes
    /// its socket as a restart, so the member joins the room again with what
    /// it holds), and free the log. Lock order: `state` alone, then `epochs`
    /// then `peers`, then `log` alone; `admit` reads the flag under `epochs`
    /// and `peers`, so a joiner is either refused or in the list cleared here.
    fn retire_replaced(&self) {
        self.replaced.store(true, Ordering::SeqCst);
        self.mark_state(RoomState::Dead);
        {
            let mut epochs = self.epochs.lock().unwrap();
            epochs.step_holds.clear();
            let mut peers = self.peers.lock().unwrap();
            let ids: Vec<[u8; 16]> = peers.iter().map(|p| p.peer_id).collect();
            self.drop_listed(&mut peers, &ids);
        }
        self.log.write().unwrap().drain_and_drop();
    }

    /// Check a JOIN's key against the current verifier, in constant time.
    /// Returns the generation it was checked at, for `join`.
    pub fn check_auth(&self, presented: &[u8]) -> Option<u64> {
        let epochs = self.epochs.lock().unwrap();
        let verifier = epochs.access.verifier.as_ref().map(|s| s.expose_secret());
        crate::heimdall::verifier::verify(verifier, presented).then_some(epochs.access.generation)
    }

    pub fn salt(&self) -> [u8; 16] {
        self.epochs.lock().unwrap().access.salt
    }

    pub fn access_view(&self) -> AccessView {
        self.epochs.lock().unwrap().view()
    }

    /// The room's way in with its verifier, read under one lock, for a
    /// restart ticket. The verifier copy is zeroed when dropped.
    ///
    /// Under the same lock, the room stops moving: `step_epoch` and
    /// `commit_eviction` refuse from now on. The ticket is sent to each
    /// member over up to two seconds, and a commit in that time would leave
    /// the members holding a ticket that brings the room back with the old
    /// way in, refusing the new key they hold. Lock order: this takes
    /// `epochs` alone, as the first lock of a step or a commit.
    ///
    /// Also returns the `issued` and `seq` the ticket carries
    /// (`next_ticket_issued`).
    #[allow(clippy::type_complexity)]
    pub fn ticket_access(&self, now: u64) -> (AccessView, Option<zeroize::Zeroizing<[u8; 32]>>, (u64, u32)) {
        let mut epochs = self.epochs.lock().unwrap();
        epochs.handed_over = true;
        let verifier = epochs.access.verifier.as_ref().map(|v| zeroize::Zeroizing::new(*v.expose_secret()));
        let issued = self.next_ticket_issued(&epochs, now);
        (epochs.view(), verifier, issued)
    }

    /// Note that one vote signature is about to be verified for this room.
    pub fn count_vote_check(&self) {
        self.vote_checks.fetch_add(1, Ordering::Relaxed);
    }

    /// How many vote signatures have been verified for this room.
    pub fn vote_checks(&self) -> u64 {
        self.vote_checks.load(Ordering::Relaxed)
    }

    /// How many seconds from now the room takes no removal and no link change,
    /// because a restart ticket brought it back less than
    /// `CARRY_OVER_WINDOW` ago. 0 once it does. Rounded up, so a page that
    /// waits this long never asks too early.
    pub fn removal_wait_secs(&self) -> u64 {
        self.removal_wait_secs_at(clock())
    }

    fn removal_wait_secs_at(&self, now: Instant) -> u64 {
        let until = self.epochs.lock().unwrap().carried_over_until;
        let left = until.map_or(Duration::ZERO, |u| u.saturating_duration_since(now));
        left.as_secs() + u64::from(left.subsec_nanos() > 0)
    }

    /// An EVICT_REQUEST from `sender` is being relayed (amendment K). Remember
    /// who could have seen it: everyone who joined before now. False if the
    /// request opens nothing and is not to be relayed: its sender is gone, or
    /// a restart ticket brought the room back less than `CARRY_OVER_WINDOW`
    /// ago. In that time the server would refuse its commit, so nobody is
    /// asked to vote on it.
    pub fn note_evict_request(&self, sender: [u8; 16]) -> bool {
        self.note_evict_request_at(sender, clock())
    }

    fn note_evict_request_at(&self, sender: [u8; 16], now: Instant) -> bool {
        // `next_seq` moves only inside `admit`, under this same lock, so every
        // peer is either counted here or joined after.
        let mut epochs = self.epochs.lock().unwrap();
        if epochs.carrying_over(now) {
            return false;
        }
        let seq = self.next_seq.load(Ordering::SeqCst);
        // A commit counts only a request from its sender's own connection,
        // and that connection is in the list until it closes, so a record of
        // a sender who has gone can never be used again. Dropping those first
        // keeps one sender's records from pushing out another's: the target
        // holds the old link until the commit and could otherwise reconnect
        // and ask until an honest request fell off the end. Lock order is
        // `epochs`, then `peers`.
        // A connection being closed counts as gone: its request opens nothing.
        let connected: std::collections::HashSet<[u8; 16]> = self
            .peers
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p.tx.close.get().is_none())
            .map(|p| p.peer_id)
            .collect();
        if !connected.contains(&sender) {
            return false;
        }
        let cap = MAX_EVICT_REQUESTS.max(self.max_peers);
        let opened = &mut epochs.evict_opened;
        opened.retain(|id, o| {
            connected.contains(id) && now.saturating_duration_since(o.at) < EVICT_REQUEST_WINDOW
        });
        if !opened.contains_key(&sender) && opened.len() >= cap {
            if let Some(oldest) = opened.iter().min_by_key(|(_, o)| o.at).map(|(k, _)| *k) {
                opened.remove(&oldest);
            }
        }
        // Counted before the request is relayed, so any answer to it counts
        // as later.
        let order = self.evict_order.fetch_add(1, Ordering::SeqCst) + 1;
        opened.insert(sender, EvictOpened { at: now, seq, order });
        // The request holds key changes in the room, if this sender's bound
        // allows it (`StepHolds::start`). Only connected senders are kept, so
        // the cap is never reached in a room within its `max_peers`; if it
        // were, the request would start no hold rather than end someone
        // else's.
        let holds = &mut epochs.step_holds;
        holds.retain(|id, _| connected.contains(id));
        if holds.contains_key(&sender) || holds.len() < cap {
            holds.entry(sender).or_default().start(now);
        }
        true
    }

    /// An EVICT_VOTE from `sender` is being relayed (amendment K). The server
    /// cannot read which request it answers, or how; it notes that one
    /// passed, for `check_commit`. Lock order: `peers` alone.
    pub fn note_evict_vote(&self, sender: [u8; 16]) {
        let mut peers = self.peers.lock().unwrap();
        if let Some(p) = peers.iter_mut().find(|p| p.peer_id == sender) {
            p.evict_voted = self.evict_order.fetch_add(1, Ordering::SeqCst) + 1;
        }
    }

    /// An EVICT_CANCEL from `sender` is being relayed (amendment K). The
    /// server cannot read which request it cancels, so it ends whatever hold
    /// this sender's requests have open.
    pub fn note_evict_cancel(&self, sender: [u8; 16]) {
        self.note_evict_cancel_at(sender, clock());
    }

    fn note_evict_cancel_at(&self, sender: [u8; 16], now: Instant) {
        // Lock order: `epochs`, then `peers`. A connection being closed is
        // not heard, and its hold no longer counts anyway (`steps_held`).
        let mut epochs = self.epochs.lock().unwrap();
        let peers = self.peers.lock().unwrap();
        if live(&peers, &sender).is_none() {
            return;
        }
        if let Some(h) = epochs.step_holds.get_mut(&sender) {
            h.end(now);
        }
    }

    pub fn auth_allowed(&self, caller: &str) -> bool {
        self.auth_guard.allow(caller)
    }

    /// Forget callers whose join budget has fully refilled. See
    /// `RateLimiter::sweep`.
    pub fn forget_idle_callers(&self) {
        self.auth_guard.sweep();
    }

    pub fn record_auth_failure(&self) -> Duration {
        self.auth_guard.record_failure()
    }

    pub fn auth_success(&self, caller: &str) {
        self.auth_guard.reset(caller);
    }

    pub fn peer_count(&self) -> usize {
        self.peers.lock().unwrap().len()
    }

    pub fn touch(&self) {
        *self.last_edit.lock().unwrap() = Instant::now();
    }

    /// Add a peer without an authentication check. Tests and callers that
    /// have none to bind use this; a real JOIN goes through `join`.
    pub fn add_peer(
        &self,
        pubkey: Option<Vec<u8>>,
        kx: Option<PeerKx>,
        tx: PeerTx,
    ) -> Result<RosterEntry, JoinError> {
        self.admit(None, pubkey, kx, tx, clock()).map(|(entry, _)| entry)
    }

    /// Add a peer whose key was checked at `generation` (`check_auth`), and
    /// return what its JOIN_ACK reports, read under the same lock. A commit
    /// between the check and this call refuses it: the key it presented no
    /// longer opens the room.
    pub fn join(
        &self,
        generation: u64,
        pubkey: Option<Vec<u8>>,
        kx: Option<PeerKx>,
        tx: PeerTx,
    ) -> Result<(RosterEntry, AccessView), JoinError> {
        self.admit(Some(generation), pubkey, kx, tx, clock())
    }

    #[cfg(test)]
    fn join_at(
        &self,
        generation: u64,
        pubkey: Option<Vec<u8>>,
        kx: Option<PeerKx>,
        tx: PeerTx,
        now: Instant,
    ) -> Result<(RosterEntry, AccessView), JoinError> {
        self.admit(Some(generation), pubkey, kx, tx, now)
    }

    fn admit(
        &self,
        generation: Option<u64>,
        pubkey: Option<Vec<u8>>,
        kx: Option<PeerKx>,
        tx: PeerTx,
        now: Instant,
    ) -> Result<(RosterEntry, AccessView), JoinError> {
        // Lock order, everywhere: `epochs`, then `peers`. The checks and the
        // insert are one critical section against `step_epoch` and
        // `commit_eviction`, which move the epoch and close peers under the
        // same two locks: a joiner is either in the list when they do, or
        // sees what they did.
        let epochs = self.epochs.lock().unwrap();
        let mut peers = self.peers.lock().unwrap();
        if self.replaced.load(Ordering::SeqCst) {
            return Err(JoinError::Replaced);
        }
        // Read under the `peers` guard (`state` is a leaf, taken alone
        // everywhere else). A purge marks the room before its PURGE takes
        // `peers`, so a joiner is either in the list the PURGE reaches or
        // sees the purge here and is refused like a wrong key: a room being
        // purged is, from outside, one that is not there. Checked only
        // before the key was, a purge in between let the joiner into a room
        // nothing could see any more (final server review, FR-1).
        match self.current_state() {
            RoomState::Purging | RoomState::Dead => return Err(JoinError::Rekeyed),
            RoomState::Active | RoomState::Draining => {}
        }
        // The room's restart ticket has been issued (`ticket_access`, under
        // this same lock): its members are being sent away to the next
        // process, and anyone let in now would only lose their ticket.
        if epochs.handed_over {
            return Err(JoinError::HandedOver);
        }
        if generation.is_some_and(|g| g != epochs.access.generation) {
            return Err(JoinError::Rekeyed);
        }
        if peers.len() >= self.max_peers {
            // Someone holding the room's key, kept out because every slot is
            // taken, keeps a departure's wait open for the purge cohort
            // (`Shred`): a member pushed out whose slot is then filled would
            // otherwise be out longer than `SHRED_DEPARTURE_GRACE` and not
            // waited for. Pushing a member out is itself a departure, and the
            // client tries again within 20 seconds, so while it is refused
            // the wait stays open. A refusal never opens one: with nobody
            // gone, a link holder at the door of a full room would otherwise
            // hold an honest purge until the members had wiped and left, then
            // get in and stop it. Only an authenticated join counts. Lock
            // order: `epochs`, `peers`, then `shred`.
            if generation.is_some() {
                let mut shred = self.shred.lock().unwrap();
                if let Some(at) = shred.departure(now) {
                    if now.saturating_duration_since(at) < SHRED_DEPARTURE_GRACE {
                        shred.note_departure(at.max(now));
                    }
                }
            }
            return Err(JoinError::Full);
        }
        if kx.is_none() && epochs.state.epoch() != epochs.state.root_epoch() {
            return Err(JoinError::Rotated);
        }
        // No authentication check here. The caller has already authenticated
        // and already spent a slot doing it; checking again spent a second one
        // for the same join, so a successful connection cost two of the five a
        // caller gets in a minute.
        // Somebody came back before the grace window closed. Under the same
        // guard as the insert, so a room is never Draining with a member in
        // it (FR-3; `take_out` marks Draining under it too), and in one hold
        // of `state` with the check that the room is not being purged: a
        // purge that marked it since the check above refuses this join here
        // instead of being overwritten (R2-1).
        {
            let mut state = self.state.lock().unwrap();
            match *state {
                RoomState::Purging | RoomState::Dead => return Err(JoinError::Rekeyed),
                RoomState::Draining => *state = RoomState::Active,
                RoomState::Active => {}
            }
        }
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let entry = RosterEntry {
            peer_id: generate_peer_id(seq),
            pubkey: pubkey.clone(),
            kx: kx.clone(),
            joined_at_seq: seq,
        };
        peers.push(ConnectedPeer { peer_id: entry.peer_id, pubkey, kx, joined_at_seq: seq, tx, way_in: epochs.access.generation, evict_voted: 0 });
        Ok((entry, epochs.view()))
    }

    /// The connection's own leaving, from its socket task as it ends (or a
    /// test standing in for one). A sender's holds go when it leaves, so its
    /// hold ends and nothing of it is kept. Lock order: `epochs`, then
    /// `peers`.
    pub fn remove_peer(&self, peer_id: &[u8; 16]) -> bool {
        let mut epochs = self.epochs.lock().unwrap();
        epochs.step_holds.remove(peer_id);
        let mut peers = self.peers.lock().unwrap();
        self.take_out(&mut peers, std::slice::from_ref(peer_id), Out::Left)
    }

    /// A connection whose socket task is ending. One the room dropped
    /// without its having acked stops counting as departing now, and its
    /// departure is stamped now, when its page can see it and come back
    /// (review r5 I1). Lock order: `shred` alone.
    pub fn connection_ended(&self, dropped: &DropFlag) {
        if dropped.end_departing() {
            let now = clock();
            let mut shred = self.shred.lock().unwrap();
            shred.departing = shred.departing.saturating_sub(1);
            shred.note_departure(now);
        }
    }

    /// Take `ids` out of the list while the caller holds the `peers` guard,
    /// because the room cannot keep them (a full queue, a step they cannot
    /// follow, a newer restart ticket). Their writers stop at once, unless a
    /// final error is queued for them, which they still send. Any of them
    /// may come back, so this is a departure for the purge cohort (`Shred`),
    /// and it lasts until each socket has ended (`connection_ended`).
    fn drop_listed(&self, peers: &mut Vec<ConnectedPeer>, ids: &[[u8; 16]]) -> bool {
        self.take_out(peers, ids, Out::Dropped)
    }

    /// `drop_listed` for connections a commit removes on purpose (amendment
    /// K): they cannot come back under the old link, so their going is not a
    /// departure.
    fn drop_removed(&self, peers: &mut Vec<ConnectedPeer>, ids: &[[u8; 16]]) -> bool {
        self.take_out(peers, ids, Out::Removed)
    }

    /// A departure counts only for a connection that has not acked a purge
    /// still on the ledger (see `Shred`). Lock order: `peers`, then
    /// `last_peer_left`, `state`, `purge_acks` and `shred`, one at a time.
    fn take_out(&self, peers: &mut Vec<ConnectedPeer>, ids: &[[u8; 16]], why: Out) -> bool {
        if ids.is_empty() {
            return false;
        }
        let gone: Vec<([u8; 16], DropFlag)> =
            peers.iter().filter(|p| ids.contains(&p.peer_id)).map(|p| (p.peer_id, p.tx.dropped.clone())).collect();
        peers.retain(|p| !ids.contains(&p.peer_id));
        if gone.is_empty() {
            return false;
        }
        let now = clock();
        if peers.is_empty() {
            *self.last_peer_left.lock().unwrap() = now;
            // The last member has gone: the room drains, under the same
            // guard as the change to its members (FR-3). Only from Active:
            // a room being purged or replaced keeps its state.
            self.transition(&[RoomState::Active], RoomState::Draining);
        }
        let unacked: Vec<bool> = if why == Out::Removed {
            vec![false; gone.len()]
        } else {
            let acks = self.purge_acks.lock().unwrap();
            gone.iter().map(|(id, _)| !acks.values().any(|set| kept(set, now) && set.peers.contains(id))).collect()
        };
        let mut departing = 0;
        if why != Out::Left {
            for ((_, flag), unacked) in gone.iter().zip(&unacked) {
                if flag.set(*unacked && why == Out::Dropped) {
                    departing += 1;
                }
            }
        }
        if unacked.contains(&true) {
            let mut shred = self.shred.lock().unwrap();
            shred.note_departure(now);
            shred.departing += departing;
        }
        true
    }

    /// Whether every place in the room is taken.
    pub fn is_full(&self) -> bool {
        self.peers.lock().unwrap().len() >= self.max_peers
    }

    /// Whether `peer_id` is in the room's list and not being closed.
    pub fn is_live(&self, peer_id: &[u8; 16]) -> bool {
        live(&self.peers.lock().unwrap(), peer_id).is_some()
    }

    pub fn sender_for(&self, peer_id: &[u8; 16]) -> Option<PeerTx> {
        live(&self.peers.lock().unwrap(), peer_id).map(|p| p.tx.clone())
    }

    pub fn roster(&self) -> Vec<RosterEntry> {
        self.peers
            .lock()
            .unwrap()
            .iter()
            .map(|p| RosterEntry {
                peer_id: p.peer_id,
                pubkey: p.pubkey.clone(),
                kx: p.kx.clone(),
                joined_at_seq: p.joined_at_seq,
            })
            .collect()
    }

    pub fn epoch(&self) -> u32 {
        self.epochs.lock().unwrap().state.epoch()
    }

    pub fn root_epoch(&self) -> u32 {
        self.epochs.lock().unwrap().state.root_epoch()
    }

    /// Decide an EPOCH_KEY and enqueue it, in one critical section.
    ///
    /// The decision (`EpochState::offer`) and the fan-out happen while the
    /// epochs lock is held, so two steps racing for the same epoch reach every
    /// peer in the order the room decided them: the winner's copy is queued
    /// before any relay of a loser's, and no peer is wrapped in a step the
    /// room has already superseded. The fan-out is `try_send`, so nothing
    /// awaits under the lock.
    ///
    /// Lock order is `epochs` then `peers` (see `add_peer`).
    ///
    /// * `Advanced`: peers without a key-agreement key get `kx_less_error`
    ///   and are closed after it (they cannot be handed the new key); then
    ///   every peer, the sender included, gets the frame with the sender
    ///   envelope, so a sender learns its step won the way everyone does.
    /// * `Handover`: every peer except the sender gets it, enveloped.
    /// * `Refused`: nothing is sent. So it is for a sender that is no longer
    ///   in the list or is being closed (see `live`): it is checked under the
    ///   same guard as the decision, before the epoch can move. So it is too
    ///   once a restart ticket has been issued (`ticket_access`), and for a
    ///   step while a removal request holds the room (`steps_held`).
    ///
    /// Peers closed with 4005, and any peer whose queue is full, are out of
    /// the list before the guard drops, so none of them stays in the roster,
    /// a purge cohort or the next vote's cohort while its writer drains.
    pub fn step_epoch(
        &self,
        header_epoch: u32,
        now: Instant,
        min_interval: Duration,
        frame: &Bytes,
        sender: [u8; 16],
        kx_less_error: &Bytes,
    ) -> Offer {
        let mut epochs = self.epochs.lock().unwrap();
        let mut peers = self.peers.lock().unwrap();
        if live(&peers, &sender).is_none() || epochs.handed_over {
            return Offer::Refused;
        }
        // While a removal request holds the room, a step (the next epoch) is
        // dropped as a step that lost would be. A handover is not a change of
        // key and still passes.
        if epochs.state.epoch().checked_add(1) == Some(header_epoch) && steps_held(&epochs, &peers, now) {
            return Offer::Refused;
        }
        let offer = epochs.state.offer(header_epoch, now, min_interval);
        if offer == Offer::Refused {
            return offer;
        }
        let outbound = envelop(frame, sender);
        let mut dead = Vec::new();
        if offer == Offer::Advanced {
            for p in peers.iter().filter(|p| p.kx.is_none()) {
                let _ = p.tx.send_final_error(kx_less_error.clone(), WireCode::ProtocolError);
                dead.push(p.peer_id);
            }
        }
        for p in peers.iter() {
            if offer == Offer::Handover && p.peer_id == sender {
                continue;
            }
            if p.tx.try_send(outbound.clone()).is_err() {
                dead.push(p.peer_id);
            }
        }
        self.drop_listed(&mut peers, &dead);
        offer
    }

    /// The checks an EVICT_COMMIT can fail before any of its signatures is
    /// verified (review I1), made under the room's locks: the room has not
    /// been handed over and is past its first minute after a restore; the
    /// header names the room's epoch; the sender is a
    /// voter; the sender has a request on record; the voters are distinct and
    /// exactly that request's cohort; and each has sent a vote since it. Returns the room's root epoch,
    /// which every vote must name, and each voter with the signing key it
    /// joined with, in the commit's order, for the signatures to be checked
    /// against. `commit_eviction` makes every check again under its own
    /// locks, so nothing read here is acted on after they are released.
    ///
    /// Lock order is `epochs`, then `peers`.
    #[allow(clippy::type_complexity)]
    pub fn admit_commit(
        &self,
        header_epoch: u32,
        target: Option<Target>,
        voter_ids: &[[u8; 16]],
        new_verifier: &[u8; 32],
        sender: [u8; 16],
        now: Instant,
    ) -> Result<(u32, Vec<([u8; 16], Vec<u8>)>), Refusal> {
        let epochs = self.epochs.lock().unwrap();
        let peers = self.peers.lock().unwrap();
        // A voter that is not connected, or holds no signing key, gets an
        // empty key here, which `decide` refuses as absent or changed.
        let voters: Vec<([u8; 16], Vec<u8>)> = voter_ids
            .iter()
            .map(|id| (*id, live(&peers, id).and_then(|p| p.pubkey.clone()).unwrap_or_default()))
            .collect();
        check_commit(&epochs, &peers, header_epoch, None, target, &voters, new_verifier, sender, now)?;
        Ok((epochs.state.root_epoch(), voters))
    }

    /// Apply an EVICT_COMMIT whose signatures have been checked, in one
    /// critical section with the decision (amendment K).
    ///
    /// Same lock order and the same shape as `step_epoch`: the room decides
    /// against its epoch, its root, the sender's recorded request and the
    /// peers connected right now, and on success swaps the way in, moves to
    /// a new root and queues everything before either lock is released, so a
    /// step or a second commit for the same epoch is decided after this one
    /// and reaches every peer after it. The fan-out is `try_send`, so nothing
    /// awaits under the locks.
    ///
    /// On success every connection of the target's (the named one, if it is
    /// still connected, and every other holding the key the votes name) is
    /// queued `evicted_error` and closed with 4014 (a target that has gone
    /// does not stop the commit: controller's decision 3), peers without a
    /// key-agreement key are queued `kx_less_error` and closed with 4005,
    /// every other peer that did not vote is told 4017 and closed with it, and
    /// the voters, the sender included, get the commit with the sender
    /// envelope. Returns the new epoch.
    ///
    /// With a restart key, in a room that has had a ticket that could still
    /// be presented (`ticket_outstanding`), every voter that gets the commit
    /// is then handed a ticket for the room's new state, issued now and
    /// newer than any before it (audit T1). Whoever the commit removed may
    /// hold an older ticket, from the restart that brought the room back,
    /// and after a crash nothing newer would exist: their ticket would bring
    /// the room back under the way in they were removed from, and members
    /// who missed the removal would join it and send it their copy. Issued
    /// here, under the same guard as the commit, so it holds exactly the way
    /// in the commit set. It does not stop the room moving, as a handover's
    /// does: a later commit hands out a newer one.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_eviction(
        &self,
        r: &ReRoot,
        now: Instant,
        frame: &Bytes,
        sender: [u8; 16],
        evicted_error: &Bytes,
        kx_less_error: &Bytes,
        restart_key: Option<&crate::runar::ticket::RestartKey>,
    ) -> Result<u32, Refusal> {
        let mut epochs = self.epochs.lock().unwrap();
        let mut peers = self.peers.lock().unwrap();
        check_commit(&epochs, &peers, r.at_epoch, Some(r.root), r.target, &r.voters, &r.verifier, sender, now)?;
        if !epochs.state.reroot(r.at_epoch, now) {
            return Err(Refusal::LastEpoch);
        }
        // Every open request named the root just left, and the vote they held
        // the room for is over. The holds stay on record for the bound.
        epochs.evict_opened.clear();
        for h in epochs.step_holds.values_mut() {
            h.end(now);
        }
        // Lock order: `epochs`, `peers`, then `log`.
        self.log.write().unwrap().set_root(epochs.state.root_epoch());
        let generation = epochs.access.generation + 1;
        epochs.access = Access {
            verifier: Some(Secret::new(Box::new(r.verifier))),
            salt: r.salt,
            config_blob: r.config_blob.clone(),
            generation,
        };
        let wall = unix_now();
        let ticket = match restart_key {
            Some(key) if self.ticket_outstanding(wall) => {
                let (issued, seq) = self.next_ticket_issued(&epochs, wall);
                crate::runar::ticket::issue_with(key, self, &epochs.view(), &r.verifier, issued, seq)
                    .map(|t| crate::bifrost::restart_ticket(self.id, &t))
            }
            _ => None,
        };
        let outbound = envelop(frame, sender);
        let mut backlogged = Vec::new();
        let mut removed = Vec::new();
        for p in peers.iter() {
            if r.target.is_some_and(|t| t.covers(&p.peer_id, p.pubkey.as_deref())) {
                // Out of the room's list before either lock drops, sent or
                // not: a connection waiting on its writer to drain must not
                // stay in the roster, count toward `max_peers`, sit in a
                // purge cohort or the next vote's cohort, or be found by a
                // frame of its own still being processed. Dropping the room's
                // `PeerTx` leaves the error queued if it could be queued, and
                // the writer then sends it and closes with 4014. If the
                // target's queue was full, the connection ends without it.
                let _ = p.tx.send_final_error(evicted_error.clone(), WireCode::Evicted);
                removed.push(p.peer_id);
                continue;
            }
            // The same for a peer that cannot be handed the new key: it is
            // closed with 4005, leaves the list now, and gets no commit.
            if p.kx.is_none() {
                let _ = p.tx.send_final_error(kx_less_error.clone(), WireCode::ProtocolError);
                removed.push(p.peer_id);
                continue;
            }
            // And for a connection that is not one of the voters. It joined
            // after everyone was asked, so nobody sealed the new way in to
            // it, and it may be a second one of the person being removed. It
            // used to stay: it was in the roster of every later vote and
            // shred without being able to answer, and with one key step that
            // wraps for nobody it could put the members out for a moment and
            // change the link on its own approval (second audit, SC-3 and
            // SR-1). It is not shown the commit, whose clear part holds the
            // new verifier and salt: for a shared room, enough to guess the
            // new passphrase offline.
            if !r.voters.iter().any(|(id, _)| *id == p.peer_id) {
                let _ = p.tx.send_final_error(crate::bifrost::error_frame(self.id, WireCode::LeftOut), WireCode::LeftOut);
                removed.push(p.peer_id);
                continue;
            }
            if p.tx.try_send(outbound.clone()).is_err() {
                backlogged.push(p.peer_id);
                continue;
            }
            // A must-have like the commit itself: a peer that cannot take it
            // is dropped, and rejoins with the new way in it now holds. Only
            // voters get here, and the ticket is for nobody else, for the
            // same reason as the commit (second audit, MR-3).
            if ticket.as_ref().is_some_and(|t| p.tx.try_send(t.clone()).is_err()) {
                backlogged.push(p.peer_id);
            }
        }
        // The connections the room has just removed, by everyone else's
        // agreement, leave a shred vote's record (amendment A) rather than
        // void it, so the rest of its cohort can still finish it, and their
        // going voids no later request. One dropped for a full queue is not
        // removed: it will come back, and it counts as any departure does.
        // Lock order: `epochs`, `peers`, then `shred`.
        self.drop_removed(&mut peers, &removed);
        self.drop_listed(&mut peers, &backlogged);
        for p in peers.iter_mut().filter(|p| r.voters.iter().any(|(id, _)| *id == p.peer_id)) {
            p.way_in = generation;
        }
        if let Some(o) = self.shred.lock().unwrap().opened.as_mut() {
            o.reached.retain(|id| !removed.contains(id));
        }
        Ok(epochs.state.epoch())
    }

    /// Every connection that holds the room's way in as it is now, for the
    /// restart handover: the ticket would tell anyone else what the new link's
    /// verifier and salt are. Lock order: `epochs`, then `peers`.
    pub fn ticket_holders(&self) -> Vec<PeerTx> {
        let epochs = self.epochs.lock().unwrap();
        let now = epochs.access.generation;
        self.peers.lock().unwrap().iter().filter(|p| p.way_in == now).map(|p| p.tx.clone()).collect()
    }

    pub fn admit_epoch(&self, frame_epoch: u32, now: Instant, overlap: Duration) -> Admit {
        self.epochs.lock().unwrap().state.admit(frame_epoch, now, overlap)
    }

    /// Set a room brought back from a restart ticket to the epochs it had.
    pub fn restore_epochs(&self, epoch: u32, root_epoch: u32) {
        self.epochs.lock().unwrap().state = EpochState::new(epoch, root_epoch);
    }

    /// Fan out a **server-authored** frame verbatim. PROTOCOL.md amendment C
    /// is explicit that JOIN_ACK, PEER_JOIN, PEER_LEAVE, PURGE, ERROR and
    /// TTL_EXTEND are never enveloped: receivers read their JSON straight
    /// out of the body. `broadcast` would prepend 16 sender bytes and make
    /// that JSON unparseable, so event frames must come through here.
    pub async fn broadcast_event(&self, frame: &Bytes, exclude: Option<[u8; 16]>) {
        let mut peers = self.peers.lock().unwrap();
        let dead: Vec<[u8; 16]> = peers
            .iter()
            .filter(|p| Some(p.peer_id) != exclude && p.tx.try_send(frame.clone()).is_err())
            .map(|p| p.peer_id)
            .collect();
        self.drop_listed(&mut peers, &dead);
    }

    /// Fan out a frame to every connected peer except the origin. A relayed
    /// peer frame (`sender` is Some) carries a 16-byte sender envelope
    /// between header and body so that receivers can rebuild their AEAD
    /// (amendment C), and is sent only if its sender is still a member that
    /// is not being closed, decided under the guard the fan-out holds (see
    /// `live`). Returns whether it was sent.
    pub async fn broadcast(&self, frame: &Bytes, sender: Option<[u8; 16]>) -> bool {
        match sender {
            Some(sid) => self.relay_from(frame, sid, |_| {}),
            None => {
                let mut peers = self.peers.lock().unwrap();
                let dead: Vec<[u8; 16]> = peers
                    .iter()
                    .filter(|p| p.tx.try_send(frame.clone()).is_err())
                    .map(|p| p.peer_id)
                    .collect();
                self.drop_listed(&mut peers, &dead);
                true
            }
        }
    }

    /// Relay a presence frame (AWARENESS) from a live member, losing it for
    /// any peer whose queue cannot take it in its lossy half
    /// (`PeerTx::try_send_lossy`). Nobody is dropped for presence: the page
    /// sends its own again every ten seconds, Steady mode's cover is
    /// presence that receivers discard, and a peer that misses presence for
    /// thirty seconds only marks the sender unreachable, which stalls a vote
    /// rather than passing one. Dropping a peer here is what let one member
    /// push others out of the room with a presence flood.
    pub fn relay_presence(&self, frame: &Bytes, sender: [u8; 16]) -> bool {
        let peers = self.peers.lock().unwrap();
        if live(&peers, &sender).is_none() {
            return false;
        }
        let outbound = envelop(frame, sender);
        for p in peers.iter().filter(|p| p.peer_id != sender) {
            p.tx.try_send_lossy(outbound.clone());
        }
        true
    }

    /// Relay a SHRED_REQUEST and note who could have seen it, in one critical
    /// section with the sender's membership check: a request from a
    /// connection being closed neither moves the purge cohort nor reaches
    /// anyone.
    pub fn relay_shred_request(&self, frame: &Bytes, sender: [u8; 16]) -> bool {
        self.relay_from(frame, sender, |peers| self.open_shred(peers, clock()))
    }

    /// Record every connection live in `peers`, which the caller holds under
    /// the `peers` guard, or nobody if a connection left within
    /// `SHRED_DEPARTURE_GRACE` before `now` (see `Shred`). Lock order:
    /// `peers`, then `shred`.
    fn open_shred(&self, peers: &[ConnectedPeer], now: Instant) {
        let mut shred = self.shred.lock().unwrap();
        let departed = shred.departure(now).is_some_and(|at| now.saturating_duration_since(at) < SHRED_DEPARTURE_GRACE);
        let reached = if departed {
            std::collections::HashSet::new()
        } else {
            peers.iter().filter(|p| p.tx.close.get().is_none()).map(|p| p.peer_id).collect()
        };
        shred.opened = Some(ShredOpened { at: now, reached });
    }

    /// The relay itself. `then` runs under the same `peers` guard once the
    /// frame is queued and anyone it could not be queued for has been
    /// dropped, so it sees exactly the connections the frame reached.
    fn relay_from(&self, frame: &Bytes, sender: [u8; 16], then: impl FnOnce(&[ConnectedPeer])) -> bool {
        let mut peers = self.peers.lock().unwrap();
        if live(&peers, &sender).is_none() {
            return false;
        }
        let outbound = envelop(frame, sender);
        let dead: Vec<[u8; 16]> = peers
            .iter()
            .filter(|p| p.peer_id != sender && p.tx.try_send(outbound.clone()).is_err())
            .map(|p| p.peer_id)
            .collect();
        self.drop_listed(&mut peers, &dead);
        then(&peers);
        true
    }

    /// Store a DOC_UPDATE and fan it out, under one `peers` guard with the
    /// check that its sender is still a member that is not being closed.
    /// None means it was not: nothing was stored or sent. A commit that
    /// removes the sender either finds the update already stored and queued
    /// to everyone ahead of the commit, or the update finds the sender gone.
    ///
    /// Connections that asked for indexes get the entry's log index between
    /// the sender envelope and the body (amendment H); the rest get the
    /// ordinary envelope. Lock order: `peers`, then `log`, and the log guard
    /// is dropped before the fan-out.
    pub fn append_update(&self, frame: &Bytes, sender: [u8; 16], epoch: u32) -> Option<Result<u64, AppendError>> {
        let mut peers = self.peers.lock().unwrap();
        live(&peers, &sender)?;
        let appended = self.log.write().unwrap().append(sender, FT_DOC_UPDATE, epoch, frame.clone());
        let Ok(index) = appended else {
            return Some(appended);
        };
        let mut plain: Option<Bytes> = None;
        let mut indexed: Option<Bytes> = None;
        let mut dead = Vec::new();
        for p in peers.iter() {
            if p.peer_id == sender {
                continue;
            }
            let outbound = if p.tx.indexed {
                indexed.get_or_insert_with(|| envelop_indexed(frame, sender, index)).clone()
            } else {
                plain.get_or_insert_with(|| envelop(frame, sender)).clone()
            };
            if p.tx.try_send(outbound).is_err() {
                dead.push(p.peer_id);
            }
        }
        self.drop_listed(&mut peers, &dead);
        Some(Ok(index))
    }

    /// Apply a SNAPSHOT and relay it, under one `peers` guard with the checks
    /// that its sender is a live member and the one elected to compact (the
    /// lowest `joined_at_seq` in the room, spec §5.8).
    ///
    /// After a re-root any member may send the one that covers everything
    /// sealed before it (amendment K). Until it lands, the new link opens a
    /// page with text missing, and the elected member may be on a slow link,
    /// asleep, or someone who joined with the new link and has none of that
    /// text. Only that one snapshot: once it is in, or if it would leave any
    /// of it, the election decides as ever. None means the sender
    /// is not a live member and nothing happened; Some(false) that it was
    /// refused (not elected, or a claim the log cannot take); Some(true)
    /// that it was applied and relayed. Lock order: `peers`, then `log`.
    pub fn apply_snapshot_from(&self, frame: &Bytes, sender: [u8; 16], epoch: u32, covers: u64) -> Option<bool> {
        let mut peers = self.peers.lock().unwrap();
        let me = live(&peers, &sender)?.joined_at_seq;
        let lowest = peers.iter().filter(|p| p.tx.close.get().is_none()).map(|p| p.joined_at_seq).min();
        let entry = crate::runar::log::LogEntry { sender, frame_type: FT_SNAPSHOT, epoch, frame: frame.clone() };
        {
            let mut log = self.log.write().unwrap();
            if lowest != Some(me) && !log.pays_root(epoch, covers) {
                return Some(false);
            }
            if !log.apply_snapshot(covers, entry) {
                return Some(false);
            }
        }
        let outbound = envelop(frame, sender);
        let dead: Vec<[u8; 16]> = peers
            .iter()
            .filter(|p| p.peer_id != sender && p.tx.try_send(outbound.clone()).is_err())
            .map(|p| p.peer_id)
            .collect();
        self.drop_listed(&mut peers, &dead);
        Some(true)
    }

    /// `extend_ttl` for a TTL_EXTEND from `sender`, applied only while the
    /// sender is a live member, under the `peers` guard. None means it was
    /// not. Lock order: `peers`, then `last_edit` or `last_peer_left`.
    pub fn extend_ttl_from(&self, sender: [u8; 16], add_secs: u64) -> Option<u64> {
        let peers = self.peers.lock().unwrap();
        live(&peers, &sender)?;
        Some(self.extend_ttl(add_secs))
    }

    /// A purge executes only when every currently-connected peer has
    /// acknowledged the same request id. There is deliberately no timeout:
    /// a lone hostile peer must never be able to destroy the shared copy,
    /// and the server holds no keys that would make premature destruction
    /// "safe". Fail-closed means fail-forever until real consensus.
    /// A SHRED_REQUEST is being relayed. Remember who could have seen it.
    #[cfg(test)]
    pub fn note_shred_request(&self) {
        self.note_shred_request_at(Instant::now());
    }

    #[cfg(test)]
    pub fn note_shred_request_at(&self, now: Instant) {
        let peers = self.peers.lock().unwrap();
        self.open_shred(&peers, now);
    }

    pub fn note_purge_ack(&self, request_id: &str, peer_id: [u8; 16]) -> PurgeAckStatus {
        self.note_purge_ack_at(request_id, peer_id, clock())
    }

    fn note_purge_ack_at(&self, request_id: &str, peer_id: [u8; 16], now: Instant) -> PurgeAckStatus {
        if request_id.is_empty() || request_id.len() > MAX_PURGE_REQUEST_ID_LEN {
            return PurgeAckStatus::Pending;
        }
        // An ack is taken only from a peer connected when it arrives, and it
        // still counts once that peer has gone: every member acks, wipes and
        // leaves. What it counts toward is a cohort fixed at the first ack,
        // never a live count. Previously the ledger compared its size with a
        // live count, so one peer could bank acks from throwaway connections,
        // drop them to shrink the denominator, and purge a room whose other
        // occupants had never agreed to anything.
        //
        // The `peers` guard is held to the end, so an ack is counted only
        // from a member that is not being closed at the moment it counts.
        // Lock order: `peers`, then `shred`, then `purge_acks`.
        let listed = self.peers.lock().unwrap();
        if live(&listed, &peer_id).is_none() {
            return PurgeAckStatus::Pending;
        }
        // Who has to agree. While every connection the latest shred request
        // reached is still here, those connections, and nobody who arrived
        // after it: the vote was sent before they arrived and is never
        // replayed, so they can neither see it nor vote in it, and the voters'
        // own clients count them out too (the roster is frozen into the
        // request). Counting them here meant one person arriving mid-vote
        // stopped the purge: every voter wiped and left believing the room
        // destroyed, and it stayed open to anyone with the link. Each client
        // acks before its wipe closes its socket, so at the first ack of an
        // honest vote every voter is still here.
        //
        // Once any connection the request reached has gone, everyone connected
        // has to agree. Excluding later arrivals by join sequence alone let a
        // member who saw the request and then reloaded or reconnected drop
        // out, so the requester could purge alone once everyone else had come
        // back. The record is taken by the server when the request passes
        // through, not claimed by anyone, and counts only for
        // `SHRED_REQUEST_WINDOW`. A closing peer, or a step's 4005, also voids
        // it, which only ever asks for more acks. So does a departure just
        // before the request (`open_shred` records nobody then): the member
        // who left was never reached and would come back as a newcomer. A set
        // opened that way also needs everyone connected when it completes
        // (`PurgeAckSet::held`): nothing says the vote ever reached whoever
        // was out at the first ack.
        let connected: std::collections::HashSet<[u8; 16]> =
            listed.iter().filter(|p| p.tx.close.get().is_none()).map(|p| p.peer_id).collect();
        let shred = self.shred.lock().unwrap();
        let last_departure = shred.departure(now);
        let (cohort, held) = match shred.opened.as_ref() {
            Some(o)
                if now.saturating_duration_since(o.at) < SHRED_REQUEST_WINDOW
                    && !o.reached.is_empty()
                    && o.reached.is_subset(&connected) =>
            {
                (o.reached.clone(), false)
            }
            _ => (connected.clone(), true),
        };
        drop(shred);

        let mut acks = self.purge_acks.lock().unwrap();
        acks.retain(|_, set| kept(set, now));
        if !acks.contains_key(request_id) && acks.len() >= MAX_PURGE_REQUEST_IDS {
            // Full of unresolved votes: drop the oldest rather than grow. One
            // a timer will settle is kept; if every one is, this ack is not.
            match acks.iter().filter(|(_, s)| !s.scheduled).min_by_key(|(_, s)| s.opened).map(|(k, _)| k.clone()) {
                Some(oldest) => {
                    acks.remove(&oldest);
                }
                None => return PurgeAckStatus::Pending,
            }
        }
        let set = acks.entry(request_id.to_string()).or_insert_with(|| PurgeAckSet {
            peers: std::collections::HashSet::new(),
            cohort,
            opened: now,
            held,
            scheduled: false,
        });
        set.peers.insert(peer_id);
        match settle(set, &connected, last_departure, now) {
            Settled::Done => PurgeAckStatus::AllAcked(request_id.to_string()),
            Settled::Wait(after) => PurgeAckStatus::Deferred(request_id.to_string(), after),
            Settled::Pending => PurgeAckStatus::Pending,
        }
    }

    /// Settle a set of acks whose completion was put off (`Deferred`), once
    /// its wait has run. `Deferred` again means wait again: someone else
    /// left without acking meanwhile.
    pub fn settle_purge(&self, request_id: &str) -> PurgeAckStatus {
        self.settle_purge_at(request_id, clock())
    }

    fn settle_purge_at(&self, request_id: &str, now: Instant) -> PurgeAckStatus {
        // Lock order: `peers`, then `shred`, then `purge_acks`.
        let listed = self.peers.lock().unwrap();
        let connected: std::collections::HashSet<[u8; 16]> =
            listed.iter().filter(|p| p.tx.close.get().is_none()).map(|p| p.peer_id).collect();
        let last_departure = self.shred.lock().unwrap().departure(now);
        let mut acks = self.purge_acks.lock().unwrap();
        let Some(set) = acks.get_mut(request_id) else {
            return PurgeAckStatus::Pending;
        };
        // Its acks are all in and its members have gone to wipe; whoever is
        // still to ack (the member who left, back now) gets a full
        // `PURGE_ACK_TTL` from here.
        set.scheduled = false;
        set.opened = now;
        match settle(set, &connected, last_departure, now) {
            Settled::Done => PurgeAckStatus::AllAcked(request_id.to_string()),
            Settled::Wait(after) => PurgeAckStatus::Deferred(request_id.to_string(), after),
            Settled::Pending => PurgeAckStatus::Pending,
        }
    }

    /// Any single peer may extend the timer (spec §5.9.4). Extension pushes
    /// the effective deadline out without ever shortening it.
    pub fn extend_ttl(&self, add_secs: u64) -> u64 {
        // Clamp against the ceiling before mutating anything, so replaying the
        // frame cannot push the deadline out without limit.
        let mut granted = 0u64;
        let total = self
            .ttl_extension_secs
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                granted = add_secs.min(MAX_TTL_EXTENSION_SECS.saturating_sub(cur));
                Some(cur.saturating_add(granted))
            })
            .map(|prev| prev.saturating_add(granted))
            .unwrap_or(0);
        if granted == 0 {
            return total;
        }
        match self.ttl.kind {
            TtlKind::IdleEdit => {
                let mut last = self.last_edit.lock().unwrap();
                *last = last
                    .checked_add(Duration::from_secs(granted.min(86_400)))
                    .unwrap_or(*last);
            }
            TtlKind::IdlePeers => {
                let mut last = self.last_peer_left.lock().unwrap();
                *last = Instant::now()
                    .checked_add(Duration::from_secs(granted.min(86_400)))
                    .unwrap_or(*last);
            }
            _ => {}
        }
        total
    }

    pub fn effective_ttl_secs(&self) -> u64 {
        self.ttl.secs.saturating_add(self.ttl_extension_secs.load(Ordering::SeqCst))
    }

    pub fn mark_state(&self, s: RoomState) {
        *self.state.lock().unwrap() = s;
    }

    /// Move the room to `to` only if it is in one of `from` now, read and
    /// written under one hold of the `state` lock; says whether it moved.
    /// Every change that depends on the state it replaces goes through here:
    /// read and written in two takes, a purge's mark landing between them was
    /// overwritten, and a later JOIN got into the purged room (final server
    /// review round 2, R2-1). `state` stays a leaf lock.
    pub fn transition(&self, from: &[RoomState], to: RoomState) -> bool {
        let mut state = self.state.lock().unwrap();
        if from.contains(&state) {
            *state = to;
            true
        } else {
            false
        }
    }

    pub fn current_state(&self) -> RoomState {
        *self.state.lock().unwrap()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum PurgeAckStatus {
    AllAcked(String),
    Pending,
    /// Everyone in the cohort has acked, but someone left without acking a
    /// moment ago. Call `settle_purge` after this long.
    Deferred(String, Duration),
}

/// Peer ids are server-assigned and untrusted by clients (spec §5.3). A boot
/// nonce mixed with a monotonic counter keeps them unique without a global
/// allocator lock.
static BOOT_NONCE: std::sync::LazyLock<[u8; 8]> = std::sync::LazyLock::new(|| {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("system RNG unavailable");
    b
});

pub fn generate_peer_id(seq: u64) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&*BOOT_NONCE);
    id[8..].copy_from_slice(&seq.to_be_bytes());
    id
}

pub fn envelop(frame: &Bytes, sender: [u8; 16]) -> Bytes {
    let mut out = Vec::with_capacity(frame.len() + 16);
    out.extend_from_slice(&frame[..32.min(frame.len())]);
    out.extend_from_slice(&sender);
    out.extend_from_slice(&frame[32.min(frame.len())..]);
    Bytes::from(out)
}

/// `header(32) || sender(16) || index(8, big-endian) || body`: the ordinary
/// envelope with the entry's log index added. The index is written by the
/// server and is outside the AEAD; a client uses it only to decide what a
/// snapshot may claim to cover. A server that lied about it could have a
/// snapshot cover entries the client never saw, and those would be lost. That is no
/// new power, since the server holds the log and can drop any entry anyway
/// (amendment H).
pub fn envelop_indexed(frame: &Bytes, sender: [u8; 16], index: u64) -> Bytes {
    let split = 32.min(frame.len());
    let mut out = Vec::with_capacity(frame.len() + 24);
    out.extend_from_slice(&frame[..split]);
    out.extend_from_slice(&sender);
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(&frame[split..]);
    Bytes::from(out)
}

pub fn parse_header(buf: &[u8]) -> Option<Header> {
    Header::decode(buf)
}

#[derive(Debug, PartialEq, Eq)]
pub enum CreateError {
    IdUnavailable,
    NameTaken,
    NameInvalid(names::NameError),
    PassphraseRequired,
    /// The process-wide room budget is full. Rooms are pure RAM, so this is
    /// the backstop that keeps a shared host from being driven into the OOM
    /// killer by anyone who can reach the create endpoint.
    AtCapacity,
}

pub enum RestoreOutcome {
    Restored(std::sync::Arc<Room>),
    /// The room is already back, restored by another of its members.
    AlreadyLive,
    /// The room was live from an older ticket, and this newer one replaced
    /// it (audit S6). Its old connections are being closed as a restart.
    Replaced(std::sync::Arc<Room>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum RestoreError {
    /// Shredded or expired in this process.
    Retired,
    /// Somebody else created a room by this name in the seconds between the
    /// old process stopping and the ticket arriving, or a ticket at least as
    /// new brought back another room under it.
    NameTaken,
    NameInvalid,
    AtCapacity,
}

/// How long a tombstone is kept. It exists to refuse restart tickets, and
/// none it could refuse outlives it: a ticket lasts ten minutes from its
/// `issued`, which may be up to a minute ahead of this process's clock, and
/// the room it describes was restored here, and ended, after that. Ids are
/// 128-bit and random, so refusing a reissued one is not what it is for.
pub const TOMBSTONE_LIFETIME: Duration = Duration::from_secs(15 * 60);

// A tombstone outlives every ticket it refuses on the monotonic clock too:
// a ticket lasts `TICKET_LIFETIME_SECS` from its `issued`, which may be up to
// a minute ahead of this process's clock.
const _: () = assert!(TOMBSTONE_LIFETIME.as_secs() >= crate::runar::ticket::TICKET_LIFETIME_SECS + 60);

/// A hard cap on live rooms and tombstones together, for a registry of
/// `max_rooms` live rooms. Reaching it refuses new rooms rather than dropping
/// a tombstone early, which would let a held ticket undo a shred. Counted in
/// the memory ceiling (`Config::worst_case_bytes`) at `TOMBSTONE_BYTES` each.
pub fn tombstone_cap(max_rooms: usize) -> usize {
    max_rooms.saturating_mul(64).max(65_536)
}

/// The most one tombstone costs, with its queue entry and the slack of both
/// tables. Measured at about 113 bytes for 65,536 tombstones; a table that
/// has just doubled holds up to about 146.
pub const TOMBSTONE_BYTES: u64 = 160;

/// A room this process ended, kept so no ticket brings it back while one
/// could still be presented.
struct Tombstone {
    at: std::time::Instant,
    /// The ended room's `newest_ticket`: the rank of the newest ticket it
    /// had, or 0 for a room made here that had none, which refuses every
    /// ticket. A ticket issued after it describes a later state than
    /// the one that was ended here, and brings the room back like it would
    /// replace the live room (audit S6). One issued at or before it is
    /// refused, the tickets this process handed out after a commit included
    /// (audit T1).
    newest: u64,
}

pub struct RoomRegistry {
    rooms: DashMap<[u8; 16], std::sync::Arc<Room>>,
    names: DashMap<String, [u8; 16]>,
    retired: DashMap<[u8; 16], Tombstone>,
    /// Every tombstone in the order it was written, so they expire from the
    /// front in O(1) each. They used to be trimmed only past 24
    /// hours, by a scan of the whole table on every removal once it held
    /// `max_retired`, so nothing bounded the table but the rate rooms could be
    /// made and shredded. Never held with any other lock.
    retired_order: Mutex<std::collections::VecDeque<([u8; 16], std::time::Instant)>>,
    max_rooms: usize,
    max_retired: usize,
    log_budget: std::sync::Arc<LogBudget>,
}

impl Default for RoomRegistry {
    fn default() -> Self {
        RoomRegistry::with_limits(
            crate::config::DEFAULT_MAX_ROOMS,
            crate::config::DEFAULT_TOTAL_LOG_BYTES,
        )
    }
}

impl RoomRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(max_rooms: usize) -> Self {
        RoomRegistry::with_limits(max_rooms, crate::config::DEFAULT_TOTAL_LOG_BYTES)
    }

    pub fn with_limits(max_rooms: usize, total_log_bytes: u64) -> Self {
        RoomRegistry {
            rooms: DashMap::new(),
            names: DashMap::new(),
            retired: DashMap::new(),
            retired_order: Mutex::new(std::collections::VecDeque::new()),
            log_budget: std::sync::Arc::new(LogBudget::with_room_floor(total_log_bytes, max_rooms)),
            max_rooms: max_rooms.max(1),
            max_retired: tombstone_cap(max_rooms),
        }
    }

    /// A registry whose cap on live rooms and tombstones together is `cap`,
    /// for tests that fill it.
    #[cfg(test)]
    pub(crate) fn with_tombstone_cap(max_rooms: usize, cap: usize) -> Self {
        RoomRegistry { max_retired: cap, ..RoomRegistry::with_capacity(max_rooms) }
    }

    pub fn max_rooms(&self) -> usize {
        self.max_rooms
    }

    /// Live ciphertext held across every room, and the ceiling it is measured
    /// against. Exposed so operators can see the real number rather than
    /// reason about `max_rooms × max_log_bytes`.
    pub fn log_bytes_used(&self) -> u64 {
        self.log_budget.used()
    }

    pub fn log_bytes_max(&self) -> u64 {
        self.log_budget.max()
    }

    pub fn get(&self, id: &[u8; 16]) -> Option<std::sync::Arc<Room>> {
        self.rooms.get(id).map(|r| r.clone())
    }

    /// Every live room, for the rare message that goes to all of them.
    pub fn all(&self) -> Vec<std::sync::Arc<Room>> {
        self.rooms.iter().map(|r| r.value().clone()).collect()
    }

    pub fn exists(&self, id: &[u8; 16]) -> bool {
        self.rooms.contains_key(id) || self.retired.contains_key(id)
    }

    #[cfg(test)]
    pub fn retired_contains(&self, id: &[u8; 16]) -> bool {
        self.retired.contains_key(id)
    }

    /// Unlisted room ids are **server-assigned**. Letting the caller name the
    /// id turned this endpoint into an existence oracle (409 meant "that room
    /// is live", 201 meant "it is not"), which undid the care taken to hide
    /// exactly that on `/api/meta/id/{id}`. It also allowed squatting an id
    /// somebody else was about to use.
    #[allow(clippy::too_many_arguments)]
    pub fn create_unlisted(
        &self,
        ttl: Ttl,
        ceiling_optout: bool,
        verifier: [u8; 32],
        kdf_m: u32,
        kdf_t: u32,
        kdf_p: u32,
        salt: [u8; 16],
        config_blob: Option<Bytes>,
        log_max_bytes: u64,
        auth_max: u32,
        max_peers: usize,
    ) -> Result<std::sync::Arc<Room>, CreateError> {
        if self.at_capacity() {
            return Err(CreateError::AtCapacity);
        }
        let mut id = random_room_id();
        for _ in 0..8 {
            if !self.exists(&id) {
                break;
            }
            id = random_room_id();
        }
        if self.exists(&id) {
            return Err(CreateError::IdUnavailable);
        }
        let room = std::sync::Arc::new(Room::with_budget(
            id,
            RoomClass::Unlisted,
            unix_now(),
            ttl,
            ceiling_optout,
            Some(verifier),
            kdf_m,
            kdf_t,
            kdf_p,
            salt,
            config_blob,
            log_max_bytes,
            auth_max,
            max_peers,
            self.log_budget.clone(),
        ));
        self.rooms.insert(id, room.clone());
        Ok(room)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_named(
        &self,
        name: &str,
        suffix: bool,
        ttl: Ttl,
        ceiling_optout: bool,
        verifier: [u8; 32],
        kdf_m: u32,
        kdf_t: u32,
        kdf_p: u32,
        salt: [u8; 16],
        config_blob: Option<Bytes>,
        log_max_bytes: u64,
        auth_max: u32,
        max_peers: usize,
    ) -> Result<(std::sync::Arc<Room>, String), CreateError> {
        let normalized = names::normalize(name);
        names::validate(&normalized).map_err(CreateError::NameInvalid)?;
        if self.at_capacity() {
            return Err(CreateError::AtCapacity);
        }
        // The id is drawn first so the name can be claimed for it in one
        // step: `entry` holds the name's shard while it checks and inserts.
        // A check with `contains_key` and a later `insert` let two creates of
        // the same name both pass the check, and both got a room (audit S8).
        // Nothing else is locked while the entry is held, and nothing below
        // can fail, so a claimed name always gets its room.
        let id = random_room_id();
        let claim = |candidate: &str| match self.names.entry(candidate.to_string()) {
            dashmap::mapref::entry::Entry::Occupied(_) => false,
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert(id);
                true
            }
        };
        let final_name = if suffix {
            // Bounded search: the suffix space is 16 bits, so an unbounded
            // loop here is a request that never returns once it saturates.
            let mut found = None;
            for _ in 0..64 {
                let candidate = format!("{}-{}", normalized, random_suffix());
                if claim(&candidate) {
                    found = Some(candidate);
                    break;
                }
            }
            match found {
                Some(c) => c,
                None => return Err(CreateError::NameTaken),
            }
        } else if claim(&normalized) {
            normalized.clone()
        } else {
            return Err(CreateError::NameTaken);
        };
        let room = std::sync::Arc::new(Room::with_budget(
            id,
            RoomClass::Named(final_name.clone()),
            unix_now(),
            ttl,
            ceiling_optout,
            Some(verifier),
            kdf_m,
            kdf_t,
            kdf_p,
            salt,
            config_blob,
            log_max_bytes,
            auth_max,
            max_peers,
            self.log_budget.clone(),
        ));
        // The name already leads here. Until this insert it resolves to
        // nothing, as if it were still free, which is what a lookup in this
        // instant would have seen anyway.
        self.rooms.insert(id, room.clone());
        Ok((room, final_name))
    }

    /// Recreate a room the previous process vouched for in a restart ticket,
    /// under its old id and name, with an empty log (amendment I).
    ///
    /// The newest ticket wins (audit S6). A ticket only ever says how the room
    /// stood when some process stopped, and nothing on disk says which stop
    /// was last, so `issued` decides: a ticket issued after the one a live
    /// room was restored from replaces that room, whose connections are closed
    /// as a restart. One issued at the same moment (a fellow member's, from
    /// the same stop) or earlier changes nothing and finds the room live. A
    /// room made in this process was never carried over, and no ticket
    /// replaces it.
    ///
    /// This process's tombstones refuse a ticket the same way: a room ended
    /// here stays ended against every ticket issued no later than the one it
    /// was restored from. A ticket from a later stop than that describes a
    /// later state and brings the room back, or a removed member could end
    /// the room for everyone by restoring it from an older ticket first and
    /// shredding it alone. What no process can refuse without disk is a
    /// ticket for a room ended in a process that has itself stopped since.
    /// It no longer costs anyone else their room, though: of two tickets for
    /// different rooms under one name, the newer has it (`yield_name`).
    #[allow(clippy::too_many_arguments)]
    pub fn restore(
        &self,
        id: [u8; 16],
        name: Option<&str>,
        created_unix: u64,
        ttl: Ttl,
        ttl_extension_secs: u64,
        ceiling_optout: bool,
        verifier: [u8; 32],
        kdf_m: u32,
        kdf_t: u32,
        kdf_p: u32,
        salt: [u8; 16],
        config_blob: Option<Bytes>,
        log_max_bytes: u64,
        auth_max: u32,
        max_peers: usize,
        epoch: u32,
        root_epoch: u32,
        issued: u64,
        seq: u32,
    ) -> Result<RestoreOutcome, RestoreError> {
        if let Some(n) = name {
            names::validate(n).map_err(|_| RestoreError::NameInvalid)?;
        }
        // A ticket issued at 0 could never be newer than anything; refuse it
        // rather than let 0 mean "made in this process" in two ways.
        if issued == 0 {
            return Err(RestoreError::Retired);
        }
        // Tickets rank by `issued`, then `seq` (review R1).
        let rank = crate::runar::ticket::rank(issued, seq);
        // Against the newest ticket the live room has had, not only the one
        // it came back from: after a commit the room hands its members a
        // newer one (audit T1), and a member presenting it on a reconnect
        // must find the room as it is, not replace it with an empty copy.
        let supersedes = |live: &Room| {
            let same_class = match (&live.class, name) {
                (RoomClass::Named(n), Some(m)) => n == m,
                (RoomClass::Unlisted, None) => true,
                _ => false,
            };
            live.restored_from() != 0 && rank > live.newest_ticket() && same_class
        };
        match self.get(&id) {
            Some(live) if !supersedes(&live) => return Ok(RestoreOutcome::AlreadyLive),
            Some(_) => {}
            None => {
                if let Some(t) = self.retired.get(&id) {
                    if t.newest == 0 || rank <= t.newest {
                        return Err(RestoreError::Retired);
                    }
                }
                // Checked before any entry is held: DashMap's len() takes
                // every shard's lock, and would deadlock against an entry we
                // held. Only the cap on live rooms: the room was live a moment
                // ago in the process before, so the cap that counts tombstones
                // too, which keeps new rooms from piling them up, does not
                // apply, and the total stays bounded by `max_rooms` past it.
                if self.rooms.len() >= self.max_rooms {
                    return Err(RestoreError::AtCapacity);
                }
            }
        }
        let class = match name {
            Some(n) => RoomClass::Named(n.to_string()),
            None => RoomClass::Unlisted,
        };
        let room = std::sync::Arc::new(Room::with_budget(
            id,
            class,
            created_unix,
            ttl,
            ceiling_optout,
            Some(verifier),
            kdf_m,
            kdf_t,
            kdf_p,
            salt,
            config_blob,
            log_max_bytes,
            auth_max,
            max_peers,
            self.log_budget.clone(),
        ));
        room.ttl_extension_secs
            .store(ttl_extension_secs.min(MAX_TTL_EXTENSION_SECS), Ordering::SeqCst);
        room.restore_epochs(epoch, root_epoch);
        room.restored_from.store(issued, Ordering::SeqCst);
        room.newest_ticket.store(rank, Ordering::SeqCst);
        let back_at = clock();
        *room.shred.lock().unwrap() = Shred::carried_over(back_at);
        room.epochs.lock().unwrap().carried_over_until = Some(back_at + CARRY_OVER_WINDOW);
        loop {
            match self.rooms.entry(id) {
                dashmap::mapref::entry::Entry::Vacant(slot) => {
                    // Checked again under the entry. The check above ran with no
                    // guard held, and since then another member's ticket may have
                    // brought the room back and it may have been purged:
                    // `remove_exact` writes the tombstone under this same entry,
                    // so it is either here now or the room is still live. Lock
                    // order: `rooms`, then `retired`, as in `remove_exact`.
                    if self.retired.get(&id).is_some_and(|t| t.newest == 0 || rank <= t.newest) {
                        return Err(RestoreError::Retired);
                    }
                    if let Some(n) = name {
                        match self.names.entry(n.to_string()) {
                            // Still leading to this id, with no room under it:
                            // the name is this room's own, not taken. A removal
                            // frees the name before the room leaves, so this is
                            // a backstop rather than a path taken today.
                            dashmap::mapref::entry::Entry::Occupied(o) if *o.get() == id => {}
                            // Another room's. If that room came back from an
                            // older ticket than this one, the name is this
                            // room's by now (`yield_name`), and the whole
                            // decision is made again once it is free. Neither
                            // entry may be held meanwhile: ending a room takes
                            // `rooms` and then `names`.
                            dashmap::mapref::entry::Entry::Occupied(taken) => {
                                drop(taken);
                                drop(slot);
                                if self.yield_name(n, rank) {
                                    continue;
                                }
                                return Err(RestoreError::NameTaken);
                            }
                            dashmap::mapref::entry::Entry::Vacant(v) => {
                                v.insert(id);
                            }
                        }
                    }
                    slot.insert(room.clone());
                    break;
                }
                dashmap::mapref::entry::Entry::Occupied(mut slot) => {
                    // Checked again under the entry: another member's ticket may
                    // have got here first, with the same `issued` or a later one.
                    if !supersedes(slot.get()) {
                        return Ok(RestoreOutcome::AlreadyLive);
                    }
                    // A named room's name already leads to this id, and the
                    // class matched, so the name map is left as it is.
                    let old = slot.insert(room.clone());
                    drop(slot);
                    old.retire_replaced();
                    return Ok(RestoreOutcome::Replaced(room));
                }
            }
        }
        // Restored over a tombstone from an older state: the tombstone no
        // longer describes anything.
        self.retired.remove_if(&id, |_, t| t.newest < rank);
        Ok(RestoreOutcome::Restored(room))
    }

    /// Free `name` for a room whose ticket ranks `rank`, by ending the room
    /// that holds it if that one was brought back from an older ticket. False
    /// if the name stays where it is: its room was made in this process, or
    /// came from a ticket as new.
    ///
    /// Tickets for two different rooms name the same name only if the first
    /// room ended and the name was used again, so the later ticket says whose
    /// it is now. The older one is left over from before that, and was
    /// accepted only because the process that ended its room, and kept its
    /// tombstone, has itself stopped (second audit, MR-4). Its members are closed as a
    /// restart, and its tombstone refuses the ticket from here on. Call with
    /// no entry of any map held.
    fn yield_name(&self, name: &str, rank: u64) -> bool {
        let Some(id) = self.names.get(name).map(|id| *id) else {
            return true;
        };
        let Some(holder) = self.get(&id) else {
            // Its room ended just now and freed the name, or a create has
            // claimed the name and is about to put its room there.
            return self.names.get(name).map(|now| *now) != Some(id);
        };
        if holder.restored_from() == 0 || rank <= holder.newest_ticket() {
            return false;
        }
        // If the holder has been replaced or has ended since, look again.
        if self.remove_exact(&holder).is_some() {
            holder.retire_replaced();
        }
        true
    }

    pub fn resolve_name(&self, name: &str) -> Option<(String, std::sync::Arc<Room>)> {
        let key = names::normalize(name);
        let id = *self.names.get(&key)?;
        let room = self.get(&id)?;
        Some((key, room))
    }

    /// Run `Room::forget_idle_callers` on every live room.
    pub fn forget_idle_callers(&self) {
        for entry in self.rooms.iter() {
            entry.value().forget_idle_callers();
        }
    }

    pub fn sweep_candidates(
        &self,
        drain_grace: Duration,
        idle_ceiling: Duration,
    ) -> Vec<(std::sync::Arc<Room>, &'static str)> {
        self.expire_tombstones(std::time::Instant::now());
        let mut out = Vec::new();
        for entry in self.rooms.iter() {
            let room = entry.value();
            if matches!(room.current_state(), RoomState::Purging | RoomState::Dead) {
                continue;
            }
            let reason = match room.ttl.kind {
                TtlKind::Absolute => {
                    let deadline = room
                        .created_unix
                        .saturating_add(room.effective_ttl_secs());
                    (unix_now() >= deadline).then_some("ttl-expired")
                }
                TtlKind::IdleEdit => {
                    let idle = room.last_edit.lock().unwrap().elapsed();
                    (idle >= Duration::from_secs(room.effective_ttl_secs()))
                        .then_some("idle-expired")
                }
                TtlKind::IdlePeers => {
                    if room.peer_count() == 0 {
                        let idle = room.last_peer_left.lock().unwrap().elapsed();
                        let minimum = Duration::from_secs(room.effective_ttl_secs())
                            .max(drain_grace);
                        (idle >= minimum).then_some("idle-expired")
                    } else {
                        None
                    }
                }
                TtlKind::None => {
                    // Left empty and unedited, both for the whole ceiling:
                    // counted from the last edit alone, a room people had
                    // open all day without typing ended the moment the last
                    // of them closed the tab.
                    let ceiling = idle_ceiling.max(drain_grace);
                    if !room.ceiling_optout
                        && room.peer_count() == 0
                        && room.last_edit.lock().unwrap().elapsed() >= ceiling
                        && room.last_peer_left.lock().unwrap().elapsed() >= ceiling
                    {
                        Some("idle-ceiling")
                    } else {
                        None
                    }
                }
            };
            if let Some(reason) = reason {
                out.push((room.clone(), reason));
            }
        }
        out
    }

    pub fn remove_room(&self, id: &[u8; 16]) -> Option<(std::sync::Arc<Room>, Option<String>)> {
        let room = self.get(id)?;
        self.remove_exact(&room)
    }

    /// Take `room` out of the registry and leave a tombstone, but only while
    /// the registry still holds that very room. A room a newer ticket has
    /// replaced (audit S6) can still be purged by one of its own connections
    /// or by the scheduler, and removing by id alone would have removed the
    /// room that replaced it.
    pub fn remove_exact(
        &self,
        room: &std::sync::Arc<Room>,
    ) -> Option<(std::sync::Arc<Room>, Option<String>)> {
        let id = &room.id;
        let at = std::time::Instant::now();
        self.expire_tombstones(at);
        // Decided under the room's entry: only if the registry holds this
        // very room is anything changed. The tombstone is written and the
        // name freed before the room leaves, so a restore never finds the id
        // in neither map (and brings back a room just purged), and never
        // finds the name still leading to an id that is no longer live. A
        // room that is not ours to end (a newer ticket replaced it, or it is
        // already gone) leaves `retired` and `names` untouched. Lock order:
        // `rooms`, then `retired` or `names`, as in `restore`; nothing takes
        // either of them and then `rooms` (`restore` first reads `retired`
        // with no `rooms` guard held and checks it again under its `rooms`
        // entry, `create_named` claims a name with no `rooms` guard held, and
        // `sweep_candidates` takes them in turn).
        let removed = match self.rooms.entry(*id) {
            dashmap::mapref::entry::Entry::Occupied(e) if std::sync::Arc::ptr_eq(e.get(), room) => {
                self.retired.insert(*id, Tombstone { at, newest: room.newest_ticket() });
                // Only while the name still leads to this room. Removing it
                // whatever it led to unmapped a live room that held the name
                // after a race of two creates, and freed its name for anyone
                // (audit S8).
                if let RoomClass::Named(n) = &room.class {
                    self.names.remove_if(n, |_, owner| owner == id);
                }
                e.remove()
            }
            _ => return None,
        };
        // Queued after the entry is dropped, so the queue's lock is never
        // held with another. Until then the tombstone is simply not yet due.
        self.retired_order.lock().unwrap().push_back((*id, at));
        let name = match &removed.class {
            RoomClass::Named(n) => Some(n.clone()),
            RoomClass::Unlisted => None,
        };
        Some((removed, name))
    }

    /// Whether a new room would take the registry past one of its caps: live
    /// rooms, or live rooms and tombstones together, so that every live room
    /// has room for the tombstone it leaves. Expires what is due first. Call
    /// with no entry of either map held.
    fn at_capacity(&self) -> bool {
        self.expire_tombstones(std::time::Instant::now());
        let live = self.rooms.len();
        live >= self.max_rooms || live + self.retired.len() >= self.max_retired
    }

    /// Drop every tombstone older than `TOMBSTONE_LIFETIME` at `now`, from
    /// the front of the queue. A queued tombstone that has since been
    /// replaced (the id ended again) or removed (a newer ticket brought the
    /// room back) is matched by its time and left alone.
    pub fn expire_tombstones(&self, now: std::time::Instant) {
        self.expire_tombstones_at(now, unix_now());
    }

    /// `expire_tombstones`, with the wall clock given. A tombstone refuses
    /// tickets by their `issued`, and a ticket expires by the wall clock
    /// (`ticket::open`), while the tombstone's age is kept on the monotonic
    /// one. If the wall clock steps back, a ticket can still be accepted
    /// after `TOMBSTONE_LIFETIME` has passed, so a tombstone that is due is
    /// only dropped once `wall` is also past the expiry of every ticket it
    /// refuses (`newest` plus the lifetime); until then it goes to the back
    /// of the queue with a fresh time and is looked at again a lifetime
    /// later. A tombstone for a room that never had a ticket refuses nothing
    /// that could exist, and goes when it is due.
    pub fn expire_tombstones_at(&self, now: std::time::Instant, wall: u64) {
        let due: Vec<([u8; 16], std::time::Instant)> = {
            let mut order = self.retired_order.lock().unwrap();
            let mut due = Vec::new();
            while let Some(&(id, at)) = order.front() {
                if now.saturating_duration_since(at) < TOMBSTONE_LIFETIME {
                    break;
                }
                order.pop_front();
                due.push((id, at));
            }
            due
        };
        let mut kept = Vec::new();
        for (id, at) in due {
            let mut keep = false;
            self.retired.remove_if_mut(&id, |_, t| {
                if t.at != at {
                    return false;
                }
                if t.newest != 0
                    && wall < crate::runar::ticket::rank_issued(t.newest).saturating_add(crate::runar::ticket::TICKET_LIFETIME_SECS)
                {
                    t.at = now;
                    keep = true;
                    return false;
                }
                true
            });
            if keep {
                kept.push((id, now));
            }
        }
        // Queued after the entries are released, so the queue's lock is
        // never held with another.
        if !kept.is_empty() {
            self.retired_order.lock().unwrap().extend(kept);
        }
    }

    /// Tombstones held now, expired or not.
    pub fn tombstone_count(&self) -> usize {
        self.retired.len()
    }

    pub fn room_count(&self) -> usize {
        self.rooms.len()
    }

    pub fn name_count(&self) -> usize {
        self.names.len()
    }
}

fn random_room_id() -> [u8; 16] {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("system RNG unavailable");
    b
}

fn random_suffix() -> String {
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).expect("system RNG unavailable");
    format!("{:x}{:x}{:x}{:x}", b[0] >> 4, b[0] & 0xF, b[1] >> 4, b[1] & 0xF)
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// A KDF salt for tests, drawn at random like a real one. Tests used fixed
/// literals, which no test ever asserted on, and which read to a scanner as
/// exactly what they would be in production code: a hard-coded salt. The fuzz
/// targets use it too; nothing they check depends on its value.
#[cfg(any(test, feature = "fuzzing"))]
pub fn test_salt() -> [u8; 16] {
    let mut s = [0u8; 16];
    getrandom::fill(&mut s).expect("system RNG unavailable");
    s
}

#[cfg(test)]
mod auth_throttle_tests {
    use super::*;

    fn guard() -> AuthGuard {
        AuthGuard::new(5)
    }

    #[test]
    fn one_caller_cannot_spend_another_callers_budget() {
        // The reported fault: the window was shared by the whole room, so
        // anyone who knew a room's name could burn it and keep every other
        // join failing for as long as they liked.
        let g = guard();
        for _ in 0..5 {
            assert!(g.allow("198.51.100.7"), "the attacker's own budget should last five");
        }
        assert!(!g.allow("198.51.100.7"), "and then run out");
        assert!(g.allow("203.0.113.9"), "a different caller must be unaffected");
    }

    #[test]
    fn a_flood_of_callers_cannot_restore_an_exhausted_one() {
        // Eviction by fullness is what makes this hold: evicting the oldest
        // would let an attacker with addresses to spare reset their own bucket.
        let g = guard();
        for _ in 0..5 {
            assert!(g.allow("198.51.100.7"));
        }
        assert!(!g.allow("198.51.100.7"));
        for n in 0..9000u32 {
            g.allow(&format!("10.{}.{}.{}", n / 65536, (n / 256) % 256, n % 256));
        }
        assert!(!g.allow("198.51.100.7"), "an evicted bucket would come back full");
    }

    #[test]
    fn success_clears_only_that_caller() {
        let g = guard();
        for _ in 0..5 {
            g.allow("198.51.100.7");
        }
        for _ in 0..5 {
            g.allow("203.0.113.9");
        }
        assert!(!g.allow("198.51.100.7"));
        assert!(!g.allow("203.0.113.9"));
        g.reset("198.51.100.7");
        assert!(g.allow("198.51.100.7"), "proving the key refills this caller");
        assert!(!g.allow("203.0.113.9"), "and only this caller");
    }

    #[test]
    fn joining_no_longer_spends_two_slots() {
        // add_peer used to run its own auth check after the join path had
        // already run one, so a single successful connection cost two of the
        // five a caller gets in a minute.
        let room = Room::new(
            [9u8; 16],
            RoomClass::Unlisted,
            unix_now(),
            Ttl { kind: TtlKind::None, secs: 0 },
            false,
            Some([1u8; 32]),
            65536,
            3,
            1,
            crate::runar::room::test_salt(),
            None,
            32 * 1024 * 1024,
            5,
            32,
        );
        let before = {
            let mut n = 0;
            while room.auth_allowed("198.51.100.7") {
                n += 1;
            }
            n
        };
        room.auth_success("198.51.100.7");
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        room.add_peer(None, None, PeerTx::new(tx, 1 << 20)).expect("join");
        let after = {
            let mut n = 0;
            while room.auth_allowed("198.51.100.7") {
                n += 1;
            }
            n
        };
        assert_eq!(before, after, "adding a peer must not spend authentication budget");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn room_with_ttl(kind: TtlKind, secs: u64) -> Room {
        Room::new(
            [9u8; 16],
            RoomClass::Unlisted,
            unix_now() - secs / 2,
            Ttl { kind, secs },
            false,
            Some([1u8; 32]),
            65536,
            3,
            1,
            crate::runar::room::test_salt(),
            None,
            32 * 1024 * 1024,
            5,
            32,
        )
    }

    #[test]
    fn extend_grows_effective_ttl_and_never_shrinks() {
        let r = room_with_ttl(TtlKind::Absolute, 3600);
        assert_eq!(r.effective_ttl_secs(), 3600);
        let after = r.extend_ttl(600);
        assert_eq!(after, 600);
        assert_eq!(r.effective_ttl_secs(), 4200);
        let after = r.extend_ttl(60);
        assert_eq!(after, 660);
        assert_eq!(r.effective_ttl_secs(), 4260);
    }

    #[test]
    fn a_room_without_expiry_is_kept_for_the_ceiling_after_the_last_person_leaves() {
        let registry = RoomRegistry::new();
        let r = registry
            .create_unlisted(Ttl { kind: TtlKind::None, secs: 0 }, false, [1; 32], 65536, 3, 1, test_salt(), None, 1 << 20, 5, 8)
            .unwrap();
        let day = Duration::from_secs(24 * 3600);
        let (grace, ceiling) = (Duration::from_secs(60), Duration::from_secs(12 * 3600));
        let Some(long_ago) = Instant::now().checked_sub(day) else { return };
        // Open all day with nobody typing, and closed a moment ago.
        *r.last_edit.lock().unwrap() = long_ago;
        assert!(registry.sweep_candidates(grace, ceiling).is_empty(), "ended as the last person left");
        *r.last_peer_left.lock().unwrap() = long_ago;
        assert_eq!(registry.sweep_candidates(grace, ceiling).len(), 1, "empty and unedited for a day");
    }

    #[test]
    fn idle_peers_extension_pushes_last_peer_left_forward() {
        let r = room_with_ttl(TtlKind::IdlePeers, 60);
        let before = *r.last_peer_left.lock().unwrap();
        r.extend_ttl(300);
        let after = *r.last_peer_left.lock().unwrap();
        assert!(after > before + Duration::from_secs(299));
        assert_eq!(r.peer_count(), 0);
        let registry = RoomRegistry::new();
        assert!(registry.sweep_candidates(Duration::from_secs(5), Duration::from_secs(12 * 3600)).is_empty());
    }
}

#[cfg(test)]
mod purge_ack_tests {
    use super::*;

    fn room() -> Room {
        Room::new(
            [3u8; 16],
            RoomClass::Unlisted,
            unix_now(),
            Ttl { kind: TtlKind::IdlePeers, secs: 3600 },
            false,
            Some([2u8; 32]),
            65536,
            3,
            1,
            crate::runar::room::test_salt(),
            None,
            32 * 1024 * 1024,
            5,
            32,
        )
    }

    fn connect(room: &Room) -> [u8; 16] {
        let (tx, rx) = mpsc::channel(8);
        // Hold the receiver open for the lifetime of the test.
        std::mem::forget(rx);
        room.add_peer(None, None, PeerTx::new(tx, 1 << 20)).unwrap().peer_id
    }

    /// The last ack of a set that a departure a moment ago puts off: it
    /// completes when its timer settles it, once the departure is 30 seconds
    /// old.
    fn completes_after_the_wait(r: &Room, peer: [u8; 16], now: Instant) {
        assert!(
            matches!(r.note_purge_ack_at("consensus", peer, now), PurgeAckStatus::Deferred(..)),
            "a departure a moment ago puts the purge off"
        );
        assert_eq!(
            r.settle_purge_at("consensus", now + SHRED_DEPARTURE_GRACE + Duration::from_secs(1)),
            PurgeAckStatus::AllAcked("consensus".into())
        );
    }

    /// A connection under signing key `[key; 32]`. The same `key` twice is
    /// one person reconnecting, or holding two tabs.
    fn connect_as(room: &Room, key: u8) -> [u8; 16] {
        let (tx, rx) = mpsc::channel(8);
        std::mem::forget(rx);
        room.add_peer(Some(vec![key; 32]), None, PeerTx::new(tx, 1 << 20)).unwrap().peer_id
    }

    fn kx() -> Option<PeerKx> {
        Some(PeerKx { pubkey: vec![4u8; 65], sig: vec![1u8; 64] })
    }

    #[test]
    fn a_rotated_room_refuses_a_joiner_without_a_key_and_takes_one_with() {
        let r = room();
        let (tx, _rx) = mpsc::channel(8);
        assert!(r.add_peer(None, None, PeerTx::new(tx, 1 << 20)).is_ok(), "epoch 0 admits it");
        r.restore_epochs(1, 0);
        let (tx, _rx) = mpsc::channel(8);
        assert_eq!(
            r.add_peer(None, None, PeerTx::new(tx, 1 << 20)).unwrap_err(),
            JoinError::Rotated
        );
        assert_eq!(r.peer_count(), 1, "a refused joiner is not left in the list");
        let (tx, _rx) = mpsc::channel(8);
        assert!(r.add_peer(None, kx(), PeerTx::new(tx, 1 << 20)).is_ok());
    }

    #[tokio::test]
    async fn a_step_closes_peers_without_a_key_and_queues_in_decision_order() {
        let r = room();
        let t = Instant::now();
        let none = Duration::ZERO;
        let (tx_a, mut rx_a) = mpsc::channel(8);
        let (tx_b, mut rx_b) = mpsc::channel(8);
        let (tx_c, mut rx_c) = mpsc::channel(8);
        let a = r.add_peer(None, kx(), PeerTx::new(tx_a, 1 << 20)).unwrap().peer_id;
        let b = r.add_peer(None, kx(), PeerTx::new(tx_b, 1 << 20)).unwrap().peer_id;
        r.add_peer(None, None, PeerTx::new(tx_c, 1 << 20)).unwrap();
        let err = Bytes::from_static(b"ERR");
        let win = Bytes::from(vec![0u8; 32]);
        let lose = Bytes::from(vec![1u8; 32]);

        assert_eq!(r.step_epoch(1, t, none, &win, a, &err), Offer::Advanced);
        // The same-epoch step that lost is only ever a handover, after it.
        assert_eq!(r.step_epoch(1, t, none, &lose, b, &err), Offer::Handover);

        // A (the winner's sender) gets its own step, then the loser's relay.
        assert_eq!(rx_a.recv().await.unwrap()[0], 0);
        assert_eq!(rx_a.recv().await.unwrap()[0], 1);
        // B gets the winner's step, and never its own loser as a relay.
        assert_eq!(rx_b.recv().await.unwrap()[0], 0);
        assert!(rx_b.try_recv().is_err());
        // C had no key: the error comes first and then the step it lost.
        assert_eq!(&rx_c.recv().await.unwrap()[..], b"ERR");
        assert!(rx_c.try_recv().is_ok());
    }

    #[test]
    fn lone_peer_can_never_trigger_purge_via_deadline_or_fake_ids() {
        let r = room();
        let hostile = connect(&r);
        let _honest = connect(&r);
        for _ in 0..50 {
            match r.note_purge_ack("invented-id", hostile) {
                PurgeAckStatus::Pending => {}
                PurgeAckStatus::AllAcked(_) => panic!("single ack must never satisfy quorum"),
                PurgeAckStatus::Deferred(..) => panic!("single ack must never satisfy quorum"),
            }
        }
    }

    #[test]
    fn purge_fires_only_when_every_connected_peer_acks_same_id() {
        let r = room();
        let a = connect(&r);
        let b = connect(&r);
        assert_eq!(r.note_purge_ack("req", a), PurgeAckStatus::Pending);
        assert_eq!(
            r.note_purge_ack("other-req", b),
            PurgeAckStatus::Pending,
            "different request id must not count"
        );
        assert_eq!(r.note_purge_ack("req", b), PurgeAckStatus::AllAcked("req".into()));
    }

    /// The bug this pins: acks used to be banked forever and compared against
    /// a live peer count taken at ack time, so one peer could approve from
    /// throwaway sockets, drop them to shrink the denominator, and destroy a
    /// room its remaining occupants had never voted on.
    #[test]
    fn banked_acks_from_departed_peers_do_not_form_a_quorum() {
        let r = room();
        let honest = connect(&r);
        let mut throwaways = Vec::new();
        for _ in 0..4 {
            throwaways.push(connect(&r));
        }
        for id in &throwaways {
            assert_eq!(r.note_purge_ack("consensus", *id), PurgeAckStatus::Pending);
        }
        // The attacker drops every socket but one.
        for id in throwaways.iter().skip(1) {
            r.remove_peer(id);
        }
        assert_eq!(
            r.note_purge_ack("consensus", throwaways[0]),
            PurgeAckStatus::Pending,
            "stale acks must not stand in for the honest peer's vote"
        );
        // Only the honest peer's own ack completes it.
        assert_eq!(
            r.note_purge_ack("consensus", honest),
            PurgeAckStatus::AllAcked("consensus".into())
        );
    }

    /// Reported shape: everyone votes to shred, someone opens the link during
    /// the vote, every voter's page wipes itself, and the room stays up,
    /// because the newcomer, who never saw the request, never acked.
    #[test]
    fn someone_who_joins_during_the_vote_cannot_stop_the_purge() {
        let r = room();
        let a = connect(&r);
        let b = connect(&r);
        r.note_shred_request();
        let _late = connect(&r);
        assert_eq!(r.note_purge_ack("consensus", a), PurgeAckStatus::Pending);
        assert_eq!(r.note_purge_ack("consensus", b), PurgeAckStatus::AllAcked("consensus".into()));
    }

    /// Audit V2, first route: the creator, alone in its new room, sends one
    /// SHRED_REQUEST (junk counts: the server cannot read it) and then shares
    /// the link. With an hour's window its ack alone purged the room ten
    /// minutes later, with other people's work in it.
    #[test]
    fn a_member_alone_at_a_request_cannot_purge_alone_once_it_has_passed() {
        let r = room();
        let m = connect_as(&r, 1);
        let t0 = Instant::now();
        r.note_shred_request_at(t0);
        let _a = connect_as(&r, 2);
        let _b = connect_as(&r, 3);
        assert_eq!(
            r.note_purge_ack_at("consensus", m, t0 + Duration::from_secs(600)),
            PurgeAckStatus::Pending,
            "the people who joined since have to agree too"
        );
    }

    /// Audit V2, second route: a member who saw the request reconnects after
    /// a network blip, under the same key, and gets a new join sequence. It
    /// used to leave the cohort as a newcomer would, so the requester's ack
    /// alone purged.
    #[test]
    fn a_member_who_reconnects_after_the_request_still_has_to_ack() {
        let r = room();
        let m = connect_as(&r, 1);
        let a = connect_as(&r, 2);
        r.note_shred_request();
        r.remove_peer(&a);
        let a_again = connect_as(&r, 2);
        assert_eq!(
            r.note_purge_ack("consensus", m),
            PurgeAckStatus::Pending,
            "the requester alone is not the room agreeing"
        );
        completes_after_the_wait(&r, a_again, Instant::now());
    }

    /// The same after a reload, which makes a new signing key in the web
    /// client: recording keys did not cover it. Any recorded connection gone
    /// voids the record, whatever key comes back.
    #[test]
    fn a_member_who_reloads_under_a_new_key_still_has_to_ack() {
        let r = room();
        let m = connect_as(&r, 1);
        let a = connect_as(&r, 2);
        r.note_shred_request();
        r.remove_peer(&a);
        let a_reloaded = connect_as(&r, 3);
        assert_eq!(
            r.note_purge_ack("consensus", m),
            PurgeAckStatus::Pending,
            "the requester alone is not the room agreeing"
        );
        completes_after_the_wait(&r, a_reloaded, Instant::now());
    }

    /// A member present at the request leaving for good voids it too: the
    /// server cannot tell a departure from a reload, so after one, everyone
    /// connected has to ack, a newcomer included.
    #[test]
    fn a_departure_after_the_request_voids_it() {
        let r = room();
        let m = connect_as(&r, 1);
        let a = connect_as(&r, 2);
        let b = connect_as(&r, 3);
        r.note_shred_request();
        r.remove_peer(&b);
        let late = connect_as(&r, 4);
        assert_eq!(r.note_purge_ack("consensus", m), PurgeAckStatus::Pending);
        assert_eq!(
            r.note_purge_ack("consensus", a),
            PurgeAckStatus::Pending,
            "with the record void, the newcomer is waited for"
        );
        completes_after_the_wait(&r, late, Instant::now());
    }

    /// JOIN's signing key is a claim, and every key is in the roster. While
    /// everyone recorded is still here, a connection opened after the
    /// request is not waited for, whatever key it gives.
    #[test]
    fn a_newcomer_under_a_present_key_is_not_waited_for() {
        let r = room();
        let a = connect_as(&r, 1);
        let b = connect_as(&r, 2);
        r.note_shred_request();
        let _clone = connect_as(&r, 2);
        assert_eq!(r.note_purge_ack("consensus", a), PurgeAckStatus::Pending);
        assert_eq!(r.note_purge_ack("consensus", b), PurgeAckStatus::AllAcked("consensus".into()));
    }

    /// A peer the request's own fan-out drops for a full queue never saw it
    /// and will come back as a newcomer. Leaving it out let a member push a
    /// slow peer out with its own traffic and then purge alone, so the drop
    /// voids the record.
    #[test]
    fn a_peer_the_request_drops_voids_it() {
        let r = room();
        let m = connect_as(&r, 1);
        let a = connect_as(&r, 2);
        let (tx, rx) = mpsc::channel(8);
        std::mem::forget(rx);
        let slow = PeerTx::new(tx, 1);
        let slow_dropped = slow.drop_flag();
        r.add_peer(Some(vec![3; 32]), None, slow).unwrap();
        assert!(r.relay_shred_request(&Bytes::from(vec![0x5A; 96]), m));
        assert_eq!(r.peer_count(), 2, "the backlogged peer was dropped by the fan-out");
        // Its socket ends, and its page comes back.
        r.connection_ended(&slow_dropped);
        let back = connect_as(&r, 3);
        assert_eq!(r.note_purge_ack("consensus", m), PurgeAckStatus::Pending);
        assert_eq!(r.note_purge_ack("consensus", a), PurgeAckStatus::Pending);
        completes_after_the_wait(&r, back, Instant::now());
    }

    /// Audit V2 review r2: a member who left just before the request (a
    /// blip, or a drop the requester caused) was not recorded, came back as a
    /// newcomer, and was not waited for. A departure in the 30 seconds before
    /// a request voids it.
    #[test]
    fn a_departure_just_before_the_request_voids_it() {
        let r = room();
        let m = connect_as(&r, 1);
        let a = connect_as(&r, 2);
        r.remove_peer(&a);
        let t = Instant::now() + Duration::from_secs(10);
        r.note_shred_request_at(t);
        let a_again = connect_as(&r, 2);
        assert_eq!(
            r.note_purge_ack_at("consensus", m, t + Duration::from_secs(1)),
            PurgeAckStatus::Pending,
            "the requester was alone only because the other member had just dropped"
        );
        completes_after_the_wait(&r, a_again, t + Duration::from_secs(2));
    }

    /// The bound, in absolute times: a departure 31 seconds before the
    /// request leaves the record standing.
    #[test]
    fn a_departure_more_than_thirty_seconds_before_leaves_the_record() {
        let r = room();
        let m = connect_as(&r, 1);
        let a = connect_as(&r, 2);
        let gone = connect_as(&r, 3);
        r.remove_peer(&gone);
        let t = Instant::now() + Duration::from_secs(31);
        r.note_shred_request_at(t);
        let _late = connect_as(&r, 4);
        assert_eq!(r.note_purge_ack_at("consensus", m, t + Duration::from_secs(1)), PurgeAckStatus::Pending);
        assert_eq!(
            r.note_purge_ack_at("consensus", a, t + Duration::from_secs(2)),
            PurgeAckStatus::AllAcked("consensus".into())
        );
    }

    /// The window, in absolute times: a test measured against the constant
    /// would pass whatever it said. Within it, the request's snapshot decides
    /// and a newcomer is not waited for; after it, everyone connected is.
    #[test]
    fn a_request_counts_for_three_minutes() {
        let r = room();
        let a = connect_as(&r, 1);
        let t0 = Instant::now();
        r.note_shred_request_at(t0);
        let _later = connect_as(&r, 2);
        assert_eq!(
            r.note_purge_ack_at("within", a, t0 + Duration::from_secs(179)),
            PurgeAckStatus::AllAcked("within".into())
        );
        assert_eq!(
            r.note_purge_ack_at("after", a, t0 + Duration::from_secs(181)),
            PurgeAckStatus::Pending,
            "an ack after the window does not use the old cohort"
        );
    }

    /// Review r3 G2: with no shred request the cohort is everyone connected.
    /// A member who made the server drop the others (a full queue) could ack
    /// in the moment before they reconnected and purge alone.
    #[test]
    fn a_purge_right_after_someone_left_without_acking_does_not_complete_at_once() {
        let r = room();
        let m = connect_as(&r, 1);
        let a = connect_as(&r, 2);
        r.remove_peer(&a);
        let t = Instant::now();
        assert!(
            matches!(r.note_purge_ack_at("consensus", m, t), PurgeAckStatus::Deferred(_, _)),
            "the member who just dropped has not agreed"
        );
        let a_again = connect_as(&r, 2);
        assert_eq!(
            r.settle_purge_at("consensus", t + Duration::from_secs(31)),
            PurgeAckStatus::Pending,
            "once back, the member who dropped has to agree too"
        );
        assert_eq!(
            r.note_purge_ack_at("consensus", a_again, t + Duration::from_secs(32)),
            PurgeAckStatus::AllAcked("consensus".into())
        );
    }

    /// Review r5 I1. A member the room drops for a full queue still has its
    /// socket open while that socket closes, and on a slow link that used to
    /// take as long as its whole queue took to drain. The departure was
    /// stamped when the room dropped it, so 30 seconds later the others could
    /// purge before the member's page had even seen its socket close.
    #[test]
    fn a_member_dropped_for_a_full_queue_holds_the_purge_until_its_socket_has_ended() {
        let r = room();
        let m = connect_as(&r, 1);
        let (tx, rx) = mpsc::channel(8);
        std::mem::forget(rx);
        // A queue with room for one small frame only.
        let a_tx = PeerTx::new(tx, 256);
        let a_dropped = a_tx.drop_flag();
        let a = r.add_peer(Some(vec![2; 32]), None, a_tx).unwrap().peer_id;
        let f = Bytes::from(vec![0x52, 0x55, 1, 3].into_iter().chain([0u8; 60]).collect::<Vec<u8>>());
        while r.roster().iter().any(|p| p.peer_id == a) {
            assert!(matches!(r.append_update(&f, m, 0), Some(Ok(_))));
        }
        let t = Instant::now();
        // Long after the drop, with A's socket still open, M alone cannot
        // purge: A has not seen its connection end, so has not knocked.
        assert!(
            !matches!(
                r.note_purge_ack_at("consensus", m, t + Duration::from_secs(60)),
                PurgeAckStatus::AllAcked(_)
            ),
            "the room was purged while the member it dropped still had its socket"
        );
        assert!(a_dropped.is_set(), "A's writer was told to stop at once");
        // A's socket ends at `t`, its page sees it and knocks: 30 seconds
        // from then are A's to come back in. After that, M acks alone.
        r.connection_ended(&a_dropped);
        let ended = Instant::now();
        assert!(matches!(
            r.settle_purge_at("consensus", ended + Duration::from_secs(29)),
            PurgeAckStatus::Deferred(..) | PurgeAckStatus::Pending
        ));
        assert_eq!(
            r.settle_purge_at("consensus", ended + SHRED_DEPARTURE_GRACE + Duration::from_secs(1)),
            PurgeAckStatus::AllAcked("consensus".into())
        );
    }

    /// Every member wipes and closes its socket the moment it acks, so the
    /// first to ack is often gone before the last ack arrives. That is not a
    /// departure that holds the purge.
    #[test]
    fn members_who_leave_after_acking_do_not_hold_the_purge() {
        let r = room();
        let a = connect_as(&r, 1);
        let b = connect_as(&r, 2);
        assert_eq!(r.note_purge_ack("consensus", a), PurgeAckStatus::Pending);
        r.remove_peer(&a);
        assert_eq!(r.note_purge_ack("consensus", b), PurgeAckStatus::AllAcked("consensus".into()));
    }

    /// Someone who leaves without acking and does not come back puts the
    /// purge off for 30 seconds and no more: the members who acked have gone
    /// to wipe, and nobody connected then is left to agree.
    #[test]
    fn a_purge_put_off_by_a_departure_completes_once_it_is_thirty_seconds_old() {
        let r = room();
        let a = connect_as(&r, 1);
        let b = connect_as(&r, 2);
        let c = connect_as(&r, 3);
        r.remove_peer(&c);
        let t = Instant::now();
        assert_eq!(r.note_purge_ack_at("consensus", a, t), PurgeAckStatus::Pending);
        assert!(matches!(
            r.note_purge_ack_at("consensus", b, t + Duration::from_secs(1)),
            PurgeAckStatus::Deferred(_, after) if after <= SHRED_DEPARTURE_GRACE
        ));
        assert_eq!(
            r.note_purge_ack_at("consensus", b, t + Duration::from_secs(2)),
            PurgeAckStatus::Pending,
            "one timer at a time"
        );
        r.remove_peer(&a);
        r.remove_peer(&b);
        assert_eq!(
            r.settle_purge_at("consensus", t + Duration::from_secs(31)),
            PurgeAckStatus::AllAcked("consensus".into())
        );
    }

    /// second audit MP-1. The wait for a member who has just left was only
    /// looked at by the ack that completes a set. One of a member's tabs
    /// acked while the other person was out for a moment, which fixed a
    /// cohort without them, and the other tab acked 30 seconds later, when
    /// the departure no longer counted. The room was purged with that person
    /// back in it and never asked. A set whose cohort is "everyone connected"
    /// needs everyone connected when it completes too.
    #[test]
    fn acks_split_across_two_tabs_do_not_get_past_the_departure_wait() {
        let r = room();
        let m1 = connect_as(&r, 1);
        let m2 = connect_as(&r, 1);
        let a = connect_as(&r, 2);
        r.remove_peer(&a);
        let t = Instant::now();
        assert_eq!(r.note_purge_ack_at("x", m1, t + Duration::from_secs(1)), PurgeAckStatus::Pending);
        let a_again = connect_as(&r, 2);
        assert_eq!(
            r.note_purge_ack_at("x", m2, t + Duration::from_millis(30_500)),
            PurgeAckStatus::Pending,
            "one person's two tabs purged the room with someone else back in it"
        );
        assert_eq!(
            r.note_purge_ack_at("x", a_again, t + Duration::from_millis(30_600)),
            PurgeAckStatus::AllAcked("x".into())
        );
    }

    /// The same with nobody leaving: acks sent while alone, with no request
    /// on record, do not stand for whoever has joined by the last of them.
    #[test]
    fn with_no_request_someone_who_joins_between_the_acks_has_to_agree() {
        let r = room();
        let m1 = connect_as(&r, 1);
        let m2 = connect_as(&r, 1);
        assert_eq!(r.note_purge_ack("x", m1), PurgeAckStatus::Pending);
        let _a = connect_as(&r, 2);
        assert_eq!(r.note_purge_ack("x", m2), PurgeAckStatus::Pending);
    }

    /// An honest vote with no record to go by (one that ran past three
    /// minutes, or began just after someone left) still ends the room: each
    /// member acks, wipes and leaves, one after another, and someone who went
    /// before the vote and never comes back is not waited for.
    #[test]
    fn an_honest_shred_without_a_record_completes_as_its_members_leave() {
        let r = room();
        let a = connect_as(&r, 1);
        let b = connect_as(&r, 2);
        let c = connect_as(&r, 3);
        let gone = connect_as(&r, 4);
        r.remove_peer(&gone);
        let t = Instant::now() + Duration::from_secs(10);
        r.note_shred_request_at(t);
        let t = t + Duration::from_secs(60);
        assert_eq!(r.note_purge_ack_at("consensus", a, t), PurgeAckStatus::Pending);
        r.remove_peer(&a);
        assert_eq!(r.note_purge_ack_at("consensus", b, t), PurgeAckStatus::Pending);
        r.remove_peer(&b);
        assert_eq!(r.note_purge_ack_at("consensus", c, t), PurgeAckStatus::AllAcked("consensus".into()));
    }

    #[test]
    fn with_no_shred_request_in_flight_everyone_connected_must_ack() {
        let r = room();
        let a = connect(&r);
        let b = connect(&r);
        let c = connect(&r);
        assert_eq!(r.note_purge_ack("consensus", a), PurgeAckStatus::Pending);
        assert_eq!(r.note_purge_ack("consensus", b), PurgeAckStatus::Pending);
        assert_eq!(r.note_purge_ack("consensus", c), PurgeAckStatus::AllAcked("consensus".into()));
    }

    #[test]
    fn a_request_long_past_no_longer_decides_who_counts() {
        let r = room();
        let a = connect(&r);
        r.note_shred_request();
        let later = connect(&r);
        let now = Instant::now() + SHRED_REQUEST_WINDOW + Duration::from_secs(1);
        assert_eq!(r.note_purge_ack_at("consensus", a, now), PurgeAckStatus::Pending);
        assert_eq!(
            r.note_purge_ack_at("consensus", later, now),
            PurgeAckStatus::AllAcked("consensus".into())
        );
    }

    /// A stray ack (a local timer running ahead, say) must not leave its
    /// cohort waiting for the next real decision to complete it.
    #[test]
    fn a_partial_set_of_acks_goes_stale_quickly() {
        let r = room();
        let a = connect(&r);
        let b = connect(&r);
        let t0 = Instant::now();
        assert_eq!(r.note_purge_ack_at("consensus", a, t0), PurgeAckStatus::Pending);
        // Absolute times, not offsets from the constant: a test measured
        // against PURGE_ACK_TTL would pass whatever the constant said.
        assert_eq!(
            r.note_purge_ack_at("consensus", b, t0 + Duration::from_secs(31)),
            PurgeAckStatus::Pending,
            "b alone, half a minute later, is not the room agreeing"
        );
        assert_eq!(
            r.note_purge_ack_at("consensus", a, t0 + Duration::from_secs(32)),
            PurgeAckStatus::AllAcked("consensus".into())
        );
    }

    #[test]
    fn acks_from_peers_who_are_not_connected_are_ignored() {
        let r = room();
        let _a = connect(&r);
        assert_eq!(r.note_purge_ack("req", [0xEE; 16]), PurgeAckStatus::Pending);
    }

    #[test]
    fn request_id_ledger_is_bounded() {
        let r = room();
        let a = connect(&r);
        let _b = connect(&r);
        for i in 0..(MAX_PURGE_REQUEST_IDS * 8) {
            let _ = r.note_purge_ack(&format!("id-{i}"), a);
        }
        assert!(
            r.purge_acks.lock().unwrap().len() <= MAX_PURGE_REQUEST_IDS,
            "ledger must not grow without bound"
        );
        let long = "x".repeat(MAX_PURGE_REQUEST_ID_LEN + 1);
        assert_eq!(r.note_purge_ack(&long, a), PurgeAckStatus::Pending);
        assert!(!r.purge_acks.lock().unwrap().contains_key(&long));
    }

    #[test]
    fn ttl_extension_stops_at_the_ceiling() {
        let r = room();
        for _ in 0..100 {
            r.extend_ttl(MAX_TTL_EXTENSION_SECS);
        }
        assert_eq!(
            r.ttl_extension_secs.load(Ordering::SeqCst),
            MAX_TTL_EXTENSION_SECS,
            "extension must saturate, not accumulate"
        );
    }
}

#[cfg(test)]
mod scheduler_tests {
    use super::*;
    use std::time::Duration;

    /// A purge reached from a room someone has held for a while (a timer
    /// settling a purge put off for 30 seconds) ends that room only. If the
    /// id has since been given to another room, that one is left alone.
    #[tokio::test]
    async fn a_held_room_whose_id_now_names_another_room_is_not_purged() {
        let registry = RoomRegistry::new();
        let make = |registry: &RoomRegistry| {
            registry
                .create_unlisted(
                    Ttl { kind: TtlKind::IdlePeers, secs: 3600 },
                    false,
                    [1u8; 32],
                    65536,
                    3,
                    1,
                    crate::runar::room::test_salt(),
                    None,
                    1024 * 1024,
                    5,
                    32,
                )
                .unwrap()
        };
        let old = make(&registry);
        let newer = make(&registry);
        // The older room's id now belongs to the newer one.
        registry.rooms.remove(&old.id);
        registry.rooms.remove(&newer.id);
        let reused = std::sync::Arc::new(Room::new(
            old.id, RoomClass::Unlisted, unix_now(), Ttl { kind: TtlKind::IdlePeers, secs: 3600 }, false,
            Some([1u8; 32]), 65536, 3, 1, test_salt(), None, 1024 * 1024, 5, 32,
        ));
        registry.rooms.insert(old.id, reused.clone());
        assert!(!crate::surtr::purge_room(&registry, &old, "shred-consensus").await);
        assert!(registry.get(&old.id).is_some_and(|r| std::sync::Arc::ptr_eq(&r, &reused)), "the newer room is still there");
        assert_eq!(reused.current_state(), RoomState::Active);
        assert!(crate::surtr::purge_room(&registry, &reused, "shred-consensus").await);
        assert!(registry.get(&old.id).is_none());
    }

    #[tokio::test]
    async fn expired_absolute_ttl_room_is_swept_and_actually_removed() {
        let registry = RoomRegistry::new();
        let room = registry
            .create_unlisted(
                Ttl { kind: TtlKind::Absolute, secs: 0 },
                false,
                [1u8; 32],
                65536,
                3,
                1,
                crate::runar::room::test_salt(),
                None,
                1024 * 1024,
                5,
                32,
            )
            .unwrap();

        // The bug this pins: marking Purging before purge() made surtr
        // early-return forever, so rooms leaked until process restart.
        let candidates = registry.sweep_candidates(Duration::from_secs(60), Duration::from_secs(12 * 3600));
        assert_eq!(candidates.len(), 1);

        crate::surtr::purge(&registry, &room.id, "ttl-expired").await;
        assert!(registry.get(&room.id).is_none(), "room must be removed from the registry");
        assert!(registry.retired_contains(&room.id), "the ended room must leave a tombstone");
    }
}

#[cfg(test)]
mod queue_tests {
    use super::*;

    #[tokio::test]
    async fn the_outbound_queue_is_bounded_in_bytes_not_frames() {
        let (tx, rx) = mpsc::channel(512);
        let peer = PeerTx::new(tx, 4096);
        // Four frames of 1 KiB with their overhead fit; the fifth does not,
        // even though the channel has 508 free slots.
        let frame = || Bytes::from(vec![0u8; 1024 - QUEUED_FRAME_OVERHEAD]);
        for _ in 0..4 {
            assert!(peer.try_send(frame()).is_ok());
        }
        assert!(peer.try_send(frame()).is_err());
        assert_eq!(peer.queued_bytes(), 4096);

        // Draining returns quota, overhead included.
        let meter = peer.meter();
        meter.release(1024 - QUEUED_FRAME_OVERHEAD);
        assert!(peer.try_send(frame()).is_ok());
        drop(rx);
    }

    #[tokio::test]
    async fn tiny_frames_fill_the_bytes_before_the_slots() {
        // A fixed 512 slots let a flood of tiny frames fill a peer's channel
        // while its byte count looked empty. Charged a slot's overhead each,
        // the bytes run out first, and the channel always has a slot.
        let max = 64 * 1024;
        let (tx, _rx) = mpsc::channel(slots_for(max));
        let peer = PeerTx::new(tx, max);
        let mut sent = 0;
        while peer.try_send(Bytes::from_static(b"x")).is_ok() {
            sent += 1;
        }
        assert_eq!(sent, max / (1 + QUEUED_FRAME_OVERHEAD));
        assert!(sent < slots_for(max));
    }

    #[tokio::test]
    async fn presence_never_takes_the_half_of_the_queue_kept_for_live_frames() {
        let (tx, mut rx) = mpsc::channel(slots_for(4096));
        let peer = PeerTx::new(tx, 4096);
        let presence = || Bytes::from(vec![6u8; 512 - QUEUED_FRAME_OVERHEAD]);
        let mut taken = 0;
        while peer.try_send_lossy(presence()) {
            taken += 1;
        }
        assert_eq!(taken, 4, "half of 4096 in frames of 512");
        assert_eq!(peer.queued_bytes(), 2048);
        // The other half still takes frames the peer must have.
        for _ in 0..4 {
            assert!(peer.try_send(Bytes::from(vec![3u8; 512 - QUEUED_FRAME_OVERHEAD])).is_ok());
        }
        assert!(!peer.try_send_lossy(presence()), "and presence still waits its turn");
        // An empty queue takes a lossy frame larger than its half.
        while let Ok(f) = rx.try_recv() {
            peer.meter().release(f.len());
        }
        assert_eq!(peer.queued_bytes(), 0);
        assert!(peer.try_send_lossy(Bytes::from(vec![0u8; 3000])));
    }

    #[tokio::test]
    async fn a_replay_reads_only_what_the_lossy_half_has_room_for() {
        let (tx, _rx) = mpsc::channel(slots_for(4096));
        let peer = PeerTx::new(tx, 4096);
        assert_eq!(peer.lossy_free_bytes(), 4096, "an empty queue takes any frame that fits");
        let entry = || Bytes::from(vec![3u8; 1024 - QUEUED_FRAME_OVERHEAD]);
        assert!(peer.try_send_lossy(entry()));
        assert_eq!(peer.lossy_free_bytes(), 1024);
        assert!(peer.try_send_lossy(entry()));
        assert_eq!(peer.lossy_free_bytes(), 0);
        assert!(!peer.try_send_lossy(entry()), "a replay waits once its half is used");
        // A live edit meanwhile fits in the other half.
        assert!(peer.try_send(Bytes::from(vec![9u8; 2048 - QUEUED_FRAME_OVERHEAD])).is_ok());
        assert_eq!(peer.lossy_free_bytes(), 0);
    }

    #[tokio::test]
    async fn a_backlogged_peer_misses_presence_but_keeps_every_edit() {
        // B stops reading. A presence flood used to fill B's queue and get B
        // dropped from the room; now B misses presence and stays, and an edit
        // sent after the flood still reaches it.
        let room = Room::new(
            [7u8; 16], RoomClass::Unlisted, unix_now(), Ttl::default(), false, None,
            65536, 3, 1, test_salt(), None, 1 << 20, 5, 32,
        );
        let (tx_a, _rx_a) = mpsc::channel(slots_for(1 << 20));
        let a = room.add_peer(None, None, PeerTx::new(tx_a, 1 << 20)).unwrap().peer_id;
        let (tx_b, mut rx_b) = mpsc::channel(slots_for(64 * 1024));
        let b = room.add_peer(None, None, PeerTx::new(tx_b, 64 * 1024)).unwrap().peer_id;
        let mut presence = Header::new(crate::bifrost::frame::FT_AWARENESS, [7u8; 16], 0, [0; 4], 0).encode();
        presence.extend_from_slice(&[0x41; 4096]);
        let presence = Bytes::from(presence);
        for _ in 0..100 {
            assert!(room.relay_presence(&presence, a));
        }
        assert!(room.roster().iter().any(|p| p.peer_id == b), "B was dropped for presence");
        let mut edit = Header::new(FT_DOC_UPDATE, [7u8; 16], 0, [0; 4], 0).encode();
        edit.extend_from_slice(&[0x42; 4096]);
        assert!(matches!(room.append_update(&Bytes::from(edit), a, 0), Some(Ok(_))));
        assert!(room.roster().iter().any(|p| p.peer_id == b));

        let mut got_presence = 0;
        let mut got_edit = false;
        while let Ok(f) = rx_b.try_recv() {
            match f[3] {
                crate::bifrost::frame::FT_AWARENESS => got_presence += 1,
                FT_DOC_UPDATE => got_edit = true,
                _ => {}
            }
        }
        assert!(got_presence > 0 && got_presence < 100, "B got {got_presence} of 100 presence frames");
        assert!(got_edit, "the edit reached B");
    }

    #[tokio::test]
    async fn a_closed_peer_stops_accepting_immediately() {
        let (tx, rx) = mpsc::channel(4);
        let peer = PeerTx::new(tx, 1 << 20);
        drop(rx);
        assert!(peer.try_send(Bytes::from_static(b"x")).is_err());
        assert!(!peer.hand_ticket(Bytes::from_static(b"x"), Duration::from_secs(2)).await);
    }
}

#[cfg(test)]
mod evict_tests {
    use super::*;
    use crate::heimdall::verifier::hash_auth_key;
    use crate::runar::evict::{key_digest, Refusal, Target};

    const OLD_AUTH: [u8; 32] = [0xA1; 32];
    const NEW_AUTH: [u8; 32] = [0xB2; 32];
    const NEW_SALT: [u8; 16] = [0xC3; 16];
    const ERR_EVICTED: &[u8] = b"EVICTED";
    const ERR_KX_LESS: &[u8] = b"KX-LESS";

    fn room() -> Room {
        room_for(32)
    }

    fn room_for(max_peers: usize) -> Room {
        Room::new(
            [5u8; 16],
            RoomClass::Unlisted,
            unix_now(),
            Ttl::default(),
            false,
            Some(hash_auth_key(&OLD_AUTH)),
            65536,
            3,
            1,
            test_salt(),
            Some(Bytes::from_static(b"old-config")),
            32 * 1024 * 1024,
            5,
            max_peers,
        )
    }

    struct Member {
        id: [u8; 16],
        flag: CloseFlag,
        rx: mpsc::Receiver<Bytes>,
    }

    fn key(n: u8) -> Vec<u8> {
        vec![n; 32]
    }

    fn member(r: &Room, n: u8, with_kx: bool) -> Member {
        let (tx, rx) = mpsc::channel(16);
        let tx = PeerTx::new(tx, 1 << 20);
        let flag = tx.close_flag();
        let kx = with_kx.then(|| PeerKx { pubkey: vec![4u8; 65], sig: vec![1u8; 64] });
        let id = r.add_peer(Some(key(n)), kx, tx).unwrap().peer_id;
        Member { id, flag, rx }
    }

    /// The target as the votes name it: a peer id and the digest of key(n),
    /// the key member n joins with.
    fn target(id: [u8; 16], n: u8) -> Option<Target> {
        Some(Target { peer_id: id, key_digest: key_digest(&key(n)) })
    }

    /// A commit at header epoch `at` whose votes name `at` as the root: the
    /// shape of a commit in a room that has not stepped since its last root.
    /// Each epoch's commit makes its own new link, as a real one does; the
    /// first makes `NEW_AUTH`.
    fn reroot(at: u32, target: Option<Target>, voters: &[(&Member, u8)]) -> ReRoot {
        let auth = if at == 0 { NEW_AUTH } else { [0xB2u8.wrapping_add(at as u8); 32] };
        ReRoot {
            at_epoch: at,
            root: at,
            target,
            voters: voters.iter().map(|(m, n)| (m.id, key(*n))).collect(),
            verifier: hash_auth_key(&auth),
            salt: NEW_SALT,
            config_blob: Some(Bytes::from_static(b"new-config")),
        }
    }

    /// Every voter answers the request that is open, as each one's page does.
    fn votes_pass(r: &Room, rr: &ReRoot) {
        for (id, _) in &rr.voters {
            r.note_evict_vote(*id);
        }
    }

    /// The votes and then the commit.
    fn commit(r: &Room, rr: &ReRoot, frame: &Bytes, sender: [u8; 16]) -> Result<u32, Refusal> {
        votes_pass(r, rr);
        r.commit_eviction(
            rr,
            Instant::now(),
            frame,
            sender,
            &Bytes::from_static(ERR_EVICTED),
            &Bytes::from_static(ERR_KX_LESS),
            None,
        )
    }

    /// A connection that joined during the vote and was there for a shred
    /// request leaves that request's record as the removed one does: the
    /// commit closed it for good, and everyone left can still finish.
    #[test]
    fn a_connection_a_commit_leaves_out_leaves_the_shred_cohort_too() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        r.note_evict_request(a.id);
        let late = member(&r, 3, true);
        r.note_shred_request();
        let frame = Bytes::from(vec![0xC0u8; 40]);
        assert_eq!(commit(&r, &reroot(0, None, &[(&a, 1), (&b, 2)]), &frame, a.id), Ok(1));
        assert_eq!(late.flag.get(), Some(WireCode::LeftOut));
        assert_eq!(r.note_purge_ack("req", late.id), PurgeAckStatus::Pending);
        assert_eq!(r.note_purge_ack("req", a.id), PurgeAckStatus::Pending);
        assert_eq!(r.note_purge_ack("req", b.id), PurgeAckStatus::AllAcked("req".into()));
    }

    /// A removal during a shred vote takes the removed connection out of the
    /// vote's record rather than voiding it: the rest of the cohort can still
    /// finish, and someone who arrives afterwards is still not waited for.
    #[test]
    fn a_removal_during_a_shred_vote_leaves_the_rest_of_its_cohort() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t = member(&r, 3, true);
        r.note_shred_request();
        r.note_evict_request(a.id);
        let frame = Bytes::from(vec![0xC0u8; 40]);
        assert_eq!(commit(&r, &reroot(0, target(t.id, 3), &[(&a, 1), (&b, 2)]), &frame, a.id), Ok(1));
        let _late = member(&r, 4, true);
        assert_eq!(r.note_purge_ack("consensus", a.id), PurgeAckStatus::Pending);
        assert_eq!(r.note_purge_ack("consensus", b.id), PurgeAckStatus::AllAcked("consensus".into()));
    }

    /// Review r3 G1: a "link change" that keeps the old link. M kept A out
    /// with a full room, then freed the filler's slot by a commit of its own
    /// whose new verifier was the current one: the removal neither voided the
    /// shred record nor counted as a departure, A came back as a newcomer
    /// under the same link, and M purged. A commit always makes a new way in,
    /// so one that names the current verifier is refused, before any
    /// signature is checked.
    #[test]
    fn a_commit_that_keeps_the_current_link_is_refused() {
        let r = room_for(3);
        let m = member(&r, 1, true);
        let a = member(&r, 2, true);
        let p = member(&r, 3, true);
        r.remove_peer(&a.id);
        let f = member(&r, 4, true);
        r.note_evict_request(m.id);
        let frame = Bytes::from(vec![0xC0u8; 40]);
        let mut rr = reroot(0, target(f.id, 4), &[(&m, 1), (&p, 3)]);
        rr.verifier = hash_auth_key(&OLD_AUTH);
        assert_eq!(
            r.admit_commit(0, target(f.id, 4), &[m.id, p.id], &hash_auth_key(&OLD_AUTH), m.id, Instant::now()),
            Err(Refusal::SameWayIn),
            "refused before any signature is checked"
        );
        assert_eq!(commit(&r, &rr, &frame, m.id), Err(Refusal::SameWayIn), "a commit must change the link");
        assert_eq!((r.epoch(), r.root_epoch()), (0, 0));
        assert_eq!(r.peer_count(), 3, "the filler was not removed");
    }

    /// Review r4 B1: M pushes A out and fills A's slot, so A's reconnects are
    /// refused with 4003 and every connection live is M's. The departure is
    /// 30 seconds old by the time the timer settles, and the held set needed
    /// only those connected. A join refused because the room is full is a
    /// member kept out, so it counts as a departure, and while A keeps
    /// knocking the purge does not complete.
    #[test]
    fn a_member_kept_out_by_a_full_room_still_holds_the_purge() {
        let r = room_for(3);
        let m = member(&r, 1, true);
        let p = member(&r, 3, true);
        let a = member(&r, 2, true);
        r.remove_peer(&a.id);
        let f = member(&r, 4, true);
        let t = Instant::now();
        assert_eq!(r.note_purge_ack_at("consensus", m.id, t), PurgeAckStatus::Pending);
        assert_eq!(r.note_purge_ack_at("consensus", p.id, t), PurgeAckStatus::Pending);
        assert!(matches!(r.note_purge_ack_at("consensus", f.id, t), PurgeAckStatus::Deferred(..)));
        // A's client knocks again, under 20 seconds after its last try.
        let generation = r.check_auth(&OLD_AUTH).unwrap();
        let (tx, _rx) = mpsc::channel(16);
        let kx = Some(PeerKx { pubkey: vec![4u8; 65], sig: vec![1u8; 64] });
        assert_eq!(
            r.join_at(generation, Some(key(2)), kx, PeerTx::new(tx, 1 << 20), t + Duration::from_secs(25)).err(),
            Some(JoinError::Full)
        );
        assert_ne!(
            r.settle_purge_at("consensus", t + Duration::from_secs(31)),
            PurgeAckStatus::AllAcked("consensus".into()),
            "A was refused 6 seconds ago and is still trying to get back in"
        );
    }

    /// A join holding the room's key, at `at`, from a connection that sends
    /// a key-agreement key, as every current client does.
    fn knock(r: &Room, n: u8, at: Instant) -> Result<(RosterEntry, AccessView), JoinError> {
        let generation = r.check_auth(&OLD_AUTH).unwrap();
        let (tx, _rx) = mpsc::channel(16);
        let kx = Some(PeerKx { pubkey: vec![4u8; 65], sig: vec![1u8; 64] });
        r.join_at(generation, Some(key(n)), kx, PeerTx::new(tx, 1 << 20), at)
    }

    /// Review r5: B1 over many timer rounds. A keeps knocking every 19
    /// seconds, the client's longest gap, while M holds A's slot, and every
    /// settle waits again. When M lets A back in, the held set needs A's ack,
    /// which A never sends.
    #[test]
    fn a_member_knocking_for_many_rounds_holds_the_purge_and_then_must_ack() {
        let r = room_for(3);
        let m = member(&r, 1, true);
        let p = member(&r, 3, true);
        let a = member(&r, 2, true);
        r.remove_peer(&a.id);
        let f = member(&r, 4, true);
        let t = Instant::now();
        assert_eq!(r.note_purge_ack_at("c", m.id, t), PurgeAckStatus::Pending);
        assert_eq!(r.note_purge_ack_at("c", p.id, t), PurgeAckStatus::Pending);
        assert!(matches!(r.note_purge_ack_at("c", f.id, t), PurgeAckStatus::Deferred(..)));
        let mut knocked = t;
        let mut settle_at = t + Duration::from_secs(30);
        for _ in 0..20 {
            while knocked + Duration::from_secs(19) <= settle_at {
                knocked += Duration::from_secs(19);
                assert_eq!(knock(&r, 2, knocked).err(), Some(JoinError::Full));
            }
            match r.settle_purge_at("c", settle_at) {
                PurgeAckStatus::Deferred(_, after) => settle_at += after,
                other => panic!("a round settled as {other:?} while A was knocking"),
            }
        }
        // M frees the slot and A gets in.
        r.remove_peer(&f.id);
        let _a2 = knock(&r, 2, settle_at).unwrap();
        assert_ne!(
            r.settle_purge_at("c", settle_at + Duration::from_secs(40)),
            PurgeAckStatus::AllAcked("c".into()),
            "A is back and has not acked"
        );
    }

    /// Review r5 I1: an honest purge of a full room, with someone holding
    /// the link (never in the vote, or a member's second tab) retrying at the
    /// door. Nobody left, so the refusal opens no wait: the last ack purges at
    /// once, as it would have with nobody knocking. Were it held, the members
    /// would wipe and leave, the knocker would get in during the wait, and
    /// the purge would never happen.
    #[test]
    fn a_refusal_with_nobody_gone_does_not_hold_an_honest_purge() {
        let r = room_for(2);
        let x = member(&r, 1, true);
        let y = member(&r, 3, true);
        let t = Instant::now() + Duration::from_secs(1);
        assert_eq!(knock(&r, 9, t - Duration::from_secs(5)).err(), Some(JoinError::Full));
        assert_eq!(r.note_purge_ack_at("v", x.id, t), PurgeAckStatus::Pending);
        assert_eq!(r.note_purge_ack_at("v", y.id, t), PurgeAckStatus::AllAcked("v".into()));
    }

    /// A refusal keeps a departure's wait open; it never opens one, and once
    /// a departure is 30 seconds old a refusal does not bring it back.
    #[test]
    fn a_refusal_after_the_departure_wait_has_run_does_not_reopen_it() {
        let r = room_for(2);
        let x = member(&r, 1, true);
        let gone = member(&r, 2, true);
        r.remove_peer(&gone.id);
        let y = member(&r, 3, true);
        let t = Instant::now() + SHRED_DEPARTURE_GRACE + Duration::from_secs(5);
        assert_eq!(knock(&r, 9, t - Duration::from_secs(2)).err(), Some(JoinError::Full));
        assert_eq!(r.note_purge_ack_at("v", x.id, t), PurgeAckStatus::Pending);
        assert_eq!(r.note_purge_ack_at("v", y.id, t), PurgeAckStatus::AllAcked("v".into()));
    }

    /// A connection a commit removes on purpose cannot come back under the
    /// old link, so its going is not a departure that voids a later request.
    #[test]
    fn a_removal_just_before_a_shred_request_does_not_void_it() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t = member(&r, 3, true);
        r.note_evict_request(a.id);
        let frame = Bytes::from(vec![0xC0u8; 40]);
        assert_eq!(commit(&r, &reroot(0, target(t.id, 3), &[(&a, 1), (&b, 2)]), &frame, a.id), Ok(1));
        r.note_shred_request();
        let _late = member(&r, 4, true);
        assert_eq!(r.note_purge_ack("consensus", a.id), PurgeAckStatus::Pending);
        assert_eq!(r.note_purge_ack("consensus", b.id), PurgeAckStatus::AllAcked("consensus".into()));
    }

    #[tokio::test]
    async fn a_commit_swaps_the_way_in_moves_the_root_and_closes_the_target() {
        let r = room();
        let mut a = member(&r, 1, true);
        let mut b = member(&r, 2, true);
        let mut t = member(&r, 3, true);
        let a_id = a.id;
        r.note_evict_request(a_id);
        let frame = Bytes::from(vec![0xC0u8; 40]);
        assert_eq!(commit(&r, &reroot(0, target(t.id, 3), &[(&a, 1), (&b, 2)]), &frame, a_id), Ok(1));

        assert_eq!((r.epoch(), r.root_epoch()), (1, 1));
        assert!(r.check_auth(&OLD_AUTH).is_none(), "the old key no longer opens the room");
        assert_eq!(r.check_auth(&NEW_AUTH), Some(1));
        assert_eq!(r.salt(), NEW_SALT);
        assert_eq!(r.access_view().config_blob.as_deref(), Some(&b"new-config"[..]));

        // The sender and the other member get the commit with the sender
        // envelope; the target gets only its error and is marked 4014.
        for m in [&mut a, &mut b] {
            let got = m.rx.recv().await.unwrap();
            assert_eq!(&got[32..48], &a_id);
            assert_eq!(got.len(), 56);
        }
        assert_eq!(&t.rx.recv().await.unwrap()[..], ERR_EVICTED);
        assert!(t.rx.try_recv().is_err());
        assert_eq!(t.flag.get(), Some(WireCode::Evicted));
        assert_eq!(a.flag.get(), None);
    }

    #[tokio::test]
    async fn a_commit_closes_peers_that_cannot_be_handed_a_key() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let mut old = member(&r, 3, false);
        r.note_evict_request(a.id);
        let frame = Bytes::from(vec![0xC0u8; 40]);
        // It is in the cohort, so it votes too.
        assert_eq!(commit(&r, &reroot(0, None, &[(&a, 1), (&b, 2), (&old, 3)]), &frame, a.id), Ok(1));
        assert_eq!(&old.rx.recv().await.unwrap()[..], ERR_KX_LESS);
        // Review M7: the error is the last thing it is sent, not the commit.
        assert!(old.rx.try_recv().is_err(), "a peer closed with 4005 was sent the commit");
        assert_eq!(old.flag.get(), Some(WireCode::ProtocolError));
        assert_eq!(a.flag.get(), None);
    }

    #[test]
    fn a_refused_commit_changes_nothing() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let c = member(&r, 3, true);
        let t = member(&r, 4, true);
        r.note_evict_request(a.id);
        let frame = Bytes::from(vec![0u8; 40]);
        assert_eq!(commit(&r, &reroot(0, target(t.id, 4), &[(&a, 1)]), &frame, a.id), Err(Refusal::MissingVoter));
        let all = [(&a, 1), (&b, 2), (&c, 3)];
        assert_eq!(commit(&r, &reroot(1, target(t.id, 4), &all), &frame, a.id), Err(Refusal::WrongEpoch));
        // A target that has gone, with nobody holding its key, leaves all
        // four connected in the cohort, so t would have to vote too.
        assert_eq!(commit(&r, &reroot(0, target([9; 16], 9), &all), &frame, a.id), Err(Refusal::MissingVoter));
        assert_eq!((r.epoch(), r.root_epoch()), (0, 0));
        assert_eq!(r.check_auth(&OLD_AUTH), Some(0));
        assert_eq!(t.flag.get(), None);
    }

    #[tokio::test]
    async fn a_commit_whose_target_has_gone_reroots_and_closes_nobody() {
        let r = room();
        let mut a = member(&r, 1, true);
        let mut b = member(&r, 2, true);
        r.note_evict_request(a.id);
        let gone = [0xEE; 16];
        let frame = Bytes::from(vec![0xC0u8; 40]);
        assert_eq!(commit(&r, &reroot(0, target(gone, 0xEE), &[(&a, 1), (&b, 2)]), &frame, a.id), Ok(1));
        assert_eq!((r.epoch(), r.root_epoch()), (1, 1));
        assert!(r.check_auth(&OLD_AUTH).is_none(), "the old key no longer opens the room");
        assert_eq!(r.check_auth(&NEW_AUTH), Some(1));
        for m in [&mut a, &mut b] {
            assert_eq!(m.rx.recv().await.unwrap().len(), 56, "everyone still here gets the commit");
            assert_eq!(m.flag.get(), None, "nobody is closed");
        }
        assert_eq!(r.peer_count(), 2);
    }

    #[test]
    fn only_a_voter_may_send_the_commit() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t = member(&r, 3, true);
        r.note_evict_request(a.id);
        // The target sends a request of its own, so a missing request is not
        // what stops it below.
        r.note_evict_request(t.id);
        let frame = Bytes::from(vec![0u8; 40]);
        // The target saw every vote go by and sends the commit itself.
        let rr = reroot(0, target(t.id, 3), &[(&a, 1), (&b, 2)]);
        assert_eq!(commit(&r, &rr, &frame, t.id), Err(Refusal::SenderNotVoter));
        assert_eq!((r.epoch(), r.root_epoch()), (0, 0));
        assert_eq!(r.check_auth(&OLD_AUTH), Some(0));
        assert_eq!(t.flag.get(), None);
        assert_eq!(commit(&r, &rr, &frame, a.id), Ok(1));
    }

    #[tokio::test]
    async fn after_a_re_root_any_member_may_send_the_snapshot_the_new_link_needs_and_only_that_one() {
        let r = room();
        let a = member(&r, 1, true);
        let mut b = member(&r, 2, true);
        let edit = Bytes::from(vec![0u8; 40]);
        let snap = Bytes::from(vec![1u8; 64]);
        r.append_update(&edit, a.id, 0).unwrap().unwrap();
        r.append_update(&edit, b.id, 0).unwrap().unwrap();
        assert_eq!(r.apply_snapshot_from(&snap, b.id, 0, 2), Some(false), "a is elected, and nothing is owed");
        r.note_evict_request(a.id);
        assert_eq!(commit(&r, &reroot(0, None, &[(&a, 1), (&b, 2)]), &edit, a.id), Ok(1));
        // An edit b wrote before it had applied the change.
        r.append_update(&edit, b.id, 0).unwrap().unwrap();
        while b.rx.try_recv().is_ok() {}
        assert_eq!(r.apply_snapshot_from(&snap, b.id, 1, 2), Some(false), "it leaves the last edit out");
        assert!(r.log.read().unwrap().holds_older_root());
        assert_eq!(r.apply_snapshot_from(&snap, b.id, 1, 3), Some(true));
        assert!(!r.log.read().unwrap().holds_older_root());
        assert_eq!(r.apply_snapshot_from(&snap, b.id, 1, 3), Some(false), "the election decides again");
        assert_eq!(r.apply_snapshot_from(&snap, a.id, 1, 3), Some(true));
        assert!(r.log.read().unwrap().has_snapshot());
    }

    #[tokio::test]
    async fn connections_opened_after_the_request_do_not_hold_the_floor_down() {
        let r = room();
        let mut a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t = member(&r, 3, true);
        r.note_evict_request(a.id);
        // The target opens three more connections once it has seen the request.
        let late: Vec<Member> = (4..7).map(|n| member(&r, n, true)).collect();
        assert_eq!(r.peer_count(), 6);
        let frame = Bytes::from(vec![0xC0u8; 40]);
        assert_eq!(commit(&r, &reroot(0, target(t.id, 3), &[(&a, 1), (&b, 2)]), &frame, a.id), Ok(1));
        assert_eq!(a.rx.recv().await.unwrap().len(), 56);
        assert_eq!((r.epoch(), r.root_epoch()), (1, 1));
        // None of them holds the new link, so the commit closes them all.
        assert_eq!(r.peer_count(), 2);
        assert!(late.iter().all(|m| m.flag.get() == Some(WireCode::LeftOut)));
    }

    #[test]
    fn connections_opened_before_the_request_still_count() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t = member(&r, 3, true);
        // Two more connections that were there before anyone asked: they are
        // in the room's list, so the request had to be put to them too.
        let _early = (member(&r, 4, true), member(&r, 5, true));
        r.note_evict_request(a.id);
        let frame = Bytes::from(vec![0u8; 40]);
        assert_eq!(commit(&r, &reroot(0, target(t.id, 3), &[(&a, 1), (&b, 2)]), &frame, a.id), Err(Refusal::MissingVoter));
        assert_eq!((r.epoch(), r.root_epoch()), (0, 0));
    }

    #[tokio::test]
    async fn every_connection_holding_the_targets_key_is_closed_and_none_holds_the_floor_down() {
        // A room of two people: a, and the target with two connections under
        // one key, the older one opened first. Counted, the older one would
        // have to vote, and the target cannot.
        let r = room();
        let mut a = member(&r, 1, true);
        let mut t0 = member(&r, 3, true);
        let mut t = member(&r, 3, true);
        r.note_evict_request(a.id);
        let frame = Bytes::from(vec![0xC0u8; 40]);
        assert_eq!(commit(&r, &reroot(0, target(t.id, 3), &[(&a, 1)]), &frame, a.id), Ok(1));
        assert_eq!(a.rx.recv().await.unwrap().len(), 56);
        for m in [&mut t0, &mut t] {
            assert_eq!(&m.rx.recv().await.unwrap()[..], ERR_EVICTED);
            assert!(m.rx.try_recv().is_err(), "the target gets no commit");
            assert_eq!(m.flag.get(), Some(WireCode::Evicted));
        }
        assert_eq!(a.flag.get(), None);
    }

    #[test]
    fn a_connection_under_the_targets_key_cannot_vote_and_the_named_key_must_match() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t = member(&r, 3, true);
        let t2 = member(&r, 3, true);
        r.note_evict_request(a.id);
        let frame = Bytes::from(vec![0u8; 40]);
        let with_t2 = reroot(0, target(t.id, 3), &[(&a, 1), (&b, 2), (&t2, 3)]);
        assert_eq!(commit(&r, &with_t2, &frame, a.id), Err(Refusal::TargetVoted));
        // Votes naming t with a key t does not hold were not made by members
        // who checked their roster.
        let wrong_key = reroot(0, target(t.id, 9), &[(&a, 1), (&b, 2)]);
        assert_eq!(commit(&r, &wrong_key, &frame, a.id), Err(Refusal::TargetKeyMismatch));
        assert_eq!((r.epoch(), r.root_epoch()), (0, 0));
        assert_eq!((t.flag.get(), t2.flag.get()), (None, None));
        assert_eq!(commit(&r, &reroot(0, target(t.id, 3), &[(&a, 1), (&b, 2)]), &frame, a.id), Ok(1));
        assert_eq!((t.flag.get(), t2.flag.get()), (Some(WireCode::Evicted), Some(WireCode::Evicted)));
    }

    #[test]
    fn a_voter_who_arrived_after_the_request_is_refused() {
        let r = room();
        let a = member(&r, 1, true);
        let t = member(&r, 2, true);
        r.note_evict_request(a.id);
        let late = member(&r, 3, true);
        let frame = Bytes::from(vec![0u8; 40]);
        let rr = reroot(0, target(t.id, 2), &[(&a, 1), (&late, 3)]);
        assert_eq!(commit(&r, &rr, &frame, a.id), Err(Refusal::VoterAfterRequest));
        assert_eq!((r.epoch(), r.root_epoch()), (0, 0));
    }

    #[test]
    fn a_commit_needs_its_senders_request_within_the_window() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t = member(&r, 3, true);
        let frame = Bytes::from(vec![0u8; 40]);
        let none = Bytes::new();
        let rr = reroot(0, target(t.id, 3), &[(&a, 1), (&b, 2)]);
        assert_eq!(commit(&r, &rr, &frame, a.id), Err(Refusal::NoOpenRequest), "nobody asked");
        // A request from someone else, the target here, opens nothing for a.
        r.note_evict_request(t.id);
        assert_eq!(commit(&r, &rr, &frame, a.id), Err(Refusal::NoOpenRequest), "only the target asked");
        r.note_evict_request(a.id);
        let later = Instant::now() + EVICT_REQUEST_WINDOW + Duration::from_secs(1);
        assert_eq!(r.commit_eviction(&rr, later, &frame, a.id, &none, &none, None), Err(Refusal::NoOpenRequest), "too old");
        assert_eq!((r.epoch(), r.root_epoch()), (0, 0));
        assert_eq!(t.flag.get(), None);
        assert_eq!(commit(&r, &rr, &frame, a.id), Ok(1));
    }

    #[test]
    fn a_join_checked_before_a_commit_is_refused_after_it() {
        let r = room();
        let a = member(&r, 1, true);
        r.note_evict_request(a.id);
        let checked = r.check_auth(&OLD_AUTH).expect("the old key opens the room");
        commit(&r, &reroot(0, None, &[(&a, 1)]), &Bytes::from(vec![0u8; 40]), a.id).unwrap();
        let (tx, _rx) = mpsc::channel(8);
        assert!(matches!(
            r.join(checked, Some(key(2)), None, PeerTx::new(tx, 1 << 20)),
            Err(JoinError::Rekeyed)
        ));
        assert_eq!(r.peer_count(), 1, "the refused joiner is not in the list");
        let fresh = r.check_auth(&NEW_AUTH).unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let (_, view) = r.join(fresh, Some(key(2)), None, PeerTx::new(tx, 1 << 20)).unwrap();
        assert_eq!((view.epoch, view.root_epoch, view.salt), (1, 1, NEW_SALT));
        assert_eq!(view.config_blob.as_deref(), Some(&b"new-config"[..]));
    }

    #[tokio::test]
    async fn a_step_that_loses_to_a_commit_is_relayed_after_it() {
        let r = room();
        let mut a = member(&r, 1, true);
        let mut b = member(&r, 2, true);
        let t = Instant::now();
        let err = Bytes::from_static(b"ERR");
        let commit_frame = Bytes::from(vec![0xC0u8; 32]);
        let step_frame = Bytes::from(vec![0x57u8; 32]);
        r.note_evict_request(a.id);
        assert_eq!(commit(&r, &reroot(0, None, &[(&a, 1), (&b, 2)]), &commit_frame, a.id), Ok(1));
        // The step for epoch 1 now names the room's epoch: only a handover.
        assert_eq!(r.step_epoch(1, t, Duration::ZERO, &step_frame, b.id, &err), Offer::Handover);
        assert_eq!(a.rx.recv().await.unwrap()[0], 0xC0);
        assert_eq!(a.rx.recv().await.unwrap()[0], 0x57);
        assert_eq!(b.rx.recv().await.unwrap()[0], 0xC0);
        assert!(b.rx.try_recv().is_err(), "B gets no copy of its own losing step");
        assert_eq!((r.epoch(), r.root_epoch()), (1, 1));
    }

    #[tokio::test]
    async fn a_commit_that_loses_to_a_step_is_refused() {
        let r = room();
        let mut a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let err = Bytes::from_static(b"ERR");
        let step_frame = Bytes::from(vec![0x57u8; 32]);
        // The step lands first: once the request is open, no step would.
        assert_eq!(r.step_epoch(1, Instant::now(), Duration::ZERO, &step_frame, b.id, &err), Offer::Advanced);
        r.note_evict_request(a.id);
        let refused = commit(&r, &reroot(0, None, &[(&a, 1), (&b, 2)]), &Bytes::from(vec![0xC0u8; 32]), a.id);
        assert_eq!(refused, Err(Refusal::WrongEpoch));
        assert_eq!((r.epoch(), r.root_epoch()), (1, 0));
        assert_eq!(a.rx.recv().await.unwrap()[0], 0x57);
        assert!(a.rx.try_recv().is_err(), "nothing of the refused commit is relayed");
    }

    #[tokio::test]
    async fn a_commit_takes_every_connection_of_the_target_out_of_the_room_at_once() {
        let r = room();
        let mut a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let mut t0 = member(&r, 3, true);
        let mut t = member(&r, 3, true);
        r.note_evict_request(a.id);
        let frame = Bytes::from(vec![0xC0u8; 40]);
        assert_eq!(commit(&r, &reroot(0, target(t.id, 3), &[(&a, 1), (&b, 2)]), &frame, a.id), Ok(1));
        // Nothing has read its queue yet, and the target's two connections
        // are already out of the room's list.
        assert_eq!(r.peer_count(), 2);
        let left: std::collections::HashSet<[u8; 16]> = r.roster().iter().map(|p| p.peer_id).collect();
        assert_eq!(left, [a.id, b.id].into_iter().collect());
        // The room has let go of their queues. Each still holds its error,
        // and ends after it, which is what lets the connection close.
        for m in [&mut t0, &mut t] {
            let got = tokio::time::timeout(Duration::from_secs(5), m.rx.recv()).await.expect("the error arrives");
            assert_eq!(&got.unwrap()[..], ERR_EVICTED);
            assert_eq!(m.flag.get(), Some(WireCode::Evicted));
            let end = tokio::time::timeout(Duration::from_secs(5), m.rx.recv()).await.expect("the queue ends");
            assert!(end.is_none(), "the room still holds a sender for an evicted connection");
        }
        assert_eq!(a.rx.recv().await.unwrap().len(), 56);
        // The connection's own removal later finds nothing to remove.
        assert!(!r.remove_peer(&t.id));
    }

    #[test]
    fn a_second_eviction_right_after_the_first_is_not_held_down_by_the_first_target() {
        // A, B and T. T is removed, and before its connection has read its
        // error A asks to remove B. Counted, T would have to vote too.
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t = member(&r, 3, true);
        let frame = Bytes::from(vec![0u8; 40]);
        r.note_evict_request(a.id);
        assert_eq!(commit(&r, &reroot(0, target(t.id, 3), &[(&a, 1), (&b, 2)]), &frame, a.id), Ok(1));
        r.note_evict_request(a.id);
        assert_eq!(commit(&r, &reroot(1, target(b.id, 2), &[(&a, 1)]), &frame, a.id), Ok(2));
        assert_eq!(r.peer_count(), 1);
        drop(t);
    }

    #[test]
    fn a_target_that_keeps_reconnecting_cannot_flush_an_honest_request() {
        // The target holds the old link until the commit, so it can open a
        // connection, send an EVICT_REQUEST and leave, again and again.
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t = member(&r, 3, true);
        let start = Instant::now();
        r.note_evict_request_at(a.id, start);
        let rounds = MAX_EVICT_REQUESTS as u64 * 2;
        for i in 1..=rounds {
            let again = member(&r, 3, true);
            r.note_evict_request_at(again.id, start + Duration::from_millis(i));
            assert!(r.remove_peer(&again.id));
        }
        {
            let epochs = r.epochs.lock().unwrap();
            assert!(epochs.evict_opened.contains_key(&a.id), "the honest request was dropped");
            // Only a and the last of the target's connections are remembered:
            // records of senders who have gone are dropped first.
            assert!(epochs.evict_opened.len() <= 2, "{} records kept", epochs.evict_opened.len());
        }
        let frame = Bytes::from(vec![0u8; 40]);
        let rr = reroot(0, target(t.id, 3), &[(&a, 1), (&b, 2)]);
        votes_pass(&r, &rr);
        assert_eq!(r.commit_eviction(&rr, start + Duration::from_secs(1), &frame, a.id, &frame, &frame, None), Ok(1));
    }

    #[test]
    fn a_request_from_someone_not_connected_is_not_recorded() {
        let r = room();
        let a = member(&r, 1, true);
        r.note_evict_request([0xEE; 16]);
        r.note_evict_request(a.id);
        let epochs = r.epochs.lock().unwrap();
        assert!(!epochs.evict_opened.contains_key(&[0xEE; 16]));
        assert!(epochs.evict_opened.contains_key(&a.id));
    }

    #[test]
    fn a_room_larger_than_the_cap_keeps_every_connected_senders_request() {
        let n = MAX_EVICT_REQUESTS + 16;
        let r = room_for(n);
        let start = Instant::now();
        let members: Vec<Member> = (0..n).map(|i| member(&r, (i % 250) as u8, true)).collect();
        for (i, m) in members.iter().enumerate() {
            r.note_evict_request_at(m.id, start + Duration::from_millis(i as u64));
        }
        let epochs = r.epochs.lock().unwrap();
        assert_eq!(epochs.evict_opened.len(), n);
        assert!(epochs.evict_opened.contains_key(&members[0].id), "the oldest connected request was dropped");
    }

    // A connection whose close flag is set (ERROR 4005 or 4014 queued) is
    // not a member for anything it sends, even in the state where it is
    // still in the list. Each check below is made under the `peers` guard
    // the action takes, so it cannot be passed and then overtaken.

    #[tokio::test]
    async fn a_closing_sender_is_not_relayed_even_while_listed() {
        let r = room();
        let t = member(&r, 3, true);
        let mut a = member(&r, 1, true);
        t.flag.set(WireCode::Evicted);
        r.broadcast(&Bytes::from(vec![0u8; 40]), Some(t.id)).await;
        assert!(a.rx.try_recv().is_err(), "a closing sender's frame was relayed");
    }

    #[tokio::test]
    async fn a_closing_sender_cannot_step_the_epoch() {
        let r = room();
        let t = member(&r, 3, true);
        let mut a = member(&r, 1, true);
        t.flag.set(WireCode::ProtocolError);
        let step = Bytes::from(vec![0u8; 40]);
        assert_eq!(r.step_epoch(1, Instant::now(), Duration::ZERO, &step, t.id, &Bytes::from_static(ERR_KX_LESS)), Offer::Refused);
        assert_eq!(r.epoch(), 0);
        assert!(a.rx.try_recv().is_err());
    }

    #[test]
    fn a_closing_sender_cannot_open_a_cohort() {
        let r = room();
        let t = member(&r, 3, true);
        t.flag.set(WireCode::Evicted);
        r.note_evict_request(t.id);
        assert!(!r.epochs.lock().unwrap().evict_opened.contains_key(&t.id));
    }

    #[test]
    fn a_closing_voter_cannot_send_a_commit() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        r.note_evict_request(a.id);
        a.flag.set(WireCode::ProtocolError);
        let frame = Bytes::from(vec![0u8; 40]);
        assert_eq!(commit(&r, &reroot(0, None, &[(&a, 1), (&b, 2)]), &frame, a.id), Err(Refusal::VoterAbsent));
        assert_eq!((r.epoch(), r.root_epoch()), (0, 0));
        assert_eq!(r.check_auth(&OLD_AUTH), Some(0));
    }

    #[test]
    fn a_closing_peer_alone_cannot_purge_the_room() {
        let r = room();
        let t = member(&r, 3, true);
        t.flag.set(WireCode::Evicted);
        assert_eq!(r.note_purge_ack("req", t.id), PurgeAckStatus::Pending);
    }

    /// Rereview item (a): a peer without a key-agreement key that a step
    /// closes with 4005 is out of the list at once, so it is not in the next
    /// vote's cohort. With it counted, it would have to vote too and the
    /// commit would be refused.
    #[test]
    fn a_peer_a_step_closes_with_4005_does_not_count_in_the_next_cohort() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let c = member(&r, 3, true);
        let k = member(&r, 4, false);
        let step = Bytes::from(vec![0u8; 40]);
        assert_eq!(r.step_epoch(1, Instant::now(), Duration::ZERO, &step, a.id, &Bytes::from_static(ERR_KX_LESS)), Offer::Advanced);
        assert_eq!(k.flag.get(), Some(WireCode::ProtocolError));
        assert!(!r.roster().iter().any(|p| p.peer_id == k.id));
        r.note_evict_request(a.id);
        let frame = Bytes::from(vec![0u8; 40]);
        // The step moved the epoch and left the root where it was.
        let rr = ReRoot { root: 0, ..reroot(1, None, &[(&a, 1), (&b, 2), (&c, 3)]) };
        assert_eq!(commit(&r, &rr, &frame, a.id), Ok(2));
    }

    /// The same at the commit's own 4005 site: the first commit closes the
    /// peer without a key, and the second is decided without it.
    #[test]
    fn a_peer_a_commit_closes_with_4005_does_not_count_in_the_next_cohort() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let c = member(&r, 3, true);
        let k = member(&r, 4, false);
        r.note_evict_request(a.id);
        let frame = Bytes::from(vec![0u8; 40]);
        // k is in the first cohort, so it votes; the commit then closes it.
        assert_eq!(commit(&r, &reroot(0, None, &[(&a, 1), (&b, 2), (&c, 3), (&k, 4)]), &frame, a.id), Ok(1));
        assert_eq!(k.flag.get(), Some(WireCode::ProtocolError));
        assert!(!r.roster().iter().any(|p| p.peer_id == k.id));
        r.note_evict_request(a.id);
        assert_eq!(commit(&r, &reroot(1, None, &[(&a, 1), (&b, 2), (&c, 3)]), &frame, a.id), Ok(2));
    }

    /// Review C1 and S1: a step the room applies while a request is on
    /// record does not move the root the votes name and does not clear the
    /// sender's request, so the commit sent at the new epoch is applied. A
    /// step lands while a record is live only when its sender's hold has
    /// ended or its request started none; here a's third request in 300
    /// seconds is past the bound, and the person being removed steps.
    #[tokio::test]
    async fn a_step_between_the_votes_and_the_commit_does_not_end_the_vote() {
        let r = room();
        let mut a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t = member(&r, 3, true);
        let t0 = Instant::now();
        r.note_evict_request_at(a.id, t0);
        r.note_evict_request_at(a.id, t0 + Duration::from_secs(150));
        r.note_evict_request_at(a.id, t0 + Duration::from_secs(300));
        r.note_evict_vote(b.id);
        let step = Bytes::from(vec![0x57u8; 32]);
        let now = t0 + Duration::from_secs(301);
        assert_eq!(r.step_epoch(1, now, Duration::ZERO, &step, t.id, &Bytes::from_static(ERR_KX_LESS)), Offer::Advanced);
        assert_eq!((r.epoch(), r.root_epoch()), (1, 0));
        let frame = Bytes::from(vec![0xC0u8; 40]);
        let rr = ReRoot { root: 0, ..reroot(1, target(t.id, 3), &[(&a, 1), (&b, 2)]) };
        let (evicted, kx_less) = (Bytes::from_static(ERR_EVICTED), Bytes::from_static(ERR_KX_LESS));
        assert_eq!(r.commit_eviction(&rr, now, &frame, a.id, &evicted, &kx_less, None), Ok(2));
        assert_eq!((r.epoch(), r.root_epoch()), (2, 2));
        assert_eq!(t.flag.get(), Some(WireCode::Evicted));
        assert_eq!(a.rx.recv().await.unwrap()[0], 0x57);
        assert_eq!(a.rx.recv().await.unwrap()[0], 0xC0);
    }

    #[test]
    fn a_commit_whose_header_names_the_epoch_before_a_step_is_dropped() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let step = Bytes::from(vec![0x57u8; 32]);
        // The step lands first: once the request is open, no step would.
        assert_eq!(r.step_epoch(1, Instant::now(), Duration::ZERO, &step, b.id, &Bytes::from_static(ERR_KX_LESS)), Offer::Advanced);
        r.note_evict_request(a.id);
        let frame = Bytes::from(vec![0u8; 40]);
        assert_eq!(commit(&r, &reroot(0, None, &[(&a, 1), (&b, 2)]), &frame, a.id), Err(Refusal::WrongEpoch));
        assert_eq!((r.epoch(), r.root_epoch()), (1, 0));
    }

    #[test]
    fn votes_naming_a_root_the_room_has_left_are_refused() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let frame = Bytes::from(vec![0u8; 40]);
        r.note_evict_request(a.id);
        assert_eq!(commit(&r, &reroot(0, None, &[(&a, 1), (&b, 2)]), &frame, a.id), Ok(1));
        r.note_evict_request(a.id);
        let old_root = ReRoot { root: 0, ..reroot(1, None, &[(&a, 1), (&b, 2)]) };
        assert_eq!(commit(&r, &old_root, &frame, a.id), Err(Refusal::WrongRoot));
        assert_eq!((r.epoch(), r.root_epoch()), (1, 1));
        assert_eq!(commit(&r, &reroot(1, None, &[(&a, 1), (&b, 2)]), &frame, a.id), Ok(2));
    }

    /// The cheap checks run before any signature, and give the root the
    /// votes must name and each voter's key in the commit's order.
    #[test]
    fn a_commit_is_admitted_for_its_signatures_only_after_the_cheap_checks() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t = member(&r, 3, true);
        let now = Instant::now();
        let tg = target(t.id, 3);
        assert_eq!(r.admit_commit(0, tg, &[a.id, b.id], &hash_auth_key(&NEW_AUTH), a.id, now), Err(Refusal::NoOpenRequest));
        r.note_evict_request(a.id);
        assert_eq!(r.admit_commit(1, tg, &[a.id, b.id], &hash_auth_key(&NEW_AUTH), a.id, now), Err(Refusal::WrongEpoch));
        assert_eq!(r.admit_commit(0, tg, &[b.id], &hash_auth_key(&NEW_AUTH), t.id, now), Err(Refusal::SenderNotVoter));
        assert_eq!(r.admit_commit(0, tg, &[a.id; 32], &hash_auth_key(&NEW_AUTH), a.id, now), Err(Refusal::DuplicateVoter));
        assert_eq!(r.admit_commit(0, tg, &[a.id], &hash_auth_key(&NEW_AUTH), a.id, now), Err(Refusal::MissingVoter));
        assert_eq!(r.admit_commit(0, tg, &[a.id, [0xEE; 16]], &hash_auth_key(&NEW_AUTH), a.id, now), Err(Refusal::VoterAbsent));
        assert_eq!(r.admit_commit(0, tg, &[a.id, b.id], &hash_auth_key(&NEW_AUTH), a.id, now), Err(Refusal::VoteNotSeen));
        r.note_evict_vote(b.id);
        assert_eq!(r.admit_commit(0, tg, &[b.id, a.id], &hash_auth_key(&NEW_AUTH), a.id, now), Ok((0, vec![(b.id, key(2)), (a.id, key(1))])));
    }

    /// Review M4: once a restart ticket has been read, neither a step nor a
    /// commit moves the room, so the ticket still brings back the room its
    /// members hold the key to.
    #[test]
    fn once_a_ticket_has_been_issued_the_room_no_longer_moves() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        r.note_evict_request(a.id);
        let (view, _, _) = r.ticket_access(unix_now());
        assert_eq!((view.epoch, view.root_epoch), (0, 0));
        let step = Bytes::from(vec![0u8; 40]);
        assert_eq!(r.step_epoch(1, Instant::now(), Duration::ZERO, &step, b.id, &Bytes::from_static(ERR_KX_LESS)), Offer::Refused);
        let frame = Bytes::from(vec![0u8; 40]);
        assert_eq!(commit(&r, &reroot(0, None, &[(&a, 1), (&b, 2)]), &frame, a.id), Err(Refusal::HandedOver));
        assert_eq!(r.admit_commit(0, None, &[a.id, b.id], &hash_auth_key(&NEW_AUTH), a.id, Instant::now()), Err(Refusal::HandedOver));
        assert_eq!((r.epoch(), r.root_epoch()), (0, 0));
        assert_eq!(r.check_auth(&OLD_AUTH), Some(0));
    }

    /// Review M8: a room brought back at the last epoch cannot re-root.
    #[test]
    fn a_room_at_the_last_epoch_refuses_a_commit() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        r.restore_epochs(u32::MAX, u32::MAX);
        r.note_evict_request(a.id);
        let frame = Bytes::from(vec![0u8; 40]);
        assert_eq!(commit(&r, &reroot(u32::MAX, None, &[(&a, 1), (&b, 2)]), &frame, a.id), Err(Refusal::LastEpoch));
        assert_eq!((r.epoch(), r.root_epoch()), (u32::MAX, u32::MAX));
        assert_eq!(r.check_auth(&OLD_AUTH), Some(0), "the way in did not change");
        assert_eq!((a.flag.get(), b.flag.get()), (None, None));
    }

    // H1: the server holds key changes while a removal request is open. Every
    // instant is passed in, so no test waits on a real clock.

    fn step_at(r: &Room, to: u32, now: Instant, sender: [u8; 16]) -> Offer {
        r.step_epoch(to, now, Duration::ZERO, &Bytes::from(vec![0x57u8; 32]), sender, &Bytes::from_static(ERR_KX_LESS))
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[tokio::test]
    async fn a_step_during_a_hold_is_not_applied() {
        let r = room();
        let mut a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t = member(&r, 3, true);
        let t0 = Instant::now();
        r.note_evict_request_at(a.id, t0);
        // The person being removed steps the key while the vote is open.
        assert_eq!(step_at(&r, 1, t0 + secs(1), t.id), Offer::Refused);
        assert_eq!(step_at(&r, 1, t0 + secs(2), b.id), Offer::Refused);
        assert_eq!((r.epoch(), r.root_epoch()), (0, 0));
        assert!(a.rx.try_recv().is_err(), "a held step was relayed");
    }

    #[tokio::test]
    async fn a_handover_during_a_hold_is_relayed() {
        let r = room();
        let mut a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t0 = Instant::now();
        r.note_evict_request_at(a.id, t0);
        assert_eq!(step_at(&r, 1, t0 + secs(1), b.id), Offer::Refused, "the room is held");
        assert_eq!(step_at(&r, 0, t0 + secs(1), b.id), Offer::Handover);
        assert_eq!(a.rx.recv().await.unwrap()[0], 0x57);
        assert_eq!(r.epoch(), 0);
    }

    #[test]
    fn a_commit_during_a_hold_is_applied_and_ends_it() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t0 = Instant::now();
        r.note_evict_request_at(a.id, t0);
        let frame = Bytes::from(vec![0xC0u8; 40]);
        let rr = reroot(0, None, &[(&a, 1), (&b, 2)]);
        let none = Bytes::new();
        assert_eq!(step_at(&r, 1, t0 + secs(1), b.id), Offer::Refused, "the room is held");
        votes_pass(&r, &rr);
        assert_eq!(r.commit_eviction(&rr, t0 + secs(1), &frame, a.id, &none, &none, None), Ok(1));
        assert_eq!(step_at(&r, 2, t0 + secs(2), b.id), Offer::Advanced);
        assert_eq!((r.epoch(), r.root_epoch()), (2, 1));
    }

    #[test]
    fn the_hold_ends_on_its_senders_cancel_and_only_on_theirs() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t0 = Instant::now();
        r.note_evict_request_at(a.id, t0);
        r.note_evict_cancel_at(b.id, t0 + secs(1));
        assert_eq!(step_at(&r, 1, t0 + secs(2), b.id), Offer::Refused, "someone else's cancel ended the hold");
        r.note_evict_cancel_at(a.id, t0 + secs(3));
        assert_eq!(step_at(&r, 1, t0 + secs(4), b.id), Offer::Advanced);
    }

    #[test]
    fn the_hold_ends_when_its_sender_leaves_and_its_record_goes_with_it() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t0 = Instant::now();
        r.note_evict_request_at(a.id, t0);
        assert_eq!(step_at(&r, 1, t0 + secs(1), b.id), Offer::Refused);
        assert!(r.remove_peer(&a.id));
        assert!(!r.epochs.lock().unwrap().step_holds.contains_key(&a.id), "a sender's holds outlived it");
        assert_eq!(step_at(&r, 1, t0 + secs(2), b.id), Offer::Advanced);
    }

    #[test]
    fn the_hold_ends_when_its_senders_connection_is_being_closed() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t0 = Instant::now();
        r.note_evict_request_at(a.id, t0);
        assert_eq!(step_at(&r, 1, t0, b.id), Offer::Refused, "the room is held");
        a.flag.set(WireCode::ProtocolError);
        assert_eq!(step_at(&r, 1, t0 + secs(1), b.id), Offer::Advanced);
    }

    #[test]
    fn the_hold_ends_after_150_seconds() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t0 = Instant::now();
        r.note_evict_request_at(a.id, t0);
        assert_eq!(step_at(&r, 1, t0 + secs(149), b.id), Offer::Refused);
        assert_eq!(step_at(&r, 1, t0 + secs(150), b.id), Offer::Advanced);
    }

    #[test]
    fn two_senders_holds_overlap() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let c = member(&r, 3, true);
        let t0 = Instant::now();
        r.note_evict_request_at(a.id, t0);
        r.note_evict_request_at(b.id, t0 + secs(100));
        r.note_evict_cancel_at(a.id, t0 + secs(110));
        assert_eq!(step_at(&r, 1, t0 + secs(120), c.id), Offer::Refused, "b's hold is still open");
        assert_eq!(step_at(&r, 1, t0 + secs(151), c.id), Offer::Refused, "b's hold is still open");
        assert_eq!(step_at(&r, 1, t0 + secs(250), c.id), Offer::Advanced);
    }

    #[test]
    fn one_senders_requests_hold_the_room_for_at_most_300_seconds_in_900() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t0 = Instant::now();
        r.note_evict_request_at(a.id, t0);
        // Asked again as the first hold lapses: 300 seconds held in all.
        r.note_evict_request_at(a.id, t0 + secs(150));
        assert_eq!(step_at(&r, 1, t0 + secs(299), b.id), Offer::Refused);
        // A third request starts no hold, but it is still recorded.
        r.note_evict_request_at(a.id, t0 + secs(300));
        assert_eq!(step_at(&r, 1, t0 + secs(301), b.id), Offer::Advanced);
        let frame = Bytes::from(vec![0xC0u8; 40]);
        let rr = ReRoot { root: 0, ..reroot(1, None, &[(&a, 1), (&b, 2)]) };
        let none = Bytes::new();
        votes_pass(&r, &rr);
        assert_eq!(r.commit_eviction(&rr, t0 + secs(302), &frame, a.id, &none, &none, None), Ok(2));
    }

    #[test]
    fn a_request_starts_a_hold_again_once_the_last_900_seconds_allow_it() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t0 = Instant::now();
        r.note_evict_request_at(a.id, t0);
        r.note_evict_request_at(a.id, t0 + secs(150));
        // At 899 seconds the hold from 150 to 300 and a new one would make
        // 300 held between 149 and 1049, with 1 more from the first: refused.
        r.note_evict_request_at(a.id, t0 + secs(899));
        assert_eq!(step_at(&r, 1, t0 + secs(900), b.id), Offer::Advanced);
        // From 900 on the first hold no longer counts: this one holds.
        r.note_evict_request_at(a.id, t0 + secs(906));
        assert_eq!(step_at(&r, 2, t0 + secs(1000), b.id), Offer::Refused);
        assert_eq!(step_at(&r, 2, t0 + secs(1056), b.id), Offer::Advanced);
    }

    #[test]
    fn a_sender_that_asks_and_cancels_again_and_again_is_bounded() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t0 = Instant::now();
        r.note_evict_request_at(a.id, t0);
        assert_eq!(step_at(&r, 1, t0, b.id), Offer::Refused, "the room is held");
        for i in 0..100u64 {
            r.note_evict_request_at(a.id, t0 + Duration::from_millis(i * 10));
            r.note_evict_cancel_at(a.id, t0 + Duration::from_millis(i * 10 + 1));
        }
        let kept = r.epochs.lock().unwrap().step_holds.get(&a.id).map_or(0, |h| h.spans.len());
        assert!(kept <= MAX_HOLDS_PER_SENDER, "{kept} holds kept for one sender");
        assert_eq!(step_at(&r, 1, t0 + secs(2), b.id), Offer::Advanced);
    }

    #[test]
    fn a_closing_sender_starts_no_hold() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        a.flag.set(WireCode::Evicted);
        let t0 = Instant::now();
        r.note_evict_request_at(a.id, t0);
        assert!(!r.epochs.lock().unwrap().step_holds.contains_key(&a.id));
        // The control: the same request from a live member holds the room.
        r.note_evict_request_at(b.id, t0 + secs(1));
        assert_eq!(step_at(&r, 1, t0 + secs(2), a.id), Offer::Refused);
        assert_eq!(step_at(&r, 1, t0 + secs(2), b.id), Offer::Refused);
    }

    #[test]
    fn a_commit_151_seconds_after_its_request_is_refused() {
        let r = room();
        let a = member(&r, 1, true);
        let b = member(&r, 2, true);
        let t0 = Instant::now();
        r.note_evict_request_at(a.id, t0);
        let frame = Bytes::from(vec![0xC0u8; 40]);
        let rr = reroot(0, None, &[(&a, 1), (&b, 2)]);
        let none = Bytes::new();
        assert_eq!(r.commit_eviction(&rr, t0 + secs(151), &frame, a.id, &none, &none, None), Err(Refusal::NoOpenRequest));
        assert_eq!((r.epoch(), r.root_epoch()), (0, 0));
        votes_pass(&r, &rr);
        assert_eq!(r.commit_eviction(&rr, t0 + secs(149), &frame, a.id, &none, &none, None), Ok(1));
    }

    /// second audit MP-3. An approval is a signature that stays good for as
    /// long as the room's root and the voter's connection do. M and A
    /// approved removing T, B refused, and M kept A's signature: once B had
    /// gone, M sent any new request and the old commit, and T was removed on
    /// a vote the room had turned down. A vote now has to have passed after
    /// the request the commit is counted against.
    #[test]
    fn an_approval_given_to_an_earlier_request_does_not_pass_a_later_one() {
        let r = room();
        let m = member(&r, 1, true);
        let a = member(&r, 2, true);
        let b = member(&r, 3, true);
        let t = member(&r, 4, true);
        let t0 = Instant::now();
        let none = Bytes::new();
        let frame = Bytes::from(vec![0xC0u8; 40]);
        let rr = reroot(0, target(t.id, 4), &[(&m, 1), (&a, 2)]);
        let commit_at = |at| r.commit_eviction(&rr, at, &frame, m.id, &none, &none, None);
        r.note_evict_request_at(m.id, t0);
        r.note_evict_vote(a.id);
        assert_eq!(commit_at(t0 + secs(1)), Err(Refusal::MissingVoter), "B is here and has not agreed");
        r.remove_peer(&b.id);
        let t1 = t0 + secs(160);
        r.note_evict_request_at(m.id, t1);
        assert_eq!(
            r.admit_commit(0, rr.target, &[m.id, a.id], &rr.verifier, m.id, t1),
            Err(Refusal::VoteNotSeen),
            "refused before any signature is checked"
        );
        assert_eq!(commit_at(t1), Err(Refusal::VoteNotSeen));
        assert_eq!(r.epoch(), 0);
        // Once A has answered the new request, it is an ordinary commit.
        r.note_evict_vote(a.id);
        assert_eq!(commit_at(t1), Ok(1));
    }

    /// Review M8: 4014 reads back as Evicted, any other code as a protocol
    /// error, and the first code set stays.
    #[test]
    fn a_close_flag_keeps_its_first_code() {
        let f = CloseFlag::default();
        assert_eq!(f.get(), None);
        f.set(WireCode::Evicted);
        assert_eq!(f.get(), Some(WireCode::Evicted));
        f.set(WireCode::ProtocolError);
        assert_eq!(f.get(), Some(WireCode::Evicted), "the first code stays");
        let g = CloseFlag::default();
        g.set(WireCode::ProtocolError);
        g.set(WireCode::Evicted);
        assert_eq!(g.get(), Some(WireCode::ProtocolError));
        let l = CloseFlag::default();
        l.set(WireCode::LeftOut);
        assert_eq!(l.get(), Some(WireCode::LeftOut));
        let h = CloseFlag::default();
        h.set(WireCode::RateLimited);
        assert_eq!(h.get(), Some(WireCode::ProtocolError), "any other code is read as a protocol error");
    }

    /// Review R1. Each ticket a room issues must rank above the last, and
    /// it used to get there by borrowing a second from the future each time:
    /// eighty fast link changes in a carried-over room put `issued` eighty
    /// seconds ahead of the clock, and the next process refused the handover
    /// ticket as from the future, ending the room. Tickets issued in the same
    /// second now count up a sequence number instead.
    #[test]
    fn eighty_fast_link_changes_do_not_push_issued_ahead_of_the_clock() {
        const KEY: crate::runar::ticket::RestartKey = crate::runar::ticket::RestartKey([0x42; 32]);
        let reg = RoomRegistry::new();
        let start = unix_now();
        let RestoreOutcome::Restored(r) = reg
            .restore(
                [6u8; 16], None, start, Ttl::default(), 0, false, hash_auth_key(&OLD_AUTH), 65536, 3, 1,
                test_salt(), None, 1 << 20, 5, 8, 0, 0, start, 0,
            )
            .unwrap()
        else {
            panic!("restored")
        };
        let mut a = member(&r, 1, true);
        let mut b = member(&r, 2, true);
        let mut ranks = Vec::new();
        let none = Bytes::new();
        // Past the room's first minute, in which it takes no commit.
        let now = Instant::now() + CARRY_OVER_WINDOW;
        for at in 0..80u32 {
            r.note_evict_request_at(a.id, now);
            let rr = reroot(at, None, &[(&a, 1), (&b, 2)]);
            votes_pass(&r, &rr);
            r.commit_eviction(&rr, now, &Bytes::from(vec![0u8; 40]), a.id, &none, &none, Some(&KEY))
                .expect("the commit lands");
            let mut ticket = None;
            while let Ok(f) = a.rx.try_recv() {
                if f[3] == crate::bifrost::frame::FT_RESTART_TICKET {
                    ticket = Some(f);
                }
            }
            while b.rx.try_recv().is_ok() {}
            let f = ticket.expect("a ticket after each commit");
            let body: serde_json::Value = serde_json::from_slice(&f[32..]).unwrap();
            let t = crate::runar::ticket::open(&KEY, body["ticket"].as_str().unwrap(), unix_now()).expect("opens");
            assert!(t.issued <= unix_now() + 5, "commit {at}: issued {} s ahead of the clock", t.issued - unix_now());
            ranks.push(t.rank());
        }
        assert!(ranks.windows(2).all(|w| w[0] < w[1]), "the tickets do not rank in the order they were issued");
        let handover = crate::runar::ticket::issue(&KEY, &r, unix_now()).unwrap();
        let opened = crate::runar::ticket::open(&KEY, &handover, unix_now()).expect("the next process takes the handover ticket");
        assert!(opened.rank() > *ranks.last().unwrap(), "the handover ticket does not outrank the last commit's");
    }
}

#[cfg(test)]
mod name_claim_tests {
    use super::*;

    fn create(reg: &RoomRegistry, name: &str) -> Result<(std::sync::Arc<Room>, String), CreateError> {
        reg.create_named(
            name,
            false,
            Ttl { kind: TtlKind::IdlePeers, secs: 3600 },
            false,
            [1u8; 32],
            65536,
            3,
            1,
            test_salt(),
            None,
            1024 * 1024,
            5,
            32,
        )
    }

    /// Two creates of the same name at the same moment must not both get it
    /// (audit S8). The check and the insert were two steps, so both could
    /// pass the check, both got a room, and the name led to whichever was
    /// inserted last.
    #[test]
    fn many_creates_of_one_name_at_once_have_exactly_one_winner() {
        const NAMES: usize = 300;
        const RACERS: usize = 8;
        let reg = std::sync::Arc::new(RoomRegistry::with_capacity(NAMES * RACERS));
        let mut doubled = Vec::new();
        for i in 0..NAMES {
            let name = format!("race-{i}");
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(RACERS));
            let handles: Vec<_> = (0..RACERS)
                .map(|_| {
                    let (reg, barrier, name) = (reg.clone(), barrier.clone(), name.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        create(&reg, &name).is_ok()
                    })
                })
                .collect();
            let winners = handles.into_iter().map(|h| h.join().unwrap()).filter(|ok| *ok).count();
            assert!(winners >= 1, "nobody got {name}");
            if winners > 1 {
                doubled.push((name, winners));
            }
        }
        assert!(doubled.is_empty(), "names granted to more than one room: {doubled:?}");
        assert_eq!(reg.room_count(), NAMES, "a losing create still made a room");
        assert_eq!(reg.name_count(), NAMES);
    }

    /// Removing a room takes its name away only while the name still leads
    /// to that room (audit S8). After the race above, removing either room
    /// unmapped the name even when it pointed at the other, leaving a live
    /// room nobody could reach by name and its name free to take.
    #[test]
    fn removing_a_room_leaves_its_name_alone_once_it_leads_elsewhere() {
        let reg = RoomRegistry::new();
        let (a, _) = create(&reg, "shared-notes").unwrap();
        let other = [0x55u8; 16];
        reg.names.insert("shared-notes".to_string(), other);
        reg.remove_room(&a.id).expect("the room was live");
        assert_eq!(reg.names.get("shared-notes").map(|v| *v), Some(other), "removing a room took a name that led elsewhere");

        let (b, _) = create(&reg, "my-notes").unwrap();
        reg.remove_room(&b.id).unwrap();
        assert!(reg.names.get("my-notes").is_none(), "a removed room's own name must be freed");
    }
}

#[cfg(test)]
mod newest_ticket_tests {
    use super::*;

    fn restore(reg: &RoomRegistry, id: [u8; 16], verifier: [u8; 32], issued: u64) -> RestoreOutcome {
        reg.restore(
            id,
            None,
            unix_now(),
            Ttl { kind: TtlKind::IdlePeers, secs: 3600 },
            0,
            false,
            verifier,
            65536,
            3,
            1,
            test_salt(),
            None,
            1 << 20,
            5,
            8,
            0,
            0,
            issued,
            0,
        )
        .unwrap()
    }

    /// A ticket presented while its room is being purged finds the room
    /// either still live or tombstoned, never neither. `remove_exact` took
    /// the room out of the registry before it wrote the tombstone, and a
    /// restore landing between the two brought back a room just purged.
    #[test]
    fn a_restore_racing_a_removal_never_brings_the_room_back() {
        // Room for every tombstone the loop leaves, so no removal pays for a
        // sweep of the tombstone table.
        let reg = std::sync::Arc::new(RoomRegistry::with_capacity(4096));
        let mut revived = 0;
        for i in 0..20_000u32 {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            let RestoreOutcome::Restored(room) = restore(&reg, id, [1u8; 32], 1_000) else { panic!("restored") };
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
            let remover = {
                let (reg, barrier) = (reg.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    reg.remove_exact(&room).is_some()
                })
            };
            barrier.wait();
            let outcome = reg.restore(
                id, None, unix_now(), Ttl { kind: TtlKind::IdlePeers, secs: 3600 }, 0, false, [1u8; 32],
                65536, 3, 1, test_salt(), None, 1 << 20, 5, 8, 0, 0, 1_000, 0,
            );
            assert!(remover.join().unwrap());
            if matches!(outcome, Ok(RestoreOutcome::Restored(_))) {
                revived += 1;
            }
        }
        assert_eq!(revived, 0, "a room removed while its own ticket was presented came back {revived} times");
    }

    /// Two members present the same ticket while the room is not live. The
    /// first brings it back and it is purged at once; the second, which found
    /// the id in neither map before any of that, must not then bring it back
    /// over its tombstone. Afterwards the id is live or tombstoned, never
    /// both.
    #[test]
    fn a_restore_that_checked_before_a_purge_does_not_land_after_it() {
        let reg = std::sync::Arc::new(RoomRegistry::with_capacity(4096));
        let mut revived = 0;
        for i in 0..20_000u32 {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            id[15] = 0xEE;
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
            let first = {
                let (reg, barrier) = (reg.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    if let RestoreOutcome::Restored(room) = restore(&reg, id, [1u8; 32], 1_000) {
                        assert!(reg.remove_exact(&room).is_some());
                    }
                })
            };
            barrier.wait();
            let _ = reg.restore(
                id, None, unix_now(), Ttl { kind: TtlKind::IdlePeers, secs: 3600 }, 0, false, [1u8; 32],
                65536, 3, 1, test_salt(), None, 1 << 20, 5, 8, 0, 0, 1_000, 0,
            );
            first.join().unwrap();
            if let Some(room) = reg.get(&id) {
                if reg.retired_contains(&id) {
                    revived += 1;
                }
                // Live by the second ticket alone, which is fine; end it so
                // the live-room cap never fills.
                reg.remove_exact(&room);
            }
        }
        assert_eq!(revived, 0, "a purged room came back over its own tombstone {revived} times");
    }

    /// A tombstone refuses its ticket for as long as a ticket could still be
    /// presented, and is gone after. They used to stay for a day and were
    /// only trimmed by a scan once the table was full, so nothing but the
    /// rate of room churn bounded them.
    #[test]
    fn a_tombstone_lasts_as_long_as_a_ticket_can_and_then_expires() {
        let reg = RoomRegistry::new();
        let id = [0x51u8; 16];
        let RestoreOutcome::Restored(room) = restore(&reg, id, [1u8; 32], 1_000) else { panic!("restored") };
        let ended = std::time::Instant::now();
        assert!(reg.remove_exact(&room).is_some());
        assert_eq!(reg.tombstone_count(), 1);

        reg.expire_tombstones(ended + Duration::from_secs(11 * 60));
        assert!(reg.retired_contains(&id), "expired while a ticket for it could still be presented");
        assert!(matches!(
            reg.restore(
                id, None, unix_now(), Ttl { kind: TtlKind::IdlePeers, secs: 3600 }, 0, false, [1u8; 32],
                65536, 3, 1, test_salt(), None, 1 << 20, 5, 8, 0, 0, 1_000, 0,
            ),
            Err(RestoreError::Retired)
        ));

        reg.expire_tombstones(ended + TOMBSTONE_LIFETIME + Duration::from_secs(1));
        assert!(!reg.retired_contains(&id));
        assert_eq!(reg.tombstone_count(), 0);
    }

    /// Tickets expire by the wall clock and tombstones by the monotonic one
    /// (second restart audit). A wall clock stepped back while a tombstone
    /// is alive let a ticket outlive the tombstone meant to refuse it, and
    /// the shredded room came back in the same process. A tombstone now
    /// stays until the wall clock has also passed the expiry of every ticket
    /// it refuses. Here fifteen minutes pass on the monotonic clock and none
    /// on the wall clock, as after a step back of fifteen minutes.
    #[test]
    fn a_wall_clock_step_back_does_not_let_a_ticket_outlive_its_tombstone() {
        let reg = RoomRegistry::new();
        let id = [0x53u8; 16];
        let issued = unix_now();
        let RestoreOutcome::Restored(room) = restore(&reg, id, [1u8; 32], issued) else { panic!("restored") };
        let ended = std::time::Instant::now();
        assert!(reg.remove_exact(&room).is_some());
        reg.expire_tombstones(ended + TOMBSTONE_LIFETIME + Duration::from_secs(1));
        assert!(
            matches!(
                reg.restore(
                    id, None, unix_now(), Ttl { kind: TtlKind::IdlePeers, secs: 3600 }, 0, false, [1u8; 32],
                    65536, 3, 1, test_salt(), None, 1 << 20, 5, 8, 0, 0, issued, 0,
                ),
                Err(RestoreError::Retired)
            ),
            "the shredded room came back from a ticket its tombstone was meant to refuse"
        );
    }

    /// Once the wall clock has passed the expiry of every ticket a held
    /// tombstone refuses, it goes at its next look; one for a room that
    /// never had a ticket goes when it is due, whatever the wall clock says.
    #[test]
    fn a_held_tombstone_goes_once_the_wall_clock_has_caught_up() {
        let reg = RoomRegistry::new();
        let held = [0x54u8; 16];
        let issued = unix_now();
        let RestoreOutcome::Restored(room) = restore(&reg, held, [1u8; 32], issued) else { panic!("restored") };
        let fresh = reg
            .create_unlisted(Ttl { kind: TtlKind::IdlePeers, secs: 3600 }, false, [1u8; 32], 65536, 3, 1, test_salt(), None, 1 << 20, 5, 8)
            .unwrap();
        let plain_id = fresh.id;
        let ended = std::time::Instant::now();
        reg.remove_exact(&room).unwrap();
        reg.remove_exact(&fresh).unwrap();
        let due = ended + TOMBSTONE_LIFETIME + Duration::from_secs(1);
        reg.expire_tombstones_at(due, issued);
        assert!(reg.retired_contains(&held), "dropped while a ticket it refuses is still valid by the wall clock");
        assert!(!reg.retired_contains(&plain_id), "a room that never had a ticket was held");
        // Looked at again a lifetime later, by which time the wall clock has
        // passed the ticket's expiry.
        reg.expire_tombstones_at(due + TOMBSTONE_LIFETIME, issued + crate::runar::ticket::TICKET_LIFETIME_SECS);
        assert!(!reg.retired_contains(&held));
        assert_eq!(reg.tombstone_count(), 0);
    }

    /// A tombstone that was replaced, or removed by a newer ticket, is not
    /// taken out by the queue entry of the one before it.
    #[test]
    fn an_expiring_queue_entry_leaves_a_later_tombstone_for_the_same_id_alone() {
        let reg = RoomRegistry::new();
        let id = [0x52u8; 16];
        let RestoreOutcome::Restored(first) = restore(&reg, id, [1u8; 32], 1_000) else { panic!() };
        let t0 = std::time::Instant::now();
        reg.remove_exact(&first).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        let RestoreOutcome::Restored(second) = restore(&reg, id, [2u8; 32], 2_000) else { panic!() };
        reg.remove_exact(&second).unwrap();
        // Only the first tombstone is due.
        reg.expire_tombstones(t0 + TOMBSTONE_LIFETIME + Duration::from_millis(2));
        assert!(reg.retired_contains(&id), "the later tombstone went with the earlier one's queue entry");
    }

    /// Live rooms and tombstones together are capped, and a full table
    /// refuses new rooms rather than dropping a tombstone early, which would
    /// let a held ticket undo a shred. Expired tombstones make room again.
    #[test]
    fn a_full_tombstone_table_refuses_new_rooms_until_tombstones_expire() {
        let reg = RoomRegistry::with_tombstone_cap(8, 4);
        let make = |reg: &RoomRegistry| {
            reg.create_unlisted(
                Ttl { kind: TtlKind::IdlePeers, secs: 3600 }, false, [1u8; 32], 65536, 3, 1, test_salt(), None,
                1 << 20, 5, 8,
            )
        };
        let a = make(&reg).unwrap();
        let b = make(&reg).unwrap();
        let ended = std::time::Instant::now();
        reg.remove_exact(&a).unwrap();
        reg.remove_exact(&b).unwrap();
        let c = make(&reg).unwrap();
        let _d = make(&reg).unwrap();
        assert!(matches!(make(&reg), Err(CreateError::AtCapacity)), "two rooms and two tombstones fill a cap of 4");
        // Ending a live room always keeps its tombstone, even at the cap.
        reg.remove_exact(&c).unwrap();
        assert_eq!(reg.tombstone_count(), 3);
        assert!(matches!(make(&reg), Err(CreateError::AtCapacity)));
        reg.expire_tombstones(ended + TOMBSTONE_LIFETIME + Duration::from_secs(1));
        assert!(make(&reg).is_ok(), "expired tombstones did not make room");
    }

    /// A restore is held only to the cap on live rooms, not the cap that
    /// counts tombstones too: the room was live a moment ago in the process
    /// before, and the total stays bounded by `max_rooms` beyond the cap.
    #[test]
    fn a_full_tombstone_table_still_lets_a_room_come_back_from_its_ticket() {
        let reg = RoomRegistry::with_tombstone_cap(8, 4);
        let make = |reg: &RoomRegistry| {
            reg.create_unlisted(
                Ttl { kind: TtlKind::IdlePeers, secs: 3600 }, false, [1u8; 32], 65536, 3, 1, test_salt(), None,
                1 << 20, 5, 8,
            )
        };
        let a = make(&reg).unwrap();
        let b = make(&reg).unwrap();
        reg.remove_exact(&a).unwrap();
        reg.remove_exact(&b).unwrap();
        let _c = make(&reg).unwrap();
        let _d = make(&reg).unwrap();
        assert!(matches!(make(&reg), Err(CreateError::AtCapacity)));
        assert!(matches!(restore(&reg, [0x61u8; 16], [1u8; 32], 1_000), RestoreOutcome::Restored(_)));
    }

    /// What was meant for a replaced room stays with it (audit S6): its
    /// connections are dropped, nobody can join it, and purging it (as one of
    /// its own connections or the scheduler still could) leaves the room that
    /// replaced it alone and leaves no tombstone.
    #[tokio::test]
    async fn a_replaced_room_cannot_be_joined_and_purging_it_spares_its_replacement() {
        let reg = RoomRegistry::new();
        let id = [0x31u8; 16];
        let RestoreOutcome::Restored(old) = restore(&reg, id, [1u8; 32], 1_000) else { panic!("restored") };
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        old.add_peer(None, None, PeerTx::new(tx, 1 << 20)).unwrap();

        let RestoreOutcome::Replaced(new) = restore(&reg, id, [2u8; 32], 2_000) else { panic!("replaced") };
        assert!(old.is_replaced());
        assert!(rx.recv().await.is_none(), "the old room's connection was not dropped");
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        assert_eq!(old.add_peer(None, None, PeerTx::new(tx, 1 << 20)).unwrap_err(), JoinError::Replaced);

        assert!(!crate::surtr::purge_room(&reg, &old, "shred-consensus").await);
        // A purge of the old room that had already begun when the newer
        // ticket arrived gets as far as the removal; that must miss too.
        assert!(reg.remove_exact(&old).is_none());
        assert!(std::sync::Arc::ptr_eq(&reg.get(&id).unwrap(), &new), "purging the old room removed its replacement");
        assert!(!reg.retired_contains(&id));
        assert!(crate::surtr::purge_room(&reg, &new, "shred-consensus").await);
        assert!(reg.retired_contains(&id));
    }
}

/// A room brought back by a restart ticket, in its first minute and after it
/// (`CARRY_OVER_WINDOW`): the handover put every member out at once, and the
/// first one back must not be taken for the whole room.
#[cfg(test)]
mod carry_over_tests {
    use super::*;

    const ID: [u8; 16] = [0x71; 16];
    const AUTH: [u8; 32] = [0xA1; 32];

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn restore_as(reg: &RoomRegistry, id: [u8; 16], name: Option<&str>, issued: u64) -> Result<RestoreOutcome, RestoreError> {
        reg.restore(
            id,
            name,
            unix_now(),
            Ttl::default(),
            0,
            false,
            crate::heimdall::verifier::hash_auth_key(&AUTH),
            65536,
            3,
            1,
            test_salt(),
            None,
            1 << 20,
            5,
            3,
            0,
            0,
            issued,
            0,
        )
    }

    fn restored(reg: &RoomRegistry, issued: u64) -> std::sync::Arc<Room> {
        match restore_as(reg, ID, None, issued) {
            Ok(RestoreOutcome::Restored(r) | RestoreOutcome::Replaced(r)) => r,
            _ => panic!("the ticket did not bring the room back"),
        }
    }

    fn connect_with(r: &Room, max_bytes: usize) -> ([u8; 16], DropFlag, mpsc::Receiver<Bytes>) {
        let (tx, rx) = mpsc::channel(16);
        let tx = PeerTx::new(tx, max_bytes);
        let flag = tx.drop_flag();
        let kx = Some(PeerKx { pubkey: vec![4u8; 65], sig: vec![1u8; 64] });
        (r.add_peer(Some(vec![1; 32]), kx, tx).unwrap().peer_id, flag, rx)
    }

    fn connect(r: &Room) -> [u8; 16] {
        let (id, _, rx) = connect_with(r, 1 << 20);
        std::mem::forget(rx);
        id
    }

    /// second audit MP-2, one tab: the first member back acked at once, was
    /// everyone connected, and ended the room for good, tombstone and all,
    /// a second before the others were back.
    #[test]
    fn the_first_member_back_after_a_restart_cannot_shred_the_room_alone() {
        let reg = RoomRegistry::new();
        for issued in [1_000, 2_000] {
            // The second ticket replaces the first one's room, which starts
            // the minute again.
            let r = restored(&reg, issued);
            let t = Instant::now();
            let m = connect(&r);
            let PurgeAckStatus::Deferred(_, after) = r.note_purge_ack_at("x", m, t + secs(1)) else {
                panic!("the first member back purged the room alone");
            };
            let a = connect(&r);
            // The timer runs until the minute is up, and then the member who
            // came back meanwhile has to agree.
            let mut at = t + secs(1) + after;
            assert!(at < t + secs(59));
            let PurgeAckStatus::Deferred(_, after) = r.settle_purge_at("x", at) else {
                panic!("settled inside the first minute");
            };
            at += after;
            assert!(at >= t + secs(59) && at <= t + secs(62));
            assert_eq!(r.settle_purge_at("x", at + secs(1)), PurgeAckStatus::Pending);
            assert_eq!(r.note_purge_ack_at("x", a, at + secs(2)), PurgeAckStatus::AllAcked("x".into()));
        }
    }

    /// MP-2, a request sent alone: nobody has "left" the new room, so the
    /// request used to be recorded as reaching everyone there was, and one
    /// ack purged for the next three minutes.
    #[test]
    fn a_shred_request_in_the_first_minute_after_a_restart_is_recorded_as_reaching_nobody() {
        let reg = RoomRegistry::new();
        let r = restored(&reg, 1_000);
        let t = Instant::now();
        let m = connect(&r);
        r.note_shred_request_at(t + secs(50));
        let a = connect(&r);
        assert_eq!(r.note_purge_ack_at("x", m, t + secs(70)), PurgeAckStatus::Pending);
        assert_eq!(r.note_purge_ack_at("x", a, t + secs(71)), PurgeAckStatus::AllAcked("x".into()));
        // After the minute a request counts as in any room.
        let r = restored(&reg, 2_000);
        let t = Instant::now();
        let m = connect(&r);
        r.note_shred_request_at(t + secs(61));
        let _later = connect(&r);
        assert_eq!(r.note_purge_ack_at("x", m, t + secs(62)), PurgeAckStatus::AllAcked("x".into()));
    }

    /// Everyone who is back agrees in the first minute, acks, wipes and
    /// leaves: the room ends when the minute does.
    #[test]
    fn an_honest_shred_in_the_first_minute_after_a_restart_completes_when_it_is_over() {
        let reg = RoomRegistry::new();
        let r = restored(&reg, 1_000);
        let t = Instant::now();
        let a = connect(&r);
        let b = connect(&r);
        r.note_shred_request_at(t + secs(5));
        assert_eq!(r.note_purge_ack_at("consensus", a, t + secs(10)), PurgeAckStatus::Pending);
        r.remove_peer(&a);
        assert!(matches!(r.note_purge_ack_at("consensus", b, t + secs(10)), PurgeAckStatus::Deferred(..)));
        r.remove_peer(&b);
        assert!(matches!(r.settle_purge_at("consensus", t + secs(40)), PurgeAckStatus::Deferred(..)));
        assert_eq!(r.settle_purge_at("consensus", t + secs(61)), PurgeAckStatus::AllAcked("consensus".into()));
    }

    /// A departure in the first minute, whichever way it is noted, only ever
    /// extends the wait. Stamped as it is in any other room it would have cut
    /// it short: the member who leaves a second after the restart would let
    /// the next purge through at 31 seconds.
    #[test]
    fn a_departure_in_the_first_minute_does_not_end_it_early() {
        // Everyone still connected acks at 55 seconds.
        let holds = |r: &Room, t: Instant, how: &str| {
            let last = r.roster().iter().map(|p| r.note_purge_ack_at("x", p.peer_id, t + secs(55))).last();
            assert!(matches!(last, Some(PurgeAckStatus::Deferred(..))), "{how} cut the first minute short");
        };
        let generation = 0;
        let knock = |r: &Room, at: Instant| {
            let (tx, _rx) = mpsc::channel(4);
            r.join_at(generation, None, None, PeerTx::new(tx, 1 << 20), at).err()
        };

        let reg = RoomRegistry::new();
        let r = restored(&reg, 1_000);
        let t = Instant::now();
        let _m = connect(&r);
        let gone = connect(&r);
        r.remove_peer(&gone);
        holds(&r, t, "a member leaving");

        // Dropped by the room, turned away from the full room, and its socket
        // then ending.
        let r = restored(&reg, 2_000);
        let t = Instant::now();
        let m = connect(&r);
        let (_, dropped, _rx) = connect_with(&r, 1);
        let _filler = connect(&r);
        assert!(r.relay_shred_request(&Bytes::from(vec![0x5A; 96]), m));
        let _filler = connect(&r);
        assert_eq!(knock(&r, t + secs(2)), Some(JoinError::Full));
        r.connection_ended(&dropped);
        holds(&r, t, "a dropped member");
    }

    /// MR-1: in its first minute the room takes no removal and no link
    /// change. A request then opens no cohort and no hold, is not to be
    /// relayed, and a commit is refused before any signature is checked. A
    /// request made in that minute does not count after it, and one made
    /// after it does.
    #[test]
    fn a_room_brought_back_takes_no_removal_or_link_change_in_its_first_minute() {
        let reg = RoomRegistry::new();
        let r = restored(&reg, 1_000);
        let t = Instant::now();
        let m = connect(&r);
        let other = connect(&r);
        let none = Bytes::new();
        let frame = Bytes::from(vec![0u8; 40]);
        let verifier = crate::heimdall::verifier::hash_auth_key(&[0xB2; 32]);
        let target = Some(Target { peer_id: [9; 16], key_digest: [9; 32] });
        let voters = vec![(m, vec![1u8; 32]), (other, vec![1u8; 32])];
        let rr = ReRoot { at_epoch: 1, root: 0, target, voters, verifier, salt: test_salt(), config_blob: None };

        assert!(!r.note_evict_request_at(m, t + secs(59)), "a request in the first minute is not relayed");
        // What a page is told in its JOIN_ACK covers the whole wait.
        let wait = r.removal_wait_secs_at(t);
        assert!((60..=61).contains(&wait), "{wait}");
        assert_eq!(r.removal_wait_secs_at(t + secs(61)), 0);
        assert_eq!(r.step_epoch(1, t + secs(59), Duration::ZERO, &frame, other, &none), Offer::Advanced, "it held the room's key");
        assert_eq!(r.admit_commit(1, target, &[m, other], &verifier, m, t + secs(59)), Err(Refusal::CarriedOver));
        assert_eq!(r.commit_eviction(&rr, t + secs(59), &frame, m, &none, &none, None), Err(Refusal::CarriedOver));
        assert_eq!(r.commit_eviction(&rr, t + secs(61), &frame, m, &none, &none, None), Err(Refusal::NoOpenRequest));
        assert!(r.note_evict_request_at(m, t + secs(61)));
        r.note_evict_vote(other);
        assert_eq!(r.commit_eviction(&rr, t + secs(62), &frame, m, &none, &none, None), Ok(2));
    }

    /// second audit MR-3. The ticket a commit hands out holds the new link's
    /// verifier and salt, which for a shared room is enough to guess the new
    /// passphrase offline. Only the people who approved are given the new way
    /// in, so only they get the ticket: not a second connection the person
    /// being removed opened under the old link once they saw the vote start.
    #[test]
    fn the_ticket_after_a_commit_goes_to_its_voters_only() {
        const KEY: crate::runar::ticket::RestartKey = crate::runar::ticket::RestartKey([0x42; 32]);
        let reg = RoomRegistry::new();
        let r = restored(&reg, unix_now());
        let t = Instant::now() + CARRY_OVER_WINDOW;
        let (a, _, mut rx_a) = connect_with(&r, 1 << 20);
        let (b, _, mut rx_b) = connect_with(&r, 1 << 20);
        assert!(r.note_evict_request_at(a, t));
        r.note_evict_vote(b);
        let (_late, _, mut rx_late) = connect_with(&r, 1 << 20);
        let voters = vec![(a, vec![1u8; 32]), (b, vec![1u8; 32])];
        let verifier = crate::heimdall::verifier::hash_auth_key(&[0xB2; 32]);
        let rr = ReRoot { at_epoch: 0, root: 0, target: None, voters, verifier, salt: test_salt(), config_blob: None };
        let mut commit = vec![0x52, 0x55, 1, crate::bifrost::frame::FT_EVICT_COMMIT];
        commit.extend_from_slice(&[0; 40]);
        let none = Bytes::new();
        assert_eq!(r.commit_eviction(&rr, t, &Bytes::from(commit), a, &none, &none, Some(&KEY)), Ok(1));
        let types = |rx: &mut mpsc::Receiver<Bytes>| {
            let mut got = Vec::new();
            while let Ok(f) = rx.try_recv() {
                got.push(f[3]);
            }
            got
        };
        use crate::bifrost::frame::{FT_ERROR, FT_EVICT_COMMIT, FT_RESTART_TICKET};
        assert_eq!(types(&mut rx_a), [FT_EVICT_COMMIT, FT_RESTART_TICKET]);
        assert_eq!(types(&mut rx_b), [FT_EVICT_COMMIT, FT_RESTART_TICKET]);
        assert_eq!(types(&mut rx_late), [FT_ERROR], "someone who was not asked was handed the ticket, or the commit");
        // Nor when the server stops: the ticket is the same secret then.
        assert_eq!(r.ticket_holders().len(), 2, "the handover would tell someone who was not asked");
        r.remove_peer(&b);
        let (_new, _, _rx_new) = connect_with(&r, 1 << 20);
        assert_eq!(r.ticket_holders().len(), 2, "whoever joins with the new link has it");
    }

    /// second audit MR-4. A shared room is shredded and its name used again
    /// for a new room, and the server stops twice inside ten minutes. The old
    /// room's ticket brought it back first and held the name, and everyone
    /// from the new room was told the name was taken and their room was gone.
    /// The later ticket now has the name, and the room it takes it from ends.
    #[test]
    fn a_newer_ticket_takes_a_shared_name_from_a_stale_room() {
        let reg = RoomRegistry::new();
        let (stale_id, id) = ([0x72; 16], [0x73; 16]);
        let Ok(RestoreOutcome::Restored(stale)) = restore_as(&reg, stale_id, Some("team-notes"), 1_000) else {
            panic!("restored")
        };
        let (_, dropped, _rx) = connect_with(&stale, 1 << 20);
        let Ok(RestoreOutcome::Restored(room)) = restore_as(&reg, id, Some("team-notes"), 2_000) else {
            panic!("the room that held the name at the last stop was refused it")
        };
        assert!(std::sync::Arc::ptr_eq(&reg.resolve_name("team-notes").unwrap().1, &room));
        // The stale room is over: out of the registry, its connection closed
        // as a restart, and its ticket refused from here on.
        assert!(reg.get(&stale_id).is_none());
        assert!(stale.is_replaced() && dropped.is_set());
        assert_eq!(reg.room_count(), 1);
        assert_eq!(restore_as(&reg, stale_id, Some("team-notes"), 1_000).err(), Some(RestoreError::Retired));
        // The other way round the older ticket is the one refused, and what
        // it finds is left alone.
        assert_eq!(restore_as(&reg, [0x74; 16], Some("team-notes"), 1_500).err(), Some(RestoreError::NameTaken));
        assert_eq!(restore_as(&reg, [0x74; 16], Some("team-notes"), 2_000).err(), Some(RestoreError::NameTaken));
        assert!(std::sync::Arc::ptr_eq(&reg.get(&id).unwrap(), &room) && !room.is_replaced());
    }

    /// A room made in this process keeps its name against any ticket, and a
    /// ticket that will not be honoured anyway takes nobody's name.
    #[test]
    fn a_ticket_takes_no_name_from_a_room_made_here_or_for_a_room_that_ended_here() {
        let reg = RoomRegistry::new();
        let (made_here, _) = reg
            .create_named("our-plan", false, Ttl::default(), false, [1u8; 32], 65536, 3, 1, test_salt(), None, 1 << 20, 5, 32)
            .unwrap();
        assert_eq!(restore_as(&reg, ID, Some("our-plan"), 5_000).err(), Some(RestoreError::NameTaken));
        assert!(!made_here.is_replaced());
        assert!(reg.resolve_name("our-plan").is_some());

        assert!(restore_as(&reg, ID, Some("team-notes"), 3_000).is_ok());
        reg.remove_room(&ID).unwrap();
        let Ok(RestoreOutcome::Restored(holder)) = restore_as(&reg, [0x75; 16], Some("team-notes"), 1_000) else {
            panic!("restored")
        };
        assert_eq!(restore_as(&reg, ID, Some("team-notes"), 3_000).err(), Some(RestoreError::Retired));
        assert!(!holder.is_replaced(), "a refused ticket ended the room that holds its name");
    }

    /// Several tickets for one name at once, each for a room of its own: the
    /// newest has the name when they are done, and no other room is left.
    #[test]
    fn tickets_racing_for_one_name_leave_the_newest_with_it() {
        for _ in 0..200 {
            let reg = std::sync::Arc::new(RoomRegistry::with_capacity(64));
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
            let racers: Vec<_> = (1..=4u8)
                .map(|n| {
                    let (reg, barrier) = (reg.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        let _ = restore_as(&reg, [n; 16], Some("team-notes"), 1_000 * u64::from(n));
                    })
                })
                .collect();
            for r in racers {
                r.join().unwrap();
            }
            assert_eq!(reg.resolve_name("team-notes").map(|(_, r)| r.id), Some([4; 16]));
            assert_eq!(reg.room_count(), 1);
        }
    }
}
