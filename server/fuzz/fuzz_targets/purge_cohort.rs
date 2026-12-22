#![no_main]
//! The purge cohort and its deferral (PROTOCOL.md amendment A), driven
//! through a room's public calls under arbitrary event sequences and an
//! arbitrary clock (`runar::room::fuzz_clock`): joins (some refused for a
//! full room), leaves, connections the room drops for a full or closed queue
//! and whose sockets end later, shred requests, edits, acks under a handful
//! of request ids (and invalid ones, and enough to fill the ledger), the
//! timers that settle a deferred purge, restart tickets that replace the room
//! under the same id, and purges.
//!
//! Each time the room says a purge may go ahead, it is checked against a
//! model that only ever knows less than the room does, so a failure is a
//! real breach and never a modelling artefact:
//! - P1, no unacked cohort member present: everyone connected now who was
//!   connected at the first ack of the request, and at the latest shred
//!   request before it if that was within its 180 s window, has acked it;
//! - P2, the departure window: nobody who had acked nothing has left in the
//!   last 30 s, a full room has not turned away a key holder in that time
//!   while the window was open, and no connection the room dropped before it
//!   acked is still closing;
//! - P3, once deferred, everyone: a request the room put off (`Deferred`),
//!   or whose first ack found no valid shred request to say who the vote
//!   reached, completes only once everyone connected has acked it, while the
//!   model's copy of the ledger is sure the set was not dropped and recreated
//!   since;
//! - P4, the promise behind the others, asked with no regard for how the room
//!   keeps it: whoever is connected and has not acked when a room is purged
//!   joined after a shred request, relayed when nobody had just left. P1 to
//!   P3 were written from the mechanism, and let through two acks 30 seconds
//!   apart around a member's reconnect (second audit, MP-1);
//! - a room a ticket brings back counts as one everybody has just left until
//!   it is a minute old (MP-2): the model starts there too;
//! - exactness: a purge is carried out only on the room it was decided in,
//!   and only while the registry still holds that very room: a deferred
//!   purge whose room a newer ticket replaced ends nothing, and the room that
//!   replaced it is left as it was.
//!
//! Also: a deferral is for more than nothing and at most 30 s, an ack under
//! an empty or overlong id or from a connection not in the room is never
//! more than pending, and nothing panics or deadlocks.
use libfuzzer_sys::fuzz_target;
use runa_server::bytes::Bytes;
use runa_server::runar::room::{
    test_salt, fuzz_clock, DropFlag, PeerTx, PurgeAckStatus, RestoreOutcome, Room, RoomRegistry, Ttl, TtlKind,
};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

const GRACE: Duration = Duration::from_secs(30);
const ACK_TTL: Duration = Duration::from_secs(30);
const REQUEST_WINDOW: Duration = Duration::from_secs(180);
/// How long a room a ticket brought back waits for its members.
const CARRY_OVER: Duration = Duration::from_secs(60);
const MAX_IDS: usize = 16;
const ROOM_ID: [u8; 16] = [9; 16];

type Id = [u8; 16];

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        match self.0.split_first() {
            Some((&b, rest)) => {
                self.0 = rest;
                b
            }
            None => 0,
        }
    }
}

/// `purge_room` awaits nothing that can be pending; poll it once.
fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("purge_room waited on something"),
    }
}

struct Peer {
    id: Id,
    flag: DropFlag,
    /// The receiving end, kept while the socket is "open".
    rx: Option<tokio::sync::mpsc::Receiver<Bytes>>,
    ended: bool,
}

/// The model's copy of one entry of the room's purge-ack ledger.
struct MSet {
    opened: Duration,
    scheduled: bool,
    held: bool,
    acks: HashSet<Id>,
}

/// What the model knows about the room it is watching. Built afresh for
/// each room a ticket brings back.
#[derive(Default)]
struct Model {
    /// Counts joins and requests, so one can be told to come after another
    /// at the same reading of the clock.
    order: u64,
    joined: HashMap<Id, u64>,
    /// The earliest shred request relayed with no departure window open.
    sound_request: Option<u64>,
    acked_any: HashSet<Id>,
    /// Every ack ever counted, by request id.
    acks_ever: HashMap<String, HashSet<Id>>,
    /// The first counted ack of each request id: when, who was connected,
    /// and who was connected at the latest request in its window.
    first_ack: HashMap<String, (Duration, HashSet<Id>, Option<HashSet<Id>>)>,
    /// The latest relayed shred request: when, who was connected after it,
    /// and whether a departure window was open then.
    request: Option<(Duration, HashSet<Id>, bool)>,
    last_departure: Option<Duration>,
    departing: HashSet<Id>,
    ledger: HashMap<String, MSet>,
    /// The ledger copy may differ from the room's (a tie in which set is
    /// oldest); P3 is no longer checked.
    ledger_unsure: bool,
}

impl Model {
    /// A room a ticket brings back at `t`: everyone it had is out, and they
    /// count as having just left until the room is `CARRY_OVER` old.
    fn carried_over(t: Duration) -> Model {
        Model { last_departure: Some(t + (CARRY_OVER - GRACE)), ..Model::default() }
    }

    fn next(&mut self) -> u64 {
        self.order += 1;
        self.order
    }

    /// Whether the latest request still says who a set opened at `t` waits
    /// for: it is recent, nobody had just left, and everyone it reached is
    /// still here.
    fn request_decides(&self, connected: &HashSet<Id>, t: Duration) -> bool {
        self.request.as_ref().is_some_and(|(rt, reached, voided)| {
            !voided && !reached.is_empty() && t.saturating_sub(*rt) < REQUEST_WINDOW && reached.is_subset(connected)
        })
    }

    fn window_open(&self, t: Duration) -> bool {
        !self.departing.is_empty() || self.last_departure.is_some_and(|d| t.saturating_sub(d) < GRACE)
    }

    /// Connections that have left the list since `before`: `why_dropped`
    /// for a drop by the room, else the socket's own end.
    fn departed(&mut self, gone: &[Id], dropped: bool, t: Duration) {
        for id in gone {
            if !self.acked_any.contains(id) {
                self.last_departure = Some(self.last_departure.map_or(t, |d| d.max(t)));
                if dropped {
                    self.departing.insert(*id);
                }
            }
        }
    }

    fn check_allacked(&self, id: &str, connected: &HashSet<Id>, t: Duration) {
        let empty = HashSet::new();
        let acked = self.acks_ever.get(id).unwrap_or(&empty);
        // P1
        let (t0, at_first, at_request) = self.first_ack.get(id).expect("purged with no ack the model counted");
        for p in connected {
            let in_cohort = at_first.contains(p) && at_request.as_ref().is_none_or(|r| r.contains(p));
            assert!(
                !in_cohort || acked.contains(p),
                "P1: purge of {id:?} at {t:?} while a cohort member (first ack at {t0:?}) has not acked",
            );
        }
        // P2
        assert!(self.departing.is_empty(), "P2: purge of {id:?} while a dropped member is still closing");
        if let Some(d) = self.last_departure {
            assert!(t.saturating_sub(d) >= GRACE, "P2: purge of {id:?} at {t:?}, {:?} after a departure", t.saturating_sub(d));
        }
        // P3
        if !self.ledger_unsure {
            if let Some(set) = self.ledger.get(id) {
                if set.held {
                    assert!(connected.is_subset(&set.acks), "P3: a held purge of {id:?} completed without everyone");
                }
            }
        }
        // P4
        for p in connected.difference(acked) {
            assert!(
                self.sound_request.is_some_and(|r| r < self.joined[p]),
                "P4: purge of {id:?} at {t:?} with someone connected who never agreed and could have been asked",
            );
        }
    }
}

struct World<'r> {
    reg: &'r RoomRegistry,
    t0: Instant,
    clock: Duration,
    room: Arc<Room>,
    /// Whether `room` has been purged.
    purged: bool,
    issued: u64,
    max_peers: usize,
    peers: Vec<Peer>,
    model: Model,
    /// Rooms a newer ticket replaced.
    old: Vec<Arc<Room>>,
    /// Deferred purges: the room they were decided in, the id, when due.
    timers: Vec<(Arc<Room>, String, Duration)>,
}

impl World<'_> {
    fn now(&self) -> Duration {
        fuzz_clock::set(Some(self.t0 + self.clock));
        self.clock
    }

    fn connected(&self) -> HashSet<Id> {
        self.room.roster().into_iter().map(|e| e.peer_id).collect()
    }

    fn restore(&mut self, issued: u64) -> Result<RestoreOutcome, runa_server::runar::room::RestoreError> {
        self.reg.restore(
            ROOM_ID,
            None,
            1_800_000_000,
            Ttl { kind: TtlKind::None, secs: 0 },
            0,
            false,
            [2; 32],
            65536,
            3,
            1,
            test_salt(),
            None,
            1 << 20,
            1000,
            self.max_peers,
            0,
            0,
            issued,
            // Tickets here differ by their second alone, which ranks them
            // as `issued` does: nothing in this target issues a ticket from
            // a live room, so no `seq` is ever needed.
            0,
        )
    }

    /// A room a ticket brought back is now the one being watched.
    fn watch(&mut self, room: Arc<Room>, issued: u64) {
        self.room = room;
        self.issued = issued;
        self.purged = false;
        self.peers.clear();
        self.model = Model::carried_over(self.clock);
    }

    /// Carry out a purge the room in `room` decided, as `bifrost` does.
    fn purge(&mut self, room: &Arc<Room>) {
        let current = self.reg.get(&ROOM_ID);
        let ours = current.as_ref().is_some_and(|c| Arc::ptr_eq(c, room));
        // A room everyone has left is Draining, and is purged like any other.
        let live = |r: &Room| {
            matches!(r.current_state(), runa_server::runar::room::RoomState::Active | runa_server::runar::room::RoomState::Draining)
        };
        let was_live = live(room);
        let done = block_on(runa_server::surtr::purge::purge_room(self.reg, room, "fuzz"));
        assert_eq!(done, ours && was_live, "purge_room ended a room that was not the registry's, or refused its own");
        match (done, current) {
            (true, _) => {
                assert!(self.reg.get(&ROOM_ID).is_none(), "a purged room is still in the registry");
                if Arc::ptr_eq(room, &self.room) {
                    self.purged = true;
                }
            }
            (false, Some(c)) => {
                let after = self.reg.get(&ROOM_ID).expect("a refused purge took the room out");
                assert!(Arc::ptr_eq(&after, &c), "a refused purge changed which room the registry holds");
                if !Arc::ptr_eq(&c, room) {
                    assert!(live(&c), "the room that replaced this one was touched");
                }
            }
            (false, None) => {}
        }
    }

    fn outcome(&mut self, room: Arc<Room>, id: &str, status: PurgeAckStatus, t: Duration) {
        let watched = Arc::ptr_eq(&room, &self.room);
        match status {
            PurgeAckStatus::Pending => {}
            PurgeAckStatus::Deferred(got, after) => {
                assert_eq!(got, id);
                assert!(after > Duration::ZERO && after <= GRACE, "deferred for {after:?}");
                if watched {
                    if let Some(set) = self.model.ledger.get_mut(id) {
                        set.scheduled = true;
                        set.held = true;
                    }
                }
                self.timers.push((room, id.to_string(), t + after));
            }
            PurgeAckStatus::AllAcked(got) => {
                assert_eq!(got, id);
                if watched {
                    let connected = self.connected();
                    self.model.check_allacked(id, &connected, t);
                }
                self.purge(&room);
            }
        }
    }

    /// An ack from peer `k` under `id`.
    fn ack(&mut self, id: &str, k: usize) {
        let t = self.now();
        let pid = self.peers.get(k).map_or([0xee; 16], |p| p.id);
        let live = self.room.is_live(&pid);
        let valid = !id.is_empty() && id.len() <= 128;
        let connected = self.connected();
        let mut refused = false;
        if valid && live {
            let m = &mut self.model;
            m.acked_any.insert(pid);
            m.acks_ever.entry(id.to_string()).or_default().insert(pid);
            let at_request = m.request.as_ref().filter(|(rt, _, _)| t.saturating_sub(*rt) < REQUEST_WINDOW).map(|(_, c, _)| c.clone());
            m.first_ack.entry(id.to_string()).or_insert_with(|| (t, connected.clone(), at_request));
            // The ledger, as `note_purge_ack_at` keeps it.
            m.ledger.retain(|_, s| s.scheduled || t.saturating_sub(s.opened) < ACK_TTL);
            if !m.ledger.contains_key(id) && m.ledger.len() >= MAX_IDS {
                let unscheduled: Vec<(&String, Duration)> =
                    m.ledger.iter().filter(|(_, s)| !s.scheduled).map(|(k, s)| (k, s.opened)).collect();
                match unscheduled.iter().map(|(_, o)| *o).min() {
                    None => refused = true,
                    Some(oldest) => {
                        let tied: Vec<String> =
                            unscheduled.iter().filter(|(_, o)| *o == oldest).map(|(k, _)| (*k).clone()).collect();
                        if tied.len() > 1 {
                            m.ledger_unsure = true;
                        }
                        m.ledger.remove(&tied[0]);
                    }
                }
            }
            if !refused {
                let held = !m.request_decides(&connected, t);
                m.ledger
                    .entry(id.to_string())
                    .or_insert_with(|| MSet { opened: t, scheduled: false, held, acks: HashSet::new() })
                    .acks
                    .insert(pid);
            }
        }
        let status = self.room.note_purge_ack(id, pid);
        if !valid || !live || refused {
            assert_eq!(status, PurgeAckStatus::Pending, "an ack that cannot count counted");
        }
        let room = self.room.clone();
        self.outcome(room, id, status, t);
    }

    /// Connections the room has dropped since `before`.
    fn note_drops(&mut self, before: &HashSet<Id>, t: Duration) {
        let after = self.connected();
        let gone: Vec<Id> = before.difference(&after).copied().collect();
        self.model.departed(&gone, true, t);
    }
}

fn request_id(b: u8) -> String {
    match b % 32 {
        0 => String::new(),
        1 => "x".repeat(129),
        n @ 2..=7 => format!("vote-{n}"),
        n => format!("stray-{n}"),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let max_peers = 2 + usize::from(input.byte() % 5);
    let reg = RoomRegistry::with_limits(8, 1 << 24);
    let t0 = Instant::now();
    fuzz_clock::set(Some(t0));
    let first = match reg.restore(
        ROOM_ID, None, 1_800_000_000, Ttl { kind: TtlKind::None, secs: 0 }, 0, false, [2; 32], 65536, 3, 1, test_salt(),
        None, 1 << 20, 1000, max_peers, 0, 0, 1, 0,
    ) {
        Ok(RestoreOutcome::Restored(r)) => r,
        _ => panic!("the first restore failed"),
    };
    let mut w = World {
        reg: &reg,
        t0,
        clock: Duration::ZERO,
        room: first,
        purged: false,
        issued: 1,
        max_peers,
        peers: Vec::new(),
        model: Model::carried_over(Duration::ZERO),
        old: Vec::new(),
        timers: Vec::new(),
    };

    let mut ops = 0;
    while !input.0.is_empty() {
        ops += 1;
        if ops > 250 {
            break;
        }
        let op = input.byte();
        let arg = input.byte();
        let t = w.now();
        match op % 12 {
            0 | 1 => {
                // A join: authenticated or not; a fast queue, a slow one
                // that fills after a frame or two, or one whose socket has
                // already gone.
                let (tx, rx) = tokio::sync::mpsc::channel(256);
                let max_bytes = if arg & 3 == 0 { 300 } else { 1 << 20 };
                let ptx = PeerTx::new(tx, max_bytes);
                let flag = ptx.drop_flag();
                let window = w.model.window_open(t);
                let full = w.room.peer_count() >= w.max_peers;
                let res = if arg & 4 == 0 { w.room.join(0, None, None, ptx).map(|(e, _)| e) } else { w.room.add_peer(None, None, ptx) };
                match res {
                    Ok(e) => {
                        let order = w.model.next();
                        w.model.joined.insert(e.peer_id, order);
                        let rx = if arg & 0x18 == 0x18 { None } else { Some(rx) };
                        w.peers.push(Peer { id: e.peer_id, flag, rx, ended: false });
                    }
                    Err(_) => {
                        if full && arg & 4 == 0 && window {
                            // Turned away from a full room with the key, while
                            // a departure still counted: the window stays open.
                            w.model.last_departure = Some(w.model.last_departure.map_or(t, |d| d.max(t)));
                        }
                    }
                }
            }
            2 => {
                // A socket ends: the connection leaves the list if it was
                // still there, and stops counting as departing if the room
                // had dropped it.
                if w.peers.is_empty() {
                    continue;
                }
                let k = usize::from(arg) % w.peers.len();
                if w.peers[k].ended {
                    continue;
                }
                let id = w.peers[k].id;
                let was_live = w.room.is_live(&id);
                w.room.remove_peer(&id);
                w.room.connection_ended(&w.peers[k].flag);
                w.peers[k].ended = true;
                w.peers[k].rx = None;
                if was_live {
                    w.model.departed(&[id], false, t);
                }
                if w.model.departing.remove(&id) {
                    w.model.last_departure = Some(w.model.last_departure.map_or(t, |d| d.max(t)));
                }
            }
            3 => {
                // A shred request from one of the peers.
                if w.peers.is_empty() {
                    continue;
                }
                let k = usize::from(arg) % w.peers.len();
                let before = w.connected();
                if w.room.relay_shred_request(&Bytes::from(vec![0x20; 100]), w.peers[k].id) {
                    w.note_drops(&before, t);
                    let after = w.connected();
                    let voided = w.model.window_open(t);
                    let order = w.model.next();
                    if !voided && w.model.sound_request.is_none() {
                        w.model.sound_request = Some(order);
                    }
                    w.model.request = Some((t, after, voided));
                } else {
                    assert_eq!(before, w.connected(), "a refused request moved the room");
                }
            }
            4 => {
                // An edit, which fills slow queues and drops them.
                if w.peers.is_empty() {
                    continue;
                }
                let k = usize::from(arg) % w.peers.len();
                let before = w.connected();
                let _ = w.room.append_update(&Bytes::from(vec![0x10; 100]), w.peers[k].id, 0);
                w.note_drops(&before, t);
            }
            5..=7 => {
                let id = request_id(arg);
                let k = usize::from(input.byte());
                let k = if w.peers.is_empty() { 0 } else { k % w.peers.len() };
                w.ack(&id, k);
            }
            8 => {
                // The clock: up to about a minute, or up to about four.
                w.clock += if arg & 0x80 == 0 {
                    Duration::from_millis(u64::from(arg) * 500)
                } else {
                    Duration::from_secs(u64::from(arg & 0x7f) * 2)
                };
            }
            9 => {
                // Every timer that is due fires.
                let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut w.timers).into_iter().partition(|(_, _, at)| *at <= t);
                w.timers = later;
                for (room, id, _) in due {
                    let watched = Arc::ptr_eq(&room, &w.room);
                    if watched {
                        if let Some(set) = w.model.ledger.get_mut(&id) {
                            set.scheduled = false;
                            set.opened = t;
                        }
                    }
                    let status = room.settle_purge(&id);
                    w.outcome(room, &id, status, t);
                }
            }
            10 => {
                // A restart ticket for the room arrives: older, the same, or
                // newer than the one it was brought back from.
                let issued = match arg % 3 {
                    0 => w.issued.saturating_sub(1).max(1),
                    1 => w.issued,
                    _ => w.issued + 1,
                };
                let before = w.room.clone();
                match w.restore(issued) {
                    Ok(RestoreOutcome::Replaced(new)) => {
                        assert!(!w.purged && issued > w.issued, "a ticket replaced a room it should not have");
                        assert!(before.is_replaced());
                        assert_eq!(before.peer_count(), 0, "a replaced room kept its connections");
                        w.old.push(before);
                        w.watch(new, issued);
                    }
                    Ok(RestoreOutcome::Restored(new)) => {
                        assert!(w.purged && issued > w.issued, "a ticket restored a room that was live or older");
                        w.watch(new, issued);
                    }
                    Ok(RestoreOutcome::AlreadyLive) => {
                        assert!(!w.purged && issued <= w.issued, "a newer ticket did not replace the room");
                    }
                    Err(e) => {
                        assert!(w.purged && issued <= w.issued, "a ticket was refused: {e:?}");
                    }
                }
            }
            _ => {
                // Whatever still holds a replaced room tries to purge it.
                if !w.old.is_empty() {
                    let old = w.old[usize::from(arg) % w.old.len()].clone();
                    w.purge(&old);
                }
            }
        }
    }
    fuzz_clock::set(None);
});
