//! One room's inbound allowance, shared by all of its connections.
//!
//! The server drops a peer whose outbound queue is full, because a peer that
//! cannot keep up with what it must be sent (edits, snapshots, removal and
//! key frames) would otherwise be silently desynchronised. Every connection
//! has its own inbound limit (`bifrost::ConnLimits`), and a room takes up to
//! `max_peers_per_room` connections, so before this budget one member with
//! extra connections could send that many times one connection's burst into
//! the room at once. Everything sent to a room is copied into every other
//! member's queue, so the extra connections filled a slower member's queue
//! and the server dropped that member. Once someone is out of the room, the
//! rules that ask "who is present" (a shred's cohort, a removal's cohort) no
//! longer ask them.
//!
//! This budget is what the whole room may send, whoever sends it, so extra
//! connections buy no extra flood. It refuses by holding a frame back, never
//! by closing a connection: a member cannot see what the others send, so it
//! cannot pace itself to the room's budget, and closing whoever happened to
//! find it empty would let one flooder get honest writers closed. A held
//! frame stays in the connection's reader, which stops reading that socket
//! until the room can take it, so the sender's own TCP window pushes back.
//!
//! Which frame goes next is decided by weighted fair queueing on two
//! levels: client addresses take turns, and within an address its
//! connections take turns. Each frame gets a finishing tag: where its
//! address's (or connection's) previous frame finished, or the virtual time
//! when it started waiting if that is later, plus its cost. The virtual time
//! is how far a fluid, perfectly fair server would have got: it moves on by
//! each frame's cost divided by the number of addresses (or, within an
//! address, connections) that had something waiting. Frames go in order of
//! their finishing tags. A frame passes once the bucket holds enough for it
//! and for every frame ahead of it, so nobody can spend tokens a frame ahead
//! of it has claimed.
//!
//! So bytes are shared evenly between the addresses that keep something
//! waiting, and evenly between one address's connections: thirty-one
//! connections from one address get one address's share between them. A
//! small frame from someone who has sent little lately finishes early and
//! goes next, whatever size the flood's frames are (flood review 2, R1).
//!
//! A frame's start is worked out once, when it starts waiting. It used to be
//! worked out again from the current virtual time every time it asked, so a
//! large frame's tag slid back as fast as others were served: against 31
//! addresses sending small frames a 1 MiB frame waited about 16 minutes, and
//! one address reconnecting a few times a second held it for good, because an
//! address was forgotten with its last connection (second audit, MF-1). A
//! page gives a held frame up after two minutes and comes back as a newcomer
//! to every vote. An address is now remembered until the virtual time has
//! passed its last frame, which is when remembering it stops making a
//! difference.
//!
//! Shares alone still give no bound a room can promise: a member sharing an
//! address with sixteen flooding connections, against fifteen more flooding
//! addresses, has a sixteenth of a sixteenth. So a frame that has waited
//! `AGED` goes by age instead. It waits for the aged frames older than it and
//! for nothing else, and the others may only spend what the aged ones have
//! earned them, one byte for every three (`credit`). A connection has one
//! frame waiting at a time, so at most one from each can be older.
//!
//! What a frame claims, it can also waste: with the bucket full enough and its
//! connection busy writing to a client that is not reading, it holds everyone
//! behind it for nothing. Each aged frame may do that for `STALL` in all, over
//! its whole life, after which nobody waits for it any more. (Counted again
//! from each time it asked, thirty stalled connections taking turns held a
//! frame for minutes; review of the first fix, AB-1.) Together: no frame whose
//! connection keeps asking waits longer than `longest_wait`, whatever the
//! others do. `Config::settle` keeps that under the page's allowance.
//!
//! Sharing by address has a price: someone typing at the same address as a
//! flooder shares its debt too, and their edits waited half a minute. So each
//! connection also has a small allowance of its own (`LIGHT_PART` of the
//! room's rate, saved up to four seconds of it), and a frame it covers goes as
//! soon as the bucket can pay, past every line. It is enough for typing and
//! votes, and thirty-two connections using all of it take an eighth of the
//! room. A connection starts with none, and earns none while it waits to be let
//! in, so neither coming back nor crowding the door buys anything (the room
//! bounds its members, and nothing bounds how many wait to join).
//!
//! The address is the client pseudonym the rate limiters use (an IPv6 client
//! counts by its /64). A visitor over Tor arrives with a pseudonym per
//! circuit, so an onion flooder with many circuits gets a share per circuit,
//! as every connection did before; weighting by address never gives anyone
//! less than one connection's share, it only stops one address from buying
//! more by opening more connections.
//!
//! Among the frames that are not aged, one whose connection has not asked
//! again for `PRESENT_FOR` is passed over until it does (its connection is
//! busy writing to a slow socket, say).
//!
//! The lock here is a leaf: taken alone, never while any of the room's locks
//! are held, like the room's auth limiter.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The longest a held frame waits before its connection asks again. Who is
/// waiting changes while it waits, and so does its place.
const MAX_WAIT: Duration = Duration::from_millis(250);

/// The shortest wait, so a refusal never turns into a busy loop.
const MIN_WAIT: Duration = Duration::from_millis(1);

/// A waiting frame whose connection has not asked for this long is passed
/// over until it asks again. Twice `MAX_WAIT`, so a connection that asks on
/// time is never passed over.
const PRESENT_FOR: Duration = Duration::from_millis(500);

/// How long a frame waits its fair turn before it goes by age instead.
pub const AGED: Duration = Duration::from_secs(10);

/// How long in all an aged frame may hold up the ones behind it while the
/// bucket could pay for it and its connection does not ask.
const STALL: Duration = Duration::from_millis(500);

/// While an aged frame waits, the others get one byte for every three the
/// aged ones do, so a typed edit still goes after at most about one frame.
const AGED_SHARE: f64 = 3.0;

/// What the others may send before the first aged frame has earned them
/// anything: a few edits, votes and joins.
const FIRST_CREDIT: f64 = 16.0 * 1024.0;

/// Each connection's own allowance, as a part of the room's rate, and how many
/// seconds of it can be saved up.
const LIGHT_PART: f64 = 1.0 / 256.0;
const LIGHT_SAVED: f64 = 4.0;

/// Addresses remembered after their last connection has gone. One is dropped
/// as soon as it stops mattering, so this is only reached by a client with
/// more addresses than it, all of which have just sent.
const GONE_KEPT: usize = 256;

/// The longest a frame can wait in a room of `peers` connections whose
/// largest frame costs `cost` bytes, at `rate` bytes a second, as long as its
/// own connection keeps asking: `AGED`, then one frame from every connection
/// and the others' part beside them, and `STALL` for each that wastes its
/// turn, all while every connection spends its own allowance too. One more of
/// each allows for the frame's own cost and for the wait between two asks.
pub fn longest_wait(peers: usize, cost: usize, rate: u64) -> Duration {
    // The bucket never fills slower than this for the lines; past 128
    // connections the allowances would take over half of it, and `Config`
    // has made such a room smaller long before.
    let left = (1.0 - peers as f64 * LIGHT_PART).max(0.5);
    let turn = cost as f64 / rate.max(1) as f64 * (1.0 + 1.0 / AGED_SHARE) / left + STALL.as_secs_f64();
    AGED + Duration::from_secs_f64((peers as f64 + 1.0) * turn)
}

struct Waiting {
    flow: u64,
    address: String,
    /// Its finishing tag among its own address's frames.
    finish: f64,
    /// Where its address may start in the room's line: the later of where the
    /// address's last frame had finished and the virtual time, when this frame
    /// started waiting.
    start: f64,
    /// The order frames first asked in.
    seq: u64,
    cost: f64,
    since: Instant,
    asked: Instant,
    /// How long it has held others up for nothing (`STALL`).
    stalled: Duration,
}

impl Waiting {
    /// Whether frames younger than this one wait for it by age.
    fn claims(&self, now: Instant) -> bool {
        now.duration_since(self.since) >= AGED && self.stalled < STALL
    }
}

/// One client address's place in its room's line.
struct Address {
    /// Connections from it in the room.
    connections: usize,
    /// Where its latest frame finished, in the room's line.
    finish: f64,
    /// The virtual time among its own connections.
    clock: f64,
}

struct State {
    tokens: f64,
    last: Instant,
    /// The room's virtual time.
    clock: f64,
    /// What frames that are not aged may still send while one that is waits.
    credit: f64,
    /// At most one frame per connection.
    waiting: Vec<Waiting>,
    addresses: HashMap<String, Address>,
    next_flow: u64,
    next_seq: u64,
}

pub struct RoomBudget {
    state: Mutex<State>,
    rate: f64,
    capacity: f64,
    /// How many frames had to wait. Counted for tests and logs only.
    waits: AtomicU64,
}

/// One connection's place in its room's budget. Counts the connection
/// toward its address while it lives, and takes back its waiting frame, if
/// any, when it goes.
pub struct Flow<'a> {
    budget: &'a RoomBudget,
    id: u64,
    address: String,
    /// Where this connection's latest frame finished, among its address's.
    finish: f64,
    /// What is left of its own allowance, and since when.
    light: f64,
    light_at: Option<Instant>,
    /// Whether the connection is in the room. One still waiting for its join
    /// to be paid for has no allowance of its own: nothing bounds how many of
    /// those there are.
    member: bool,
}

impl Flow<'_> {
    /// The room has taken this connection in: its own allowance starts now.
    pub fn let_in(&mut self) {
        self.member = true;
    }
}

impl Drop for Flow<'_> {
    fn drop(&mut self) {
        let mut s = self.budget.state.lock().unwrap();
        s.waiting.retain(|w| w.flow != self.id);
        if let Some(a) = s.addresses.get_mut(&self.address) {
            a.connections -= 1;
        }
        s.forget_gone();
    }
}

impl State {
    /// Move to `now`: refill the bucket, and count the time the oldest
    /// claiming frames have wasted since the last look. The bucket could pay
    /// for such a frame and it was not taken, so nobody behind it could go.
    /// One that has used up its `STALL` stops claiming, and what is left of
    /// the time falls to the next.
    fn advance(&mut self, now: Instant, rate: f64, capacity: f64) {
        let mut from = 0.0;
        let elapsed = now.duration_since(self.last).as_secs_f64();
        let mut claiming: Vec<usize> = (0..self.waiting.len()).filter(|i| self.waiting[*i].claims(now)).collect();
        claiming.sort_by_key(|i| self.waiting[*i].seq);
        for i in claiming {
            let w = &mut self.waiting[i];
            from = f64::max(from, (w.cost - self.tokens) / rate);
            if from >= elapsed {
                break;
            }
            let wasted = Duration::from_secs_f64(elapsed - from).min(STALL - w.stalled);
            w.stalled += wasted;
            from += wasted.as_secs_f64();
        }
        self.tokens = (self.tokens + elapsed * rate).min(capacity);
        self.last = now;
    }

    /// Drop every address that has no connection and whose last frame the
    /// virtual time has passed: coming back, it would start from the virtual
    /// time either way.
    fn forget_gone(&mut self) {
        let clock = self.clock;
        self.addresses.retain(|_, a| a.connections > 0 || a.finish > clock);
        while self.addresses.values().filter(|a| a.connections == 0).count() > GONE_KEPT {
            let least = self
                .addresses
                .iter()
                .filter(|(_, a)| a.connections == 0)
                .min_by(|a, b| a.1.finish.total_cmp(&b.1.finish))
                .map(|(k, _)| k.clone());
            match least {
                Some(k) => self.addresses.remove(&k),
                None => return,
            };
        }
    }

    /// The shares' line as it stands, as (flow, finishing tag, cost): every
    /// frame that is not claiming by age, is waiting and still asked for, plus
    /// `extra` (a frame asking for the first time). Within an address, frames
    /// go in the order of their tags among its own, and take the room's tags
    /// one after the other from where the address's last frame finished, none
    /// starting before it was there.
    fn shares(&self, now: Instant, extra: Option<&Waiting>) -> Vec<(u64, f64, f64)> {
        let mut present: Vec<&Waiting> = self
            .waiting
            .iter()
            .filter(|w| !w.claims(now) && now.duration_since(w.asked) <= PRESENT_FOR)
            .chain(extra)
            .collect();
        present.sort_by(|a, b| {
            a.address.cmp(&b.address).then(a.finish.total_cmp(&b.finish)).then(a.cost.total_cmp(&b.cost)).then(a.seq.cmp(&b.seq))
        });
        let mut line: Vec<(u64, f64, f64, u64)> = Vec::with_capacity(present.len());
        let mut at: (Option<&String>, f64) = (None, 0.0);
        for w in &present {
            if at.0 != Some(&w.address) {
                at = (Some(&w.address), self.addresses.get(&w.address).map_or(0.0, |a| a.finish));
            }
            at.1 = at.1.max(w.start) + w.cost;
            line.push((w.flow, at.1, w.cost, w.seq));
        }
        line.sort_by(|a, b| a.1.total_cmp(&b.1).then(a.2.total_cmp(&b.2)).then(a.3.cmp(&b.3)));
        line.into_iter().map(|(flow, tag, cost, _)| (flow, tag, cost)).collect()
    }
}

impl RoomBudget {
    /// `rate` bytes a second between all of the room's connections, with a
    /// burst of `capacity`. The bucket starts full.
    pub fn new(rate: u64, capacity: u64, now: Instant) -> Self {
        let capacity = capacity.max(1) as f64;
        RoomBudget {
            state: Mutex::new(State {
                tokens: capacity,
                last: now,
                clock: 0.0,
                credit: FIRST_CREDIT,
                waiting: Vec::new(),
                addresses: HashMap::new(),
                next_flow: 0,
                next_seq: 0,
            }),
            rate: rate.max(1) as f64,
            capacity,
            waits: AtomicU64::new(0),
        }
    }

    /// A place for a connection from client `address` (a pseudonym).
    pub fn flow(&self, address: &str) -> Flow<'_> {
        let mut s = self.state.lock().unwrap();
        s.next_flow += 1;
        let id = s.next_flow;
        s.addresses
            .entry(address.to_string())
            .or_insert(Address { connections: 0, finish: 0.0, clock: 0.0 })
            .connections += 1;
        Flow { budget: self, id, address: address.to_string(), finish: 0.0, light: 0.0, light_at: None, member: false }
    }

    /// Spend `cost` for one frame from `flow`. `Err` carries how long to hold
    /// the frame before asking again; nothing was spent, and the frame keeps
    /// its place in line until it passes or the flow ends.
    pub fn take(&self, flow: &mut Flow<'_>, cost: usize, now: Instant) -> Result<(), Duration> {
        let mut s = self.state.lock().unwrap();
        // `now` was read before the lock: a caller that waited for it can
        // hold an earlier instant than the one before it (flood review F5).
        let now = now.max(s.last);
        s.advance(now, self.rate, self.capacity);
        let saved = flow.light_at.map_or(0.0, |t| now.saturating_duration_since(t).as_secs_f64());
        flow.light = (flow.light + saved * self.rate * LIGHT_PART).min(LIGHT_SAVED * self.rate * LIGHT_PART);
        flow.light_at = flow.member.then_some(now);

        let at = s.waiting.iter().position(|w| w.flow == flow.id);
        // On its own allowance: past every line, and out of nobody's share.
        let own = at.map_or((cost as f64).min(self.capacity), |i| s.waiting[i].cost);
        if flow.light >= own && s.tokens >= own {
            flow.light -= own;
            s.tokens -= own;
            if let Some(i) = at {
                s.waiting.swap_remove(i);
            }
            return Ok(());
        }
        let fresh = match at {
            Some(i) => {
                s.waiting[i].asked = now;
                None
            }
            None => {
                let cost = (cost as f64).min(self.capacity);
                let (local, last) = s.addresses.get(&flow.address).map_or((0.0, 0.0), |a| (a.clock, a.finish));
                flow.finish = flow.finish.max(local) + cost;
                s.next_seq += 1;
                Some(Waiting {
                    flow: flow.id,
                    address: flow.address.clone(),
                    finish: flow.finish,
                    start: last.max(s.clock),
                    seq: s.next_seq,
                    cost,
                    since: now,
                    asked: now,
                    stalled: Duration::ZERO,
                })
            }
        };
        let me = at.map_or_else(|| fresh.as_ref().expect("a frame not waiting is fresh"), |i| &s.waiting[i]);
        let (cost, seq, aged) = (me.cost, me.seq, me.claims(now));
        // By age: what the older aged frames and this one need.
        let older: f64 = s.waiting.iter().filter(|w| w.seq < seq && w.claims(now)).map(|w| w.cost).sum();
        let by_age = aged && s.tokens >= older + cost;
        // By its share: what the frames ahead of it there and this one need,
        // and, while anyone waits by age, have been earned. An aged frame
        // still has its share, and takes whichever turn comes first.
        let line = s.shares(now, if aged { Some(me) } else { fresh.as_ref() });
        let mine = line.iter().position(|f| f.0 == flow.id).expect("the asking frame is in line");
        let ahead: f64 = line[..mine].iter().map(|f| f.2).sum();
        let tag = line[mine].1;
        let anyone_aged = s.waiting.iter().any(|w| w.claims(now));
        let earned = !anyone_aged || s.credit >= ahead + cost;
        if by_age || (earned && s.tokens >= ahead + cost) {
            s.tokens -= cost;
            s.credit = if by_age {
                (s.credit + cost / AGED_SHARE).min(self.capacity)
            } else if anyone_aged {
                s.credit - cost
            } else {
                FIRST_CREDIT
            };
            let me = match at {
                Some(i) => s.waiting.swap_remove(i),
                None => fresh.expect("a frame not waiting is fresh"),
            };
            // A frame that went by age took nothing from its address's share:
            // someone typing at the same address does not pay for it. For the
            // others, the virtual times move on as a fluid fair server's
            // would: by this frame's cost over the addresses with something in
            // line, and, within the address, over its connections in line.
            if !by_age {
                let mut addresses: Vec<&str> =
                    s.waiting.iter().map(|w| w.address.as_str()).chain([me.address.as_str()]).collect();
                addresses.sort_unstable();
                addresses.dedup();
                let n = addresses.len().max(1) as f64;
                let local = s.waiting.iter().filter(|w| w.address == me.address).count() + 1;
                s.clock += cost / n;
                if let Some(a) = s.addresses.get_mut(&me.address) {
                    a.finish = tag;
                    a.clock += cost / local as f64;
                }
            }
            return Ok(());
        }
        // When to ask again: when the bucket could pay for it by either turn.
        // On credit it goes once an aged frame has earned it, which only that
        // frame's own turn decides.
        let mut wait = if earned { (ahead + cost - s.tokens) / self.rate } else { MAX_WAIT.as_secs_f64() };
        if aged {
            // The older frames may waste their turns instead of taking them,
            // and this one can then go that much sooner: it asks by then, so
            // that it does not waste its own.
            let wasted: f64 =
                s.waiting.iter().filter(|w| w.seq < seq && w.claims(now)).map(|w| (STALL - w.stalled).as_secs_f64()).sum();
            wait = wait
                .min((older + cost - s.tokens) / self.rate)
                .min(((cost - s.tokens) / self.rate).max(0.0) + wasted);
        }
        // Or when its own allowance will cover it.
        let light = (cost - flow.light) / (self.rate * LIGHT_PART);
        if flow.member && cost <= LIGHT_SAVED * self.rate * LIGHT_PART {
            wait = wait.min(light.max((cost - s.tokens) / self.rate));
        }
        if let Some(w) = fresh {
            s.waiting.push(w);
            self.waits.fetch_add(1, Ordering::Relaxed);
        }
        Err(Duration::from_secs_f64(wait.max(0.0)).clamp(MIN_WAIT, MAX_WAIT))
    }

    /// Take `flow`'s waiting frame, if any, out of line without passing it:
    /// its connection is closing and will never send it.
    pub fn withdraw(&self, flow: &Flow<'_>) {
        self.state.lock().unwrap().waiting.retain(|w| w.flow != flow.id);
    }

    /// How many frames in this room have had to wait.
    pub fn waits(&self) -> u64 {
        self.waits.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: usize = 1024 * 1024;

    fn budget(now: Instant) -> RoomBudget {
        RoomBudget::new(MIB as u64, 2 * MIB as u64, now)
    }

    /// Every frame of `size` that passes in `steps` instants `dt` apart, each
    /// flow offering one frame at each instant (a refused frame is offered
    /// again, as a held frame is).
    fn offered(b: &RoomBudget, flows: &mut [Flow<'_>], size: usize, t0: Instant, steps: u32, dt: Duration) -> usize {
        let mut passed = 0;
        for i in 0..steps {
            let now = t0 + dt * i;
            for f in flows.iter_mut() {
                if b.take(f, size, now).is_ok() {
                    passed += size;
                }
            }
        }
        passed
    }

    /// Runs flows that each offer frames of their own size again and again
    /// from their own start, asking every two milliseconds, and returns how long
    /// each one's first frame took to pass.
    fn first_waits(b: &RoomBudget, flows: &mut [(Flow<'_>, usize, Duration)], t0: Instant, until: Duration) -> Vec<Option<Duration>> {
        let mut out = vec![None; flows.len()];
        let mut t = Duration::ZERO;
        while t < until {
            for (i, (f, size, start)) in flows.iter_mut().enumerate() {
                if t >= *start && b.take(f, *size, t0 + t).is_ok() && out[i].is_none() {
                    out[i] = Some(t - *start);
                }
            }
            t += Duration::from_millis(2);
        }
        out
    }

    #[test]
    fn a_lone_connection_gets_the_whole_burst_then_the_rate() {
        let t0 = Instant::now();
        let b = budget(t0);
        let mut f = b.flow("a");
        assert!(b.take(&mut f, MIB, t0).is_ok());
        assert!(b.take(&mut f, MIB, t0).is_ok(), "alone in the room, the whole burst is its own");
        let wait = b.take(&mut f, MIB, t0).unwrap_err();
        assert!(wait > Duration::ZERO && wait <= MAX_WAIT);
        assert!(b.take(&mut f, MIB, t0 + Duration::from_secs(1)).is_ok(), "a second refills one rate's worth");
    }

    #[test]
    fn thirty_one_connections_get_no_more_than_one_room_between_them() {
        // The flood that knocked a member off: many connections each sending
        // a burst. Between them they get the room's burst and its rate.
        let t0 = Instant::now();
        let b = budget(t0);
        let mut flows: Vec<Flow<'_>> = (0..31).map(|_| b.flow("m")).collect();
        let size = 256 * 1024;
        let passed = offered(&b, &mut flows, size, t0, 200, Duration::from_millis(10));
        // Two seconds: the 2 MiB burst plus 2 MiB of refill, at most.
        assert!(passed <= 4 * MIB, "passed {passed} bytes");
        assert!(passed >= 3 * MIB, "the room still moves at its rate: {passed}");
    }

    /// Flood review F1. With thirty-one connections offering small frames
    /// all the time, one large frame from the same address used to wait for
    /// as long as they kept at it. In turn, it waits about its size times the
    /// connections waiting, over the rate.
    #[test]
    fn a_large_frame_waits_its_turn_not_the_whole_flood() {
        let t0 = Instant::now();
        let b = RoomBudget::new(MIB as u64, (MIB + 88) as u64, t0);
        let mut flows: Vec<(Flow<'_>, usize, Duration)> = (0..31).map(|_| (b.flow("same"), 4096 + 88, Duration::ZERO)).collect();
        // The flood has run for a while before the large frame is sent.
        flows.push((b.flow("same"), 64 * 1024 + 88, Duration::from_secs(2)));
        let waits = first_waits(&b, &mut flows, t0, Duration::from_secs(10));
        let big = waits[31].expect("the large frame never passed");
        assert!(big < Duration::from_millis(2600), "64 KiB waited {big:?}");
    }

    /// One address's connections share one address's part of the room.
    /// With both sides sending all the time, one connection from one address
    /// gets about half the room against thirty-one connections from another,
    /// and about one part in thirty-two against thirty-one from its own.
    #[test]
    fn many_connections_from_one_address_get_one_addresss_share() {
        for (address, low, high) in [("member", 0.40, 0.60), ("flood", 0.02, 0.05)] {
            let t0 = Instant::now();
            let b = RoomBudget::new(MIB as u64, (MIB + 88) as u64, t0);
            let mut flood: Vec<Flow<'_>> = (0..31).map(|_| b.flow("flood")).collect();
            let mut member = b.flow(address);
            let (mut theirs, mut ours) = (0usize, 0usize);
            let mut t = Duration::ZERO;
            while t < Duration::from_secs(10) {
                // Counted after the first two seconds, once the opening burst
                // has gone.
                let counted = t >= Duration::from_secs(2);
                for f in flood.iter_mut() {
                    if b.take(f, 4096 + 88, t0 + t).is_ok() && counted {
                        theirs += 4096 + 88;
                    }
                }
                if b.take(&mut member, 64 * 1024 + 88, t0 + t).is_ok() && counted {
                    ours += 64 * 1024 + 88;
                }
                t += Duration::from_millis(2);
            }
            let part = ours as f64 / (ours + theirs) as f64;
            assert!((low..high).contains(&part), "from {address:?}, one connection got {part:.3} of the room");
        }
    }

    /// A small frame from a connection that has sent little lately finishes
    /// early and goes next; a whole frame from another address than the
    /// flood waits about two seconds, its address's half of the room.
    #[test]
    fn a_small_frame_goes_next_and_a_whole_frame_gets_its_addresss_half() {
        let t0 = Instant::now();
        let b = RoomBudget::new(MIB as u64, (MIB + 88) as u64, t0);
        let mut flows: Vec<(Flow<'_>, usize, Duration)> = (0..31).map(|_| (b.flow("same"), 4096 + 88, Duration::ZERO)).collect();
        flows.push((b.flow("same"), 300 + 88, Duration::from_secs(2)));
        flows.push((b.flow("other"), MIB, Duration::from_secs(2)));
        let waits = first_waits(&b, &mut flows, t0, Duration::from_secs(6));
        let small = waits[31].expect("the small frame never passed");
        assert!(small < Duration::from_millis(150), "300 B waited {small:?}");
        let big = waits[32].expect("the whole frame never passed");
        assert!(big < Duration::from_millis(3000), "1 MiB waited {big:?}");
    }

    /// Flood review 2 R1. Start-tag ties used to go by flow id, so a member
    /// who joined after the flood's connections waited for one frame from
    /// every one of them on every round: about 30 s for a 300 B edit against
    /// 1 MiB flood frames. A newcomer now goes before the flood's next round,
    /// whether the flood comes from one address or from thirty-one.
    #[test]
    fn a_member_who_joins_mid_flood_does_not_wait_for_the_floods_round() {
        for many in [false, true] {
            let t0 = Instant::now();
            let b = RoomBudget::new(MIB as u64, (MIB + 88) as u64, t0);
            let names: Vec<String> = (0..31).map(|i| if many { format!("flood-{i}") } else { "flood".into() }).collect();
            let mut flows: Vec<(Flow<'_>, usize, Duration)> = names.iter().map(|a| (b.flow(a), MIB, Duration::ZERO)).collect();
            flows.push((b.flow("member"), 388, Duration::from_secs(5)));
            let waits = first_waits(&b, &mut flows, t0, Duration::from_secs(7));
            let small = waits[31].expect("the edit never passed");
            assert!(small < Duration::from_millis(100), "a newcomer's 300 B edit waited {small:?} (flood from {} address(es))", if many { 31 } else { 1 });
        }
    }

    /// Nobody can spend what a frame ahead of it has claimed: a frame
    /// behind it in line passes only once the bucket holds enough for both.
    #[test]
    fn a_frame_ahead_in_line_keeps_what_it_has_claimed() {
        let t0 = Instant::now();
        let b = RoomBudget::new(MIB as u64, MIB as u64, t0);
        let mut first = b.flow("a");
        let mut behind = b.flow("b");
        assert!(b.take(&mut behind, MIB - 1000, t0).is_ok(), "nearly the whole burst");
        assert!(b.take(&mut first, MIB / 2, t0).is_err(), "first in line, waiting for the bucket");
        assert!(b.take(&mut first, MIB / 2, t0 + Duration::from_millis(450)).is_err());
        // Enough for the frame behind on its own, not for both.
        let t = t0 + Duration::from_millis(600);
        assert!(b.take(&mut behind, 600 * 1000, t).is_err(), "the frame behind it spent its claim");
        assert!(b.take(&mut first, MIB / 2, t0 + Duration::from_millis(610)).is_ok());
        assert!(b.take(&mut behind, 600 * 1000, t0 + Duration::from_millis(1300)).is_ok());
    }

    /// A waiting frame whose connection stops asking (busy writing to a slow
    /// socket) is passed over, so it cannot hold the room; it keeps its place
    /// for when it asks again.
    #[test]
    fn a_frame_whose_connection_stops_asking_is_passed_over() {
        let t0 = Instant::now();
        let b = RoomBudget::new(MIB as u64, MIB as u64, t0);
        let mut stuck = b.flow("a");
        let mut other = b.flow("b");
        assert!(b.take(&mut other, MIB, t0).is_ok());
        assert!(b.take(&mut stuck, MIB / 2, t0).is_err());
        assert!(b.take(&mut stuck, MIB / 2, t0 + Duration::from_millis(400)).is_err());
        assert!(b.take(&mut other, 600 * 1000, t0 + Duration::from_millis(450)).is_err(), "behind a frame that is still asked for");
        assert!(b.take(&mut other, 600 * 1000, t0 + Duration::from_millis(1000)).is_ok(), "the stalled frame held the room");
        assert!(b.take(&mut stuck, MIB / 2, t0 + Duration::from_millis(1600)).is_ok(), "it kept its place");
    }

    /// A connection that ends while its frame waits takes it out of line.
    #[test]
    fn a_flow_that_ends_leaves_the_line() {
        let t0 = Instant::now();
        let b = RoomBudget::new(MIB as u64, MIB as u64, t0);
        let mut other = b.flow("b");
        assert!(b.take(&mut other, MIB, t0).is_ok());
        let mut gone = b.flow("a");
        assert!(b.take(&mut gone, 1000, t0).is_err());
        let t = t0 + Duration::from_millis(5);
        assert!(b.take(&mut other, 5000, t).is_err(), "behind the waiting frame");
        drop(gone);
        assert!(b.take(&mut other, 5000, t).is_ok(), "a frame of a flow that ended still claimed the bucket");
        assert!(!b.state.lock().unwrap().addresses.contains_key("a"));
    }

    #[test]
    fn a_frame_larger_than_anything_else_still_passes_from_a_full_bucket() {
        let t0 = Instant::now();
        let b = RoomBudget::new(512 * 1024, MIB as u64, t0);
        let mut f = b.flow("a");
        let _others: Vec<Flow<'_>> = (0..3).map(|_| b.flow("a")).collect();
        assert!(b.take(&mut f, MIB, t0).is_ok());
        assert!(b.take(&mut f, MIB, t0 + Duration::from_secs(2)).is_ok());
    }

    #[test]
    fn a_caller_that_waited_for_the_lock_does_not_step_the_clock_back() {
        // Two connections read the time, then take the lock in the other
        // order. The second refill must not count the gap between them twice.
        let t0 = Instant::now();
        let b = RoomBudget::new(1000, 1000, t0);
        let mut f = b.flow("a");
        assert!(b.take(&mut f, 1000, t0).is_ok(), "the whole bucket");
        let mut g = b.flow("b");
        let _ = b.take(&mut g, 1000, t0 + Duration::from_millis(500));
        drop(g);
        let _ = b.take(&mut f, 10, t0 + Duration::from_millis(100));
        // 500 ms have passed in all: 500 tokens, never 900.
        assert!(b.take(&mut f, 600, t0 + Duration::from_millis(500)).is_err(), "the clock stepped back and refilled twice");
    }

    #[test]
    fn a_refusal_is_counted_once_and_spends_nothing() {
        let t0 = Instant::now();
        let b = budget(t0);
        let mut f = b.flow("a");
        assert!(b.take(&mut f, 2 * MIB, t0).is_ok());
        assert!(b.take(&mut f, 1, t0).is_err());
        assert!(b.take(&mut f, 1, t0).is_err());
        assert_eq!(b.waits(), 1, "one frame waited");
        assert!(b.take(&mut f, 1, t0 + Duration::from_millis(1)).is_ok(), "1 ms refills 1 KiB, untouched by the refusals");
    }

    /// One attacker's connections in `room`: how many, from how many
    /// addresses, sending frames of what size, each leaving and coming back
    /// after `per_life` frames (0: never), and asking late by `lag`.
    struct Attack {
        conns: usize,
        addresses: usize,
        size: usize,
        per_life: usize,
        lag: Duration,
        /// Whether some of them share the victim's address.
        beside: usize,
    }

    /// How long one frame of `size` from an address that sent nothing before
    /// waits under `attack`, every connection asking when it was told to.
    fn wait_under(attack: &Attack, size: usize, limit: Duration) -> Option<Duration> {
        let t0 = Instant::now();
        let rate = MIB as u64;
        let b = RoomBudget::new(rate, (MIB + 88) as u64, t0);
        let name = |i: usize| if i < attack.beside { "victim".to_string() } else { format!("flood-{}", i % attack.addresses.max(1)) };
        let mut flood: Vec<(Option<Flow<'_>>, Duration, usize)> =
            (0..attack.conns).map(|i| (Some(b.flow(&name(i))), Duration::ZERO, 0)).collect();
        let mut victim = b.flow("victim");
        let start = Duration::from_secs(20);
        let mut victim_at = start;
        let mut t = Duration::ZERO;
        while t < start + limit {
            for (i, (flow, at, sent)) in flood.iter_mut().enumerate() {
                if t < *at {
                    continue;
                }
                match b.take(flow.as_mut().expect("connected"), attack.size, t0 + t) {
                    Ok(()) => {
                        *sent += 1;
                        if attack.per_life > 0 && *sent >= attack.per_life {
                            *sent = 0;
                            *flow = None;
                            *flow = Some(b.flow(&name(i)));
                        }
                    }
                    Err(wait) => *at = t + wait + attack.lag,
                }
            }
            if t >= victim_at {
                match b.take(&mut victim, size, t0 + t) {
                    Ok(()) => return Some(t - start),
                    Err(wait) => victim_at = t + wait,
                }
            }
            t += Duration::from_millis(4);
        }
        None
    }

    /// second audit, MF-1. Whatever a room's other thirty-one connections
    /// do, a whole frame passes within `longest_wait`: staying at 31
    /// addresses (977 s before), coming back after every frame from one
    /// address or many (never, before), sharing the victim's own address
    /// (253 s before), or letting their turns lapse.
    #[test]
    fn no_flood_holds_a_whole_frame_past_the_longest_wait() {
        let bound = longest_wait(32, MIB + 88, MIB as u64);
        assert!(bound <= crate::config::HELD_WAIT_BUDGET, "the bound itself is {bound:?}");
        for (what, attack) in [
            ("31 addresses that stay, small frames", Attack { conns: 31, addresses: 31, size: 188, per_life: 0, lag: Duration::ZERO, beside: 0 }),
            ("31 addresses that stay, 4 KiB", Attack { conns: 31, addresses: 31, size: 4184, per_life: 0, lag: Duration::ZERO, beside: 0 }),
            ("31 addresses that stay, whole frames", Attack { conns: 31, addresses: 31, size: MIB + 88, per_life: 0, lag: Duration::ZERO, beside: 0 }),
            ("one address, back after every frame", Attack { conns: 1, addresses: 1, size: 256 * 1024, per_life: 1, lag: Duration::ZERO, beside: 0 }),
            ("31 connections at 8 addresses, back after every frame", Attack { conns: 31, addresses: 8, size: 64 * 1024, per_life: 1, lag: Duration::ZERO, beside: 0 }),
            ("16 beside the victim and 15 other addresses", Attack { conns: 31, addresses: 15, size: 256 * 1024, per_life: 0, lag: Duration::ZERO, beside: 16 }),
            ("31 addresses whose turns lapse", Attack { conns: 31, addresses: 31, size: MIB + 88, per_life: 0, lag: Duration::from_millis(450), beside: 0 }),
        ] {
            let waited = wait_under(&attack, MIB + 88, bound + Duration::from_secs(5));
            eprintln!("{what}: a whole frame waited {waited:?}");
            assert!(waited.is_some_and(|w| w <= bound), "{what}: a whole frame waited {waited:?}, over {bound:?}");
        }
    }

    /// The aged line must not cost a typed edit its place: while thirty-one
    /// whole frames have aged, a small one still goes after about two.
    #[test]
    fn a_small_frame_does_not_wait_for_the_aged_line() {
        for (addresses, lag) in [(31, 0), (1, 0), (31, 450)] {
            let attack = Attack { conns: 31, addresses, size: MIB + 88, per_life: 0, lag: Duration::from_millis(lag), beside: 0 };
            let waited = wait_under(&attack, 388, Duration::from_secs(30));
            eprintln!("whole frames from {addresses} address(es), {lag} ms late: a 300 B edit waited {waited:?}");
            assert!(waited.is_some_and(|w| w <= Duration::from_secs(3)), "a 300 B edit waited {waited:?}");
        }
    }

    /// An address that leaves keeps what it owes, and is forgotten once it
    /// owes nothing or too many are remembered.
    #[test]
    fn an_address_is_remembered_only_while_it_owes() {
        let t0 = Instant::now();
        let b = RoomBudget::new(MIB as u64, 8 * MIB as u64, t0);
        let mut stays = b.flow("stays");
        assert!(b.take(&mut stays, 7 * MIB, t0).is_ok());
        assert!(b.take(&mut stays, 2 * MIB, t0).is_err(), "someone is waiting, so the clock moves at half speed");
        let owing = {
            let mut f = b.flow("owes");
            assert!(b.take(&mut f, MIB / 2, t0 + Duration::from_secs(1)).is_ok());
            f.address.clone()
        };
        assert!(b.state.lock().unwrap().addresses.contains_key(&owing), "forgotten while it still owes");
        assert!(b.take(&mut stays, 2 * MIB, t0 + Duration::from_secs(9)).is_ok());
        drop(b.flow("passes by"));
        assert!(!b.state.lock().unwrap().addresses.contains_key(&owing), "still remembered with nothing owed");
        assert!(!b.state.lock().unwrap().addresses.contains_key("passes by"));
        {
            let mut s = b.state.lock().unwrap();
            for i in 0..1000 {
                s.addresses.insert(format!("gone-{i}"), Address { connections: 0, finish: 1e12 + i as f64, clock: 0.0 });
            }
        }
        drop(b.flow("one more"));
        let s = b.state.lock().unwrap();
        assert_eq!(s.addresses.values().filter(|a| a.connections == 0).count(), GONE_KEPT);
        assert!(s.addresses.contains_key("gone-999"), "the one that owes most is kept");
    }

    /// Thirty connections park a whole frame each and ask one after another,
    /// each just before the last one's claim runs out, while one more spends
    /// what the aged frames earn on small frames that empty the bucket a
    /// little. The first fix counted a stalled turn again from every ask, and
    /// this held a whole frame for 235 to 1,112 seconds.
    #[test]
    fn stalled_turns_cannot_be_chained_into_a_long_wait() {
        for (parked, spend, margin) in [(30usize, 0usize, 20u64), (30, 64 * 1024, 20), (30, 16 * 1024, 20), (8, 32 * 1024, 20), (4, 16 * 1024, 10)] {
            let t0 = Instant::now();
            let b = RoomBudget::new(MIB as u64, (MIB + 88) as u64, t0);
            let mut held: Vec<Flow<'_>> = (0..parked).map(|i| b.flow(&format!("parked-{i}"))).collect();
            let mut spender = b.flow("spender");
            let mut victim = b.flow("victim");
            assert!(b.take(&mut spender, MIB, t0).is_ok());
            for f in held.iter_mut() {
                assert!(b.take(f, MIB, t0).is_err());
            }
            let start = Duration::from_secs(11);
            let (mut t, mut turn, mut next_ask, mut victim_at) = (Duration::from_millis(5), 0usize, start, start);
            let limit = longest_wait(32, MIB + 88, MIB as u64);
            let mut passed = vec![false; parked];
            let waited = loop {
                assert!(t < start + limit, "{parked} parked, {spend} B spent: still waiting after {limit:?}");
                if t >= next_ask {
                    // The next parked frame asks as the last one's turn ends.
                    let i = turn % parked;
                    if !passed[i] {
                        passed[i] = b.take(&mut held[i], MIB, t0 + t).is_ok();
                    }
                    if spend > 0 && b.state.lock().unwrap().tokens >= MIB as f64 {
                        let _ = b.take(&mut spender, spend, t0 + t);
                    }
                    turn += 1;
                    next_ask = t + PRESENT_FOR - Duration::from_millis(margin);
                }
                if t >= victim_at {
                    match b.take(&mut victim, MIB, t0 + t) {
                        Ok(()) => break t - start,
                        Err(w) => victim_at = t + w,
                    }
                }
                t += Duration::from_millis(2);
            };
            eprintln!("{parked} parked, {spend} B spent at a time: a whole frame waited {waited:?}");
        }
    }

    /// Someone typing at an address that fifteen flooding connections share
    /// is not made to pay for what those connections send by age.
    #[test]
    fn a_typist_who_shares_a_flooders_address_still_gets_edits_through() {
        let t0 = Instant::now();
        let b = RoomBudget::new(MIB as u64, (MIB + 88) as u64, t0);
        let mut flood: Vec<(Flow<'_>, Duration)> =
            (0..30).map(|i| (b.flow(&if i < 15 { "office".into() } else { format!("a-{i}") }), Duration::ZERO)).collect();
        let mut typist = b.flow("office");
        typist.let_in();
        let (mut t, mut asked, mut at) = (Duration::ZERO, None, Duration::from_secs(20));
        let mut longest = Duration::ZERO;
        while t < Duration::from_secs(140) {
            for (f, next) in flood.iter_mut() {
                if t >= *next {
                    if let Err(w) = b.take(f, MIB, t0 + t) {
                        *next = t + w;
                    }
                }
            }
            if t >= at {
                let since = *asked.get_or_insert(t);
                match b.take(&mut typist, 388, t0 + t) {
                    Ok(()) => {
                        longest = longest.max(t - since);
                        asked = None;
                        at = t + Duration::from_millis(80);
                    }
                    Err(w) => at = t + w,
                }
            }
            t += Duration::from_millis(4);
        }
        longest = longest.max(asked.map_or(Duration::ZERO, |s| t - s));
        eprintln!("typing beside fifteen flooding connections: the longest an edit waited was {longest:?}");
        assert!(longest <= Duration::from_secs(12), "an edit waited {longest:?}");
    }

    /// Final sweep, SN-1. Three hundred sockets waiting at the door ask for
    /// the price of a join over and over. Each used to earn the allowance
    /// meant for members and spend it ahead of every line, which held a
    /// member's paste for minutes.
    #[test]
    fn a_crowd_at_the_door_cannot_hold_a_members_frame() {
        let t0 = Instant::now();
        let b = RoomBudget::new(MIB as u64, (MIB + 88) as u64, t0);
        let mut door: Vec<(Flow<'_>, Duration)> = (0..320).map(|i| (b.flow(&format!("d-{}", i % 40)), Duration::ZERO)).collect();
        let mut flood: Vec<(Flow<'_>, Duration)> = (0..30).map(|i| (b.flow(&format!("m-{i}")), Duration::ZERO)).collect();
        flood.iter_mut().for_each(|f| f.0.let_in());
        let mut victim = b.flow("victim");
        victim.let_in();
        let start = Duration::from_secs(20);
        let (mut t, mut at) = (Duration::ZERO, start);
        let waited = loop {
            assert!(t < start + longest_wait(32, MIB + 88, MIB as u64), "still waiting");
            for (f, next) in door.iter_mut() {
                if t >= *next {
                    *next = t + b.take(f, 768, t0 + t).err().unwrap_or(Duration::ZERO);
                }
            }
            for (f, next) in flood.iter_mut() {
                if t >= *next {
                    *next = t + b.take(f, 64 * 1024, t0 + t).err().unwrap_or(Duration::ZERO);
                }
            }
            if t >= at {
                match b.take(&mut victim, 512 * 1024, t0 + t) {
                    Ok(()) => break t - start,
                    Err(w) => at = t + w,
                }
            }
            t += Duration::from_millis(5);
        };
        eprintln!("320 sockets at the door: a 512 KiB frame waited {waited:?}");
        assert!(waited < Duration::from_secs(20), "waited {waited:?}");
    }
}
