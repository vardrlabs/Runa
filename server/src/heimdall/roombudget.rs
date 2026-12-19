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
//! Which frame goes next is decided by start-time fair queueing. When a
//! frame first asks, its place in line (its start) is where its
//! connection's previous frame ended, or the room's clock if that is later,
//! and the connection's next frame will start its cost times the number of
//! connections its client address has in the room further on. Frames are
//! served in order of their starts, and the room's clock is the start of
//! the latest one served. Bytes are therefore shared out evenly between
//! client addresses with frames waiting, and evenly between one address's
//! connections: thirty-one connections from one address get one address's
//! share between them. A frame passes once the bucket holds enough for it and
//! for every waiting frame ahead of it, so nobody can spend tokens a frame
//! ahead of it has claimed. A connection that has sent little lately starts
//! at the clock, so its frame, however large, waits for about one frame from
//! each connection ahead of it and for the bucket to hold its own size; one
//! that keeps sending gets its share and no more. Flood review F1: under the
//! old rule (a connection over its share left a quarter of the bucket to the
//! others) a frame larger than that quarter waited for as long as anyone
//! kept flooding.
//!
//! The address is the client pseudonym the rate limiters use (an IPv6 client
//! counts by its /64). A visitor over Tor arrives with a pseudonym per
//! circuit, so an onion flooder with many circuits gets a share per circuit,
//! as every connection did before; weighting by address never gives anyone
//! less than one connection's share, it only stops one address from buying
//! more by opening more connections.
//!
//! A waiting frame whose connection has not asked again for `PRESENT_FOR`
//! is passed over until it does (its connection is busy writing to a slow
//! socket, say), so one stalled connection cannot hold the whole room.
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

struct Waiting {
    flow: u64,
    start: u128,
    cost: f64,
    asked: Instant,
}

struct State {
    tokens: f64,
    last: Instant,
    /// The room's clock: the start of the latest frame let through, never
    /// past a frame still waiting.
    clock: u128,
    /// At most one frame per connection.
    waiting: Vec<Waiting>,
    /// Connections in the room per client address.
    addresses: HashMap<String, usize>,
    next_flow: u64,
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
    /// Where this connection's next frame starts at the earliest.
    finish: u128,
}

impl Drop for Flow<'_> {
    fn drop(&mut self) {
        let mut s = self.budget.state.lock().unwrap();
        s.waiting.retain(|w| w.flow != self.id);
        if let Some(n) = s.addresses.get_mut(&self.address) {
            *n -= 1;
            if *n == 0 {
                s.addresses.remove(&self.address);
            }
        }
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
                clock: 0,
                waiting: Vec::new(),
                addresses: HashMap::new(),
                next_flow: 0,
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
        *s.addresses.entry(address.to_string()).or_insert(0) += 1;
        Flow { budget: self, id, address: address.to_string(), finish: 0 }
    }

    /// Spend `cost` for one frame from `flow`. `Err` carries how long to hold
    /// the frame before asking again; nothing was spent, and the frame keeps
    /// its place in line until it passes or the flow ends.
    pub fn take(&self, flow: &mut Flow<'_>, cost: usize, now: Instant) -> Result<(), Duration> {
        let mut s = self.state.lock().unwrap();
        // `now` was read before the lock: a caller that waited for it can
        // hold an earlier instant than the one before it (flood review F5).
        let now = now.max(s.last);
        let elapsed = now.duration_since(s.last).as_secs_f64();
        s.tokens = (s.tokens + elapsed * self.rate).min(self.capacity);
        s.last = now;

        let at = s.waiting.iter().position(|w| w.flow == flow.id);
        let (start, cost) = match at {
            Some(i) => {
                s.waiting[i].asked = now;
                (s.waiting[i].start, s.waiting[i].cost)
            }
            None => {
                let cost = (cost as u128).min(self.capacity as u128);
                let weight = s.addresses.get(&flow.address).copied().unwrap_or(1).max(1) as u128;
                let start = flow.finish.max(s.clock);
                flow.finish = start + cost * weight;
                (start, cost as f64)
            }
        };
        let id = flow.id;
        let ahead: f64 = s
            .waiting
            .iter()
            .filter(|w| w.flow != id && (w.start, w.flow) < (start, id) && now.duration_since(w.asked) <= PRESENT_FOR)
            .map(|w| w.cost)
            .sum();
        if s.tokens >= ahead + cost {
            s.tokens -= cost;
            if let Some(i) = at {
                s.waiting.swap_remove(i);
            }
            let first_waiting = s.waiting.iter().map(|w| w.start).min().unwrap_or(u128::MAX);
            s.clock = s.clock.max(start.min(first_waiting));
            return Ok(());
        }
        if at.is_none() {
            s.waiting.push(Waiting { flow: id, start, cost, asked: now });
            self.waits.fetch_add(1, Ordering::Relaxed);
        }
        let short = ahead + cost - s.tokens;
        Err(Duration::from_secs_f64(short / self.rate).clamp(MIN_WAIT, MAX_WAIT))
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
    /// from their own start, asking every millisecond, and returns how long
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
            t += Duration::from_millis(1);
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
    /// as long as they kept at it. In turn, it waits about one frame from
    /// each of them and the time its own size takes to refill.
    #[test]
    fn a_large_frame_waits_its_turn_not_the_whole_flood() {
        let t0 = Instant::now();
        let b = RoomBudget::new(MIB as u64, (MIB + 88) as u64, t0);
        let mut flows: Vec<(Flow<'_>, usize, Duration)> = (0..31).map(|_| (b.flow("same"), 4096 + 88, Duration::ZERO)).collect();
        // The flood has run for a while before the large frame is sent.
        flows.push((b.flow("same"), 64 * 1024 + 88, Duration::from_secs(2)));
        let waits = first_waits(&b, &mut flows, t0, Duration::from_secs(10));
        let big = waits[31].expect("the large frame never passed");
        assert!(big < Duration::from_millis(400), "64 KiB waited {big:?}");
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
            while t < Duration::from_secs(20) {
                for f in flood.iter_mut() {
                    if b.take(f, 4096 + 88, t0 + t).is_ok() {
                        theirs += 4096 + 88;
                    }
                }
                if b.take(&mut member, 64 * 1024 + 88, t0 + t).is_ok() {
                    ours += 64 * 1024 + 88;
                }
                t += Duration::from_millis(1);
            }
            let part = ours as f64 / (ours + theirs) as f64;
            assert!((low..high).contains(&part), "from {address:?}, one connection got {part:.3} of the room");
        }
    }

    /// A connection that has sent little lately goes in the next turn, so
    /// its frame, however large, waits for about one frame from each
    /// connection ahead of it and for the bucket to fill, not for its share.
    #[test]
    fn a_connection_that_has_sent_little_goes_next() {
        let t0 = Instant::now();
        let b = RoomBudget::new(MIB as u64, (MIB + 88) as u64, t0);
        let mut flows: Vec<(Flow<'_>, usize, Duration)> = (0..31).map(|_| (b.flow("same"), 4096 + 88, Duration::ZERO)).collect();
        flows.push((b.flow("same"), 300 + 88, Duration::from_secs(2)));
        let waits = first_waits(&b, &mut flows, t0, Duration::from_secs(4));
        let small = waits[31].expect("the small frame never passed");
        assert!(small < Duration::from_millis(150), "300 B waited {small:?}");
        drop(flows);
        let mut flows: Vec<(Flow<'_>, usize, Duration)> = (0..31).map(|_| (b.flow("same"), 4096 + 88, Duration::ZERO)).collect();
        flows.push((b.flow("same"), MIB, Duration::from_secs(2)));
        let t1 = t0 + Duration::from_secs(10);
        let waits = first_waits(&b, &mut flows, t1, Duration::from_secs(6));
        let big = waits[31].expect("the whole frame never passed");
        assert!(big < Duration::from_millis(1300), "1 MiB waited {big:?}");
    }

    /// Nobody can spend what a frame ahead of it has claimed: a frame
    /// behind it in line passes only once the bucket holds enough for both.
    #[test]
    fn a_frame_ahead_in_line_keeps_what_it_has_claimed() {
        let t0 = Instant::now();
        let b = RoomBudget::new(MIB as u64, MIB as u64, t0);
        let mut first = b.flow("a");
        // Eight connections from the other address: its frames weigh eight
        // times as much in line.
        let mut behind = b.flow("b");
        let _rest: Vec<Flow<'_>> = (0..7).map(|_| b.flow("b")).collect();
        assert!(b.take(&mut behind, MIB - 1000, t0).is_ok(), "nearly the whole burst");
        assert!(b.take(&mut first, MIB / 2, t0).is_err(), "first in line, waiting for the bucket");
        let t = t0 + Duration::from_millis(200);
        assert!(b.take(&mut behind, 100 * 1000, t).is_err(), "the frame behind it spent its claim");
        assert!(b.take(&mut first, MIB / 2, t0 + Duration::from_millis(510)).is_ok());
        assert!(b.take(&mut behind, 100 * 1000, t0 + Duration::from_millis(610)).is_ok());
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
}
