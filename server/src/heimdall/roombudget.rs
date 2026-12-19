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
//! Which connection waits is decided by fair share. A connection that has
//! drawn more than `capacity / live` lately is over its share, and may only
//! spend the bucket down to a quarter of its capacity. The last quarter is
//! kept for connections under their share, so a flooder's connections hold
//! each other back while someone typing, whose frames are small and rare,
//! goes straight through. Shares are per connection because the server has
//! no other notion of who is who: a member with many connections still gets
//! many shares, but they all come out of the one room budget.
//!
//! The lock here is a leaf: taken alone, never while any of the room's locks
//! are held, like the room's auth limiter.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The longest a held frame waits before its connection asks again. The
/// room's population can change while it waits, and so can its share.
const MAX_WAIT: Duration = Duration::from_millis(250);

/// The shortest wait, so a refusal never turns into a busy loop.
const MIN_WAIT: Duration = Duration::from_millis(1);

struct Bucket {
    tokens: f64,
    last: Instant,
}

pub struct RoomBudget {
    bucket: Mutex<Bucket>,
    rate: f64,
    capacity: f64,
    /// How many times a frame had to wait. Counted for tests and logs only.
    waits: AtomicU64,
}

/// What one connection has drawn from its room's budget lately. Owned by the
/// connection's reader, so it needs no lock. It drains at the connection's
/// fair share of the room's rate.
pub struct Share {
    used: f64,
    last: Instant,
}

impl Share {
    pub fn new(now: Instant) -> Self {
        Share { used: 0.0, last: now }
    }
}

impl RoomBudget {
    /// `rate` bytes a second between all of the room's connections, with a
    /// burst of `capacity`. The bucket starts full.
    pub fn new(rate: u64, capacity: u64, now: Instant) -> Self {
        let capacity = capacity.max(1) as f64;
        RoomBudget {
            bucket: Mutex::new(Bucket { tokens: capacity, last: now }),
            rate: rate.max(1) as f64,
            capacity,
            waits: AtomicU64::new(0),
        }
    }

    /// Spend `cost` for one frame from a connection holding `share`, in a
    /// room of `live` connections. `Err` carries how long to hold the frame
    /// before asking again; nothing was spent.
    pub fn take(&self, share: &mut Share, cost: usize, live: usize, now: Instant) -> Result<(), Duration> {
        let live = live.max(1) as f64;
        let fair_rate = self.rate / live;
        let fair_cap = self.capacity / live;
        let cost = (cost as f64).min(self.capacity);

        let since = now.saturating_duration_since(share.last).as_secs_f64();
        share.used = (share.used - since * fair_rate).max(0.0);
        share.last = now;

        let mut b = self.bucket.lock().unwrap();
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * self.rate).min(self.capacity);
        b.last = now;

        // Over its share, a connection leaves the last quarter of the bucket
        // to the others; never so much that a frame of its own could not pass
        // from a full bucket.
        let floor = if share.used + cost > fair_cap {
            (self.capacity / 4.0).min(self.capacity - cost)
        } else {
            0.0
        };
        if b.tokens - cost >= floor {
            b.tokens -= cost;
            share.used += cost;
            return Ok(());
        }
        let short = floor + cost - b.tokens;
        drop(b);
        self.waits.fetch_add(1, Ordering::Relaxed);
        Err(Duration::from_secs_f64(short / self.rate).clamp(MIN_WAIT, MAX_WAIT))
    }

    /// How many times a frame in this room has had to wait.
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

    /// Everything that passes in `steps` instants `dt` apart, each of `n`
    /// connections offering one `size` frame at each instant.
    fn offered(b: &RoomBudget, shares: &mut [Share], size: usize, t0: Instant, steps: u32, dt: Duration) -> usize {
        let live = shares.len();
        let mut passed = 0;
        for i in 0..steps {
            let now = t0 + dt * i;
            for s in shares.iter_mut() {
                if b.take(s, size, live, now).is_ok() {
                    passed += size;
                }
            }
        }
        passed
    }

    #[test]
    fn a_lone_connection_gets_the_whole_burst_then_the_rate() {
        let t0 = Instant::now();
        let b = budget(t0);
        let mut s = Share::new(t0);
        assert!(b.take(&mut s, MIB, 1, t0).is_ok());
        assert!(b.take(&mut s, MIB, 1, t0).is_ok(), "alone in the room, the whole burst is its share");
        let wait = b.take(&mut s, MIB, 1, t0).unwrap_err();
        assert!(wait > Duration::ZERO && wait <= MAX_WAIT);
        assert!(b.take(&mut s, MIB, 1, t0 + Duration::from_secs(1)).is_ok(), "a second refills one rate's worth");
    }

    #[test]
    fn thirty_one_connections_get_no_more_than_one_room_between_them() {
        // The flood that knocked a member off: many connections each sending
        // a burst. Between them they get the room's burst and its rate.
        let t0 = Instant::now();
        let b = budget(t0);
        let mut shares: Vec<Share> = (0..31).map(|_| Share::new(t0)).collect();
        let size = 256 * 1024;
        let passed = offered(&b, &mut shares, size, t0, 200, Duration::from_millis(10));
        // Two seconds: the 2 MiB burst plus 2 MiB of refill, at most.
        assert!(passed <= 4 * MIB, "passed {passed} bytes");
        assert!(passed >= 3 * MIB, "the room still moves at its rate: {passed}");
    }

    #[test]
    fn a_connection_over_its_share_leaves_the_reserve_to_the_others() {
        let t0 = Instant::now();
        let b = budget(t0);
        let mut flood: Vec<Share> = (0..8).map(|_| Share::new(t0)).collect();
        let mut typist = Share::new(t0);
        // Each of the flood's connections spends its share at once, which
        // between them is the whole burst: that much is fair.
        assert_eq!(offered(&b, &mut flood, 256 * 1024, t0, 1, Duration::ZERO), 2 * MIB);
        // From then on they are over their share. Some refill later, they
        // still wait, because what has come back is the reserve.
        let t = t0 + Duration::from_millis(400);
        for s in flood.iter_mut() {
            assert!(b.take(s, 256 * 1024, 9, t).is_err(), "over their share, the flood waits");
        }
        // Someone typing, under their share, goes straight through it.
        for _ in 0..100 {
            assert!(b.take(&mut typist, 600, 9, t).is_ok());
        }
    }

    #[test]
    fn a_share_drains_so_nobody_waits_for_good() {
        let t0 = Instant::now();
        let b = budget(t0);
        let mut big = Share::new(t0);
        let mut other = Share::new(t0);
        // One connection sends a lot while another is present.
        let mut t = t0;
        while b.take(&mut big, 512 * 1024, 2, t).is_ok() {}
        // Two seconds later its share has drained and the bucket has refilled.
        t += Duration::from_secs(2);
        assert!(b.take(&mut big, 512 * 1024, 2, t).is_ok());
        assert!(b.take(&mut other, 512 * 1024, 2, t).is_ok());
    }

    #[test]
    fn a_frame_larger_than_the_reserve_still_passes_from_a_full_bucket() {
        let t0 = Instant::now();
        let b = RoomBudget::new(512 * 1024, MIB as u64, t0);
        let mut s = Share::new(t0);
        // Over its share at once in a room of four, with a frame of the
        // whole burst: it waits only for a full bucket.
        assert!(b.take(&mut s, MIB, 4, t0).is_ok());
        assert!(b.take(&mut s, MIB, 4, t0 + Duration::from_secs(2)).is_ok());
    }

    #[test]
    fn a_refusal_is_counted_and_spends_nothing() {
        let t0 = Instant::now();
        let b = budget(t0);
        let mut s = Share::new(t0);
        assert!(b.take(&mut s, 2 * MIB, 1, t0).is_ok());
        assert!(b.take(&mut s, 1, 1, t0).is_err());
        assert_eq!(b.waits(), 1);
        assert!(b.take(&mut s, 1024, 1, t0 + Duration::from_millis(1)).is_ok(), "1 ms refills 1 KiB, untouched by the refusal");
    }
}
