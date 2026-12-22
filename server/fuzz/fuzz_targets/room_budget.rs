#![no_main]
//! A room's shared inbound budget (`heimdall::roombudget`), the fair
//! queue every frame sent to a room passes through, under arbitrary
//! rates, bursts, connections, client addresses, frame sizes and clock steps,
//! some of them backwards (a caller that read the time before waiting for
//! the lock).
//!
//! What it asserts:
//! - nothing panics or overflows, whatever the sizes and clocks;
//! - every wait it asks for is between 1 ms and 250 ms;
//! - the room never passes more than its allowance: what it charged for the
//!   frames it let through (each frame's size, capped at the burst) never
//!   exceeds the burst plus the rate times the time that has passed;
//! - liveness: once the clock moves on, with every connection that has a
//!   frame waiting asking again in good time, every waiting frame passes
//!   within the time the bucket takes to refill for all of them, plus slack;
//! - the bound a room promises: no frame whose connection keeps asking waits
//!   past `longest_wait`, however the others come, go, stall or withdraw.
//!
//! A connection's held frame is offered again with the same size until it
//! passes, as `bifrost` does: a frame keeps its place and its cost.
use libfuzzer_sys::fuzz_target;
use runa_server::heimdall::roombudget::{longest_wait, RoomBudget};
use std::time::{Duration, Instant};

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes([self.byte()?, self.byte()?]))
    }
}

const MAX_FLOWS: usize = 12;

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let (Some(r), Some(c)) = (input.u16(), input.u16()) else {
        return;
    };
    // The ranges `Config` allows: a rate of at least one connection's, at
    // most u32::MAX / 2, and a burst of at least one frame. Kept to where a
    // run can drain in a reasonable number of steps: the burst is at most
    // eight seconds of rate.
    let rate = 1024 + u64::from(r) * 256;
    let capacity = (rate / 8).max(1) + u64::from(c) * (rate / 8192).max(1);
    let capacity = capacity.min(rate * 8);
    let t0 = Instant::now();
    let budget = RoomBudget::new(rate, capacity, t0);

    // Each flow: its place, and the size of the frame it has waiting.
    let mut flows: Vec<Option<(runa_server::heimdall::roombudget::Flow<'_>, Option<usize>)>> = Vec::new();
    let mut clock = Duration::ZERO;
    let mut latest = Duration::ZERO;
    let mut charged: f64 = 0.0;

    let check_allowance = |charged: f64, latest: Duration| {
        let allowance = capacity as f64 + rate as f64 * latest.as_secs_f64();
        assert!(
            charged <= allowance * (1.0 + 1e-9) + 1.0,
            "passed {charged} against an allowance of {allowance} (rate {rate}, burst {capacity})",
        );
    };

    let mut ops = 0;
    while let Some(op) = input.byte() {
        ops += 1;
        if ops > 300 {
            break;
        }
        match op % 6 {
            0 => {
                // A new connection from one of four addresses.
                if flows.iter().filter(|f| f.is_some()).count() < MAX_FLOWS {
                    let addr = ["a", "b", "c", "d"][usize::from(input.byte().unwrap_or(0) % 4)];
                    let mut flow = budget.flow(addr);
                    // Some are still at the door.
                    if input.byte().unwrap_or(0) % 4 != 0 {
                        flow.let_in();
                    }
                    flows.push(Some((flow, None)));
                }
            }
            1 => {
                // A connection ends, taking its waiting frame with it.
                if !flows.is_empty() {
                    let k = usize::from(input.byte().unwrap_or(0)) % flows.len();
                    flows[k] = None;
                }
            }
            2 => {
                // A connection that is closing withdraws its frame.
                if !flows.is_empty() {
                    let k = usize::from(input.byte().unwrap_or(0)) % flows.len();
                    if let Some((f, held)) = flows[k].as_mut() {
                        budget.withdraw(f);
                        *held = None;
                    }
                }
            }
            3 => {
                // The clock moves on, by up to about 4 s.
                clock += Duration::from_micros(u64::from(input.u16().unwrap_or(0)) * 64);
                latest = latest.max(clock);
            }
            _ => {
                // A frame is offered: the waiting one again, or a new one.
                if flows.is_empty() {
                    continue;
                }
                let k = usize::from(input.byte().unwrap_or(0)) % flows.len();
                let size = match input.byte().unwrap_or(0) {
                    b @ 0..=200 => usize::from(b) * 64 + 88,
                    b if b < 250 => usize::from(b) * 4096,
                    _ => (capacity as usize).saturating_mul(2),
                };
                // Some callers read the time before they got the lock.
                let back = Duration::from_millis(u64::from(input.byte().unwrap_or(0) & 0x0f));
                let now = t0 + clock.saturating_sub(back);
                let Some((f, held)) = flows[k].as_mut() else { continue };
                let cost = held.unwrap_or(size);
                match budget.take(f, cost, now) {
                    Ok(()) => {
                        charged += cost.min(capacity as usize) as f64;
                        *held = None;
                    }
                    Err(wait) => {
                        assert!(wait >= Duration::from_millis(1) && wait <= Duration::from_millis(250), "wait {wait:?}");
                        *held = Some(cost);
                    }
                }
                check_allowance(charged, latest);
            }
        }
    }

    // The promise. One more connection offers the largest frame there is and
    // asks when told to, while the others keep a frame of their own waiting,
    // some leaving after every one and some asking late.
    let mut promised = budget.flow("z");
    promised.let_in();
    let since = clock;
    let bound = longest_wait(MAX_FLOWS + 1, capacity as usize, rate) + Duration::from_millis(500);
    let mut ask_at = clock;
    let mut turn = 0usize;
    loop {
        assert!(clock - since <= bound, "a frame waited past {bound:?} (rate {rate}, burst {capacity})");
        latest = latest.max(clock);
        if clock >= ask_at {
            match budget.take(&mut promised, capacity as usize, t0 + clock) {
                Ok(()) => {
                    charged += capacity as f64;
                    break;
                }
                Err(wait) => ask_at = clock + wait,
            }
        }
        for (i, slot) in flows.iter_mut().enumerate() {
            turn = turn.wrapping_mul(31).wrapping_add(i + 7);
            if turn % 5 == 0 {
                continue;
            }
            let Some((f, held)) = slot.as_mut() else { continue };
            let cost = held.unwrap_or((turn % 97 + 1) * 700);
            if budget.take(f, cost, t0 + clock).is_ok() {
                charged += cost.min(capacity as usize) as f64;
                *held = None;
                if i % 3 == 0 {
                    *slot = None;
                    *slot = Some((budget.flow(["a", "b", "c", "d"][turn % 4]), None));
                }
            } else {
                *held = Some(cost);
            }
        }
        check_allowance(charged, latest);
        clock += Duration::from_millis(50);
    }
    drop(promised);

    // Liveness. Every frame still waiting passes once the bucket has refilled
    // for all of them, with every connection asking every 100 ms (well
    // within the 500 ms after which a frame that is not asked for is passed
    // over).
    let owed: f64 = flows
        .iter()
        .flatten()
        .filter_map(|(_, h)| *h)
        .map(|c| c.min(capacity as usize) as f64)
        .sum();
    let limit = Duration::from_secs_f64((owed + capacity as f64) / rate as f64) + Duration::from_secs(2);
    let start = clock;
    while flows.iter().flatten().any(|(_, h)| h.is_some()) {
        assert!(
            clock - start <= limit,
            "frames owed {owed} bytes still waiting after {:?} (rate {rate}, burst {capacity})",
            clock - start,
        );
        clock += Duration::from_millis(100);
        latest = latest.max(clock);
        for (f, held) in flows.iter_mut().flatten() {
            if let Some(cost) = *held {
                if budget.take(f, cost, t0 + clock).is_ok() {
                    charged += cost.min(capacity as usize) as f64;
                    *held = None;
                }
            }
        }
        check_allowance(charged, latest);
    }
});
