#![no_main]
//! `RoomLog::replay_step`, the DOC_SYNC_REQ answer that reads the log a step
//! at a time, under an arbitrary mix of appends, compactions, purges and up
//! to three replays in flight, each stepped with an arbitrary amount of queue
//! room, per-frame overhead and entry cap, and each taking only some of what
//! a step offers (a queue that fills part way through).
//!
//! Every answer is checked against a model of the log that never forgets an
//! entry:
//! - `Entries` starts where the replay is (or at the log's base, if a
//!   compaction passed it), is contiguous, holds exactly the bytes appended at
//!   those indices, never runs past `end` or the log, and fits the room given;
//! - `Snapshot` is the latest snapshot, sent only when the replay is owed it,
//!   resumes at the index it covers, and fits;
//! - `Wait` only when the next thing owed really does not fit, so a reader
//!   with room always makes progress;
//! - `Done` only when nothing is owed.
//!
//! At the end every replay still open is run to completion with all the room
//! it could want, and must finish within one step per index plus a few; a
//! replay no purge interrupted must then have been given every index from
//! where it asked up to its end, as an entry or inside a snapshot.
use libfuzzer_sys::fuzz_target;
use runa_server::bytes::Bytes;
use runa_server::runar::log::{LogBudget, ReplayStep, RoomLog};
use std::sync::Arc;

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
}

struct Model {
    /// Every frame ever appended, by log index. A purge does not reset
    /// indices, so this is never truncated.
    appended: Vec<Vec<u8>>,
    snapshot: Option<Vec<u8>>,
    /// Everything below this was dropped by the latest purge: nobody is
    /// owed it any more.
    purged_below: u64,
}

struct Replay {
    from: u64,
    end: u64,
    next: u64,
    first: bool,
    overhead: usize,
    max_entries: usize,
    /// Indices given as entries.
    got: Vec<bool>,
    /// The highest index a snapshot given to this replay covers.
    snap_covers: u64,
    /// The first index the replay is owed: none below the latest purge.
    owed_from: u64,
    /// A purge emptied the log while this replay was open.
    purged: bool,
}

/// What the replay is owed first: the snapshot, by the rule in
/// `replay_step`'s documentation.
fn owes_snapshot(log: &RoomLog, r: &Replay) -> bool {
    log.has_snapshot() && (r.next < log.snapshot_covers() || (r.first && r.next == log.snapshot_covers()))
}

/// One step of `r` with `room` bytes, taking at most `take` entries of an
/// `Entries` answer (a queue that fills part way). Returns whether it is
/// done.
fn step(log: &RoomLog, model: &Model, r: &mut Replay, room: usize, take: usize) -> bool {
    let owed_snapshot = owes_snapshot(log, r);
    let base = log.base_index();
    let at = r.next.max(base);
    let stop = r.end.min(log.log_len());
    match log.replay_step(r.next, r.end, r.first, room, r.overhead, r.max_entries) {
        ReplayStep::Done => {
            assert!(!owed_snapshot, "Done while the snapshot was owed");
            assert!(at >= stop, "Done at {at} with entries owed up to {stop}");
            true
        }
        ReplayStep::Wait => {
            if owed_snapshot {
                let len = model.snapshot.as_ref().expect("owed a snapshot the model lacks").len();
                assert!(len + r.overhead > room, "Wait with room {room} for a {len}-byte snapshot");
            } else {
                assert!(at < stop, "Wait with nothing owed");
                let len = model.appended[at as usize].len();
                assert!(len + r.overhead > room, "Wait with room {room} for a {len}-byte entry");
            }
            false
        }
        ReplayStep::Snapshot { entry, resume_at } => {
            assert!(owed_snapshot, "a snapshot nobody was owed: next {} covers {}", r.next, log.snapshot_covers());
            assert_eq!(Some(&entry.frame[..]), model.snapshot.as_deref(), "not the latest snapshot");
            assert_eq!(resume_at, log.snapshot_covers());
            assert_eq!(resume_at, base);
            assert!(entry.frame.len() + r.overhead <= room, "a snapshot larger than the room given");
            r.snap_covers = r.snap_covers.max(resume_at);
            r.next = resume_at;
            r.first = false;
            false
        }
        ReplayStep::Entries { entries, first_index } => {
            assert!(!owed_snapshot, "entries while the snapshot was owed");
            assert_eq!(first_index, at, "entries do not start where the replay is");
            assert!(!entries.is_empty());
            assert!(entries.len() <= r.max_entries.max(1), "more entries than the cap");
            assert!(first_index + entries.len() as u64 <= stop, "entries past the end or the log");
            let mut used = 0usize;
            for (i, e) in entries.iter().enumerate() {
                let idx = first_index as usize + i;
                assert_eq!(&e.frame[..], &model.appended[idx][..], "entry {idx} is not what was appended there");
                used += e.frame.len() + r.overhead;
            }
            assert!(used <= room, "entries took {used} of {room}");
            let n = take.clamp(0, entries.len());
            for i in 0..n {
                let idx = (first_index + i as u64) as usize;
                if idx < r.got.len() {
                    r.got[idx] = true;
                }
            }
            if n > 0 {
                r.next = first_index + n as u64;
                r.first = false;
            }
            false
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let budget = Arc::new(LogBudget::with_room_floor(1 << 14, 2));
    let mut log = RoomLog::with_budget(1 << 13, budget);
    let mut model = Model { appended: Vec::new(), snapshot: None, purged_below: 0 };
    let mut replays: Vec<Replay> = Vec::new();
    let mut ops = 0;

    while let (Some(op), Some(arg)) = (input.byte(), input.byte()) {
        ops += 1;
        if ops > 400 {
            break;
        }
        match op % 8 {
            0 | 1 => {
                let len = usize::from(arg) * if op & 0x80 != 0 { 4 } else { 1 };
                let frame = vec![arg ^ (model.appended.len() as u8); len];
                if let Ok(idx) = log.append([arg; 16], 2, 0, Bytes::from(frame.clone())) {
                    assert_eq!(idx as usize, model.appended.len(), "append returned the wrong index");
                    model.appended.push(frame);
                }
            }
            2 => {
                let covers = u64::from(arg) % (log.log_len() + 3);
                let len = usize::from(input.byte().unwrap_or(0));
                let frame = vec![0xa5 ^ arg; len];
                let entry = runa_server::runar::log::LogEntry {
                    sender: [1; 16],
                    frame_type: 3,
                    epoch: 0,
                    frame: Bytes::from(frame.clone()),
                };
                if log.apply_snapshot(covers, entry) {
                    model.snapshot = Some(frame);
                }
            }
            3 => {
                // A purge: rare, so most runs keep their history.
                if arg < 8 {
                    log.drain_and_drop();
                    model.snapshot = None;
                    model.purged_below = log.log_len();
                    for r in &mut replays {
                        r.purged = true;
                    }
                }
            }
            4 => {
                if replays.len() < 3 {
                    let end = log.log_len();
                    let from = u64::from(arg) % (end + 3);
                    let overhead = match input.byte().unwrap_or(0) {
                        b if b < 128 => runa_server::runar::room::RELAY_OVERHEAD,
                        b => usize::from(b & 0x3f),
                    };
                    let max_entries = usize::from(input.byte().unwrap_or(64) % 80);
                    replays.push(Replay {
                        from,
                        end,
                        next: from,
                        first: true,
                        overhead,
                        max_entries,
                        got: vec![false; end as usize],
                        owed_from: from.max(model.purged_below),
                        snap_covers: 0,
                        purged: false,
                    });
                }
            }
            _ => {
                if replays.is_empty() {
                    continue;
                }
                let k = usize::from(arg) % replays.len();
                let room_byte = input.byte().unwrap_or(0xff);
                let room = match room_byte {
                    0xf0..=0xff => 1 << 20,
                    b => usize::from(b) * 8,
                };
                let take = usize::from(input.byte().unwrap_or(0xff));
                if step(&log, &model, &mut replays[k], room, take) {
                    let r = replays.swap_remove(k);
                    check_coverage(&r);
                }
            }
        }
        // Structural facts the replay rule rests on.
        assert!(log.base_index() <= log.log_len());
        if log.has_snapshot() {
            assert_eq!(log.snapshot_covers(), log.base_index());
        }
    }

    // Run every replay still open to the end with all the room it could
    // want: one step per index it still owes, plus the snapshot, must do.
    for mut r in replays {
        let bound = r.end.saturating_sub(r.next) + 3;
        let mut done = false;
        for _ in 0..bound {
            if step(&log, &model, &mut r, 1 << 30, usize::MAX) {
                done = true;
                break;
            }
        }
        assert!(done, "a replay from {} to {} did not finish in {bound} steps", r.from, r.end);
        check_coverage(&r);
    }
});

/// A replay no purge interrupted has been given every index it asked for,
/// as an entry or inside a snapshot.
fn check_coverage(r: &Replay) {
    if r.purged {
        return;
    }
    for i in r.owed_from..r.end {
        assert!(
            r.got[i as usize] || i < r.snap_covers,
            "a replay from {} to {} never got index {i} (snapshot covered {})",
            r.from,
            r.end,
            r.snap_covers,
        );
    }
}
