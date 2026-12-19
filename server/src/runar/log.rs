use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use bytes::Bytes;

/// Process-wide ceiling on retained ciphertext.
///
/// Per-room limits alone do not bound the process: `max_rooms × max_log_bytes`
/// is the real worst case, and with the shipped defaults that arithmetic ran
/// to gigabytes. On a host shared with anything else, "how much RAM can a
/// stranger make this process hold" has to have an answer the operator chose.
///
/// A ceiling shared by every room is also something one client can fill: a
/// handful of rooms made by one address, each filled to its own limit and
/// left alone, used to hold the whole of it for as long as they lived, and
/// every other room on the server then refused every edit. So half of the
/// ceiling is set aside as a floor that every room may fill whatever the
/// others hold (`floor` bytes each, for up to `max_rooms` rooms), and only
/// the bytes a room holds above its floor come out of the shared other half.
/// Filling the shared half costs the rooms already there nothing they were
/// owed, and a room near its floor keeps working.
#[derive(Debug)]
pub struct LogBudget {
    used: AtomicU64,
    max: u64,
    /// Bytes every room may hold, whatever every other room holds.
    floor: u64,
    /// Bytes held above their room's floor, across all rooms.
    pooled: AtomicU64,
    pool_max: u64,
}

impl LogBudget {
    /// One ceiling for every room together, with no floor.
    pub fn new(max: u64) -> Self {
        LogBudget { used: AtomicU64::new(0), max, floor: 0, pooled: AtomicU64::new(0), pool_max: max }
    }

    /// The ceiling, with half of it owed to up to `rooms` rooms in equal
    /// floors.
    pub fn with_room_floor(max: u64, rooms: usize) -> Self {
        let rooms = rooms.max(1) as u64;
        let floor = max / 2 / rooms;
        LogBudget {
            used: AtomicU64::new(0),
            max,
            floor,
            pooled: AtomicU64::new(0),
            pool_max: max - floor * rooms,
        }
    }

    pub fn unlimited() -> Arc<Self> {
        Arc::new(LogBudget::new(u64::MAX))
    }

    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    pub fn max(&self) -> u64 {
        self.max
    }

    fn above_floor(&self, room_bytes: u64) -> u64 {
        room_bytes.saturating_sub(self.floor)
    }

    /// Lets one room go from holding `from` bytes to holding `to`, or
    /// changes nothing and returns false. Only the difference is asked for,
    /// so other rooms never see the two sizes counted at once.
    fn try_grow(&self, from: u64, to: u64) -> bool {
        let pooled = self.above_floor(to) - self.above_floor(from);
        if !reserve(&self.pooled, pooled, self.pool_max) {
            return false;
        }
        // Holds by construction while no more than `rooms` rooms exist; it
        // is checked as well, so the ceiling stays a ceiling if they ever do.
        if !reserve(&self.used, to - from, self.max) {
            release(&self.pooled, pooled);
            return false;
        }
        true
    }

    fn shrink(&self, from: u64, to: u64) {
        release(&self.pooled, self.above_floor(from) - self.above_floor(to));
        release(&self.used, from - to);
    }
}

fn reserve(counter: &AtomicU64, n: u64, max: u64) -> bool {
    counter
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
            let next = cur.saturating_add(n);
            (next <= max).then_some(next)
        })
        .is_ok()
}

fn release(counter: &AtomicU64, n: u64) {
    counter
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |cur| Some(cur.saturating_sub(n)))
        .ok();
}

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub sender: [u8; 16],
    pub frame_type: u8,
    pub epoch: u32,
    pub frame: Bytes,
}

#[derive(Debug)]
pub struct RoomLog {
    entries: Vec<LogEntry>,
    start_index: u64,
    snapshot: Option<LogEntry>,
    snapshot_covers: u64,
    total_bytes: u64,
    max_bytes: u64,
    budget: Arc<LogBudget>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AppendError {
    LogFull,
}

/// What a DOC_SYNC_REQ's answer sends next (`RoomLog::replay_step`).
#[derive(Debug)]
pub enum ReplayStep {
    /// Everything owed has been sent.
    Done,
    /// The next thing to send does not fit in the room the caller has.
    Wait,
    /// The room's snapshot; afterwards the replay goes on from `resume_at`.
    Snapshot { entry: LogEntry, resume_at: u64 },
    /// Entries, the first at log index `first_index`.
    Entries { entries: Vec<LogEntry>, first_index: u64 },
}

pub struct TailChunk {
    pub snapshot: Option<LogEntry>,
    pub entries: Vec<LogEntry>,
    /// The log index of `entries[0]`; each entry after it is one higher.
    pub first_index: u64,
}

impl RoomLog {
    pub fn new(max_bytes: u64) -> Self {
        RoomLog::with_budget(max_bytes, LogBudget::unlimited())
    }

    pub fn with_budget(max_bytes: u64, budget: Arc<LogBudget>) -> Self {
        RoomLog {
            entries: Vec::new(),
            start_index: 0,
            snapshot: None,
            snapshot_covers: 0,
            total_bytes: 0,
            max_bytes,
            budget,
        }
    }

    pub fn log_len(&self) -> u64 {
        self.start_index + self.entries.len() as u64
    }

    pub fn base_index(&self) -> u64 {
        self.start_index
    }

    pub fn byte_size(&self) -> u64 {
        self.total_bytes
    }

    pub fn has_snapshot(&self) -> bool {
        self.snapshot.is_some()
    }

    pub fn append(
        &mut self,
        sender: [u8; 16],
        frame_type: u8,
        epoch: u32,
        frame: Bytes,
    ) -> Result<u64, AppendError> {
        let entry_len = frame.len() as u64;
        if self.total_bytes.saturating_add(entry_len) > self.max_bytes {
            return Err(AppendError::LogFull);
        }
        if !self.budget.try_grow(self.total_bytes, self.total_bytes + entry_len) {
            return Err(AppendError::LogFull);
        }
        let index = self.log_len();
        self.total_bytes += entry_len;
        self.entries.push(LogEntry { sender, frame_type, epoch, frame });
        Ok(index)
    }

    /// A client-produced snapshot supersedes every log index below `covers`.
    /// The server verifies nothing about the blob; it only checks that the
    /// claim is monotonic, because rewinding the log would lose data.
    pub fn apply_snapshot(&mut self, covers: u64, snapshot_entry: LogEntry) -> bool {
        if covers < self.start_index || covers > self.log_len() {
            return false;
        }
        // Only the net change is asked of the budget. Reserving the whole
        // snapshot before releasing what it replaces meant that once the
        // budget was full, the snapshot that would have freed it was refused
        // too, and no room could compact its way out.
        let drop_count = (covers - self.start_index) as usize;
        let freed: u64 = self.entries[..drop_count].iter().map(|e| e.frame.len() as u64).sum::<u64>()
            + self.snapshot.as_ref().map_or(0, |s| s.frame.len() as u64);
        let before = self.total_bytes;
        let after = before - freed + snapshot_entry.frame.len() as u64;
        if after > before && !self.budget.try_grow(before, after) {
            return false;
        }
        drop(self.entries.drain(..drop_count));
        drop(self.snapshot.replace(snapshot_entry));
        self.total_bytes = after;
        if after < before {
            self.budget.shrink(before, after);
        }
        self.snapshot_covers = covers;
        self.start_index = covers;
        true
    }

    pub fn snapshot_entry(&self) -> Option<&LogEntry> {
        self.snapshot.as_ref()
    }

    pub fn snapshot_covers(&self) -> u64 {
        self.snapshot_covers
    }

    pub fn tail_from(&self, from_index: u64) -> TailChunk {
        let snapshot_needed = self.snapshot.is_some() && from_index <= self.snapshot_covers;
        let skip = from_index.saturating_sub(self.start_index) as usize;
        let entries = self.entries.iter().skip(skip).cloned().collect();
        TailChunk {
            snapshot: if snapshot_needed { self.snapshot.clone() } else { None },
            entries,
            first_index: self.start_index + skip as u64,
        }
    }

    /// The next part of a replay that has sent everything it owes below
    /// `next` and stops before `end`, of at most `room` bytes once each frame
    /// grows by `overhead`.
    ///
    /// A replay reads the log a step at a time, and only as much as its
    /// connection's queue has room for, so it never holds an entry while it
    /// waits. Cloning the whole tail up front kept every entry not yet sent
    /// alive after a snapshot had dropped it from the log and released it
    /// from the budget: one address pinned hundreds of MiB that way.
    ///
    /// `first` is the first step of a replay, which starts with the snapshot
    /// when `next` is at or below the index it covers (PROTOCOL.md: a request
    /// from at or below `base_index` gets the latest snapshot). Later steps
    /// send the snapshot only when a compaction has passed `next`, because the
    /// entries the replay still owed are gone and the snapshot holds them.
    pub fn replay_step(
        &self,
        next: u64,
        end: u64,
        first: bool,
        room: usize,
        overhead: usize,
        max_entries: usize,
    ) -> ReplayStep {
        if let Some(snapshot) = &self.snapshot {
            let covers = self.snapshot_covers;
            if next < covers || (first && next == covers) {
                if snapshot.frame.len() + overhead > room {
                    return ReplayStep::Wait;
                }
                return ReplayStep::Snapshot { entry: snapshot.clone(), resume_at: self.start_index };
            }
        }
        let next = next.max(self.start_index);
        if next >= end.min(self.log_len()) {
            return ReplayStep::Done;
        }
        let skip = (next - self.start_index) as usize;
        let mut used = 0usize;
        let mut entries = Vec::new();
        for e in self.entries[skip..].iter().take((end - next) as usize).take(max_entries.max(1)) {
            let n = e.frame.len() + overhead;
            if used + n > room {
                break;
            }
            used += n;
            entries.push(e.clone());
        }
        if entries.is_empty() {
            return ReplayStep::Wait;
        }
        ReplayStep::Entries { entries, first_index: next }
    }

    /// Ciphertext buffers are dropped promptly here. They are not secret
    /// (spec §6.5); real wiping effort is spent on auth material in
    /// `heimdall::verifier`, which uses `Zeroizing`.
    pub fn drain_and_drop(&mut self) {
        // `start_index` has to advance before the entries go, or `log_len()`
        // reads back the old base and the rebase is a no-op.
        self.start_index = self.log_len();
        drop(std::mem::take(&mut self.entries));
        drop(self.snapshot.take());
        self.budget.shrink(self.total_bytes, 0);
        self.total_bytes = 0;
    }
}

impl Drop for RoomLog {
    fn drop(&mut self) {
        self.budget.shrink(self.total_bytes, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(n: usize) -> Bytes {
        Bytes::from(vec![0xAB; n])
    }

    #[test]
    fn append_and_len() {
        let mut log = RoomLog::new(1000);
        assert_eq!(log.log_len(), 0);
        log.append([1; 16], 0x03, 0, frame(10)).unwrap();
        log.append([1; 16], 0x03, 0, frame(10)).unwrap();
        assert_eq!(log.log_len(), 2);
        assert_eq!(log.byte_size(), 20);
    }

    #[test]
    fn refuses_when_full() {
        let mut log = RoomLog::new(15);
        log.append([1; 16], 0x03, 0, frame(10)).unwrap();
        assert_eq!(log.append([1; 16], 0x03, 0, frame(10)), Err(AppendError::LogFull));
        assert_eq!(log.log_len(), 1);
    }

    #[test]
    fn snapshot_truncates_and_rebases() {
        let mut log = RoomLog::new(100_000);
        for _ in 0..5 {
            log.append([1; 16], 0x03, 0, frame(10)).unwrap();
        }
        assert!(log.apply_snapshot(3, LogEntry { sender: [2; 16], frame_type: 0x21, epoch: 0, frame: frame(50) }));
        assert_eq!(log.base_index(), 3);
        assert_eq!(log.log_len(), 5);
        assert_eq!(log.entries.len(), 2);
        assert_eq!(log.byte_size(), 50 + 20);

        let tail = log.tail_from(0);
        assert!(tail.snapshot.is_some());
        assert_eq!(tail.entries.len(), 2);

        let tail = log.tail_from(4);
        assert!(tail.snapshot.is_none());
        assert_eq!(tail.entries.len(), 1);

        let tail = log.tail_from(3);
        assert!(tail.snapshot.is_some());
        assert_eq!(tail.entries.len(), 2);
    }

    #[test]
    fn snapshot_rejects_rewind_and_future() {
        let mut log = RoomLog::new(100_000);
        for _ in 0..5 {
            log.append([1; 16], 0x03, 0, frame(10)).unwrap();
        }
        let snap = || LogEntry { sender: [2; 16], frame_type: 0x21, epoch: 0, frame: frame(10) };
        assert!(!log.apply_snapshot(9, snap()));
        assert!(!log.apply_snapshot(6, snap()));
        assert!(log.apply_snapshot(2, snap()));
        assert_eq!(log.base_index(), 2);
        assert!(!log.apply_snapshot(1, snap()));
        assert!(log.apply_snapshot(5, snap()));
        assert_eq!(log.log_len(), 5);
    }

    #[test]
    fn replacement_snapshot_accounts_bytes() {
        let mut log = RoomLog::new(100_000);
        for _ in 0..4 {
            log.append([1; 16], 0x03, 0, frame(10)).unwrap();
        }
        assert!(log.apply_snapshot(2, LogEntry { sender: [2; 16], frame_type: 0x21, epoch: 0, frame: frame(20) }));
        let after_first = log.byte_size();
        assert!(log.apply_snapshot(3, LogEntry { sender: [2; 16], frame_type: 0x21, epoch: 0, frame: frame(30) }));
        assert_eq!(log.byte_size(), after_first - 20 - 10 + 30);
    }
}

#[cfg(test)]
mod replay_step_tests {
    use super::*;

    fn frame(n: usize) -> Bytes {
        Bytes::from(vec![0xAB; n])
    }

    fn log_of(n: usize, len: usize) -> RoomLog {
        let mut log = RoomLog::new(1 << 30);
        for _ in 0..n {
            log.append([1; 16], 0x03, 0, frame(len)).unwrap();
        }
        log
    }

    fn snap(len: usize) -> LogEntry {
        LogEntry { sender: [2; 16], frame_type: 0x21, epoch: 0, frame: frame(len) }
    }

    #[test]
    fn a_step_takes_only_what_fits() {
        let log = log_of(5, 100);
        match log.replay_step(1, 5, true, 250, 24, 64) {
            ReplayStep::Entries { entries, first_index } => {
                assert_eq!((entries.len(), first_index), (2, 1));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(log.replay_step(1, 5, false, 100, 24, 64), ReplayStep::Wait));
        assert!(matches!(log.replay_step(5, 5, false, 1 << 20, 24, 64), ReplayStep::Done));
        // Entries written after the request are not part of its answer.
        match log.replay_step(3, 4, false, 1 << 20, 24, 64) {
            ReplayStep::Entries { entries, .. } => assert_eq!(entries.len(), 1),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_snapshot_comes_first_from_its_mark_and_again_after_a_compaction_passes() {
        let mut log = log_of(6, 100);
        assert!(log.apply_snapshot(2, snap(50)));
        // A request from at or below the mark starts with the snapshot.
        for from in [0, 2] {
            match log.replay_step(from, 6, true, 1 << 20, 24, 64) {
                ReplayStep::Snapshot { resume_at, .. } => assert_eq!(resume_at, 2),
                other => panic!("{other:?}"),
            }
        }
        // Having sent it, the replay goes on from the mark without it.
        assert!(matches!(log.replay_step(2, 6, false, 1 << 20, 24, 64), ReplayStep::Entries { first_index: 2, .. }));
        assert!(matches!(log.replay_step(3, 6, true, 1 << 20, 24, 64), ReplayStep::Entries { first_index: 3, .. }));
        // A compaction past where the replay had got to: the entries it still
        // owed are in the new snapshot.
        assert!(log.apply_snapshot(5, snap(60)));
        match log.replay_step(3, 6, false, 1 << 20, 24, 64) {
            ReplayStep::Snapshot { resume_at, entry } => {
                assert_eq!((resume_at, entry.frame.len()), (5, 60));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(log.replay_step(5, 6, false, 1 << 20, 24, 64), ReplayStep::Entries { first_index: 5, .. }));
        // A compaction past the end of the request leaves only the snapshot.
        assert!(log.apply_snapshot(6, snap(60)));
        assert!(matches!(log.replay_step(5, 6, false, 1 << 20, 24, 64), ReplayStep::Snapshot { resume_at: 6, .. }));
        assert!(matches!(log.replay_step(6, 6, false, 1 << 20, 24, 64), ReplayStep::Done));
    }

    #[test]
    fn a_purged_log_has_nothing_left_to_replay() {
        let mut log = log_of(4, 100);
        log.drain_and_drop();
        assert!(matches!(log.replay_step(1, 4, false, 1 << 20, 24, 64), ReplayStep::Done));
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    use bytes::Bytes;

    fn frame(n: usize) -> Bytes {
        Bytes::from(vec![0xAB; n])
    }

    #[test]
    fn log_refuses_at_exactly_max_bytes() {
        let max = 1024u64;
        let mut log = RoomLog::new(max);
        // Exactly fill the log — must succeed
        let full_frame_size = (max / 2) as usize;
        log.append([1; 16], 0x03, 0, frame(full_frame_size)).unwrap();
        log.append([1; 16], 0x03, 0, frame(full_frame_size)).unwrap();
        assert_eq!(log.byte_size(), max);
        // One more byte must fail
        assert_eq!(
            log.append([1; 16], 0x03, 0, frame(1)),
            Err(AppendError::LogFull)
        );
    }

    #[test]
    fn log_accepts_at_one_byte_under_limit() {
        let mut log = RoomLog::new(100);
        log.append([1; 16], 0x03, 0, frame(99)).unwrap();
        assert_eq!(log.log_len(), 1);
        assert_eq!(log.byte_size(), 99);
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    fn frame(n: usize) -> Bytes {
        Bytes::from(vec![0xAB; n])
    }

    #[test]
    fn the_process_wide_budget_bounds_every_room_together() {
        let budget = Arc::new(LogBudget::new(300));
        let mut a = RoomLog::with_budget(1_000_000, budget.clone());
        let mut b = RoomLog::with_budget(1_000_000, budget.clone());
        a.append([1; 16], 0x03, 0, frame(200)).unwrap();
        // Room B has plenty of its own headroom, but the process does not.
        assert_eq!(b.append([2; 16], 0x03, 0, frame(200)), Err(AppendError::LogFull));
        b.append([2; 16], 0x03, 0, frame(100)).unwrap();
        assert_eq!(budget.used(), 300);
    }

    #[test]
    fn purging_a_room_returns_its_share() {
        let budget = Arc::new(LogBudget::new(1000));
        let mut a = RoomLog::with_budget(1_000_000, budget.clone());
        a.append([1; 16], 0x03, 0, frame(400)).unwrap();
        assert_eq!(budget.used(), 400);
        a.drain_and_drop();
        assert_eq!(budget.used(), 0);
        assert_eq!(a.base_index(), 1, "drain must rebase past the dropped entries");
    }

    #[test]
    fn dropping_a_room_returns_its_share() {
        let budget = Arc::new(LogBudget::new(1000));
        {
            let mut a = RoomLog::with_budget(1_000_000, budget.clone());
            a.append([1; 16], 0x03, 0, frame(400)).unwrap();
            assert_eq!(budget.used(), 400);
        }
        assert_eq!(budget.used(), 0, "a room dropped without a purge must not leak budget");
    }

    #[test]
    fn a_full_budget_still_takes_the_snapshot_that_frees_it() {
        // S5: the snapshot used to reserve its own bytes before releasing
        // the entries it replaces, so once other rooms had filled the budget
        // no room could compact its way out.
        let budget = Arc::new(LogBudget::new(1000));
        let mut a = RoomLog::with_budget(1_000_000, budget.clone());
        let mut b = RoomLog::with_budget(1_000_000, budget.clone());
        for _ in 0..4 {
            a.append([1; 16], 0x03, 0, frame(100)).unwrap();
        }
        b.append([2; 16], 0x03, 0, frame(600)).unwrap();
        assert_eq!(budget.used(), 1000);
        assert!(a.apply_snapshot(4, LogEntry { sender: [1; 16], frame_type: 0x21, epoch: 0, frame: frame(50) }));
        assert_eq!(budget.used(), 650);
        assert_eq!(a.byte_size(), 50);
    }

    #[test]
    fn a_snapshot_needs_only_its_net_growth_to_fit() {
        let budget = Arc::new(LogBudget::new(1000));
        let mut a = RoomLog::with_budget(1_000_000, budget.clone());
        let mut b = RoomLog::with_budget(1_000_000, budget.clone());
        a.append([1; 16], 0x03, 0, frame(100)).unwrap();
        a.append([1; 16], 0x03, 0, frame(100)).unwrap();
        b.append([2; 16], 0x03, 0, frame(650)).unwrap();
        // Replaces 100 bytes with 200: 100 more, and 150 are free.
        assert!(a.apply_snapshot(1, LogEntry { sender: [1; 16], frame_type: 0x21, epoch: 0, frame: frame(200) }));
        assert_eq!(budget.used(), 950);
        // Replaces 200 + 100 with 400: 100 more, and only 50 are free.
        let before = (a.base_index(), a.byte_size());
        assert!(!a.apply_snapshot(2, LogEntry { sender: [1; 16], frame_type: 0x21, epoch: 0, frame: frame(400) }));
        assert_eq!((a.base_index(), a.byte_size()), before, "a refused snapshot changes nothing");
        assert_eq!(budget.used(), 950);
    }

    #[test]
    fn one_room_cannot_take_the_floor_every_other_room_is_owed() {
        // Four rooms at most, so each is owed 1000 / 2 / 4 = 125 bytes and
        // the 500 above that are shared.
        let budget = Arc::new(LogBudget::with_room_floor(1000, 4));
        let mut greedy = RoomLog::with_budget(1_000_000, budget.clone());
        let mut appended = 0;
        while greedy.append([1; 16], 0x03, 0, frame(25)).is_ok() {
            appended += 25;
        }
        assert_eq!(appended, 625, "its own floor plus the whole shared part");
        let mut others: Vec<RoomLog> =
            (0..3).map(|_| RoomLog::with_budget(1_000_000, budget.clone())).collect();
        for room in &mut others {
            room.append([2; 16], 0x03, 0, frame(125)).expect("a room's floor is always there");
            assert_eq!(room.append([2; 16], 0x03, 0, frame(1)), Err(AppendError::LogFull));
        }
        assert_eq!(budget.used(), 1000);
        // Compacting the greedy room gives the shared part back.
        assert!(greedy.apply_snapshot(greedy.log_len(), LogEntry {
            sender: [1; 16],
            frame_type: 0x21,
            epoch: 0,
            frame: frame(100),
        }));
        assert_eq!(budget.used(), 475);
        others[0].append([2; 16], 0x03, 0, frame(300)).unwrap();
        drop(greedy);
        drop(others);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn snapshots_account_against_the_budget_too() {
        let budget = Arc::new(LogBudget::new(1000));
        let mut a = RoomLog::with_budget(1_000_000, budget.clone());
        for _ in 0..4 {
            a.append([1; 16], 0x03, 0, frame(100)).unwrap();
        }
        assert!(a.apply_snapshot(4, LogEntry {
            sender: [2; 16],
            frame_type: 0x21,
            epoch: 0,
            frame: frame(50),
        }));
        assert_eq!(budget.used(), 50);
        assert_eq!(a.byte_size(), 50);
    }
}
