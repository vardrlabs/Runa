//! RÚNA server: an ephemeral, blind relay for end-to-end encrypted
//! collaborative documents. Forked from Rustpad; the operational transform
//! engine was removed and replaced with an encrypted CRDT relay.

#![deny(unsafe_code)]

pub mod bifrost;
pub mod cgroup;
pub mod config;
pub mod error;
pub mod gjallarhorn;
pub mod heimdall;
pub mod memguard;
pub mod runar;
pub mod surtr;

use std::sync::Arc;
use std::time::Duration;

use crate::bifrost::limits::ConnGuard;
use crate::config::Config;
use crate::heimdall::ratelimit::RateLimiter;
use crate::runar::RoomRegistry;

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    /// Boot-time secret used to derive unpredictable placeholder salts for
    /// missing rooms (existence-oracle defence, spec §5.7).
    pub ghost_key: Arc<[u8; 32]>,
    pub rooms: Arc<RoomRegistry>,
    pub started_at: u64,
    pub conn_guard: Arc<ConnGuard>,
    /// Process-wide live connection count, against `cfg.max_connections`.
    pub live_conns: Arc<std::sync::atomic::AtomicUsize>,
    /// When a restart announced by `begin_restart` will stop the process.
    pub restart_deadline: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    /// Set when `hand_over` starts. From then on the process takes nobody in:
    /// a page that joined the stopping process after its ticket arrived
    /// would throw the ticket away (audit H1).
    pub handing_over: Arc<std::sync::atomic::AtomicBool>,
    /// Until when this process refuses to create named rooms, so members
    /// restoring theirs from restart tickets get there before anyone who
    /// polls for the name (`NAME_HOLD_AFTER_BOOT`). None without a restart
    /// key, where nothing is restored.
    pub names_held_until: Option<std::time::Instant>,
    pub auth_per_ip: Arc<RateLimiter<String>>,
    pub rooms_created: Arc<RateLimiter<String>>,
    pub named_created: Arc<RateLimiter<String>>,
    pub name_lookup_ip: Arc<RateLimiter<String>>,
    /// The lookups all the clients of one IPv6 /56 or /48, or of the Tor
    /// network, may take of the process's: half, as for websockets.
    pub name_lookup_block: Arc<RateLimiter<String>>,
    pub name_lookup_global: Arc<RateLimiter<String>>,
    /// Vote signatures checked for each client address (`bifrost::vote_budget`).
    pub vote_checks: Arc<RateLimiter<String>>,
}

impl AppState {
    pub fn new(cfg: Config) -> Self {
        let started_at = runar::room::unix_now();
        // From the restart key where there is one: a room brought back after a
        // restart keeps its salt, so a missing id has to keep its own too, or
        // two answers around a restart tell which is which (final sweep, SN-3).
        let ghost_key = Arc::new(match &cfg.restart_key {
            Some(key) => key.derive(b"runa/v1/ghost-salts"),
            None => {
                let mut k = [0u8; 32];
                getrandom::fill(&mut k).expect("system RNG unavailable");
                k
            }
        });
        AppState {
            cfg: Arc::new(cfg.clone()),
            ghost_key,
            rooms: Arc::new(RoomRegistry::with_limits(cfg.max_rooms, cfg.max_total_log_bytes)),
            started_at,
            conn_guard: Arc::new(ConnGuard::new(cfg.max_conns_per_ip, Duration::from_secs(300))),
            live_conns: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            restart_deadline: Arc::new(std::sync::Mutex::new(None)),
            handing_over: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            names_held_until: cfg.restart_key.as_ref().map(|_| std::time::Instant::now() + NAME_HOLD_AFTER_BOOT),
            auth_per_ip: Arc::new(RateLimiter::new(cfg.auth_attempts_per_ip_per_min, Duration::from_secs(60), 100_000)),
            rooms_created: Arc::new(RateLimiter::new(cfg.rooms_created_per_ip_per_hour, Duration::from_secs(3600), 100_000)),
            named_created: Arc::new(RateLimiter::new(cfg.named_rooms_created_per_ip_per_hour, Duration::from_secs(3600), 100_000)),
            name_lookup_ip: Arc::new(RateLimiter::new(cfg.name_lookups_per_ip_per_min, Duration::from_secs(60), 100_000)),
            name_lookup_block: Arc::new(RateLimiter::new((cfg.name_lookups_global_per_min / 2).max(cfg.name_lookups_per_ip_per_min), Duration::from_secs(60), 100_000)),
            name_lookup_global: Arc::new(RateLimiter::new(cfg.name_lookups_global_per_min, Duration::from_secs(60), 8)),
            vote_checks: Arc::new(crate::bifrost::vote_budget(crate::bifrost::VOTE_BUDGETS_PER_ADDRESS, 10_000)),
        }
    }
}

/// The longest the restart handover waits for any one member's writer to
/// write its ticket. Every member is waited for at the same time, so this is
/// also the longest the handover waits in all.
pub const TICKET_SEND_WAIT: Duration = Duration::from_secs(2);

/// How long a process with a restart key refuses to create named rooms after
/// it starts. A page backs off while the server is down (up to 15 s between
/// tries, plus jitter), so after a restart its members can take seconds to
/// present their tickets, and someone polling for a shared room's name could
/// create it first: the members' restores then fail with the name taken, and
/// their room is gone (measured 4 of 4 against a 20 ms poller). A page shows
/// the 503 RESTARTING a create gets meanwhile as "try again in a minute".
/// Restores, and unlisted rooms, whose ids the server chooses, are not held.
/// It is the time members are given to come back to a room after a restart,
/// so it is the same constant the room itself waits for them by.
pub const NAME_HOLD_AFTER_BOOT: Duration = runar::room::CARRY_OVER_WINDOW;

/// How often per-client limiter state that no longer limits anything is
/// dropped. Short beside every window it serves (a minute to an hour), so a
/// visit is remembered for at most about one window after it ends.
pub const FORGET_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

impl AppState {
    /// Drop every per-client entry that no longer affects a decision: full
    /// buckets, expired blocks, refilled per-room join budgets. Before this,
    /// nothing was removed until a table reached its cap, which a quiet server
    /// never does, so it held a pseudonym for everyone since boot.
    pub fn forget_idle_clients(&self) {
        for limiter in [
            &self.auth_per_ip,
            &self.rooms_created,
            &self.named_created,
            &self.name_lookup_ip,
            &self.name_lookup_block,
            &self.name_lookup_global,
            &self.vote_checks,
        ] {
            limiter.sweep();
        }
        self.conn_guard.sweep();
        self.rooms.forget_idle_callers();
    }

    /// Runs `forget_idle_clients` every `FORGET_INTERVAL`, for the life of
    /// the process.
    pub async fn run_forgetting(self) {
        let mut tick = tokio::time::interval(FORGET_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            self.forget_idle_clients();
        }
    }

    /// Live websocket connections, process-wide.
    pub fn live_connections(&self) -> usize {
        self.live_conns.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Seconds left before an announced restart, if one has been announced.
    pub fn restart_in_secs(&self) -> Option<u64> {
        let deadline = (*self.restart_deadline.lock().unwrap())?;
        Some(deadline.saturating_duration_since(std::time::Instant::now()).as_secs())
    }

    /// Whether this process is still in its first minute with a restart key,
    /// in which it creates no named room (`NAME_HOLD_AFTER_BOOT`).
    pub fn names_held(&self) -> bool {
        self.names_held_until.is_some_and(|until| std::time::Instant::now() < until)
    }

    /// Whether the restart tickets are going out or gone, after which no
    /// socket is taken in.
    pub fn is_handing_over(&self) -> bool {
        self.handing_over.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether a restart has been announced, or the tickets are already going
    /// out. The second matters with no countdown (`RUNA_SHUTDOWN_GRACE_SECS=0`),
    /// where the handover runs without an announcement first: rooms made or
    /// restored in the last seconds would end with the process, unticketed.
    pub fn is_restarting(&self) -> bool {
        self.is_handing_over() || self.restart_deadline.lock().unwrap().is_some()
    }

    /// What a RESTART_NOTICE says: the seconds left, and whether rooms will
    /// be handed tickets to carry them over (amendment I), so the page can
    /// tell people which of the two is about to happen.
    pub fn restart_notice_body(&self, in_secs: u64) -> serde_json::Value {
        serde_json::json!({ "in_secs": in_secs, "handover": self.cfg.restart_key.is_some() })
    }

    /// Warn every open room that the process stops in `grace`, and stop
    /// creating rooms that could not outlive it.
    ///
    /// Rooms live only in memory, so a restart without a restart key ends
    /// every one of them. It used to do that without a word: a redeploy in the
    /// middle of someone's session took their document with it. This is the
    /// minute they get to export. Returns how many rooms were told.
    pub async fn begin_restart(&self, grace: Duration) -> usize {
        *self.restart_deadline.lock().unwrap() = Some(std::time::Instant::now() + grace);
        let body = self.restart_notice_body(grace.as_secs());
        let rooms = self.rooms.all();
        for room in &rooms {
            let frame = crate::bifrost::restart_notice(room.id, &body);
            room.broadcast_event(&frame, None).await;
        }
        rooms.len()
    }

    /// Hand every member of every live room its room's restart ticket, which
    /// also closes their connection as a restart (amendment I). Returns how
    /// many rooms had at least one member take its ticket; zero without a
    /// restart key.
    ///
    /// Issued at the very end, not with the warning: a room shredded during
    /// the countdown must not leave its members holding a way to bring it
    /// back.
    ///
    /// Each ticket goes ahead of everything queued for its member, and what
    /// was queued is thrown away (`runar::room::TicketSlot`, audit T2): the
    /// room on the next process starts empty and every page sends its whole
    /// copy again. Behind a backlog, a member on a slow link used to be still
    /// receiving it when the process exited. A room counts as handed over
    /// once a writer has actually written one of its tickets, not once one
    /// is queued.
    ///
    /// Every ticket is issued first, then all of them are handed out at once,
    /// each member waited for up to `TICKET_SEND_WAIT`, so the whole handover
    /// takes at most that long however many members are slow (audit S4). It
    /// used to wait for each member in turn, and members whose queues were
    /// kept full cost two seconds each, so a room of them kept every room
    /// after it waiting past the deploy's stop timeout. A writer that has not
    /// written its ticket by then keeps trying while the process waits for
    /// its connections to close.
    pub async fn hand_over(&self) -> usize {
        let Some(key) = self.cfg.restart_key.as_ref() else {
            return 0;
        };
        // Before any ticket is issued: a socket that arrives from here on is
        // closed as a restart without being read (`handle_socket`), and a
        // JOIN already in flight is refused by its room once the room's
        // ticket is issued (`Room::admit`).
        self.handing_over.store(true, std::sync::atomic::Ordering::SeqCst);
        self.hand_out(self.issue_tickets(key)).await
    }

    /// A ticket for every live room with somebody in it, as the frame its
    /// members are sent, and those members' queues.
    #[allow(clippy::type_complexity)]
    fn issue_tickets(
        &self,
        key: &runar::ticket::RestartKey,
    ) -> Vec<(Arc<runar::room::Room>, Vec<runar::room::PeerTx>, bytes::Bytes)> {
        let now = runar::room::unix_now();
        let mut issued = Vec::new();
        for room in self.rooms.all() {
            // A Draining room has no members now that the state moves with
            // the membership (`Room::admit`, `take_out`), but one with a
            // member must not end here for want of a ticket (FR-3), so only
            // a room on its way out is skipped.
            if matches!(room.current_state(), runar::room::RoomState::Purging | runar::room::RoomState::Dead) {
                continue;
            }
            // Issued first: issuing stops the room's epoch and way in from
            // moving (`Room::ticket_access`, under `epochs` alone), so no
            // commit or step can land while the ticket is on its way and
            // leave the members holding a ticket for a room that has moved
            // on. The peers are read after that, under the same locks, and
            // the guard is dropped before anything is awaited.
            let Some(ticket) = runar::ticket::issue(key, &room, now) else {
                continue;
            };
            // Only those who hold the room's link as it is now: someone who
            // arrived during a vote to change it, and was not given the new
            // one, gets no ticket.
            let peers = room.ticket_holders();
            if peers.is_empty() {
                continue;
            }
            let frame = crate::bifrost::restart_ticket(room.id, &ticket);
            issued.push((room, peers, frame));
        }
        issued
    }

    /// Hand every ticket to its room's members at once, and return how many
    /// rooms had one written. A room shredded since its ticket was issued is
    /// left out: the shred stops nothing from moving but the room itself, and
    /// a ticket for it would bring it back on the next process, whose
    /// tombstones are empty. One shredded after this, while a slow writer has
    /// yet to reach its ticket, has its PURGE ahead of the ticket there
    /// (`bifrost::run_connection`).
    async fn hand_out(&self, tickets: Vec<(Arc<runar::room::Room>, Vec<runar::room::PeerTx>, bytes::Bytes)>) -> usize {
        // One entry per member: the index of its room among those handed
        // out, its queue and its room's ticket.
        let mut sends = Vec::new();
        let mut issued = 0;
        for (room, peers, frame) in tickets {
            if matches!(room.current_state(), runar::room::RoomState::Purging | runar::room::RoomState::Dead) {
                continue;
            }
            sends.extend(peers.into_iter().map(|tx| (issued, tx, frame.clone())));
            issued += 1;
        }
        let results = futures_util::future::join_all(
            sends.iter().map(|(_, tx, frame)| tx.hand_ticket(frame.clone(), TICKET_SEND_WAIT)),
        )
        .await;
        // A room counts as handed over once a writer has written one of its
        // members' tickets: that member can bring the room back for everyone.
        let mut delivered = vec![false; issued];
        for ((room, _, _), written) in sends.iter().zip(&results) {
            if *written {
                delivered[*room] = true;
            }
        }
        let handed = delivered.iter().filter(|d| **d).count();
        if handed < issued {
            tracing::warn!(
                rooms = issued - handed,
                "no member of these rooms had its restart ticket written in time; unless one is written before the process exits, they end with it"
            );
        }
        handed
    }
}

pub fn build_router(state: AppState) -> axum::Router {
    crate::bifrost::router::build_router(state)
}

pub use sha2;
/// Re-exported so the fuzz crate can build a LogEntry without taking its own
/// dependency on a version that might drift from this one.
pub use bytes;


#[cfg(test)]
mod hand_over_tests {
    use super::*;
    use crate::runar::room::{PeerTx, Ttl, TtlKind};

    fn room(state: &AppState) -> Arc<crate::runar::room::Room> {
        state
            .rooms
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
    }

    /// A room shredded after its ticket was issued and before the tickets go
    /// out must not leave its members holding a way to bring it back: the
    /// next process has no tombstone for it.
    #[tokio::test]
    async fn a_room_shredded_while_the_tickets_are_issued_is_handed_none() {
        let key = crate::runar::ticket::RestartKey([0x42; 32]);
        let cfg = crate::config::Config { dist_dir: "/nonexistent".into(), ..crate::config::Config::default() };
        let state = AppState::new(cfg);
        let member = |r: &crate::runar::room::Room| {
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            let peer = PeerTx::new(tx, 1 << 20);
            let slot = peer.ticket_slot();
            r.add_peer(None, None, peer).unwrap();
            (slot, rx)
        };
        let (shredded, kept) = (room(&state), room(&state));
        let ((gone_slot, _gone_rx), (kept_slot, kept_rx)) = (member(&shredded), member(&kept));
        let tickets = state.issue_tickets(&key);
        assert_eq!(tickets.len(), 2);
        assert!(crate::surtr::purge_room(&state.rooms, &shredded, "shred-consensus").await);
        drop(kept_rx);
        state.hand_out(tickets).await;
        assert!(gone_slot.take().is_none(), "a member of a shredded room was handed a ticket for it");
        assert!(kept_slot.take().is_some());
    }

    /// Members whose queues never take their ticket must not hold up anyone
    /// else's (audit S4). Each one used to cost the handover two seconds in
    /// turn, with no overall limit, so a room of stalled members could keep
    /// every room visited after it waiting past the deploy's stop timeout,
    /// and those rooms got no ticket and ended.
    #[tokio::test(start_paused = true)]
    async fn stalled_members_do_not_delay_anyone_elses_ticket() {
        let cfg = crate::config::Config {
            restart_key: Some(crate::runar::ticket::RestartKey([0x42; 32])),
            dist_dir: "/nonexistent".into(),
            ..crate::config::Config::default()
        };
        let state = AppState::new(cfg);

        // Eight members whose writers never write anything: nobody takes
        // their ticket, as for a member whose socket is stalled.
        let stalled = room(&state);
        let mut held = Vec::new();
        for _ in 0..8 {
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            stalled.add_peer(None, None, PeerTx::new(tx, 1)).unwrap();
            held.push(rx);
        }
        // Four honest rooms with one member each, whose writers write the
        // ticket as soon as it is handed to them.
        let mut honest = Vec::new();
        for _ in 0..4 {
            let r = room(&state);
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            let peer = PeerTx::new(tx, 1 << 20);
            let slot = peer.ticket_slot();
            r.add_peer(None, None, peer).unwrap();
            honest.push(tokio::spawn(async move {
                let _rx = rx;
                slot.handed().await;
                let frame = slot.take().expect("a ticket is in the slot once it is handed");
                slot.mark_written();
                frame
            }));
        }

        let started = tokio::time::Instant::now();
        let handed = state.hand_over().await;
        let took = started.elapsed();
        assert_eq!(handed, 4, "the count is of rooms a member's ticket was written for, so the stalled room is not one");
        for writer in honest {
            let frame = writer.await.expect("an honest member's writer has its ticket when the handover ends");
            assert_eq!(frame[3], crate::bifrost::frame::FT_RESTART_TICKET);
        }
        assert!(
            took <= TICKET_SEND_WAIT + Duration::from_millis(100),
            "the handover took {took:?} with eight stalled members; it is meant to wait for all of them at once"
        );
        drop(held);
    }
}

#[cfg(test)]
mod boot_tests {
    use super::*;

    /// A room brought back after a restart keeps its salt. A missing id's
    /// made-up one used to change with the process, so asking before and
    /// after a restart told a live room from a missing one.
    #[test]
    fn a_missing_rooms_salt_survives_a_restart_like_a_live_ones() {
        let cfg = |key: Option<[u8; 32]>| crate::config::Config {
            restart_key: key.map(crate::runar::ticket::RestartKey),
            ..crate::config::Config::default()
        };
        let salt = |s: &AppState| crate::bifrost::http::dummy_salt_for(&s.ghost_key, &[7; 16]);
        let (before, after) = (AppState::new(cfg(Some([1; 32]))), AppState::new(cfg(Some([1; 32]))));
        assert_eq!(salt(&before), salt(&after));
        assert_ne!(salt(&before), salt(&AppState::new(cfg(Some([2; 32])))), "it must depend on the key");
        assert_ne!(*before.ghost_key, [1; 32], "the restart key itself is not used for it");
        assert_ne!(salt(&AppState::new(cfg(None))), salt(&AppState::new(cfg(None))), "with no key, nothing carries over");
    }
}
