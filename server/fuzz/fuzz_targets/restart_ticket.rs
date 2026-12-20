#![no_main]
//! Restart tickets (PROTOCOL.md amendment I, audit S6): `ticket::open` on
//! arbitrary and mutated tickets, and the restore and replace rules behind
//! `/api/rooms/restore` under arbitrary ticket times.
//!
//! The first byte picks the mode.
//! - Raw: the rest of the input is a ticket. Nothing can open under the
//!   restart key without its MAC, so `open` must refuse it, and never panic.
//! - Mutated: a room built from the input is issued a ticket, which must open
//!   under the key with exactly what it vouches for, fail under any other key,
//!   be refused once expired or when issued over a minute ahead, and survive
//!   any number of byte edits, cuts and insertions only if what the edits
//!   leave decodes to the same body and tag.
//! - Restore: a sequence of tickets, issued at arbitrary times (0 and
//!   u64::MAX included) and counts (`seq`, for tickets from one second),
//!   restored the way `restore_room` does it (open, validate as a create,
//!   restore), with purges and purges of replaced rooms between them. Each
//!   outcome is compared with the rules, on the ticket's rank (`issued`, then
//!   `seq`): a ticket issued at 0 never restores; a newer ticket replaces a
//!   live room and an older or equal one finds it already live; a purged room
//!   comes back only from a ticket newer than the one it was restored from; a
//!   replaced room is dead, takes no joins and holds nobody, and purging it
//!   ends nothing, least of all its replacement.
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine as _;
use libfuzzer_sys::fuzz_target;
use runa_server::bifrost::http::{validate_params, CreateRoomBody, KdfBody, TtlBody, KDF_M_KIB, KDF_P, KDF_T};
use runa_server::config::Config;
use runa_server::runar::room::{
    JoinError, PeerTx, RestoreError, RestoreOutcome, Room, RoomClass, RoomRegistry, RoomState, Ttl, TtlKind,
};
use runa_server::runar::ticket::{self, RestartKey, TicketError, TICKET_LIFETIME_SECS};
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

const KEY: RestartKey = RestartKey([0x5a; 32]);
const ROOM_ID: [u8; 16] = [0x33; 16];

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
    fn u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        for x in &mut b {
            *x = self.byte();
        }
        u64::from_le_bytes(b)
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("purge_room waited on something"),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A room as the input describes it, with the canonical KDF parameters so
/// its tickets validate.
fn room_from(input: &mut Input<'_>) -> Room {
    let kinds = [TtlKind::None, TtlKind::Absolute, TtlKind::IdleEdit, TtlKind::IdlePeers];
    let kind = kinds[usize::from(input.byte() % 4)];
    let secs = if kind == TtlKind::None { 0 } else { 1 + u64::from(input.byte()) * 3600 };
    let mut verifier = [0u8; 32];
    for (i, v) in verifier.iter_mut().enumerate() {
        *v = input.byte() ^ i as u8;
    }
    let blob_len = usize::from(input.byte());
    let blob = (blob_len > 0).then(|| runa_server::bytes::Bytes::from(vec![input.byte(); blob_len * 8]));
    let class = if input.byte() & 1 == 0 {
        RoomClass::Unlisted
    } else {
        RoomClass::Named(format!("room-{}", input.byte()))
    };
    let room = Room::new(
        ROOM_ID,
        class,
        1_700_000_000 + u64::from(input.byte()),
        Ttl { kind, secs },
        input.byte() & 1 == 1,
        Some(verifier),
        KDF_M_KIB,
        KDF_T,
        KDF_P,
        [input.byte(); 16],
        blob,
        1 << 16,
        100,
        8,
    );
    let epoch = u32::from(input.byte());
    room.restore_epochs(epoch, epoch / 2);
    room.extend_ttl(u64::from(input.byte()) * 60);
    room
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => raw(rest),
        1 => mutated(&mut Input(rest)),
        _ => restores(&mut Input(rest)),
    }
});

fn raw(rest: &[u8]) {
    let s = String::from_utf8_lossy(rest);
    for now in [0, 1_800_000_000, u64::MAX] {
        assert!(ticket::open(&KEY, &s, now).is_err(), "a ticket nobody issued opened");
    }
}

fn mutated(input: &mut Input<'_>) {
    let room = room_from(input);
    let issued = input.u64();
    let Some(t) = ticket::issue(&KEY, &room, issued) else {
        panic!("no ticket for a room with a verifier");
    };
    // `expires` saturates, so a ticket issued at u64::MAX has no lifetime.
    if issued == u64::MAX {
        assert_eq!(ticket::open(&KEY, &t, issued), Err(TicketError::Expired));
        return;
    }
    let body = ticket::open(&KEY, &t, issued).expect("a fresh ticket does not open");
    assert_eq!(body.id, hex(&ROOM_ID));
    assert_eq!(body.issued, issued);
    assert_eq!(body.expires, issued.saturating_add(TICKET_LIFETIME_SECS));
    let view = room.access_view();
    assert_eq!((body.epoch, body.root_epoch), (view.epoch, view.root_epoch));
    assert_eq!(ticket::open(&RestartKey([0x5b; 32]), &t, issued), Err(TicketError::BadSignature));
    if issued < u64::MAX - TICKET_LIFETIME_SECS {
        assert_eq!(ticket::open(&KEY, &t, issued + TICKET_LIFETIME_SECS), Err(TicketError::Expired));
    }
    if issued > 61 {
        assert_eq!(ticket::open(&KEY, &t, issued - 61), Err(TicketError::Expired));
    }

    let mut bytes = t.clone().into_bytes();
    let edits = 1 + input.byte() % 4;
    for _ in 0..edits {
        let pos = (usize::from(input.byte()) << 8 | usize::from(input.byte())) % (bytes.len() + 1);
        match input.byte() % 4 {
            0 if pos < bytes.len() => bytes[pos] = input.byte(),
            1 if pos < bytes.len() => {
                bytes.remove(pos);
            }
            2 => bytes.insert(pos, input.byte()),
            _ => bytes.truncate(pos),
        }
    }
    let edited = String::from_utf8_lossy(&bytes);
    if let Ok(opened) = ticket::open(&KEY, &edited, issued) {
        let parts = |s: &str| {
            let (b, tag) = s.split_once('.')?;
            Some((B64U.decode(b).ok()?, B64U.decode(tag).ok()?))
        };
        assert_eq!(parts(&edited), parts(&t), "an edited ticket opened with a different body or tag");
        assert_eq!(opened, body);
    }
}

/// The room the registry holds, as the model sees it: `from` is the rank
/// (`ticket::rank`) of the ticket it was restored from.
struct Live {
    room: Arc<Room>,
    from: u64,
}

/// The `issued` and `seq` of a rank.
fn unrank(r: u64) -> (u64, u32) {
    (ticket::rank_issued(r), (r & 0xff_ffff) as u32)
}

fn restores(input: &mut Input<'_>) {
    let cfg = Config::default();
    let reg = RoomRegistry::with_limits(4, 1 << 22);
    let seed = room_from(input);
    // Tickets are made with `issue_with`, at the time and count the input
    // picks: `issue` ranks each above the seed's last, so it could never
    // make an older one. Reading the way in hands the seed over, which
    // matters to nobody here.
    let (view, verifier, _) = seed.ticket_access(1);
    let Some(verifier) = verifier else { return };
    let mut live: Option<Live> = None;
    let mut tombstone: Option<u64> = None;
    let mut old: Vec<Arc<Room>> = Vec::new();

    for _ in 0..24 {
        if input.0.is_empty() {
            break;
        }
        match input.byte() % 4 {
            0 | 1 => {
                // A ticket issued at a time relative to the live room's own,
                // or to the tombstone's.
                let near = live.as_ref().map(|l| l.from).or(tombstone).unwrap_or(ticket::rank(1, 0));
                let (issued, seq) = match input.byte() % 8 {
                    0 => (0, 0),
                    1 => (u64::MAX - u64::from(input.byte() % 2), 0),
                    2 => unrank(live.as_ref().map_or(ticket::rank(1, 0), |l| l.from)),
                    3 => unrank(live.as_ref().map_or(ticket::rank(1, 0), |l| l.from.saturating_sub(1))),
                    4 => unrank(tombstone.unwrap_or(ticket::rank(1, 0))),
                    // The same second, a later count.
                    5 => {
                        let (i, q) = unrank(near);
                        (i, q.saturating_add(1 + u32::from(input.byte() % 4)))
                    }
                    _ => {
                        let (i, _) = unrank(near);
                        (i.saturating_add(1 + u64::from(input.byte())), u32::from(input.byte() % 3))
                    }
                };
                let rank = ticket::rank(issued, seq);
                // Every ticket vouches for the room as the previous process
                // had it: the seed's settings, which every restore copies.
                let Some(t) = ticket::issue_with(&KEY, &seed, &view, &verifier, issued, seq) else { panic!("no ticket") };
                if issued == u64::MAX {
                    assert_eq!(ticket::open(&KEY, &t, issued), Err(TicketError::Expired));
                    continue;
                }
                let Ok(tk) = ticket::open(&KEY, &t, issued) else { panic!("a fresh ticket does not open") };
                assert!(tk.root_epoch <= tk.epoch);
                let as_create = CreateRoomBody {
                    id: None,
                    name: tk.name.clone(),
                    suffix: Some(false),
                    verifier: Some(tk.verifier.clone()),
                    kdf: KdfBody { m_kib: tk.m_kib, t: tk.t, p: tk.p, salt: tk.salt.clone() },
                    ttl: TtlBody { kind: tk.ttl_kind.clone(), secs: tk.ttl_secs },
                    ceiling_optout: tk.optout,
                    config_blob: tk.config_blob.clone(),
                };
                let Ok(params) = validate_params(&as_create, &cfg) else { continue };
                let outcome = reg.restore(
                    ROOM_ID,
                    tk.name.as_deref(),
                    tk.created,
                    params.ttl,
                    tk.ttl_ext,
                    params.ceiling_optout,
                    params.verifier_key,
                    params.m,
                    params.t,
                    params.p,
                    params.salt,
                    params.config_blob.map(runa_server::bytes::Bytes::from),
                    1 << 16,
                    100,
                    8,
                    tk.epoch,
                    tk.root_epoch,
                    tk.issued,
                    tk.seq,
                );
                assert_eq!((tk.issued, tk.seq), (issued, seq));
                match (outcome, issued, &live) {
                    (Err(RestoreError::Retired), 0, _) => {}
                    (_, 0, _) => panic!("a ticket issued at 0 was honoured"),
                    (Ok(RestoreOutcome::Replaced(new)), _, Some(l)) => {
                        assert!(rank > l.from, "an older or equal ticket replaced the room");
                        let gone = l.room.clone();
                        assert!(gone.is_replaced());
                        assert_eq!(gone.current_state(), RoomState::Dead);
                        assert_eq!(gone.peer_count(), 0);
                        let (tx, _rx) = tokio::sync::mpsc::channel(4);
                        assert_eq!(gone.add_peer(None, None, PeerTx::new(tx, 1 << 16)).unwrap_err(), JoinError::Replaced);
                        assert_eq!(new.restored_from(), issued);
                        assert!(Arc::ptr_eq(&reg.get(&ROOM_ID).unwrap(), &new));
                        assert_eq!(new.newest_ticket(), rank);
                        old.push(gone);
                        live = Some(Live { room: new, from: rank });
                    }
                    (Ok(RestoreOutcome::AlreadyLive), _, Some(l)) => {
                        assert!(rank <= l.from, "a newer ticket did not replace the room");
                    }
                    (Ok(RestoreOutcome::Restored(new)), _, None) => {
                        assert!(tombstone.is_none_or(|t| rank > t), "a ticket no newer than the tombstone restored");
                        assert_eq!(new.restored_from(), issued);
                        assert_eq!((new.epoch(), new.root_epoch()), (tk.epoch, tk.root_epoch));
                        assert_eq!(new.newest_ticket(), rank);
                        live = Some(Live { room: new, from: rank });
                    }
                    (Err(RestoreError::Retired), _, None) => {
                        assert!(tombstone.is_some_and(|t| rank <= t), "a ticket was refused with no tombstone against it");
                    }
                    (o, _, l) => panic!(
                        "unexpected outcome {} with live {:?}",
                        match o {
                            Ok(RestoreOutcome::Restored(_)) => "Restored".to_string(),
                            Ok(RestoreOutcome::Replaced(_)) => "Replaced".to_string(),
                            Ok(RestoreOutcome::AlreadyLive) => "AlreadyLive".to_string(),
                            Err(e) => format!("{e:?}"),
                        },
                        l.as_ref().map(|l| l.from),
                    ),
                }
            }
            2 => {
                // The live room is purged.
                if let Some(l) = live.take() {
                    let done = block_on(runa_server::surtr::purge::purge_room(&reg, &l.room, "fuzz"));
                    assert!(done, "the registry's own room was not purged");
                    assert!(reg.get(&ROOM_ID).is_none());
                    tombstone = Some(l.from);
                }
            }
            _ => {
                // Something still holding a replaced room purges it.
                if !old.is_empty() {
                    let k = usize::from(input.byte()) % old.len();
                    let before = reg.get(&ROOM_ID);
                    let done = block_on(runa_server::surtr::purge::purge_room(&reg, &old[k], "fuzz"));
                    assert!(!done, "a replaced room was purged");
                    let after = reg.get(&ROOM_ID);
                    assert_eq!(before.is_some(), after.is_some());
                    if let (Some(b), Some(a)) = (before, after) {
                        assert!(Arc::ptr_eq(&a, &b), "purging a replaced room changed the registry");
                        assert_eq!(a.current_state(), RoomState::Active);
                    }
                }
            }
        }
    }
}
