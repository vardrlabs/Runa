#![no_main]
//! EVICT_COMMIT as the room decides it (PROTOCOL.md amendment K):
//! `Room::admit_commit`, the cheap check before any signature, and
//! `Room::commit_eviction`, the decision and the swap under the room's locks,
//! both of which run `check_commit`. Driven with arbitrary joins (three
//! signing keys, so one person can hold several connections, with and without
//! a key-agreement key), leaves, removal requests and cancels, steps, restart
//! tickets being handed out, an arbitrary clock (`runar::room::fuzz_clock`)
//! and commits whose header epoch, root, sender, voters, voter keys, target
//! and new way in all come from the input: the way in sometimes being the
//! room's current one, the target sometimes named under a key it does not
//! hold, and a voter sometimes one who has left.
//!
//! What it asserts, against a model of the room's way in and its requests:
//! - SameWayIn: a commit that keeps the room's current verifier never
//!   applies, and is refused as such once the epoch and root are right;
//! - an applied commit was sent by one of its voters, at the room's epoch
//!   and root, within 150 s of that sender's own request, with no ticket
//!   handed out; each voter but the sender had sent a vote since that
//!   request; its voters were connected under the keys they were checked
//!   against, joined before the request, and are the whole of that cohort
//!   apart from the target; afterwards the room is one epoch on and that
//!   epoch is its root, opens with the new key and not the old, refuses a
//!   join checked at the old generation, holds no connection the target
//!   covers, none that did not vote and none without a key-agreement key,
//!   and no second commit applies without a new request;
//! - the cheap check and the decision agree: a commit the decision applies
//!   passed the cheap check, and one the cheap check passed applies (or the
//!   room is at its last epoch) when the keys it returned are used;
//! - once a ticket is handed out, no commit and no step moves the room.
use libfuzzer_sys::fuzz_target;
use runa_server::bytes::Bytes;
use runa_server::heimdall::verifier::hash_auth_key;
use runa_server::runar::epoch::Offer;
use runa_server::runar::evict::{key_digest, Refusal, Target};
use runa_server::runar::room::{fuzz_clock, test_salt, JoinError, PeerKx, PeerTx, ReRoot, Room, RoomClass, Ttl, TtlKind};
use std::collections::HashMap;
use std::time::{Duration, Instant};

type Id = [u8; 16];

const WINDOW: Duration = Duration::from_secs(150);
const KEYS: [[u8; 32]; 3] = [[1; 32], [2; 32], [3; 32]];
const WRONG_KEY: [u8; 32] = [0xff; 32];
/// Auth keys whose hashes are the verifiers a commit may install.
const AUTH: [[u8; 32]; 4] = [[0x41; 32], [0x42; 32], [0x43; 32], [0x44; 32]];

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

struct Peer {
    id: Id,
    key: usize,
    _rx: tokio::sync::mpsc::Receiver<Bytes>,
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let start_epoch = match input.byte() % 4 {
        0 => u32::MAX - 2,
        1 => 7,
        _ => 0,
    };
    let room = Room::new(
        [5; 16],
        RoomClass::Unlisted,
        1_800_000_000,
        Ttl { kind: TtlKind::None, secs: 0 },
        false,
        Some(hash_auth_key(&AUTH[0])),
        65536,
        3,
        1,
        test_salt(),
        None,
        1 << 20,
        1000,
        6,
    );
    if start_epoch != 0 {
        room.restore_epochs(start_epoch, start_epoch);
    }
    let t0 = Instant::now();
    let mut clock = Duration::ZERO;
    let mut way_in = 0usize;
    let mut generation = 0u64;
    let mut handed = false;
    let mut next_seq = 1u64;
    let mut peers: Vec<Peer> = Vec::new();
    let mut gone: Vec<Id> = Vec::new();
    // Each sender's latest request: when, and the next join's sequence then.
    // And where it stands among the requests and votes so far.
    let mut requests: HashMap<Id, (Duration, u64, u64)> = HashMap::new();
    let mut votes: HashMap<Id, u64> = HashMap::new();
    let mut order = 0u64;
    let frame = Bytes::from(vec![0u8; 40]);
    let err = Bytes::from_static(b"E");

    let mut ops = 0;
    while !input.0.is_empty() {
        ops += 1;
        if ops > 200 {
            break;
        }
        fuzz_clock::set(Some(t0 + clock));
        let now = t0 + clock;
        let op = input.byte();
        let arg = input.byte();
        let live = |room: &Room, id: &Id| room.is_live(id);
        match op % 12 {
            0 | 1 => {
                let key = usize::from(arg % 3);
                let kx = (arg & 4 == 0).then(|| PeerKx { pubkey: vec![4; 65], sig: vec![1; 64] });
                let (tx, rx) = tokio::sync::mpsc::channel(1024);
                let gen = if arg & 8 != 0 && generation > 0 { generation - 1 } else { generation };
                match room.join(gen, Some(KEYS[key].to_vec()), kx, PeerTx::new(tx, 1 << 20)) {
                    Ok((e, view)) => {
                        assert_eq!(gen, generation, "a join checked at an old generation got in");
                        assert!(!handed, "a join got in after the ticket was handed out");
                        assert_eq!(e.joined_at_seq, next_seq);
                        assert_eq!(view.epoch, room.epoch());
                        next_seq += 1;
                        peers.push(Peer { id: e.peer_id, key, _rx: rx });
                    }
                    Err(JoinError::Rekeyed) => assert_ne!(gen, generation),
                    Err(JoinError::HandedOver) => assert!(handed),
                    Err(_) => {}
                }
            }
            2 => {
                if !peers.is_empty() {
                    let p = peers.swap_remove(usize::from(arg) % peers.len());
                    room.remove_peer(&p.id);
                    gone.push(p.id);
                    requests.remove(&p.id);
                }
            }
            3 => {
                if !peers.is_empty() {
                    let id = peers[usize::from(arg) % peers.len()].id;
                    assert_eq!(room.note_evict_request(id), live(&room, &id), "a room made here refused a request");
                    if live(&room, &id) {
                        order += 1;
                        requests.insert(id, (clock, next_seq, order));
                    }
                }
            }
            4 => {
                if !peers.is_empty() {
                    room.note_evict_cancel(peers[usize::from(arg) % peers.len()].id);
                }
            }
            5 => {
                if !peers.is_empty() {
                    let id = peers[usize::from(arg) % peers.len()].id;
                    let epoch = room.epoch();
                    let header = epoch.wrapping_add(u32::from(input.byte() % 2));
                    let offer = room.step_epoch(header, now, Duration::ZERO, &frame, id, &err);
                    if handed {
                        assert_eq!(offer, Offer::Refused, "a step moved a handed-over room");
                    }
                    if offer == Offer::Advanced {
                        assert_eq!(room.epoch(), header);
                    } else {
                        assert_eq!(room.epoch(), epoch);
                    }
                    let roster: Vec<Id> = room.roster().iter().map(|e| e.peer_id).collect();
                    peers.retain(|p| roster.contains(&p.id));
                }
            }
            6 => {
                clock += if arg & 0x80 == 0 {
                    Duration::from_millis(u64::from(arg) * 250)
                } else {
                    Duration::from_secs(u64::from(arg & 0x7f) * 3)
                };
            }
            10 | 11 => {
                // Votes: everyone's, or one member's.
                for (i, p) in peers.iter().enumerate() {
                    if op % 12 == 11 || i == usize::from(arg) % peers.len() {
                        room.note_evict_vote(p.id);
                        order += 1;
                        votes.insert(p.id, order);
                    }
                }
            }
            7 => {
                if arg == 0xa5 {
                    let _ = room.ticket_access(1_800_000_000);
                    handed = true;
                }
            }
            _ => {
                if peers.is_empty() {
                    continue;
                }
                let sender = peers[usize::from(arg) % peers.len()].id;
                let mask = input.byte();
                let shape = input.byte();
                let epoch = room.epoch();
                let root_epoch = room.root_epoch();
                let header = match shape & 3 {
                    0 => epoch.wrapping_sub(1),
                    3 => epoch.wrapping_add(1),
                    _ => epoch,
                };
                let root = if shape & 4 == 0 { root_epoch } else { root_epoch.wrapping_add(1) };
                // The voters: a subset of the peers, the sender first if it is
                // among them, some under a key they do not hold.
                let mut voters: Vec<(Id, Vec<u8>)> = Vec::new();
                for (i, p) in peers.iter().enumerate().take(8) {
                    if mask & (1 << i) != 0 {
                        let key = if shape & 0x40 != 0 && i == 0 { WRONG_KEY } else { KEYS[p.key] };
                        voters.push((p.id, key.to_vec()));
                    }
                }
                if shape & 0x80 != 0 {
                    if let Some(v) = voters.first().cloned() {
                        voters.push(v);
                    }
                }
                let target = match (shape >> 3) & 3 {
                    0 => None,
                    1 => {
                        // Named, under a key it does not hold.
                        let p = &peers[usize::from(mask) % peers.len()];
                        Some(Target { peer_id: p.id, key_digest: key_digest(&KEYS[(p.key + 1) % 3]) })
                    }
                    2 => {
                        let p = &peers[usize::from(mask) % peers.len()];
                        Some(Target { peer_id: p.id, key_digest: key_digest(&KEYS[p.key]) })
                    }
                    _ => Some(Target { peer_id: [0xdd; 16], key_digest: key_digest(&KEYS[usize::from(mask % 3)]) }),
                };
                let auth_byte = input.byte();
                let new_auth = usize::from(auth_byte % 4);
                // A voter who has left since.
                if auth_byte & 0x80 != 0 {
                    if let Some(g) = gone.last() {
                        voters.push((*g, KEYS[0].to_vec()));
                    }
                }
                let verifier = hash_auth_key(&AUTH[new_auth]);
                let same_way_in = new_auth == way_in;
                let voter_ids: Vec<Id> = voters.iter().map(|(v, _)| *v).collect();
                let before: Vec<(Id, Option<Vec<u8>>, bool, u64)> = room
                    .roster()
                    .into_iter()
                    .map(|e| (e.peer_id, e.pubkey, e.kx.is_some(), e.joined_at_seq))
                    .collect();

                let cheap = room.admit_commit(header, target, &voter_ids, &verifier, sender, now);
                let use_cheap_keys = shape & 0x20 != 0;
                let voters_for_commit = match (&cheap, use_cheap_keys) {
                    (Ok((_, v)), true) => v.clone(),
                    _ => voters.clone(),
                };
                let rr = ReRoot {
                    at_epoch: header,
                    root: match (&cheap, use_cheap_keys) {
                        (Ok((r, _)), true) => *r,
                        _ => root,
                    },
                    target,
                    voters: voters_for_commit.clone(),
                    verifier,
                    salt: [new_auth as u8; 16],
                    config_blob: None,
                };
                // No restart key: the ticket a commit hands the members who stayed
                // (audit T1) is restart_ticket's ground, and its frame in the
                // queues would change what this target's model expects.
                let decided = room.commit_eviction(&rr, now, &frame, sender, &err, &err, None);

                if handed {
                    assert_eq!(cheap.as_ref().err(), Some(&Refusal::HandedOver));
                    assert_eq!(decided, Err(Refusal::HandedOver), "a commit moved a handed-over room");
                }
                if same_way_in {
                    assert!(decided.is_err(), "a commit kept the room's way in");
                    if !handed && header == epoch {
                        assert_eq!(cheap.as_ref().err(), Some(&Refusal::SameWayIn), "cheap check: {:?}", cheap.as_ref().err());
                        if rr.root == root_epoch {
                            assert_eq!(decided, Err(Refusal::SameWayIn));
                        }
                    }
                }
                if let (Ok(_), true) = (&cheap, use_cheap_keys) {
                    assert!(
                        matches!(decided, Ok(_) | Err(Refusal::LastEpoch)),
                        "the cheap check passed and the decision refused: {decided:?}",
                    );
                }
                match decided {
                    Ok(new_epoch) => {
                        assert!(cheap.is_ok(), "applied a commit the cheap check refused: {:?}", cheap.err());
                        assert!(!same_way_in && !handed);
                        assert_eq!(header, epoch);
                        assert_eq!(rr.root, root_epoch);
                        assert!(voter_ids.contains(&sender), "applied a commit its sender did not vote for");
                        let (at, since, asked) = *requests.get(&sender).expect("applied with no request on record");
                        assert!(clock - at < WINDOW, "applied a commit from a request {:?} old", clock - at);
                        // The voters: connected, under the keys checked, from
                        // before the request, and the whole cohort.
                        for (v, key) in &voters_for_commit {
                            let p = before.iter().find(|p| p.0 == *v).expect("a voter was not connected");
                            assert_eq!(p.1.as_deref(), Some(key.as_slice()), "a voter's key was not its own");
                            assert!(p.3 < since, "a voter joined after the request");
                            assert!(
                                *v == sender || votes.get(v).is_some_and(|voted| *voted > asked),
                                "applied an approval from a voter who has not answered this request",
                            );
                        }
                        for p in &before {
                            let covered = target.is_some_and(|t| t.covers(&p.0, p.1.as_deref()));
                            if p.3 < since && !covered {
                                assert!(voter_ids.contains(&p.0), "a cohort member did not vote");
                            }
                        }
                        assert_eq!(new_epoch, epoch + 1);
                        assert_eq!(room.epoch(), new_epoch);
                        assert_eq!(room.root_epoch(), new_epoch);
                        assert!(room.check_auth(&AUTH[new_auth]).is_some(), "the new key does not open the room");
                        assert!(room.check_auth(&AUTH[way_in]).is_none(), "the old key still opens the room");
                        way_in = new_auth;
                        generation += 1;
                        assert_eq!(room.check_auth(&AUTH[way_in]), Some(generation));
                        for e in room.roster() {
                            assert!(e.kx.is_some(), "a peer without a key-agreement key stayed");
                            assert!(!target.is_some_and(|t| t.covers(&e.peer_id, e.pubkey.as_deref())), "the target stayed");
                            assert!(voter_ids.contains(&e.peer_id), "a connection that was not asked stayed");
                        }
                        requests.clear();
                        let roster: Vec<Id> = room.roster().iter().map(|e| e.peer_id).collect();
                        peers.retain(|p| roster.contains(&p.id));
                        // No second commit without a new request.
                        let again = ReRoot {
                            at_epoch: new_epoch,
                            root: new_epoch,
                            target: None,
                            voters: rr.voters.clone(),
                            verifier: hash_auth_key(&AUTH[(new_auth + 1) % 4]),
                            salt: [0; 16],
                            config_blob: None,
                        };
                        assert!(room.commit_eviction(&again, now, &frame, sender, &err, &err, None).is_err(), "a commit applied twice");
                    }
                    Err(_) => {
                        assert_eq!(room.epoch(), epoch, "a refused commit moved the epoch");
                        assert!(room.check_auth(&AUTH[way_in]).is_some(), "a refused commit changed the way in");
                    }
                }
            }
        }
    }
    fuzz_clock::set(None);
});
