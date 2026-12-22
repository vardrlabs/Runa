//! A room's state against a purge running on another thread: the final
//! server review's round 2 (R2-1), ported from its stress test. admit
//! (Draining to Active) and take_out (Active to Draining) each read the state
//! and then wrote it in two takes of the `state` lock, and purge_room marked
//! Purging without the `peers` guard, so a purge's mark landing between the
//! two was overwritten (5 and 1 in 60,000 runs) and a later JOIN got into the
//! purged room. Every change is now one compare-and-set under one hold.

use std::sync::{Arc, Barrier};

use runa_server::bytes::Bytes;
use runa_server::config::Config;
use runa_server::runar::room::{PeerKx, PeerTx, Room, RoomState, Ttl, TtlKind};
use runa_server::sha2::{Digest, Sha256};
use runa_server::AppState;

fn spin(n: u32) {
    for _ in 0..n {
        std::hint::spin_loop();
    }
}

fn jitter() -> (u32, u32) {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).unwrap();
    (u32::from(u16::from_le_bytes([b[0], b[1]])) % 3000, u32::from(u16::from_le_bytes([b[2], b[3]])) % 3000)
}

fn kx() -> Option<PeerKx> {
    Some(PeerKx { pubkey: { let mut v = vec![4u8; 65]; v[1] = 9; v }, sig: vec![7u8; 64] })
}

fn queue() -> (PeerTx, tokio::sync::mpsc::Receiver<Bytes>) {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    (PeerTx::new(tx, 4 << 20), rx)
}

fn fresh(st: &AppState) -> (Arc<Room>, [u8; 32]) {
    let mut a = [0u8; 32];
    getrandom::fill(&mut a).unwrap();
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).unwrap();
    let v: [u8; 32] = Sha256::digest(a).into();
    let r = st
        .rooms
        .create_unlisted(Ttl { kind: TtlKind::IdlePeers, secs: 3600 }, false, v, 65536, 3, 1, salt, None, 1 << 20, 1000, 32)
        .unwrap();
    (r, a)
}

/// The purge as purge_room runs it, on its own runtime.
fn purge(rt: &tokio::runtime::Runtime, st: &AppState, r: &Arc<Room>) -> bool {
    rt.block_on(runa_server::surtr::purge::purge_room(&st.rooms, r, "shred-consensus"))
}

#[test]
fn a_purge_racing_a_join_into_a_draining_room() {
    let st = AppState::new(Config { max_rooms: 100_000, dist_dir: "/nonexistent".into(), ..Config::default() });
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let (mut overwritten, mut zombies, mut joined_after) = (0, 0, 0);
    let n = 60_000;
    for _ in 0..n {
        let (r, a) = fresh(&st);
        // An empty room drains: one member in and out.
        let (tx, _rx) = queue();
        let first = r.add_peer(None, kx(), tx).unwrap();
        r.remove_peer(&first.peer_id);
        assert_eq!(r.current_state(), RoomState::Draining);
        let generation = r.check_auth(&a).unwrap();
        let go = Arc::new(Barrier::new(2));
        let (r2, g2) = (r.clone(), go.clone());
        let (ja, jb) = jitter();
        let joiner = std::thread::spawn(move || {
            let (tx, rx) = queue();
            g2.wait();
            spin(ja);
            (r2.join(generation, None, kx(), tx).is_ok(), rx)
        });
        go.wait();
        spin(jb);
        let purged = purge(&rt, &st, &r);
        let (joined, _rx) = joiner.join().unwrap();
        if purged && r.current_state() == RoomState::Active {
            overwritten += 1;
            // What FR-1 was about: a JOIN that looked the room up before it
            // was removed now gets in.
            let (tx, _rx2) = queue();
            if r.join(generation, None, kx(), tx).is_ok() {
                zombies += 1;
            }
        }
        if joined {
            joined_after += 1;
        }
    }
    eprintln!("join vs purge on a draining room: {n} runs, {joined_after} joins got in, purge mark overwritten with Active {overwritten}, later joins admitted to the purged room {zombies}");
    assert_eq!(overwritten, 0, "a purge's mark was overwritten {overwritten} times in {n}");
}

#[test]
fn a_purge_racing_the_last_member_leaving() {
    let st = AppState::new(Config { max_rooms: 100_000, dist_dir: "/nonexistent".into(), ..Config::default() });
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let (mut overwritten, mut zombies) = (0, 0);
    let n = 60_000;
    for _ in 0..n {
        let (r, a) = fresh(&st);
        let (tx, _rx) = queue();
        let only = r.add_peer(None, kx(), tx).unwrap();
        let generation = r.check_auth(&a).unwrap();
        let go = Arc::new(Barrier::new(2));
        let (r2, g2) = (r.clone(), go.clone());
        let (ja, jb) = jitter();
        let leaver = std::thread::spawn(move || {
            g2.wait();
            spin(ja);
            r2.remove_peer(&only.peer_id)
        });
        go.wait();
        spin(jb);
        let purged = purge(&rt, &st, &r);
        leaver.join().unwrap();
        if purged && r.current_state() == RoomState::Draining {
            overwritten += 1;
            let (tx, _rx2) = queue();
            if r.join(generation, None, kx(), tx).is_ok() {
                zombies += 1;
            }
        }
    }
    eprintln!("last leave vs purge: {n} runs, purge mark overwritten with Draining {overwritten}, later joins admitted to the purged room {zombies}");
    assert_eq!(overwritten, 0, "a purge's mark was overwritten {overwritten} times in {n}");
}

/// Two purges of one room at once (the scheduler and a consensus, say): only
/// one may broadcast PURGE and end it. Both used to pass the state check
/// before either marked the room.
#[test]
fn two_purges_at_once_end_the_room_once() {
    let st = AppState::new(Config { max_rooms: 100_000, dist_dir: "/nonexistent".into(), ..Config::default() });
    let n = 20_000;
    let mut both = 0;
    for _ in 0..n {
        let (r, _a) = fresh(&st);
        let (tx, _rx) = queue();
        r.add_peer(None, kx(), tx).unwrap();
        let go = Arc::new(Barrier::new(2));
        let (st2, r2, g2) = (st.clone(), r.clone(), go.clone());
        let (ja, jb) = jitter();
        let other = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            g2.wait();
            spin(ja);
            purge(&rt, &st2, &r2)
        });
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        go.wait();
        spin(jb);
        let mine = purge(&rt, &st, &r);
        let theirs = other.join().unwrap();
        if mine && theirs {
            both += 1;
        }
    }
    eprintln!("two purges at once: {n} runs, both went ahead {both}");
    assert_eq!(both, 0, "two purges both went ahead {both} times in {n}");
}
