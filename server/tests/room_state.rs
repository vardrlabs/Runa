//! A room's state (Active, Draining, Purging, Dead) against its membership:
//! the final server review's FR-1 and FR-3, ported from its proofs.

use std::sync::Arc;

use runa_server::bytes::Bytes;
use runa_server::config::Config;
use runa_server::runar::room::{JoinError, PeerKx, PeerTx, Room, RoomState, Ttl, TtlKind};
use runa_server::sha2::{Digest, Sha256};
use runa_server::AppState;

fn auth() -> [u8; 32] {
    let mut a = [0u8; 32];
    getrandom::fill(&mut a).unwrap();
    a
}

fn kx() -> Option<PeerKx> {
    Some(PeerKx { pubkey: { let mut v = vec![4u8; 65]; v[1] = 9; v }, sig: vec![7u8; 64] })
}

fn state() -> AppState {
    AppState::new(Config {
        restart_key: Some(runa_server::runar::ticket::RestartKey([0x42; 32])),
        dist_dir: "/nonexistent".into(),
        ..Config::default()
    })
}

fn room(state: &AppState, a: &[u8; 32]) -> Arc<Room> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).unwrap();
    let v: [u8; 32] = Sha256::digest(a).into();
    state
        .rooms
        .create_unlisted(Ttl { kind: TtlKind::IdlePeers, secs: 3600 }, false, v, 65536, 3, 1, salt, None, 32 << 20, 5, 32)
        .unwrap()
}

fn queue() -> (PeerTx, tokio::sync::mpsc::Receiver<Bytes>) {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    (PeerTx::new(tx, 4 << 20), rx)
}

/// FR-1. The relay checks a room's state and the JOIN's key well before it
/// adds the joiner, with the room's budget wait in between. A purge in that
/// gap used to let the joiner in anyway, into a room the registry, the
/// scheduler and the handover no longer see, where it could go on writing
/// against the process-wide history budget and never be sent the PURGE.
#[tokio::test]
async fn a_join_checked_before_a_purge_is_refused_after_it() {
    let st = state();
    let a = auth();
    let r = room(&st, &a);
    let (tx1, _rx1) = queue();
    r.add_peer(None, kx(), tx1).unwrap();

    assert_eq!(r.current_state(), RoomState::Active);
    let generation = r.check_auth(&a).expect("the key opens the room");
    assert!(runa_server::surtr::purge::purge_room(&st.rooms, &r, "shred-consensus").await);

    let (tx2, _rx2) = queue();
    let joined = r.join(generation, None, kx(), tx2);
    assert_eq!(joined.err(), Some(JoinError::Rekeyed), "a purged room took a joiner");
    assert_eq!(r.peer_count(), 1, "only the member the PURGE reached is listed");
}

/// FR-3. Leaving and joining used to check and set the room's state in steps
/// apart from the change to its members, so a join between a leave's count
/// and its mark could leave a room Draining with a member in it. The state
/// now moves under the same guard as the membership.
#[test]
fn the_draining_state_moves_with_the_membership() {
    let st = state();
    let a = auth();
    let r = room(&st, &a);
    let (tx, _rx) = queue();
    let id = r.add_peer(None, kx(), tx).unwrap().peer_id;
    assert_eq!(r.current_state(), RoomState::Active);
    r.remove_peer(&id);
    assert_eq!(r.current_state(), RoomState::Draining, "the last member left and the room is not draining");
    let (tx, _rx) = queue();
    r.add_peer(None, kx(), tx).unwrap();
    assert_eq!(r.current_state(), RoomState::Active, "a member came back and the room is still draining");
}

/// FR-3, its consequence. A room that is Draining with a member in it, by
/// any route, still hands that member its ticket at a restart. Only Active
/// rooms used to be handed over, so such a room ended with the process.
#[tokio::test]
async fn a_draining_room_with_a_member_is_handed_over() {
    let st = state();
    let a = auth();
    let r = room(&st, &a);
    let (peer, _rx) = queue();
    let slot = peer.ticket_slot();
    r.add_peer(None, kx(), peer).unwrap();
    r.mark_state(RoomState::Draining);
    assert_eq!(r.peer_count(), 1);
    // No writer runs here to take the ticket off its slot, so the handover
    // counts no room as delivered; what matters is that it was issued to the
    // member and the room was frozen.
    st.hand_over().await;
    assert!(slot.take().is_some(), "no ticket was issued to the member");
    let generation = r.check_auth(&a).unwrap();
    let (tx2, _rx2) = queue();
    assert_eq!(r.join(generation, None, kx(), tx2).err(), Some(JoinError::HandedOver));
}
