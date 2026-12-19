use bytes::Bytes;

use crate::bifrost::frame::{Header, FT_PURGE};
use std::sync::Arc;

use crate::runar::room::{Room, RoomRegistry, RoomState};

/// The one code path that ends a room's life, whatever the trigger: manual
/// shred, consensus shred, timer expiry, idle ceiling, or drain completion.
/// There is no second destruction path (spec §5.9.7).
///
/// The verifier (`Secret<[u8;32]>`) zeroizes on drop with the room. Ciphertext
/// buffers are not secret (spec §6.5) and are dropped promptly.
pub async fn purge(registry: &RoomRegistry, room_id: &[u8; 16], reason: &str) -> bool {
    let Some(room) = registry.get(room_id) else {
        return false;
    };
    purge_room(registry, &room, reason).await
}

/// `purge` for this exact room, held by the caller: nothing happens if the
/// registry no longer holds it under its id. A purge reached from a held room
/// (a connection's own, or one a timer has kept for 30 seconds) must never
/// end a newer room that has since taken the id.
pub async fn purge_room(registry: &RoomRegistry, room: &Arc<Room>, reason: &str) -> bool {
    if !registry.get(&room.id).is_some_and(|r| Arc::ptr_eq(&r, room)) {
        return false;
    }
    let room_id = &room.id;
    let state = room.current_state();
    if state == RoomState::Purging || state == RoomState::Dead {
        return false;
    }
    room.mark_state(RoomState::Purging);

    // Server-authored frames carry epoch 0 so clients exempt them from staleness.
    let header = Header::new(FT_PURGE, *room_id, 0, [0; 4], 0);
    let body = serde_json::json!({ "reason": reason }).to_string();
    let mut raw = header.encode();
    raw.extend_from_slice(body.as_bytes());
    let frame = Bytes::from(raw);

    room.broadcast(&frame, None).await;

    {
        let mut log = room.log.write().unwrap();
        log.drain_and_drop();
    }

    registry.remove_exact(room)
}
