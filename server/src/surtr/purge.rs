use bytes::Bytes;

use crate::bifrost::frame::{Header, FT_PURGE};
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

/// Purge this very room. A caller that already holds the room (one of its
/// connections, or the scheduler) passes it rather than its id: a newer
/// restart ticket may have replaced it under the same id since (audit S6),
/// and the replacement must not be ended by what was meant for the old room.
pub async fn purge_room(registry: &RoomRegistry, room: &std::sync::Arc<Room>, reason: &str) -> bool {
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
    registry.remove_exact(room).is_some()
}
