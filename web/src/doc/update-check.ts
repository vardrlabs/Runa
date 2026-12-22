import * as Y from "yjs";

/// Refuses an update that Yjs would fail on halfway.
///
/// Yjs reads an update and changes the document as it goes. When it stops in
/// the middle, what came before is already in, and an entry with no length
/// makes the tidying-up at the end fail as well. The document then never
/// reports a change again: nothing typed in this tab is sent, nothing anyone
/// else writes is shown, and nothing says so. Any member can send such an
/// update in ten bytes, and the room's log hands it to everyone who joins.
///
/// So all of it is read first, without touching the document. No client that
/// writes with Yjs makes what is refused here.
export function checkUpdate(update: Uint8Array): void {
  const { structs, ds } = Y.decodeUpdate(update);
  for (const struct of structs) {
    const { client, clock } = struct.id;
    checkRange(clock, struct.length);
    if (!(struct instanceof Y.Item)) continue;
    // Yjs waits for entries it does not have yet, except by the same author,
    // where it takes for granted that an entry builds on earlier ones.
    for (const on of [struct.origin, struct.rightOrigin, struct.parent]) {
      if (on instanceof Y.ID && on.client === client && on.clock >= clock) {
        throw new Error("an entry builds on one that comes after it");
      }
    }
  }
  for (const ranges of ds.clients.values()) {
    for (const { clock, len } of ranges) checkRange(clock, len);
  }
}

function checkRange(clock: number, len: number): void {
  if (len < 1 || !Number.isSafeInteger(clock + len)) throw new Error("an entry has no length, or none that can be counted");
}
