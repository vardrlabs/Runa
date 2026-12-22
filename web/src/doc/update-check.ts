import * as Y from "yjs";

/// The name of the one shared text a room's document is.
export const DOCUMENT_TEXT = "content";

/// Refuses an update that Yjs would fail on halfway.
///
/// Yjs reads an update and changes the document as it goes. When it stops in
/// the middle, what came before is already in, and an entry with no length
/// makes the tidying-up at the end fail as well. The document then never
/// reports a change again: nothing typed in this tab is sent, nothing anyone
/// else writes is shown, and nothing says so. Any member can send such an
/// update in ten bytes, and the room's log hands it to everyone who joins.
///
/// So all of it is read first, without touching the document.
///
/// And only what RÚNA writes is let in: characters of the one text, and the
/// marks deleted ones leave. Yjs has much more, and a member with a changed
/// client can send all of it. Objects and formatting take places in the text
/// that the editor does not show. Text that names another parent is reported
/// as a change to that one, and what an honest person types after it takes the
/// same parent on every tab but their own. Each made edits land on the wrong
/// characters or not arrive, in ways that were found one after another. With
/// everything in one text there is nothing for them to rest on.
export function checkUpdate(update: Uint8Array): void {
  const { structs, ds } = Y.decodeUpdate(update);
  for (const struct of structs) {
    const { client, clock } = struct.id;
    checkRange(clock, struct.length);
    // A gap, where a merged update leaves out what it does not have.
    if (struct instanceof Y.Skip) continue;
    if (!(struct instanceof Y.Item) || !isPlain(struct)) throw new Error("not something RÚNA writes in a document");
    // Yjs waits for entries it does not have yet, except by the same author,
    // where it takes for granted that an entry builds on earlier ones.
    for (const on of [struct.origin, struct.rightOrigin]) {
      if (on && on.client === client && on.clock >= clock) {
        throw new Error("an entry builds on one that comes after it");
      }
    }
  }
  for (const ranges of ds.clients.values()) {
    for (const { clock, len } of ranges) checkRange(clock, len);
  }
}

/// Text of the document, or the mark it left. An entry names its parent only
/// when it has no neighbour, and then as Yjs reads it here: by name for one of
/// the document's own, and by identity for one nested in it.
function isPlain({ content, parent, parentSub }: Y.Item): boolean {
  return (
    (content instanceof Y.ContentString || content instanceof Y.ContentDeleted) &&
    parentSub === null &&
    (parent === null || (parent as unknown) === DOCUMENT_TEXT)
  );
}

function checkRange(clock: number, len: number): void {
  if (len < 1 || !Number.isSafeInteger(clock + len)) throw new Error("an entry has no length, or none that can be counted");
}
