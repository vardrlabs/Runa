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
///
/// Numbers matter as much as kinds. What Yjs cannot take in yet it parks, as
/// differences from one entry to the next, and passes on in every snapshot. A
/// number too large to count, or deletions out of order, cannot be read back
/// from there, by this tab or by whoever gets its snapshot.
export function checkUpdate(update: Uint8Array): Contents {
  const { structs, ds } = Y.decodeUpdate(update);
  const authors = new Set<number>();
  for (const struct of structs) {
    const { client, clock } = struct.id;
    authors.add(client);
    checkNumber(client);
    checkRange(clock, struct.length);
    // A gap, where a merged update leaves out what it does not have.
    if (struct instanceof Y.Skip) continue;
    if (!(struct instanceof Y.Item) || !isPlain(struct)) throw new Error("not something RÚNA writes in a document");
    // Yjs waits for entries it does not have yet, except by the same author,
    // where it takes for granted that an entry builds on earlier ones.
    for (const on of [struct.origin, struct.rightOrigin]) {
      if (!on) continue;
      checkNumber(on.client);
      checkNumber(on.clock);
      if (on.client === client && on.clock >= clock) throw new Error("an entry builds on one that comes after it");
    }
  }
  // An update begins with how many authors it lists. Of one who is listed twice
  // Yjs takes in only the last part, and what is read here is both.
  if (firstNumber(update) !== authors.size) throw new Error("an author is listed twice, or with nothing");
  for (const [client, ranges] of ds.clients) {
    checkNumber(client);
    let end = 0;
    for (const { clock, len } of ranges) {
      checkRange(clock, len);
      if (clock < end) throw new Error("deletions out of order");
      end = clock + len;
    }
  }
  return { structs, ds };
}

export type Contents = ReturnType<typeof Y.decodeUpdate>;

/// Whether an update says anything about what `client` writes from `clock` on.
/// Nobody can know of that before the tab itself has written it.
export function runsAhead({ structs, ds }: Contents, client: number, clock: number): boolean {
  return (
    structs.some(({ id, length }) => id.client === client && id.clock + length > clock) ||
    (ds.clients.get(client) ?? []).some((range) => range.clock + range.len > clock)
  );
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

function firstNumber(update: Uint8Array): number {
  let n = 0;
  for (let i = 0, unit = 1; i < update.length; i++, unit *= 128) {
    n += (update[i] & 127) * unit;
    if (update[i] < 128) break;
  }
  return n;
}

function checkRange(clock: number, len: number): void {
  checkNumber(clock + len);
  if (len < 1) throw new Error("an entry has no length");
}

function checkNumber(n: number): void {
  if (!Number.isSafeInteger(n)) throw new Error("a number too large to count with");
}
