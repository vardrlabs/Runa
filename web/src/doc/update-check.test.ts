// What a member can send that Yjs would fail on halfway. The document then
// stopped reporting changes: what was typed in that tab never left it, and
// what others wrote never showed, on every tab at once and for whoever joined
// later.
import { describe, expect, it } from "vitest";
import * as Y from "yjs";
import { checkUpdate } from "./update-check";
import { RunaDoc, wrapWithLengthAndPad } from "./ydoc";

const settle = () => new Promise((r) => setTimeout(r, 10));

function member(first?: Uint8Array) {
  const sent: Uint8Array[] = [];
  const doc = new RunaDoc({
    coalescingMs: 0,
    transport: { sendUpdate: async (u) => void sent.push(u), sendSnapshot: async () => {}, sendSyncRequest: () => {} },
  });
  if (first) doc.applyRemote(first);
  let told = 0;
  doc.text.observe(() => (told += 1));
  return {
    doc,
    sent,
    get told() {
      return told;
    },
    async type(s: string) {
      doc.ydoc.transact(() => doc.text.insert(doc.text.length, s), "local");
      await settle();
    },
    /// As the page does: one that cannot be read is dropped.
    take(update: Uint8Array) {
      try {
        doc.applyRemote(wrapWithLengthAndPad(update));
        return true;
      } catch {
        return false;
      }
    },
  };
}

/// Author 7 writes in the document's text, by hand: Yjs writes none of these.
const TEXT = [1, 7, 99, 111, 110, 116, 101, 110, 116];
const UNREADABLE: [string, number[]][] = [
  ["a deleted entry of no length", [1, 1, 7, 0, 1, ...TEXT, 0, 0]],
  ["an empty text", [1, 1, 7, 0, 4, ...TEXT, 0, 0]],
  ["an empty list", [1, 1, 7, 0, 8, ...TEXT, 0, 0]],
  ["a removed entry of no length", [1, 1, 7, 0, 0, 0, 0]],
  ["a gap of no length", [1, 1, 7, 0, 10, 0, 0]],
  ["a deletion of nothing", [0, 1, 7, 1, 0, 0]],
  ["an entry that follows itself", [1, 1, 7, 0, 132, 7, 0, 1, 120, 0]],
  ["an entry that comes before a later one of its author", [1, 1, 7, 0, 68, 7, 3, 1, 120, 0]],
  ["an entry inside a later one of its author", [1, 1, 7, 0, 4, 0, 7, 5, 1, 120, 0]],
  ["deletions out of order", [0, 1, 9, 2, 254, 255, 255, 255, 255, 255, 255, 15, 1, 5, 1]],
  ["deletions out of order, in two lists", [0, 2, 9, 1, 254, 255, 255, 255, 255, 255, 255, 15, 1, 9, 1, 5, 1]],
  ["an author listed twice", [2, 1, 7, 0, 4, ...TEXT, 1, 120, 1, 7, 1, 132, 7, 0, 1, 121, 0]],
  ["an author listed twice with another between", [3, 1, 7, 0, 4, ...TEXT, 1, 120, 1, 6, 0, 4, ...TEXT, 1, 120, 1, 7, 1, 132, 7, 0, 1, 121, 0]],
  ["deletions that overlap", [0, 1, 9, 2, 5, 3, 7, 1]],
  ["a left neighbour past what can be counted", [1, 1, 7, 0, 132, 9, 128, 128, 128, 128, 128, 128, 128, 48, 1, 120, 0]],
  ["a right neighbour past what can be counted", [1, 1, 7, 0, 68, 9, 128, 128, 128, 128, 128, 128, 128, 48, 1, 120, 0]],
  ["a neighbour by an author past what can be counted", [1, 1, 7, 0, 132, 128, 128, 128, 128, 128, 128, 128, 48, 9, 1, 120, 0]],
  ["an author past what can be counted", [1, 1, 128, 128, 128, 128, 128, 128, 128, 48, 0, 4, ...TEXT, 1, 120, 0]],
  ["one that ends early", [1, 1, 7, 0, 4, ...TEXT, 1, 120, 1, 7]],
  ["a kind of entry there is not", [1, 1, 7, 0, 31, 0]],
];

/// Read by Yjs without trouble, and never written by RÚNA, whose document is
/// one plain text. Each of these made the editor and the shared text disagree
/// about where a character is, or the tabs about whether it is there.
const FOREIGN: [string, number[]][] = [
  ["an embedded object", [1, 1, 7, 0, 5, ...TEXT, 1, 49, 0]],
  ["formatting", [1, 1, 7, 0, 6, ...TEXT, 1, 98, 4, 116, 114, 117, 101, 0]],
  ["a nested text", [1, 1, 7, 0, 7, ...TEXT, 2, 0]],
  ["a list of values", [1, 1, 7, 0, 8, ...TEXT, 1, 125, 1, 0]],
  ["binary content", [1, 1, 7, 0, 3, ...TEXT, 1, 9, 0]],
  ["text that belongs to another one", [1, 1, 7, 0, 4, 1, 5, 111, 116, 104, 101, 114, 1, 120, 0]],
  ["text under a key", [1, 1, 7, 0, 36, ...TEXT, 1, 107, 1, 120, 0]],
  ["text inside another entry", [1, 1, 7, 0, 4, 0, 9, 0, 1, 120, 0]],
  ["entries removed from it altogether", [1, 1, 7, 0, 0, 3, 0]],
];

it("the cases of foreign content are ones Yjs takes in", () => {
  for (const [name, bytes] of FOREIGN) {
    expect(() => Y.applyUpdate(new Y.Doc(), Uint8Array.from(bytes)), name).not.toThrow();
    expect(Y.decodeUpdate(Uint8Array.from(bytes)).structs, name).toHaveLength(1);
  }
});

describe("an update Yjs cannot take in, or RÚNA never writes", () => {
  it.each([...UNREADABLE, ...FOREIGN])("%s is refused whole, and everyone goes on as before", async (_name, bytes) => {
    const a = member();
    await a.type("hello");
    const b = member(a.sent[0]);
    const before = Y.encodeStateAsUpdate(b.doc.ydoc);
    for (const m of [a, b]) expect(m.take(Uint8Array.from(bytes))).toBe(false);
    // Nothing of it stays, so nobody passes it on in a snapshot.
    expect(Y.encodeStateAsUpdate(b.doc.ydoc)).toEqual(before);

    await a.type(" world");
    expect(a.sent).toHaveLength(2);
    b.doc.applyRemote(a.sent[1]);
    expect(b.doc.value).toBe("hello world");
    expect(b.told).toBe(1);

    // Someone who joins and is handed the whole log.
    const late = member();
    late.take(Uint8Array.from(bytes));
    for (const u of a.sent) late.doc.applyRemote(u);
    expect(late.told).toBe(2);
    await late.type("!");
    expect(late.sent).toHaveLength(1);
    expect(late.doc.value).toBe("hello world!");
  });

  it("nothing is taken in of one that is damaged at the end", () => {
    const m = member();
    const other = new Y.Doc();
    other.getText("content").insert(0, "half of this");
    const whole = Y.encodeStateAsUpdate(other);
    expect(m.take(whole.slice(0, -1))).toBe(false);
    expect(m.doc.value).toBe("");
    expect(m.take(whole)).toBe(true);
    expect(m.doc.value).toBe("half of this");
  });
});

describe("a member who writes under this tab's number, ahead of it", () => {
  // Parked by Yjs until this tab gets there, on every tab but this one. All
  // that was typed from then on was hidden from the others.
  const varint = (n: number): number[] => (n > 127 ? [128 | n % 128, ...varint(Math.floor(n / 128))] : [n]);

  it.each([
    ["deletes what it has not written yet", (id: number, clock: number) => [0, 1, ...varint(id), 1, ...varint(clock), 100]],
    ["and does so from a place further on", (id: number, clock: number) => [0, 1, ...varint(id), 1, ...varint(clock + 3), 100]],
    ["puts an entry in its way", (id: number, clock: number) => [1, 1, ...varint(id), ...varint(clock + 1), 1, ...TEXT, ...varint(2 ** 40), 0]],
  ])("%s: what it types next still reaches the others", async (_name, bytes) => {
    const a = member();
    await a.type("hello");
    const b = member(a.sent[0]);
    const evil = Uint8Array.from(bytes(a.doc.ydoc.clientID, 5));
    a.take(evil);
    b.take(evil);
    for (const word of [" one", " two", " three"]) await a.type(word);
    for (const u of a.sent.slice(1)) b.doc.applyRemote(u);
    expect(b.doc.value).toBe("hello one two three");
    expect(a.doc.value).toBe("hello one two three");
  });

  it("keeps its number for what everyone else sends", async () => {
    const a = member();
    await a.type("hello");
    const b = member(a.sent[0]);
    const number = a.doc.ydoc.clientID;
    b.doc.ydoc.transact(() => b.doc.text.delete(1, 3), "local");
    await b.type("!");
    for (const u of b.sent) a.doc.applyRemote(u);
    a.take(Y.encodeStateAsUpdate(b.doc.ydoc));
    expect(a.doc.value).toBe("ho!");
    expect(a.doc.ydoc.clientID).toBe(number);
  });
});

describe("a forged copy of what a tab has written, waiting for something that never comes", () => {
  const varint = (n: number): number[] => (n > 127 ? [128 | n % 128, ...varint(Math.floor(n / 128))] : [n]);
  /// One deleted entry in the place of the author's first, behind a neighbour
  /// nobody has. A second author, with a higher number, makes Yjs write it in
  /// front of the real one.
  const forged = (id: number) => {
    const higher = id + 1;
    return Uint8Array.from([
      2, 1, ...varint(higher), 1, 1, ...TEXT, 1,
      1, ...varint(id), 0, 129, 7, 0, 1, 0,
    ]);
  };

  it("does not take the place of the real text in a snapshot", async () => {
    const a = member();
    await a.type("the room's text. ");
    const b = member(a.sent[0]);
    const evil = forged(a.doc.ydoc.clientID);
    expect([a.take(evil), b.take(evil)]).toEqual([true, true]);
    await a.type("typed after. ");
    b.doc.applyRemote(a.sent[1]);
    for (const from of [a, b]) {
      const late = member(wrapWithLengthAndPad(from.doc.wholeCopy()));
      expect(late.doc.value).toBe("the room's text. typed after. ");
      expect(late.sent).toHaveLength(0);
    }
  });

  it("nor when it came before the real one", async () => {
    const a = member();
    await a.type("the room's text. ");
    const b = member();
    b.take(forged(a.doc.ydoc.clientID));
    b.doc.applyRemote(a.sent[0]);
    expect(b.doc.value).toBe("the room's text. ");
    const late = member(wrapWithLengthAndPad(b.doc.wholeCopy()));
    expect(late.doc.value).toBe("the room's text. ");
  });

  it("does not hold back what is typed next", async () => {
    const a = member();
    await a.type("hello ");
    const b = member(a.sent[0]);
    const id = a.doc.ydoc.clientID;
    const both = (bytes: Uint8Array) => [a, b].forEach((m) => m.take(bytes));
    both(Uint8Array.from([1, 1, ...varint(id), 0, 129, 7, 0, 1, 0]));
    // Crosses with what the tab types.
    const crossing = Uint8Array.from([1, 1, ...varint(id), 7, 132, ...varint(id), 6, 9, ...Array(8).fill(35), 33, 0]);
    b.take(crossing);
    await a.type("one ");
    a.take(crossing);
    await a.type("two");
    for (const u of a.sent.slice(1)) b.doc.applyRemote(u);
    expect(b.doc.value).toBe(a.doc.value);
    expect(b.doc.value).toContain("two");
  });

  it("keeps what really waits for something, and passes it on", async () => {
    const a = member();
    for (const s of ["one ", "two ", "three"]) await a.type(s);
    const b = member(a.sent[0]);
    b.doc.applyRemote(a.sent[2]);
    expect(b.doc.value).toBe("one ");
    const late = member(wrapWithLengthAndPad(b.doc.wholeCopy()));
    for (const m of [b, late]) {
      m.doc.applyRemote(a.sent[1]);
      expect(m.doc.value).toBe("one two three");
    }
  });
});

describe("what members really send", () => {
  it("is never refused: edits, undone and not, merged, cut out and with gaps", () => {
    let state = 5;
    const r = (n: number) => (state = (state * 48271) % 2147483647) % n;
    for (let round = 0; round < 60; round++) {
      const docs = [new Y.Doc(), new Y.Doc()];
      const updates: Uint8Array[] = [];
      for (const d of docs) d.on("update", (u: Uint8Array, origin: unknown) => origin !== "remote" && updates.push(u));
      for (let i = 0; i < 40; i++) {
        const d = docs[r(2)];
        const t = d.getText("content");
        const at = r(t.length + 1);
        const act = r(6);
        if (act < 3) t.insert(at, ["a", "😀", "two words", "\n", "\u0000"][r(5)]);
        else if (act < 5) t.delete(at, Math.min(r(6), t.length - at));
        else Y.applyUpdate(d, Y.encodeStateAsUpdate(docs[r(2)]), "remote");
      }
      // Nothing at all, which a tab with an empty copy sends.
      checkUpdate(Y.encodeStateAsUpdate(new Y.Doc()));
      for (const u of updates) checkUpdate(u);
      for (const d of docs) checkUpdate(Y.encodeStateAsUpdate(d));
      checkUpdate(Y.mergeUpdates(updates));
      const some = Y.mergeUpdates(updates.filter(() => r(2)));
      checkUpdate(some);
      checkUpdate(Y.diffUpdate(Y.mergeUpdates(updates), Y.encodeStateVector(docs[0])));
      // With entries still missing, a copy passes on what it has.
      const partial = new Y.Doc();
      Y.applyUpdate(partial, some);
      checkUpdate(Y.encodeStateAsUpdate(partial));
    }
  });

  it("goes on being taken in, whatever is damaged on the way", async () => {
    // If a later Yjs fails somewhere new, this is where it shows.
    let state = 99;
    const r = (n: number) => (state = (state * 48271) % 2147483647) % n;
    const a = member();
    await a.type("say hello to you");
    const start = a.sent[0];
    for (let round = 0; round < 4_000; round++) {
      const m = member(start);
      const evil = new Y.Doc();
      Y.applyUpdate(evil, Y.encodeStateAsUpdate(m.doc.ydoc));
      const t = evil.getText("content");
      for (let i = 0; i < 1 + r(3); i++) {
        if (r(2)) t.insert(r(t.length + 1), "ab");
        else t.delete(r(t.length - 2), 1 + r(2));
      }
      const u = Y.encodeStateAsUpdate(evil, r(3) ? Y.encodeStateVector(m.doc.ydoc) : undefined).slice();
      for (let i = 0; i < 1 + r(3); i++) u[r(u.length)] = r(256);
      m.take(u);
      // All there is lies in the one text, which the editor rests on.
      const listed = new Set<unknown>();
      for (let item = m.doc.text._start; item; item = item.right) listed.add(item);
      for (const structs of m.doc.ydoc.store.clients.values()) {
        for (const item of structs) expect(listed.has(item), `round ${round}: ${u.join()}`).toBe(true);
      }
      const told = m.told;
      let left = 0;
      m.doc.ydoc.on("update", () => (left += 1));
      m.doc.ydoc.transact(() => m.doc.text.insert(0, "x"), "local");
      expect([m.told, left], `round ${round}: ${u.join()}`).toEqual([told + 1, 1]);
      m.doc.destroy();
    }
  });
});
