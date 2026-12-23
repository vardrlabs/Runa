// What a member can send to keep everyone else's tab busy. The updates are small
// and well formed, so nothing about one of them says what it is for.
import { describe, expect, it } from "vitest";
import * as Y from "yjs";
import { RunaDoc, wrapWithLengthAndPad } from "./ydoc";

const TEXT = [1, 7, 99, 111, 110, 116, 101, 110, 116];

/// An update written by hand, number by number.
class Bytes {
  private out = new Uint8Array(1 << 21);
  private n = 0;
  add(...values: number[]): this {
    for (let v of values) {
      while (v > 127) {
        this.out[this.n++] = 128 | v % 128;
        v = Math.floor(v / 128);
      }
      this.out[this.n++] = v;
    }
    return this;
  }
  /// A flag byte goes as it is, not as a number.
  flag(v: number): this {
    this.out[this.n++] = v;
    return this;
  }
  get done(): Uint8Array {
    return this.out.slice(0, this.n);
  }
}

const LEFT = 0x80;
const RIGHT = 0x40;
const CHARS = 4;
const GONE = 1;

function tab(id?: number) {
  const sent: Uint8Array[] = [];
  const doc = new RunaDoc({
    coalescingMs: 0,
    transport: { sendUpdate: async (u) => void sent.push(u), sendSnapshot: async () => {}, sendSyncRequest: () => {} },
  });
  if (id !== undefined) doc.ydoc.clientID = id;
  return {
    doc,
    sent,
    async type(s: string, at = doc.text.length) {
      doc.ydoc.transact(() => doc.text.insert(at, s), "local");
      await new Promise((r) => setTimeout(r, 5));
    },
    take: (u: Uint8Array) => doc.applyRemote(wrapWithLengthAndPad(u)),
    settled: () => new Promise<void>((r) => doc.whenTaken(r)),
  };
}

/// `n` characters by author 7.
const plain = (n: number) => {
  const b = new Bytes().add(1, 1, 7, 0).flag(CHARS).add(...TEXT, n);
  for (let i = 0; i < n; i++) b.add(97);
  return b.add(0).done;
};

/// One author, each entry before a different character and all of them from the
/// start, so every one is compared with all before it.
const tangle = (n: number, author = 8) => {
  const b = new Bytes().add(1, n, author, 0);
  for (let i = 0; i < n; i++) b.flag(RIGHT | CHARS).add(7, i, 1, 120);
  return b.add(0).done;
};

/// The longest the page could do nothing else while `work` went on.
async function longestStall(work: () => Promise<void>): Promise<number> {
  let longest = 0;
  let last = performance.now();
  const beat = setInterval(() => {
    longest = Math.max(longest, performance.now() - last);
    last = performance.now();
  }, 1);
  await work();
  await new Promise((r) => setTimeout(r, 5));
  clearInterval(beat);
  return longest;
}

describe("an update that takes long to take in", () => {
  it("does not stop the page, and all of it arrives as Yjs would have placed it", async () => {
    const t = tab();
    t.take(plain(2500));
    const evil = tangle(2500);
    const reference = new Y.Doc();
    Y.applyUpdate(reference, plain(2500));
    const started = performance.now();
    Y.applyUpdate(reference, evil);
    const atOnce = performance.now() - started;

    const stall = await longestStall(async () => {
      t.take(evil);
      await t.settled();
    });
    expect(t.doc.value).toBe(reference.getText("content").toString());
    // Measured against the same work done in one go, so a slow machine has as
    // much room as a fast one.
    expect(stall, `one go took ${atOnce} ms`).toBeLessThan(atOnce / 3);
  });

  it("does not keep this tab from writing, and what others send comes after it", async () => {
    const t = tab(5000);
    t.take(plain(1500));
    const other = tab(6000);
    other.take(plain(1500));
    await other.type("from another");
    t.take(tangle(1500));
    expect(t.doc.busy).toBe(true);
    t.doc.applyRemote(other.sent[0]);
    await t.type("own ", 0);
    expect(t.sent).toHaveLength(1);
    let after = false;
    t.doc.whenTaken(() => (after = true));
    expect(after).toBe(false);
    await t.settled();
    expect(after).toBe(true);
    expect(t.doc.busy).toBe(false);
    expect(t.doc.value).toContain("own ");
    expect(t.doc.value).toContain("from another");
  });

  it("says so when it goes on, and when it is over", async () => {
    const said: boolean[] = [];
    const doc = new RunaDoc({
      slowAfterMs: 20,
      onSlow: (s) => said.push(s),
      transport: { sendUpdate: async () => {}, sendSnapshot: async () => {}, sendSyncRequest: () => {} },
    });
    doc.applyRemote(wrapWithLengthAndPad(plain(2000)));
    expect(said).toEqual([]);
    doc.applyRemote(wrapWithLengthAndPad(tangle(2000)));
    await new Promise<void>((r) => doc.whenTaken(r));
    expect(said).toEqual([true, false]);
  });

  it("is dropped where it is when the room is wiped", async () => {
    const t = tab();
    t.take(plain(2000));
    t.take(tangle(2000));
    let after = false;
    t.doc.whenTaken(() => (after = true));
    t.doc.destroy();
    await new Promise((r) => setTimeout(r, 60));
    expect(after).toBe(false);
    expect(t.doc.busy).toBe(false);
  });
});

describe("entries that wait for something that never comes", () => {
  /// `n` authors with one entry each. The first waits for what `typist` has
  /// not written, the others for the first.
  const crowd = (n: number, typist: number) => {
    const b = new Bytes().add(n, 1, 5, 0).flag(LEFT | GONE).add(typist, 2 ** 50, 1);
    for (let i = 1; i < n; i++) b.add(1, 100_000 + i, 1).flag(LEFT | GONE).add(5, 0, 1);
    return b.add(0).done;
  };

  it("cost nothing with every edit that follows", async () => {
    const a = tab(900);
    await a.type("hello");
    const b = tab();
    b.doc.applyRemote(a.sent[0]);
    b.take(crowd(20_000, 900));
    for (let i = 0; i < 20; i++) await a.type("x");
    const start = performance.now();
    for (const u of a.sent.slice(1)) b.doc.applyRemote(u);
    const each = (performance.now() - start) / 20;
    expect(b.doc.value).toBe(a.doc.value);
    // It was hundreds of milliseconds each.
    expect(each).toBeLessThan(15);
  });

  it("go in once what they wait for is there, in whatever order it comes", async () => {
    const a = tab();
    for (const s of ["one ", "two ", "three ", "four"]) await a.type(s);
    const orders = [[3, 2, 1, 0], [1, 3, 0, 2], [0, 3, 2, 1], [2, 0, 1, 3]];
    for (const order of orders) {
      const b = tab();
      for (const i of order) b.doc.applyRemote(a.sent[i]);
      expect(b.doc.value, order.join()).toBe("one two three four");
      expect(b.doc.waiting, order.join()).toBe(0);
    }
  });

  it("are passed on in a whole copy, and never in the place of what is there", async () => {
    const a = tab(1000);
    for (const s of ["one ", "two ", "three"]) await a.type(s);
    const b = tab();
    b.doc.applyRemote(a.sent[0]);
    b.doc.applyRemote(a.sent[2]);
    // A forged copy of the author's first entry, with a higher author beside it.
    b.take(new Bytes().add(2, 1, 1001, 1).flag(GONE).add(...TEXT, 1).add(1, 1000, 0).flag(LEFT | GONE).add(7, 0, 1, 0).done);
    const late = tab();
    late.take(b.doc.wholeCopy());
    expect(late.doc.value).toBe("one ");
    for (const m of [b, late]) {
      m.doc.applyRemote(a.sent[1]);
      expect(m.doc.value).toBe("one two three");
    }
  });
});

describe("a crowd of authors who all wait", () => {
  it("does not hold the page, with a pause or without", async () => {
    const n = 30_000;
    const b = new Bytes().add(n);
    for (let i = 0; i < n; i++) b.add(1, 100_000 + i, 0).flag(LEFT | CHARS).add(7, 0, 1, 120);
    const evil = b.add(0).done;
    const small = new Bytes().add(3000);
    for (let i = 0; i < 3000; i++) small.add(1, 100_000 + i, 0).flag(LEFT | CHARS).add(7, 0, 1, 120);
    const yjs = new Y.Doc();
    const start = performance.now();
    Y.applyUpdate(yjs, small.add(0).done);
    const tenth = performance.now() - start;
    const t = tab();
    await t.type("hello");
    const stall = await longestStall(async () => {
      t.take(evil);
      await t.settled();
    });
    expect(t.doc.value).toBe("hello");
    // Yjs takes a hundred times as long for ten times as many.
    expect(stall, `a tenth took Yjs ${tenth} ms`).toBeLessThan(Math.max(300, tenth * 40));
  });

  it("many deletions go in in slices too, all of them", async () => {
    const t = tab();
    t.take(plain(30_000));
    const b = new Bytes().add(0, 1, 7, 15_000);
    for (let i = 0; i < 15_000; i++) b.add(i * 2, 1);
    t.take(b.done);
    await t.settled();
    expect(t.doc.value).toHaveLength(15_000);
  });
});

describe("what the random runs found", () => {
  it("an author's later entries go on when another took the place of the one they were stuck at", async () => {
    const t = tab(2000);
    await t.type("hello");
    // Author 6: first behind something nobody has, then one that needs only
    // the text. The same first entry then comes without a neighbour.
    t.take(new Bytes().add(1, 2, 6, 0).flag(LEFT | CHARS).add(7, 0, 1, 120).flag(LEFT | CHARS).add(2000, 4, 1, 121, 0).done);
    expect(t.doc.value).toBe("hello");
    t.take(new Bytes().add(1, 1, 6, 0).flag(CHARS).add(...TEXT, 1, 122, 0).done);
    expect(t.doc.value).toContain("z");
    expect(t.doc.value).toContain("y");
    expect(t.doc.waiting).toBe(0);
  });

  it("the rest of an entry that is here in part goes in, as it does for whoever gets a whole copy", async () => {
    const t = tab(2000);
    await t.type("hello");
    t.take(new Bytes().add(1, 1, 6, 0).flag(CHARS).add(...TEXT, 2, 97, 98, 0).done);
    // Four characters in the same place, behind something nobody has.
    t.take(new Bytes().add(1, 1, 6, 0).flag(LEFT | CHARS).add(7, 0, 4, 97, 98, 99, 100, 0).done);
    const late = tab();
    late.take(t.doc.wholeCopy());
    expect(t.doc.value).toContain("abcd");
    expect(late.doc.value).toBe(t.doc.value);
  });

  it("one that is here in part and waits for somebody else is looked at once more only when there is more", async () => {
    const t = tab(2000);
    await t.type("hello");
    t.take(new Bytes().add(1, 1, 6, 0).flag(CHARS).add(...TEXT, 2, 97, 98, 0).done);
    // Four characters in the same place, before something nobody has.
    t.take(new Bytes().add(1, 1, 6, 0).flag(RIGHT | CHARS).add(7, 0, 4, 97, 98, 99, 100, 0).done);
    expect(t.doc.busy).toBe(false);
    expect(t.doc.waiting).toBe(1);
    t.take(new Bytes().add(1, 1, 7, 0).flag(CHARS).add(...TEXT, 1, 122, 0).done);
    expect(t.doc.value).toContain("cd");
    expect(t.doc.waiting).toBe(0);
  });

  it("a tab whose number somebody else writes under changes it at once, not when the turn comes", async () => {
    const t = tab(1000);
    t.take(plain(1500));
    await t.type("own");
    t.take(tangle(1500));
    expect(t.doc.busy).toBe(true);
    t.take(new Bytes().add(0, 1, 1000, 1, 3, 100).done);
    expect(t.doc.busy).toBe(true);
    await t.type(" typed meanwhile");
    await t.settled();
    expect(t.doc.value).toContain("own typed meanwhile");
    const other = tab(3000);
    for (const u of [plain(1500), new Bytes().add(0, 1, 1000, 1, 3, 100).done]) other.take(u);
    for (const u of t.sent) other.doc.applyRemote(u);
    expect(other.doc.value).toContain("own typed meanwhile");
  });

  it.each([
    ["at once", {}],
    ["one entry at a time", { atOnce: 1, sliceMs: 0 }],
  ])("honest traffic in any order ends as it does in Yjs, taken in %s", async (_name, how) => {
    let state = 11;
    const r = (n: number) => (state = (state * 48271) % 2147483647) % n;
    for (let round = 0; round < ("atOnce" in how ? 6 : 40); round++) {
      const authors = [new Y.Doc(), new Y.Doc(), new Y.Doc()];
      const log: Uint8Array[] = [];
      for (const d of authors) d.on("update", (u: Uint8Array, origin: unknown) => origin !== "remote" && log.push(u));
      for (let i = 0; i < 40; i++) {
        const d = authors[r(3)];
        const t = d.getText("content");
        if (r(4) === 0) Y.applyUpdate(d, Y.encodeStateAsUpdate(authors[r(3)]), "remote");
        else if (r(3) || t.length < 4) t.insert(r(t.length + 1), ["a", "two ", "\n"][r(3)]);
        else t.delete(r(t.length - 3), 1 + r(3));
      }
      const want = new Y.Doc();
      for (const u of log) Y.applyUpdate(want, u);
      const order = log.map((_, i) => i).sort(() => r(3) - 1);
      const doc = new RunaDoc({
        ...how,
        coalescingMs: 1e6,
        transport: { sendUpdate: async () => {}, sendSnapshot: async () => {}, sendSyncRequest: () => {} },
      });
      for (const i of [...order, ...order.slice(0, 5)]) doc.applyRemote(wrapWithLengthAndPad(log[i]));
      await new Promise<void>((done) => doc.whenTaken(done));
      expect(doc.value, `round ${round}`).toBe(want.getText("content").toString());
      expect(doc.waiting, `round ${round}`).toBe(0);
      doc.destroy();
    }
  });
});

describe("a whole copy", () => {
  // Author 6 twice in the same place: behind something nobody has, and behind
  // what author 1000 types next.
  const first = new Bytes().add(1, 1, 6, 0).flag(LEFT | CHARS).add(7, 0, 1, 97, 0).done;
  const second = new Bytes().add(1, 1, 6, 0).flag(LEFT | CHARS).add(1000, 6, 1, 120, 0).done;
  /// 300,000 characters behind something nobody has.
  const long = (() => {
    const b = new Bytes().add(1, 1, 6, 0).flag(LEFT | CHARS).add(7, 0, 300_000);
    for (let i = 0; i < 300_000; i++) b.add(97);
    return b.add(0).done;
  })();

  it.each([
    ["two entries under one name", [first, second]],
    ["the other way round", [second, first]],
    ["a long one and another under its name", [long, second]],
  ])("leaves out nothing that waits, so whoever joins with it sees what is typed next: %s", async (_name, frames) => {
    const typist = tab(1000);
    await typist.type("hello ");
    const other = tab(2000);
    other.doc.applyRemote(typist.sent[0]);
    for (const f of frames) for (const t of [typist, other]) t.take(f);
    const late = [tab(3000), tab(4000)];
    late[0].take(typist.doc.wholeCopy());
    late[1].take(other.doc.wholeCopy());
    await typist.type("one ");
    await typist.type("two ");
    await typist.type("top ", 0);
    for (const u of typist.sent.slice(1)) for (const t of [other, ...late]) t.doc.applyRemote(u);
    // What waits goes in with somebody else's next edit, as in Yjs.
    await other.type("end");
    for (const t of [typist, ...late]) t.doc.applyRemote(other.sent[0]);
    expect(typist.doc.value).toContain("two ");
    for (const t of [other, ...late]) expect(t.doc.value).toBe(typist.doc.value);
  });

  it("has every entry that waits, with gaps between them and parts that have come since", async () => {
    const a = tab(1000);
    for (const s of ["one ", "two ", "three ", "four ", "five"]) await a.type(s);
    a.doc.ydoc.transact(() => a.doc.text.delete(0, 2), "local");
    await new Promise((r) => setTimeout(r, 5));
    const b = tab();
    for (const i of [1, 2, 4, 5]) b.doc.applyRemote(a.sent[i]);
    expect(b.doc.value).toBe("");
    const late = tab();
    late.take(b.doc.wholeCopy());
    for (const t of [b, late]) {
      t.doc.applyRemote(a.sent[0]);
      expect(t.doc.value).toBe("e two three ");
      t.doc.applyRemote(a.sent[3]);
      expect(t.doc.value).toBe("e two three four five");
      expect(t.doc.waiting).toBe(0);
    }
  });
});

describe("a whole copy with several authors who wait", () => {
  it.each([[[1000, 2000, 3000]], [[3000, 1000, 2000]], [[3000, 2000, 1000]]])("has all of them, whoever came first: %j", async (ids) => {
    const authors = ids.map((id) => tab(id));
    const b = tab();
    for (const a of authors) {
      await a.type("one ");
      await a.type("two ");
      b.doc.applyRemote(a.sent[1]);
    }
    expect(b.doc.waiting).toBe(3);
    const late = tab();
    late.take(b.doc.wholeCopy());
    expect(late.doc.waiting).toBe(3);
    for (const t of [b, late]) for (const a of authors) t.doc.applyRemote(a.sent[0]);
    expect(b.doc.value).toHaveLength(24);
    expect(late.doc.value).toBe(b.doc.value);
  });
});

describe("entries that wait for one another in a circle", () => {
  it("are all kept and passed on, since somebody's text can be among them", async () => {
    // What the first one asks is refused by a full log, and shown to the second
    // by a snapshot. The second answers behind it.
    const asks = tab(1000);
    await asks.type("ask");
    const answers = tab(2000);
    answers.doc.applyRemote(asks.sent[0]);
    await answers.type("one");
    await answers.type("two ", 0);
    await answers.type("three");
    const t = tab(3000);
    t.doc.applyRemote(answers.sent[0]);
    // A member writes the refused entry in their own way, behind what the
    // second wrote after it.
    t.take(new Bytes().add(1, 1, 1000, 0).flag(LEFT | CHARS).add(2000, 3, 3, 88, 89, 90, 0).done);
    const late = [tab(4000), tab(5000)];
    late[0].take(t.doc.wholeCopy());
    for (const u of answers.sent.slice(1)) for (const x of [t, late[0]]) x.doc.applyRemote(u);
    late[1].take(t.doc.wholeCopy());
    for (const x of [t, ...late]) x.doc.applyRemote(asks.sent[0]);
    expect(t.doc.value).toContain("one");
    expect(t.doc.value).toContain("three");
    for (const x of late) expect(x.doc.value).toBe(t.doc.value);
  });
});

describe("a whole copy taken between two slices", () => {
  it("has the deletions that waited, those not made yet too", async () => {
    const n = 4000;
    const sent: Uint8Array[] = [];
    const doc = new RunaDoc({
      coalescingMs: 1e6,
      sliceMs: 0,
      transport: { sendUpdate: async (u) => void sent.push(u), sendSnapshot: async () => {}, sendSyncRequest: () => {} },
    });
    const gone = new Bytes().add(0, 1, 7, n / 2);
    for (let i = 0; i < n / 2; i++) gone.add(i * 2, 1);
    doc.applyRemote(wrapWithLengthAndPad(gone.done));
    await new Promise<void>((r) => doc.whenTaken(r));
    doc.applyRemote(wrapWithLengthAndPad(plain(n)));
    let copies = 0;
    while (doc.busy) {
      const late = tab();
      late.take(doc.wholeCopy());
      await late.settled();
      expect(late.doc.value).toHaveLength(n / 2);
      copies += 1;
      await new Promise((r) => setTimeout(r, 0));
    }
    expect(copies).toBeGreaterThan(1);
    expect(doc.value).toHaveLength(n / 2);
    expect(doc.waiting).toBe(0);
  });
});

describe("very many that wait", () => {
  it("cost no text that waited before, and all of them are in a whole copy", async () => {
    const a = tab(1000);
    for (const s of ["one ", "two ", "three"]) await a.type(s);
    const b = tab(2000);
    b.doc.applyRemote(a.sent[0]);
    b.doc.applyRemote(a.sent[2]);
    // As many authors, each waiting for the one entry they all name.
    const n = 150_000;
    const crowd = new Bytes().add(n);
    for (let i = 0; i < n; i++) crowd.add(1, 200_000 - i, 0).flag(LEFT | CHARS).add(7, 0, 1, 120);
    b.take(crowd.add(0).done);
    await b.settled();
    expect(b.doc.waiting).toBe(n + 1);
    const late = tab(3000);
    late.take(b.doc.wholeCopy());
    await late.settled();
    expect(late.doc.waiting).toBe(n + 1);
    for (const t of [b, late]) {
      t.doc.applyRemote(a.sent[1]);
      await t.settled();
      expect(t.doc.value).toBe("one two three");
    }
  });
});

describe("many updates behind a slow one", () => {
  it("do not hold the page when their turn comes", async () => {
    const t = tab();
    t.take(plain(3000));
    t.take(tangle(2500));
    for (let i = 0; i < 400; i++) t.take(tangle(15, 100 + i));
    expect(t.doc.busy).toBe(true);
    expect(await longestStall(t.settled)).toBeLessThan(250);
    expect(t.doc.value).toHaveLength(3000 + 2500 + 400 * 15);
  });
});
