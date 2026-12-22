// @vitest-environment jsdom
//
// What a member can write into the shared text that the editor holds
// differently, or not at all. Each of these used to put every later edit, by
// anyone, that many characters to the left of where it was typed, in a way
// nobody could see.
import { describe, expect, it, vi } from "vitest";
import * as monaco from "monaco-editor/esm/vs/editor/editor.api";
import * as Y from "yjs";
import { bindMonaco, deleteStretches } from "./binding";
import { RunaDoc, wrapWithLengthAndPad } from "./ydoc";

type Model = monaco.editor.ITextModel;
type Raw = { content: unknown };

/// A tab that opens the room: the page seeds the editor with `setValue`
/// before it binds it.
function open(ydoc: Y.Doc) {
  const text = ydoc.getText("content");
  const model = monaco.editor.createModel("", "markdown");
  model.setValue(text.toString());
  const binding = bindMonaco(monaco, model, ydoc, text);
  return { model, ydoc, text, binding };
}
function tab(seed: string) {
  const ydoc = new Y.Doc();
  ydoc.getText("content").insert(0, seed);
  return open(ydoc);
}
/// What another member who holds `ydoc` sends after doing `fn` to their copy.
function written(ydoc: Y.Doc, fn: (t: Y.Text, tr: Y.Transaction) => void): Uint8Array {
  const other = new Y.Doc();
  Y.applyUpdate(other, Y.encodeStateAsUpdate(ydoc));
  other.transact((tr) => fn(other.getText("content"), tr));
  return Y.encodeStateAsUpdate(other, Y.encodeStateVector(ydoc));
}
const remote = (ydoc: Y.Doc, fn: (t: Y.Text) => void) => Y.applyUpdate(ydoc, written(ydoc, fn), "remote");
function type(model: Model, offset: number, s: string, replace = 0) {
  const a = model.getPositionAt(offset);
  const b = model.getPositionAt(offset + replace);
  model.pushEditOperations([], [{ range: new monaco.Range(a.lineNumber, a.column, b.lineNumber, b.column), text: s }], () => null);
}
/// Puts content of a kind no Yjs text method writes, as a modified client can.
function smuggle(t: Y.Text, at: number, content: unknown) {
  t.insertEmbed(at, { a: 1 });
  let n = (t as unknown as { _start: (Y.Item & Raw) | null })._start;
  for (let i = 0; n; n = n.right as (Y.Item & Raw) | null) {
    if (n.deleted || !n.countable) continue;
    if (i === at) break;
    i += n.length;
  }
  n!.content = content as never;
  const len = (content as { getLength(): number }).getLength();
  // The clock of whatever this client writes next has to allow for it.
  n!.length = len;
}

const HOSTILE: [string, (t: Y.Text) => void][] = [
  ["embedded objects at the start", (t) => { for (let i = 0; i < 3; i++) t.insertEmbed(0, { a: 1 }); }],
  ["an embedded object in the middle", (t) => t.insertEmbed(6, { a: 1 })],
  ["a nested text", (t) => { const n = new Y.Text("unseen"); t.insertEmbed(3, n); }],
  ["a nested map", (t) => t.insertEmbed(0, new Y.Map([["k", 1]]))],
  ["a list of values, which takes several places at once", (t) => smuggle(t, 4, new Y.ContentAny([1, 2, 3, 4]))],
  ["a list of JSON values", (t) => smuggle(t, 0, new Y.ContentJSON([1, 2, 3]))],
  ["binary content", (t) => smuggle(t, 0, new Y.ContentBinary(new Uint8Array(9)))],
  ["CRLF line ends", (t) => t.insert(0, "\r\n\r\n\r\n")],
  ["a lone carriage return", (t) => t.insert(4, "\r")],
  ["a byte order mark", (t) => t.insert(0, "\uFEFF")],
  ["formatting", (t) => { t.format(2, 6, { bold: true }); t.format(4, 2, { bold: null }); }],
  ["unusual line ends", (t) => t.insert(4, "\u2028x\u2029y\u0085\u000b\u000c")],
  ["all of them", (t) => { t.insert(4, "\r\n"); t.insertEmbed(6, { b: 2 }); t.insert(0, "\uFEFF"); t.format(0, 5, { i: 1 }); smuggle(t, 9, new Y.ContentAny([1, 2])); }],
];

describe("what a member can write that the editor cannot hold", () => {
  it.each(HOSTILE)("%s: typing, deleting and undoing land where they were done, on every tab", (_name, evil) => {
    const a = tab("The quick brown fox.");
    remote(a.ydoc, evil);
    const before = a.model.getValue();
    expect(before.replace(/[^A-Za-z .]/g, "")).toContain("quick brown fox.");

    type(a.model, before.length, " jumps");
    expect(a.model.getValue()).toBe(before + " jumps");

    // Someone who joins now, and another write of the same kind on top.
    remote(a.ydoc, evil);
    const joinedDoc = new Y.Doc();
    Y.applyUpdate(joinedDoc, Y.encodeStateAsUpdate(a.ydoc), "remote");
    const b = open(joinedDoc);
    expect(b.model.getValue()).toBe(a.model.getValue());
    const shown = b.model.getValue();
    const fox = shown.indexOf("fox");
    type(b.model, fox, "dog", 3);
    expect(b.model.getValue()).toBe(shown.replace("fox", "dog"));
    (b.model as unknown as { undo(): void }).undo();
    expect(b.model.getValue()).toBe(shown);
    type(b.model, shown.length, " over");

    Y.applyUpdate(a.ydoc, Y.encodeStateAsUpdate(b.ydoc, Y.encodeStateVector(a.ydoc)), "remote");
    expect(a.model.getValue()).toBe(shown + " over");
    // The net under the binding did not do the work.
    expect([a.binding.repairs, b.binding.repairs]).toEqual([0, 0]);
  });

  it.each(HOSTILE)("%s: deleting everything, undoing and redoing it do what they say, on every tab", (_name, evil) => {
    const a = tab("The quick brown fox.");
    remote(a.ydoc, evil);
    const all = a.model.getValue();
    const other = new Y.Doc();
    const b = open(other);
    const model = a.model as unknown as { undo(): void; redo(): void };
    type(a.model, 0, "", all.length);
    for (let i = 0; i < 2; i++) {
      model.undo();
      expect(a.model.getValue()).toBe(all);
      Y.applyUpdate(other, Y.encodeStateAsUpdate(a.ydoc, Y.encodeStateVector(other)), "remote");
      expect(b.model.getValue()).toBe(all);
      remote(a.ydoc, (t) => t.insert(0, ""));
      model.redo();
      expect(a.model.getValue()).toBe("");
    }
    expect([a.binding.repairs, b.binding.repairs]).toEqual([0, 0]);
    a.model.dispose();
    b.model.dispose();
  });

  it("an emoji split by a write that no event reports is shown as every other tab has it", () => {
    const a = tab("ab😀cd");
    const item = a.text._start!;
    const evil = new Y.Doc();
    Y.applyUpdate(evil, Y.encodeStateAsUpdate(a.ydoc));
    // An item that starts in the middle of the pair and ends at something
    // already gone is gone itself, and the pair stays split.
    evil.transact((tr) => {
      new Y.GC(Y.createID(9, 0), 1).integrate(tr, 0);
      const origin = Y.createID(item.id.client, item.id.clock + 2);
      evil.store.clients.get(9)!.push(
        new Y.Item(Y.createID(9, 1), null, origin, null, Y.createID(9, 0), evil.getText("content"), null, new Y.ContentString("Z")),
      );
    });
    Y.applyUpdate(a.ydoc, Y.encodeStateAsUpdate(evil, Y.encodeStateVector(a.ydoc)), "remote");
    expect(a.text.toString()).toBe("ab\uFFFD\uFFFDcd");
    expect(a.model.getValue()).toBe(a.text.toString());
  });

  it("and one split by a deletion of nothing", () => {
    const a = tab("ab😀cd");
    const { client, clock } = a.text._start!.id;
    // No structs, and one deleted range: at the middle of the pair, 0 long.
    const update = [0, 1];
    for (let n of [client, 1, clock + 3, 0]) {
      for (; n > 127; n = Math.floor(n / 128)) update.push(128 | n % 128);
      update.push(n);
    }
    Y.applyUpdate(a.ydoc, Uint8Array.from(update), "remote");
    expect(a.text.toString()).toBe("ab\uFFFD\uFFFDcd");
    expect(a.model.getValue()).toBe(a.text.toString());
  });

  it("text that says it belongs elsewhere is gone from the editor when someone deletes it", () => {
    // A member sends one letter, then the same letter again as the start of a
    // longer piece from another text. Yjs links the rest behind the letter it
    // has and keeps the other text as its parent, so it reports what happens
    // to it there. The editor went on showing what had been deleted, and the
    // next deletion took other characters than the ones selected.
    const a = tab("Dear all, ");
    const known = Y.encodeStateVector(a.ydoc);
    const evil = new Y.Doc();
    Y.applyUpdate(evil, Y.encodeStateAsUpdate(a.ydoc));
    const send = (client: number, origin: Y.ID | null, right: Y.ID | null, parent: Y.Text | null, s: string) =>
      evil.store.clients.set(client, [new Y.Item(Y.createID(client, 0), null, origin, null, right, parent, null, new Y.ContentString(s))]);
    send(7, evil.getText("content")._start!.lastId, null, null, "|");
    Y.applyUpdate(a.ydoc, Y.encodeStateAsUpdate(evil, known), "remote");
    send(8, null, null, evil.getText("other"), "oo");
    send(7, Y.createID(8, 0), Y.createID(8, 1), null, "|#####");
    Y.applyUpdate(a.ydoc, Y.encodeStateAsUpdate(evil, known), "remote");
    expect(a.model.getValue()).toBe("Dear all, |#####");
    type(a.model, 16, "the budget is 100 and not 200.");
    remote(a.ydoc, (t) => t.delete(11, 5));
    expect(a.model.getValue()).toBe("Dear all, |the budget is 100 and not 200.");
    type(a.model, a.model.getValue().indexOf("and "), "", 4);
    expect(a.model.getValue()).toBe("Dear all, |the budget is 100 not 200.");
    expect(a.text.toString()).toBe(a.model.getValue());
    expect(a.binding.repairs).toBe(0);
  });

  it("deleting everything takes what cannot be seen with it", () => {
    const a = tab("one two");
    remote(a.ydoc, (t) => { t.insert(3, "\r"); t.insertEmbed(2, { a: 1 }); });
    type(a.model, 0, "", a.model.getValue().length);
    expect(a.model.getValue()).toBe("");
    expect(a.text.length).toBe(0);
  });

  it("an insert through the middle of an emoji shows the same on every tab, and leaves the rest alone", () => {
    const a = tab("ab😀cd😀ef");
    remote(a.ydoc, (t) => { t.insert(3, "X"); t.insert(8, "Y"); });
    expect(a.model.getValue()).toBe(a.text.toString());
    expect(a.model.getValue()).toBe("ab\uFFFDX\uFFFDcd\uFFFDY\uFFFDef");
    expect(a.binding.repairs).toBe(0);
  });

  it("deleting half an emoji does too", () => {
    const a = tab("ab😀cd");
    remote(a.ydoc, (t) => t.delete(2, 1));
    expect(a.model.getValue()).toBe("ab\uFFFDcd");
    expect(a.model.getValue()).toBe(a.text.toString());
    expect(a.binding.repairs).toBe(0);
  });

  it("half an emoji put in by a paste is the same character here as on the other tabs", () => {
    const a = tab("ab");
    type(a.model, 1, "\ud83d!");
    const other = new Y.Doc();
    Y.applyUpdate(other, Y.encodeStateAsUpdate(a.ydoc));
    expect(a.model.getValue()).toBe(other.getText("content").toString());
    expect(a.text.toString()).toBe(other.getText("content").toString());
  });

  it("a write at both ends of the document leaves the place between them where it was", () => {
    const a = tab("start middle end");
    remote(a.ydoc, (t) => t.insertEmbed(0, { a: 1 }));
    const at = a.model.getPositionAt(8);
    const [mark] = a.model.deltaDecorations([], [
      { range: new monaco.Range(at.lineNumber, at.column, at.lineNumber, at.column), options: {} },
    ]);
    remote(a.ydoc, (t) => { t.insert(0, "12"); t.insert(t.length, "34"); });
    const now = a.model.getDecorationRange(mark)!;
    expect(a.model.getOffsetAt({ lineNumber: now.startLineNumber, column: now.startColumn })).toBe(10);
    expect(a.model.getValue()).toBe("12start middle end34");
  });

  it("puts the editor right without a word to the room when its line ends were changed behind its back", () => {
    const a = tab("one\ntwo\n");
    const own: unknown[] = [];
    a.ydoc.on("update", (_u: Uint8Array, origin: unknown) => { if (origin !== "remote") own.push(origin); });
    // Not a change anyone made to the text, though Monaco reports it as one.
    a.model.setEOL(monaco.editor.EndOfLineSequence.CRLF);
    remote(a.ydoc, (t) => t.insert(0, "zero\n"));
    expect(a.model.getValue()).toBe("zero\none\ntwo\n");
    expect(a.binding.repairs).toBe(1);
    expect(own).toEqual([]);
  });

  it("survives random hostile and honest edits, and every tab ends with one text", () => {
    let seed = 7;
    const rnd = (n: number) => (seed = (seed * 48271) % 2147483647) % n;
    const bits = ["a", "\n", "\r", "\r\n", "\uFEFF", "😀", "xyz", "\u2028", "e\u0301", "\u0000"];
    for (let round = 0; round < 60; round++) {
      const a = tab("one\ntwo 😀 three\n");
      for (let i = 0; i < 25; i++) {
        remote(a.ydoc, (t) => {
          const at = rnd(t.length + 1);
          const kind = rnd(5);
          if (kind === 0) t.insertEmbed(at, { a: 1 });
          else if (kind === 1) t.delete(at, Math.min(rnd(5), t.length - at));
          else if (kind === 2) t.format(at, Math.min(rnd(5), t.length - at), { b: rnd(2) ? true : null });
          else { t.insert(at, bits[rnd(bits.length)]); t.insert(rnd(t.length + 1), bits[rnd(bits.length)]); }
        });
        const have = a.model.getValue();
        expect(have).toBe(a.text.toString().replace(/\r/g, ""));
        type(a.model, rnd(have.length + 1), bits[rnd(bits.length)].replace(/\r/g, ""), rnd(3));
        expect(a.model.getValue()).toBe(a.text.toString().replace(/\r/g, ""));
      }
      expect(a.binding.repairs).toBe(0);
      const late = new Y.Doc();
      Y.applyUpdate(late, Y.encodeStateAsUpdate(a.ydoc));
      expect(open(late).model.getValue()).toBe(a.model.getValue());
    }
  });
});

/// One item of `content` at `at`, as a changed client can write it: Yjs has no
/// call that puts most of these kinds into a text.
function itemAt(ydoc: Y.Doc, at: number, content: unknown): Uint8Array {
  return written(ydoc, (t, tr) => {
    // Splits the text there, so that the item can sit between.
    t.insert(at, "|");
    let bar = t._start!;
    for (let i = 0; ; bar = bar.right!) {
      if (bar.deleted || !bar.countable) continue;
      if (i === at) break;
      i += bar.length;
    }
    const id = Y.createID(tr.doc.clientID, Y.getState(tr.doc.store, tr.doc.clientID));
    new Y.Item(id, bar, bar.lastId, bar.right, bar.right && bar.right.id, t, null, content as never).integrate(tr, 0);
    bar.delete(tr);
  });
}

describe("a deletion takes what was selected and nothing after it", () => {
  // Yjs counts these when it looks for a place and does not when it deletes,
  // so a length that allowed for them took that much visible text as well.
  const UNCOUNTED: [string, () => unknown][] = [
    ["a list of values", () => new Y.ContentAny(Array.from({ length: 200 }, () => 0))],
    ["a list of JSON values", () => new Y.ContentJSON(Array.from({ length: 200 }, () => 0))],
    ["binary content", () => new Y.ContentBinary(new Uint8Array(1))],
    ["a subdocument", () => new Y.ContentDoc(new Y.Doc())],
  ];
  const LINE = "Dear all, the budget is 100. ";
  it.each(UNCOUNTED)("across %s", (_name, content) => {
    const a = tab(LINE + "Keep this line. ".repeat(20));
    Y.applyUpdate(a.ydoc, itemAt(a.ydoc, 1, content()), "remote");
    const other = new Y.Doc();
    Y.applyUpdate(other, Y.encodeStateAsUpdate(a.ydoc));
    const b = open(other);
    const before = a.model.getValue();
    type(a.model, 0, "", 9);
    Y.applyUpdate(b.ydoc, Y.encodeStateAsUpdate(a.ydoc, Y.encodeStateVector(b.ydoc)), "remote");
    expect([a.model.getValue(), b.model.getValue()]).toEqual([before.slice(9), before.slice(9)]);
    // Replaced across it, and put back.
    type(a.model, 0, "Now ", 8);
    expect(a.model.getValue()).toBe("Now " + before.slice(17));
    (a.model as unknown as { undo(): void }).undo();
    // Both, since nothing came between them to make two steps of it.
    expect(a.model.getValue()).toBe(before);
    expect(a.model.getValue()).toBe(a.text.toString());
    expect([a.binding.repairs, b.binding.repairs]).toEqual([0, 0]);
  });
});

describe("the work one edit takes", () => {
  /// A text with an unseen item after each letter, and formatting, which makes
  /// Yjs look for every place from the start of the text.
  function sown(items: number, formatted: boolean) {
    const a = tab("");
    a.ydoc.transact((tr) => {
      let last: Y.Item | null = null;
      const put = (content: unknown) => {
        const id = Y.createID(tr.doc.clientID, Y.getState(tr.doc.store, tr.doc.clientID));
        last = new Y.Item(id, last, last && last.lastId, null, null, a.text, null, content as never);
        last.integrate(tr, 0);
      };
      if (formatted) put(new Y.ContentFormat("b", true as never));
      for (let i = 0; i < items; i++) {
        put(new Y.ContentString("x"));
        put(new Y.ContentBinary(new Uint8Array(1)));
      }
    }, "remote");
    return a;
  }

  // Counted and not timed. A call for each stretch took 10 seconds in a text
  // of 40,000 such items, which one frame can hold.
  it.each([true, false])("is one deletion for each change, however much lies between (formatting: %s)", (formatted) => {
    const a = sown(2_000, formatted);
    const calls = vi.spyOn(a.text, "delete");
    type(a.model, 1_500, "", 400);
    expect(calls).toHaveBeenCalledTimes(1);
    a.model.pushEditOperations([], [0, 1, 2].map((i) => ({ range: new monaco.Range(1, 1 + i * 500, 1, 101 + i * 500), text: "-" })), () => null);
    expect(calls).toHaveBeenCalledTimes(4);
    type(a.model, 0, "", a.model.getValue().length);
    expect(calls).toHaveBeenCalledTimes(5);
    expect(a.text.toString()).toBe("");
    expect(a.binding.repairs).toBe(0);
  });

  it("does not use a place Yjs remembered from before a deletion that went round something", () => {
    const a = sown(400, false);
    let want = a.model.getValue();
    const edit = (at: number, s: string, len = 0) => {
      type(a.model, at, s, len);
      want = want.slice(0, at) + s + want.slice(at + len);
      expect(a.model.getValue()).toBe(want);
      expect(a.text.toString()).toBe(want);
    };
    for (let at = 20; at < 380; at += 40) edit(at, "k");
    edit(50, "", 250);
    for (const at of [60, 49, 90, 52, 100]) edit(at, "z");
    expect(a.binding.repairs).toBe(0);
  });

  it("rests on what this version of Yjs keeps, and says so when an upgrade changes it", () => {
    const t = new Y.Doc().getText("content") as Y.Text & { _searchMarker?: unknown };
    t.insert(0, "abc");
    t.insert(2, "x");
    expect(t._searchMarker).toEqual([expect.objectContaining({ index: expect.any(Number) })]);
    t.format(0, 2, { b: true });
    expect(t._searchMarker).toBeNull();
  });

  it("is still right when Yjs keeps it no more", () => {
    const calls: number[][] = [];
    deleteStretches({ delete: (at, n) => void calls.push([at, n]) }, [{ from: 8, to: 9 }, { from: 2, to: 5 }]);
    expect(calls).toEqual([[8, 1], [2, 3]]);
  });

  it("is no reading of the whole text for a transaction that brought nothing", () => {
    const a = tab("ab😀cd");
    const known = Y.encodeStateAsUpdate(a.ydoc);
    const reads = vi.spyOn(a.text as { toString(): string }, "toString");
    for (let i = 0; i < 5; i++) Y.applyUpdate(a.ydoc, known, "remote");
    a.ydoc.transact(() => undefined, "remote");
    expect(reads).not.toHaveBeenCalled();
  });
});

describe("three tabs, any kind of content, several cursors", () => {
  const CONTENT: Record<string, (r: (n: number) => number) => unknown> = {
    any: (r) => new Y.ContentAny(Array.from({ length: 1 + r(5) }, (_, i) => i)),
    json: (r) => new Y.ContentJSON(Array.from({ length: 1 + r(5) }, (_, i) => i)),
    binary: () => new Y.ContentBinary(new Uint8Array(3)),
    doc: () => new Y.ContentDoc(new Y.Doc()),
    embed: () => new Y.ContentEmbed({ a: 1 }),
    type: () => new Y.ContentType(new Y.Text("hidden") as never),
    format: () => new Y.ContentFormat("b", true as never),
    deleted: () => new Y.ContentDeleted(3),
    string: () => new Y.ContentString("q\r\nw😀\uFEFF\r\r"),
  };
  const BITS = ["a", "\n", "\r", "\r\n", "\uFEFF", "😀", "xyz", "\u2028", "e\u0301", "\u0000", "👩‍👩‍👧", ""];
  const shown = (t: Y.Text) => t.toString().replace(/\r/g, "");
  const seeds = [1, 2, 3, 4];

  it.each([...Object.keys(CONTENT), "all"].flatMap((kind) => seeds.map((seed) => [kind, seed] as const)))(
    "%s, seed %i: every edit does what a plain string would",
    (kind, seed) => {
      let state = seed * 7919 + 13;
      const r = (n: number) => (state = (state * 48271) % 2147483647) % n;
      const kinds = kind === "all" ? Object.keys(CONTENT) : [kind];
      for (let round = 0; round < 6; round++) {
        const tabs = [tab("one\ntwo 😀 three\nfour five\n")];
        for (let k = 0; k < 2; k++) {
          const d = new Y.Doc();
          Y.applyUpdate(d, Y.encodeStateAsUpdate(tabs[0].ydoc));
          tabs.push(open(d));
        }
        const pass = (from: Y.Doc) => {
          for (const x of tabs) if (x.ydoc !== from) Y.applyUpdate(x.ydoc, Y.encodeStateAsUpdate(from, Y.encodeStateVector(x.ydoc)), "remote");
        };
        for (let step = 0; step < 25; step++) {
          const t = tabs[r(3)];
          const act = r(10);
          if (act < 3) {
            const u = itemAt(t.ydoc, r(t.text.length + 1), CONTENT[kinds[r(kinds.length)]](r));
            for (const x of tabs) Y.applyUpdate(x.ydoc, u, "remote");
          } else if (act < 5) {
            pass(t.ydoc);
          } else {
            const have = t.model.getValue();
            const inPair = (i: number) => /^[\ud800-\udbff][\udc00-\udfff]$/.test(have.slice(Math.max(0, i - 1), i + 1));
            const edits: { at: number; len: number; s: string }[] = [];
            for (let from = 0, k = 1 + r(3); k > 0 && from <= have.length; k--) {
              const at = from + r(have.length - from + 1);
              const len = Math.min(r(6), have.length - at);
              if (inPair(at) || inPair(at + len)) break;
              edits.push({ at, len, s: BITS[r(BITS.length)] });
              from = at + len + 1;
            }
            let want = have;
            for (const e of [...edits].reverse()) want = want.slice(0, e.at) + e.s.replace(/\r\n?/g, "\n") + want.slice(e.at + e.len);
            t.model.pushEditOperations([], edits.map(({ at, len, s }) => {
              const a = t.model.getPositionAt(at);
              const b = t.model.getPositionAt(at + len);
              return { range: new monaco.Range(a.lineNumber, a.column, b.lineNumber, b.column), text: s };
            }), () => null);
            expect(t.model.getValue()).toBe(want);
          }
          for (const x of tabs) expect(x.model.getValue()).toBe(shown(x.text));
        }
        for (const x of [...tabs, ...tabs]) pass(x.ydoc);
        for (const x of tabs) {
          expect(x.model.getValue()).toBe(tabs[0].model.getValue());
          expect(x.binding.repairs).toBe(0);
        }
        for (const x of tabs) {
          x.binding.dispose();
          x.model.dispose();
        }
      }
    },
  );
});

describe("a tab does not answer what another member writes with a write of its own", () => {
  /// A room's document with the page's own sending on, and an editor on it.
  function sending() {
    const sent: Uint8Array[] = [];
    const doc = new RunaDoc({
      coalescingMs: 0,
      transport: {
        sendUpdate: (u) => { sent.push(u); return Promise.resolve(); },
        sendSnapshot: () => Promise.resolve(),
        sendSyncRequest: () => undefined,
      },
    });
    doc.setInitialContent("The quick brown fox.");
    /// As the page does: what is refused is dropped. Most of these are, by
    /// `checkUpdate`, and what is let in must not be answered either.
    const take = (update: Uint8Array) => {
      try {
        doc.applyRemote(wrapWithLengthAndPad(update));
      } catch {
        return;
      }
    };
    return { doc, sent, take };
  }
  const settle = () => new Promise((r) => setTimeout(r, 20));

  it.each(HOSTILE)("%s", async (_name, evil) => {
    const { doc, sent, take } = sending();
    open(doc.ydoc);
    await settle();
    sent.length = 0;
    for (let i = 0; i < 5; i++) take(written(doc.ydoc, evil));
    await settle();
    expect(sent).toHaveLength(0);
    doc.destroy();
  });

  it("formatting that says nothing new, which Yjs tidies up on every tab by itself", async () => {
    const { doc, sent, take } = sending();
    open(doc.ydoc);
    await settle();
    sent.length = 0;
    // Bold set twice over the same words: the second pair is redundant, and
    // Yjs deletes it in a transaction of its own after the remote one.
    for (let i = 0; i < 5; i++) {
      const twice = written(doc.ydoc, (t, tr) => {
        for (let k = 0; k < 3; k++) {
          const first = t._start;
          const id = Y.createID(tr.doc.clientID, Y.getState(tr.doc.store, tr.doc.clientID));
          new Y.Item(id, null, null, first, first && first.id, t, null, new Y.ContentFormat("bold", true as never)).integrate(tr, 0);
        }
      });
      take(twice);
    }
    await settle();
    expect(sent).toHaveLength(0);
    doc.destroy();
  });

  it("nor does joining a room that holds them", async () => {
    const { doc, sent, take } = sending();
    await settle();
    for (const [, evil] of HOSTILE) take(written(doc.ydoc, evil));
    sent.length = 0;
    open(doc.ydoc);
    await settle();
    expect(sent).toHaveLength(0);
    doc.destroy();
  });
});
