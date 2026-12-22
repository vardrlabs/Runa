// @vitest-environment jsdom
//
// What a member can write into the shared text that the editor holds
// differently, or not at all. Each of these used to put every later edit, by
// anyone, that many characters to the left of where it was typed, in a way
// nobody could see.
import { describe, expect, it } from "vitest";
import * as monaco from "monaco-editor/esm/vs/editor/editor.api";
import * as Y from "yjs";
import { bindMonaco } from "./binding";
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
    return { doc, sent };
  }
  const settle = () => new Promise((r) => setTimeout(r, 20));

  it.each(HOSTILE)("%s", async (_name, evil) => {
    const { doc, sent } = sending();
    open(doc.ydoc);
    await settle();
    sent.length = 0;
    for (let i = 0; i < 5; i++) doc.applyRemote(wrapWithLengthAndPad(written(doc.ydoc, evil)));
    await settle();
    expect(sent).toHaveLength(0);
    doc.destroy();
  });

  it("formatting that says nothing new, which Yjs tidies up on every tab by itself", async () => {
    const { doc, sent } = sending();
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
      doc.applyRemote(wrapWithLengthAndPad(twice));
    }
    await settle();
    expect(sent).toHaveLength(0);
    doc.destroy();
  });

  it("nor does joining a room that holds them", async () => {
    const { doc, sent } = sending();
    await settle();
    for (const [, evil] of HOSTILE) doc.applyRemote(wrapWithLengthAndPad(written(doc.ydoc, evil)));
    sent.length = 0;
    open(doc.ydoc);
    await settle();
    expect(sent).toHaveLength(0);
    doc.destroy();
  });
});
