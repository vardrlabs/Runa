// @vitest-environment jsdom
//
// Undo in a room other people are writing in. Monaco keeps its undo stack in
// offsets that a remote edit does not move, so undoing after someone else had
// written took out their text and left your own. Each case here runs on real
// Monaco models bound to real shared documents.
import { afterEach, describe, expect, it, vi } from "vitest";
import * as monaco from "monaco-editor/esm/vs/editor/editor.api";
import "monaco-editor/esm/vs/editor/browser/coreCommands.js";
import { StandaloneServices } from "monaco-editor/esm/vs/editor/standalone/browser/standaloneServices.js";
import { IUndoRedoService } from "monaco-editor/esm/vs/platform/undoRedo/common/undoRedo.js";
import * as Y from "yjs";
import { bindMonaco } from "./binding";
import { OwnHistory } from "./history";
import { RunaDoc } from "./ydoc";

type Model = monaco.editor.ITextModel & { undo(): void; redo(): void; canUndo(): boolean; canRedo(): boolean };
type Edit = [at: number, remove: number, text: string];

const made: { dispose(): void }[] = [];
afterEach(() => made.splice(0).forEach((d) => d.dispose()));

function open(ydoc: Y.Doc) {
  const text = ydoc.getText("content");
  const model = monaco.editor.createModel(text.toString(), "markdown") as Model;
  const binding = bindMonaco(monaco, model, ydoc, text);
  made.push(binding, model);
  const edits = (...list: Edit[]) => {
    model.pushEditOperations(
      list.map(() => new monaco.Selection(1, 1, 1, 1)),
      list.map(([at, remove, s]) => {
        const a = model.getPositionAt(at);
        const b = model.getPositionAt(at + remove);
        return { range: new monaco.Range(a.lineNumber, a.column, b.lineNumber, b.column), text: s };
      }),
      () => null,
    );
  };
  return {
    model,
    ydoc,
    text,
    binding,
    edits,
    /// One step of its own, as a paste is.
    step(...list: Edit[]) {
      model.pushStackElement();
      edits(...list);
      model.pushStackElement();
    },
    get value() {
      return model.getValue();
    },
  };
}
type Tab = ReturnType<typeof open>;

/// Tabs that hold the same text. `sync` brings each what the others wrote.
function room(seed: string, people = 2) {
  const first = new Y.Doc();
  first.getText("content").insert(0, seed);
  const tabs: Tab[] = [];
  for (let i = 0; i < people; i++) {
    const d = new Y.Doc();
    Y.applyUpdate(d, Y.encodeStateAsUpdate(first), "remote");
    tabs.push(open(d));
  }
  const sync = () => {
    for (const from of tabs) {
      for (const to of tabs) {
        if (from !== to) Y.applyUpdate(to.ydoc, Y.encodeStateAsUpdate(from.ydoc, Y.encodeStateVector(to.ydoc)), "remote");
      }
    }
    for (const t of tabs) {
      expect(t.value).toBe(tabs[0].value);
      expect(t.value).toBe(t.text.toString().replace(/\r/g, ""));
      expect(t.binding.repairs).toBe(0);
    }
    return tabs[0].value;
  };
  return { tabs, sync };
}

describe("undo after someone else has written", () => {
  it("takes out what you typed and leaves what they wrote", () => {
    const { tabs: [a, b], sync } = room("hello world");
    a.step([11, 0, "ABC"]);
    sync();
    b.step([0, 0, "12345"]);
    expect(sync()).toBe("12345hello worldABC");
    a.model.undo();
    expect(sync()).toBe("12345hello world");
    a.model.redo();
    expect(sync()).toBe("12345hello worldABC");
  });

  it("leaves what they wrote inside what you typed", () => {
    const { tabs: [a, b], sync } = room("[]");
    a.step([1, 0, "abcdef"]);
    sync();
    b.step([4, 0, "XYZ"]);
    expect(sync()).toBe("[abcXYZdef]");
    a.model.undo();
    expect(sync()).toBe("[XYZ]");
    a.model.redo();
    expect(sync()).toBe("[abcXYZdef]");
  });

  it("leaves what they wrote right against it, on both sides", () => {
    const { tabs: [a, b], sync } = room("[]");
    a.step([1, 0, "abc"]);
    sync();
    b.step([1, 0, "<"], [4, 0, ">"]);
    expect(sync()).toBe("[<abc>]");
    a.model.undo();
    expect(sync()).toBe("[<>]");
  });

  it("takes out what is left when they deleted part of it", () => {
    const { tabs: [a, b], sync } = room("one two");
    a.step([3, 0, " and a half"]);
    sync();
    b.step([1, 6, ""]);
    expect(sync()).toBe("o a half two");
    a.model.undo();
    expect(sync()).toBe("o two");
  });

  it("goes on to the step before when they deleted all of it", () => {
    const { tabs: [a, b], sync } = room("");
    a.step([0, 0, "first "]);
    a.step([6, 0, "second"]);
    sync();
    b.step([6, 6, ""]);
    expect(sync()).toBe("first ");
    a.model.undo();
    expect(sync()).toBe("");
    expect(a.model.canUndo()).toBe(false);
  });

  it("puts deleted text back where it was, around what they wrote there since", () => {
    const { tabs: [a, b], sync } = room("say hello now");
    a.step([4, 5, ""]);
    // Written before the deletion arrived, in the middle of the word.
    b.step([6, 0, "XX"]);
    expect(sync()).toBe("say XX now");
    a.model.undo();
    expect(sync()).toBe("say heXXllo now");
    a.model.redo();
    expect(sync()).toBe("say XX now");
  });

  it("puts deleted text back between what is left when they deleted everything around it", () => {
    const { tabs: [a, b], sync } = room("one two three four five");
    a.step([8, 6, ""]);
    sync();
    b.step([4, 9, ""]);
    expect(sync()).toBe("one five");
    a.model.undo();
    expect(sync()).toBe("one three five");
  });

  it("gives back text of theirs that you deleted, and redo takes only that out again", () => {
    const { tabs: [a, b], sync } = room("");
    b.step([0, 0, "their words"]);
    sync();
    a.step([0, 6, ""]);
    sync();
    a.model.undo();
    expect(sync()).toBe("their words");
    b.step([2, 0, "--"]);
    sync();
    a.model.redo();
    expect(sync()).toBe("--words");
  });

  it("does not take out your words once someone has deleted and restored them", () => {
    const { tabs: [a, b], sync } = room("");
    a.step([0, 0, "mine"]);
    sync();
    b.step([0, 4, ""]);
    sync();
    b.model.undo();
    expect(sync()).toBe("mine");
    a.model.undo();
    expect(sync()).toBe("mine");
  });
});

describe("the order of steps", () => {
  it.each([
    ["forwards", [[1, 1], [1, 1], [1, 1]]],
    ["backwards", [[3, 1], [2, 1], [1, 1]]],
    ["from the middle", [[2, 1], [1, 2]]],
  ] as [string, [number, number][]][])("letters deleted %s come back in their order, over and over", (_name, deletions) => {
    const { tabs: [a, b], sync } = room("[abc]");
    for (const [at, n] of deletions) a.step([at, n, ""]);
    for (let round = 0; round < 3; round++) {
      expect(sync()).toBe("[]");
      for (let i = 0; i < deletions.length; i++) a.model.undo();
      expect(sync()).toBe("[abc]");
      expect(b.value).toBe("[abc]");
      for (let i = 0; i < deletions.length; i++) a.model.redo();
    }
  });

  it("text typed, deleted and brought back is still yours to undo", () => {
    const { tabs: [a, b], sync } = room("<>");
    a.step([1, 0, "words"]);
    a.step([2, 3, ""]);
    b.step([0, 0, "top "]);
    expect(sync()).toBe("top <ws>");
    for (let round = 0; round < 3; round++) {
      a.model.undo();
      expect(sync()).toBe("top <words>");
      a.model.undo();
      expect(sync()).toBe("top <>");
      a.model.redo();
      expect(sync()).toBe("top <words>");
      a.model.redo();
      expect(sync()).toBe("top <ws>");
    }
  });

  it("a new edit ends what could be redone", () => {
    const { tabs: [a] } = room("");
    a.step([0, 0, "one"]);
    a.model.undo();
    expect(a.model.canRedo()).toBe(true);
    a.step([0, 0, "two"]);
    expect(a.model.canRedo()).toBe(false);
    a.model.redo();
    expect(a.value).toBe("two");
  });

  it("someone else's edit does not", () => {
    const { tabs: [a, b], sync } = room("");
    a.step([0, 0, "one"]);
    sync();
    a.model.undo();
    b.step([0, 0, "two"]);
    sync();
    a.model.redo();
    expect(sync()).toMatch(/^(onetwo|twoone)$/);
  });

  it("edits without a stop between them are one step, whatever arrives meanwhile", () => {
    const { tabs: [a, b], sync } = room("-");
    [..."typed"].forEach((c, i) => {
      a.edits([a.value.length, 0, c]);
      sync();
      b.step([0, 0, String(i)]);
      sync();
    });
    a.model.undo();
    expect(sync()).toBe("43210-");
    expect(a.model.canUndo()).toBe(false);
  });

  it("what was typed and deleted within one step does not come back", () => {
    const { tabs: [a] } = room("ab");
    a.edits([1, 0, "typo"]);
    a.edits([0, 4, ""]);
    expect(a.value).toBe("ob");
    a.model.undo();
    expect(a.value).toBe("ab");
    a.model.redo();
    expect(a.value).toBe("ob");
  });

  it("an edit after an undo is a step of its own", () => {
    const { tabs: [a] } = room("");
    a.edits([0, 0, "one "]);
    a.model.pushStackElement();
    a.edits([4, 0, "two "]);
    a.model.undo();
    a.edits([4, 0, "three"]);
    a.model.undo();
    expect(a.value).toBe("one ");
  });

  it("a stop that is taken back joins the steps, but not across an undo", () => {
    const { tabs: [a] } = room("");
    a.edits([0, 0, "one "]);
    a.model.pushStackElement();
    a.model.popStackElement();
    a.edits([4, 0, "two "]);
    a.model.undo();
    expect(a.value).toBe("");
    a.model.redo();
    a.step([8, 0, "three"]);
    a.model.undo();
    a.model.popStackElement();
    a.edits([8, 0, "four"]);
    a.model.undo();
    expect(a.value).toBe("one two ");
  });

  it("typing over a selection stays one step however much was selected", () => {
    const { tabs: [a] } = room("");
    a.step([0, 0, "x".repeat(1_500_000)]);
    a.edits([0, 1_500_000, "h"]);
    a.edits([1, 0, "i"]);
    a.model.undo();
    expect(a.value.length).toBe(1_500_000);
  });

  it("a step goes on when Yjs gives the tab a new identity in the middle of it", () => {
    // It does so when someone else writes under the old one.
    const { tabs: [a, b], sync } = room("");
    a.edits([0, 0, "ab"]);
    sync();
    a.ydoc.clientID = a.ydoc.clientID + 1;
    a.edits([2, 0, "cd"]);
    a.ydoc.clientID = 5;
    a.edits([4, 0, "ef"]);
    sync();
    b.step([3, 0, "--"]);
    expect(sync()).toBe("abc--def");
    a.model.undo();
    expect(sync()).toBe("--");
    a.model.redo();
    expect(sync()).toBe("abc--def");
  });

  it("does not mix up two identities whose counts happen to meet", () => {
    const { tabs: [a] } = room("");
    // Two characters by author 77 are there already, and are not this tab's.
    const other = new Y.Doc();
    other.clientID = 77;
    other.getText("content").insert(0, "..");
    Y.applyUpdate(a.ydoc, Y.encodeStateAsUpdate(other), "remote");
    a.edits([2, 0, "ab"]);
    a.ydoc.clientID = 77;
    a.edits([4, 0, "cd"]);
    expect(a.value).toBe("..abcd");
    a.model.undo();
    expect(a.value).toBe("..");
  });

  it("several cursors are undone together", () => {
    const { tabs: [a, b], sync } = room("a\nb\nc\n");
    a.step([1, 0, "!"], [3, 0, "?"], [4, 1, "."]);
    sync();
    b.step([0, 0, "0\n"]);
    expect(sync()).toBe("0\na!\nb?\n.\n");
    a.model.undo();
    expect(sync()).toBe("0\na\nb\nc\n");
    a.model.redo();
    expect(sync()).toBe("0\na!\nb?\n.\n");
  });
});

describe("where the deleted text is kept", () => {
  const holds = (d: Y.Doc, s: string) => new TextDecoder("latin1").decode(Y.encodeStateAsUpdate(d)).includes(s);

  it("is this tab's memory and never the shared document", () => {
    const { tabs: [a, b], sync } = room("keep SECRET keep");
    a.step([5, 7, ""]);
    a.step([0, 0, "HIDDEN"]);
    sync();
    a.model.undo();
    sync();
    for (const t of [a, b]) {
      expect(holds(t.ydoc, "SECRET")).toBe(false);
      expect(holds(t.ydoc, "HIDDEN")).toBe(false);
    }
    // Until the person asks for it.
    a.model.undo();
    sync();
    expect(holds(b.ydoc, "SECRET")).toBe(true);
  });

  it("is not Monaco's own stack either", () => {
    const { tabs: [a] } = room("some text");
    a.step([0, 5, ""]);
    a.step([0, 0, "x"]);
    a.model.undo();
    const { past, future } = StandaloneServices.get(IUndoRedoService).getElements(a.model.uri);
    expect([past.length, future.length]).toEqual([0, 0]);
  });

  it("is emptied when the tab leaves the room", () => {
    const { tabs: [a] } = room("some text");
    a.step([0, 5, ""]);
    a.step([0, 1, ""]);
    a.model.undo();
    a.binding.dispose();
    expect([a.model.canUndo(), a.model.canRedo()]).toEqual([false, false]);
    a.model.undo();
    a.model.redo();
    expect(a.value).toBe("text");
    // Nothing gathers after that.
    a.step([0, 4, ""]);
    expect(a.model.canUndo()).toBe(false);
  });

  /// The arrays a history holds deleted text in.
  const kept = (history: OwnHistory): Uint16Array[] => {
    const { past, future } = history as unknown as Record<"past" | "future", { taken: { units: Uint16Array } | null }[]>;
    return [...past, ...future].flatMap(({ taken }) => (taken && taken.units.length > 0 ? [taken.units] : []));
  };

  /// A history by itself, with a small limit.
  function limited(maxBytes: number, length = 10_000) {
    const text = new Y.Doc().getText("content");
    text.insert(0, "x".repeat(length));
    const history = new OwnHistory(text, maxBytes);
    const edit = (change: () => void) =>
      text.doc!.transact((tr) => {
        const from = history.mark();
        change();
        history.record(tr, from);
      });
    return { text, history, edit, cut: (n: number) => edit(() => text.delete(0, n)) };
  }

  it("has a limit, and the oldest steps go first", () => {
    const { text, history, cut } = limited(4_000);
    for (let i = 0; i < 10; i++) {
      history.stop();
      cut(500);
    }
    // The largest step is not counted, so that small ones cannot push it out.
    expect(history.bytes).toBeLessThanOrEqual(4_000 + 1_600);
    let undone = 0;
    while (history.undo()) undone += 1;
    expect(undone).toBeGreaterThan(1);
    expect(undone).toBeLessThan(5);
    expect(text.length).toBe(5_000 + undone * 500);
    history.clear();
    expect(history.bytes).toBe(0);
  });

  it("a deletion larger than the limit can be undone, also after a few small steps", () => {
    const { text, history, edit, cut } = limited(4_000);
    cut(9_000);
    for (let i = 0; i < 5; i++) {
      history.stop();
      edit(() => text.insert(0, "y"));
    }
    while (history.undo());
    expect(text.toString()).toBe("x".repeat(10_000));
  });

  it("a run of deletions without a stop does not get past the limit", () => {
    const { history, cut } = limited(4_000);
    for (let i = 0; i < 1_000; i++) cut(1);
    expect(history.bytes).toBeLessThanOrEqual(5_600);
    expect(history.undo()).toBeGreaterThan(0);
  });

  it("counts at least what steps of one letter take, typed or deleted", () => {
    // What an empty step holds counts too: with two empty arrays in each, the
    // limit of 8 MB came to 21 MB of typing.
    const { history, edit, text } = limited(1 << 30, 0);
    for (let i = 0; i < 50; i++) {
      history.stop();
      edit(() => text.insert(text.length, "y"));
    }
    const arrays: unknown[] = [];
    const look = (value: unknown, depth = 0): void => {
      if (ArrayBuffer.isView(value)) arrays.push(value);
      else if (value && typeof value === "object" && depth < 5 && !(value instanceof Y.Text)) Object.values(value).forEach((v) => look(v, depth + 1));
    };
    look(history);
    expect(arrays).toEqual([]);
  });

  it("a run of typing costs one entry however long it is", () => {
    const { history, edit, text } = limited(1 << 30, 0);
    edit(() => text.insert(0, "y"));
    const one = history.bytes;
    for (let i = 0; i < 100; i++) edit(() => text.insert(text.length, "y"));
    expect(history.bytes).toBe(one);
  });

  it("holds nothing for text that was typed and deleted within one step", () => {
    const { history, edit, text } = limited(1 << 30, 0);
    edit(() => text.insert(0, "z".repeat(5_000)));
    edit(() => text.delete(0, 5_000));
    expect(kept(history)).toEqual([]);
  });

  it("overwrites deleted text in every way it lets go of it", () => {
    const { history, edit, text, cut } = limited(1 << 30, 0);
    edit(() => text.insert(0, "SECRET words that are deleted"));
    history.stop();
    const seen = new Set<Uint16Array>();
    const look = () => kept(history).forEach((units) => seen.add(units));
    const gone = () => {
      const now = kept(history);
      return [...seen].filter((units) => !now.includes(units)).every((units) => units.every((u) => u === 0));
    };
    // Growing by deletions without a stop, undone, redone, given up by a new
    // edit, and dropped.
    for (let i = 0; i < 6; i++) {
      cut(3);
      look();
      expect(gone()).toBe(true);
    }
    for (const act of [() => history.undo(), () => history.redo(), () => history.undo(), () => history.redo(), () => history.undo(),
      () => edit(() => text.insert(0, "new")), () => { history.stop(); cut(5); }, () => history.drop()]) {
      act();
      look();
      expect(gone()).toBe(true);
    }
    expect(seen.size).toBeGreaterThan(5);
    expect(kept(history)).toEqual([]);
  });

  it("keeps nothing when the tab leaves while an undo is under way", () => {
    const { history, text, cut } = limited(1 << 30);
    cut(10);
    text.doc!.on("update", () => history.drop());
    history.undo();
    expect([history.canUndo, history.canRedo, history.bytes]).toEqual([false, false, 0]);
    expect(kept(history)).toEqual([]);
  });

  it("the limit holds while undoing, and never costs the step just made", () => {
    const { history, edit, text } = limited(3_000, 0);
    for (let i = 0; i < 4; i++) {
      history.stop();
      edit(() => text.insert(0, "w".repeat(1_500)));
    }
    // Each undo takes its text into memory, larger than what it replaces.
    for (let i = 4; i > 0; i--) {
      history.undo();
      expect(text.length).toBe((i - 1) * 1_500);
      expect(history.canRedo).toBe(true);
      expect(history.bytes).toBeLessThanOrEqual(3_000 + 4_000);
    }
    history.redo();
    expect(text.length).toBe(1_500);
  });

  it("text a member cut into thousands of pieces takes about the room its characters do", () => {
    // Their frame puts a character between every two and deletes it again, so
    // it shows nowhere. Counted by the piece, 60 KB of text came to 8 MB, and
    // the next letter typed pushed it out of the history.
    const { tabs: [a, b], sync } = room("All work and no play makes ten.\n".repeat(938));
    const all = a.value;
    b.ydoc.transact(() => {
      for (let i = all.length - 1; i > 0; i--) {
        b.text.insert(i, ".");
        b.text.delete(i, 1);
      }
    }, "remote");
    expect(sync()).toBe(all);
    a.edits([0, all.length, "h"]);
    a.edits([1, 0, "i"]);
    a.model.undo();
    expect(a.value).toBe(all);
    expect(a.model.canUndo()).toBe(false);
  });
});

describe("steps whose text someone else deleted", () => {
  it("are passed over without reading the document for each", () => {
    const { tabs: [a, b], sync } = room("text");
    a.step([0, 0, "first"]);
    for (let i = 0; i < 300; i++) a.step([a.value.length, 0, "z"]);
    sync();
    b.step([9, 300, ""]);
    sync();
    const reads = vi.spyOn(a.text as { toString(): string }, "toString");
    a.model.undo();
    expect(a.value).toBe("text");
    expect(reads.mock.calls.length).toBeLessThan(5);
  });
});

describe("content the editor holds differently", () => {
  it("an emoji somebody wrote through while it was deleted comes back the same on every tab", () => {
    const { tabs: [a, b], sync } = room("ab😀cd");
    a.step([1, 4, ""]);
    b.text.insert(3, "X");
    sync();
    a.model.undo();
    expect(sync()).toBe("ab\uFFFDX\uFFFDcd");
  });

  /// Puts characters in the text that say they belong to another type: a
  /// member sends one letter, then the same letter again as the start of a
  /// longer piece from elsewhere. Yjs links what is new behind the letter it
  /// has and keeps the other parent, and whatever an honest person types after
  /// it takes that parent too, on every tab but their own.
  function plant(d: Y.Doc, elsewhere: (evil: Y.Doc) => Y.Text) {
    const known = Y.encodeStateVector(d);
    const evil = new Y.Doc();
    evil.clientID = 9;
    Y.applyUpdate(evil, Y.encodeStateAsUpdate(d));
    const parent = elsewhere(evil);
    let last = evil.getText("content")._start!;
    while (last.right) last = last.right;
    const send = (client: number, origin: Y.ID | null, right: Y.ID | null, parent: unknown, s: string) =>
      evil.store.clients.set(client, [new Y.Item(Y.createID(client, 0), null, origin, null, right, parent as never, null, new Y.ContentString(s))]);
    send(7, last.lastId, null, null, "|");
    Y.applyUpdate(d, Y.encodeStateAsUpdate(evil, known), "remote");
    send(8, null, null, parent._item ? parent._item.id : parent, "oo");
    send(7, Y.createID(8, 0), Y.createID(8, 1), null, "|#");
    Y.applyUpdate(d, Y.encodeStateAsUpdate(evil, known), "remote");
  }

  it.each([
    ["another text", (evil: Y.Doc) => evil.getText("other")],
    ["a nested one", (evil: Y.Doc) => evil.getMap("m").set("t", new Y.Text())],
  ])("text that says it belongs to %s is shown, deleted and brought back like any other", (_name, elsewhere) => {
    const { tabs: [a, b], sync } = room("start ");
    plant(a.ydoc, elsewhere);
    plant(b.ydoc, elsewhere);
    expect(sync()).toBe("start |#");
    a.step([8, 0, "honest words"]);
    expect(sync()).toBe("start |#honest words");
    b.step([0, 0, "B"]);
    b.step([9, 12, ""]);
    expect(sync()).toBe("Bstart |#");
    b.model.undo();
    expect(sync()).toBe("Bstart |#honest words");
    b.model.redo();
    expect(sync()).toBe("Bstart |#");
    // And a deletion of nothing but that.
    a.step([8, 1, ""]);
    expect(sync()).toBe("Bstart |");
  });

  it("a change of line ends is not a step", () => {
    const { tabs: [a] } = room("one\ntwo\n");
    a.model.pushEOL(monaco.editor.EndOfLineSequence.CRLF);
    expect(a.value).toBe("one\ntwo\n");
    expect(a.model.canUndo()).toBe(false);
  });

  it("undo waits for Steady's tick like any other edit", async () => {
    const sent: Uint8Array[] = [];
    const doc = new RunaDoc({
      coalescingMs: 0,
      transport: { sendUpdate: async (u) => void sent.push(u), sendSnapshot: async () => {}, sendSyncRequest: () => {} },
    });
    doc.hold(512);
    const a = open(doc.ydoc);
    a.step([0, 0, "typed"]);
    await doc.flush();
    a.model.undo();
    await new Promise((r) => setTimeout(r, 20));
    expect(sent).toHaveLength(1);
    expect(doc.hasPending).toBe(true);
    await doc.flush();
    expect(sent).toHaveLength(2);
    expect(sent[1].length).toBe(512);
    const other = new RunaDoc({ transport: { sendUpdate: async () => {}, sendSnapshot: async () => {}, sendSyncRequest: () => {} } });
    for (const u of sent) other.applyRemote(u);
    expect(other.value).toBe("");
    doc.destroy();
    other.destroy();
  });
});

describe("in the editor itself", () => {
  function editing(seed: string) {
    window.matchMedia ??= ((media: string) => ({
      matches: false, media, onchange: null, addListener() {}, removeListener() {},
      addEventListener() {}, removeEventListener() {}, dispatchEvent: () => false,
    })) as typeof window.matchMedia;
    HTMLCanvasElement.prototype.getContext = (() => ({ measureText: (s: string) => ({ width: s.length * 8 }), font: "" })) as never;
    const host = document.body.appendChild(document.createElement("div"));
    const ydoc = new Y.Doc();
    const text = ydoc.getText("content");
    text.insert(0, seed);
    const model = monaco.editor.createModel(seed, "markdown") as Model;
    const editor = monaco.editor.create(host, { model });
    const binding = bindMonaco(monaco, model, ydoc, text, editor);
    made.push(binding, editor, model);
    const press = (id: string, args: unknown = null) => editor.trigger("keyboard", id, args);
    return {
      editor, model, text, press, binding,
      type: (s: string) => [...s].forEach((c) => press("type", { text: c })),
      caretAt: () => editor.getSelections()!.map((s) => model.getOffsetAt(s.getPosition())),
      theirs(fn: (t: Y.Text) => void) {
        const other = new Y.Doc();
        Y.applyUpdate(other, Y.encodeStateAsUpdate(ydoc));
        fn(other.getText("content"));
        Y.applyUpdate(ydoc, Y.encodeStateAsUpdate(other, Y.encodeStateVector(ydoc)), "remote");
      },
    };
  }

  it("the undo and redo commands use it, a word typed is one step and a paste another", () => {
    const e = editing("");
    e.type("word");
    e.press("paste", { text: "PASTED", pasteOnNewLine: false, multicursorText: null, mode: null });
    e.theirs((t) => t.insert(0, "> "));
    expect(e.model.getValue()).toBe("> wordPASTED");
    e.press("undo");
    expect(e.model.getValue()).toBe("> word");
    e.press("undo");
    expect(e.model.getValue()).toBe("> ");
    e.press("undo");
    expect(e.model.getValue()).toBe("> ");
    e.press("redo");
    e.press("redo");
    expect(e.model.getValue()).toBe("> wordPASTED");
    expect(e.text.toString()).toBe("> wordPASTED");
    expect(e.binding.repairs).toBe(0);
  });

  it("typing, deleting and moving the caret are steps of their own", () => {
    const e = editing("");
    e.type("abcd");
    e.press("deleteLeft");
    e.press("deleteLeft");
    e.editor.setPosition({ lineNumber: 1, column: 1 });
    e.type("x");
    expect(e.model.getValue()).toBe("xab");
    const seen: string[] = [];
    while (e.model.canUndo()) {
      e.press("undo");
      seen.push(e.model.getValue());
    }
    expect(seen).toEqual(["ab", "abcd", ""]);
  });

  it("the caret goes to the change", () => {
    const e = editing("first line\nlast line");
    e.editor.setPosition({ lineNumber: 2, column: 10 });
    e.type("!!");
    e.theirs((t) => t.insert(0, "zero\n"));
    e.editor.setPosition({ lineNumber: 1, column: 1 });
    e.press("undo");
    expect(e.caretAt()).toEqual([e.model.getValue().length]);
    e.editor.setPosition({ lineNumber: 1, column: 1 });
    e.press("redo");
    expect(e.caretAt()).toEqual([e.model.getValue().length]);
  });

  it("several cursors come back at their places", () => {
    const e = editing("a\nb\nc");
    e.editor.setSelections([1, 2, 3].map((line) => new monaco.Selection(line, 2, line, 2)));
    e.type("xy");
    expect(e.model.getValue()).toBe("axy\nbxy\ncxy");
    e.editor.setPosition({ lineNumber: 1, column: 1 });
    e.press("undo");
    expect(e.model.getValue()).toBe("a\nb\nc");
    expect(e.caretAt()).toEqual([1, 3, 5]);
    e.press("redo");
    expect(e.caretAt()).toEqual([3, 7, 11]);
  });

  it("one caret comes back for a change in several places made with one, and it is brought into view", () => {
    const e = editing("a word here\n".repeat(200));
    e.editor.setSelection(new monaco.Selection(150, 3, 150, 7));
    e.editor.executeEdits("runa-toolbar", [
      { range: new monaco.Range(150, 3, 150, 3), text: "**" },
      { range: new monaco.Range(150, 7, 150, 7), text: "**" },
    ]);
    e.editor.setPosition({ lineNumber: 1, column: 1 });
    const shown = vi.spyOn(e.editor, "revealRangeInCenterIfOutsideViewport");
    e.press("undo");
    expect(e.caretAt()).toEqual([149 * 12 + 6]);
    expect(shown).toHaveBeenCalledTimes(1);
    // And nothing moves when there is nothing to undo.
    e.editor.setPosition({ lineNumber: 1, column: 1 });
    e.press("undo");
    expect(e.caretAt()).toEqual([0]);
  });

  it("one caret comes back when several changed more places than there were carets", () => {
    const e = editing("aaaa\nbbbb");
    e.editor.setSelections([1, 2].map((line) => new monaco.Selection(line, 2, line, 4)));
    e.editor.executeEdits("wrap", [1, 2].flatMap((line) => [2, 4].map((column) => ({ range: new monaco.Range(line, column, line, column), text: "*" }))));
    expect(e.model.getValue()).toBe("a*aa*a\nb*bb*b");
    e.press("undo");
    expect(e.model.getValue()).toBe("aaaa\nbbbb");
    expect(e.caretAt()).toEqual([8]);
  });

  it("a read-only editor undoes nothing, and can again once it may write", () => {
    const e = editing("");
    e.type("word");
    e.editor.updateOptions({ readOnly: true });
    e.press("undo");
    expect(e.model.getValue()).toBe("word");
    e.editor.updateOptions({ readOnly: false });
    e.press("undo");
    expect(e.model.getValue()).toBe("");
  });

  it("spaces Monaco put in by itself and took out again do not come back", () => {
    const e = editing("  - item");
    e.editor.setPosition({ lineNumber: 1, column: 9 });
    e.type("\n");
    e.type("\n");
    const after = e.model.getValue();
    while (e.model.canUndo()) e.press("undo");
    expect(e.model.getValue()).toBe("  - item");
    while (e.model.canRedo()) e.press("redo");
    expect(e.model.getValue()).toBe(after);
    expect(e.binding.repairs).toBe(0);
  });
});

describe("several people typing, deleting, undoing and redoing at once", () => {
  // Every character typed is one that nobody typed before, so it says who
  // wrote it. Copies put back by an undo keep saying it.
  it.each(Array.from({ length: 40 }, (_, i) => i + 1))("seed %i", (seed) => {
    let state = seed * 7919 + 13;
    const r = (n: number) => (state = (state * 48271) % 2147483647) % n;
    const people = 2 + r(3);
    const { tabs, sync } = room("", people);
    const author = new Map<string, number>();
    let next = 0x4e00;
    const write = (who: number, n: number) => {
      let s = "";
      for (let i = 0; i < n; i++) {
        const c = String.fromCharCode(next++);
        author.set(c, who);
        s += c;
      }
      return s;
    };
    /// Which characters each person has deleted, so may take out by a redo.
    const deleted = tabs.map(() => new Set<string>());
    const waiting: { to: number; update: Uint8Array }[] = [];
    tabs.forEach((t, who) => t.ydoc.on("update", (update: Uint8Array, origin: unknown) => {
      if (origin === "remote") return;
      tabs.forEach((_, to) => to !== who && waiting.push({ to, update }));
    }));

    for (let i = 0; i < 150; i++) {
      const who = r(people);
      const t = tabs[who];
      const before = t.value;
      const act = r(12);
      if (act < 3 && waiting.length) {
        // Not in the order they were sent.
        const [{ to, update }] = waiting.splice(r(waiting.length), 1);
        Y.applyUpdate(tabs[to].ydoc, update, "remote");
      } else if (act < 6) {
        t.edits([r(before.length + 1), 0, write(who, 1 + r(4))]);
      } else if (act < 8) {
        const at = r(before.length + 1);
        const n = Math.min(r(6), before.length - at);
        [...before.slice(at, at + n)].forEach((c) => deleted[who].add(c));
        t.edits([at, n, write(who, r(3))]);
      } else if (act === 8) {
        t.model.pushStackElement();
      } else {
        const redo = act === 11;
        if (redo) t.model.redo();
        else t.model.undo();
        const after = t.value;
        const left = new Map<string, number>();
        for (const c of after) left.set(c, (left.get(c) ?? 0) + 1);
        const gone = [...before].filter((c) => {
          const n = left.get(c) ?? 0;
          left.set(c, n - 1);
          return n <= 0;
        });
        for (const c of gone) {
          expect(author.get(c) === who || (redo && deleted[who].has(c)), `${redo ? "redo" : "undo"} by ${who} took ${c} of ${author.get(c)}`).toBe(true);
        }
        // Nor were they moved about.
        const lost = new Set(gone);
        const back = [...left].filter(([, n]) => n > 0).map(([c]) => c);
        const same = (s: string) => [...s].filter((c) => !lost.has(c) && !back.includes(c)).join("");
        expect(same(after)).toBe(same(before));
      }
      expect(t.value).toBe(t.text.toString());
    }
    for (const { to, update } of waiting.splice(0)) Y.applyUpdate(tabs[to].ydoc, update, "remote");
    sync();

    // One person takes back everything they can, with the others' edits in.
    const [a] = tabs;
    // Ends what could be redone from before, which would go past this text.
    a.step([0, 0, write(0, 1)]);
    const settled = a.value;
    let steps = 0;
    while (a.model.canUndo()) {
      a.model.undo();
      steps += 1;
      expect(steps).toBeLessThan(1_000);
    }
    const theirs = [...sync()].filter((c) => author.get(c) === 0 && !tabs.some((_, i) => i > 0 && deleted[i].has(c)));
    expect(theirs).toEqual([]);
    while (a.model.canRedo()) a.model.redo();
    expect(sync()).toBe(settled);
  });

  it.each([1, 2, 3, 4, 5, 6, 7, 8])("alone, undoing everything gives the first text back and redoing it the last, seed %i", (seed) => {
    let state = seed * 104729;
    const r = (n: number) => (state = (state * 48271) % 2147483647) % n;
    const start = "one\ntwo 😀 three\nfour\n";
    const { tabs: [a, b], sync } = room(start);
    const seen = [a.value];
    for (let i = 0; i < 60; i++) {
      const have = a.value;
      const at = r(have.length + 1);
      const n = Math.min(r(7), have.length - at);
      if (/[\ud800-\udfff]/.test(have.slice(Math.max(0, at - 1), at + n + 1))) continue;
      const s = ["x", "\n", "words", "", "😀"][r(5)];
      if (!n && !s) continue;
      a.step([at, n, s]);
      seen.push(a.value);
    }
    for (let round = 0; round < 2; round++) {
      for (let i = seen.length - 2; i >= 0; i--) {
        a.model.undo();
        expect(a.value).toBe(seen[i]);
      }
      expect(a.model.canUndo()).toBe(false);
      for (let i = 1; i < seen.length; i++) {
        a.model.redo();
        expect(a.value).toBe(seen[i]);
      }
    }
    sync();
    expect(b.value).toBe(seen[seen.length - 1]);
  });
});
