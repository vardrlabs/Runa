import * as Y from "yjs";
import { OwnHistory } from "./history";

export interface Binding {
  dispose(): void;
  /// How many times the model had to be rebuilt from the shared document
  /// because the two had drifted apart. Zero in normal operation.
  ///
  /// This is exposed because a silent repair is a bug-hider: with the net in
  /// place, any test that only asserts "model equals document at the end"
  /// passes whether the edit paths are correct or merely repaired afterwards.
  /// Tests assert this counter stays at zero, so the net cannot launder a
  /// broken path into a green suite.
  readonly repairs: number;
}

/// One replacement in the editor, in offsets of the text it held before.
interface Splice {
  from: number;
  to: number;
  text: string;
}

/// What the editor shows of one piece of the shared text.
///
/// The shared text can hold what the editor cannot, and a member with a
/// changed client can put it there: carriage returns, embedded objects, nested
/// types, lists of values. Each takes a place, or several, in the shared text
/// and none in the editor. They are left out of the editor and left where they
/// are in the shared text, and every offset is translated around them. An
/// offset used as it stood put each later edit, by anyone, that many
/// characters to the left of where it was typed, and nothing showed why.
///
/// Taking them out of the shared text instead would let one frame make every
/// tab in the room write one, and a long run of them make that write larger
/// than the room takes.
const shownOf = (item: Y.Item): string =>
  item.countable && item.content instanceof Y.ContentString ? withoutCr(item.content.str) : "";

const withoutCr = (s: string): string => (s.includes("\r") ? s.replace(/\r/g, "") : s);

/// What a remote transaction changed, as replacements in `old`, the text the
/// editor held before it.
///
/// Read from the shared text itself and not from `event.delta`, which passes
/// over some kinds of content without counting the places they take. Text that
/// stayed is compared too: a write through the middle of a surrogate pair
/// makes Yjs replace both halves, and no event says so.
export function remoteSplices(
  text: Y.Text,
  event: Pick<Y.YTextEvent, "adds" | "deletes">,
  old: string,
): Splice[] {
  const out: Splice[] = [];
  const put = (from: number, to: number, s: string): void => {
    const last = out[out.length - 1];
    // Joined when they touch, so that no edit begins or ends inside a pair,
    // where Monaco would move it.
    if (last && last.to === from) {
      last.to = to;
      last.text += s;
    } else {
      out.push({ from, to, text: s });
    }
  };
  let at = 0;
  for (let item = text._start; item !== null; item = item.right) {
    const added = event.adds(item);
    if (item.deleted && (added || !event.deletes(item))) continue;
    const s = shownOf(item);
    if (s.length === 0) continue;
    if (added) {
      put(at, at, s);
      continue;
    }
    if (item.deleted) {
      put(at, at + s.length, "");
    } else if (!old.startsWith(s, at)) {
      for (let i = 0; i < s.length; i++) {
        if (s[i] !== old[at + i]) put(at + i, at + i + 1, s[i]);
      }
    }
    at += s.length;
  }
  return out;
}

/// Where a place in the editor is in the shared text, around whatever the
/// editor does not show. `after` is the far side of anything unseen at that
/// place and `before` the near side, so a deletion takes what lies inside it
/// and leaves what lies at its ends.
interface Places {
  before(offset: number): number;
  after(offset: number): number;
  /// The parts of the shared text from `start` to `end` that `text.delete` can
  /// be given, last first.
  deletable(start: number, end: number): Stretch[];
}

/// From the first place to the one after the last, in the shared text.
interface Stretch {
  from: number;
  to: number;
}

const SAME_PLACES: Places = { before: (o) => o, after: (o) => o, deletable: (from, to) => [{ from, to }] };

/// Whether `text.delete` counts this item, and deletes it. Every other call
/// counts whatever is countable, but a deletion passes over lists of values,
/// binary content and subdocuments without taking them off its length, and
/// takes that much of the text after them instead. They cannot be deleted, so
/// a deletion goes round them and they stay.
const deleteCounts = (item: Y.Item): boolean =>
  item.content instanceof Y.ContentString || item.content instanceof Y.ContentEmbed || item.content instanceof Y.ContentType;

/// How many at the start of an ascending list pass.
const leading = <T,>(list: readonly T[], passes: (one: T) => boolean): number => {
  let lo = 0;
  let hi = list.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (passes(list[mid])) lo = mid + 1;
    else hi = mid;
  }
  return lo;
};

/// Deletes the stretches, last first, that make up one deletion.
///
/// In one call, whatever lies between them: `text.delete` goes round it, so
/// only the length has to leave it out. A call for each stretch looks for its
/// place anew, from the start of the text once that holds any formatting, and
/// deleting across 40,000 items a member had put there took ten seconds.
///
/// Yjs remembers where some places are, and does not allow for what it went
/// round, so that memory has to go, as Yjs itself drops it after a remote
/// change or an undo. The field is private. It is null once the text holds
/// formatting; if a later Yjs has it no more, the slow way is still right.
export function deleteStretches(text: Pick<Y.Text, "delete">, stretches: readonly Stretch[]): void {
  const remembered = (text as { _searchMarker?: unknown })._searchMarker;
  if (stretches.length > 1 && (remembered === null || Array.isArray(remembered))) {
    text.delete(stretches[stretches.length - 1].from, stretches.reduce((n, { from, to }) => n + to - from, 0));
    if (remembered) remembered.length = 0;
    return;
  }
  for (const { from, to } of stretches) text.delete(from, to - from);
}

function placesIn(text: Y.Text): Places {
  // For each run of unseen places: the editor offset it sits at, and how many
  // there are up to the end of it.
  const at: number[] = [];
  const upTo: number[] = [];
  /// What a deletion has to go round.
  const kept: Stretch[] = [];
  let shown = 0;
  let unseen = 0;
  const note = (offset: number, count: number): void => {
    unseen += count;
    if (at[at.length - 1] === offset) upTo[upTo.length - 1] = unseen;
    else {
      at.push(offset);
      upTo.push(unseen);
    }
  };
  for (let item = text._start; item !== null; item = item.right) {
    if (item.deleted || !item.countable) continue;
    if (!(item.content instanceof Y.ContentString)) {
      if (!deleteCounts(item)) kept.push({ from: shown + unseen, to: shown + unseen + item.length });
      note(shown, item.length);
      continue;
    }
    const s = item.content.str;
    let from = 0;
    for (let cr = s.indexOf("\r"); cr !== -1; cr = s.indexOf("\r", from)) {
      shown += cr - from;
      note(shown, 1);
      from = cr + 1;
    }
    shown += s.length - from;
  }
  /// How many unseen places there are in the runs whose offset passes.
  const count = (passes: (runAt: number) => boolean): number => {
    const runs = leading(at, passes);
    return runs === 0 ? 0 : upTo[runs - 1];
  };
  return {
    before: (o) => o + count((runAt) => runAt < o),
    after: (o) => o + count((runAt) => runAt <= o),
    deletable: (start, end) => {
      const out: Stretch[] = [];
      let from = start;
      for (let i = leading(kept, (k) => k.to <= start); i < kept.length && kept[i].from < end; i++) {
        if (kept[i].from > from) out.push({ from, to: kept[i].from });
        from = kept[i].to;
      }
      if (end > from) out.push({ from, to: end });
      return out.reverse();
    },
  };
}

/// Whether Monaco would move an edit that begins or ends here: it keeps a high
/// surrogate and whatever follows it together.
const splitsPair = (s: string, i: number): boolean =>
  i > 0 && i < s.length && /[\ud800-\udbff]/.test(s[i - 1]);

/// The one replacement that turns `have` into `want`.
function difference(have: string, want: string): Splice {
  const least = Math.min(have.length, want.length);
  let a = 0;
  while (a < least && have[a] === want[a]) a += 1;
  while (splitsPair(have, a) || splitsPair(want, a)) a -= 1;
  let b = 0;
  while (b < least - a && have[have.length - 1 - b] === want[want.length - 1 - b]) b += 1;
  while (b > 0 && (splitsPair(have, have.length - b) || splitsPair(want, want.length - b))) b -= 1;
  return { from: a, to: have.length - b, text: want.slice(a, want.length - b) };
}

/// Monaco stores one end-of-line sequence for the whole model and rewrites
/// every inserted string to match it. Y.Text stores exactly the characters it
/// is handed. When those disagree the two drift apart silently: a model using
/// CRLF that receives a remote "\ncharlie" gains 21 characters where the
/// shared document gained 20, and from then on every `change.rangeOffset` —
/// a *model* offset — addresses the wrong place in Y.Text. The error grows by
/// one per newline and never heals.
///
/// Field-reported symptoms of exactly that skew: text landing one character
/// to the right on other machines, a deletion that took locally and never
/// propagated, and two lines appearing merged on one client while separate
/// everywhere else.
const LF_ONLY = (s: string): string => s.replace(/\r\n/g, "\n").replace(/\r/g, "\n");

/// The parts of Monaco's model that its published types leave out.
interface ModelInternals {
  undo(): void;
  redo(): void;
  canUndo(): boolean;
  canRedo(): boolean;
  _commandManager?: { clear(): void; _undoRedoService?: unknown };
}

/// Stands where Monaco's undo stack was, and remembers nothing.
const NO_STACK = { getLastElement: () => null, pushElement: () => undefined, removeElements: () => undefined };

/// Puts `history` in place of Monaco's undo stack, whose offsets a remote edit
/// does not move.
///
/// Every way to undo, from a shortcut to the command palette, asks the model,
/// and every stop between two steps is given to it, so those calls are answered
/// here. `edited` hears how many carets an edit is made with.
function replaceUndo(
  model: import("monaco-editor").editor.ITextModel,
  history: OwnHistory,
  reverse: (how: "undo" | "redo") => void,
  edited: (cursors: number) => void,
): void {
  const inner = model as unknown as ModelInternals;
  inner.undo = () => reverse("undo");
  inner.redo = () => reverse("redo");
  inner.canUndo = () => history.canUndo;
  inner.canRedo = () => history.canRedo;
  model.pushStackElement = () => history.stop();
  model.popStackElement = () => history.resume();
  const push = model.pushEditOperations.bind(model);
  model.pushEditOperations = (before, ...rest) => {
    edited(before?.length || 1);
    return push(before, ...rest);
  };
  // Monaco's own stack is never asked again, and would only be a second place
  // that holds deleted text. The field is private: if a later Monaco has it no
  // more, undo is still right and a test says so.
  const own = inner._commandManager;
  if (own?._undoRedoService) {
    own.clear();
    own._undoRedoService = NO_STACK;
  }
}

/// Half a surrogate pair on its own. It reaches every other tab as U+FFFD, so
/// it is written as that here too.
const LONE_SURROGATE = /\p{Surrogate}/gu;

export function bindMonaco(
  monaco: typeof import("monaco-editor"),
  model: import("monaco-editor").editor.ITextModel,
  ydoc: Y.Doc,
  text: Y.Text,
  /// Shows where an undo or a redo changed the text.
  editor?: Pick<import("monaco-editor").editor.ICodeEditor, "setSelections" | "revealRangeInCenterIfOutsideViewport">,
): Binding {
  let applyingRemote = false;
  const history = new OwnHistory(text);
  /// How many carets the edit being made has.
  let cursors = 1;

  /// Whether the shared text holds anything the editor does not show, as of
  /// the last look at it.
  let unseen = false;
  const shownText = (): string => {
    const all = text.toString();
    const shown = withoutCr(all);
    unseen = shown.length !== text.length;
    return shown;
  };

  /// Changes the editor and not the shared text.
  const quietly = (fn: () => void): void => {
    applyingRemote = true;
    try {
      fn();
    } finally {
      applyingRemote = false;
    }
  };

  /// By edits and never by `setValue`, which throws away the caret, and drops a byte order mark at the start of the text.
  const applyToModel = (splices: Splice[]): void =>
    quietly(() => {
      model.applyEdits(
        splices.map(({ from, to, text: s }) => {
          const a = model.getPositionAt(from);
          const b = model.getPositionAt(to);
          return {
            range: new monaco.Range(a.lineNumber, a.column, b.lineNumber, b.column),
            text: s,
            forceMoveMarkers: from === to,
          };
        }),
      );
    });

  // One EOL for every client, so Monaco's normalisation is a no-op and what it
  // is given is what it holds. The page seeds the editor with `setValue`, so
  // the text may still be missing its byte order mark, or have line ends made
  // of lone carriage returns.
  model.setEOL(monaco.editor.EndOfLineSequence.LF);
  const seeded = shownText();
  if (model.getValue() !== seeded) applyToModel([difference(model.getValue(), seeded)]);

  /// The model is a view of the shared document. If they ever disagree the
  /// shared document wins: silent corruption is far worse than an odd undo,
  /// and this should never fire now that the EOL is pinned.
  let repairs = 0;
  const reconcile = (): void => {
    if (applyingRemote) return;
    const truth = shownText();
    if (model.getValue() === truth) return;
    repairs += 1;
    quietly(() => model.setEOL(monaco.editor.EndOfLineSequence.LF));
    applyToModel([difference(model.getValue(), truth)]);
  };

  const write = (changes: readonly { rangeOffset: number; rangeLength: number; text: string }[]): void => {
    // Worked out once for all of them: Monaco hands the changes over from the
    // end of the text to the start, so none moves the next one.
    const places = unseen ? placesIn(text) : SAME_PLACES;
    for (const change of changes) {
      const start = places.after(change.rangeOffset);
      if (change.rangeLength > 0) {
        const end = places.before(change.rangeOffset + change.rangeLength);
        deleteStretches(text, places.deletable(start, end));
      }
      if (change.text.length > 0) {
        // Defensive: with the EOL pinned Monaco already reports LF, but a
        // stray carriage return must never reach the shared document.
        text.insert(start, LF_ONLY(change.text).replace(LONE_SURROGATE, "\uFFFD"));
      }
    }
  };

  const onChange = model.onDidChangeContent((event) => {
    if (applyingRemote) return;
    // Monaco reports a change of line ends as the whole text replaced. Nobody
    // wrote that, so the shared text stays as it is and the model is put right.
    if (!event.isEolChange) {
      ydoc.transact((tr) => {
        const from = history.mark();
        write(event.changes);
        history.record(tr, from, cursors);
      }, "local");
      cursors = 1;
    }
    reconcile();
  });

  /// Where the last undo or redo changed the text: the end of each change.
  let reversed: number[] = [];
  /// Shows what a transaction changed.
  const show = (tr: Y.Transaction): void => {
    const event = {
      adds: (item: Y.AbstractStruct) => item.id.clock >= (tr.beforeState.get(item.id.client) ?? 0),
      deletes: (item: Y.AbstractStruct) => Y.isDeleted(tr.deleteSet, item.id),
    };
    const splices = remoteSplices(text, event, model.getValue());
    if (splices.length > 0) applyToModel(splices);
    if (tr.origin === history) {
      let moved = 0;
      reversed = splices.map(({ from, to, text: s }) => {
        const end = from + moved + s.length;
        moved += s.length - (to - from);
        return end;
      });
    }
    reconcile();
  };
  const observer = (_event: Y.YTextEvent, tr: Y.Transaction): void => {
    if (tr.origin !== "local") show(tr);
  };

  /// An undo or a redo is a change to the shared text like any other of this
  /// tab's, which the observer then shows here.
  const reverse = (how: "undo" | "redo"): void => {
    reversed = [];
    const made = history[how]();
    if (!editor || reversed.length === 0) return;
    const carets = reversed.map((end) => {
      const at = model.getPositionAt(end);
      return new monaco.Selection(at.lineNumber, at.column, at.lineNumber, at.column);
    });
    // One for each place when it was typed with that many, and otherwise at
    // the end of the last.
    const shown = made > 1 && carets.length === made ? carets : carets.slice(-1);
    editor.setSelections(shown);
    editor.revealRangeInCenterIfOutsideViewport(shown[0]);
  };
  replaceUndo(model, history, reverse, (n) => (cursors = n));

  text.observe(observer);

  // A write can change this text without an event for it. It can split an emoji
  // here, when what it inserts is gone as soon as it arrives or belongs
  // elsewhere, or when it deletes an empty range in the middle of one. And it
  // can add or delete text here that says it belongs to another type. The first
  // leaves Yjs with one more struct until the transaction is over and the
  // others are in what it added or deleted, so the text is read again only
  // then, and not for a replay of what this tab already has.
  const structs = new WeakMap<Y.Transaction, number>();
  const structCount = (): number => {
    let n = 0;
    for (const of of ydoc.store.clients.values()) n += of.length;
    return n;
  };
  const beforeTransaction = (tr: Y.Transaction): void => {
    if (tr.origin !== "local") structs.set(tr, structCount());
  };
  const afterTransaction = (tr: Y.Transaction): void => {
    if (tr.origin === "local" || tr.changed.has(text as never)) return;
    if (tr.deleteSet.clients.size > 0 || structs.get(tr) !== structCount()) show(tr);
  };
  ydoc.on("beforeTransaction", beforeTransaction);
  ydoc.on("afterTransaction", afterTransaction);

  return {
    get repairs(): number {
      return repairs;
    },
    dispose(): void {
      history.drop();
      onChange.dispose();
      text.unobserve(observer);
      ydoc.off("beforeTransaction", beforeTransaction);
      ydoc.off("afterTransaction", afterTransaction);
    },
  };
}
