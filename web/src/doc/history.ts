import * as Y from "yjs";

/// How much one tab remembers for undo, in bytes, before the oldest steps go.
/// The largest step comes on top (`trim`).
export const HISTORY_MAX_BYTES = 8 * 1024 * 1024;

/// What a remembered thing takes in memory besides what it holds, measured in
/// Node for steps of one letter, typed and deleted, and rounded up.
const STEP_BYTES = 250;
const RANGE_BYTES = 100;
const TAKEN_BYTES = 500;

/// Characters by their identity in the shared text: `len` of them, from
/// `clock` on, by one author. An identity stays with its character wherever
/// other people's edits move it, and with its place once it is deleted.
interface Range {
  client: number;
  clock: number;
  len: number;
}

/// Characters this tab deleted, and what they were.
///
/// Packed, so that what it takes follows from the characters and not from how
/// many pieces they lay in: any member can cut a text into thousands without
/// anything to see. In arrays and not strings: a string cut from a longer one
/// can keep all of the longer one in memory, and a string cannot be wiped.
class Taken {
  /// One code unit for each character, run after run.
  private units = new Uint16Array(0);
  /// Client, clock and length of each run.
  private runs = new Float64Array(0);
  private length = 0;
  count = 0;

  get bytes(): number {
    return TAKEN_BYTES + this.units.byteLength + this.runs.byteLength;
  }

  /// Makes room for this many more. Exactly that at first, and at least double
  /// when there was not enough, so that adding one by one stays cheap.
  reserve(runs: number, units: number): void {
    if (this.count + runs > this.runs.length / 3) {
      const more = new Float64Array(3 * Math.max(this.count + runs, this.count * 2));
      more.set(this.runs);
      this.runs = more;
    }
    if (this.length + units > this.units.length) {
      const more = new Uint16Array(Math.max(this.length + units, this.length * 2));
      more.set(this.units);
      this.units.fill(0);
      this.units = more;
    }
  }

  /// Adds the part of a text item that `range` names.
  add(item: Y.Item, { client, clock, len }: Range): void {
    this.reserve(1, len);
    const { str } = item.content as Y.ContentString;
    const from = clock - item.id.clock;
    for (let i = 0; i < len; i++) this.units[this.length + i] = str.charCodeAt(from + i);
    this.length += len;
    this.runs.set([client, clock, len], 3 * this.count);
    this.count += 1;
  }

  forEach(fn: (range: Range, units: Uint16Array) => void): void {
    let at = 0;
    for (let i = 0; i < this.count; i++) {
      const [client, clock, len] = this.runs.subarray(3 * i, 3 * i + 3);
      fn({ client, clock, len }, this.units.subarray(at, at + len));
      at += len;
    }
  }

  wipe(): void {
    this.units.fill(0);
  }
}

/// What one undo or redo reverses.
interface Step {
  typed: Range[];
  /// Null when nothing was, as in most steps.
  taken: Taken | null;
  /// How many carets the edit was made with.
  cursors: number;
}

/// Where characters that were put back are now.
interface Moved extends Range {
  to: { client: number; clock: number };
}

/// This tab's own edits, for undo and redo.
///
/// Yjs has an undo manager, which is not used: it keeps deleted text in the
/// shared document, where someone who joins later could recover it. Here the
/// text is in this tab's memory only, and goes into the document when the
/// person asks for it back.
///
/// Nothing is kept as an offset, so nothing goes stale when someone else
/// writes. Yjs leaves an empty marker with the same identity where a character
/// was deleted, on every tab, and that is the place it goes back to.
///
/// Only characters this tab put in are ever taken out, whoever wrote around or
/// between them since.
export class OwnHistory {
  private past: Step[] = [];
  private future: Step[] = [];
  /// Whether the next edit joins the last step.
  private open = false;
  private dropped = false;
  private used = 0;

  constructor(
    private readonly text: Y.Text,
    private readonly maxBytes = HISTORY_MAX_BYTES,
  ) {}

  get bytes(): number {
    return this.used;
  }

  get canUndo(): boolean {
    return this.past.length > 0;
  }

  get canRedo(): boolean {
    return this.future.length > 0;
  }

  /// The next edit starts a step of its own.
  stop(): void {
    this.open = false;
  }

  /// The next edit joins the last step after all.
  resume(): void {
    this.open = this.past.length > 0 && this.future.length === 0;
  }

  /// Where this tab's writing has got to. Taken before an edit, for `record`.
  mark(): Range {
    const doc = this.text.doc!;
    return { client: doc.clientID, clock: Y.getState(doc.store, doc.clientID), len: 0 };
  }

  /// Remembers the edit made in `tr` since `from`. Called inside the
  /// transaction, while what it deleted can still be read.
  record(tr: Y.Transaction, from: Range, cursors = 1): void {
    if (this.dropped) return;
    const typed = { ...from, len: Y.getState(tr.doc.store, from.client) - from.clock };
    const deleted: Y.Item[] = [];
    let units = 0;
    let listed: Set<Y.Item> | null = null;
    Y.iterateDeletedStructs(tr, tr.deleteSet, (item) => {
      if (!isString(item)) return;
      // What was nested in the text goes with it and is not text of its own.
      // The type an item names does not settle that: a member can put text
      // here that names another one, and what anyone types after it does too.
      if (item.parent !== this.text && !(listed ??= this.listed()).has(item)) return;
      deleted.push(item);
      units += item.length;
    });
    if (typed.len === 0 && deleted.length === 0) return;

    this.forget(this.future);
    let step = this.past[this.past.length - 1];
    // A large step takes no more deletions, so that a run of them without a
    // stop can be cut short like any other.
    if (!this.open || !step || (units > 0 && bytesOf(step) >= this.maxBytes / 4)) {
      step = { typed: [], taken: null, cursors: 0 };
      this.past.push(step);
      this.used += STEP_BYTES;
      this.open = true;
    }
    this.used -= bytesOf(step);
    step.cursors = Math.max(step.cursors, cursors);
    // What the same step typed was not there before it.
    const left = deleted.flatMap((item) => without(rangeOf(item), step.typed).map((range) => ({ item, range })));
    if (left.length > 0) {
      step.taken ??= new Taken();
      step.taken.reserve(left.length, left.reduce((n, { range }) => n + range.len, 0));
      for (const { item, range } of left) step.taken.add(item, range);
    }
    append(step.typed, typed);
    this.used += bytesOf(step);
    this.trim(this.past);
  }

  /// Reverses the last step that still has something to reverse. Returns how
  /// many carets it was made with, or 0 when there was none.
  undo(): number {
    return this.reverse(this.past, this.future);
  }

  redo(): number {
    return this.reverse(this.future, this.past);
  }

  clear(): void {
    this.forget(this.past);
    this.forget(this.future);
    this.open = false;
  }

  /// Empties it for good.
  drop(): void {
    this.dropped = true;
    this.clear();
  }

  private reverse(from: Step[], to: Step[]): number {
    this.open = false;
    let step = from.pop();
    // Looked at before anything is opened or cut: someone can have deleted
    // thousands of steps' worth, and each transaction reads the whole text.
    for (; step; step = from.pop()) {
      this.used -= bytesOf(step);
      if (step.taken || step.typed.some((range) => this.anyLeft(range))) break;
    }
    if (!step) return 0;
    const { typed, taken } = step;
    const inverse: Step = { typed: [], taken: null, cursors: step.cursors };
    this.text.doc!.transact((tr) => {
      inverse.taken = this.takeOut(tr, typed);
      const moved = taken ? this.putBack(tr, taken) : [];
      for (const { to: at, len } of moved) append(inverse.typed, { ...at, len });
      this.follow(moved);
      // Yjs remembers where some places are, and counts on being told of every
      // change. It drops that memory itself after an undo of its own.
      const { _searchMarker: remembered } = this.text as { _searchMarker?: unknown };
      if (Array.isArray(remembered)) remembered.length = 0;
    }, this);
    taken?.wipe();
    // The room can have ended while the change was being passed on.
    if (this.dropped) {
      inverse.taken?.wipe();
      return 0;
    }
    to.push(inverse);
    this.used += bytesOf(inverse);
    this.trim(to);
    return inverse.cursors;
  }

  /// Every item of the text itself.
  private listed(): Set<Y.Item> {
    const out = new Set<Y.Item>();
    for (let item = this.text._start; item; item = item.right) out.add(item);
    return out;
  }

  /// Whether any of these characters is still in the text.
  private anyLeft({ client, clock, len }: Range): boolean {
    const structs = this.text.doc!.store.clients.get(client);
    if (!structs) return false;
    for (let i = Y.findIndexSS(structs, clock); i < structs.length && structs[i].id.clock < clock + len; i++) {
      if (!structs[i].deleted) return true;
    }
    return false;
  }

  /// Deletes what is left of these characters, and returns what it was.
  private takeOut(tr: Y.Transaction, ranges: Range[]): Taken | null {
    const items = this.itemsOf(tr, ranges).filter((item) => !item.deleted && isString(item));
    if (items.length === 0) return null;
    const out = new Taken();
    out.reserve(items.length, items.reduce((n, { length }) => n + length, 0));
    for (const item of items) {
      out.add(item, rangeOf(item));
      item.delete(tr);
    }
    return out;
  }

  /// Writes deleted characters again, each at the marker it left. Those whose
  /// markers still lie side by side go in as one piece.
  private putBack(tr: Y.Transaction, taken: Taken): Moved[] {
    const units = new Map<Y.Item, Uint16Array>();
    taken.forEach((run, text) => {
      for (const item of this.itemsOf(tr, [run])) {
        const at = item.id.clock - run.clock;
        units.set(item, text.subarray(at, at + item.length));
      }
    });
    const moved: Moved[] = [];
    const { store, clientID } = tr.doc;
    for (const first of units.keys()) {
      if (first.left && units.has(first.left)) continue;
      const clock = Y.getState(store, clientID);
      const parts: Uint16Array[] = [];
      let len = 0;
      for (let item: Y.Item | null = first; item; item = item.right) {
        const part = units.get(item);
        if (!part) break;
        moved.push({ ...rangeOf(item), to: { client: clientID, clock: clock + len } });
        parts.push(part);
        len += item.length;
      }
      // Put in directly, as Yjs's own undo does: `text.insert` takes an
      // offset, and several markers can share one. It would go in front of
      // them all, and letters deleted one by one could come back out of order.
      const { left } = first;
      new Y.Item(
        Y.createID(clientID, clock), left, left && left.lastId, first, first.id, this.text, null,
        new Y.ContentString(decode(parts, len)),
      ).integrate(tr, 0);
    }
    return moved;
  }

  /// Steps that typed characters which are now put back mean the new ones.
  private follow(moved: Moved[]): void {
    if (moved.length === 0) return;
    const sorted = [...moved].sort((a, b) => a.client - b.client || a.clock - b.clock);
    for (const step of [...this.past, ...this.future]) {
      if (!step.typed.some((range) => firstIn(sorted, range) !== -1)) continue;
      this.used -= bytesOf(step);
      step.typed = step.typed.flatMap((range) => {
        const out: Range[] = [];
        let { clock } = range;
        const end = range.clock + range.len;
        for (let i = firstIn(sorted, range); i !== -1 && i < sorted.length; i++) {
          const m = sorted[i];
          if (m.client !== range.client || m.clock >= end) break;
          const from = Math.max(m.clock, clock);
          const to = Math.min(m.clock + m.len, end);
          append(out, { client: range.client, clock, len: from - clock });
          append(out, { client: m.to.client, clock: m.to.clock + from - m.clock, len: to - from });
          clock = to;
        }
        append(out, { client: range.client, clock, len: end - clock });
        return out;
      });
      this.used += bytesOf(step);
    }
  }

  /// The items that hold these characters or their markers, and nothing else.
  private itemsOf(tr: Y.Transaction, ranges: Range[]): Y.Item[] {
    const out: Y.Item[] = [];
    for (const { client, clock, len } of ranges) {
      const set = Y.createDeleteSet();
      set.clients.set(client, [{ clock, len }]);
      Y.iterateDeletedStructs(tr, set, (item) => {
        if (item instanceof Y.Item) out.push(item);
      });
    }
    return out;
  }

  /// Lets the oldest steps go while there is too much, not counting the
  /// largest. That one is most likely the deletion someone is about to want
  /// back, and the few letters typed after it must not push it out. It is no
  /// larger than the text it was taken from, so there is still a limit.
  ///
  /// The list the last step went to gives first: while someone is undoing, that
  /// is the redo furthest away, and not what they are about to undo next.
  private trim(newest: Step[]): void {
    while (this.used > this.maxBytes) {
      let largest = 0;
      for (const steps of [this.past, this.future]) {
        for (const step of steps) largest = Math.max(largest, bytesOf(step));
      }
      let over = this.used - largest - this.maxBytes;
      if (over <= 0) return;
      const oldest = newest.length > 1 ? newest : newest === this.past ? this.future : this.past;
      let count = 0;
      while (over > 0 && count < oldest.length - (newest === oldest ? 1 : 0)) {
        const bytes = bytesOf(oldest[count++]);
        over -= bytes;
        // Without it another is the largest.
        if (bytes === largest) break;
      }
      if (count === 0) return;
      this.forget(oldest, count);
    }
  }

  private forget(steps: Step[], count = steps.length): void {
    for (const step of steps.splice(0, count)) {
      this.used -= bytesOf(step);
      step.taken?.wipe();
    }
  }
}

const bytesOf = (step: Step): number => STEP_BYTES + step.typed.length * RANGE_BYTES + (step.taken?.bytes ?? 0);

const rangeOf = ({ id, length }: Y.Item): Range => ({ client: id.client, clock: id.clock, len: length });

const isString = (item: Y.Item | Y.GC): item is Y.Item =>
  item instanceof Y.Item && item.content instanceof Y.ContentString;

/// Adds to the last range when it goes on where that ends.
function append(ranges: Range[], next: Range): void {
  if (next.len === 0) return;
  const last = ranges[ranges.length - 1];
  if (last && last.client === next.client && last.clock + last.len === next.clock) last.len += next.len;
  else ranges.push(next);
}

/// Half a surrogate pair becomes U+FFFD, as it does on every other tab: someone
/// can have written through the middle of an emoji while it was deleted.
function decode(parts: Uint16Array[], len: number): string {
  const all = new Uint16Array(len);
  let at = 0;
  for (const part of parts) {
    all.set(part, at);
    at += part.length;
  }
  const s = new TextDecoder("utf-16le", { ignoreBOM: true }).decode(all);
  all.fill(0);
  return s;
}

/// What of `range` is in none of `others`.
function without(range: Range, others: Range[]): Range[] {
  let left = [range];
  for (const o of others) {
    if (o.client !== range.client) continue;
    left = left.flatMap((r) => {
      const end = r.clock + r.len;
      const oEnd = o.clock + o.len;
      if (oEnd <= r.clock || o.clock >= end) return [r];
      return [
        { ...r, len: o.clock - r.clock },
        { ...r, clock: oEnd, len: end - oEnd },
      ].filter(({ len }) => len > 0);
    });
  }
  return left;
}

/// The first of an ascending list that has any of `range`, or -1.
function firstIn(sorted: readonly Moved[], range: Range): number {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    const m = sorted[mid];
    if (m.client < range.client || (m.client === range.client && m.clock + m.len <= range.clock)) lo = mid + 1;
    else hi = mid;
  }
  const m = sorted[lo];
  return m && m.client === range.client && m.clock < range.clock + range.len ? lo : -1;
}
