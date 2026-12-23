import * as Y from "yjs";
import { checkUpdate, runsAhead, type Contents } from "./update-check";

/// How long a slice of work may hold the page, and the pause it leaves. A
/// hidden page is given its turn once a second at best, and has nobody to keep
/// waiting.
const SLICE_MS = 20;
const HIDDEN_SLICE_MS = 400;
const PAUSE_MS = 4;
/// Entries times entries: past this an update may take longer than a slice,
/// and is taken in piece by piece. Ordinary edits, in ordinary documents, are
/// far below it and go in at once, as Yjs does it.
const AT_ONCE = 100_000;
/// Deletions made in one step.
const DELETE_AT_ONCE = 500;

const REMOTE = "remote";

type Structs = Contents["structs"];

/// The entries of one author that are not in yet, in their order and never two
/// for the same place.
interface Line {
  author: number;
  structs: Structs;
  /// The next one to go in.
  at: number;
  /// What that one waits for: this author's entries up to this one.
  needs: { client: number; clock: number };
  /// Where it is looked up when an author has more.
  marks: Mark[];
}

/// A line to look at again once an author has more than `clock` entries. One
/// without a line is out of date.
interface Mark {
  clock: number;
  line: Line | null;
}

/// Deletions of what has not come yet: by author, in order and not touching.
type Gone = Map<number, Range[]>;
interface Range {
  clock: number;
  len: number;
}

export interface IntakeOptions {
  /// Runs `f`, which changes the document with what others wrote.
  remotely: (f: () => void) => void;
  slowAfterMs?: number;
  onSlow?: (slow: boolean) => void;
  /// In place of AT_ONCE and SLICE_MS, for tests: 0 ms is one entry at a time.
  atOnce?: number;
  sliceMs?: number;
}

/// Takes in what the others send, in the order it came.
///
/// Yjs compares an entry with every other one between its two neighbours, so a
/// small update can ask for millions of comparisons: 24 KB took some seconds,
/// and twice as much takes four times as long. Refusing what is expensive is no
/// way out. What an entry costs depends on what is there already, so a member
/// could get there in small steps, and then honest copies of the document would
/// be refused. So it is taken in in slices, and the page stays usable in
/// between. What comes after it waits its turn, because the order can decide
/// which of two entries under one name counts.
///
/// Yjs also keeps what builds on a missing entry until that comes, and goes
/// through all of it again with later edits. A member can leave thousands of
/// them waiting. So they are kept here, noted under the author they wait for.
///
/// Nothing that waits is let go of, however unlikely what it waits for: it may
/// be somebody's text. As in Yjs there is one entry for each place of an
/// author, the first that came. A whole copy has room for no more, and whoever
/// gets one has to end up with the same text as the rest.
export class Intake {
  private queue: (() => boolean)[] = [];
  private running = false;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private busySince = 0;
  private slow = false;
  private lines = new Map<number, Line>();
  private marks = new Map<number, { all: Mark[]; sorted: boolean }>();
  /// Lines that need not wait any more, to be looked at next.
  private fresh: Mark[] = [];
  private gone: Gone = new Map();
  private stopped = false;

  constructor(
    private ydoc: Y.Doc,
    private text: Y.Text,
    private opts: IntakeOptions,
  ) {}

  /// Whether something that came is not all in yet.
  get busy(): boolean {
    return this.queue.length > 0;
  }

  /// How many authors have entries that wait, or text that is to be deleted
  /// when it comes.
  get waiting(): number {
    return this.lines.size + this.gone.size;
  }

  /// Takes `update` in: now, unless something before it is still going in or
  /// it is large enough to be taken in slices. `contents` is what
  /// `checkUpdate` read in it, and is used up here.
  take(update: Uint8Array, contents: Contents): void {
    const { store, clientID } = this.ydoc;
    // Someone else writing under this tab's number, or deleting what it has
    // not written yet. The others hold on to that until this tab gets there,
    // and would then hide what was typed. Yjs only takes a new number when the
    // entries reach this tab's own count. Now, and not when its turn comes:
    // what is typed until then is to be under the new one already.
    if (runsAhead(contents, clientID, Y.getState(store, clientID))) this.ydoc.clientID = new Y.Doc().clientID;
    // Read again when its turn comes: as objects it takes many times the room.
    this.add(this.takingIn(update, this.queue.length ? null : contents));
  }

  /// Runs `f` once everything that has come so far is in.
  whenTaken(f: () => void): void {
    this.add(() => {
      f();
      return true;
    });
  }

  /// All of this copy in one update, and what waits with it. Throws when that
  /// is one nobody could read.
  wholeCopy(): Uint8Array {
    const all = Y.encodeStateAsUpdate(this.ydoc);
    if (!this.waiting) return all;
    const both = Y.mergeUpdates([all, this.waitingUpdate()]);
    checkUpdate(both);
    return both;
  }

  stop(): void {
    this.stopped = true;
    this.queue = [];
    this.forget();
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  private forget(): void {
    this.lines.clear();
    this.marks.clear();
    this.fresh = [];
    this.gone.clear();
  }

  private add(step: () => boolean): void {
    if (this.stopped) return;
    this.queue.push(step);
    if (this.queue.length === 1) this.run(true);
  }

  /// Works through the queue until a step has more to do than fits in a slice.
  private run(called: boolean): void {
    if (this.running) return;
    this.running = true;
    const start = performance.now();
    try {
      while (this.queue.length) {
        let done = true;
        try {
          done = this.queue[0]();
        } catch (e) {
          this.queue.shift();
          // Whoever handed it in hears of it while they are still there.
          if (called) throw e;
          continue;
        }
        if (this.stopped) return;
        if (done) this.queue.shift();
        // Many small ones may have come behind a slow one. One that has nothing
        // before it is not put off.
        if (done && (called || performance.now() - start < sliceNow())) continue;
        if (!this.queue.length) continue;
        this.pause();
        return;
      }
      this.busySince = 0;
      if (this.slow) {
        this.slow = false;
        this.opts.onSlow?.(false);
      }
    } finally {
      this.running = false;
      if (this.queue.length && !this.timer && !this.stopped) this.pause();
    }
  }

  private pause(): void {
    const now = performance.now();
    this.busySince ||= now;
    if (!this.slow && now - this.busySince > (this.opts.slowAfterMs ?? 3000)) {
      this.slow = true;
      this.opts.onSlow?.(true);
    }
    this.timer = setTimeout(() => {
      this.timer = null;
      this.run(false);
    }, this.opts.sliceMs === 0 ? 0 : PAUSE_MS);
  }

  /// The step that takes one update in, and says when it is done.
  private takingIn(update: Uint8Array, read: Contents | null): () => boolean {
    let slices: Slices | null = null;
    return () => {
      if (!slices) {
        const contents = read ?? Y.decodeUpdate(update);
        read = null;
        if (this.isPlain(contents)) {
          this.opts.remotely(() => Y.applyUpdate(this.ydoc, update, REMOTE));
          if (!this.leftByYjs()) {
            this.release();
            return true;
          }
          // All of it again, since what is in already is passed over. Of
          // entries that wait for one another in a circle Yjs doesn't keep
          // every one, and somebody's text can be among them.
          slices = this.oneByOne(Y.decodeUpdate(update));
        } else slices = this.oneByOne(contents);
        slices.next(undefined as never);
      }
      if (!this.slice(slices)) return false;
      this.release();
      return true;
    };
  }

  /// Whether Yjs may have it as it is, because it cannot take long.
  private isPlain({ structs, ds }: Contents): boolean {
    let here = 0;
    for (const all of this.ydoc.store.clients.values()) here += all.length;
    const count = structs.length;
    if (count > 1 && count * (here + count) > (this.opts.atOnce ?? AT_ONCE)) return false;
    let ranges = 0;
    for (const all of ds.clients.values()) ranges += all.length;
    return ranges <= DELETE_AT_ONCE;
  }

  /// Whether that was the last of it.
  private slice(slices: Slices): boolean {
    let done = false;
    this.opts.remotely(() =>
      Y.transact(
        this.ydoc,
        (transaction) => {
          const until = performance.now() + (this.opts.sliceMs ?? sliceNow());
          do done = slices.next(transaction).done === true;
          while (!done && performance.now() < until);
        },
        REMOTE,
        false,
      ),
    );
    return done;
  }

  /// Takes one update in a step at a time: its entries, in the order Yjs does
  /// it, then its deletions. What waits for something is kept.
  private *oneByOne({ structs, ds }: Contents): Slices {
    let transaction = yield;
    const lines = linesOf(structs);
    const open = new Map(lines.map((l) => [l.author, l]));
    for (const author of [...open.keys()].sort((a, b) => b - a)) {
      // An author whose next entry needs another's first waits below it here.
      const stack = [author];
      const inStack = new Set(stack);
      while (stack.length) {
        const line = open.get(stack[stack.length - 1]);
        const waits = line ? this.waits(line) : "never";
        if (line && waits === false) {
          transaction = yield* this.place(line, transaction);
          if (stack.length > 1) inStack.delete(stack.pop() as number);
          continue;
        }
        if (line && waits === "never") open.delete(line.author);
        if (stack.length === 1 && waits === "never") break;
        const next = line && waits === true ? line.needs.client : -1;
        if (open.has(next) && !inStack.has(next)) {
          stack.push(next);
          inStack.add(next);
          continue;
        }
        // Nothing in this update can help the ones on the stack.
        for (const a of stack) open.delete(a);
        break;
      }
    }
    for (const line of lines) this.keep(line);
    for (const [client, ranges] of ds.clients) {
      let later: Range[];
      [transaction, later] = yield* this.erase(client, ranges, transaction);
      if (later.length) this.keepGone(client, later);
    }
  }

  /// Puts the next entry of a line in its place.
  private *place(line: Line, transaction: Y.Transaction): Generator<void, Y.Transaction, Y.Transaction> {
    const { store } = this.ydoc;
    const item = line.structs[line.at] as Y.Item;
    // Read apart from the document it has its text's name, not the text.
    if (typeof item.parent === "string") item.parent = this.text as never;
    // Finds its neighbours. That it has them is what `waits` saw to.
    if (item.getMissing(transaction, store) === null) {
      item.integrate(transaction, Y.getState(store, line.author) - item.id.clock);
    }
    line.at += 1;
    return yield;
  }

  /// Deletes what is there of `ranges`, and gives back the rest.
  private *erase(client: number, ranges: Range[], transaction: Y.Transaction): Generator<void, [Y.Transaction, Range[]], Y.Transaction> {
    const known = Y.getState(this.ydoc.store, client);
    const here: Range[] = [];
    const later: Range[] = [];
    for (const { clock, len } of ranges) {
      if (clock < known) here.push({ clock, len: Math.min(len, known - clock) });
      if (clock + len > known) later.push({ clock: Math.max(clock, known), len: clock + len - Math.max(clock, known) });
    }
    for (let i = 0; i < here.length; i += DELETE_AT_ONCE) {
      Y.applyUpdate(this.ydoc, deletions(new Map([[client, here.slice(i, i + DELETE_AT_ONCE)]])), REMOTE);
      transaction = yield;
    }
    return [transaction, later];
  }

  /// Takes what Yjs could not place out of its hands, and says whether there
  /// was any.
  private leftByYjs(): boolean {
    const { store } = this.ydoc;
    const left = store.pendingStructs !== null || store.pendingDs !== null;
    store.pendingStructs = null;
    store.pendingDs = null;
    return left;
  }

  private keepGone(client: number, ranges: Range[]): void {
    const had = this.gone.get(client);
    this.gone.set(client, had ? joined([...had, ...ranges]) : ranges);
  }

  /// Keeps what of a line is not in yet.
  private keep(line: Line): void {
    if (this.waits(line) === "never") return;
    const had = this.lines.get(line.author);
    if (had) this.drop(had);
    // Without what is here already, which is how whoever gets a whole copy
    // finds them.
    const known = Y.getState(this.ydoc.store, line.author);
    const rest = (l: Line) => l.structs.slice(l.at).map((s) => (s.id.clock < known ? cutAt(s, known) : s));
    if (had) this.waits(had);
    const structs = merged(had ? rest(had) : [], rest(line));
    this.put({ ...line, structs, at: 0, marks: [] });
  }

  private put(line: Line): void {
    this.lines.set(line.author, line);
    this.mark(line);
  }

  private drop(line: Line): void {
    this.lines.delete(line.author);
    this.unmark(line);
  }

  /// Notes when a line is to be looked at again: when what it waits for comes,
  /// and when its own author has more, since an entry that came some other way
  /// may take the place of the one it is stuck at.
  private mark(line: Line): void {
    if (this.waits(line) !== true) {
      const mark = { clock: -1, line };
      line.marks.push(mark);
      this.fresh.push(mark);
      return;
    }
    const at = [
      [line.needs.client, line.needs.clock],
      [line.author, Y.getState(this.ydoc.store, line.author)],
    ];
    for (const [author, clock] of at) {
      const mark = { clock, line };
      line.marks.push(mark);
      const marks = this.marks.get(author);
      if (marks) {
        marks.all.push(mark);
        marks.sorted = false;
      } else this.marks.set(author, { all: [mark], sorted: true });
    }
  }

  private unmark(line: Line): void {
    for (const mark of line.marks) mark.line = null;
    line.marks = [];
  }

  /// The lines to look at now that `author` has as many entries as it has.
  private due(author: number): Line[] {
    const marks = this.marks.get(author);
    if (!marks) return [];
    if (!marks.sorted) {
      marks.all = marks.all.filter((m) => m.line).sort((a, b) => b.clock - a.clock);
      marks.sorted = true;
    }
    const { all } = marks;
    const known = Y.getState(this.ydoc.store, author);
    const out: Line[] = [];
    while (all.length && all[all.length - 1].clock < known) {
      const { line } = all.pop() as Mark;
      if (!line) continue;
      this.unmark(line);
      out.push(line);
    }
    if (!all.length) this.marks.delete(author);
    return out;
  }

  /// Whether the next entry of a line has to wait still, and notes for what.
  /// "never" when there is none left that this copy does not have.
  private waits(line: Line): boolean | "never" {
    const { store } = this.ydoc;
    const { author, structs } = line;
    const known = Y.getState(store, author);
    for (; line.at < structs.length; line.at++) {
      const next = structs[line.at];
      const { clock } = next.id;
      if (next instanceof Y.Skip || clock + next.length <= known) continue;
      if (clock > known) {
        line.needs = { client: author, clock: clock - 1 };
        return true;
      }
      const item = next as Y.Item;
      // The rest of one that is here in part stands behind that part. Yjs
      // makes the same cut when it merges, so whoever gets a whole copy sees
      // this too.
      if (clock < known) item.origin = Y.createID(author, known - 1);
      for (const on of [item.origin, item.rightOrigin]) {
        if (on && on.client !== author && on.clock >= Y.getState(store, on.client)) {
          line.needs = { client: on.client, clock: on.clock };
          return true;
        }
      }
      return false;
    }
    return "never";
  }

  /// Puts whatever has what it waited for next in line.
  private release(): void {
    const ready: Line[] = [];
    for (const { line } of this.fresh.splice(0)) {
      if (!line) continue;
      this.unmark(line);
      ready.push(line);
    }
    for (const author of this.known(this.marks)) for (const line of this.due(author)) ready.push(line);
    if (!ready.length && !this.goneDue().length) return;
    const slices = this.letIn(ready);
    slices.next(undefined as never);
    this.queue.splice(1, 0, () => {
      if (!this.slice(slices)) return false;
      this.release();
      return true;
    });
  }

  /// The authors who have text by now that was to be deleted when it comes.
  private goneDue(): number[] {
    const out: number[] = [];
    for (const client of this.known(this.gone)) {
      const ranges = this.gone.get(client);
      if (ranges && ranges[0].clock < Y.getState(this.ydoc.store, client)) out.push(client);
    }
    return out;
  }

  /// The authors in `of` who have written something in this document. Nothing
  /// is due for any other, and a member can name thousands of those.
  private known(of: Map<number, unknown>): number[] {
    const { clients } = this.ydoc.store;
    return of.size < clients.size ? [...of.keys()].filter((c) => clients.has(c)) : [...clients.keys()].filter((c) => of.has(c));
  }

  /// Places entries that no longer wait, and those they free in turn, and then
  /// deletes what was to be deleted.
  private *letIn(ready: Line[]): Slices {
    let transaction = yield;
    // It grows on the way.
    for (const line of ready) {
      const from = line.at;
      while (this.waits(line) === false) transaction = yield* this.place(line, transaction);
      if (this.waits(line) === "never") this.drop(line);
      else this.mark(line);
      if (line.at > from) for (const freed of this.due(line.author)) ready.push(freed);
    }
    for (const client of this.goneDue()) {
      let later: Range[];
      // They are on the list until they are made: a copy may be taken before.
      [transaction, later] = yield* this.erase(client, this.gone.get(client) ?? [], transaction);
      if (later.length) this.gone.set(client, later);
      else this.gone.delete(client);
    }
  }

  /// What waits, as an update.
  private waitingUpdate(): Uint8Array {
    const out: Uint8Array[] = [];
    let authors = 0;
    // From the highest number down. Yjs leaves out authors in any other order
    // when it merges.
    for (const line of [...this.lines.values()].sort((a, b) => b.author - a.author)) {
      const known = Y.getState(this.ydoc.store, line.author);
      const encoder = new Y.UpdateEncoderV1();
      let from = -1;
      let end = 0;
      let count = 0;
      for (const next of line.structs.slice(line.at)) {
        const last = next.id.clock + next.length;
        // It has come some other way since, or a part of it has.
        if (last <= known) continue;
        const struct = next.id.clock < known ? cutAt(next, known) : next;
        const { clock } = struct.id;
        if (from < 0) from = clock;
        else if (clock > end) {
          new Y.Skip(Y.createID(line.author, end), clock - end).write(encoder, 0);
          count += 1;
        }
        struct.write(encoder, 0);
        count += 1;
        end = last;
      }
      if (!count) continue;
      authors += 1;
      out.push(numbers([count, line.author, from]), encoder.toUint8Array());
    }
    return concat([numbers([authors]), ...out, deletions(this.gone).subarray(1)]);
  }
}

/// Work that is done a step at a time, each in the transaction it is given.
type Slices = Generator<void, void, Y.Transaction>;

function sliceNow(): number {
  return typeof document !== "undefined" && document.hidden === true ? HIDDEN_SLICE_MS : SLICE_MS;
}

/// The entries of an update by author, which is how it lists them.
function linesOf(structs: Structs): Line[] {
  const lines = new Map<number, Line>();
  for (const s of structs) {
    const author = s.id.client;
    const line = lines.get(author);
    if (line) line.structs.push(s);
    else lines.set(author, { author, structs: [s], at: 0, needs: { client: author, clock: -1 }, marks: [] });
  }
  return [...lines.values()];
}

/// Ranges in order, with those that overlap or touch made one.
function joined(ranges: Range[]): Range[] {
  const out: Range[] = [];
  for (const { clock, len } of ranges.sort((a, b) => a.clock - b.clock)) {
    const last = out[out.length - 1];
    if (last && clock <= last.clock + last.len) last.len = Math.max(last.len, clock + len - last.clock);
    else out.push({ clock, len });
  }
  return out;
}

/// The entries of two lines of one author as one, with one for each place. They
/// are told apart by where they begin, and for the same place the first counts:
/// it is what Yjs makes of two updates.
function merged(had: Structs, more: Structs): Structs {
  const out: Structs = [];
  let end = 0;
  for (let i = 0, j = 0; i < had.length || j < more.length; ) {
    const next = j >= more.length || (i < had.length && had[i].id.clock <= more[j].id.clock) ? had[i++] : more[j++];
    const last = next.id.clock + next.length;
    if (next instanceof Y.Skip || last <= end) continue;
    out.push(next.id.clock < end ? cutAt(next, end) : next);
    end = last;
  }
  return out;
}

/// What an entry has from `clock` on. The entry itself stays as it is.
function cutAt(struct: Structs[number], clock: number): Structs[number] {
  const { client } = struct.id;
  const by = clock - struct.id.clock;
  if (!(struct instanceof Y.Item)) return new Y.GC(Y.createID(client, clock), struct.length - by);
  const { rightOrigin, parent, parentSub, content } = struct;
  return new Y.Item(Y.createID(client, clock), null, Y.createID(client, clock - 1), null, rightOrigin, parent, parentSub, content.copy().splice(by));
}

/// An update that only deletes.
function deletions(gone: Gone): Uint8Array {
  const out = [0, gone.size];
  for (const [client, ranges] of gone) {
    out.push(client, ranges.length);
    for (const { clock, len } of ranges) out.push(clock, len);
  }
  return numbers(out);
}

/// Numbers as an update has them.
function numbers(values: number[]): Uint8Array {
  const out: number[] = [];
  for (let n of values) {
    for (; n > 127; n = Math.floor(n / 128)) out.push(128 | n % 128);
    out.push(n);
  }
  return Uint8Array.from(out);
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}
