import * as Y from "yjs";
import { LogCursor } from "./cursor";
import { checkUpdate, DOCUMENT_TEXT, runsAhead } from "./update-check";

export interface TransportLike {
  sendUpdate(plaintext: Uint8Array): Promise<void>;
  sendSnapshot(plaintext: Uint8Array, covers: bigint, offered?: boolean): Promise<void>;
  sendSyncRequest(fromIndex: number): void;
}

export interface RunaDocOptions {
  transport: TransportLike;
  coalescingMs?: number;
  maxBufferBytes?: number;
  snapshotBytesThreshold?: number;
  snapshotCountThreshold?: number;
  snapshotIntervalMs?: number;
}

/// Wire privacy wrapper: u32 BE plaintext length, then the update,
/// then zero padding up to the next 256-byte bucket, and to at least
/// `minBytes` when that is larger (Steady mode). Length-prefixing keeps
/// padding unambiguous (a CRDT update may legitimately end in 0x00), and a
/// receiver reads only as far as the prefix says, so extra padding is
/// readable by every release.
export function wrapWithLengthAndPad(data: Uint8Array, bucket = 256, minBytes = 0): Uint8Array {
  const rem = (data.length + 4) % bucket;
  const padLen = rem === 0 ? 0 : bucket - rem;
  const out = new Uint8Array(Math.max(minBytes, 4 + data.length + padLen));
  new DataView(out.buffer).setUint32(0, data.length, false);
  out.set(data, 4);
  return out;
}

export function unwrapLengthPrefix(wrapped: Uint8Array): Uint8Array {
  if (wrapped.length < 4) throw new Error("payload shorter than length prefix");
  const view = new DataView(wrapped.buffer, wrapped.byteOffset, wrapped.byteLength);
  const len = view.getUint32(0, false);
  if (wrapped.length < 4 + len) throw new Error("length prefix exceeds payload");
  return wrapped.slice(4, 4 + len);
}

/// Merge several wrapped updates into one, for resending a backlog in fewer
/// frames. A Yjs merge is exact, so the result applies the same as the updates
/// it replaces. `minBytes` keeps Steady mode's minimum on the merged update.
export function mergeWrapped(items: Uint8Array[], minBytes = 0): Uint8Array[] {
  if (items.length < 2) return items;
  return [wrapWithLengthAndPad(Y.mergeUpdates(items.map((w) => unwrapLengthPrefix(w))), 256, minBytes)];
}

export class RunaDoc {
  readonly ydoc = new Y.Doc();
  readonly text: Y.Text;
  /// What the count trigger for a snapshot counts since the last one: local
  /// edits, and while Steady holds edits, the entries the room stored
  /// instead. Counting keystrokes under Steady made the elected member's
  /// snapshot come early after a couple of thousand of them, which told an
  /// observer how many keystrokes it had made, the count Steady hides. Entries
  /// stored are frames the observer already sees, one per tick that carried
  /// an edit, or one per part of a large update.
  updateCount = 0;
  baseIndex = 0;
  /// Entries this client has added to the room log since its last snapshot,
  /// as the transport reports them. Not updateCount, which counts local edits
  /// before they are merged or split for sending.
  storedCount = 0;
  /// Exactly which room-log entries this copy holds, against a server that
  /// sends indexes.
  readonly cursor = new LogCursor();

  private buffer: Uint8Array[] = [];
  private bufferedBytes = 0;
  private flushTimer: ReturnType<typeof setTimeout> | null = null;
  private lastSnapshotAt = Date.now();
  /// The size of the latest snapshot sent.
  private lastSnapshotBytes = 0;
  private destroyed = false;
  /// Steady mode: edits wait for the next tick instead of the coalescing
  /// timer, and go out padded to at least `minPad` bytes.
  private held = false;
  private minPad = 0;
  /// After taking in formatting from another member, Yjs deletes what is
  /// redundant in it in a transaction of its own, which carries no origin.
  /// Every tab does the same by itself, so it is not sent: one member's frame
  /// would otherwise make every tab in the room write one.
  private applyingRemote = false;

  constructor(private opts: RunaDocOptions) {
    this.text = this.ydoc.getText(DOCUMENT_TEXT);
    this.ydoc.on("update", (update: Uint8Array, origin: unknown) => {
      if (origin === "remote" || origin === "snapshot" || this.applyingRemote) return;
      this.queue(update);
    });
  }

  get value(): string {
    return this.text.toString();
  }

  setInitialContent(content: string): void {
    this.ydoc.transact(() => {
      this.text.insert(0, content);
    }, "local");
  }

  private queue(update: Uint8Array): void {
    if (this.destroyed) return;
    this.buffer.push(update);
    this.bufferedBytes += update.length;
    if (!this.held) this.updateCount += 1;
    // Held edits leave only when the Steady tick calls flush(), however large
    // they grow: a size-triggered flush would put a frame between ticks.
    if (this.held) return;
    if (this.bufferedBytes >= (this.opts.maxBufferBytes ?? 16 * 1024)) {
      void this.flush();
      return;
    }
    if (!this.flushTimer) {
      this.flushTimer = setTimeout(() => {
        this.flushTimer = null;
        void this.flush();
      }, this.opts.coalescingMs ?? 80);
    }
  }

  /// Hold edits for Steady mode. Anything already buffered stays buffered
  /// and goes out at the next tick.
  hold(minBytes: number): void {
    // Keystrokes counted before Steady give way to the entries the room
    // stored since the last snapshot, which went out as frames anyone could
    // count. Otherwise a snapshot soon after turning Steady on would still
    // tell how many keystrokes came before it.
    if (!this.held) this.updateCount = this.storedCount;
    this.held = true;
    this.minPad = minBytes;
    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
  }

  /// Back to the coalescing timer. What was held goes out now.
  release(): void {
    this.held = false;
    this.minPad = 0;
    if (this.buffer.length) void this.flush();
  }

  /// The room stored `count` more entries from this client.
  noteStored(count: number): void {
    this.storedCount += count;
    if (this.held) this.updateCount += count;
  }

  /// Whether an edit is waiting to be handed to the transport.
  get hasPending(): boolean {
    return !this.destroyed && this.buffer.length > 0;
  }

  async flush(): Promise<void> {
    if (this.destroyed || !this.buffer.length) return;
    const pending = this.buffer;
    this.buffer = [];
    this.bufferedBytes = 0;
    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
    const merged = pending.length === 1 ? pending[0] : Y.mergeUpdates(pending);
    await this.opts.transport.sendUpdate(wrapWithLengthAndPad(merged, 256, this.minPad));
  }

  /// What the room's log refused of this copy: for each author, the first of
  /// their operations in it. Later ones by the same author count as missing
  /// too, since they build on it.
  private refusedFrom = new Map<number, number>();

  /// The log refused this update of ours, or it was never sent because it
  /// builds on one that was refused.
  noteRefused(wrapped: Uint8Array): void {
    for (const [client, clock] of Y.parseUpdateMeta(unwrapLengthPrefix(wrapped)).from) {
      this.refusedFrom.set(client, Math.min(clock, this.refusedFrom.get(client) ?? clock));
    }
  }

  /// The log has everything of this copy again.
  clearRefused(): void {
    this.refusedFrom.clear();
  }

  /// Everything the log refused, as this copy has it now, in one update.
  ///
  /// Not the refused updates themselves: a paste that was too large and then
  /// deleted is still whole in those, and is a few bytes here. Not the whole
  /// document either: the log has the rest of it, and one lost keystroke must
  /// not cost a room at its limit another copy of everything. A deletion has
  /// no operation of its own to count from, but Yjs puts every deletion it
  /// knows into every such update, so those are never missed.
  refusedAsOne(minBytes = 0): Uint8Array {
    const have = Y.decodeStateVector(Y.encodeStateVector(this.ydoc));
    for (const [client, clock] of this.refusedFrom) {
      const held = have.get(client);
      if (held !== undefined) have.set(client, Math.min(held, clock));
    }
    // Yjs also adds updates it could not apply yet, which are other people's:
    // the log has them already, and a member could park a megabyte there to
    // make this too large to send.
    const store = this.ydoc.store;
    const { pendingStructs, pendingDs } = store;
    store.pendingStructs = null;
    store.pendingDs = null;
    try {
      return wrapWithLengthAndPad(Y.encodeStateAsUpdate(this.ydoc, Y.encodeStateVector(have)), 256, minBytes);
    } finally {
      store.pendingStructs = pendingStructs;
      store.pendingDs = pendingDs;
    }
  }

  /// Throws for an update that cannot be read or holds what RÚNA never writes,
  /// and has then changed nothing.
  applyRemote(wrapped: Uint8Array): void {
    const update = unwrapLengthPrefix(wrapped);
    const contents = checkUpdate(update);
    const { clientID, store } = this.ydoc;
    // Someone else writing under this tab's number, or deleting what it has
    // not written yet. The others hold on to that until this tab gets there,
    // and would then hide what was typed. Yjs only takes a new number when
    // the entries reach this tab's own count.
    const ahead = runsAhead(contents, clientID, Y.getState(store, clientID));
    this.applyingRemote = true;
    try {
      Y.applyUpdate(this.ydoc, update, "remote");
      this.settleParked();
      if (ahead) this.ydoc.clientID = new Y.Doc().clientID;
    } finally {
      this.applyingRemote = false;
    }
  }

  /// Lets go of whatever Yjs has parked that this copy already has.
  ///
  /// An entry that waits for another is parked, and passed on in snapshots so
  /// that it is not lost. Yjs parks one that waits for something that never
  /// comes even when it names a place this copy has long filled, and may then
  /// write the parked entry in a snapshot instead of the real one. A forged
  /// copy of a document's first entry made every snapshot read as empty to
  /// whoever joined, with nothing to see in the room. It also held back all
  /// that came after it. Real entries at a known place are known already, so
  /// nothing honest is let go of here.
  private settleParked(): void {
    const { store } = this.ydoc;
    for (;;) {
      const parked = store.pendingStructs;
      if (!parked) return;
      const { structs } = Y.decodeUpdateV2(parked.update);
      if (!structs.some((s) => !(s instanceof Y.Skip) && s.id.clock < Y.getState(store, s.id.client))) return;
      store.pendingStructs = null;
      // What was held back by the part that is cut off can go in now.
      Y.applyUpdateV2(this.ydoc, Y.diffUpdateV2(parked.update, Y.encodeStateVector(this.ydoc)), "remote");
    }
  }

  /// Resume from what this client has actually seen. Requesting from 0 on
  /// every reconnect replays the whole room log each time.
  syncFrom(): number {
    return this.baseIndex;
  }

  requestSync(): void {
    this.opts.transport.sendSyncRequest(this.baseIndex);
  }

  /// Ask for everything the room has, not just what this client has not seen.
  ///
  /// The ordinary request resumes from `baseIndex`, which is the right thing
  /// on a reconnect and the wrong thing when the document is already wrong:
  /// whatever was missed sits *below* that mark, so resuming from it asks for
  /// precisely the entries this client already has. From zero the server sends
  /// the snapshot and the whole tail, and Yjs discards what it already knows,
  /// so the cost of over-asking is bandwidth rather than correctness.
  resyncFromStart(): void {
    this.opts.transport.sendSyncRequest(0);
  }

  shouldSnapshot(logLen: bigint): boolean {
    const bytesOk = logLen > BigInt(this.opts.snapshotBytesThreshold ?? 2 * 1024 * 1024);
    const countOk = this.updateCount > (this.opts.snapshotCountThreshold ?? 2000);
    const timeOk = Date.now() - this.lastSnapshotAt > (this.opts.snapshotIntervalMs ?? 10 * 60_000);
    return bytesOk || countOk || timeOk;
  }

  /// About how large a snapshot of this document is, without making one.
  get snapshotSize(): number {
    return Math.max(this.lastSnapshotBytes, this.text.length);
  }

  /// Returns whether the snapshot was sent. `offered` as in
  /// `RunaSocket.sendSnapshot`.
  async createSnapshot(logLen: bigint, offered = false): Promise<boolean> {
    let state: Uint8Array;
    try {
      state = Y.encodeStateAsUpdate(this.ydoc);
      await this.opts.transport.sendSnapshot(wrapWithLengthAndPad(state), logLen, offered);
    } catch {
      // The server rejects snapshots from anyone but the elected peer. Moving
      // baseIndex anyway would make the next sync request start past history
      // the server still holds, and the missing updates never arrive.
      return false;
    }
    this.lastSnapshotAt = Date.now();
    this.lastSnapshotBytes = state.length;
    this.updateCount = 0;
    this.storedCount = 0;
    this.baseIndex = Number(logLen);
    return true;
  }

  destroy(): void {
    this.destroyed = true;
    if (this.flushTimer) clearTimeout(this.flushTimer);
    this.ydoc.destroy();
  }
}
