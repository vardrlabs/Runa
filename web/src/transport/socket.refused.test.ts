// What becomes of an edit the room's log refused, and of everything written
// after it: the real document and the real socket behind a stand-in WebSocket
// and a stand-in log that can be full. B is another member, who reads only
// what the log took.
import * as Y from "yjs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { decryptEnvelope } from "../crypto/aead";
import { randomEpochSecret, stepKeys } from "../crypto/epoch";
import type { Identity } from "../crypto/identity";
import { RunaDoc, mergeWrapped } from "../doc/ydoc";
import { Keyring } from "../epoch/keyring";
import { FT, HEADER_LEN, buildJsonFrame, concatBytes, parseFrame } from "./frame";
import { RunaSocket, readPart, toB64, type SocketEvents, type UnsentState } from "./socket";

const ROOM = new Uint8Array(16).fill(7);
const PEER = new Uint8Array(16).fill(0x42);
const FRAME_MAX = 8192;

class FakeWS {
  static readonly OPEN = 1;
  static all: FakeWS[] = [];
  readyState = 0;
  binaryType = "";
  /// Every document frame that arrived, in order.
  docs: Uint8Array[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: ArrayBuffer }) => void) | null = null;
  onclose: ((ev?: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;
  constructor() {
    FakeWS.all.push(this);
  }
  send(b: Uint8Array): void {
    if (b[3] === FT.DOC_UPDATE) this.docs.push(b.slice());
  }
  close(): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.onclose?.();
  }
  deliver(f: Uint8Array): void {
    this.onmessage?.({ data: f.slice().buffer });
  }
  join(extra: object = {}): void {
    this.readyState = 1;
    this.onopen?.();
    this.deliver(
      buildJsonFrame(FT.JOIN_ACK, ROOM, 0, {
        peer_id: toB64(PEER), epoch: 0, log_len: 0, base_index: 0, has_snapshot: false, ttl: { kind: "none", secs: 0 },
        ceiling_optout: false, roster: [], acks: true, log_id: "log-1",
        limits: { max_frame_bytes: FRAME_MAX, frames_per_sec: 1000, bytes_per_sec: 1 << 26 },
        ...extra,
      }),
    );
  }
}

const realWS = globalThis.WebSocket;
const sockets: RunaSocket[] = [];
beforeEach(() => {
  FakeWS.all = [];
  (globalThis as { WebSocket: unknown }).WebSocket = FakeWS;
});
afterEach(() => {
  for (const s of sockets.splice(0)) s.close();
  (globalThis as { WebSocket: unknown }).WebSocket = realWS;
});

const ws = () => FakeWS.all[FakeWS.all.length - 1];
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const waitFor = (check: () => void) => vi.waitFor(check, { timeout: 3000, interval: 5 });
const ack = (ok: boolean) => ws().deliver(buildJsonFrame(FT.DOC_ACK, ROOM, 0, ok ? { ok, index: 0 } : { ok }));

async function room(opts: { splitRepairMs?: number; events?: Partial<SocketEvents> } = {}) {
  const key = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(9), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  const chain = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(8), "HKDF", false, ["deriveBits", "deriveKey"]);
  const keyring = await Keyring.fromRoot(0, key, chain);
  const noop = () => {};
  const said: (UnsentState | null)[] = [];
  const a = new RunaDoc({
    coalescingMs: 1,
    transport: { sendUpdate: (w) => socket.sendUpdate(w), sendSnapshot: async () => {}, sendSyncRequest: noop },
  });
  const socket: RunaSocket = new RunaSocket({
    url: "ws://127.0.0.1:1/x", roomId: ROOM, authKey: new Uint8Array(32), keyring,
    identity: { publicKeyRaw: new Uint8Array(32).fill(5) } as unknown as Identity,
    kx: { publicKeyRaw: new Uint8Array(65), sig: new Uint8Array(64) },
    insecureAllowed: true, compactUpdates: mergeWrapped, repairMs: 40, splitRepairMs: opts.splitRepairMs ?? 60,
    refusedUpdates: { note: (w) => a.noteRefused(w), asOne: (m) => a.refusedAsOne(m), clear: () => a.clearRefused() },
    events: {
      onJoinAck: noop, onDocUpdate: noop, onSnapshot: noop, onAwareness: noop, onShredFrame: noop, onPeerJoin: noop, onPeerLeave: noop,
      onPurge: noop, onTtlExtended: noop, onError: noop, onSnapshotTooLarge: noop, onEpochStale: noop, onDisconnected: noop,
      onUnsent: (state) => void said.push(state),
      ...opts.events,
    },
  });
  sockets.push(socket);
  await socket.connect();
  ws().join();
  const b = new RunaDoc({ transport: { sendUpdate: async () => {}, sendSnapshot: async () => {}, sendSyncRequest: noop } });
  const parts = new Map<string, Uint8Array[]>();
  /// The log takes this frame, and B reads it.
  const take = async (f: Uint8Array) => {
    const pt = await decryptEnvelope(keyring.keyFor(parseFrame(f)!.header.epoch)!, f.slice(0, HEADER_LEN), PEER, f.slice(HEADER_LEN));
    const part = readPart(pt);
    if (!part) return b.applyRemote(pt);
    const got = parts.get(part.id) ?? [];
    got[part.index] = part.data;
    parts.set(part.id, got);
    if (Object.keys(got).length === part.total) b.applyRemote(concatBytes(...got));
  };
  const write = async (s: string, at = a.text.length) => {
    a.text.insert(at, s);
    await a.flush();
  };
  /// Waits for the nth document frame on the current connection and answers it.
  const answer = async (n: number, ok: boolean) => {
    await waitFor(() => expect(ws().docs.length).toBeGreaterThanOrEqual(n));
    const f = ws().docs[n - 1];
    if (ok) await take(f);
    ack(ok);
    return f;
  };
  return { a, b, socket, keyring, said, write, answer, take };
}

describe("after the log refused an edit", () => {
  it("sends nothing the others could not read, and sends all of it once the log has room", async () => {
    const { a, b, said, write, answer } = await room();
    await write("start ");
    await answer(1, true);
    await write("refused ");
    await answer(2, false);
    await write("later ");
    expect(ws().docs).toHaveLength(2);
    // Refused again, and tried again without anything new being written: the
    // last word someone wrote must not wait for the next one.
    await answer(3, false);
    await answer(4, true);
    await waitFor(() => expect(said.at(-1)).toBeNull());
    expect(b.value).toBe("start refused later ");
    await write("and on");
    await answer(5, true);
    expect(b.value).toBe(a.value);
    await sleep(120);
    expect(ws().docs).toHaveLength(5);
  });

  it("covers a refused deletion, which no later edit builds on", async () => {
    const { a, b, write, answer } = await room();
    await write("keep drop");
    await answer(1, true);
    a.text.delete(4, 5);
    await a.flush();
    await answer(2, false);
    await answer(3, true);
    expect(b.value).toBe("keep");
  });

  it("sends only what is missing, not the whole document, and none of what others parked in it", async () => {
    const { a, b, write, answer } = await room();
    const mallory = new Y.Doc();
    let last: Uint8Array = new Uint8Array();
    mallory.on("update", (u: Uint8Array) => (last = u));
    mallory.getText("content").insert(0, "x");
    mallory.getText("content").insert(1, "y".repeat(20_000));
    // Builds on an operation nobody was sent, so it stays pending everywhere.
    Y.applyUpdate(a.ydoc, last, "remote");
    expect(a.ydoc.store.pendingStructs).not.toBeNull();
    for (let i = 1; i <= 4; i++) {
      await write("z".repeat(7_000));
      await answer(i, true);
    }
    await write("!");
    await answer(5, false);
    const f = await answer(6, true);
    expect(f.length).toBeLessThan(600);
    expect(b.value).toBe(a.value);
    expect(a.ydoc.store.pendingStructs).not.toBeNull();
  });

  it("gets through once a paste that was too large has been deleted", async () => {
    const { a, b, write, answer } = await room();
    await write("one ");
    await answer(1, true);
    await write("P".repeat(30_000));
    await answer(2, true);
    await answer(3, false);
    await sleep(20);
    // The parts already on their way are answered too.
    const at = ws().docs.length;
    for (let i = 4; i <= at; i++) ack(false);
    a.text.delete(4, 30_000);
    await write("two");
    const f = await answer(at + 1, true);
    expect(f.length).toBeLessThan(600);
    expect(b.value).toBe("one two");
  });

  it("tries a large one less and less often, never gives it up, and sends the rest soon once it is taken out", async () => {
    const { a, b, said, write, answer } = await room();
    /// Refuses the second part of what is sent, and the parts already under way.
    const refuseRound = async () => {
      const n = ws().docs.length;
      const from = performance.now();
      await waitFor(() => expect(ws().docs.length).toBeGreaterThan(n + 1));
      const waited = performance.now() - from;
      ack(true);
      ack(false);
      await sleep(15);
      for (let i = n + 2; i < ws().docs.length; i++) ack(false);
      return waited;
    };
    void write("P".repeat(30_000));
    const waits: number[] = [];
    for (let i = 0; i < 5; i++) waits.push(await refuseRound());
    // 60, 120, 240 and 480 ms after the refusals.
    expect(waits[4]).toBeGreaterThan(400);
    expect(new Set(said)).toEqual(new Set(["too-large"]));
    const sent = ws().docs.length;
    await write("more");
    await sleep(100);
    expect(ws().docs).toHaveLength(sent);
    a.text.delete(0, 29_000);
    await a.flush();
    await answer(sent + 1, true);
    expect(b.value).toBe(a.value);
    expect(said.at(-1)).toBeNull();
  });

  it("is not over while something refused later is still missing, however the queue was merged", async () => {
    // A repair is on its way when a paste of several parts and one more edit
    // are written, and the connection goes. The edits of one frame are merged
    // for the next one, on either side of the paste.
    for (const behind of [true, false]) {
      const { a, b, socket, said, write, take } = await room();
      await write("one ");
      await waitFor(() => expect(ws().docs).toHaveLength(1));
      ack(false);
      await waitFor(() => expect(ws().docs).toHaveLength(2));
      await write("P".repeat(12_000));
      await write("small ");
      await waitFor(() => expect(ws().docs).toHaveLength(5));
      const n = FakeWS.all.length;
      const q = socket as unknown as { compactOutbox(): void; outbox: { parts: unknown }[] };
      const compact = q.compactOutbox.bind(q);
      q.compactOutbox = () => {
        compact();
        if (behind) q.outbox.sort((x, y) => Number(x.parts === null) - Number(y.parts === null));
      };
      ws().close();
      await waitFor(() => expect(FakeWS.all).toHaveLength(n + 1));
      ws().join();
      await waitFor(() => expect(ws().docs).toHaveLength(3));
      expect(q.outbox.map((i) => i.parts === null)).toEqual(behind ? [false, true] : [true, false]);
      const split = behind ? [true, false, true] : [true, true, false];
      const frames = ws().docs.slice();
      for (const [i, ok] of split.entries()) {
        if (ok) await take(frames[i]);
        ack(ok);
      }
      expect(said.at(-1)).toBe("too-large");
      while (said.at(-1) !== null) {
        const at = ws().docs.length;
        await waitFor(() => expect(ws().docs.length).toBeGreaterThan(at));
        await sleep(10);
        for (const f of ws().docs.slice(at)) {
          await take(f);
          ack(true);
        }
      }
      expect(b.value).toBe(a.value);
      expect(b.ydoc.store.pendingStructs).toBeNull();
      socket.close();
      expect(said.at(-1)).toBeNull();
    }
  });

  it("survives a reconnect while it is on its way, with what was typed meanwhile", async () => {
    const { a, b, said, write, answer } = await room();
    await write("refused ");
    await answer(1, false);
    await waitFor(() => expect(ws().docs).toHaveLength(2));
    ws().close();
    await write("offline ");
    await waitFor(() => expect(FakeWS.all).toHaveLength(2));
    ws().join();
    await answer(1, true);
    await waitFor(() => expect(said.at(-1)).toBeNull());
    expect(b.value).toBe(a.value);
    expect(ws().docs).toHaveLength(1);
  });

  it("goes out while disconnected only once the room is back, and counts a new log's whole copy as the same", async () => {
    const { a, b, socket, said, write, answer } = await room({
      events: { onJoinAck: (k) => k.log_id === "log-2" && socket.replaceBacklogWith(a.refusedAsOne()) },
    });
    await write("refused ");
    await answer(1, false);
    ws().close();
    await write("offline");
    await waitFor(() => expect(FakeWS.all).toHaveLength(2));
    ws().join({ log_id: "log-2" });
    await answer(1, true);
    await waitFor(() => expect(said.at(-1)).toBeNull());
    expect(b.value).toBe("refused offline");
    await sleep(120);
    expect(ws().docs).toHaveLength(1);
  });

  it("goes out on the Steady tick alone, at the size every tick has", async () => {
    const { b, socket, write, answer } = await room();
    await write("x");
    const plain = await answer(1, false);
    socket.setSteady(512);
    await sleep(150);
    expect(ws().docs).toHaveLength(1);
    expect(await socket.sendQueuedOne()).toBe(true);
    const f = await answer(2, true);
    expect(f.length).toBeGreaterThan(plain.length);
    expect(f.length).toBe(HEADER_LEN + 12 + 512 + 16);
    expect(await socket.sendQueuedOne()).toBe(false);
    expect(b.value).toBe("x");
  });

  it("is sealed under the key the room has by then", async () => {
    const { b, socket, keyring, write, answer } = await room();
    await write("x");
    await answer(1, false);
    const s = randomEpochSecret();
    const next = await stepKeys(keyring.current, s);
    await keyring.applyStep(next.epoch, s, next.confirm);
    socket.adoptEpoch(1);
    const f = await answer(2, true);
    expect(parseFrame(f)!.header.epoch).toBe(1);
    expect(b.value).toBe("x");
  });
});
