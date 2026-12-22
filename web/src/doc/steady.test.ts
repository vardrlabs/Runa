// Steady mode (audit C1). While it is on, exactly one frame of typing
// activity leaves per tick: the edits merged since the last tick, else the
// latest cursor, else cover. All three are the same length on the wire.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as Y from "yjs";
import { Keyring } from "../epoch/keyring";
import type { Identity } from "../crypto/identity";
import { decryptEnvelope } from "../crypto/aead";
import { RunaDoc, mergeWrapped, unwrapLengthPrefix, wrapWithLengthAndPad } from "./ydoc";
import { AwarenessHub, padPresence } from "./awareness";
import { PRESENCE_MAX_WAIT_MS, STEADY_INTERVAL_MS, STEADY_MIN_BYTES, SteadySlots } from "./steady";
import { FT, HEADER_LEN, buildJsonFrame } from "../transport/frame";
import { RunaSocket, readPart, toB64, type SocketEvents } from "../transport/socket";

// Captured before any test fakes the clock, to let real crypto finish.
const realSetTimeout = globalThis.setTimeout;
const realSleep = (ms: number) => new Promise<void>((r) => realSetTimeout(r, ms));
const FAKE: Parameters<typeof vi.useFakeTimers>[0] = {
  toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "Date"],
};

afterEach(() => {
  vi.useRealTimers();
});

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);

describe("SteadySlots: one frame per tick", () => {
  function rig(opts: { editWaiting?: () => boolean } = {}) {
    const out: { at: number; kind: "edit" | "presence" | "cover"; bytes?: Uint8Array }[] = [];
    let edits = 0;
    const slots = new SteadySlots({
      editWaiting: opts.editWaiting ?? (() => edits > 0),
      sendEdit: async () => {
        edits = 0;
        out.push({ at: Date.now(), kind: "edit" });
        return true;
      },
      sendAwareness: async (pt) => {
        out.push({ at: Date.now(), kind: pt[0] === 0x7b ? "presence" : "cover", bytes: pt });
      },
    });
    return { out, slots, edit: () => void (edits += 1) };
  }

  it("sends cover on every tick while idle, and nothing in between", async () => {
    vi.useFakeTimers(FAKE);
    const t0 = Date.now();
    const { out, slots } = rig();
    slots.start();
    await vi.advanceTimersByTimeAsync(STEADY_INTERVAL_MS * 5 - 1);
    expect(out.map((f) => f.kind)).toEqual(["cover", "cover", "cover", "cover"]);
    expect(out.map((f) => f.at - t0)).toEqual([400, 800, 1200, 1600]);
    for (const f of out) expect(f.bytes!.length).toBe(STEADY_MIN_BYTES);
    slots.stop();
    await vi.advanceTimersByTimeAsync(2000);
    expect(out).toHaveLength(4);
  });

  it("gives a tick to a waiting edit before a waiting cursor, and the cursor the next free tick", async () => {
    vi.useFakeTimers(FAKE);
    const { out, slots, edit } = rig();
    slots.start();
    await vi.advanceTimersByTimeAsync(100);
    edit();
    slots.offerPresence(enc(JSON.stringify({ h: "A-B", k: 1, l: 3, c: 4 })));
    await vi.advanceTimersByTimeAsync(300);
    expect(out.map((f) => f.kind)).toEqual(["edit"]);
    await vi.advanceTimersByTimeAsync(400);
    expect(out.map((f) => f.kind)).toEqual(["edit", "presence"]);
    await vi.advanceTimersByTimeAsync(400);
    expect(out.map((f) => f.kind)).toEqual(["edit", "presence", "cover"]);
    slots.stop();
  });

  it("sends only the latest cursor when several arrive within one tick", async () => {
    vi.useFakeTimers(FAKE);
    const { out, slots } = rig();
    slots.start();
    for (let c = 1; c <= 6; c++) slots.offerPresence(enc(JSON.stringify({ h: "A-B", k: 1, l: 9, c })));
    await vi.advanceTimersByTimeAsync(STEADY_INTERVAL_MS * 2);
    expect(out.map((f) => f.kind)).toEqual(["presence", "cover"]);
    const j = JSON.parse(dec(out[0].bytes!)) as Record<string, unknown>;
    expect(j.c).toBe(6);
    expect(out[0].bytes!.length).toBe(STEADY_MIN_BYTES);
    slots.stop();
  });

  it("does not let continuous typing hold a cursor back past the presence bound", async () => {
    vi.useFakeTimers(FAKE);
    // An edit is waiting at every tick, as when someone types without pause.
    const { out, slots } = rig({ editWaiting: () => true });
    slots.start();
    slots.offerPresence(enc(JSON.stringify({ h: "A-B", k: 1, l: 1, c: 1 })));
    await vi.advanceTimersByTimeAsync(PRESENCE_MAX_WAIT_MS + STEADY_INTERVAL_MS);
    const first = out.findIndex((f) => f.kind === "presence");
    expect(first).toBeGreaterThan(0);
    expect(out[first].at - out[0].at).toBeLessThanOrEqual(PRESENCE_MAX_WAIT_MS);
    // Still one frame per tick.
    expect(out).toHaveLength(Math.floor((PRESENCE_MAX_WAIT_MS + STEADY_INTERVAL_MS) / STEADY_INTERVAL_MS));
    slots.stop();
  });

  it("hands back the cursor still waiting when it stops", () => {
    const { slots } = rig();
    const pt = enc(JSON.stringify({ h: "A-B", k: 1, l: 2, c: 3 }));
    slots.offerPresence(pt);
    expect(slots.stop()).toEqual(pt);
    expect(slots.stop()).toBeNull();
  });

  it("sends the cursor, or else cover, in a tick whose edit frame is held back", async () => {
    vi.useFakeTimers(FAKE);
    const out: string[] = [];
    let held = true;
    const slots = new SteadySlots({
      editWaiting: () => true,
      sendEdit: async () => {
        if (held) return false;
        out.push("edit");
        return true;
      },
      sendAwareness: async (pt) => void out.push(pt[0] === 0x7b ? "presence" : "cover"),
    });
    slots.start();
    slots.offerPresence(enc(JSON.stringify({ h: "a", c: 1 })));
    await vi.advanceTimersByTimeAsync(STEADY_INTERVAL_MS * 2);
    held = false;
    await vi.advanceTimersByTimeAsync(STEADY_INTERVAL_MS);
    expect(out).toEqual(["presence", "cover", "edit"]);
    slots.stop();
  });

  it("keeps ticking when a send fails", async () => {
    vi.useFakeTimers(FAKE);
    let n = 0;
    const slots = new SteadySlots({
      editWaiting: () => false,
      sendEdit: async () => false,
      sendAwareness: async () => {
        n += 1;
        throw new Error("keys dropped");
      },
    });
    slots.start();
    await vi.advanceTimersByTimeAsync(STEADY_INTERVAL_MS * 3);
    expect(n).toBe(3);
    slots.stop();
  });
});

describe("presence padding stays readable by the current release", () => {
  it("pads a cursor frame to exactly the minimum, and receive() reads the same fields", async () => {
    const raw = enc(JSON.stringify({ h: "BRONZE-ELM", k: 4, l: 1234, c: 56, d: "0123456789abcdef" }));
    const padded = padPresence(raw, STEADY_MIN_BYTES);
    expect(padded.length).toBe(STEADY_MIN_BYTES);
    const a = await AwarenessHub.create(async () => {}, new Uint8Array(32).fill(7));
    const b = await AwarenessHub.create(async () => {}, new Uint8Array(32).fill(7));
    const id = new Uint8Array(16).fill(3);
    a.receive(id, raw);
    b.receive(id, padded);
    const sa = a.snapshot()[0].state;
    const sb = b.snapshot()[0].state;
    expect({ ...sb, updatedAt: 0 }).toEqual({ ...sa, updatedAt: 0 });
    expect(sb.docHash).toBe("0123456789abcdef");
    a.dispose();
    b.dispose();
  });

  it("refuses anything but a JSON object, so the slot falls back to cover", () => {
    expect(() => padPresence(enc("[1,2,3]"), STEADY_MIN_BYTES)).toThrow();
    expect(() => padPresence(enc("null"), STEADY_MIN_BYTES)).toThrow();
    expect(() => padPresence(enc("7"), STEADY_MIN_BYTES)).toThrow();
  });

  it("pads to the next 256-byte bucket when a frame is already past the minimum", () => {
    const raw = enc(JSON.stringify({ h: "A-B", k: 0, l: 1, c: 1, x: "y".repeat(600) }));
    const padded = padPresence(raw, STEADY_MIN_BYTES);
    expect(padded.length % 256).toBe(0);
    expect(padded.length).toBeGreaterThan(raw.length);
    expect((JSON.parse(dec(padded)) as { x: string }).x).toBe("y".repeat(600));
  });

  it("leaves cover frames unreadable as presence, so receivers drop them quietly", async () => {
    const hub = await AwarenessHub.create(async () => {}, new Uint8Array(32).fill(7));
    let notified = 0;
    hub.subscribe(() => void (notified += 1));
    hub.receive(new Uint8Array(16).fill(1), wrapWithLengthAndPad(new Uint8Array(0), 256, STEADY_MIN_BYTES));
    expect(hub.snapshot()).toHaveLength(0);
    expect(notified).toBe(0);
    hub.dispose();
  });
});

// ---------------------------------------------------------------------------
// On the wire, with the real RunaDoc, AwarenessHub and RunaSocket. This began
// as an audit's proof of concept and is now an assertion.

class FakeWebSocket {
  static readonly OPEN = 1;
  static all: FakeWebSocket[] = [];
  readyState = 0;
  binaryType = "blob";
  sent: { at: number; bytes: Uint8Array }[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: ArrayBuffer }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(readonly url: string) {
    FakeWebSocket.all.push(this);
  }
  send(b: Uint8Array) {
    this.sent.push({ at: Date.now(), bytes: b.slice() });
  }
  close() {
    this.readyState = 3;
  }
  open() {
    this.readyState = 1;
    this.onopen?.();
  }
  deliver(f: Uint8Array) {
    this.onmessage?.({ data: f.slice().buffer });
  }
}

const ROOM = new Uint8Array(16).fill(7);
const PEER = new Uint8Array(16).fill(1);
const noop = () => {};
const realWS = globalThis.WebSocket;

/// How far after its tick a frame may be seen and still count as on it. The
/// clock in these tests moves in steps of 10 or 20 ms while the encryption
/// runs in real time, so on a slow machine a frame shows up a step or two
/// late. Typing off the grid goes out on an 80 ms timer.
const ON_TICK_MS = 50;

describe("Steady on the wire", () => {
  beforeEach(() => {
    FakeWebSocket.all = [];
    (globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
  });
  afterEach(() => {
    (globalThis as { WebSocket: unknown }).WebSocket = realWS;
  });

  async function wire() {
    const content = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(9), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    const chain = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(8), "HKDF", false, ["deriveBits", "deriveKey"]);
    const keyring = await Keyring.fromRoot(0, content, chain);
    const socket = new RunaSocket({
      url: "ws://127.0.0.1:1/s",
      roomId: ROOM,
      authKey: new Uint8Array(32).fill(1),
      identity: { publicKeyRaw: new Uint8Array(32).fill(5) } as unknown as Identity,
      keyring,
      kx: { publicKeyRaw: new Uint8Array(65).fill(4), sig: new Uint8Array(64).fill(6) },
      insecureAllowed: true,
      compactUpdates: mergeWrapped,
      events: { onJoinAck: noop, onDocUpdate: noop, onSnapshot: noop, onAwareness: noop, onShredFrame: noop, onPeerJoin: noop, onPeerLeave: noop, onPurge: noop, onTtlExtended: noop, onError: noop, onSnapshotTooLarge: noop, onEpochStale: noop, onDisconnected: noop } as SocketEvents,
    });
    await socket.connect();
    const ws = FakeWebSocket.all[0];
    ws.open();
    joinAck(ws, 0);
    await realSleep(5);
    const doc = new RunaDoc({ transport: socket });
    // The same three links Session.setSteadyTraffic gives the slots.
    let slots: SteadySlots | null = null;
    const hub = await AwarenessHub.create(
      (pt) => (slots ? (slots.offerPresence(pt), Promise.resolve()) : socket.sendAwareness(pt)),
      new Uint8Array(32).fill(5),
    );
    const steadyOn = () => {
      doc.hold(STEADY_MIN_BYTES);
      socket.setSteady(STEADY_MIN_BYTES);
      slots = new SteadySlots({
        editWaiting: () => doc.hasPending || socket.hasQueued,
        sendEdit: async () => {
          await doc.flush();
          return socket.sendQueuedOne();
        },
        sendAwareness: (pt) => socket.sendAwareness(pt),
      });
      slots.start();
    };
    const steadyOff = () => {
      const waiting = slots?.stop() ?? null;
      slots = null;
      socket.setSteady(null);
      doc.release();
      if (waiting) void socket.sendAwareness(waiting);
    };
    ws.sent.length = 0;
    // Each frame opens under the key for the epoch its header names.
    const open = (bytes: Uint8Array) => {
      const epoch = new DataView(bytes.buffer, bytes.byteOffset + 20, 4).getUint32(0, false);
      return decryptEnvelope(keyring.keyFor(epoch)!, bytes.slice(0, HEADER_LEN), PEER, bytes.slice(HEADER_LEN));
    };
    // Across every connection the socket has opened, in order.
    const activity = () =>
      FakeWebSocket.all.flatMap((w) => w.sent).filter((f) => f.bytes[3] === FT.DOC_UPDATE || f.bytes[3] === FT.AWARENESS);
    const teardown = () => {
      steadyOff();
      hub.dispose();
      doc.destroy();
      socket.close();
    };
    return { socket, doc, hub, ws, keyring, steadyOn, steadyOff, open, activity, teardown };
  }

  function joinAck(ws: FakeWebSocket, epoch: number) {
    ws.deliver(
      buildJsonFrame(FT.JOIN_ACK, ROOM, epoch, {
        peer_id: toB64(PEER), epoch, log_len: 0, base_index: 0, has_snapshot: false,
        ttl: { kind: "none", secs: 0 }, ceiling_optout: false, kdf: { alg: "argon2id", m_kib: 65536, t: 3, p: 1, salt: "" },
        roster: [], acks: false, root_epoch: 0,
        limits: { max_frame_bytes: 1 << 20, frames_per_sec: 100, bytes_per_sec: 1 << 20 },
      }),
    );
  }

  /// Every activity frame since `from` is one tick apart at most once per
  /// tick, on the tick grid that started at `t0`, and 572 bytes long.
  function expectOnePerTick(frames: { at: number; bytes: Uint8Array }[], t0: number, o: { atLeast?: boolean } = {}) {
    const slots = frames.map((f) => Math.floor((f.at - t0) / STEADY_INTERVAL_MS));
    expect(new Set(slots).size).toBe(slots.length);
    const min = HEADER_LEN + 4 + 8 + STEADY_MIN_BYTES + 16;
    for (const f of frames) {
      expect((f.at - t0) % STEADY_INTERVAL_MS).toBeLessThan(ON_TICK_MS);
      // A merged backlog may be larger, padded to a 256-byte bucket.
      if (o.atLeast) {
        expect(f.bytes.length).toBeGreaterThanOrEqual(min);
        expect((f.bytes.length - min) % 256).toBe(0);
      } else {
        expect(f.bytes.length).toBe(min);
      }
    }
  }

  /// Advance the fake clock in small steps, letting real AES-GCM finish after
  /// each, so every frame is stamped with the fake time it was sent at.
  async function run(ms: number, step = 10) {
    for (let t = 0; t < ms; t += step) {
      await vi.advanceTimersByTimeAsync(Math.min(step, ms - t));
      await realSleep(1);
      await realSleep(1);
    }
  }

  it("sends one frame per tick through a typing burst, all the same length, and the receiver gets every keystroke", async () => {
    vi.useFakeTimers(FAKE);
    const w = await wire();
    const t0 = Date.now();
    w.steadyOn();
    await run(1300); // idle
    const typedAt: number[] = [];
    for (let i = 0; i < 5; i++) {
      typedAt.push(Date.now() - t0);
      w.doc.ydoc.transact(() => w.doc.text.insert(w.doc.text.length, "x"), "local");
      void w.hub.broadcastCursor(12, 40 + i, "0123456789abcdef");
      await run(120);
    }
    await run(1300); // idle again
    const end = Date.now() - t0;
    const seen = w.activity().map((f) => ({ t: f.at - t0, type: f.bytes[3], len: f.bytes.length, bytes: f.bytes }));

    // One frame per tick, at the tick, and nothing between ticks.
    const ticks = Math.floor(end / STEADY_INTERVAL_MS);
    expect(seen).toHaveLength(ticks);
    seen.forEach((f, i) => {
      expect(f.t).toBeGreaterThanOrEqual((i + 1) * STEADY_INTERVAL_MS);
      expect(f.t).toBeLessThan((i + 1) * STEADY_INTERVAL_MS + 10);
    });
    // Cover, cursor and edit frames are one length on the wire: the 32-byte
    // header, 4-byte session, 8-byte counter, 512 bytes of plaintext and the
    // 16-byte tag.
    const lengths = new Set(seen.map((f) => f.len));
    expect([...lengths]).toEqual([HEADER_LEN + 4 + 8 + STEADY_MIN_BYTES + 16]);

    // The edits went out at ticks during the burst, merged.
    const updates = seen.filter((f) => f.type === FT.DOC_UPDATE);
    expect(updates.length).toBeGreaterThan(0);
    expect(updates.length).toBeLessThan(5);
    const receiver = new Y.Doc();
    for (const u of updates) Y.applyUpdate(receiver, unwrapLengthPrefix(await w.open(u.bytes)));
    expect(receiver.getText("content").toString()).toBe("xxxxx");

    // The cursor went out once, with the latest position, after the edits.
    const presence: Record<string, unknown>[] = [];
    for (const f of seen.filter((s) => s.type === FT.AWARENESS)) {
      const pt = await w.open(f.bytes);
      if (pt[0] === 0x7b) presence.push(JSON.parse(dec(pt)) as Record<string, unknown>);
    }
    expect(presence).toHaveLength(1);
    expect(presence[0].c).toBe(44);
    expect(typedAt[0]).toBeGreaterThan(1200);
    w.teardown();
  });

  it("sends a large paste at the next tick, larger, padded to the 256-byte buckets", async () => {
    vi.useFakeTimers(FAKE);
    const w = await wire();
    const t0 = Date.now();
    w.steadyOn();
    await run(150);
    w.doc.ydoc.transact(() => w.doc.text.insert(0, "p".repeat(3000)), "local");
    await run(700);
    const seen = w.activity().map((f) => ({ t: f.at - t0, type: f.bytes[3], len: f.bytes.length }));
    expect(seen.map((f) => f.type)).toEqual([FT.DOC_UPDATE, FT.AWARENESS]);
    expect(seen[0].t).toBeGreaterThanOrEqual(400);
    expect(seen[0].t).toBeLessThan(STEADY_INTERVAL_MS + ON_TICK_MS);
    expect((seen[0].len - (HEADER_LEN + 4 + 8 + 16)) % 256).toBe(0);
    expect(seen[0].len).toBeGreaterThan(3000);
    w.teardown();
  });

  it("sends held edits at once when Steady is turned off, and keeps edits buffered when it is turned on", async () => {
    vi.useFakeTimers(FAKE);
    const w = await wire();
    // Typed with Steady off, still inside the 80 ms coalescing window.
    w.doc.ydoc.transact(() => w.doc.text.insert(0, "a"), "local");
    await run(20);
    w.steadyOn();
    await run(100);
    expect(w.activity()).toHaveLength(0); // the 80 ms timer no longer fires
    await run(300);
    const first = w.activity();
    expect(first).toHaveLength(1);
    expect(first[0].bytes[3]).toBe(FT.DOC_UPDATE);

    w.doc.ydoc.transact(() => w.doc.text.insert(1, "b"), "local");
    await run(50);
    const before = w.activity().length;
    w.steadyOff();
    await run(10);
    const after = w.activity();
    expect(after).toHaveLength(before + 1);
    expect(after[after.length - 1].bytes[3]).toBe(FT.DOC_UPDATE);
    // Off again means today's 256-byte padding.
    expect(after[after.length - 1].bytes.length).toBe(HEADER_LEN + 4 + 8 + 256 + 16);

    const receiver = new Y.Doc();
    for (const f of after.filter((s) => s.bytes[3] === FT.DOC_UPDATE)) {
      Y.applyUpdate(receiver, unwrapLengthPrefix(await w.open(f.bytes)));
    }
    expect(receiver.getText("content").toString()).toBe("ab");
    await run(1000);
    expect(w.activity()).toHaveLength(after.length); // no more cover
    w.teardown();
  });

  it("is unchanged with Steady off: edits on the 80 ms timer, cursor frames unpadded", async () => {
    vi.useFakeTimers(FAKE);
    const w = await wire();
    const t0 = Date.now();
    w.doc.ydoc.transact(() => w.doc.text.insert(0, "x"), "local");
    void w.hub.broadcastCursor(1, 2, "0123456789abcdef");
    await run(200);
    const seen = w.activity().map((f) => ({ t: f.at - t0, type: f.bytes[3], len: f.bytes.length }));
    expect(seen.map((f) => f.type)).toEqual([FT.AWARENESS, FT.DOC_UPDATE]);
    expect(seen[0].t).toBeLessThanOrEqual(10); // sent at once, stamped at the end of the first 10 ms step
    expect(seen[1].t).toBeGreaterThanOrEqual(80);
    expect(seen[1].t).toBeLessThanOrEqual(90);
    expect(seen[1].len).toBe(HEADER_LEN + 4 + 8 + 256 + 16);
    expect(seen[0].len).toBeLessThan(seen[1].len);
    w.teardown();
  });

  it("keeps one frame per tick and one length when edits held across a reconnect go out", async () => {
    vi.useFakeTimers(FAKE);
    const w = await wire();
    const t0 = Date.now();
    w.steadyOn();
    await run(150);
    // The connection drops. Edits typed over several ticks wait in the outbox.
    w.ws.onclose?.();
    for (const ch of "abcde") {
      w.doc.ydoc.transact(() => w.doc.text.insert(w.doc.text.length, ch), "local");
      await run(400);
    }
    // The socket reconnects after its backoff; the new connection joins.
    const ws2 = FakeWebSocket.all[FakeWebSocket.all.length - 1];
    expect(ws2).not.toBe(w.ws);
    ws2.open();
    await run(5);
    joinAck(ws2, 0);
    w.doc.ydoc.transact(() => w.doc.text.insert(w.doc.text.length, "f"), "local");
    await run(2000);
    const after = ws2.sent.filter((f) => f.bytes[3] === FT.DOC_UPDATE || f.bytes[3] === FT.AWARENESS);
    expect(after.length).toBeGreaterThan(3);
    expectOnePerTick(after, t0);
    const receiver = new Y.Doc();
    for (const f of w.activity().filter((x) => x.bytes[3] === FT.DOC_UPDATE)) {
      Y.applyUpdate(receiver, unwrapLengthPrefix(await w.open(f.bytes)));
    }
    expect(receiver.getText("content").toString()).toBe("abcdef");
    w.teardown();
  });

  it("sends edits held while waiting for keys one per tick once the keys arrive", async () => {
    vi.useFakeTimers(FAKE);
    const w = await wire();
    const t0 = Date.now();
    w.steadyOn();
    await run(150);
    // A reconnect lands on epoch 1, which this tab has no key for yet.
    w.ws.onclose?.();
    await run(400);
    const ws2 = FakeWebSocket.all[FakeWebSocket.all.length - 1];
    ws2.open();
    await run(5);
    joinAck(ws2, 1);
    await run(5);
    expect(w.socket.isAwaitingKeys).toBe(true);
    for (const ch of "wxyz") {
      w.doc.ydoc.transact(() => w.doc.text.insert(w.doc.text.length, ch), "local");
      await run(400);
    }
    const before = ws2.sent.length;
    const content = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(3), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    const chain = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(4), "HKDF", false, ["deriveBits", "deriveKey"]);
    expect(await w.keyring.reroot(1, content, chain)).not.toBeNull();
    w.socket.adoptEpoch(1);
    await run(2400);
    const after = ws2.sent.slice(before).filter((f) => f.bytes[3] === FT.DOC_UPDATE || f.bytes[3] === FT.AWARENESS);
    expect(after.filter((f) => f.bytes[3] === FT.DOC_UPDATE).length).toBeGreaterThanOrEqual(1);
    expectOnePerTick(after, t0);
    const receiver = new Y.Doc();
    for (const f of w.activity().filter((x) => x.bytes[3] === FT.DOC_UPDATE)) {
      Y.applyUpdate(receiver, unwrapLengthPrefix(await w.open(f.bytes)));
    }
    expect(receiver.getText("content").toString()).toBe("wxyz");
    w.teardown();
  });

  it("folds a backlog into the next tick while someone keeps typing, so it never grows and peers get everything in order", async () => {
    vi.useFakeTimers(FAKE);
    const w = await wire();
    const t0 = Date.now();
    const unsent = () =>
      (w.socket as unknown as { outbox: { sent: number; refused: boolean; parts: Uint8Array[] | null }[] }).outbox.filter(
        (i) => !i.refused && i.sent < (i.parts ? i.parts.length : 1),
      ).length;
    let most = 0;
    let typed = "";
    const type = async (ms: number) => {
      const ch = String.fromCharCode(97 + (typed.length % 26));
      typed += ch;
      w.doc.ydoc.transact(() => w.doc.text.insert(w.doc.text.length, ch), "local");
      for (let t = 0; t < ms; t += 50) {
        await run(50);
        most = Math.max(most, unsent());
      }
    };
    w.steadyOn();
    await run(150);
    w.ws.onclose?.();
    await run(400);
    const ws2 = FakeWebSocket.all[FakeWebSocket.all.length - 1];
    ws2.open();
    await run(5);
    joinAck(ws2, 1);
    await run(5);
    expect(w.socket.isAwaitingKeys).toBe(true);
    for (let i = 0; i < 10; i++) await type(400); // ten edit ticks while waiting
    const content = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(3), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    const chain = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(4), "HKDF", false, ["deriveBits", "deriveKey"]);
    expect(await w.keyring.reroot(1, content, chain)).not.toBeNull();
    w.socket.adoptEpoch(1);
    for (let i = 0; i < 15; i++) await type(200); // typing goes on after the keys
    expect(most).toBeLessThanOrEqual(1);
    await run(800);
    const after = ws2.sent.filter((f) => f.bytes[3] === FT.DOC_UPDATE || f.bytes[3] === FT.AWARENESS);
    expectOnePerTick(after, t0, { atLeast: true });
    // In order: each update applies with nothing left waiting on another.
    const receiver = new Y.Doc();
    for (const f of w.activity().filter((x) => x.bytes[3] === FT.DOC_UPDATE)) {
      Y.applyUpdate(receiver, unwrapLengthPrefix(await w.open(f.bytes)));
      expect(receiver.store.pendingStructs).toBeNull();
    }
    expect(receiver.getText("content").toString()).toBe(typed);
    w.teardown();
  });

  it("sends an update too large for one frame a part per tick, on the grid, with cover while the rate limit waits", async () => {
    // The pacing clock reads performance.now(), so it runs on the fake clock
    // too: the 1 MiB-a-second limit then holds the parts back as it would.
    vi.useFakeTimers({ toFake: [...(FAKE!.toFake ?? []), "performance"] });
    const w = await wire();
    const t0 = Date.now();
    w.steadyOn();
    await run(150);
    // About 2.5 MB: five parts of half the per-second byte limit.
    let big = "";
    for (let i = 0; big.length < 2_500_000; i++) big += `${i.toString(36)} `;
    w.doc.ydoc.transact(() => w.doc.text.insert(0, big), "local");
    await run(8000, 20);
    const end = Date.now() - t0;
    const seen = w.activity();
    const updates = seen.filter((f) => f.bytes[3] === FT.DOC_UPDATE);
    expect(updates.length).toBeGreaterThanOrEqual(5);
    // Every frame of typing activity, parts included, leaves on a tick, and
    // every tick sends exactly one.
    const slots = seen.map((f) => Math.floor((f.at - t0) / STEADY_INTERVAL_MS));
    for (const f of seen) expect((f.at - t0) % STEADY_INTERVAL_MS, `frame at ${f.at - t0}`).toBeLessThan(ON_TICK_MS);
    expect(new Set(slots).size).toBe(slots.length);
    expect(seen).toHaveLength(Math.floor(end / STEADY_INTERVAL_MS));
    // The receiver puts the parts back together.
    const parts = await Promise.all(updates.map((u) => w.open(u.bytes)));
    const read = parts.map((pt) => readPart(pt)!).sort((a, b) => a.index - b.index);
    expect(read.every((r, i) => r.index === i && r.total === read.length)).toBe(true);
    const whole = new Uint8Array(read.reduce((n, r) => n + r.data.length, 0));
    let at = 0;
    for (const r of read) {
      whole.set(r.data, at);
      at += r.data.length;
    }
    const receiver = new Y.Doc();
    Y.applyUpdate(receiver, unwrapLengthPrefix(whole));
    expect(receiver.getText("content").toString()).toBe(big);
    w.teardown();
  }, 60_000);

  it("keeps a part that a drain was waiting to send off the grid when Steady is turned on", async () => {
    vi.useFakeTimers({ toFake: [...(FAKE!.toFake ?? []), "performance"] });
    const w = await wire();
    let big = "";
    for (let i = 0; big.length < 2_500_000; i++) big += `${i.toString(36)} `;
    // Steady off: the paste flushes at 80 ms and the drain sends parts until
    // the rate limit makes it wait.
    w.doc.ydoc.transact(() => w.doc.text.insert(0, big), "local");
    await run(1200);
    const before = w.activity().length;
    const tOn = Date.now();
    w.steadyOn();
    await run(8000);
    const after = w.activity().slice(before);
    for (const f of after) expect((f.at - tOn) % STEADY_INTERVAL_MS, `frame at ${f.at - tOn}`).toBeLessThan(ON_TICK_MS);
    const slots = after.map((f) => Math.floor((f.at - tOn) / STEADY_INTERVAL_MS));
    expect(new Set(slots).size).toBe(slots.length);
    const parts = await Promise.all(w.activity().filter((f) => f.bytes[3] === FT.DOC_UPDATE).map((u) => w.open(u.bytes)));
    const read = parts.map((pt) => readPart(pt)!).sort((a, b) => a.index - b.index);
    const whole = new Uint8Array(read.reduce((n, r) => n + r.data.length, 0));
    let at = 0;
    for (const r of read) {
      whole.set(r.data, at);
      at += r.data.length;
    }
    const receiver = new Y.Doc();
    Y.applyUpdate(receiver, unwrapLengthPrefix(whole));
    expect(receiver.getText("content").toString()).toBe(big);
    w.teardown();
  }, 60_000);

  it("keeps a part that a drain was encrypting off the grid when Steady is turned on", async () => {
    vi.useFakeTimers({ toFake: [...(FAKE!.toFake ?? []), "performance"] });
    const w = await wire();
    let big = "";
    for (let i = 0; big.length < 2_500_000; i++) big += `${i.toString(36)} `;
    // Steady comes on while the drain is encrypting its second part, after
    // the rate limit has let it through.
    const cipher = (w.socket as unknown as { cipher: { encrypt: (h: Uint8Array, p: Uint8Array) => Promise<Uint8Array> } }).cipher;
    const encrypt = cipher.encrypt.bind(cipher);
    let parts = 0;
    let tOn = 0;
    let sentBefore = 0;
    cipher.encrypt = async (h, p) => {
      const out = await encrypt(h, p);
      if (p.length > 100_000 && ++parts === 2) {
        tOn = Date.now();
        sentBefore = w.activity().length;
        w.steadyOn();
      }
      return out;
    };
    w.doc.ydoc.transact(() => w.doc.text.insert(0, big), "local");
    await run(3000);
    expect(tOn).toBeGreaterThan(0);
    const after = w.activity().slice(sentBefore);
    expect(after.length).toBeGreaterThan(0);
    // Nothing leaves before the first tick, and then only on ticks.
    for (const f of after) {
      expect(f.at - tOn, `frame at ${f.at - tOn}`).toBeGreaterThanOrEqual(STEADY_INTERVAL_MS);
      expect((f.at - tOn) % STEADY_INTERVAL_MS, `frame at ${f.at - tOn}`).toBeLessThan(ON_TICK_MS);
    }
    const slots = after.map((f) => Math.floor((f.at - tOn) / STEADY_INTERVAL_MS));
    expect(new Set(slots).size).toBe(slots.length);
    w.teardown();
  }, 60_000);

  it("stops a drain already running when Steady is turned on", async () => {
    vi.useFakeTimers(FAKE);
    const w = await wire();
    // Steady off, waiting for keys: each 80 ms flush queues its own item.
    w.ws.onclose?.();
    await run(400);
    const ws2 = FakeWebSocket.all[FakeWebSocket.all.length - 1];
    ws2.open();
    await run(5);
    joinAck(ws2, 1);
    await run(5);
    for (const ch of "abcd") {
      w.doc.ydoc.transact(() => w.doc.text.insert(w.doc.text.length, ch), "local");
      await run(100);
    }
    const before = ws2.sent.length;
    const content = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(3), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    const chain = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(4), "HKDF", false, ["deriveBits", "deriveKey"]);
    expect(await w.keyring.reroot(1, content, chain)).not.toBeNull();
    w.socket.adoptEpoch(1); // starts an ungated drain
    w.steadyOn(); // in the same turn, before the drain has sent anything
    await run(300); // short of the first tick
    const burst = ws2.sent.slice(before).filter((f) => f.bytes[3] === FT.DOC_UPDATE);
    expect(burst.length).toBeLessThanOrEqual(1);
    w.teardown();
  });
});
