// Three real documents and sockets against a stand-in relay that refuses at
// random, by size or by chance, and drops connections, while they write, paste,
// delete and turn Steady on and off. Whatever happened, once the relay takes
// everything again all three must hold the same text with nothing pending.
//
// The seeds fix what is done and refused. When each frame arrives still depends
// on the machine, so a seed that fails may need a few runs to fail again.
// RUNA_RANDOM_SEEDS runs more of them.
import * as Y from "yjs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Identity } from "../crypto/identity";
import { RunaDoc, mergeWrapped, wrapWithLengthAndPad } from "../doc/ydoc";
import { Keyring } from "../epoch/keyring";
import { FT, HEADER_LEN, buildJsonFrame, concatBytes } from "./frame";
import { RunaSocket, toB64, type UnsentState } from "./socket";

const ROOM = new Uint8Array(16).fill(7);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/// mulberry32.
function random(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

class Relay {
  log: { sender: Uint8Array; frame: Uint8Array }[] = [];
  logId = "log-0";
  conns = new Set<FakeWS>();
  /// The share of document frames refused, and the size above which all are.
  chance = 0;
  largest = Infinity;
  private peers = 0;
  constructor(readonly rnd: () => number) {}

  private relay(i: number, to: FakeWS): void {
    const { sender, frame } = this.log[i];
    const at = new Uint8Array(8);
    new DataView(at.buffer).setBigUint64(0, BigInt(i));
    to.push(concatBytes(frame.slice(0, HEADER_LEN), sender, at, frame.slice(HEADER_LEN)));
  }

  receive(ws: FakeWS, b: Uint8Array): void {
    if (!this.conns.has(ws)) {
      if (b[3] !== FT.JOIN) return;
      this.conns.add(ws);
      new DataView(ws.peer.buffer).setUint32(0, ++this.peers);
      ws.push(
        buildJsonFrame(FT.JOIN_ACK, ROOM, 0, {
          peer_id: toB64(ws.peer), epoch: 0, log_len: this.log.length, base_index: 0, has_snapshot: false, ttl: { kind: "none", secs: 0 },
          ceiling_optout: false, roster: [], acks: true, indexed: true, log_id: this.logId,
          limits: { max_frame_bytes: 4096, frames_per_sec: 4000, bytes_per_sec: 1 << 26 },
        }),
      );
    } else if (b[3] === FT.DOC_SYNC_REQ) {
      for (let i = 0; i < this.log.length; i++) this.relay(i, ws);
    } else if (b[3] === FT.DOC_UPDATE) {
      if (this.rnd() < this.chance || b.length > this.largest) {
        ws.push(buildJsonFrame(FT.DOC_ACK, ROOM, 0, { ok: false }));
        return;
      }
      const index = this.log.push({ sender: ws.peer, frame: b.slice() }) - 1;
      for (const c of this.conns) if (c !== ws) this.relay(index, c);
      ws.push(buildJsonFrame(FT.DOC_ACK, ROOM, 0, { ok: true, index }));
    }
  }

  restart(id: string): void {
    this.log = [];
    this.logId = id;
    for (const c of [...this.conns]) c.close();
  }
}

const relays = new Map<string, Relay>();

/// Frames arrive in order, a few at a time, each batch after its own delay.
class FakeWS {
  static readonly OPEN = 1;
  readyState = 0;
  binaryType = "";
  readonly peer = new Uint8Array(16);
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: ArrayBuffer }) => void) | null = null;
  onclose: ((ev: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;
  private up: Uint8Array[] = [];
  private down: Uint8Array[] = [];
  private busy = false;
  private relay: Relay;
  constructor(url: string) {
    this.relay = relays.get(url)!;
    setTimeout(() => {
      if (this.readyState !== 0) return;
      this.readyState = 1;
      this.onopen?.();
    }, 1);
  }
  private async run(): Promise<void> {
    if (this.busy) return;
    this.busy = true;
    while (this.readyState === 1 && (this.up.length || this.down.length)) {
      await sleep(Math.floor(this.relay.rnd() * 12));
      const batch = 1 + Math.floor(this.relay.rnd() * 4);
      for (let i = 0; i < batch && this.readyState === 1 && this.up.length; i++) this.relay.receive(this, this.up.shift()!);
      for (let i = 0; i < batch && this.readyState === 1 && this.down.length; i++) {
        this.onmessage?.({ data: this.down.shift()!.slice().buffer as ArrayBuffer });
      }
    }
    this.busy = false;
  }
  send(b: Uint8Array): void {
    this.up.push(b.slice());
    void this.run();
  }
  push(b: Uint8Array): void {
    this.down.push(b);
    void this.run();
  }
  close(): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.relay.conns.delete(this);
    this.onclose?.({ code: 1006 });
  }
}

const realWS = globalThis.WebSocket;
beforeAll(() => void ((globalThis as { WebSocket: unknown }).WebSocket = FakeWS));
afterAll(() => void ((globalThis as { WebSocket: unknown }).WebSocket = realWS));

interface Inside {
  ws: FakeWS | null;
  backoffMs: number;
  gap: boolean;
  outbox: unknown[];
}

async function client(url: string) {
  const key = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(9), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  const chain = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(8), "HKDF", false, ["deriveBits", "deriveKey"]);
  const noop = () => {};
  const c = { unsent: null as UnsentState | null, steady: false };
  let logId = "log-0";
  let ticks: ReturnType<typeof setInterval> | undefined;
  const doc = new RunaDoc({
    coalescingMs: 2,
    transport: { sendUpdate: (w) => socket.sendUpdate(w), sendSnapshot: async () => {}, sendSyncRequest: noop },
  });
  const socket: RunaSocket = new RunaSocket({
    url, roomId: ROOM, authKey: new Uint8Array(32), keyring: await Keyring.fromRoot(0, key, chain),
    identity: { publicKeyRaw: new Uint8Array(32).fill(5) } as unknown as Identity,
    kx: { publicKeyRaw: new Uint8Array(65), sig: new Uint8Array(64) },
    insecureAllowed: true, compactUpdates: mergeWrapped, repairMs: 15, splitRepairMs: 20,
    refusedUpdates: { note: (w) => doc.noteRefused(w), asOne: (m) => doc.refusedAsOne(m), clear: () => doc.clearRefused() },
    events: {
      onJoinAck: (ack) => {
        inside.backoffMs = 3;
        if (ack.log_id !== logId) {
          logId = ack.log_id!;
          socket.replaceBacklogWith(wrapWithLengthAndPad(Y.encodeStateAsUpdate(doc.ydoc), 256, c.steady ? 512 : 0));
        }
        socket.sendSyncRequest(0);
      },
      onDocUpdate: (_, w) => doc.applyRemote(w),
      onUnsent: (state) => void (c.unsent = state),
      onSnapshot: noop, onAwareness: noop, onShredFrame: noop, onPeerJoin: noop, onPeerLeave: noop, onPurge: noop, onTtlExtended: noop,
      onError: noop, onSnapshotTooLarge: noop, onEpochStale: noop, onDisconnected: noop,
    },
  });
  const inside = socket as unknown as Inside;
  inside.backoffMs = 3;
  const setSteady = (on: boolean) => {
    if (on === c.steady) return;
    c.steady = on;
    clearInterval(ticks);
    if (on) {
      doc.hold(512);
      socket.setSteady(512);
      ticks = setInterval(() => void (doc.hasPending || socket.hasQueued ? doc.flush().then(() => socket.sendQueuedOne()) : 0), 6);
    } else {
      socket.setSteady(null);
      doc.release();
    }
  };
  await socket.connect();
  const end = () => {
    clearInterval(ticks);
    socket.close();
    doc.destroy();
  };
  return Object.assign(c, { doc, inside, setSteady, end });
}

/// What went wrong, or null.
async function run(seed: number, how: { steady: boolean; restarts: boolean }): Promise<string | null> {
  const rnd = random(seed);
  const relay = new Relay(rnd);
  const url = `ws://127.0.0.1:1/${JSON.stringify(how)}/${seed}`;
  relays.set(url, relay);
  const all = await Promise.all([0, 1, 2].map(() => client(url)));
  await sleep(15);
  for (let step = 0; step < 90; step++) {
    const x = rnd();
    const c = all[Math.floor(rnd() * all.length)];
    const text = c.doc.text;
    const at = Math.floor(rnd() * (text.length + 1));
    if (x < 0.5) text.insert(at, `<${step}>`);
    else if (x < 0.62) text.insert(at, `[${step}${"p".repeat(3000 + Math.floor(rnd() * 9000))}]`);
    else if (x < 0.72) text.delete(Math.min(at, Math.max(0, text.length - 6)), Math.min(text.length, 1 + Math.floor(rnd() * 5)));
    else if (x < 0.82) {
      const kind = rnd();
      relay.chance = kind < 0.2 ? rnd() * 0.7 : 0;
      relay.largest = kind < 0.4 ? Infinity : 700 + rnd() * 2500;
    } else if (x < 0.93) c.inside.ws?.close();
    else if (x < 0.97 && how.steady) c.setSteady(!c.steady);
    else if (x > 0.985 && how.restarts) relay.restart(`log-${step}`);
    // At every moment the page is told exactly when something is refused.
    for (const o of all) {
      const owes = o.inside.gap || (o.inside.outbox as { repair?: boolean }[]).some((i) => i.repair);
      if (owes !== (o.unsent !== null)) return `seed ${seed}: step ${step}: owes ${owes}, told ${o.unsent}`;
    }
    await sleep(Math.floor(rnd() * 6));
  }
  relay.chance = 0;
  relay.largest = Infinity;
  const settled = () =>
    all.every((c) => c.doc.value === all[0].doc.value && !c.doc.ydoc.store.pendingStructs && c.unsent === null && c.inside.outbox.length === 0);
  for (let i = 0; i < 300 && !settled(); i++) await sleep(20);
  const wrong = settled()
    ? null
    : `seed ${seed}: ${JSON.stringify(all.map((c) => [c.doc.value.length, c.unsent, c.inside.gap, c.inside.outbox.length, !!c.doc.ydoc.store.pendingStructs]))}`;
  for (const c of all) c.end();
  relays.delete(url);
  return wrong;
}

describe("nothing written is lost, whatever the relay refuses", () => {
  const seeds = Number(process.env.RUNA_RANDOM_SEEDS ?? 30);
  for (const how of [{ steady: false, restarts: false }, { steady: true, restarts: false }, { steady: true, restarts: true }]) {
    it(JSON.stringify(how), async () => {
      const wrong: string[] = [];
      for (let from = 1; from <= seeds; from += 60) {
        const batch = Array.from({ length: Math.min(60, seeds - from + 1) }, (_, i) => run(from + i, how));
        for (const w of await Promise.all(batch)) if (w) wrong.push(w);
      }
      expect(wrong).toEqual([]);
    }, 900_000);
  }
});
