import * as Y from "yjs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FrameCipher, decryptEnvelope } from "../crypto/aead";
import { randomEpochSecret, stepKeys } from "../crypto/epoch";
import { Keyring } from "../epoch/keyring";
import type { Identity } from "../crypto/identity";
import { mergeWrapped, unwrapLengthPrefix, wrapWithLengthAndPad } from "../doc/ydoc";
import { FT, HEADER_LEN, PROTOCOL_VERSION, buildJsonFrame, concatBytes, encodeHeader } from "./frame";
import { PART_MARKER, RunaSocket, readPart, splitIntoParts, toB64, type SocketEvents } from "./socket";

/// Stands in for the browser's WebSocket. `dead` models a connection that has
/// died without the browser noticing: it stays OPEN, sends vanish, and nothing
/// arrives, which is what a laptop waking or a phone changing networks does.
class FakeWebSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;
  static all: FakeWebSocket[] = [];
  readyState = FakeWebSocket.CONNECTING;
  binaryType = "blob";
  sent: Uint8Array[] = [];
  dead = false;
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: ArrayBuffer }) => void) | null = null;
  onclose: ((ev?: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(readonly url: string) {
    FakeWebSocket.all.push(this);
  }
  send(bytes: Uint8Array): void {
    if (this.readyState !== FakeWebSocket.OPEN) throw new Error("send on a socket that is not open");
    if (!this.dead) this.sent.push(bytes.slice());
  }
  close(code?: number): void {
    if (this.readyState === FakeWebSocket.CLOSED) return;
    this.readyState = FakeWebSocket.CLOSED;
    this.onclose?.(code === undefined ? undefined : { code });
  }
  open(): void {
    this.readyState = FakeWebSocket.OPEN;
    this.onopen?.();
  }
  deliver(frame: Uint8Array): void {
    if (this.dead) return;
    this.onmessage?.({ data: frame.slice().buffer });
  }
}

const ROOM = new Uint8Array(16).fill(7);
const PEER = new Uint8Array(16).fill(0x42);
const realWebSocket = globalThis.WebSocket;
let sockets: RunaSocket[] = [];

beforeEach(() => {
  FakeWebSocket.all = [];
  (globalThis as { WebSocket: unknown }).WebSocket = FakeWebSocket;
});

afterEach(() => {
  for (const s of sockets) s.close();
  sockets = [];
  (globalThis as { WebSocket: unknown }).WebSocket = realWebSocket;
});

const noop = () => {};

async function makeSocket(
  opts: {
    events?: Partial<SocketEvents>;
    ackTimeoutMs?: number;
    heartbeatMs?: number;
    heldMaxPauseMs?: number;
    compact?: (w: Uint8Array[]) => Uint8Array[];
    epochOverlapMs?: number;
    presentTicket?: (ticket: string) => Promise<"restored" | "retry" | "gone" | "name-taken">;
  } = {},
) {
  const key = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(9), { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
  const chain = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(8), "HKDF", false, [
    "deriveBits",
    "deriveKey",
  ]);
  const keyring = await Keyring.fromRoot(0, key, chain);
  const socket = new RunaSocket({
    url: "ws://127.0.0.1:1/socket/test",
    roomId: ROOM,
    authKey: new Uint8Array(32).fill(1),
    identity: { publicKeyRaw: new Uint8Array(32).fill(5) } as unknown as Identity,
    keyring,
    kx: { publicKeyRaw: new Uint8Array(65).fill(4), sig: new Uint8Array(64).fill(6) },
    epochOverlapMs: opts.epochOverlapMs,
    insecureAllowed: true,
    ackTimeoutMs: opts.ackTimeoutMs,
    heartbeatMs: opts.heartbeatMs,
    heldMaxPauseMs: opts.heldMaxPauseMs,
    compactUpdates: opts.compact,
    presentTicket: opts.presentTicket,
    events: {
      onJoinAck: noop,
      onDocUpdate: noop,
      onSnapshot: noop,
      onAwareness: noop,
      onShredFrame: noop,
      onPeerJoin: noop,
      onPeerLeave: noop,
      onPurge: noop,
      onTtlExtended: noop,
      onError: noop,
      onSnapshotTooLarge: noop,
      onEpochStale: noop,
      onDisconnected: noop,
      ...opts.events,
    },
  });
  sockets.push(socket);
  await socket.connect();
  return { socket, key, keyring };
}

const latest = () => FakeWebSocket.all[FakeWebSocket.all.length - 1];

const LIMITS = { max_frame_bytes: 1024 * 1024, frames_per_sec: 1000, bytes_per_sec: 64 * 1024 * 1024 };

function joinAck(extra: Record<string, unknown> = {}): Uint8Array {
  return buildJsonFrame(FT.JOIN_ACK, ROOM, 0, {
    peer_id: toB64(PEER),
    epoch: 0,
    log_len: 0,
    base_index: 0,
    has_snapshot: false,
    ttl: { kind: "none", secs: 0 },
    ceiling_optout: false,
    kdf: { alg: "argon2id", m_kib: 65536, t: 3, p: 1, salt: "" },
    roster: [],
    acks: true,
    limits: LIMITS,
    ...extra,
  });
}

const docAck = (ok = true) => buildJsonFrame(FT.DOC_ACK, ROOM, 0, ok ? { ok, index: 0 } : { ok });
const docFrames = (ws: FakeWebSocket) => ws.sent.filter((f) => f[3] === FT.DOC_UPDATE);
const text = (s: string) => wrapWithLengthAndPad(new TextEncoder().encode(s));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/// Opens a frame the way a receiving peer would: against the peer id the
/// server assigned, not the key the sender started with.
function readAsPeer(frame: Uint8Array, key: CryptoKey): Promise<Uint8Array> {
  return decryptEnvelope(key, frame.slice(0, HEADER_LEN), PEER, frame.slice(HEADER_LEN));
}

const OTHER = new Uint8Array(16).fill(0x24);

/// A frame as the relay delivers it: header, sender envelope, then the
/// envelope the sender's cipher produced under `key`.
async function incoming(ft: number, epoch: number, key: CryptoKey, plaintext: Uint8Array): Promise<Uint8Array> {
  const header = encodeHeader({ version: PROTOCOL_VERSION, frameType: ft, roomId: ROOM, epoch, nonceSess: new Uint8Array(4), flags: 0 });
  const env = await new FrameCipher(key, OTHER).encrypt(header, plaintext);
  return concatBytes(header, OTHER, env);
}

async function stepRing(ring: Keyring): Promise<void> {
  const s = randomEpochSecret();
  const next = await stepKeys(ring.current, s);
  await ring.applyStep(next.epoch, s, next.confirm);
}

async function waitFor(check: () => boolean, ms = 3000): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await sleep(10);
  }
}

describe("a document update is kept until the room has stored it", () => {
  it("sends nothing encrypted before the join is confirmed, then sends what was typed so peers can read it", async () => {
    const { socket, key } = await makeSocket();
    const ws = latest();
    ws.open();
    const typed = text("typed while the join was still in flight");
    await socket.sendUpdate(typed.slice());
    await socket.sendAwareness(text("cursor"));
    await expect(socket.sendSnapshot(text("state"), 0n)).rejects.toThrow();
    await sleep(30);
    expect(ws.sent.map((f) => f[3])).toEqual([FT.JOIN]);

    ws.deliver(joinAck());
    await waitFor(() => docFrames(ws).length === 1);
    expect(await readAsPeer(docFrames(ws)[0], key)).toEqual(typed);
  });

  it("resends an update the server never acknowledged on the next connection, and only that one", async () => {
    const { socket, key } = await makeSocket();
    const first = latest();
    first.open();
    first.deliver(joinAck());
    const stored = text("stored");
    const lost = text("lost with the connection");
    await socket.sendUpdate(stored.slice());
    await waitFor(() => docFrames(first).length === 1);
    first.deliver(docAck());
    await socket.sendUpdate(lost.slice());
    await waitFor(() => docFrames(first).length === 2);
    first.close();

    await waitFor(() => FakeWebSocket.all.length === 2);
    const second = latest();
    second.open();
    second.deliver(joinAck());
    await waitFor(() => docFrames(second).length === 1);
    await sleep(50);
    expect(docFrames(second)).toHaveLength(1);
    expect(await readAsPeer(docFrames(second)[0], key)).toEqual(lost);
  });

  it("abandons a connection that stops acknowledging, and resends on a new one", async () => {
    const { socket, key } = await makeSocket({ ackTimeoutMs: 150 });
    const first = latest();
    first.open();
    first.deliver(joinAck());
    first.dead = true;
    const typed = text("typed into a connection that had already died");
    await socket.sendUpdate(typed.slice());

    await waitFor(() => FakeWebSocket.all.length === 2);
    const second = latest();
    second.open();
    second.deliver(joinAck());
    await waitFor(() => docFrames(second).length === 1);
    expect(await readAsPeer(docFrames(second)[0], key)).toEqual(typed);
  });

  it("does not resend an update the room refused to store", async () => {
    const { socket } = await makeSocket();
    const first = latest();
    first.open();
    first.deliver(joinAck());
    await socket.sendUpdate(text("the log is full"));
    await waitFor(() => docFrames(first).length === 1);
    first.deliver(docAck(false));
    first.close();

    await waitFor(() => FakeWebSocket.all.length === 2);
    const second = latest();
    second.open();
    second.deliver(joinAck());
    await sleep(100);
    expect(docFrames(second)).toHaveLength(0);
  });

  it("against a server without acks, sends each update once and never resends it", async () => {
    const { socket } = await makeSocket();
    const first = latest();
    first.open();
    first.deliver(joinAck({ acks: undefined, limits: undefined }));
    await socket.sendUpdate(text("fire and forget"));
    await waitFor(() => docFrames(first).length === 1);
    first.close();

    await waitFor(() => FakeWebSocket.all.length === 2);
    const second = latest();
    second.open();
    second.deliver(joinAck({ acks: undefined, limits: undefined }));
    await sleep(100);
    expect(docFrames(second)).toHaveLength(0);
  });
});

describe("resending a backlog", () => {
  it("paces it under the rate the server advertised instead of tripping the limit", async () => {
    const { socket } = await makeSocket();
    const ws = latest();
    ws.open();
    for (let i = 0; i < 40; i++) await socket.sendUpdate(wrapWithLengthAndPad(new Uint8Array([i])));
    ws.deliver(joinAck({ limits: { ...LIMITS, frames_per_sec: 10 } }));
    await sleep(400);
    const sent = docFrames(ws).length;
    expect(sent).toBeGreaterThan(0);
    // A burst of the bucket's ten, plus five a second after it.
    expect(sent).toBeLessThanOrEqual(12);
  });

  it("merges updates queued while offline into one that applies the same", async () => {
    const { socket, key } = await makeSocket({ compact: mergeWrapped });
    const ws = latest();
    ws.open();
    const author = new Y.Doc();
    const updates: Uint8Array[] = [];
    author.on("update", (u: Uint8Array) => updates.push(u));
    const t = author.getText("content");
    for (let i = 0; i < 20; i++) t.insert(t.length, `line ${i}\n`);
    for (const u of updates) await socket.sendUpdate(wrapWithLengthAndPad(u));

    ws.deliver(joinAck());
    await waitFor(() => docFrames(ws).length >= 1);
    await sleep(50);
    expect(docFrames(ws)).toHaveLength(1);
    const reader = new Y.Doc();
    Y.applyUpdate(reader, unwrapLengthPrefix(await readAsPeer(docFrames(ws)[0], key)));
    expect(reader.getText("content").toString()).toBe(t.toString());
  });
});

describe("an update larger than a frame", () => {
  it("is split so no frame exceeds the limit, and a receiving peer puts it back together", async () => {
    const limit = 64 * 1024;
    const { socket } = await makeSocket();
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ limits: { ...LIMITS, max_frame_bytes: limit } }));
    const big = new Uint8Array(300 * 1024);
    for (let i = 0; i < big.length; i++) big[i] = (i * 31) & 0xff;
    const wrapped = wrapWithLengthAndPad(big);
    await socket.sendUpdate(wrapped.slice());

    // Acknowledge each frame as it goes out, until what has been sent adds up
    // to at least the whole update.
    let acked = 0;
    await waitFor(() => {
      const sent = docFrames(ws);
      while (acked < sent.length) {
        ws.deliver(docAck());
        acked++;
      }
      return sent.reduce((n, f) => n + f.length, 0) >= wrapped.length;
    }, 5000);
    const frames = docFrames(ws);
    expect(frames.length).toBeGreaterThan(1);
    for (const f of frames) expect(f.length).toBeLessThanOrEqual(limit);
    await waitFor(() => socket.readyForSnapshot(), 2000);

    const received: Uint8Array[] = [];
    await makeSocket({ events: { onDocUpdate: (_s, pt) => received.push(pt) } });
    const rws = latest();
    rws.open();
    rws.deliver(joinAck());
    // What the server relays: the frame with the sender's peer id spliced in.
    for (const f of frames) rws.deliver(concatBytes(f.slice(0, HEADER_LEN), PEER, f.slice(HEADER_LEN)));
    await waitFor(() => received.length === 1);
    expect(received[0]).toEqual(wrapped);
  });

  it("marks its parts so a client that predates them drops a part rather than applying it", () => {
    const wrapped = wrapWithLengthAndPad(new Uint8Array(5000).fill(3));
    const parts = splitIntoParts(wrapped, 1500, new Uint8Array(8).fill(1));
    expect(parts.length).toBeGreaterThan(1);
    for (const p of parts) {
      expect(new DataView(p.buffer).getUint32(0)).toBe(PART_MARKER);
      expect(() => unwrapLengthPrefix(p)).toThrow();
      expect(p.length % 256).toBe(0);
    }
    expect(concatBytes(...parts.map((p) => readPart(p)!.data))).toEqual(wrapped);
  });
});

describe("the server explaining itself", () => {
  it("passes on a restart the server announces", async () => {
    const seen: number[] = [];
    await makeSocket({ events: { onRestartNotice: (s) => seen.push(s) } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    ws.deliver(buildJsonFrame(FT.RESTART_NOTICE, ROOM, 0, { in_secs: 60 }));
    await waitFor(() => seen.length === 1);
    expect(seen).toEqual([60]);
  });

  it("says why a connection was refused, and keeps trying", async () => {
    const refused: number[] = [];
    await makeSocket({ events: { onRefused: (c) => refused.push(c) } });
    const first = latest();
    first.open();
    first.close(4007);
    expect(refused).toEqual([4007]);
    await waitFor(() => FakeWebSocket.all.length === 2);
  });
});

/// What the server relays to a connection that asked for indexes: the sender
/// envelope, then the entry's log index, then the body.
function relayIndexed(frame: Uint8Array, index: number): Uint8Array {
  const i = new Uint8Array(8);
  new DataView(i.buffer).setBigUint64(0, BigInt(index), false);
  return concatBytes(frame.slice(0, HEADER_LEN), PEER, i, frame.slice(HEADER_LEN));
}

describe("a connection nobody is typing into", () => {
  it("is pinged, and abandoned when the ping goes unanswered, without waiting for a keystroke", async () => {
    await makeSocket({ heartbeatMs: 60, ackTimeoutMs: 150 });
    const first = latest();
    first.open();
    first.deliver(joinAck({ heartbeat: true }));
    first.dead = true;
    await waitFor(() => FakeWebSocket.all.length === 2, 2000);
  });

  it("stays up while its pings are answered, and hands on the roster each answer carries", async () => {
    const rosters: unknown[] = [];
    await makeSocket({ heartbeatMs: 40, ackTimeoutMs: 150, events: { onRoster: (r) => rosters.push(r) } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ heartbeat: true }));
    const roster = [{ peer_id: toB64(PEER), joined_at_seq: 1 }];
    let answered = 0;
    const end = Date.now() + 600;
    while (Date.now() < end) {
      const pings = ws.sent.filter((f) => f[3] === FT.PING).length;
      while (answered < pings) {
        ws.deliver(buildJsonFrame(FT.PONG, ROOM, 0, { roster }));
        answered++;
      }
      await sleep(10);
    }
    expect(answered).toBeGreaterThan(3);
    expect(FakeWebSocket.all).toHaveLength(1);
    expect(rosters[0]).toEqual(roster);
  });

  it("is never pinged by a server that did not offer it", async () => {
    await makeSocket({ heartbeatMs: 20, ackTimeoutMs: 100 });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(200);
    expect(ws.sent.filter((f) => f[3] === FT.PING)).toHaveLength(0);
    expect(FakeWebSocket.all).toHaveLength(1);
  });
});

/// Delivers `frame` to `ws` every `every` ms until the returned function is
/// called.
function keepDelivering(ws: FakeWebSocket, frame: () => Uint8Array, every: number): () => void {
  const t = setInterval(() => ws.deliver(frame()), every);
  return () => clearInterval(t);
}

const held = () => buildJsonFrame(FT.HELD, ROOM, 0, { held_ms: 1000 });

describe("asking whether the server has read what was sent", () => {
  const joinedSocket = async (opts: Parameters<typeof makeSocket>[0] = {}, ack: Record<string, unknown> = { heartbeat: true }) => {
    const { socket } = await makeSocket(opts);
    const ws = latest();
    ws.open();
    ws.deliver(joinAck(ack));
    return { socket, ws };
  };
  const pong = () => buildJsonFrame(FT.PONG, ROOM, 0, {});

  it("is answered by the PONG for its own PING, not by one for a PING sent earlier", async () => {
    const { socket, ws } = await joinedSocket();
    const answers: string[] = [];
    void socket.serverHasRead().then((ok) => answers.push(`first ${ok}`));
    expect(socket.sendPurgeAck("consensus")).toBe(true);
    void socket.serverHasRead().then((ok) => answers.push(`second ${ok}`));
    expect(ws.sent.map((f) => f[3])).toEqual([FT.JOIN, FT.PING, FT.PURGE_ACK, FT.PING]);
    ws.deliver(pong());
    await sleep(10);
    expect(answers).toEqual(["first true"]);
    ws.deliver(pong());
    await sleep(10);
    expect(answers).toEqual(["first true", "second true"]);
  });

  it("is no when the answer does not come in time, whatever else the server sends", async () => {
    const { socket, ws } = await joinedSocket({ ackTimeoutMs: 120 });
    const asked = socket.serverHasRead();
    const chatter = setInterval(() => ws.deliver(buildJsonFrame(FT.PEER_LEAVE, ROOM, 0, { peer_id: toB64(OTHER) })), 20);
    expect(await asked).toBe(false);
    clearInterval(chatter);
    expect(FakeWebSocket.all).toHaveLength(1);
  });

  it("is no when the connection drops, when it is closed, and when there is none", async () => {
    const { socket, ws } = await joinedSocket();
    const dropped = socket.serverHasRead();
    ws.close(1006);
    expect(await dropped).toBe(false);
    expect(await socket.serverHasRead()).toBe(false);
    expect(socket.sendPurgeAck("consensus")).toBe(false);
    const other = await joinedSocket();
    const closing = other.socket.serverHasRead();
    other.socket.close();
    expect(await closing).toBe(false);
  });

  it("is yes once the room's end arrives, and takes an older server without heartbeats at the socket's word", async () => {
    const { socket, ws } = await joinedSocket();
    const asked = socket.serverHasRead();
    ws.deliver(buildJsonFrame(FT.PURGE, ROOM, 0, { reason: "shred-consensus" }));
    expect(await asked).toBe(true);
    const old = await joinedSocket({}, {});
    expect(await old.socket.serverHasRead()).toBe(true);
    expect(old.ws.sent.map((f) => f[3])).toEqual([FT.JOIN]);
  });
});

describe("a connection whose frame the room is holding", () => {
  it("keeps waiting for its ack while the server says it is held, and gives up once it stops", async () => {
    const { socket } = await makeSocket({ ackTimeoutMs: 150 });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ heartbeat: true }));
    await socket.sendUpdate(text("waiting behind someone else's flood"));
    await waitFor(() => docFrames(ws).length === 1);
    const stop = keepDelivering(ws, held, 50);
    await sleep(600);
    expect(FakeWebSocket.all).toHaveLength(1);
    stop();
    await waitFor(() => FakeWebSocket.all.length === 2, 1000);
  });

  it("does not cut the wait short for the next held frame when an earlier one is acked", async () => {
    const { socket } = await makeSocket({ ackTimeoutMs: 150 });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ heartbeat: true }));
    await socket.sendUpdate(text("the first part"));
    await socket.sendUpdate(text("the second part, still held after the first is stored"));
    await waitFor(() => docFrames(ws).length === 2);
    const stop = keepDelivering(ws, held, 50);
    await sleep(300);
    stop();
    // The first is stored; the next HELD, for the second, comes 90 ms later,
    // within the deadline counted from the last one.
    ws.deliver(docAck());
    await sleep(40);
    const again = keepDelivering(ws, held, 50);
    await sleep(300);
    again();
    expect(ws.onmessage).not.toBeNull();
    expect(FakeWebSocket.all).toHaveLength(1);
  });

  it("gives up in the end however long the server keeps saying so", async () => {
    const { socket } = await makeSocket({ ackTimeoutMs: 150, heldMaxPauseMs: 300 });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ heartbeat: true }));
    await socket.sendUpdate(text("held for good"));
    await waitFor(() => docFrames(ws).length === 1);
    const start = performance.now();
    const stop = keepDelivering(ws, held, 50);
    // Abandoning a connection detaches its handlers at once.
    await waitFor(() => ws.onmessage === null, 2000);
    const after = performance.now() - start;
    stop();
    expect(after).toBeGreaterThanOrEqual(300);
    expect(after).toBeLessThan(1000);
  });

  it("counts any frame from the server as a sign of life while a PING waits", async () => {
    await makeSocket({ heartbeatMs: 40, ackTimeoutMs: 150 });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ heartbeat: true }));
    const leave = () => buildJsonFrame(FT.PEER_LEAVE, ROOM, 0, { peer_id: toB64(OTHER) });
    const stop = keepDelivering(ws, leave, 50);
    await sleep(600);
    expect(ws.sent.filter((f) => f[3] === FT.PING).length).toBeGreaterThan(0);
    expect(FakeWebSocket.all).toHaveLength(1);
    stop();
    await waitFor(() => FakeWebSocket.all.length === 2, 1000);
  });

  // Final client review, M1. HELD alone is not a sign of life: with nothing
  // in flight the PING is the only deadline, and HELD may stretch it only to
  // its own two-minute bound. It used to count as any frame, so a server that
  // answered nothing but HELD kept the page on that connection for good.
  it("gives up on an unanswered PING with nothing in flight, however long the server says HELD", async () => {
    await makeSocket({ ackTimeoutMs: 150, heldMaxPauseMs: 300, heartbeatMs: 40 });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ heartbeat: true }));
    const stop = keepDelivering(ws, held, 50);
    await waitFor(() => ws.sent.some((f) => f[3] === FT.PING), 1000);
    const pingAt = performance.now();
    await waitFor(() => ws.onmessage === null, 2500);
    const after = performance.now() - pingAt;
    stop();
    // HELD still counts for the PING within its bound: not before the 300 ms
    // allowance, and not long after it plus the 150 ms timeout.
    expect(after).toBeGreaterThanOrEqual(300);
    expect(after).toBeLessThan(1200);
  });

  // Flood review 2, R2 (the reviewer's case). A PONG used to restart the
  // two-minute allowance, so a server that answered every PING but never
  // stored the edit kept the page on that connection for good.
  it("gives up on an edit that is never stored, however many PINGs are answered", async () => {
    const { socket } = await makeSocket({ ackTimeoutMs: 150, heldMaxPauseMs: 300, heartbeatMs: 100 });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ heartbeat: true }));
    await socket.sendUpdate(text("never acked"));
    await waitFor(() => docFrames(ws).length === 1);
    const stopHeld = keepDelivering(ws, held, 50);
    let pongs = 0;
    const t = setInterval(() => {
      const pings = ws.sent.filter((f) => f[3] === FT.PING).length;
      while (pongs < pings) {
        ws.deliver(buildJsonFrame(FT.PONG, ROOM, 0, { roster: [] }));
        pongs++;
      }
    }, 10);
    await sleep(3000);
    clearInterval(t);
    stopHeld();
    expect(ws.onmessage === null ? "abandoned" : `still connected after 3 s, ${pongs} PONGs`).toBe("abandoned");
  });

  // Second review round 2, N2: a 7 MiB paste under a flood. Each part waits
  // its turn after the one before, so the k-th waits about k turns from when
  // it was sent; counted from then, the eleventh outlived the allowance and
  // the page gave up. Each part's allowance now starts when it becomes the
  // oldest still waiting for its ack. Scaled down: an ack every 250 ms, an
  // allowance of 300 ms, HELD every 50 ms.
  it("gives every part of a long paste its own allowance from when it becomes the oldest", async () => {
    const { socket } = await makeSocket({ ackTimeoutMs: 150, heldMaxPauseMs: 300 });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ heartbeat: true }));
    for (let i = 0; i < 14; i++) await socket.sendUpdate(text(`part ${i}`));
    await waitFor(() => docFrames(ws).length === 14);
    const stopHeld = keepDelivering(ws, held, 50);
    for (let i = 0; i < 14; i++) {
      await sleep(250);
      expect(ws.onmessage === null ? `gave up before part ${i} was stored` : "waiting").toBe("waiting");
      ws.deliver(docAck());
    }
    stopHeld();
    expect(ws.onmessage).not.toBeNull();
    expect(FakeWebSocket.all).toHaveLength(1);
  });

  it("asks for a reload notice when it joins", async () => {
    await makeSocket();
    const ws = latest();
    ws.open();
    await waitFor(() => ws.sent.length > 0);
    const join = JSON.parse(new TextDecoder().decode(ws.sent[0].slice(HEADER_LEN)));
    expect(join.reload_notice).toBe(true);
  });

  it("on ERROR 4016 stops reconnecting and says so once, keeping what it has queued", async () => {
    const errors: number[] = [];
    const { socket } = await makeSocket({ ackTimeoutMs: 60_000, events: { onError: (c) => errors.push(c) } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ heartbeat: true }));
    await socket.sendUpdate(text("typed just before the upgrade"));
    ws.deliver(buildJsonFrame(FT.ERROR, ROOM, 0, { code: 4016 }));
    ws.close(4016);
    await sleep(600);
    expect(errors).toEqual([4016]);
    expect(FakeWebSocket.all).toHaveLength(1);
    expect(socket.hasQueued).toBe(true);
  });

  it("stops the same way on close 4016 alone", async () => {
    const errors: number[] = [];
    await makeSocket({ events: { onError: (c) => errors.push(c) } });
    latest().open();
    latest().close(4016);
    await sleep(600);
    expect(errors).toEqual([4016]);
    expect(FakeWebSocket.all).toHaveLength(1);
  });

  it("ignores a frame type it does not know", async () => {
    const errors: number[] = [];
    await makeSocket({ events: { onError: (c) => errors.push(c) } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ heartbeat: true }));
    ws.deliver(buildJsonFrame(0x7e, ROOM, 0, { anything: true }));
    await sleep(50);
    expect(errors).toEqual([]);
    expect(FakeWebSocket.all).toHaveLength(1);
  });
});

describe("the log index of every entry", () => {
  it("is reported once the entry is in the document, and a split update's only once it is whole", async () => {
    const limit = 16 * 1024;
    const { socket: sender } = await makeSocket();
    const sws = latest();
    sws.open();
    sws.deliver(joinAck({ limits: { ...LIMITS, max_frame_bytes: limit } }));
    await sender.sendUpdate(wrapWithLengthAndPad(new Uint8Array(40 * 1024).fill(4)));
    let acked = 0;
    await waitFor(() => {
      const sent = docFrames(sws);
      while (acked < sent.length) {
        sws.deliver(docAck());
        acked++;
      }
      return sender.readyForSnapshot();
    });
    const parts = docFrames(sws);
    expect(parts.length).toBeGreaterThan(2);

    const taken: number[] = [];
    const applied: Uint8Array[] = [];
    await makeSocket({
      events: { onEntriesTaken: (i) => taken.push(...i), onDocUpdate: (_s, pt) => applied.push(pt) },
    });
    const rws = latest();
    rws.open();
    rws.deliver(joinAck({ indexed: true }));
    // The last part is held back: the update is not in the document yet.
    parts.slice(0, -1).forEach((f, i) => rws.deliver(relayIndexed(f, 10 + i)));
    await sleep(80);
    expect(taken).toEqual([]);
    rws.deliver(relayIndexed(parts[parts.length - 1], 10 + parts.length - 1));
    await waitFor(() => applied.length === 1);
    expect([...taken].sort((a, b) => a - b)).toEqual(parts.map((_, i) => 10 + i));

    // A part sent again after the update was whole (its first ack was lost)
    // is taken at once rather than starting an assembly that never ends.
    rws.deliver(relayIndexed(parts[0], 50));
    await waitFor(() => taken.includes(50));
    expect(applied).toHaveLength(1);

    // An entry nobody can read holds nothing back either.
    const garbage = concatBytes(parts[0].slice(0, HEADER_LEN), new Uint8Array(64).fill(1));
    rws.deliver(relayIndexed(garbage, 51));
    await waitFor(() => taken.includes(51));
  });

  it("of our own update is the one its ack names", async () => {
    const taken: number[] = [];
    const { socket } = await makeSocket({ events: { onEntriesTaken: (i) => taken.push(...i) } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ indexed: true }));
    await socket.sendUpdate(text("mine"));
    await waitFor(() => docFrames(ws).length === 1);
    ws.deliver(buildJsonFrame(FT.DOC_ACK, ROOM, 0, { ok: true, index: 7 }));
    await waitFor(() => taken.length === 1);
    expect(taken).toEqual([7]);
  });
});

describe("an ack that answers nothing", () => {
  it("counts no entry as taken, so a server cannot move this page past entries it never sent", async () => {
    const taken: number[] = [];
    const { socket } = await makeSocket({ events: { onEntriesTaken: (i) => void taken.push(...i) } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ indexed: true }));
    const ack = (index: number) => ws.deliver(buildJsonFrame(FT.DOC_ACK, ROOM, 0, { ok: true, index }));
    for (let i = 0; i < 5; i++) ack(i);
    expect(taken).toEqual([]);
    await socket.sendUpdate(text("mine"));
    await waitFor(() => docFrames(ws).length === 1);
    ack(5);
    ack(6);
    expect(taken).toEqual([5]);
  });
});

describe("a split update that does not arrive whole", () => {
  /// An entry from `sender`, sealed under `key`, as the relay delivers it to a
  /// connection that asked for indexes.
  async function fromMember(sender: Uint8Array, key: CryptoKey, plaintext: Uint8Array, index: number, epoch = 0) {
    const header = encodeHeader({ version: PROTOCOL_VERSION, frameType: FT.DOC_UPDATE, roomId: ROOM, epoch, nonceSess: new Uint8Array(4), flags: 0 });
    const env = await new FrameCipher(key, sender).encrypt(header, plaintext);
    const i = new Uint8Array(8);
    new DataView(i.buffer).setBigUint64(0, BigInt(index), false);
    return concatBytes(header, sender, i, env);
  }
  /// Part 0 (or `part`) of a two-part update whose other part never comes,
  /// under a message id of its own.
  const orphan = (n: number, part = 0) => {
    const id = new Uint8Array(8).fill(1);
    new DataView(id.buffer).setUint16(0, n, false);
    return splitIntoParts(text("x".repeat(600)), 400, id)[part];
  };

  async function receiver() {
    const taken: number[] = [];
    const applied: Uint8Array[] = [];
    const { socket, key } = await makeSocket({
      events: { onEntriesTaken: (i) => taken.push(...i), onDocUpdate: (_s, pt) => applied.push(pt) },
    });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ indexed: true, log_id: "log-1" }));
    return { socket, key, ws, taken, applied };
  }

  let offset = 0;
  let wall = 0;
  beforeEach(() => {
    offset = 0;
    wall = 0;
    const realNow = performance.now.bind(performance);
    const realDate = Date.now.bind(Date);
    vi.spyOn(performance, "now").mockImplementation(() => realNow() + offset);
    vi.spyOn(Date, "now").mockImplementation(() => realDate() + wall);
  });
  afterEach(() => vi.restoreAllMocks());

  const syncRequests = (ws: FakeWebSocket) =>
    ws.sent
      .filter((f) => f[3] === FT.DOC_SYNC_REQ)
      .map((f) => (JSON.parse(new TextDecoder().decode(f.slice(HEADER_LEN))) as { from_index: number }).from_index);

  /// Time passes with the page awake and connected, in 30-second steps on
  /// both clocks; at each the page looks at its reassembly, and `serve`, if
  /// given, answers the sync requests not yet answered.
  async function awake(socket: RunaSocket, ws: FakeWebSocket, ms: number, serve?: (from: number) => Promise<void>) {
    let answered = syncRequests(ws).length;
    for (let t = 0; t < ms; t += 30_000) {
      offset += 30_000;
      wall += 30_000;
      socket.readyForSnapshot();
      const reqs = syncRequests(ws);
      if (serve) for (; answered < reqs.length; answered++) await serve(reqs[answered]);
      await sleep(10);
    }
  }

  it("is counted as taken only after it lapses a second time, after the log was read again", async () => {
    const { socket, key, ws, taken } = await receiver();
    const entry = await fromMember(OTHER, key, orphan(1), 4);
    ws.deliver(entry);
    await sleep(50);
    expect(taken).toEqual([]);
    // An open part does not stop a snapshot against an indexed server: the
    // watermark stays below it anyway.
    expect(socket.readyForSnapshot()).toBe(true);
    const serve = async (from: number) => {
      if (from <= 4) ws.deliver(entry);
    };
    await awake(socket, ws, 150_000, serve);
    // Lapsed once: the log is asked for again from it, nothing is counted.
    expect(syncRequests(ws)).toContain(4);
    expect(taken).toEqual([]);
    await awake(socket, ws, 150_000, serve);
    expect(taken).toEqual([4]);
  });

  it("counts nothing on asks the server never answered (it drops a sync request while a replay runs)", async () => {
    const { socket, key, ws, taken } = await receiver();
    const entry = await fromMember(OTHER, key, orphan(1), 4);
    ws.deliver(entry);
    await sleep(50);
    await awake(socket, ws, 1_200_000);
    expect(syncRequests(ws).length).toBeGreaterThan(0);
    expect(taken).toEqual([]);
    // Once the log is read from it, it runs its course.
    await awake(socket, ws, 900_000, async (from) => {
      if (from <= 4) ws.deliver(entry);
    });
    expect(taken).toEqual([4]);
  });

  it("R1: a counted message's later part that lapses while a key is missing is counted once the key is in", async () => {
    const { socket, key, ws, taken } = await receiver();
    const log = new Map<number, Uint8Array>();
    const serve = async (from: number) => {
      for (const [i, f] of log) if (i >= from) ws.deliver(f);
    };
    log.set(4, await fromMember(OTHER, key, orphan(1), 4));
    ws.deliver(log.get(4)!);
    await sleep(20);
    await awake(socket, ws, 330_000, serve);
    expect(taken).toContain(4);
    // Another part of that message at a new index: a struck group again.
    log.set(20, await fromMember(OTHER, key, orphan(1, 1), 20));
    ws.deliver(log.get(20)!);
    await sleep(20);
    await awake(socket, ws, 90_000, serve);
    // A frame under a key this page does not hold yet: it may not count.
    ws.deliver(await fromMember(OTHER, key, text("ahead"), 21, 1));
    await sleep(20);
    await awake(socket, ws, 30_000, serve);
    expect(taken).not.toContain(20);
    socket.takeMissedAhead();
    await awake(socket, ws, 600_000, serve);
    expect(taken).toContain(20);
  });

  it("R2: a live snapshot is not an answer to an ask, and a replay answers a message only once it has passed it", async () => {
    const { socket, key, ws, taken } = await receiver();
    ws.deliver(await fromMember(OTHER, key, orphan(2), 4));
    await sleep(10);
    // The server never answers; the elected member's routine snapshot is
    // relayed live meanwhile.
    await awake(socket, ws, 150_000);
    expect(syncRequests(ws).length).toBeGreaterThan(0);
    const header = encodeHeader({ version: PROTOCOL_VERSION, frameType: FT.SNAPSHOT, roomId: ROOM, epoch: 0, nonceSess: new Uint8Array(4), flags: 0 });
    const covers = new Uint8Array(8);
    new DataView(covers.buffer).setBigUint64(0, 2n, false);
    ws.deliver(concatBytes(header, new Uint8Array(16).fill(0x31), covers, new Uint8Array(64).fill(7)));
    await sleep(20);
    await awake(socket, ws, 300_000);
    expect(taken).toEqual([]);
  });

  it("R2: the first entry of a long replay does not answer for a message further along it", async () => {
    const { socket, key, ws, taken } = await receiver();
    const a = await fromMember(OTHER, key, orphan(3), 3);
    ws.deliver(a);
    ws.deliver(await fromMember(OTHER, key, orphan(4), 10));
    await sleep(20);
    // Both lapse and one ask goes out, from 3. The replay gets as far as
    // entry 3 and no further (a slow link, a long log): entry 10 has not
    // been read again.
    let served = false;
    await awake(socket, ws, 900_000, async (from) => {
      if (!served && from <= 3) ws.deliver(a);
      served = true;
    });
    expect(taken).toContain(3);
    expect(taken).not.toContain(10);
  });

  it("R3: a replay that started above a lapsed message does not answer for it, though its ask was dropped", async () => {
    const { socket, key, ws, taken } = await receiver();
    ws.deliver(await fromMember(OTHER, key, orphan(3), 10));
    ws.deliver(await fromMember(new Uint8Array(16).fill(0x31), key, orphan(4), 5));
    const later: Uint8Array[] = [];
    for (let i = 11; i < 40; i++) later.push(await fromMember(OTHER, key, text("e" + i), i));
    for (const f of later) ws.deliver(f);
    await sleep(30);
    // Both lapse and ask; the server drops the asks, busy with a replay that
    // started at 12 and streams 12..39, none of which is either message.
    await awake(socket, ws, 150_000);
    expect(syncRequests(ws).length).toBeGreaterThan(0);
    for (const f of later.slice(1)) ws.deliver(f);
    await sleep(30);
    await awake(socket, ws, 300_000);
    expect(taken).not.toContain(5);
    expect(taken).not.toContain(10);
  });

  it("R4: a lapsed message whose entries a snapshot covers stops asking", async () => {
    const { socket, key, ws, taken } = await receiver();
    ws.deliver(await fromMember(OTHER, key, orphan(5), 4));
    await sleep(10);
    // Every ask is answered with only the snapshot that trimmed index 4:
    // nobody has written since.
    const header = encodeHeader({ version: PROTOCOL_VERSION, frameType: FT.SNAPSHOT, roomId: ROOM, epoch: 0, nonceSess: new Uint8Array(4), flags: 0 });
    const env = await new FrameCipher(key, OTHER).encrypt(header, text("state"), 5n);
    const body = new Uint8Array(8 + env.length);
    new DataView(body.buffer).setBigUint64(0, 5n, false);
    body.set(env, 8);
    const snap = concatBytes(header, OTHER, body);
    await awake(socket, ws, 300_000, async () => ws.deliver(snap));
    const asked = syncRequests(ws).length;
    expect(asked).toBeGreaterThan(0);
    await awake(socket, ws, 3_600_000, async () => ws.deliver(snap));
    expect(syncRequests(ws).length).toBe(asked);
    expect(taken).toContain(4);
  });

  it("Q2: twenty orphans from one connection in a log nobody trims settle after a few asks, and the asks stop", async () => {
    const { socket, key, ws, taken } = await receiver();
    const log = new Map<number, Uint8Array>();
    for (let k = 0; k < 20; k++) log.set(4 + k, await fromMember(OTHER, key, orphan(k), 4 + k));
    for (const [, f] of log) ws.deliver(f);
    await sleep(50);
    const serve = async (from: number) => {
      for (const [i, f] of log) if (i >= from) ws.deliver(f);
    };
    await awake(socket, ws, 1_800_000, serve);
    const firstHalf = syncRequests(ws).length;
    expect(new Set(taken)).toEqual(new Set([...log.keys()]));
    await awake(socket, ws, 1_800_000, serve);
    expect(syncRequests(ws).length).toBe(firstHalf);
    expect(firstHalf).toBeLessThanOrEqual(6);
  });

  it("Q1: parts under a member's own counted message ids ask at most once each, never from the counted entries", async () => {
    const { socket, key, ws, taken } = await receiver();
    const log = new Map<number, Uint8Array>();
    for (let k = 0; k < 5; k++) log.set(4 + k, await fromMember(OTHER, key, orphan(k), 4 + k));
    for (const [, f] of log) ws.deliver(f);
    await sleep(50);
    await awake(socket, ws, 1_200_000, async (from) => {
      for (const [i, f] of log) if (i >= from) ws.deliver(f);
    });
    expect(new Set(taken)).toEqual(new Set([4, 5, 6, 7, 8]));
    const before = syncRequests(ws).length;
    // The counted entries again, as a replay would bring them: ignored.
    for (const [, f] of log) ws.deliver(f);
    // Then 30 new parts under the same five ids, one every ten seconds.
    for (let n = 0; n < 30; n++) {
      ws.deliver(await fromMember(OTHER, key, orphan(n % 5, 1), 1000 + n));
      await sleep(5);
      offset += 10_000;
      wall += 10_000;
      socket.readyForSnapshot();
    }
    const induced = syncRequests(ws).slice(before);
    expect(induced.length).toBeLessThanOrEqual(5);
    for (const from of induced) expect(from).toBeGreaterThanOrEqual(1000);
  });

  it("is never given up while the page is offline, or across a gap in which it was frozen or asleep", async () => {
    const { socket, key, ws, taken } = await receiver();
    ws.deliver(await fromMember(OTHER, key, orphan(1), 4));
    await sleep(50);
    // Asleep for ten minutes: the wall clock moved, the monotonic one did not.
    wall += 600_000;
    socket.readyForSnapshot();
    // Frozen for ten minutes: both moved, nothing looked.
    offset += 600_000;
    wall += 600_000;
    socket.readyForSnapshot();
    expect(syncRequests(ws)).toEqual([]);
    // Offline for ten minutes, looking every 30 s.
    ws.close();
    for (let t = 0; t < 20; t++) {
      offset += 30_000;
      wall += 30_000;
      socket.readyForSnapshot();
    }
    expect(taken).toEqual([]);
  });

  it("holds at most what its byte bound allows, counting the slots of a part list as well as the data", async () => {
    const { socket, key, ws } = await receiver();
    // One-byte parts of messages that claim 65535 parts, from 200 connections.
    for (let k = 0; k < 200; k++) {
      const id = new Uint8Array(8).fill(2);
      new DataView(id.buffer).setUint16(0, k, false);
      const part = new Uint8Array(256);
      const view = new DataView(part.buffer);
      view.setUint32(0, PART_MARKER, false);
      part.set(id, 4);
      view.setUint16(12, 0, false);
      view.setUint16(14, 65535, false);
      view.setUint32(16, 1, false);
      const sender = new Uint8Array(16).fill(0x70);
      sender[0] = k;
      ws.deliver(await fromMember(sender, key, part, k));
    }
    await sleep(100);
    const r = socket as unknown as { reassembly: Map<string, unknown>; reassemblyBytes: number };
    // Each open group's part list (65535 slots) is counted toward the bound.
    expect(r.reassemblyBytes).toBeGreaterThanOrEqual(r.reassembly.size * 65535 * 8);
    expect(r.reassemblyBytes).toBeLessThanOrEqual(64 * 1024 * 1024);
  });

  it("from one sender never pushes out another sender's, however many it sends", async () => {
    const { key, ws, taken, applied } = await receiver();
    const paste = text("P".repeat(2000));
    const parts = splitIntoParts(paste, Math.ceil(paste.length / 2) + 1, new Uint8Array(8).fill(0xaa));
    let i = 0;
    ws.deliver(await fromMember(PEER, key, parts[0], i++));
    for (let k = 0; k < 300; k++) ws.deliver(await fromMember(OTHER, key, orphan(k), i++));
    ws.deliver(await fromMember(PEER, key, parts[1], i++));
    await waitFor(() => applied.length === 1);
    expect(applied[0]).toEqual(paste);
    // The paste's entries are counted. The orphans the per-sender bound gave
    // up are not yet: each is read again before it can be.
    expect([...taken].sort((a, b) => a - b)).toEqual([0, 301]);
  });

  it("from many senders, gives up the small ones before a large one", async () => {
    const { key, ws, applied } = await receiver();
    const paste = text("P".repeat(4000));
    const parts = splitIntoParts(paste, Math.ceil(paste.length / 2) + 1, new Uint8Array(8).fill(0xaa));
    let i = 0;
    ws.deliver(await fromMember(PEER, key, parts[0], i++));
    for (let k = 0; k < 200; k++) {
      const sender = new Uint8Array(16).fill(0x60);
      sender[0] = k;
      ws.deliver(await fromMember(sender, key, orphan(k), i++));
    }
    ws.deliver(await fromMember(PEER, key, parts[1], i++));
    await waitFor(() => applied.length === 1);
    expect(applied[0]).toEqual(paste);
  });

  it("is put together only from its own sender's parts, so another member cannot inject one or fake its end", async () => {
    const { key, ws, applied } = await receiver();
    const paste = text("P".repeat(2000));
    const id = new Uint8Array(8).fill(0xaa);
    const parts = splitIntoParts(paste, Math.ceil(paste.length / 2) + 1, id);
    const fake = splitIntoParts(text("F".repeat(2000)), Math.ceil(paste.length / 2) + 1, id);
    let i = 0;
    ws.deliver(await fromMember(PEER, key, parts[0], i++));
    // Another member, having read part 0, sends a part 1 of their own under
    // the same id, then a whole fake message under it.
    ws.deliver(await fromMember(OTHER, key, fake[1], i++));
    await sleep(50);
    expect(applied).toEqual([]);
    ws.deliver(await fromMember(OTHER, key, fake[0], i++));
    await waitFor(() => applied.length === 1);
    ws.deliver(await fromMember(PEER, key, parts[1], i++));
    await waitFor(() => applied.length === 2);
    // Each sender's message is its own: the fake is OTHER's, and the paste
    // arrives whole and unchanged.
    expect(applied[1]).toEqual(paste);
  });

  it("from a sender that reconnected halfway completes from the copy it sends on its new connection", async () => {
    const { socket, key, ws, taken, applied } = await receiver();
    const update = text("R".repeat(3000));
    const parts = splitIntoParts(update, 1100, new Uint8Array(8).fill(0xbb));
    expect(parts.length).toBe(3);
    const before = new Uint8Array(16).fill(0x51);
    const after = new Uint8Array(16).fill(0x52);
    // Two parts go out, then the connection drops; the same tab joins again
    // under a new peer id and sends every part again.
    ws.deliver(await fromMember(before, key, parts[0], 10));
    ws.deliver(await fromMember(before, key, parts[1], 11));
    for (let p = 0; p < parts.length; p++) ws.deliver(await fromMember(after, key, parts[p], 12 + p));
    await waitFor(() => applied.length === 1);
    expect(applied[0]).toEqual(update);
    expect([...taken].sort((a, b) => a - b)).toEqual([12, 13, 14]);
    // The first connection's half is given up in time and counted too: the
    // log read again brings it back alone, and it lapses again.
    const old = [await fromMember(before, key, parts[0], 10), await fromMember(before, key, parts[1], 11)];
    await awake(socket, ws, 360_000, async (from) => {
      for (const [k, f] of old.entries()) if (10 + k >= from) ws.deliver(f);
    });
    expect([...taken].sort((a, b) => a - b)).toEqual([10, 11, 12, 13, 14]);
  });

  it("from a log that has been replaced is forgotten without counting its entries", async () => {
    const { socket, key, ws, taken } = await receiver();
    ws.deliver(await fromMember(OTHER, key, orphan(1), 4));
    await sleep(50);
    ws.close();
    await waitFor(() => FakeWebSocket.all.length === 2);
    const ws2 = latest();
    ws2.open();
    ws2.deliver(joinAck({ indexed: true, log_id: "log-2" }));
    offset += 121_000;
    socket.readyForSnapshot();
    await sleep(20);
    expect(taken).toEqual([]);
  });
});

describe("sending a split update", () => {
  const LIMIT = 16 * 1024;
  const big = () => wrapWithLengthAndPad(new Uint8Array(40 * 1024).fill(4));

  it("sends every part again on a new connection, the acknowledged ones too", async () => {
    const { socket, key } = await makeSocket();
    const first = latest();
    first.open();
    first.deliver(joinAck({ limits: { ...LIMITS, max_frame_bytes: LIMIT } }));
    const update = big();
    await socket.sendUpdate(update.slice());
    await waitFor(() => docFrames(first).length >= 3);
    const total = readPart(await readAsPeer(docFrames(first)[0], key))!.total;
    expect(total).toBeGreaterThan(2);
    // The first two parts are stored, then the connection goes.
    first.deliver(docAck());
    first.deliver(docAck());
    first.close();

    await waitFor(() => FakeWebSocket.all.length === 2);
    const second = latest();
    second.open();
    second.deliver(joinAck({ limits: { ...LIMITS, max_frame_bytes: LIMIT } }));
    await waitFor(() => docFrames(second).length === total);
    const indexes = await Promise.all(docFrames(second).map(async (f) => readPart(await readAsPeer(f, key))!.index));
    expect(indexes).toEqual([...Array(total).keys()]);
    // It leaves the outbox once every part of this round is stored.
    for (let i = 0; i < total - 1; i++) second.deliver(docAck());
    await sleep(20);
    expect(socket.readyForSnapshot()).toBe(false);
    second.deliver(docAck());
    await waitFor(() => socket.readyForSnapshot());
  });

  it("starts again from its first part when its parts stalled longer than receivers wait", async () => {
    let offset = 0;
    const realNow = performance.now.bind(performance);
    vi.spyOn(performance, "now").mockImplementation(() => realNow() + offset);
    try {
      const { socket, key } = await makeSocket();
      const ws = latest();
      ws.open();
      // One frame a second, so the update goes out over a few seconds.
      ws.deliver(joinAck({ limits: { max_frame_bytes: LIMIT, frames_per_sec: 2, bytes_per_sec: 64 * 1024 * 1024 } }));
      await socket.sendUpdate(big());
      // The rate allows two frames at once, then one a second.
      await waitFor(() => docFrames(ws).length >= 2);
      const total = readPart(await readAsPeer(docFrames(ws)[0], key))!.total;
      expect(total).toBe(3);
      // Both are stored; then the tab is frozen for two minutes before its
      // third part, with the connection still up.
      ws.deliver(docAck());
      ws.deliver(docAck());
      await sleep(10);
      offset += 120_000;
      const all = 3 + total;
      for (;;) {
        const sent = docFrames(ws).length;
        if (sent >= all) break;
        await waitFor(() => docFrames(ws).length > sent, 5000);
      }
      const order = await Promise.all(docFrames(ws).map(async (f) => readPart(await readAsPeer(f, key))!.index));
      expect(order).toEqual([0, 1, 2, 0, 1, 2]);
      // The acks still due for the first round are counted off; only the
      // second round's end it.
      for (let i = 2; i < all - 1; i++) ws.deliver(docAck());
      await sleep(20);
      expect(socket.readyForSnapshot()).toBe(false);
      ws.deliver(docAck());
      await waitFor(() => socket.readyForSnapshot());
    } finally {
      vi.restoreAllMocks();
    }
  });
});

describe("a split update's sender against throttled and sleeping clocks", () => {
  const LIMIT = 16 * 1024;
  const big = () => wrapWithLengthAndPad(new Uint8Array(40 * 1024).fill(4));
  afterEach(() => vi.restoreAllMocks());

  it("P3: starts again from its first part after the machine slept with the connection up, though only the wall clock moved", async () => {
    const perf = 0;
    let wall = 0;
    const realNow = performance.now.bind(performance);
    const realDate = Date.now.bind(Date);
    vi.spyOn(performance, "now").mockImplementation(() => realNow() + perf);
    vi.spyOn(Date, "now").mockImplementation(() => realDate() + wall);
    const { socket, key } = await makeSocket();
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ limits: { max_frame_bytes: LIMIT, frames_per_sec: 2, bytes_per_sec: 64 * 1024 * 1024 } }));
    await socket.sendUpdate(big());
    await waitFor(() => docFrames(ws).length >= 2);
    ws.deliver(docAck());
    ws.deliver(docAck());
    await sleep(10);
    wall += 300_000;
    for (;;) {
      const sent = docFrames(ws).length;
      if (sent >= 6) break;
      await waitFor(() => docFrames(ws).length > sent, 5000);
    }
    const order = await Promise.all(docFrames(ws).map(async (f) => readPart(await readAsPeer(f, key))!.index));
    expect(order).toEqual([0, 1, 2, 0, 1, 2]);
    for (let i = 2; i < 6; i++) ws.deliver(docAck());
    await waitFor(() => socket.readyForSnapshot());
  });

  it("P4: keeps going when its parts leave a little over a minute apart, as in a hidden tab whose timers wake once a minute", async () => {
    let perf = 0;
    const realNow = performance.now.bind(performance);
    vi.spyOn(performance, "now").mockImplementation(() => realNow() + perf);
    const { socket, key } = await makeSocket({ ackTimeoutMs: 600_000 });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ limits: { max_frame_bytes: LIMIT, frames_per_sec: 1000, bytes_per_sec: 64 * 1024 * 1024 } }));
    socket.setSteady(1);
    await socket.sendUpdate(big());
    const gaps = [61_000, 63_000, 65_000, 61_000, 65_000];
    for (const gap of gaps) {
      await socket.sendQueuedOne();
      ws.deliver(docAck());
      await sleep(5);
      perf += gap;
    }
    const order = await Promise.all(docFrames(ws).map(async (f) => readPart(await readAsPeer(f, key))!.index));
    expect(order).toEqual([0, 1, 2]);
    expect(socket.readyForSnapshot()).toBe(true);
  });
});

describe("a restart that hands the room over", () => {
  it("passes on the ticket, and joins again once the room is back although the refusal stopped retries", async () => {
    const tickets: string[] = [];
    const errors: number[] = [];
    const { socket, key } = await makeSocket({
      events: { onRestartTicket: (t) => tickets.push(t), onError: (c) => errors.push(c) },
    });
    const first = latest();
    first.open();
    first.deliver(joinAck());
    first.deliver(buildJsonFrame(FT.RESTART_TICKET, ROOM, 0, { ticket: "abc.def" }));
    first.close(1012);
    expect(tickets).toEqual(["abc.def"]);

    // Typed while the server was away: queued, and kept through the refusal.
    const typed = text("typed across the restart");
    await socket.sendUpdate(typed.slice());
    await waitFor(() => FakeWebSocket.all.length === 2);
    const refused = latest();
    refused.open();
    refused.deliver(buildJsonFrame(FT.ERROR, ROOM, 0, { code: 4001 }));
    await waitFor(() => errors.includes(4001));
    await sleep(600);
    expect(FakeWebSocket.all).toHaveLength(2);

    socket.resume();
    expect(FakeWebSocket.all).toHaveLength(3);
    const back = latest();
    back.open();
    back.deliver(joinAck());
    await waitFor(() => docFrames(back).length === 1);
    expect(await readAsPeer(docFrames(back)[0], key)).toEqual(typed);
  });

  it("forgets the ticket once a join succeeds, so it cannot bring the room back a second time", async () => {
    const { socket } = await makeSocket();
    const first = latest();
    first.open();
    first.deliver(joinAck());
    first.deliver(buildJsonFrame(FT.RESTART_TICKET, ROOM, 0, { ticket: "abc.def" }));
    first.close(1012);
    expect(socket.heldRestartTicket()?.ticket).toBe("abc.def");

    await waitFor(() => FakeWebSocket.all.length === 2);
    const back = latest();
    back.open();
    back.deliver(joinAck());
    await waitFor(() => socket.heldRestartTicket() === null);
  });

  /// A ticket held from a restart close is presented before the next JOIN
  /// (audit S6). It used to be presented only after a 4001, so when a room
  /// brought back from an older stop's ticket still took this member's key,
  /// the member joined it, dropped its newer ticket unpresented, and the room
  /// stayed at the older stop's state.
  async function restartWith(present: (ticket: string) => Promise<"restored" | "retry" | "gone" | "name-taken">) {
    const seen: { ticket: string; socketsAtCall: number }[] = [];
    const { socket } = await makeSocket({
      presentTicket: (ticket) => {
        seen.push({ ticket, socketsAtCall: FakeWebSocket.all.length });
        return present(ticket);
      },
    });
    const first = latest();
    first.open();
    first.deliver(joinAck());
    first.deliver(buildJsonFrame(FT.RESTART_TICKET, ROOM, 0, { ticket: "abc.def" }));
    first.close(1012);
    await waitFor(() => FakeWebSocket.all.length === 2);
    const back = latest();
    back.open();
    return { socket, seen, back };
  }

  it("presents a held ticket before it joins again after a restart close", async () => {
    const { seen, back } = await restartWith(async () => "restored");
    expect(seen).toEqual([{ ticket: "abc.def", socketsAtCall: 1 }]);
    expect(back.sent[0][3]).toBe(FT.JOIN);
  });

  it("joins as usual once the server took the ticket, whether it found the room live or replaced it", async () => {
    // The API reads both 200 (live, from a fellow member's ticket) and 201
    // (restored or replaced) as "restored".
    const { socket, seen, back } = await restartWith(async () => "restored");
    expect(seen).toHaveLength(1);
    expect(back.sent[0][3]).toBe(FT.JOIN);
    back.deliver(joinAck({ log_id: "new" }));
    await waitFor(() => socket.heldRestartTicket() === null);
  });

  it("falls back to joining when the ticket could not be presented, and presents it again next time", async () => {
    let calls = 0;
    const { socket, seen, back } = await restartWith(async () => {
      calls += 1;
      if (calls === 1) throw new TypeError("network down");
      return "restored";
    });
    expect(back.sent[0][3]).toBe(FT.JOIN);
    expect(socket.heldRestartTicket()?.ticket).toBe("abc.def");
    back.close();
    await waitFor(() => FakeWebSocket.all.length === 3);
    expect(seen.map((s) => s.socketsAtCall)).toEqual([1, 2]);
  });

  it("presents nothing on a reconnect once a join has dropped the ticket, as after a replaced room's close", async () => {
    const seen: string[] = [];
    await makeSocket({
      presentTicket: async (t) => {
        seen.push(t);
        return "restored";
      },
    });
    const first = latest();
    first.open();
    first.deliver(joinAck());
    first.close(1012);
    await waitFor(() => FakeWebSocket.all.length === 2);
    expect(seen).toEqual([]);
  });

  /// A JOIN_ACK from the stopping process (same log) keeps the ticket; only
  /// a JOIN_ACK for the room as it came back (a new log) ends it (audit H1).
  /// The ticket used to go on any JOIN_ACK, so a page that reconnected to the
  /// old process in its last seconds arrived at the new one with nothing to
  /// present, and was told the room was gone.
  it("keeps its ticket across a JOIN_ACK from the process that issued it, and drops it once the room is back", async () => {
    const { socket } = await makeSocket();
    const first = latest();
    first.open();
    first.deliver(joinAck({ log_id: "old-log" }));
    first.deliver(buildJsonFrame(FT.RESTART_TICKET, ROOM, 0, { ticket: "abc.def" }));
    first.close(1012);
    await waitFor(() => FakeWebSocket.all.length === 2);
    const stale = latest();
    stale.open();
    stale.deliver(joinAck({ log_id: "old-log" }));
    await sleep(20);
    expect(socket.heldRestartTicket()?.ticket).toBe("abc.def");
    stale.close();
    await waitFor(() => FakeWebSocket.all.length === 3);
    const back = latest();
    back.open();
    back.deliver(joinAck({ log_id: "new-log" }));
    await waitFor(() => socket.heldRestartTicket() === null);
  });

  it("waits and presents again, with the ticket kept, when the server asks it to retry", async () => {
    const answers: ("retry" | "restored")[] = ["retry", "restored"];
    const { socket, seen, back } = await restartWith(async () => answers.shift() ?? "restored");
    expect(seen.map((x) => x.socketsAtCall)).toEqual([1, 1]);
    expect(FakeWebSocket.all).toHaveLength(2);
    expect(back.sent[0][3]).toBe(FT.JOIN);
    expect(socket.heldRestartTicket()?.ticket).toBe("abc.def");
  });

  it("can replace the whole backlog with one update, for a room whose log is new", async () => {
    const { socket, key } = await makeSocket();
    const ws = latest();
    ws.open();
    await socket.sendUpdate(text("one"));
    await socket.sendUpdate(text("two"));
    const whole = text("everything");
    socket.replaceBacklogWith(whole.slice());
    ws.deliver(joinAck());
    await waitFor(() => docFrames(ws).length === 1);
    await sleep(50);
    expect(docFrames(ws)).toHaveLength(1);
    expect(await readAsPeer(docFrames(ws)[0], key)).toEqual(whole);
  });
});

describe("epochs (amendment J)", () => {
  it("sends its key-agreement key and signature in JOIN", async () => {
    await makeSocket();
    const ws = latest();
    ws.open();
    await sleep(0);
    const body = JSON.parse(new TextDecoder().decode(ws.sent[0].slice(HEADER_LEN)));
    expect(body.kx_pubkey).toBe(toB64(new Uint8Array(65).fill(4)));
    expect(body.kx_sig).toBe(toB64(new Uint8Array(64).fill(6)));
  });

  it("holds document frames while the room is at an epoch it has no key for", async () => {
    const { socket, keyring } = await makeSocket();
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ epoch: 1 }));
    await sleep(0);
    expect(socket.isAwaitingKeys).toBe(true);
    await socket.sendUpdate(text("held"));
    await sleep(20);
    expect(docFrames(ws)).toHaveLength(0);
    await stepRing(keyring);
    socket.adoptEpoch(1);
    await sleep(20);
    const frames = docFrames(ws);
    expect(frames).toHaveLength(1);
    expect(new DataView(frames[0].buffer, frames[0].byteOffset).getUint32(20, false)).toBe(1);
    expect(await readAsPeer(frames[0], keyring.current.contentKey)).toEqual(text("held"));
  });

  it("reads a stored entry under the epoch it was written in", async () => {
    const onDocUpdate = vi.fn();
    const { socket, key, keyring } = await makeSocket({ events: { onDocUpdate } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    await stepRing(keyring);
    socket.adoptEpoch(1);
    ws.deliver(await incoming(FT.DOC_UPDATE, 0, key, text("from epoch zero")));
    await sleep(20);
    expect(onDocUpdate).toHaveBeenCalledTimes(1);
  });

  it("drops presence from before the overlap, with the stale warning", async () => {
    const onAwareness = vi.fn();
    const onEpochStale = vi.fn();
    const { socket, key, keyring } = await makeSocket({ epochOverlapMs: 0, events: { onAwareness, onEpochStale } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    await stepRing(keyring);
    socket.adoptEpoch(1);
    await sleep(5);
    ws.deliver(await incoming(FT.AWARENESS, 0, key, text("{}")));
    await sleep(20);
    expect(onAwareness).not.toHaveBeenCalled();
    expect(onEpochStale).toHaveBeenCalledWith(0);
  });

  it("keeps presence from the epoch just left inside the overlap", async () => {
    const onAwareness = vi.fn();
    const { socket, key, keyring } = await makeSocket({ epochOverlapMs: 60_000, events: { onAwareness } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    await stepRing(keyring);
    socket.adoptEpoch(1);
    ws.deliver(await incoming(FT.AWARENESS, 0, key, text("{}")));
    await sleep(20);
    expect(onAwareness).toHaveBeenCalledTimes(1);
  });

  it("says which epoch a presence frame opened under, and says nothing of one that did not open", async () => {
    const onOpened = vi.fn();
    const { socket, key, keyring } = await makeSocket({ epochOverlapMs: 60_000, events: { onOpened } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    await stepRing(keyring);
    socket.adoptEpoch(1);
    ws.deliver(await incoming(FT.AWARENESS, 1, keyring.current.contentKey, text("{}")));
    ws.deliver(await incoming(FT.AWARENESS, 0, key, text("{}")));
    // Sealed under the root key but labelled epoch 1: it does not open.
    ws.deliver(await incoming(FT.AWARENESS, 1, key, text("{}")));
    await sleep(20);
    expect(onOpened.mock.calls.map((c) => c[1])).toEqual([1, 0]);
  });

  it("drops a frame from an epoch it does not hold, without a warning", async () => {
    const onAwareness = vi.fn();
    const onEpochStale = vi.fn();
    const { key } = await makeSocket({ events: { onAwareness, onEpochStale } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    ws.deliver(await incoming(FT.AWARENESS, 5, key, text("{}")));
    await sleep(20);
    expect(onAwareness).not.toHaveBeenCalled();
    expect(onEpochStale).not.toHaveBeenCalled();
  });

  it("reconnects when the server refuses an update for its epoch, and resends it", async () => {
    const { socket } = await makeSocket();
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    await socket.sendUpdate(text("late"));
    await sleep(20);
    const before = FakeWebSocket.all.length;
    ws.deliver(buildJsonFrame(FT.DOC_ACK, ROOM, 0, { ok: false, epoch: 1 }));
    await waitFor(() => FakeWebSocket.all.length > before, 2000);
    const ws2 = latest();
    ws2.open();
    ws2.deliver(joinAck());
    await waitFor(() => docFrames(ws2).length === 1);
  });

  it("resends under the epoch it adopted, as a peer can read it, after a reconnect", async () => {
    const { socket, keyring } = await makeSocket();
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    await stepRing(keyring);
    socket.adoptEpoch(1);
    await socket.sendUpdate(text("after rotation"));
    await sleep(20);
    expect(docFrames(ws)).toHaveLength(1);
    const before = FakeWebSocket.all.length;
    ws.close();
    await waitFor(() => FakeWebSocket.all.length > before, 2000);
    const ws2 = latest();
    ws2.open();
    ws2.deliver(joinAck({ epoch: 1 }));
    await waitFor(() => docFrames(ws2).length === 1);
    const frame = docFrames(ws2)[0];
    expect(new DataView(frame.buffer, frame.byteOffset).getUint32(20, false)).toBe(1);
    expect(await readAsPeer(frame, keyring.current.contentKey)).toEqual(text("after rotation"));
  });

  it("labels a snapshot with the epoch it was sealed under even if the epoch changes while it seals", async () => {
    const { socket, key, keyring } = await makeSocket();
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    await stepRing(keyring);
    const sealing = socket.sendSnapshot(text("state"), 5n);
    socket.adoptEpoch(1);
    await sealing;
    const frame = ws.sent.filter((f) => f[3] === FT.SNAPSHOT)[0];
    const epoch = new DataView(frame.buffer, frame.byteOffset).getUint32(20, false);
    const opener = epoch === 0 ? key : keyring.current.contentKey;
    const header = frame.slice(0, HEADER_LEN);
    const envelope = frame.slice(HEADER_LEN + 8);
    expect(await decryptEnvelope(opener, header, PEER, envelope, 5n)).toEqual(text("state"));
    expect(header.slice(24, 28)).toEqual(envelope.slice(0, 4));
  });

  it("does not warn for a live frame from an epoch ahead of the one it sends under", async () => {
    const onAwareness = vi.fn();
    const onEpochStale = vi.fn();
    const { key, keyring } = await makeSocket({ epochOverlapMs: 0, events: { onAwareness, onEpochStale } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    await stepRing(keyring);
    ws.deliver(await incoming(FT.AWARENESS, 1, keyring.current.contentKey, text("{}")));
    await sleep(20);
    expect(onEpochStale).not.toHaveBeenCalled();
    expect(key).toBeTruthy();
  });

  it("holds sends when the keyring advanced but the socket has not adopted the epoch", async () => {
    const { socket, keyring } = await makeSocket();
    const ws = latest();
    ws.open();
    await stepRing(keyring);
    ws.deliver(joinAck({ epoch: 1 }));
    await sleep(0);
    expect(socket.isAwaitingKeys).toBe(true);
    await socket.sendUpdate(text("must wait"));
    await sleep(20);
    expect(docFrames(ws)).toHaveLength(0);
    socket.adoptEpoch(1);
    await waitFor(() => docFrames(ws).length === 1);
  });

  it("labels a cipher adopted before the join with the public key, so receivers refuse anything sent early", async () => {
    const { socket, keyring } = await makeSocket();
    const ws = latest();
    ws.open();
    await stepRing(keyring);
    socket.adoptEpoch(1);
    const ownKey = new Uint8Array(32).fill(5);
    // Sealed under the epoch-1 key with the cipher's own sender label.
    const header = encodeHeader({ version: PROTOCOL_VERSION, frameType: FT.AWARENESS, roomId: ROOM, epoch: 1, nonceSess: socket.sessionId, flags: 0 });
    const probe = (socket as unknown as { cipher: FrameCipher }).cipher;
    const env = await probe.encrypt(header, text("x"));
    await expect(decryptEnvelope(keyring.current.contentKey, header, PEER, env)).rejects.toThrow();
    await expect(decryptEnvelope(keyring.current.contentKey, header, ownKey, env)).resolves.toBeDefined();
  });

  it("reconnects on ERROR 4006", async () => {
    await makeSocket();
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    const before = FakeWebSocket.all.length;
    ws.deliver(buildJsonFrame(FT.ERROR, ROOM, 0, { code: 4006 }));
    await sleep(700);
    expect(FakeWebSocket.all.length).toBeGreaterThan(before);
  });

  it("passes EPOCH_KEY frames through unopened", async () => {
    const onEpochKey = vi.fn();
    await makeSocket({ events: { onEpochKey } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    const header = encodeHeader({ version: PROTOCOL_VERSION, frameType: FT.EPOCH_KEY, roomId: ROOM, epoch: 1, nonceSess: new Uint8Array(4), flags: 0 });
    const body = new Uint8Array([1, 2, 3, 4]);
    ws.deliver(concatBytes(header, OTHER, body));
    await sleep(10);
    expect(onEpochKey).toHaveBeenCalledTimes(1);
    const [h, e, sender, b] = onEpochKey.mock.calls[0];
    expect(h).toEqual(header);
    expect(e).toBe(1);
    expect(sender).toEqual(OTHER);
    expect(b).toEqual(body);
  });

  it("carries key-agreement keys from PEER_JOIN", async () => {
    const onPeerJoin = vi.fn();
    await makeSocket({ events: { onPeerJoin } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    const kx = new Uint8Array(65).fill(4);
    const sig = new Uint8Array(64).fill(3);
    ws.deliver(buildJsonFrame(FT.PEER_JOIN, ROOM, 0, { peer_id: toB64(OTHER), pubkey: toB64(new Uint8Array(32)), joined_at_seq: 2, kx_pubkey: toB64(kx), kx_sig: toB64(sig) }));
    await sleep(0);
    expect(onPeerJoin.mock.calls[0][0].kxPub).toEqual(kx);
    expect(onPeerJoin.mock.calls[0][0].kxSig).toEqual(sig);
  });
});

describe("eviction and re-roots (amendment K)", () => {
  it("treats what it derived as the root the room names, before anything has moved", async () => {
    const { socket, key, keyring } = await makeSocket();
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ epoch: 3, root_epoch: 3 }));
    await sleep(0);
    expect(socket.isAwaitingKeys).toBe(false);
    expect(socket.currentEpoch).toBe(3);
    expect(keyring.rootEpoch).toBe(3);
    await socket.sendUpdate(text("on the new link"));
    await waitFor(() => docFrames(ws).length === 1);
    const frames = docFrames(ws);
    expect(new DataView(frames[0].buffer, frames[0].byteOffset).getUint32(20, false)).toBe(3);
    expect(await readAsPeer(frames[0], key)).toEqual(text("on the new link"));
  });

  it("does not relabel a keyring that has already moved", async () => {
    const { socket, keyring } = await makeSocket();
    await stepRing(keyring);
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ epoch: 5, root_epoch: 5 }));
    await sleep(0);
    expect(keyring.rootEpoch).toBe(0);
    expect(socket.isAwaitingKeys).toBe(true);
  });

  it("opens EVICT frames and passes them on, and drops stale ones", async () => {
    const onEvictFrame = vi.fn();
    const onEpochStale = vi.fn();
    const { socket, key, keyring } = await makeSocket({ events: { onEvictFrame, onEpochStale }, epochOverlapMs: 0 });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    ws.deliver(await incoming(FT.EVICT_VOTE, 0, key, new Uint8Array([1, 2, 3])));
    await waitFor(() => onEvictFrame.mock.calls.length === 1);
    expect(onEvictFrame.mock.calls[0][0]).toBe(FT.EVICT_VOTE);
    expect(onEvictFrame.mock.calls[0][1]).toEqual(OTHER);
    expect(onEvictFrame.mock.calls[0][2]).toEqual(new Uint8Array([1, 2, 3]));
    await stepRing(keyring);
    socket.adoptEpoch(1);
    await sleep(5);
    ws.deliver(await incoming(FT.EVICT_REQUEST, 0, key, new Uint8Array([4])));
    await waitFor(() => onEpochStale.mock.calls.length > 0);
    expect(onEvictFrame).toHaveBeenCalledTimes(1);
  });

  it("passes EVICT_COMMIT through unopened", async () => {
    const onEvictCommit = vi.fn();
    await makeSocket({ events: { onEvictCommit } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    const header = encodeHeader({ version: PROTOCOL_VERSION, frameType: FT.EVICT_COMMIT, roomId: ROOM, epoch: 0, nonceSess: new Uint8Array(4), flags: 0 });
    const body = new Uint8Array([9, 8, 7]);
    ws.deliver(concatBytes(header, OTHER, body));
    await waitFor(() => onEvictCommit.mock.calls.length === 1);
    const [h, e, sender, b] = onEvictCommit.mock.calls[0];
    expect(h).toEqual(header);
    expect(e).toBe(0);
    expect(sender).toEqual(OTHER);
    expect(b).toEqual(body);
  });

  it("sends EVICT frames sealed under the current key, and signed frames as they are", async () => {
    const { socket, key } = await makeSocket();
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    expect(await socket.sendEvictFrame(FT.EVICT_REQUEST, new Uint8Array([5, 5]))).toBe(true);
    const sealed = ws.sent.find((f) => f[3] === FT.EVICT_REQUEST)!;
    expect(await readAsPeer(sealed, key)).toEqual(new Uint8Array([5, 5]));
    const h = socket.frameHeader(FT.EVICT_COMMIT, 0);
    expect(h[3]).toBe(FT.EVICT_COMMIT);
    expect(socket.sendSigned(h, new Uint8Array([1]))).toBe(true);
    expect(ws.sent.at(-1)).toEqual(concatBytes(h, new Uint8Array([1])));
  });

  it("stops reconnecting when it is removed, and says so once", async () => {
    const onError = vi.fn();
    await makeSocket({ events: { onError } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    const before = FakeWebSocket.all.length;
    ws.deliver(buildJsonFrame(FT.ERROR, ROOM, 0, { code: 4014 }));
    ws.close(4014);
    await sleep(700);
    expect(FakeWebSocket.all.length).toBe(before);
    expect(onError.mock.calls.filter((c) => c[0] === 4014)).toHaveLength(1);
  });

  it("treats a close with 4014 alone the same way", async () => {
    const onError = vi.fn();
    await makeSocket({ events: { onError } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    const before = FakeWebSocket.all.length;
    ws.close(4014);
    await sleep(700);
    expect(FakeWebSocket.all.length).toBe(before);
    expect(onError).toHaveBeenCalledWith(4014);
  });

  it.each([
    ["an ERROR and then the close", (ws: FakeWebSocket) => { ws.deliver(buildJsonFrame(FT.ERROR, ROOM, 0, { code: 4017 })); ws.close(4017); }],
    ["the close alone", (ws: FakeWebSocket) => ws.close(4017)],
  ])("stops for good when a change of link left it out (4017), told by %s", async (_how, tell) => {
    const onError = vi.fn();
    await makeSocket({ events: { onError } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    const before = FakeWebSocket.all.length;
    tell(ws);
    await sleep(700);
    expect(FakeWebSocket.all.length).toBe(before);
    expect(onError).toHaveBeenCalledWith(4017);
  });

  it("passes on each snapshot with the epoch of the frame it came in, not the epoch it sends under", async () => {
    const onSnapshot = vi.fn();
    const { socket, key, keyring } = await makeSocket({ events: { onSnapshot }, epochOverlapMs: 60_000 });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    await stepRing(keyring);
    socket.adoptEpoch(1);
    const snapshot = async (epoch: number, k: CryptoKey, covers: bigint) => {
      const header = encodeHeader({ version: PROTOCOL_VERSION, frameType: FT.SNAPSHOT, roomId: ROOM, epoch, nonceSess: new Uint8Array(4), flags: 0 });
      const env = await new FrameCipher(k, OTHER).encrypt(header, text("state"), covers);
      const body = new Uint8Array(8 + env.length);
      new DataView(body.buffer).setBigUint64(0, covers, false);
      body.set(env, 8);
      return concatBytes(header, OTHER, body);
    };
    // Sealed under the epoch this socket has just left, then under its own.
    ws.deliver(await snapshot(0, key, 3n));
    await waitFor(() => onSnapshot.mock.calls.length === 1);
    ws.deliver(await snapshot(1, keyring.current.contentKey, 4n));
    await waitFor(() => onSnapshot.mock.calls.length === 2);
    expect(onSnapshot.mock.calls[0][1]).toBe(3n);
    expect(onSnapshot.mock.calls[0][3]).toBe(0);
    expect(onSnapshot.mock.calls[1][1]).toBe(4n);
    expect(onSnapshot.mock.calls[1][3]).toBe(1);
  });

  it("stays stopped after ERROR 4014 and then an abnormal close, and says so once", async () => {
    const onError = vi.fn();
    await makeSocket({ events: { onError } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    const before = FakeWebSocket.all.length;
    ws.deliver(buildJsonFrame(FT.ERROR, ROOM, 0, { code: 4014 }));
    ws.close(1006);
    await sleep(700);
    expect(FakeWebSocket.all.length).toBe(before);
    expect(onError.mock.calls.filter((c) => c[0] === 4014)).toHaveLength(1);
  });

  it("says it was removed once when ERROR 4014 comes twice", async () => {
    const onError = vi.fn();
    await makeSocket({ events: { onError } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    const before = FakeWebSocket.all.length;
    ws.deliver(buildJsonFrame(FT.ERROR, ROOM, 0, { code: 4014 }));
    ws.deliver(buildJsonFrame(FT.ERROR, ROOM, 0, { code: 4014 }));
    await sleep(700);
    expect(FakeWebSocket.all.length).toBe(before);
    expect(onError.mock.calls.filter((c) => c[0] === 4014)).toHaveLength(1);
  });

  it("does not come back on resume() after a close with 4014", async () => {
    await makeSocket();
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    ws.close(4014);
    const before = FakeWebSocket.all.length;
    const socket = sockets[sockets.length - 1];
    socket.resume();
    await sleep(700);
    expect(FakeWebSocket.all.length).toBe(before);
  });

  it("ignores reconnectNow() once removed, so the page is not told twice that it disconnected", async () => {
    const onDisconnected = vi.fn();
    const { socket } = await makeSocket({ events: { onDisconnected } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    ws.deliver(buildJsonFrame(FT.ERROR, ROOM, 0, { code: 4014 }));
    ws.close(4014);
    expect(onDisconnected).toHaveBeenCalledTimes(1);
    const before = FakeWebSocket.all.length;
    socket.reconnectNow();
    await sleep(700);
    expect(onDisconnected).toHaveBeenCalledTimes(1);
    expect(FakeWebSocket.all.length).toBe(before);
  });

  it("joins with the replacement key after a re-root", async () => {
    const { socket } = await makeSocket();
    const ws = latest();
    ws.open();
    ws.deliver(joinAck());
    await sleep(0);
    const next = new Uint8Array(32).fill(2);
    const before = FakeWebSocket.all.length;
    socket.replaceAuthKey(next);
    socket.reconnectNow();
    await waitFor(() => FakeWebSocket.all.length > before);
    const again = latest();
    expect(again).not.toBe(ws);
    again.open();
    await waitFor(() => again.sent.length > 0);
    const body = JSON.parse(new TextDecoder().decode(again.sent[0].slice(HEADER_LEN)));
    expect(body.auth_key).toBe(toB64(new Uint8Array(32).fill(2)));
  });
});

describe("updates under the root a re-root left (amendment K)", () => {
  async function reRooted(overlapMs: number, onDocUpdate: (s: Uint8Array, pt: Uint8Array) => void, ack: Record<string, unknown> = {}) {
    const { socket, key, keyring } = await makeSocket({ epochOverlapMs: overlapMs, events: { onDocUpdate } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck(ack));
    await sleep(0);
    const content = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(0x51), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    const chain = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(0x52), "HKDF", false, ["deriveBits", "deriveKey"]);
    expect(await keyring.reroot(1, content, chain)).not.toBeNull();
    socket.adoptEpoch(1);
    return { socket, ws, oldKey: key, newKey: content };
  }

  /// A frame as relayed to a connection that asked for indexes.
  async function incomingIndexed(epoch: number, key: CryptoKey, plaintext: Uint8Array, index: number): Promise<Uint8Array> {
    const header = encodeHeader({ version: PROTOCOL_VERSION, frameType: FT.DOC_UPDATE, roomId: ROOM, epoch, nonceSess: new Uint8Array(4), flags: 0 });
    const env = await new FrameCipher(key, OTHER).encrypt(header, plaintext);
    const i = new Uint8Array(8);
    new DataView(i.buffer).setBigUint64(0, BigInt(index), false);
    return concatBytes(header, OTHER, i, env);
  }

  it("still reads a live update under the old root inside the overlap", async () => {
    const got: Uint8Array[] = [];
    const { ws, oldKey } = await reRooted(60_000, (_s, pt) => got.push(pt));
    ws.deliver(await incoming(FT.DOC_UPDATE, 0, oldKey, text("written just before")));
    await waitFor(() => got.length === 1);
    expect(got[0]).toEqual(text("written just before"));
  });

  it("drops a live update under the old root once the overlap has passed, and still reads the new root", async () => {
    const got: Uint8Array[] = [];
    const { ws, oldKey, newKey } = await reRooted(0, (_s, pt) => got.push(pt));
    ws.deliver(await incoming(FT.DOC_UPDATE, 0, oldKey, text("from the removed person")));
    ws.deliver(await incoming(FT.DOC_UPDATE, 1, newKey, text("under the new root")));
    await waitFor(() => got.length === 1);
    // Given time to arrive, the old-root update is still not read.
    await sleep(30);
    expect(got).toEqual([text("under the new root")]);
  });

  it("M6: still reads an old-root entry in a sync response asked for mid-session, past the log length at join", async () => {
    const got: Uint8Array[] = [];
    const { socket, key, keyring } = await makeSocket({ epochOverlapMs: 0, events: { onDocUpdate: (_s, pt) => got.push(pt) } });
    const ws = latest();
    ws.open();
    ws.deliver(joinAck({ indexed: true, log_len: 2 }));
    await sleep(0);
    // Written under the root before the re-root, at index 4, after this page joined.
    const entry = await incomingIndexed(0, key, text("written before the re-root"), 4);
    ws.deliver(entry);
    await waitFor(() => got.length === 1);
    const content = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(0x51), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    const chain = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(0x52), "HKDF", false, ["deriveBits", "deriveKey"]);
    expect(await keyring.reroot(1, content, chain)).not.toBeNull();
    socket.adoptEpoch(1);
    // A sync request mid-session, as a re-ask sends, and the server's answer.
    socket.sendSyncRequest(3);
    ws.deliver(entry);
    await waitFor(() => got.length === 2, 1000);
  });

  it("still reads old-root entries inside a sync response after the overlap, and only those", async () => {
    const got: Uint8Array[] = [];
    const { socket, ws, oldKey } = await reRooted(0, (_s, pt) => got.push(pt), { indexed: true, log_len: 3 });
    socket.sendSyncRequest(0);
    for (let i = 0; i < 3; i++) ws.deliver(await incomingIndexed(0, oldKey, text(`entry ${i}`), i));
    await waitFor(() => got.length === 3);
    expect(got).toEqual([text("entry 0"), text("entry 1"), text("entry 2")]);
    // Past what the log held when this connection joined, or an index the
    // response has already passed: not part of the sync response.
    ws.deliver(await incomingIndexed(0, oldKey, text("live, index 3"), 3));
    ws.deliver(await incomingIndexed(0, oldKey, text("again, index 1"), 1));
    await sleep(30);
    expect(got).toHaveLength(3);
  });
});
