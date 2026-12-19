// The real Session and the real RunaSocket, driven by a scripted server
// behind a stand-in WebSocket: what a hostile server, or a hostile member
// relayed by an honest one, can make a tab do. Nothing in the client is
// mocked except `purgeNow`, which is replaced by a recorder so reaching the
// wipe can be observed in node (in a browser it runs executeWipe and
// navigates to the tombstone).
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as Y from "yjs";
import { Session, type SessionConfig, type SessionEvents } from "./session";
import { FrameCipher } from "./crypto/aead";
import { randomEpochSecret, stepKeys } from "./crypto/epoch";
import type { Keyring } from "./epoch/keyring";
import { wrapWithLengthAndPad } from "./doc/ydoc";
import { FT, PROTOCOL_VERSION, buildJsonFrame, concatBytes, encodeHeader } from "./transport/frame";
import { splitIntoParts, toB64 } from "./transport/socket";

const ROOM_HEX = "07".repeat(16);
const ROOM = new Uint8Array(16).fill(7);
const ME = new Uint8Array(16).fill(0x11);
const OTHER = new Uint8Array(16).fill(0x22);
const HONEST = new Uint8Array(16).fill(0x33);

class FakeWS {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;
  static all: FakeWS[] = [];
  readyState = 0;
  binaryType = "blob";
  sent: Uint8Array[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: ArrayBuffer }) => void) | null = null;
  onclose: ((ev: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(readonly url: string) {
    FakeWS.all.push(this);
  }
  send(b: Uint8Array) {
    this.sent.push(b.slice());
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
  serverClose(code: number) {
    this.readyState = 3;
    this.onclose?.({ code });
  }
}

const realWS = (globalThis as { WebSocket?: unknown }).WebSocket;
const realDocument = (globalThis as { document?: unknown }).document;
const sessions: Session[] = [];
/// Added to performance.now(), and separately to Date.now(), so a test can
/// move time on without waiting for it.
let perfOffset = 0;
let wallOffset = 0;

beforeEach(() => {
  FakeWS.all = [];
  perfOffset = 0;
  wallOffset = 0;
  (globalThis as { WebSocket: unknown }).WebSocket = FakeWS;
  (globalThis as { document: unknown }).document = { addEventListener() {}, removeEventListener() {} };
  const realNow = performance.now.bind(performance);
  vi.spyOn(performance, "now").mockImplementation(() => realNow() + perfOffset);
  const realDate = Date.now.bind(Date);
  vi.spyOn(Date, "now").mockImplementation(() => realDate() + wallOffset);
});

afterEach(() => {
  for (const s of sessions.splice(0)) s.destroySession();
  vi.restoreAllMocks();
  (globalThis as { WebSocket: unknown }).WebSocket = realWS;
  (globalThis as { document: unknown }).document = realDocument;
});

const lastWS = () => FakeWS.all[FakeWS.all.length - 1];
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const waitFor = (check: () => void, timeout = 5000) => vi.waitFor(check, { timeout, interval: 5 });

async function roomKeys() {
  const contentKey = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(9), { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
  const chainKey = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(8), "HKDF", false, [
    "deriveBits",
    "deriveKey",
  ]);
  return { contentKey, chainKey };
}

function recorder() {
  const seen = {
    countdown: [] as string[],
    ttlMismatch: 0,
    purgeNow: 0,
    joinAcks: 0,
    shredStates: [] as string[],
  };
  const events: SessionEvents = {
    onJoinAck: () => void (seen.joinAcks += 1),
    onPeersChanged: () => {},
    onTemper: () => {},
    onShredPrompt: () => {},
    onShredState: (s) => void seen.shredStates.push(s),
    onPurge: () => {},
    onCountdown: (p) => {
      const last = seen.countdown[seen.countdown.length - 1];
      if (last !== p.kind) seen.countdown.push(p.kind);
    },
    onTtlMismatch: () => void (seen.ttlMismatch += 1),
    onShredRejected: () => {},
    onHistoryPressure: () => {},
    onDivergence: () => {},
    onRoomUnavailable: () => {},
    onServerRestart: () => {},
    onConnectionRefused: () => {},
  };
  return { events, seen };
}

async function makeSession(extra: Partial<SessionConfig> = {}) {
  const { contentKey, chainKey } = await roomKeys();
  const { events, seen } = recorder();
  const session = await Session.create(
    {
      url: "wss://relay.invalid/socket",
      roomIdHex: ROOM_HEX,
      authKey: new Uint8Array(32).fill(1),
      contentKey,
      chainKey,
      wayKind: "link",
      ...extra,
    },
    events,
  );
  sessions.push(session);
  (session as unknown as { purgeNow: () => Promise<void> }).purgeNow = vi.fn(async () => {
    seen.purgeNow += 1;
  });
  return { session, seen, contentKey };
}

const roster = [
  { peer_id: toB64(ME), joined_at_seq: 1 },
  { peer_id: toB64(OTHER), joined_at_seq: 2 },
  { peer_id: toB64(HONEST), joined_at_seq: 3 },
];

function joinAckBody(over: Record<string, unknown> = {}) {
  return {
    peer_id: toB64(ME),
    epoch: 0,
    root_epoch: 0,
    log_len: 0,
    base_index: 0,
    has_snapshot: false,
    ttl: { kind: "none", secs: 0 },
    ceiling_optout: false,
    kdf: { alg: "argon2id", m_kib: 65536, t: 3, p: 1, salt: "" },
    roster,
    acks: true,
    indexed: true,
    heartbeat: false,
    log_id: "log-1",
    limits: { max_frame_bytes: 1 << 20, frames_per_sec: 100, bytes_per_sec: 1 << 20 },
    ...over,
  };
}

const serverFrame = (ft: number, body: unknown) => buildJsonFrame(ft, ROOM, 0, body);

/// The room's config as its creator seals it: iv(12) || AES-GCM(json).
async function sealConfig(contentKey: CryptoKey, cfg: unknown): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, contentKey, new TextEncoder().encode(JSON.stringify(cfg))),
  );
  return toB64(concatBytes(iv, ct));
}

const u64 = (n: number) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false);
  return b;
};

/// A frame another member sealed, as the relay delivers it:
/// header || sender || [index u64] || envelope.
async function memberFrame(
  key: CryptoKey,
  sender: Uint8Array,
  ft: number,
  plaintext: Uint8Array,
  opts: { epoch?: number; index?: number } = {},
): Promise<Uint8Array> {
  const cipher = new FrameCipher(key, sender);
  const header = encodeHeader({
    version: PROTOCOL_VERSION,
    frameType: ft,
    roomId: ROOM,
    epoch: opts.epoch ?? 0,
    nonceSess: cipher.sess,
    flags: 0,
  });
  const env = await cipher.encrypt(header, plaintext);
  const body = opts.index === undefined ? env : concatBytes(u64(opts.index), env);
  return concatBytes(header, sender, body);
}

/// A wrapped Yjs update that inserts `text` from a fresh client.
function textUpdate(text: string): Uint8Array {
  const d = new Y.Doc();
  d.getText("content").insert(0, text);
  return wrapWithLengthAndPad(Y.encodeStateAsUpdate(d));
}

const internalExpiry = (s: Session) =>
  (s as unknown as { expiry: { kind: string; deadlinePerfMs?: number; windowMs?: number } }).expiry;

describe("the room's expiry against a server that lies about it", () => {
  async function joinedAbsolute(ack: Record<string, unknown>) {
    const { session, seen, contentKey } = await makeSession();
    const blob = await sealConfig(contentKey, { ttl: { kind: "absolute", secs: 86_400 }, level: "everyday" });
    const ws = lastWS();
    ws.open();
    ws.deliver(serverFrame(FT.JOIN_ACK, joinAckBody({ config_blob: blob, ...ack })));
    await waitFor(() => expect(seen.joinAcks).toBe(1));
    return { session, seen, ws, blob };
  }

  it("a JOIN_ACK claiming one second left on a day-long room is flagged and the sealed duration kept", async () => {
    const { seen } = await joinedAbsolute({ ttl: { kind: "absolute", secs: 1 }, elapsed_secs: 0 });
    await sleep(1500);
    expect(seen.ttlMismatch).toBe(1);
    expect(seen.purgeNow).toBe(0);
  });

  it("a TTL_EXTEND that says one second is left does not move the deadline, wipe the room, or say it was extended", async () => {
    const { session, seen, ws } = await joinedAbsolute({ ttl: { kind: "absolute", secs: 86_000 }, elapsed_secs: 400 });
    const before = internalExpiry(session).deadlinePerfMs!;
    ws.deliver(
      serverFrame(FT.TTL_EXTEND, {
        added_by: toB64(OTHER),
        add_secs: 1800,
        effective_secs: 88_200,
        remaining_secs: 1,
        kind: "absolute",
      }),
    );
    await sleep(1500);
    expect(seen.purgeNow).toBe(0);
    expect(seen.ttlMismatch).toBe(1);
    expect(seen.countdown).toEqual(["normal"]);
    expect(seen.shredStates).toEqual([]);
    expect(internalExpiry(session).deadlinePerfMs).toBe(before);
  });

  it("an honest extension moves the deadline later and says how much was added", async () => {
    const { session, seen, ws } = await joinedAbsolute({ ttl: { kind: "absolute", secs: 86_000 }, elapsed_secs: 400 });
    const before = internalExpiry(session).deadlinePerfMs!;
    ws.deliver(
      serverFrame(FT.TTL_EXTEND, {
        added_by: toB64(OTHER),
        add_secs: 1800,
        effective_secs: 88_200,
        remaining_secs: 87_800,
        kind: "absolute",
      }),
    );
    await waitFor(() => expect(seen.shredStates.length).toBe(1));
    expect(seen.ttlMismatch).toBe(0);
    expect(seen.shredStates[0]).toMatch(/^EXTENDED \+30m by /);
    const after = internalExpiry(session).deadlinePerfMs!;
    expect(after - before).toBeGreaterThan(1795_000);
    expect(after - before).toBeLessThan(1805_000);
  });

  it("an extension after the machine slept is taken, though the page's monotonic clock stopped meanwhile", async () => {
    const { session, seen, ws } = await joinedAbsolute({ ttl: { kind: "absolute", secs: 86_000 }, elapsed_secs: 400 });
    // Two hours of sleep: the wall clock moved, performance.now() did not.
    wallOffset += 2 * 3600_000;
    ws.deliver(
      serverFrame(FT.TTL_EXTEND, {
        added_by: toB64(OTHER),
        add_secs: 1800,
        effective_secs: 88_200,
        remaining_secs: 86_000 - 7200 + 1800,
        kind: "absolute",
      }),
    );
    await waitFor(() => expect(seen.shredStates.length).toBe(1));
    expect(seen.ttlMismatch).toBe(0);
    const left = internalExpiry(session).deadlinePerfMs! - performance.now();
    expect(Math.abs(left - (86_000 - 7200 + 1800) * 1000)).toBeLessThan(5_000);
  });

  it("an idle room's window is not shrunk by a TTL_EXTEND", async () => {
    const { session, seen, contentKey } = await makeSession();
    const blob = await sealConfig(contentKey, { ttl: { kind: "idle-edit", secs: 3600 }, level: "everyday" });
    const ws = lastWS();
    ws.open();
    ws.deliver(serverFrame(FT.JOIN_ACK, joinAckBody({ ttl: { kind: "idle-edit", secs: 3600 }, config_blob: blob })));
    await waitFor(() => expect(seen.joinAcks).toBe(1));
    ws.deliver(
      serverFrame(FT.TTL_EXTEND, { added_by: toB64(OTHER), add_secs: 60, effective_secs: 1, remaining_secs: 1, kind: "idle-edit" }),
    );
    await sleep(1500);
    expect(seen.purgeNow).toBe(0);
    expect(seen.ttlMismatch).toBe(1);
    expect(internalExpiry(session).windowMs).toBe(3600_000);
    // An honest one still widens it.
    ws.deliver(
      serverFrame(FT.TTL_EXTEND, { added_by: toB64(OTHER), add_secs: 600, effective_secs: 4200, remaining_secs: 4200, kind: "idle-edit" }),
    );
    await waitFor(() => expect(internalExpiry(session).windowMs).toBe(4200_000));
    expect(seen.ttlMismatch).toBe(1);
  });

  it("a TTL_EXTEND naming another kind of expiry than the sealed one is refused", async () => {
    const { session, seen, ws } = await joinedAbsolute({ ttl: { kind: "absolute", secs: 86_000 }, elapsed_secs: 400 });
    const before = { ...internalExpiry(session) };
    ws.deliver(
      serverFrame(FT.TTL_EXTEND, { added_by: toB64(OTHER), add_secs: 60, effective_secs: 1, remaining_secs: 1, kind: "idle-edit" }),
    );
    await sleep(600);
    expect(seen.ttlMismatch).toBe(1);
    expect(internalExpiry(session)).toEqual(before);
  });

  it("a JOIN_ACK cannot shrink an idle room's window below the sealed one", async () => {
    const { seen, contentKey } = await makeSession();
    const blob = await sealConfig(contentKey, { ttl: { kind: "idle-edit", secs: 3600 }, level: "everyday" });
    const ws = lastWS();
    ws.open();
    ws.deliver(serverFrame(FT.JOIN_ACK, joinAckBody({ ttl: { kind: "idle-edit", secs: 1 }, config_blob: blob })));
    await waitFor(() => expect(seen.joinAcks).toBe(1));
    await sleep(1500);
    expect(seen.purgeNow).toBe(0);
    expect(seen.ttlMismatch).toBe(1);
  });

  it("a JOIN_ACK that leaves out the room's age cannot end an absolute room early", async () => {
    const { seen } = await joinedAbsolute({ ttl: { kind: "absolute", secs: 1 } });
    await sleep(1500);
    expect(seen.purgeNow).toBe(0);
    expect(seen.ttlMismatch).toBe(1);
  });

  it("a JOIN_ACK on reconnecting cannot take time off by also claiming the room is older", async () => {
    const { session, seen, ws } = await joinedAbsolute({ ttl: { kind: "absolute", secs: 86_000 }, elapsed_secs: 400 });
    const before = internalExpiry(session).deadlinePerfMs!;
    ws.serverClose(1006);
    await waitFor(() => expect(lastWS()).not.toBe(ws), 3000);
    const ws2 = lastWS();
    ws2.open();
    const blob = await sealConfig((await roomKeys()).contentKey, {
      ttl: { kind: "absolute", secs: 86_400 },
      level: "everyday",
    });
    // remaining + elapsed adds up to the sealed day, so the sum alone passes.
    ws2.deliver(
      serverFrame(FT.JOIN_ACK, joinAckBody({ ttl: { kind: "absolute", secs: 1 }, elapsed_secs: 86_399, config_blob: blob })),
    );
    await waitFor(() => expect(seen.joinAcks).toBe(2));
    await sleep(1500);
    expect(seen.purgeNow).toBe(0);
    expect(seen.ttlMismatch).toBe(1);
    expect(Math.abs(internalExpiry(session).deadlinePerfMs! - before)).toBeLessThan(5_000);
  });

  it("an honest reconnect keeps the deadline where it was, without a warning", async () => {
    const { session, seen, ws, blob } = await joinedAbsolute({ ttl: { kind: "absolute", secs: 86_000 }, elapsed_secs: 400 });
    const before = internalExpiry(session).deadlinePerfMs!;
    ws.serverClose(1006);
    await waitFor(() => expect(lastWS()).not.toBe(ws), 3000);
    const ws2 = lastWS();
    ws2.open();
    ws2.deliver(
      serverFrame(FT.JOIN_ACK, joinAckBody({ ttl: { kind: "absolute", secs: 85_999 }, elapsed_secs: 401, config_blob: blob })),
    );
    await waitFor(() => expect(seen.joinAcks).toBe(2));
    expect(seen.ttlMismatch).toBe(0);
    expect(Math.abs(internalExpiry(session).deadlinePerfMs! - before)).toBeLessThan(5_000);
  });
});

describe("a split update that never completes", () => {
  const cursorOf = (s: Session) => s.doc.cursor.watermark;
  const snapshotsSent = (ws: FakeWS) =>
    ws.sent
      .filter((b) => b[3] === FT.SNAPSHOT)
      .map((b) => Number(new DataView(b.buffer, b.byteOffset + 32, 8).getBigUint64(0, false)));
  const syncFrom = (ws: FakeWS) =>
    ws.sent
      .filter((b) => b[3] === FT.DOC_SYNC_REQ)
      .map((b) => (JSON.parse(new TextDecoder().decode(b.slice(32))) as { from_index: number }).from_index);
  const trySnapshot = (s: Session) => (s as unknown as { trySnapshot(force: boolean): void }).trySnapshot(true);

  /// Part 0 of a two-part update whose part 1 never comes, under a message
  /// id of its own.
  function orphanPart(n: number): Uint8Array {
    const id = new Uint8Array(8).fill(1);
    new DataView(id.buffer).setUint16(0, n, false);
    return splitIntoParts(textUpdate("x".repeat(600)), 400, id)[0];
  }

  async function joined() {
    const { session, seen, contentKey } = await makeSession();
    const ws = lastWS();
    ws.open();
    ws.deliver(serverFrame(FT.JOIN_ACK, joinAckBody()));
    await waitFor(() => expect(seen.joinAcks).toBe(1));
    return { session, contentKey, ws };
  }

  async function relay(ws: FakeWS, key: CryptoKey, sender: Uint8Array, pt: Uint8Array, index: number) {
    ws.deliver(await memberFrame(key, sender, FT.DOC_UPDATE, pt, { index }));
  }

  it("is given up after two minutes without holding the watermark, so the room still compacts", async () => {
    const { session, contentKey, ws } = await joined();
    await relay(ws, contentKey, OTHER, textUpdate("a"), 0);
    await relay(ws, contentKey, OTHER, orphanPart(1), 1);
    for (let i = 2; i < 6; i++) await relay(ws, contentKey, HONEST, textUpdate(String(i)), i);
    await waitFor(() => expect(session.doc.value.length).toBe(5));
    expect(cursorOf(session)).toBe(1);
    perfOffset += 121_000;
    await relay(ws, contentKey, HONEST, textUpdate("6"), 6);
    await waitFor(() => expect(session.doc.value.length).toBe(6));
    trySnapshot(session);
    await waitFor(() => expect(snapshotsSent(ws)).toEqual([7]));
    expect(cursorOf(session)).toBe(7);

    // A reconnect resumes after it, rather than from the orphan again.
    ws.serverClose(1006);
    await waitFor(() => expect(lastWS()).not.toBe(ws), 3000);
    const ws2 = lastWS();
    ws2.open();
    ws2.deliver(serverFrame(FT.JOIN_ACK, joinAckBody({ log_len: 7 })));
    await waitFor(() => expect(syncFrom(ws2)).toEqual([7]));
  });

  it("from one member cannot push another member's large update out of reassembly", async () => {
    for (const orphans of [0, 32, 200]) {
      const { session, contentKey, ws } = await joined();
      const paste = textUpdate("PASTE-" + "p".repeat(2000));
      const parts = splitIntoParts(paste, Math.ceil(paste.length / 2) + 1, new Uint8Array(8).fill(0xaa));
      expect(parts.length).toBe(2);
      let i = 0;
      await relay(ws, contentKey, HONEST, parts[0], i++);
      for (let k = 0; k < orphans; k++) await relay(ws, contentKey, OTHER, orphanPart(k), i++);
      await relay(ws, contentKey, HONEST, parts[1], i++);
      await waitFor(() => expect(session.doc.value.includes("PASTE-")).toBe(true));
    }
  });

  it("an update at an epoch whose key had not arrived yet is asked for again once it has", async () => {
    const { session, contentKey, ws } = await joined();
    await relay(ws, contentKey, OTHER, textUpdate("a"), 0);
    await waitFor(() => expect(cursorOf(session)).toBe(1));
    const keyring = (session as unknown as { keyring: Keyring }).keyring;
    const secret = randomEpochSecret();
    const next = await stepKeys(keyring.current, secret);
    // The member who stepped writes under the new key before this tab has
    // applied the step.
    ws.deliver(await memberFrame(next.contentKey, OTHER, FT.DOC_UPDATE, textUpdate("b"), { epoch: 1, index: 1 }));
    await sleep(50);
    expect(session.doc.value).toBe("a");
    const before = syncFrom(ws).length;
    await keyring.applyStep(1, secret, next.confirm);
    session.keysAdopted(1);
    await waitFor(() => expect(syncFrom(ws).length).toBe(before + 1));
    expect(syncFrom(ws).at(-1)).toBe(1);
  });
});
