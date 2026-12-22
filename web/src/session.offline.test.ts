// The real Session and the real RunaSocket behind a stand-in WebSocket: what
// a tab claims when its connection is down, or dies halfway. A shred is only
// ever claimed (the wipe and its tombstone) once the server has read this
// tab's PURGE_ACK, and a tab that finds its room missing after it had joined
// it waits a while before it lets go of the text. `purgeNow`, which wipes the
// tab and navigates, is replaced by a recorder, since there is no page here.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as cbor2 from "cbor2";
import * as Y from "yjs";
import { Session, UNSENT_TEXT, type SessionConfig, type SessionEvents } from "./session";
import { FrameCipher } from "./crypto/aead";
import { generateIdentity } from "./crypto/identity";
import { wrapWithLengthAndPad } from "./doc/ydoc";
import { ShredMachine, type ShredRequest } from "./shred/machine";
import type { RosterEntry } from "./shred/roster";
import { FT, PROTOCOL_VERSION, buildJsonFrame, concatBytes, encodeHeader } from "./transport/frame";
import { toB64 } from "./transport/socket";

const ROOM_HEX = "07".repeat(16);
const ROOM = new Uint8Array(16).fill(7);
const ME = new Uint8Array(16).fill(0x11);
const OTHER = new Uint8Array(16).fill(0x22);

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

beforeEach(() => {
  FakeWS.all = [];
  (globalThis as { WebSocket: unknown }).WebSocket = FakeWS;
  (globalThis as { document: unknown }).document = { addEventListener() {}, removeEventListener() {} };
});

afterEach(() => {
  for (const s of sessions.splice(0)) s.destroySession();
  vi.useRealTimers();
  (globalThis as { WebSocket: unknown }).WebSocket = realWS;
  (globalThis as { document: unknown }).document = realDocument;
});

const lastWS = () => FakeWS.all[FakeWS.all.length - 1];
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const waitFor = (check: () => void) => vi.waitFor(check, { timeout: 3000, interval: 5 });
const types = (ws: FakeWS) => ws.sent.map((f) => f[3]);
const server = (ft: number, body: unknown) => buildJsonFrame(ft, ROOM, 0, body);
const pong = () => server(FT.PONG, {});

async function open(extra: Partial<SessionConfig> = {}) {
  const contentKey = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(9), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  const chainKey = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(8), "HKDF", false, ["deriveBits", "deriveKey"]);
  const seen = {
    wiped: 0,
    failed: [] as string[],
    prompts: [] as ShredRequest[],
    unavailable: [] as number[],
    purges: [] as string[],
    awaited: [] as boolean[],
    refused: [] as (string | null)[],
    pressure: [] as (string | null)[],
    diverged: [] as boolean[],
    tempers: [] as string[],
    counting: [] as string[],
  };
  const events: SessionEvents = {
    onJoinAck: () => {},
    onPeersChanged: () => {},
    onTemper: (t) => void seen.tempers.push(t),
    onShredPrompt: (r) => void seen.prompts.push(r),
    onShredState: () => {},
    onShredFailed: (why) => void seen.failed.push(why),
    onPurge: (r) => void seen.purges.push(r),
    onCountdown: (p) => void seen.counting.push(p.kind),
    onTtlMismatch: () => {},
    onShredRejected: () => {},
    onHistoryPressure: (m) => void seen.pressure.push(m),
    onDivergence: (d) => void seen.diverged.push(d),
    onRoomUnavailable: (c) => void seen.unavailable.push(c),
    onRoomAwaited: (w) => void seen.awaited.push(w),
    onReloadRequired: () => {},
    onServerRestart: () => {},
    onConnectionRefused: (m) => void seen.refused.push(m),
  };
  const session = await Session.create(
    { url: "wss://relay.invalid/socket", roomIdHex: ROOM_HEX, authKey: new Uint8Array(32).fill(1), contentKey, chainKey, wayKind: "link", ...extra },
    events,
  );
  sessions.push(session);
  (session as unknown as { purgeNow: () => Promise<void> }).purgeNow = async () => void (seen.wiped += 1);
  const machine = (session as unknown as { machine: ShredMachine }).machine;
  return { session, seen, contentKey, machine };
}

/// Another member: its own identity and shred machine, seeing the same
/// roster, and its frames as the relay delivers them.
async function other(session: Session, key: CryptoKey) {
  const identity = await generateIdentity();
  const roster: RosterEntry[] = [
    { peerId: ME, pubkey: session.identity.publicKeyRaw, joinedAtSeq: 1 },
    { peerId: OTHER, pubkey: identity.publicKeyRaw, joinedAtSeq: 2 },
  ];
  const quiet = () => {};
  const machine = new ShredMachine(identity, toB64(OTHER), () => roster, {
    onApproved: quiet,
    onRejected: quiet,
    onExpired: quiet,
    onStalled: quiet,
    onVoteRejectedByGuard: quiet,
  });
  const cipher = new FrameCipher(key, OTHER);
  const frame = async (ft: number, value: object) => {
    const header = encodeHeader({ version: PROTOCOL_VERSION, frameType: ft, roomId: ROOM, epoch: 0, nonceSess: cipher.sess, flags: 0 });
    return concatBytes(header, OTHER, await cipher.encrypt(header, cbor2.encode({ ...value })));
  };
  return { machine, frame, entry: { peer_id: toB64(OTHER), pubkey: toB64(identity.publicKeyRaw), joined_at_seq: 2 } };
}

type Other = Awaited<ReturnType<typeof other>>;

/// Answers the newest socket's JOIN.
async function join(session: Session, others: Other[] = [], over: Record<string, unknown> = {}, peer = ME, last: number = FT.DOC_SYNC_REQ) {
  const ws = lastWS();
  ws.open();
  const roster = [
    { peer_id: toB64(peer), pubkey: toB64(session.identity.publicKeyRaw), joined_at_seq: peer === ME ? 1 : 9 },
    ...others.map((o) => o.entry),
  ];
  ws.deliver(
    server(FT.JOIN_ACK, {
      peer_id: toB64(peer),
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
      heartbeat: true,
      log_id: "log-1",
      limits: { max_frame_bytes: 1 << 20, frames_per_sec: 100, bytes_per_sec: 1 << 20 },
      ...over,
    }),
  );
  // The sync request is the last thing a join does, unless it waits for keys.
  await waitFor(() => expect(types(ws)).toContain(last));
  await sleep(5);
  return ws;
}

const settle = () => sleep(60);

describe("a shred the server was not told about is never claimed", () => {
  it("alone and offline: nothing is wiped, and the page is told it isn't connected", async () => {
    const { session, seen, machine } = await open();
    const ws = await join(session);
    ws.serverClose(1006);
    await session.requestShred();
    await settle();
    expect(seen.wiped).toBe(0);
    expect(seen.failed).toEqual(["offline"]);
    expect(machine.state).toBe("IDLE");
  });

  it("with others in the room and offline: no vote is opened that nobody was asked in", async () => {
    const { session, seen, contentKey, machine } = await open();
    const bob = await other(session, contentKey);
    const ws = await join(session, [bob]);
    ws.serverClose(1006);
    await session.requestShred();
    expect(seen.failed).toEqual(["offline"]);
    expect(machine.state).toBe("IDLE");
    expect(seen.wiped).toBe(0);
  });

  it("after the server turned the page away for good (4016): the same", async () => {
    const { session, seen } = await open();
    const ws = await join(session);
    ws.deliver(server(FT.ERROR, { code: 4016 }));
    ws.serverClose(4016);
    await session.requestShred();
    await settle();
    expect(seen.failed).toEqual(["offline"]);
    expect(seen.wiped).toBe(0);
  });

  it("alone and connected: wipes once the server has read the ack, and not before", async () => {
    const { session, seen } = await open();
    const ws = await join(session);
    void session.requestShred();
    await waitFor(() => expect(types(ws)).toContain(FT.PING));
    await settle();
    expect(types(ws).slice(-3)).toEqual([FT.SHRED_REQUEST, FT.PURGE_ACK, FT.PING]);
    expect(seen.wiped).toBe(0);
    ws.deliver(pong());
    await waitFor(() => expect(seen.wiped).toBe(1));
    expect(seen.failed).toEqual([]);
  });

  it("alone and connected: the room's PURGE is as good an answer", async () => {
    const { session, seen } = await open();
    const ws = await join(session);
    void session.requestShred();
    await waitFor(() => expect(types(ws)).toContain(FT.PING));
    ws.deliver(server(FT.PURGE, { reason: "shred-consensus" }));
    await waitFor(() => expect(seen.wiped).toBe(1));
    // The wipe is this tab's own, so the page is not sent away before it ran.
    expect(seen.purges).toEqual([]);
  });

  it("on a connection that is dead but still looks open, as after a laptop wakes: nothing is wiped, and it can be asked again", async () => {
    const { session, seen, machine } = await open();
    const ws = await join(session);
    void session.requestShred();
    await waitFor(() => expect(types(ws)).toContain(FT.PING));
    ws.serverClose(1006);
    await waitFor(() => expect(seen.failed).toEqual(["unconfirmed"]));
    expect(seen.wiped).toBe(0);
    expect(machine.state).toBe("IDLE");
    // Back in the room, the same button works.
    await waitFor(() => expect(FakeWS.all).toHaveLength(2));
    const again = await join(session);
    void session.requestShred();
    await waitFor(() => expect(types(again)).toContain(FT.PING));
    again.deliver(pong());
    await waitFor(() => expect(seen.wiped).toBe(1));
  });

  it("alone in a room whose key it cannot be given: there is nobody to ask, and it can still shred", async () => {
    const { session, seen } = await open();
    const ws = await join(session, [], { epoch: 3 }, ME, FT.JOIN);
    void session.requestShred();
    await waitFor(() => expect(types(ws)).toContain(FT.PURGE_ACK));
    expect(types(ws)).not.toContain(FT.SHRED_REQUEST);
    ws.deliver(pong());
    await waitFor(() => expect(seen.wiped).toBe(1));
  });

  describe("asked by someone else", () => {
    async function asked() {
      const { session, seen, contentKey, machine } = await open();
      const bob = await other(session, contentKey);
      const ws = await join(session, [bob]);
      const request = await bob.machine.createRequest(toB64(ROOM), 0, 60_000);
      ws.deliver(await bob.frame(FT.SHRED_REQUEST, request));
      await waitFor(() => expect(seen.prompts).toHaveLength(1));
      return { session, seen, machine, bob, ws, request };
    }

    it("wipes after approving, once the server has the vote and the ack", async () => {
      const { session, seen, ws, request } = await asked();
      void session.respondToShred(request, "APPROVE");
      await waitFor(() => expect(types(ws)).toContain(FT.PING));
      expect(types(ws).slice(-3)).toEqual([FT.SHRED_VOTE, FT.PURGE_ACK, FT.PING]);
      expect(seen.wiped).toBe(0);
      ws.deliver(pong());
      await waitFor(() => expect(seen.wiped).toBe(1));
    });

    it("does not count an approval given while the connection is down, though it was the last one needed", async () => {
      const { session, seen, machine, ws, request } = await asked();
      ws.serverClose(1006);
      await session.respondToShred(request, "APPROVE");
      await settle();
      expect(seen.wiped).toBe(0);
      expect(seen.failed).toEqual(["answer-not-sent"]);
      expect(machine.state).toBe("IDLE");
    });

    it("does not count an approval whose connection drops while it is being sealed", async () => {
      const { session, seen, ws, request } = await asked();
      const answering = session.respondToShred(request, "APPROVE");
      ws.serverClose(1006);
      await answering;
      await settle();
      expect(seen.wiped).toBe(0);
      expect(seen.failed).toEqual(["answer-not-sent"]);
    });

    it("says so when the tab has joined again since it was asked, and its answer can no longer count", async () => {
      const { session, seen, bob, ws, request } = await asked();
      ws.serverClose(1006);
      await waitFor(() => expect(FakeWS.all).toHaveLength(2));
      await join(session, [bob], {}, new Uint8Array(16).fill(0x12));
      await session.respondToShred(request, "APPROVE");
      await settle();
      expect(seen.wiped).toBe(0);
      expect(seen.failed).toEqual(["vote-over"]);
    });
  });

  it("a vote of its own that is open when the connection drops wipes nothing, and finishes if the last answer comes after it is back", async () => {
    const { session, seen, contentKey, machine } = await open();
    const bob = await other(session, contentKey);
    const ws = await join(session, [bob]);
    await session.requestShred();
    // As it went out: without the roster this tab froze for itself.
    const { frozenRoster, ...request } = machine.currentRequest() as ShredRequest & { frozenRoster: unknown };
    void frozenRoster;
    ws.serverClose(1006);
    await settle();
    expect(seen.wiped).toBe(0);
    await waitFor(() => expect(FakeWS.all).toHaveLength(2));
    const back = await join(session, [bob], {}, new Uint8Array(16).fill(0x12));
    expect(await bob.machine.onRequestIncoming(request)).toBe(true);
    const vote = (await bob.machine.castMyVote(request.requestId, "APPROVE"))!;
    back.deliver(await bob.frame(FT.SHRED_VOTE, vote));
    await waitFor(() => expect(types(back)).toContain(FT.PURGE_ACK));
    back.deliver(pong());
    await waitFor(() => expect(seen.wiped).toBe(1));
  });
});

describe("what else is asked of the server", () => {
  it("is said not to have been asked when the tab isn't connected", async () => {
    const { session } = await open();
    const ws = await join(session);
    expect(session.extendExpiry()).toBe(true);
    expect(session.resyncNow()).toBe(true);
    ws.serverClose(1006);
    expect(session.extendExpiry()).toBe(false);
    expect(session.resyncNow()).toBe(false);
  });
});

describe("a room the server does not know when a tab that was in it comes back", () => {
  /// Joined once, disconnected, and refused on the way back in. Time is the
  /// test's own from the first refusal on.
  async function refusedOnReturn(code = 4001) {
    const opened = await open();
    const ws = await join(opened.session);
    opened.session.doc.ydoc.transact(() => opened.session.doc.text.insert(0, "the only copy"), "local");
    ws.serverClose(1006);
    await waitFor(() => expect(FakeWS.all).toHaveLength(2));
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "performance"] });
    refuse(code);
    return opened;
  }
  /// The server's answer to the newest socket's JOIN, and its close.
  function refuse(code = 4001) {
    const ws = lastWS();
    ws.open();
    ws.deliver(server(FT.ERROR, { code }));
    ws.serverClose(1006);
  }

  it("keeps its text and says it is waiting, asks again every 15 seconds and no more often, and gives up after a minute", async () => {
    const { session, seen } = await refusedOnReturn();
    expect(seen.unavailable).toEqual([]);
    expect(seen.awaited).toEqual([true]);
    for (let retry = 1; retry <= 4; retry++) {
      const before = FakeWS.all.length;
      await vi.advanceTimersByTimeAsync(14_900);
      expect(FakeWS.all).toHaveLength(before);
      await vi.advanceTimersByTimeAsync(3_000);
      expect(FakeWS.all).toHaveLength(before + 1);
      expect(seen.unavailable).toEqual([]);
      expect(session.doc.value).toBe("the only copy");
      refuse();
    }
    expect(seen.unavailable).toEqual([4001]);
    const total = FakeWS.all.length;
    await vi.advanceTimersByTimeAsync(120_000);
    expect(FakeWS.all).toHaveLength(total);
  });

  it("joins the room once someone has brought it back, with what was typed meanwhile, and starts a fresh minute another time", async () => {
    const { session, seen } = await refusedOnReturn();
    session.doc.ydoc.transact(() => session.doc.text.insert(0, "still typing, "), "local");
    await vi.advanceTimersByTimeAsync(20_000);
    expect(FakeWS.all).toHaveLength(3);
    vi.useRealTimers();
    const ws = await join(session, [], { log_id: "log-2" });
    expect(seen.awaited).toEqual([true, false]);
    expect(seen.unavailable).toEqual([]);
    await waitFor(() => expect(types(ws)).toContain(FT.DOC_UPDATE));
    expect(session.doc.value).toBe("still typing, the only copy");
    ws.serverClose(1006);
    await waitFor(() => expect(FakeWS.all).toHaveLength(4));
    refuse();
    expect(seen.awaited).toEqual([true, false, true]);
    expect(seen.unavailable).toEqual([]);
  });

  it("does not wait on the very first JOIN", async () => {
    const { seen } = await open();
    refuse();
    expect(seen.unavailable).toEqual([4001]);
    expect(seen.awaited).toEqual([]);
  });

  it("does not wait on any other refusal", async () => {
    for (const [code, unavailable] of [[4010, [4010]], [4011, [4011]], [4014, []], [4016, []]] as const) {
      FakeWS.all = [];
      const { seen } = await refusedOnReturn(code);
      expect(seen.awaited).toEqual([]);
      expect(seen.unavailable).toEqual(unavailable);
      await vi.advanceTimersByTimeAsync(120_000);
      expect(FakeWS.all).toHaveLength(2);
      vi.useRealTimers();
    }
  });

  it("does not wait once it has been told the room was purged", async () => {
    const { session, seen } = await open();
    const ws = await join(session);
    ws.deliver(server(FT.PURGE, { reason: "shred-consensus" }));
    ws.deliver(server(FT.ERROR, { code: 4001 }));
    ws.serverClose(1006);
    expect(seen.purges).toEqual(["shred-consensus"]);
    expect(seen.awaited).toEqual([]);
  });

  it("does not wait for a room this tab has just shredded, when only the answer was lost", async () => {
    const { session, seen } = await open();
    const ws = await join(session);
    void session.requestShred();
    await waitFor(() => expect(types(ws)).toContain(FT.PING));
    ws.serverClose(1006);
    await waitFor(() => expect(seen.failed).toEqual(["unconfirmed"]));
    await waitFor(() => expect(FakeWS.all).toHaveLength(2));
    refuse();
    expect(seen.awaited).toEqual([]);
    expect(seen.unavailable).toEqual([4001]);
  });

  it("makes no further attempt once the page is closed", async () => {
    const { session } = await refusedOnReturn();
    session.destroySession();
    const total = FakeWS.all.length;
    await vi.advanceTimersByTimeAsync(120_000);
    expect(FakeWS.all).toHaveLength(total);
  });
});

describe("an idle room's clock (audit A3)", () => {
  const idle = (secs: number) => ({ ttl: { kind: "idle-peers", secs } });
  /// A frame of `value` from the other member, as the relay delivers it.
  const edit = async (key: CryptoKey, index: number) => {
    const d = new Y.Doc();
    d.getText("content").insert(0, "still writing");
    const cipher = new FrameCipher(key, OTHER);
    const header = encodeHeader({ version: PROTOCOL_VERSION, frameType: FT.DOC_UPDATE, roomId: ROOM, epoch: 0, nonceSess: cipher.sess, flags: 0 });
    const at = new Uint8Array(8);
    new DataView(at.buffer).setBigUint64(0, BigInt(index));
    return concatBytes(header, OTHER, at, await cipher.encrypt(header, wrapWithLengthAndPad(Y.encodeStateAsUpdate(d))));
  };

  it("does not run while the tab is out of the room, and starts again when it is back", async () => {
    const { session, seen } = await open();
    await join(session, [], idle(1));
    lastWS().serverClose(1006);
    await sleep(1_700);
    expect(seen.wiped).toBe(0);
    await waitFor(() => expect(FakeWS.all.length).toBe(2));
    const ws = await join(session, [], idle(1), OTHER);
    await sleep(500);
    expect(types(ws)).not.toContain(FT.PING);
    await waitFor(() => expect(types(ws)).toContain(FT.PING));
    ws.deliver(pong());
    await waitFor(() => expect(seen.wiped).toBe(1));
  });

  it("keeps the text when the server does not answer the question it asks first", async () => {
    const { session, seen } = await open();
    const ws = await join(session, [], idle(1));
    await waitFor(() => expect(types(ws)).toContain(FT.PING));
    expect(seen.wiped).toBe(0);
    ws.serverClose(1006);
    await sleep(700);
    expect(seen.wiped).toBe(0);
  });

  it("keeps the text when an edit arrived just ahead of the answer", async () => {
    const { session, seen, contentKey } = await open();
    const ws = await join(session, [], idle(1));
    const f = await edit(contentKey, 0);
    await waitFor(() => expect(types(ws)).toContain(FT.PING));
    ws.deliver(f);
    ws.deliver(pong());
    await sleep(700);
    expect(session.doc.value).toBe("still writing");
    expect(seen.wiped).toBe(0);
  });

  it("starts again when the room takes an edit, however long ago it was written", async () => {
    for (const offline of [false, true]) {
      FakeWS.all = [];
      const { session, seen } = await open();
      let ws = await join(session, [], idle(1));
      if (offline) ws.serverClose(1006);
      session.doc.setInitialContent("written here");
      await session.doc.flush();
      if (offline) {
        await waitFor(() => expect(FakeWS.all.length).toBe(2));
        ws = await join(session, [], idle(1), OTHER);
      }
      await waitFor(() => expect(types(ws)).toContain(FT.DOC_UPDATE));
      await sleep(700);
      // Stored only now, when everyone else's clock starts again.
      ws.deliver(server(FT.DOC_ACK, { ok: true, index: 0 }));
      await sleep(600);
      expect(types(ws), String(offline)).not.toContain(FT.PING);
      await waitFor(() => expect(types(ws)).toContain(FT.PING));
      ws.deliver(pong());
      await waitFor(() => expect(seen.wiped).toBe(1));
    }
  });

  it("stops in a tab that was removed or left out, whenever that happens, and an absolute deadline does not", async () => {
    for (const how of ["removedFromRoom", "leftOutOfReRoot"]) {
      const stop = (s: Session) => (s as unknown as Record<string, () => void>)[how]();
      const { session, seen } = await open();
      await join(session, [], idle(1));
      stop(session);
      expect(seen.counting.at(-1), how).toBe("none");
      // While the join is still being worked through.
      const early = await open();
      const joining = join(early.session, [], idle(1)).catch(() => {});
      stop(early.session);
      const fixed = await open();
      await join(fixed.session, [], { ttl: { kind: "absolute", secs: 1 }, elapsed_secs: 1 });
      stop(fixed.session);
      await sleep(1_800);
      expect(seen.wiped, how).toBe(0);
      expect(early.seen.wiped, how).toBe(0);
      expect(fixed.seen.wiped, how).toBe(1);
      await joining;
    }
  }, 15_000);

  it("counts someone arriving, so two quiet tabs end together", async () => {
    const { session, seen, contentKey } = await open();
    const ws = await join(session, [], idle(1));
    await sleep(700);
    ws.deliver(server(FT.PEER_JOIN, (await other(session, contentKey)).entry));
    await sleep(600);
    expect(types(ws)).not.toContain(FT.PING);
    expect(seen.wiped).toBe(0);
  });

  it("ends with the session, so a deadline cannot take away the page that came after it", async () => {
    const { session, seen } = await open();
    await join(session, [], { ttl: { kind: "absolute", secs: 1 }, elapsed_secs: 1 });
    session.destroySession();
    await sleep(1_300);
    expect(seen.wiped).toBe(0);
  });
});

describe("a removal or link change in the first minute after a restart (audit A5)", () => {
  const waits = (secs: unknown) => ({ removal_wait_secs: secs });

  it("is refused here, before anyone is asked", async () => {
    const { session } = await open();
    const ws = await join(session, [], waits(42));
    expect(await session.proposeEviction(null)).toBe("just-restarted");
    expect(types(ws)).not.toContain(FT.EVICT_REQUEST);
  });

  it("goes ahead after the wait, and when the server names none or something that is not a wait", async () => {
    for (const secs of [undefined, 0, -5, "60", null, {}]) {
      const { session } = await open();
      await join(session, [], waits(secs));
      expect(await session.proposeEviction(null), String(secs)).not.toBe("just-restarted");
    }
    const { session } = await open();
    await join(session, [], waits(0.3));
    expect(await session.proposeEviction(null)).toBe("just-restarted");
    await sleep(320);
    expect(await session.proposeEviction(null)).not.toBe("just-restarted");
  });

  it("does not believe a server that says more than a minute", async () => {
    const { session } = await open();
    await join(session, [], waits(1e12));
    const now = performance.now();
    const clock = vi.spyOn(performance, "now").mockReturnValue(now + 60_001);
    try {
      expect(await session.proposeEviction(null)).not.toBe("just-restarted");
    } finally {
      clock.mockRestore();
    }
  });
});

describe("what the page is told while the room does not have this tab's edits (audit A1, A8)", () => {
  const small = { limits: { max_frame_bytes: 4096, frames_per_sec: 1000, bytes_per_sec: 1 << 24 } };
  const write = async (s: Session, t: string) => {
    s.doc.setInitialContent(t);
    await s.doc.flush();
  };
  const docs = (ws: FakeWS) => types(ws).filter((t) => t === FT.DOC_UPDATE).length;
  const nthDoc = (ws: FakeWS, n: number) => waitFor(() => expect(docs(ws)).toBe(n));
  const ack = (ws: FakeWS, ok: boolean) => ws.deliver(server(FT.DOC_ACK, ok ? { ok, index: 0 } : { ok }));
  const soon = (s: Session, repairMs: number) =>
    Object.assign((s.socket as unknown as { opts: object }).opts, { repairMs, splitRepairMs: repairMs });

  it("says it from the refusal, again only once more is written, and takes it back once the room has everything", async () => {
    const { session, seen } = await open();
    const ws = await join(session);
    soon(session, 60);
    await write(session, "one");
    await nthDoc(ws, 1);
    // Its ERROR 4004 was lost: the server's queue for this tab was full.
    ack(ws, false);
    expect(seen.pressure).toEqual([UNSENT_TEXT.trying]);
    expect(seen.tempers.at(-1)).toBe("WATCH");
    await nthDoc(ws, 2);
    ack(ws, false);
    expect(seen.pressure).toHaveLength(1);
    await write(session, "two");
    await nthDoc(ws, 3);
    ack(ws, false);
    expect(seen.pressure).toEqual([UNSENT_TEXT.trying, UNSENT_TEXT.trying]);
    // Still true in the next connection, where the room is joined again.
    ws.serverClose(1006);
    await waitFor(() => expect(FakeWS.all.length).toBe(2));
    const back = await join(session, [], {}, OTHER);
    expect(seen.tempers.at(-1)).toBe("WATCH");
    await nthDoc(back, 1);
    ack(back, true);
    expect(seen.pressure.at(-1)).toBeNull();
    expect(seen.tempers.at(-1)).toBe("SECURE");
  });

  it("does not say it for an edit that was refused, sent again on a new connection and stored", async () => {
    const { session, seen } = await open();
    const ws = await join(session);
    await write(session, "one");
    await nthDoc(ws, 1);
    ws.deliver(server(FT.ERROR, { code: 4004 }));
    ws.serverClose(1006);
    await waitFor(() => expect(FakeWS.all.length).toBe(2));
    const back = await join(session, [], {}, OTHER);
    await nthDoc(back, 1);
    ack(back, true);
    expect(seen.pressure).toEqual([]);
    expect(seen.tempers.at(-1)).toBe("SECURE");
  });

  it("does not say in a tab that has stopped that it goes on trying", async () => {
    for (const code of [4014, 4016, 4017]) {
      FakeWS.all = [];
      const { session, seen } = await open();
      const ws = await join(session);
      await write(session, "one");
      await nthDoc(ws, 1);
      ack(ws, false);
      ws.deliver(server(FT.ERROR, { code }));
      ws.serverClose(code);
      expect(seen.pressure, String(code)).toEqual([UNSENT_TEXT.trying, null]);
      expect(seen.tempers.at(-1), String(code)).toBe("COLD");
      expect(seen.tempers.slice(seen.tempers.indexOf("WATCH")), String(code)).not.toContain("SECURE");
    }
  });

  it("does not say that editing still works while it does not", async () => {
    const { session, seen } = await open();
    const ws = await join(session, [], small);
    for (let i = 1; i <= 2; i++) {
      await write(session, String(i).repeat(2500));
      await nthDoc(ws, i);
      ack(ws, true);
    }
    await write(session, "refused");
    await nthDoc(ws, 3);
    ack(ws, false);
    const s = session as unknown as { internals: { joinPerfMs: number }; trySnapshot(force: boolean): void };
    s.internals.joinPerfMs = -1e9;
    s.trySnapshot(true);
    await settle();
    expect(seen.pressure).toEqual([UNSENT_TEXT.trying]);
  });

  it("says of something too large that it waits longer, and does send it again, in a new connection too", async () => {
    const { session, seen } = await open();
    const ws = await join(session, [], small);
    soon(session, 30);
    await write(session, "P".repeat(6000));
    for (let n = 2; n <= 8; n += 2) {
      await nthDoc(ws, n);
      ack(ws, false);
      ack(ws, false);
    }
    expect(new Set(seen.pressure)).toEqual(new Set([UNSENT_TEXT["too-large"]]));
    ws.serverClose(1006);
    await waitFor(() => expect(FakeWS.all.length).toBe(2));
    const back = await join(session, [], small, OTHER);
    await nthDoc(back, 2);
    ack(back, true);
    ack(back, true);
    expect(seen.pressure.at(-1)).toBeNull();
  });

  it("says that the room is full of people, until it gets in", async () => {
    const { session, seen } = await open();
    const ws = lastWS();
    ws.open();
    ws.deliver(server(FT.ERROR, { code: 4003 }));
    ws.serverClose(4003);
    expect(seen.refused.at(-1)).toContain("This room is full: as many people as it can hold");
    expect(seen.unavailable).toEqual([]);
    await waitFor(() => expect(FakeWS.all.length).toBe(2));
    await join(session);
    expect(seen.refused.at(-1)).toBeNull();
  });

  it("stops saying that once something else keeps it out", async () => {
    for (const end of [4001, 4014, 1006]) {
      FakeWS.all = [];
      const { session, seen } = await open();
      (await join(session)).serverClose(1006);
      await waitFor(() => expect(FakeWS.all.length).toBe(2));
      const full = lastWS();
      full.open();
      // The close alone says it too, should the ERROR be lost.
      full.serverClose(4003);
      expect(seen.refused.at(-1), String(end)).toContain("This room is full");
      await waitFor(() => expect(FakeWS.all.length).toBe(3));
      const next = lastWS();
      next.open();
      if (end !== 1006) next.deliver(server(FT.ERROR, { code: end }));
      if (end !== 1006) expect(seen.refused.at(-1), String(end)).toBeNull();
      next.serverClose(end);
      expect(seen.refused.at(-1), String(end)).toBeNull();
    }
  });

  it("does not call an offline copy different after a resync it could not ask for", async () => {
    const { session, seen } = await open();
    const ws = await join(session);
    const s = session as unknown as { awareness: object; ownHash: string; lastDocChangeAt: number; repairAttemptedAt: number; evaluateDivergence(): void };
    s.awareness = { foreignHashCounts: () => new Map([["other", 2]]), dispose() {}, broadcastCursor: async () => {} };
    s.ownHash = "mine";
    s.lastDocChangeAt = 0;
    s.repairAttemptedAt = 1;
    ws.serverClose(1006);
    s.evaluateDivergence();
    expect(seen.diverged).toEqual([]);
    // Back in the room it asks again before it says anything.
    await waitFor(() => expect(FakeWS.all.length).toBe(2));
    await join(session, [], {}, OTHER);
    s.lastDocChangeAt = 0;
    s.evaluateDivergence();
    expect(seen.diverged).toEqual([]);
    expect(s.repairAttemptedAt).toBeGreaterThan(1);
  });
});

describe("two joins close together", () => {
  it("the later JOIN_ACK counts, however long the earlier one takes", async () => {
    const { session, seen } = await open();
    const s = session as unknown as { decryptConfigBlob(b: string): Promise<unknown>; expiry: { kind: string; windowMs: number }; sealed: { level: string } };
    const cfg = (secs: number, level: string) => ({ ttl: { kind: "idle-peers", secs }, level, ceilingOptout: false });
    let release: (v: unknown) => void = () => {};
    s.decryptConfigBlob = (b) => (b === "slow" ? new Promise((r) => (release = r)) : Promise.resolve(cfg(9_000, "everyday")));
    const slow = lastWS();
    void join(session, [], { ttl: { kind: "idle-peers", secs: 5_000 }, config_blob: "slow" }).catch(() => {});
    await sleep(20);
    slow.serverClose(1006);
    await waitFor(() => expect(FakeWS.all.length).toBe(2));
    const ws = await join(session, [], { ttl: { kind: "idle-peers", secs: 9_000 }, config_blob: "quick" }, OTHER);
    const syncs = types(ws).filter((t) => t === FT.DOC_SYNC_REQ).length;
    release(cfg(5_000, "highest"));
    await settle();
    expect(s.expiry.windowMs).toBe(9_000_000);
    expect(s.sealed.level).toBe("everyday");
    expect(session.securityLevel).toBe("everyday");
    expect(types(ws).filter((t) => t === FT.DOC_SYNC_REQ)).toHaveLength(syncs);
    expect(seen.tempers.filter((t) => t === "SECURE")).toHaveLength(1);
  });

  it("someone who left before the overtaken one is still counted as gone", async () => {
    const { session, contentKey } = await open();
    const bob = await other(session, contentKey);
    await join(session, [bob]);
    const s = session as unknown as { decryptConfigBlob(b: string): Promise<unknown>; coordinator: { memberLeft(e: RosterEntry): void } };
    const left: string[] = [];
    const real = s.coordinator.memberLeft.bind(s.coordinator);
    s.coordinator.memberLeft = (e) => {
      left.push(toB64(e.pubkey!));
      real(e);
    };
    s.decryptConfigBlob = (b) => (b === "slow" ? new Promise(() => {}) : Promise.resolve(null));
    lastWS().serverClose(1006);
    await waitFor(() => expect(FakeWS.all.length).toBe(2));
    void join(session, [], { config_blob: "slow" }, OTHER).catch(() => {});
    await sleep(20);
    lastWS().serverClose(1006);
    await waitFor(() => expect(FakeWS.all.length).toBe(3));
    await join(session, [], {}, new Uint8Array(16).fill(0x33));
    expect(left).toEqual([bob.entry.pubkey]);
  });

  it("does not say the room is secure once the connection has gone again", async () => {
    const { session, seen } = await open();
    void join(session).catch(() => {});
    lastWS().serverClose(1006);
    await settle();
    expect(seen.tempers.at(-1)).toBe("COLD");
  });
});
