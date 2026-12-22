import * as Y from "yjs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { generateIdentity, signPayload, type Identity } from "./crypto/identity";
import { generateKx, kxStatement } from "./crypto/kx";
import { wrapWithLengthAndPad } from "./doc/ydoc";
import type { EvictDeps } from "./evict/coordinator";
import { encodeCommit } from "./evict/frame";
import { deriveReRoot, newLinkWayIn, newPassWayIn, type WayIn } from "./evict/reroot";
import type { Keyring } from "./epoch/keyring";
import { EPOCH_OVERLAP_MS, LEAVE_GRACE_MS, ROTATOR_FALLBACK_MS } from "./epoch/rotation";
import { KEY_STATUS_TEXT, keyStatusText, Session, type SessionConfig, type SessionEvents } from "./session";
import { encodeHeader, FT, PROTOCOL_VERSION } from "./transport/frame";
import { toB64, type JoinAck, type SocketEvents } from "./transport/socket";

/// What Session.create hands the socket, and what the session asks of it.
/// Everything else Session.create builds is real: the epoch coordinator, the
/// evict coordinator, the keyring, the document and the shred machine.
interface FakeSocket {
  events: SocketEvents;
  opts: { authKey: Uint8Array; roomId: Uint8Array };
  calls: string[];
  evictSent: number[];
  epochKeys: Uint8Array[];
}

const fake = vi.hoisted(() => ({ last: null as unknown }));

vi.mock("./transport/socket", async (importOriginal) => {
  const real = await importOriginal<typeof import("./transport/socket")>();
  const frame = await import("./transport/frame");
  class RunaSocket {
    events: SocketEvents;
    calls: string[] = [];
    evictSent: number[] = [];
    epochKeys: Uint8Array[] = [];
    isAwaitingKeys = false;
    constructor(readonly opts: { authKey: Uint8Array; roomId: Uint8Array; events: SocketEvents }) {
      this.events = opts.events;
      fake.last = this;
    }
    connect = () => Promise.resolve();
    stopReconnecting = () => void this.calls.push("stopReconnecting");
    close = () => void this.calls.push("close");
    dropKeys = () => void this.calls.push("dropKeys");
    replaceAuthKey = (k: Uint8Array) => {
      this.calls.push("replaceAuthKey");
      this.opts.authKey = k;
    };
    adoptEpoch = (e: number) => void this.calls.push(`adoptEpoch ${e}`);
    reconnectNow = () => void this.calls.push("reconnectNow");
    resume = () => void this.calls.push("resume");
    heldRestartTicket = () => null;
    dropRestartTicket = () => {};
    sendSyncRequest = () => {};
    takeMissedAhead = () => false;
    sendUpdate = async () => {};
    sendSnapshot = async () => {};
    sendAwareness = async () => {};
    hasQueued = false;
    setSteady = (min: number | null) => void this.calls.push(`setSteady ${min}`);
    /// Stands for a socket whose frame always goes out at the tick.
    sendQueuedOne = async () => {
      this.calls.push("sendQueuedOne");
      return true;
    };
    isConnected = true;
    serverHasRead = async () => true;
    sendShredFrame = async () => true;
    sendEvictFrame = async (ft: number) => {
      this.evictSent.push(ft);
      return true;
    };
    sendSigned = () => true;
    sendEpochKey = (h: Uint8Array) => {
      this.epochKeys.push(h);
      return true;
    };
    frameHeader = (frameType: number, epoch: number) =>
      frame.encodeHeader({ version: frame.PROTOCOL_VERSION, frameType, roomId: this.opts.roomId, epoch, nonceSess: new Uint8Array(4), flags: 0 });
    epochKeyHeader = (epoch: number) => this.frameHeader(frame.FT.EPOCH_KEY, epoch);
    readyForSnapshot = () => false;
    replaceBacklogWith = () => {};
    sendPurgeAck = () => true;
    sendTtlExtend = () => true;
  }
  return { ...real, RunaSocket };
});

// Argon2id, held where a test needs to act while it runs.
vi.mock("./evict/reroot", async (importOriginal) => {
  const real = await importOriginal<typeof import("./evict/reroot")>();
  return { ...real, newPassWayIn: vi.fn(real.newPassWayIn) };
});

const ROOM_HEX = "07".repeat(16);
const ROOM = new Uint8Array(16).fill(7);
const ME = new Uint8Array(16).fill(0x11);

interface Member {
  peerId: Uint8Array;
  identity: Identity;
  kxPub: Uint8Array;
  kxSig: Uint8Array;
  seq: number;
}

async function member(n: number, seq: number): Promise<Member> {
  const identity = await generateIdentity();
  const kx = await generateKx();
  const kxSig = await signPayload(identity, kxStatement(ROOM, kx.publicKeyRaw));
  return { peerId: new Uint8Array(16).fill(n), identity, kxPub: kx.publicKeyRaw, kxSig, seq };
}

function wire(m: Member) {
  return {
    peer_id: toB64(m.peerId),
    pubkey: toB64(m.identity.publicKeyRaw),
    kx_pubkey: toB64(m.kxPub),
    kx_sig: toB64(m.kxSig),
    joined_at_seq: m.seq,
  };
}

function recorder() {
  const seen = {
    removed: 0,
    reload: 0,
    unavailable: 0,
    tempers: [] as string[],
    ignored: [] as string[],
    states: [] as [string, string | undefined][],
    keyStatus: [] as [string | null, boolean][],
    leftOut: 0,
    order: [] as string[],
  };
  const events: SessionEvents = {
    onJoinAck: () => {},
    onPeersChanged: () => {},
    onTemper: (t) => void seen.tempers.push(t),
    onShredPrompt: () => {},
    onShredState: () => {},
    onPurge: () => {},
    onCountdown: () => {},
    onTtlMismatch: () => {},
    onShredRejected: () => {},
    onHistoryPressure: () => {},
    onDivergence: () => {},
    onRoomUnavailable: () => void (seen.unavailable += 1),
    onReloadRequired: () => void (seen.reload += 1),
    onServerRestart: () => {},
    onConnectionRefused: () => {},
    onKeyStatus: (m, a) => void seen.keyStatus.push([m, a]),
    onEvictState: (st, reason) => {
      seen.states.push([st, reason]);
      seen.order.push(`state ${st}`);
    },
    onLeftOut: () => {
      seen.leftOut += 1;
      seen.order.push("leftOut");
    },
    onEvictIgnored: (r) => void seen.ignored.push(r),
    onRemoved: () => {
      seen.removed += 1;
    },
  };
  return { events, seen };
}

const sessions: Session[] = [];

afterEach(() => {
  for (const s of sessions.splice(0)) s.destroySession();
  vi.useRealTimers();
});

/// A session joined to a room of this tab (seq 1), `a` (seq 2) and `b` (seq 3).
async function joined(opts: { wayKind?: "link" | "pass"; restoreRoom?: SessionConfig["restoreRoom"] } = {}) {
  const contentKey = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(9), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  const chainKey = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(8), "HKDF", false, ["deriveBits", "deriveKey"]);
  const { events, seen } = recorder();
  const session = await Session.create(
    {
      url: "wss://relay.invalid/socket",
      roomIdHex: ROOM_HEX,
      authKey: new Uint8Array(32).fill(1),
      contentKey,
      chainKey,
      wayKind: opts.wayKind ?? "link",
      restoreRoom: opts.restoreRoom,
    },
    events,
  );
  sessions.push(session);
  const socket = fake.last as FakeSocket;
  const a = await member(0x22, 2);
  const b = await member(0x33, 3);
  const me = { peer_id: toB64(ME), pubkey: toB64(session.identity.publicKeyRaw), joined_at_seq: 1 };
  const ack = (roster: unknown[]) =>
    ({
      peer_id: toB64(ME),
      epoch: 0,
      root_epoch: 0,
      log_len: 0,
      base_index: 0,
      has_snapshot: false,
      ttl: { kind: "none", secs: 0 },
      ceiling_optout: false,
      roster,
      indexed: true,
      log_id: "log-1",
    }) as unknown as JoinAck;
  const join = (roster: unknown[], peerId = ME) =>
    (socket.events.onJoinAck as unknown as (a: JoinAck) => Promise<void>)({ ...ack(roster), peer_id: toB64(peerId) });
  await join([me, wire(a), wire(b)]);
  const evictDeps = (session.evict as unknown as { d: EvictDeps }).d;
  const keyring = (session as unknown as { keyring: Keyring }).keyring;
  return { session, socket, seen, a, b, me, join, evictDeps, keyring };
}

/// Re-roots the real keyring to `root` on the epoch queue, as a commit does.
async function reRoot(session: Session, keyring: Keyring, evictDeps: EvictDeps, root = 1): Promise<void> {
  const way = newLinkWayIn();
  const keys = await deriveReRoot(way);
  await session.coordinator.exclusive(async () => {
    const ok = await keyring.reroot(root, keys.contentKey, keys.chainKey);
    if (!ok) throw new Error("re-root refused");
    evictDeps.applyReRoot({ root, way, keys, target: null, targetKey: null, handedTo: [], listed: [] });
  });
}

const waitFor = (check: () => void) => vi.waitFor(check, { timeout: 3000, interval: 5 });

/// A wrapped Yjs update, as a snapshot carries one.
const snapshotBlob = () => wrapWithLengthAndPad(Y.encodeStateAsUpdate(new Y.Doc()));

describe("Session.create wiring: a page older than the server", () => {
  it("on ERROR 4016 stops reconnecting and asks for a reload once, keeping its text and its keys", async () => {
    const { socket, seen } = await joined();
    socket.events.onError(4016);
    socket.events.onError(4016);
    expect(seen.reload).toBe(1);
    expect(socket.calls.filter((c) => c === "stopReconnecting")).toHaveLength(1);
    expect(socket.calls).not.toContain("dropKeys");
    expect(socket.calls).not.toContain("close");
    expect(seen.removed).toBe(0);
    expect(seen.unavailable).toBe(0);
  });
});

describe("Session.create wiring: removal (amendment K)", () => {
  it("ends the tab on ERROR 4014: it stops reconnecting and says so once, with no other warning", async () => {
    const { socket, seen } = await joined();
    socket.events.onError(4014);
    socket.events.onError(4014);
    expect(seen.removed).toBe(1);
    expect(socket.calls.filter((c) => c === "stopReconnecting")).toHaveLength(1);
    expect(seen.tempers).not.toContain("WATCH");
  });

  it("ends the tab the same way when the evict coordinator finds this tab named in a commit", async () => {
    const { socket, seen, evictDeps } = await joined();
    evictDeps.removed();
    // The dep does the work itself, before any 4014 arrives.
    expect(seen.removed).toBe(1);
    expect(socket.calls.filter((c) => c === "stopReconnecting")).toHaveLength(1);
    socket.events.onError(4014);
    expect(seen.removed).toBe(1);
    expect(socket.calls.filter((c) => c === "stopReconnecting")).toHaveLength(1);
  });

  it("does not ask the room after Argon2id when the tab was removed while it ran", async () => {
    const { session, socket } = await joined({ wayKind: "pass" });
    let finish: (w: WayIn) => void = () => {};
    vi.mocked(newPassWayIn).mockImplementationOnce(() => new Promise<WayIn>((res) => (finish = res)));
    const proposing = session.proposeEviction(null, "violet harbour copper lantern quartz ninety");
    await Promise.resolve();
    socket.events.onError(4014);
    const way = { ...newLinkWayIn(), kind: "pass" as const, phrase: "violet harbour copper lantern quartz ninety" };
    finish(way);
    expect(await proposing).toBe("failed");
    expect(socket.evictSent).toEqual([]);
    expect(way.secret.every((x) => x === 0)).toBe(true);
  });
});

describe("Session.create wiring: eviction frames and votes", () => {
  it("hands EVICT frames to the evict coordinator, which passes a refusal on as a request ignored", async () => {
    const { socket, seen, a } = await joined();
    socket.events.onEvictFrame?.(FT.EVICT_REQUEST, a.peerId, new Uint8Array([1, 2, 3]));
    await waitFor(() => expect(seen.ignored).toEqual(["malformed"]));
  });

  it("hands EVICT_COMMIT frames to the evict coordinator, which shows a bad one as a refused key change", async () => {
    const { socket, seen, a } = await joined();
    socket.events.onEvictCommit?.(new Uint8Array(3), 0, a.peerId, new Uint8Array(3));
    await waitFor(() => expect(seen.keyStatus).toContainEqual([KEY_STATUS_TEXT.refused, true]));
  });

  it("fails an open vote as voter-left when a voter leaves", async () => {
    const { session, socket, seen, a } = await joined();
    expect(await session.proposeEviction(null)).toBeNull();
    expect(session.evict.isOpen()).toBe(true);
    socket.events.onPeerLeave(a.peerId);
    await waitFor(() => expect(seen.states).toContainEqual(["FAILED", "voter-left"]));
  });

  it("fails an open vote as voter-left when a voter left while this tab was away", async () => {
    const { session, seen, me, b, join } = await joined();
    expect(await session.proposeEviction(null)).toBeNull();
    // Back after a reconnect: `a` is gone, and no PEER_LEAVE said so.
    await join([me, wire(b)]);
    await waitFor(() => expect(seen.states).toContainEqual(["FAILED", "voter-left"]));
  });

  it("ends its own open vote when it joins again under a new peer id (review M-2)", async () => {
    const { session, seen, a, b, join } = await joined();
    expect(await session.proposeEviction(null)).toBeNull();
    expect(session.evict.isOpen()).toBe(true);
    const again = new Uint8Array(16).fill(0x12);
    await join([{ peer_id: toB64(again), pubkey: toB64(session.identity.publicKeyRaw), joined_at_seq: 4 }, wire(a), wire(b)], again);
    await waitFor(() => expect(seen.states).toContainEqual(["FAILED", "proposer-left"]));
    expect(session.evict.isOpen()).toBe(false);
  });

  it("holds a due key step while a vote is open, and sends it once the vote has ended without a commit", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { session, socket, b } = await joined();
    // `b` leaves before the vote, so the vote stays open while the step falls due.
    socket.events.onPeerLeave(b.peerId);
    expect(await session.proposeEviction(null)).toBeNull();
    vi.setSystemTime(Date.now() + LEAVE_GRACE_MS + ROTATOR_FALLBACK_MS * 3);
    await session.coordinator.tick();
    await session.coordinator.tick();
    expect(socket.epochKeys).toHaveLength(0);
    await session.cancelEviction();
    expect(session.evict.isOpen()).toBe(false);
    await session.coordinator.tick();
    await waitFor(() => expect(socket.epochKeys).toHaveLength(1));
  });

  it("has the evict coordinator look at a commit it sent again whenever a key step is adopted", async () => {
    const { session } = await joined();
    const stepped = vi.spyOn(session.evict, "stepped");
    session.keysAdopted(1);
    expect(stepped).toHaveBeenCalledTimes(1);
  });

  it("says hello once a wait for keys ends, and not on an ordinary step (audit J3)", async () => {
    const { session, socket } = await joined();
    const announce = vi.spyOn(session, "announcePresence");
    session.keysAdopted(1);
    expect(announce).not.toHaveBeenCalled();
    const s = socket as unknown as { isAwaitingKeys: boolean; adoptEpoch: (e: number) => void };
    s.isAwaitingKeys = true;
    s.adoptEpoch = () => {
      s.isAwaitingKeys = false;
    };
    session.keysAdopted(2);
    expect(announce).toHaveBeenCalledTimes(1);
  });

  it("says hello after a JOIN_ACK that finds the tab already holding the keys, and not while it waits for them (audit J3)", async () => {
    const { session, socket, join, me, a, b } = await joined();
    const announce = vi.spyOn(session, "announcePresence");
    await join([me, wire(a), wire(b)]);
    expect(announce).toHaveBeenCalledTimes(1);
    (socket as unknown as { isAwaitingKeys: boolean }).isAwaitingKeys = true;
    await join([me, wire(a), wire(b)]);
    expect(announce).toHaveBeenCalledTimes(1);
  });

  it("tells the epoch coordinator which epoch a member's frame opened under (audit J3)", async () => {
    const { session, socket, a } = await joined();
    const reads = vi.spyOn(session.coordinator, "memberReads");
    (socket.events as unknown as { onOpened: (s: Uint8Array, e: number) => void }).onOpened(a.peerId, 3);
    expect(reads).toHaveBeenCalledWith(a.peerId, 3);
  });

  it("says in a shared room that its passphrase changed when the tab was left out", async () => {
    const { seen, evictDeps } = await joined({ wayKind: "pass" });
    evictDeps.leftOut();
    const [text, alarming] = seen.keyStatus.at(-1)!;
    expect(text).toMatch(/passphrase changed/);
    expect(text).not.toMatch(/\blink\b/);
    expect(alarming).toBe(false);
  });
});

describe("Session.create wiring: a tab left out of a re-root (amendment K)", () => {
  // The evict coordinator has two routes to "left out", and the page must
  // hear the same thing from both.
  it("tells the page once when a member's commit names an epoch this tab has not reached", async () => {
    const { seen, evictDeps } = await joined();
    // The later-epoch route calls only the leftOut dep.
    evictDeps.leftOut();
    evictDeps.leftOut();
    expect(seen.leftOut).toBe(1);
    expect(seen.states).toEqual([]);
    expect(seen.keyStatus.at(-1)?.[0]).toMatch(/link changed, and this tab was not given the new one/);
  });

  it("tells the page once when this tab holds no wrap it can use in a commit it can place", async () => {
    const { seen, evictDeps } = await joined();
    // The route through leftOutOfCommit: FAILED with left-out, then leftOut.
    evictDeps.state("FAILED", "left-out");
    evictDeps.leftOut();
    expect(seen.leftOut).toBe(1);
    expect(seen.order).toEqual(["state FAILED", "leftOut"]);
  });

  it("tells the page on a FAILED left-out alone, and not for any other failure", async () => {
    const { seen, evictDeps } = await joined();
    evictDeps.state("FAILED", "root-moved");
    expect(seen.leftOut).toBe(0);
    evictDeps.state("FAILED", "left-out");
    expect(seen.leftOut).toBe(1);
  });

  it("is not brought back by a later re-root: it stays left out and is not told again", async () => {
    const { session, socket, seen, evictDeps, keyring } = await joined();
    evictDeps.leftOut();
    await reRoot(session, keyring, evictDeps);
    evictDeps.leftOut();
    expect(seen.leftOut).toBe(1);
    expect(socket.calls.filter((c) => c === "stopReconnecting")).toHaveLength(1);
  });

  it("does not stop telling the page when the page's callback throws", async () => {
    const { session, evictDeps } = await joined();
    let calls = 0;
    (session as unknown as { events: SessionEvents }).events.onLeftOut = () => {
      calls += 1;
      throw new Error("page callback threw");
    };
    expect(() => evictDeps.leftOut()).not.toThrow();
    expect(() => evictDeps.state("FAILED", "left-out")).not.toThrow();
    expect(calls).toBe(1);
  });
});

describe("Session.create wiring: a left-out tab stops (amendment K)", () => {
  it("says so once and keeps its text when the server closes it with 4017 (audit SC-3)", async () => {
    const { session, socket, seen } = await joined();
    session.doc.setInitialContent("what this tab holds");
    socket.events.onError(4017);
    socket.events.onError(4017);
    expect(seen.leftOut).toBe(1);
    expect(seen.keyStatus.at(-1)).toEqual([keyStatusText("link")["left-out"], false]);
    expect(socket.calls.filter((c) => c === "stopReconnecting")).toHaveLength(1);
    expect([seen.removed, seen.unavailable]).toEqual([0, 0]);
    expect(session.awaitRoom()).toBe(false);
    expect(session.doc.value).toBe("what this tab holds");
  });

  /// A commit `a` signed for an epoch this tab has not reached: the evict
  /// coordinator's later-epoch route to "left out".
  async function laterCommit(a: { peerId: Uint8Array; identity: Identity }) {
    const h = encodeHeader({ version: PROTOCOL_VERSION, frameType: FT.EVICT_COMMIT, roomId: ROOM, epoch: 3, nonceSess: new Uint8Array(4), flags: 0 });
    const body = await encodeCommit(
      h,
      {
        requestId: new Uint8Array(16).fill(0x41),
        target: null,
        targetKeyDigest: null,
        verifier: new Uint8Array(32).fill(0x42),
        opening: new Uint8Array(32).fill(0x44),
        salt: new Uint8Array(16).fill(0x43),
        config: new Uint8Array(40),
        votes: [{ voter: a.peerId, sig: new Uint8Array(64).fill(1) }],
      },
      { root: 4, sender: a.peerId, confirm: new Uint8Array(16), wraps: [] },
      a.identity,
    );
    return { h, body };
  }

  it("stops its socket once, and does not reconnect, when a member's commit names an epoch it has not reached", async () => {
    const { socket, seen, a } = await joined();
    const { h, body } = await laterCommit(a);
    socket.events.onEvictCommit?.(h, 3, a.peerId, body);
    await waitFor(() => expect(seen.leftOut).toBe(1));
    expect(socket.calls.filter((c) => c === "stopReconnecting")).toHaveLength(1);
    socket.events.onEvictCommit?.(h, 3, a.peerId, body);
    await new Promise((r) => setTimeout(r, 50));
    expect(seen.leftOut).toBe(1);
    expect(socket.calls.filter((c) => c === "stopReconnecting")).toHaveLength(1);
    expect(socket.calls).not.toContain("resume");
    expect(socket.calls).not.toContain("reconnectNow");
    const [text, alarming] = seen.keyStatus.at(-1)!;
    expect(text).toMatch(/link changed, and this tab was not given the new one/);
    expect(alarming).toBe(false);
  });

  it("stops its socket once when the evict coordinator fails its vote as left out", async () => {
    const { socket, seen, evictDeps } = await joined();
    evictDeps.state("FAILED", "left-out");
    evictDeps.leftOut();
    expect(seen.leftOut).toBe(1);
    expect(socket.calls.filter((c) => c === "stopReconnecting")).toHaveLength(1);
  });

  it("refuses to propose once left out, and sends nothing", async () => {
    const { session, socket, evictDeps } = await joined();
    evictDeps.leftOut();
    expect(await session.proposeEviction(null)).toBe("failed");
    expect(socket.evictSent).toEqual([]);
  });

  it("refuses to propose when it was left out while Argon2id ran", async () => {
    const { session, socket, evictDeps } = await joined({ wayKind: "pass" });
    let finish: (w: WayIn) => void = () => {};
    vi.mocked(newPassWayIn).mockImplementationOnce(() => new Promise<WayIn>((res) => (finish = res)));
    const proposing = session.proposeEviction(null, "violet harbour copper lantern quartz ninety");
    await Promise.resolve();
    evictDeps.leftOut();
    const way = { ...newLinkWayIn(), kind: "pass" as const, phrase: "violet harbour copper lantern quartz ninety" };
    finish(way);
    expect(await proposing).toBe("failed");
    expect(socket.evictSent).toEqual([]);
    expect(way.secret.every((x) => x === 0)).toBe(true);
  });

  it("hands the socket the way to present a restart ticket before it joins (audit S6)", async () => {
    const restoreRoom = async () => "restored" as const;
    const { socket } = await joined({ restoreRoom });
    expect((socket.opts as unknown as { presentTicket?: unknown }).presentTicket).toBe(restoreRoom);
  });

  it("is not brought back by a restart carry-over", async () => {
    let restores = 0;
    const restoreRoom = async () => {
      restores += 1;
      return "restored" as const;
    };
    // A tab that was not left out carries over: the control.
    const control = await joined({ restoreRoom });
    (control.socket as unknown as { heldRestartTicket: () => unknown }).heldRestartTicket = () => ({ ticket: "t", at: Date.now() });
    expect(control.session.carryOver()).toBe(true);
    await waitFor(() => expect(control.socket.calls).toContain("resume"));
    const before = restores;
    const { session, socket, evictDeps } = await joined({ restoreRoom });
    (socket as unknown as { heldRestartTicket: () => unknown }).heldRestartTicket = () => ({ ticket: "t", at: Date.now() });
    evictDeps.leftOut();
    expect(session.carryOver()).toBe(false);
    await new Promise((r) => setTimeout(r, 50));
    expect(restores).toBe(before);
    expect(socket.calls).not.toContain("resume");
  });
});

describe("Session.create wiring: the end of the evict coordinator", () => {
  it("is ended when the keys are dropped: an open vote's way in goes, and no frame is taken after", async () => {
    const { session, socket, seen, a } = await joined();
    expect(await session.proposeEviction(null)).toBeNull();
    session.dropKeys();
    expect(session.evict.isOpen()).toBe(false);
    socket.events.onEvictFrame?.(FT.EVICT_REQUEST, a.peerId, new Uint8Array([1]));
    await new Promise((r) => setTimeout(r, 50));
    expect(seen.ignored).toEqual([]);
  });

  it("is ended when the session is destroyed", async () => {
    const { session, socket, seen, a } = await joined();
    expect(await session.proposeEviction(null)).toBeNull();
    session.destroySession();
    expect(session.evict.isOpen()).toBe(false);
    socket.events.onEvictFrame?.(FT.EVICT_REQUEST, a.peerId, new Uint8Array([1]));
    await new Promise((r) => setTimeout(r, 50));
    expect(seen.ignored).toEqual([]);
  });
});

describe("Session.create wiring: forgetting the keys from before a re-root (amendment K)", () => {
  const forget = (session: Session) => (session as unknown as { forgetOldRoot(): Promise<void> }).forgetOldRoot();

  it("does not count a snapshot sealed under the old root and delivered after the re-root, however long the overlap has passed", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { session, socket, keyring, evictDeps, a } = await joined();
    await reRoot(session, keyring, evictDeps);
    expect(keyring.has(0)).toBe(true);
    socket.events.onSnapshot(a.peerId, 1n, snapshotBlob(), 0);
    vi.setSystemTime(Date.now() + EPOCH_OVERLAP_MS * 10);
    await forget(session);
    expect(keyring.has(0)).toBe(true);
  });

  it("forgets them once a snapshot under the new root has landed and the overlap has passed", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { session, socket, keyring, evictDeps, a } = await joined();
    await reRoot(session, keyring, evictDeps);
    socket.events.onSnapshot(a.peerId, 1n, snapshotBlob(), 1);
    await forget(session);
    expect(keyring.has(0)).toBe(true);
    vi.setSystemTime(Date.now() + EPOCH_OVERLAP_MS);
    await forget(session);
    expect(keyring.has(0)).toBe(false);
  });
});

describe("Session.setSteadyTraffic (audit C1)", () => {
  async function steadyRig() {
    const { session, socket } = await joined();
    const out: { at: number; kind: string; len: number; pt: Uint8Array }[] = [];
    const s = socket as unknown as {
      sendUpdate: (pt: Uint8Array) => Promise<void>;
      sendAwareness: (pt: Uint8Array) => Promise<void>;
    };
    s.sendUpdate = async (pt) => void out.push({ at: Date.now(), kind: "update", len: pt.length, pt });
    s.sendAwareness = async (pt) =>
      void out.push({ at: Date.now(), kind: pt[0] === 0x7b ? "presence" : "cover", len: pt.length, pt });
    const type = (ch: string) =>
      session.doc.ydoc.transact(() => session.doc.text.insert(session.doc.text.length, ch), "local");
    const cursor = (c: number) => session.sendPresence(new TextEncoder().encode(JSON.stringify({ h: "X-Y", k: 0, l: 1, c })));
    return { session, out, type, cursor };
  }

  it("sends one same-size frame per tick: edits first, then the latest cursor, then cover", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "Date"] });
    const { session, out, type, cursor } = await steadyRig();
    const t0 = Date.now();
    session.setSteadyTraffic(true);
    await vi.advanceTimersByTimeAsync(100);
    type("a");
    void cursor(2);
    await vi.advanceTimersByTimeAsync(100);
    type("b");
    void cursor(3);
    await vi.advanceTimersByTimeAsync(1000);
    expect(out.map((f) => [f.at - t0, f.kind])).toEqual([
      [400, "update"],
      [800, "presence"],
      [1200, "cover"],
    ]);
    expect(new Set(out.map((f) => f.len))).toEqual(new Set([512]));
    expect((JSON.parse(new TextDecoder().decode(out[1].pt)) as { c: number }).c).toBe(3);
    session.setSteadyTraffic(false);
  });

  it("gates the socket's outbox to the tick while on, and opens it again when off", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "Date"] });
    const { session, type } = await steadyRig();
    const socket = fake.last as FakeSocket & { hasQueued: boolean };
    session.setSteadyTraffic(true);
    expect(socket.calls).toContain("setSteady 512");
    type("a");
    await vi.advanceTimersByTimeAsync(400);
    // The tick hands the edit to the outbox and asks for exactly one frame.
    expect(socket.calls.filter((c) => c === "sendQueuedOne")).toHaveLength(1);
    // A backlog left from a reconnect counts as an edit waiting.
    socket.hasQueued = true;
    await vi.advanceTimersByTimeAsync(400);
    expect(socket.calls.filter((c) => c === "sendQueuedOne")).toHaveLength(2);
    socket.hasQueued = false;
    session.setSteadyTraffic(false);
    expect(socket.calls[socket.calls.length - 1]).toBe("setSteady null");
  });

  it("goes back to sending at once when turned off, and stops with the session", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "Date"] });
    const { session, out, type, cursor } = await steadyRig();
    session.setSteadyTraffic(true);
    type("a");
    void cursor(5);
    await vi.advanceTimersByTimeAsync(50);
    expect(out).toHaveLength(0);
    session.setSteadyTraffic(false);
    await vi.advanceTimersByTimeAsync(0);
    expect(out.map((f) => f.kind).sort()).toEqual(["presence", "update"]);
    void cursor(6);
    expect(out).toHaveLength(3);
    session.setSteadyTraffic(true);
    session.destroySession();
    await vi.advanceTimersByTimeAsync(2000);
    expect(out).toHaveLength(3);
  });
});
