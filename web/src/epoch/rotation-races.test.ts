// Amendments J and K together, under the orderings a real relay produces:
// the EpochCoordinator and EvictCoordinator wired as session.ts wires them
// (one exclusive queue, applyReRoot calling coordinator.reRooted, PEER_LEAVE
// reaching coordinator.memberLeft at once and evict.memberLeft on the queue),
// behind a stand-in relay that applies the server's ordering rules. Each case
// here was found by the December audit (epoch-j, J1 to J3).
import { describe, expect, it } from "vitest";
import { decryptWithExplicitNonce, encryptWithExplicitNonce } from "../crypto/aead";
import { deriveChainKey } from "../crypto/epoch";
import { generateIdentity, signPayload, type Identity } from "../crypto/identity";
import { generateKx, kxStatement, type KxPair } from "../crypto/kx";
import { EvictCoordinator, type ReRooted } from "../evict/coordinator";
import { newLinkWayIn, newPassWayIn } from "../evict/reroot";
import { encodeHeader, FT, PROTOCOL_VERSION } from "../transport/frame";
import { EpochCoordinator, type KeyStatus, type MemberView } from "./coordinator";
import { encodeEpochKey } from "./frame";
import { Keyring } from "./keyring";
import { HANDOVER_FALLBACK_MS, LEAVE_GRACE_MS, ROTATOR_FALLBACK_MS } from "./rotation";

const ROOM = new Uint8Array(16).fill(7);
const IV = new Uint8Array(12).fill(1);
const STRONG = "copper harbor lantern quietly orbits seventeen marigold";

const header = (ft: number, epoch: number) =>
  encodeHeader({ version: PROTOCOL_VERSION, frameType: ft, roomId: ROOM, epoch, nonceSess: new Uint8Array(4), flags: 0 });

async function sameKey(a: CryptoKey | null, b: CryptoKey | null): Promise<boolean> {
  if (!a || !b) return false;
  const ct = await encryptWithExplicitNonce(a, IV, new Uint8Array([1]), undefined);
  try {
    await decryptWithExplicitNonce(b, IV, ct, undefined);
    return true;
  } catch {
    return false;
  }
}

const epochOf = (h: Uint8Array) => new DataView(h.buffer, h.byteOffset).getUint32(20, false);
const nextTask = () => new Promise((r) => setTimeout(r, 0));

/// A stand-in relay with the server's ordering: the first step for the next
/// epoch wins and goes to everyone, a frame at the room's epoch goes to
/// everyone but its sender, a commit at the room's epoch re-roots and goes to
/// everyone, its sender too, and a connection that closes produces PEER_LEAVE
/// after everything already relayed to it.
class Hub {
  epoch = 0;
  peers: Peer[] = [];
  now = 1_000_000;
  pending: Promise<unknown>[] = [];
  /// Called right after a commit has been relayed: a peer closing at once.
  afterCommit: (() => void) | null = null;
  /// Every EPOCH_KEY relayed.
  log: { from: Peer; offer: "advanced" | "handover" }[] = [];
  /// While set, EPOCH_KEY frames are held here instead of relayed.
  captured: { from: Peer; h: Uint8Array; body: Uint8Array }[] | null = null;

  epochKey(from: Peer, h: Uint8Array, body: Uint8Array): boolean {
    if (!this.peers.includes(from)) return false;
    if (this.captured) {
      this.captured.push({ from, h, body });
      return true;
    }
    return this.relayEpochKey(from, h, body);
  }

  relayEpochKey(from: Peer, h: Uint8Array, body: Uint8Array): boolean {
    const e = epochOf(h);
    let to: Peer[];
    if (e === this.epoch + 1) {
      this.epoch = e;
      to = this.peers;
      this.log.push({ from, offer: "advanced" });
    } else if (e === this.epoch) {
      to = this.peers.filter((p) => p !== from);
      this.log.push({ from, offer: "handover" });
    } else return true;
    for (const p of to) this.pending.push(p.coord.receive(h, e, from.id, body));
    return true;
  }

  sealed(from: Peer, ft: number, pt: Uint8Array): boolean {
    for (const p of this.peers) if (p !== from) this.pending.push(p.ev.receiveFrame(ft, from.id, pt));
    return true;
  }

  commit(from: Peer, h: Uint8Array, body: Uint8Array): boolean {
    const e = epochOf(h);
    if (e !== this.epoch || !this.peers.includes(from)) return true;
    this.epoch += 1;
    const target = body.slice(16, 32);
    const named = target.some((x) => x !== 0);
    const removed = this.peers.filter((p) => named && p.id.every((x, i) => x === target[i]));
    this.peers = this.peers.filter((p) => !removed.includes(p));
    for (const p of this.peers) this.pending.push(p.ev.receiveCommit(h, e, from.id, body));
    for (const r of removed) this.leaveNow(r, 4014);
    const after = this.afterCommit;
    this.afterCommit = null;
    after?.();
    return true;
  }

  /// A connection closes: PEER_LEAVE reaches coordinator.memberLeft at once
  /// and evict.memberLeft on the queue, as session.peerLeft hands it over.
  leaveNow(gone: Peer, reason?: number): void {
    const view = gone.view();
    this.peers = this.peers.filter((p) => p !== gone);
    for (const p of this.peers) {
      p.coord.memberLeft(view, reason);
      this.pending.push(p.ev.memberLeft(view));
    }
  }

  arrive(p: Peer): void {
    this.peers.push(p);
    const view = p.view();
    for (const q of this.peers) if (q !== p) q.coord.memberJoined(view, true);
  }

  /// A sealed frame from `from` opened under `epoch`'s key at every other
  /// member, as the socket reports a presence frame it could read.
  readable(from: Peer, epoch: number): void {
    for (const p of this.peers) if (p !== from) p.coord.memberReads(from.id, epoch);
  }

  async flush(): Promise<void> {
    while (this.pending.length) await this.pending.shift();
  }

  members(): MemberView[] {
    return this.peers.map((p) => p.view());
  }

  async tickAll(peers = this.peers): Promise<void> {
    for (const p of [...peers]) {
      await p.coord.tick();
      await p.ev.tick();
    }
    await this.flush();
  }

  handoversFrom(peers: Peer[], since = 0): number {
    return this.log.slice(since).filter((l) => l.offer === "handover" && peers.includes(l.from)).length;
  }
}

let nextSeq = 1;

class Peer {
  coord!: EpochCoordinator;
  ev!: EvictCoordinator;
  statuses: KeyStatus[] = [];
  refusals: string[] = [];
  applied: ReRooted[] = [];
  /// Says it can read as soon as it adopts an epoch, as a session announces
  /// its presence once a wait for keys ends.
  announces = false;
  wayKind: "link" | "pass" = "link";
  constructor(
    readonly hub: Hub,
    public id: Uint8Array,
    readonly seq: number,
    readonly identity: Identity,
    readonly kx: KxPair,
    readonly kxSig: Uint8Array,
    readonly keyring: Keyring,
  ) {
    this.coord = new EpochCoordinator({
      roomId: ROOM,
      identity,
      kx,
      keyring,
      now: () => hub.now,
      me: () => this.id,
      members: () => hub.members(),
      highest: () => true,
      header: (e) => header(FT.EPOCH_KEY, e),
      send: (h, b) => hub.epochKey(this, h, b),
      adopt: (e) => {
        if (this.announces) hub.readable(this, e);
      },
      rejoin: () => {},
      status: (s) => this.statuses.push(s),
      snapshotSoon: () => {},
      stepsHeld: () => this.ev?.isOpen() ?? false,
    });
    this.ev = new EvictCoordinator({
      roomId: ROOM,
      identity,
      kx,
      keyring,
      now: () => hub.now,
      me: () => this.id,
      members: () => hub.members(),
      exclusive: <T>(fn: () => Promise<T>): Promise<T> => this.coord.exclusive(fn),
      kxOf: (m) => this.coord.kxOf(m),
      header,
      sendSealed: async (ft, pt) => hub.sealed(this, ft, pt),
      sendSigned: (h, b) => hub.commit(this, h, b),
      sealedConfig: () => ({ ttl: { kind: "idle-peers", secs: 3600 }, ceilingOptout: false, level: "highest" }),
      wayKind: () => this.wayKind,
      // As session.applyReRoot does, from inside the task that re-rooted.
      applyReRoot: (r) => {
        this.applied.push(r);
        this.coord.reRooted(r.targetKey, r.handedTo);
      },
      prompt: () => {},
      state: () => {},
      refused: (r) => this.refusals.push(r),
      leftOut: () => {},
      removed: () => {},
    });
  }

  view(): MemberView {
    return { peerId: this.id, pubkey: this.identity.publicKeyRaw, kxPub: this.kx.publicKeyRaw, kxSig: this.kxSig, joinedAtSeq: this.seq };
  }
}

async function makePeer(hub: Hub): Promise<Peer> {
  const seq = nextSeq++;
  const id = new Uint8Array(16).fill(seq);
  const ident = await generateIdentity();
  const kx = await generateKx();
  const kxSig = await signPayload(ident, kxStatement(ROOM, kx.publicKeyRaw));
  const content = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(42), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  const chain = await deriveChainKey(new Uint8Array(32).fill(43), new Uint8Array(16).fill(44));
  return new Peer(hub, id, seq, ident, kx, kxSig, await Keyring.fromRoot(0, content, chain));
}

async function room(n: number): Promise<{ hub: Hub; peers: Peer[] }> {
  const hub = new Hub();
  const peers: Peer[] = [];
  for (let i = 0; i < n; i++) {
    const p = await makePeer(hub);
    hub.peers.push(p);
    peers.push(p);
  }
  for (const p of peers) await p.coord.joined(0);
  return { hub, peers };
}

async function answerAll(p: Peer): Promise<void> {
  for (const id of p.ev.openRequests()) await p.ev.vote(id, "APPROVE");
}

/// Well past a departure's grace and every rotator's fallback.
async function longAfter(hub: Hub): Promise<void> {
  for (let i = 0; i < 4; i++) {
    hub.now += LEAVE_GRACE_MS;
    await hub.tickAll();
    hub.now += ROTATOR_FALLBACK_MS;
    await hub.tickAll();
  }
}

/// Whether `gone` holds the key `stayer` writes under now.
async function reads(gone: Peer, stayer: Peer): Promise<boolean> {
  const cur = stayer.keyring.current;
  return sameKey(gone.keyring.keyFor(cur.epoch), cur.contentKey);
}

/// A signed handover at the room's epoch, addressed to nobody here: every
/// member checks its signature on the queue, then drops it. Three of them
/// ahead of a frame keep the queue busy past the next task.
async function busyFrame(from: Peer, hub: Hub): Promise<Uint8Array> {
  const h = header(FT.EPOCH_KEY, hub.epoch);
  return encodeEpochKey(
    h,
    {
      kind: "handover",
      from: hub.epoch,
      to: hub.epoch,
      root: 0,
      sender: from.id.slice(),
      roster: new Uint8Array(32),
      confirm: from.keyring.current.confirm,
      wraps: [{ p: new Uint8Array(16).fill(0xee), iv: new Uint8Array(12), ct: new Uint8Array(16) }],
    },
    from.identity,
  );
}

describe("a departure noted while a commit is being applied (J1)", () => {
  it("rotates out a voter who closes as soon as the commit is relayed", async () => {
    const { hub, peers } = await room(3);
    const [a, b, c] = peers;
    expect(await a.ev.propose(null, newLinkWayIn())).toBeNull();
    await hub.flush();
    // C's PEER_LEAVE reaches A and B while they still check the commit,
    // which handed C the new way in.
    hub.afterCommit = () => hub.leaveNow(c);
    await answerAll(c);
    await answerAll(b);
    await hub.flush();
    const root = hub.epoch;
    expect(root).toBe(1);
    expect(await sameKey(c.keyring.keyFor(root), a.keyring.keyFor(root))).toBe(true);
    await longAfter(hub);
    expect(hub.epoch).toBe(root + 1);
    expect(a.keyring.current.epoch).toBe(root + 1);
    expect(b.keyring.current.epoch).toBe(root + 1);
    expect(await reads(c, a)).toBe(false);
  });

  it("rotates out the proposer who sends its commit and closes, the leave landing as the next task", async () => {
    const { hub, peers } = await room(3);
    const [a, b, c] = peers;
    expect(await c.ev.propose(null, newLinkWayIn())).toBeNull();
    await hub.flush();
    let left: Promise<void> | null = null;
    hub.afterCommit = () => {
      left = nextTask().then(() => hub.leaveNow(c));
    };
    await answerAll(a);
    await answerAll(b);
    await hub.flush();
    if (left) await left;
    await hub.flush();
    expect(a.keyring.rootEpoch).toBe(1);
    expect(b.keyring.rootEpoch).toBe(1);
    await longAfter(hub);
    expect(hub.epoch).toBe(2);
    expect(await reads(c, a)).toBe(false);
  });

  it("rotates out the proposer of a passphrase change who closes while the others run Argon2id", async () => {
    const { hub, peers } = await room(3);
    for (const p of peers) p.wayKind = "pass";
    const [a, b, c] = peers;
    expect(await c.ev.propose(null, await newPassWayIn(STRONG))).toBeNull();
    await hub.flush();
    let left: Promise<void> | null = null;
    hub.afterCommit = () => {
      left = new Promise((r) => setTimeout(r, 50)).then(() => hub.leaveNow(c));
    };
    await answerAll(a);
    await answerAll(b);
    await hub.flush();
    if (left) await left;
    await hub.flush();
    expect(a.keyring.rootEpoch).toBe(1);
    expect(b.keyring.rootEpoch).toBe(1);
    await longAfter(hub);
    expect(hub.epoch).toBe(2);
    expect(await reads(c, a)).toBe(false);
  }, 60_000);

  it("still settles a departure the commit did not hand the new way in to: no step follows", async () => {
    const { hub, peers } = await room(3);
    const [a, b, c] = peers;
    expect(await a.ev.propose(null, newLinkWayIn())).toBeNull();
    await hub.flush();
    // D arrives during the vote, so it is not asked and not wrapped for, and
    // leaves before the commit is applied.
    const d = await makePeer(hub);
    hub.arrive(d);
    await d.coord.joined(hub.epoch);
    hub.afterCommit = () => hub.leaveNow(d);
    await answerAll(b);
    await answerAll(c);
    await hub.flush();
    expect(hub.epoch).toBe(1);
    expect(a.keyring.rootEpoch).toBe(1);
    await longAfter(hub);
    expect(hub.epoch).toBe(1);
    expect(await reads(d, a)).toBe(false);
  });

  it("control: a voter who leaves after everyone applied the commit is rotated out", async () => {
    const { hub, peers } = await room(3);
    const [a, b, c] = peers;
    expect(await a.ev.propose(null, newLinkWayIn())).toBeNull();
    await hub.flush();
    await answerAll(c);
    await answerAll(b);
    await hub.flush();
    hub.leaveNow(c);
    await hub.flush();
    await longAfter(hub);
    expect(hub.epoch).toBe(2);
    expect(await reads(c, a)).toBe(false);
  });
});

describe("a frame whose sender leaves before the frame's turn on the queue (J2)", () => {
  async function commitThenLeave(mode: "sync" | "busy") {
    const { hub, peers } = await room(3);
    const [a, b, c] = peers;
    const busy = mode === "busy" ? await busyFrame(a, hub) : null;
    expect(await a.ev.propose(null, newLinkWayIn())).toBeNull();
    await hub.flush();
    let left: Promise<void> | null = null;
    const relay = hub.commit.bind(hub);
    hub.commit = (from, h, body) => {
      if (busy && from === a) for (let i = 0; i < 3; i++) hub.relayEpochKey(a, header(FT.EPOCH_KEY, hub.epoch), busy);
      const r = relay(from, h, body);
      if (from === a) {
        if (mode === "sync") hub.leaveNow(a);
        else left = nextTask().then(() => hub.leaveNow(a));
      }
      return r;
    };
    await answerAll(b);
    await answerAll(c);
    await hub.flush();
    if (left) await left;
    await nextTask();
    await hub.flush();
    return { hub, b, c };
  }

  it("applies a commit whose sender's PEER_LEAVE was handled before the commit's task started", async () => {
    const { hub, b, c } = await commitThenLeave("sync");
    expect(hub.epoch).toBe(1);
    for (const p of [b, c]) {
      expect(p.keyring.rootEpoch).toBe(1);
      expect(p.refusals).toEqual([]);
    }
  });

  it("applies it when signed frames ahead of it keep the queue busy past the leave", async () => {
    const { hub, b, c } = await commitThenLeave("busy");
    expect(hub.epoch).toBe(1);
    for (const p of [b, c]) {
      expect(p.keyring.rootEpoch).toBe(1);
      expect(p.refusals).toEqual([]);
    }
  });

  async function stepThenLeave(mode: "sync" | "busy") {
    const { hub, peers } = await room(3);
    const [a, b, c] = peers;
    hub.captured = [];
    await (a.coord as unknown as { sendStep(me: Uint8Array): Promise<void> }).sendStep(a.id);
    const step = hub.captured[0];
    hub.captured = null;
    expect(step).toBeDefined();
    if (mode === "busy") {
      const j = await busyFrame(a, hub);
      for (let i = 0; i < 3; i++) hub.relayEpochKey(a, header(FT.EPOCH_KEY, hub.epoch), j);
    }
    hub.relayEpochKey(a, step.h, step.body);
    if (mode === "sync") hub.leaveNow(a);
    else {
      await nextTask();
      hub.leaveNow(a);
    }
    await hub.flush();
    return { hub, a, b, c };
  }

  it("applies a step whose sender's PEER_LEAVE was handled before the step's task started", async () => {
    const { hub, b, c } = await stepThenLeave("sync");
    expect(hub.epoch).toBe(1);
    for (const p of [b, c]) {
      expect(p.keyring.current.epoch).toBe(1);
      // The roster the step was sent against is the one it arrived in.
      expect(p.statuses.at(-1)).toBe("ok");
    }
  });

  it("applies it when signed frames ahead of it keep the queue busy past the leave", async () => {
    const { hub, b, c } = await stepThenLeave("busy");
    expect(hub.epoch).toBe(1);
    for (const p of [b, c]) {
      expect(p.keyring.current.epoch).toBe(1);
      expect(p.statuses).not.toContain("refused");
    }
  });

  it("does not keep the key-agreement key of a sender that left once its frame is handled", async () => {
    const { a, b } = await stepThenLeave("sync");
    expect(b.keyring.current.epoch).toBe(1);
    const verified = (b.coord as unknown as { verifiedKx: Map<string, Uint8Array> }).verifiedKx;
    const aHex = Array.from(a.id, (x) => x.toString(16).padStart(2, "0")).join("");
    expect(verified.has(aHex)).toBe(false);
  });

  it("shows a step from a sender nobody here knew as refused, rather than dropping it in silence", async () => {
    const { hub, peers } = await room(3);
    const [a, b] = peers;
    hub.captured = [];
    await (a.coord as unknown as { sendStep(me: Uint8Array): Promise<void> }).sendStep(a.id);
    const step = hub.captured[0];
    hub.captured = null;
    // The roster never listed A here (a PEER_JOIN this tab missed, say).
    hub.peers = hub.peers.filter((p) => p !== a);
    await b.coord.receive(step.h, 1, a.id, step.body);
    expect(b.keyring.current.epoch).toBe(0);
    expect(b.statuses.at(-1)).toBe("refused");
  });
});

describe("handing a newcomer the keys of a rotated room (J3)", () => {
  async function rotatedRoom(n: number) {
    const { hub, peers } = await room(n + 1);
    const gone = peers[n];
    hub.leaveNow(gone);
    hub.now += LEAVE_GRACE_MS;
    await hub.tickAll();
    expect(hub.epoch).toBe(1);
    const stay = peers.slice(0, n);
    for (const p of stay) expect(p.keyring.current.epoch).toBe(1);
    return { hub, stay };
  }

  async function newcomer(hub: Hub, announces = false): Promise<Peer> {
    const n = await makePeer(hub);
    n.announces = announces;
    hub.arrive(n);
    await n.coord.joined(hub.epoch);
    return n;
  }

  async function junkHandover(from: Peer, to: Peer, hub: Hub): Promise<Uint8Array> {
    const h = header(FT.EPOCH_KEY, hub.epoch);
    return encodeEpochKey(
      h,
      {
        kind: "handover",
        from: hub.epoch,
        to: hub.epoch,
        root: from.keyring.rootEpoch,
        sender: from.id.slice(),
        roster: new Uint8Array(32),
        // The room's real confirmation, which every member knows.
        confirm: from.keyring.current.confirm,
        wraps: [{ p: to.id.slice(), iv: crypto.getRandomValues(new Uint8Array(12)), ct: crypto.getRandomValues(new Uint8Array(48)) }],
      },
      from.identity,
    );
  }

  it("a member's junk handover with the room's confirmation does not stop the others handing theirs", async () => {
    const { hub, stay } = await rotatedRoom(3);
    const [a, b, c] = stay;
    const n = await newcomer(hub);
    // C answers the PEER_JOIN at once, before A's next tick, and never sends
    // a real handover.
    hub.relayEpochKey(c, header(FT.EPOCH_KEY, hub.epoch), await junkHandover(c, n, hub));
    await hub.flush();
    expect(n.statuses).toContain("refused");
    const before = hub.log.length;
    for (let i = 0; i < 5; i++) {
      await hub.tickAll([a, b, n]);
      hub.now += HANDOVER_FALLBACK_MS;
    }
    expect(hub.handoversFrom([a, b], before)).toBeGreaterThan(0);
    expect(n.keyring.current.epoch).toBe(1);
    expect(await sameKey(n.keyring.keyFor(1), a.keyring.keyFor(1))).toBe(true);
    expect(n.statuses.at(-1)).toBe("ok");
  });

  it("the newcomer applies the first handover that opens and ignores the rest, junk ones included", async () => {
    const { hub, stay } = await rotatedRoom(3);
    const [a, , c] = stay;
    const n = await newcomer(hub);
    const adopted: number[] = [];
    const deps = (n.coord as unknown as { d: { adopt(e: number): void } }).d;
    deps.adopt = (e) => adopted.push(e);
    for (let i = 0; i < 4; i++) {
      await hub.tickAll();
      hub.now += HANDOVER_FALLBACK_MS;
    }
    expect(hub.handoversFrom(stay)).toBe(3);
    hub.relayEpochKey(c, header(FT.EPOCH_KEY, hub.epoch), await junkHandover(c, n, hub));
    await hub.flush();
    expect(adopted).toEqual([1]);
    expect(n.keyring.current.epoch).toBe(1);
    expect(await sameKey(n.keyring.keyFor(1), a.keyring.keyFor(1))).toBe(true);
    expect(n.statuses.at(-1)).toBe("ok");
  });

  it("members stop scheduling a handover once the newcomer is seen reading the room", async () => {
    const { hub, stay } = await rotatedRoom(6);
    const n = await newcomer(hub, true);
    for (let i = 0; i < 8; i++) {
      await hub.tickAll();
      hub.now += HANDOVER_FALLBACK_MS;
    }
    expect(n.keyring.current.epoch).toBe(1);
    expect(hub.handoversFrom(stay)).toBe(1);
  });

  it("a frame read under the root key proves nothing: the handovers go on", async () => {
    const { hub, stay } = await rotatedRoom(3);
    const n = await newcomer(hub);
    hub.readable(n, 0);
    for (let i = 0; i < 4; i++) {
      await hub.tickAll();
      hub.now += HANDOVER_FALLBACK_MS;
    }
    expect(hub.handoversFrom(stay)).toBe(3);
  });

  it("a frame under an epoch above the root but below the room's current one does not stop the handovers", async () => {
    const { hub, peers } = await room(5);
    const stay = peers.slice(0, 3);
    for (const g of peers.slice(3)) {
      hub.leaveNow(g);
      hub.now += LEAVE_GRACE_MS;
      await hub.tickAll();
      hub.now += 6_000;
    }
    expect(hub.epoch).toBe(2);
    const n = await newcomer(hub);
    // A hello the newcomer sealed under epoch 1, within the overlap after a step to 2.
    hub.readable(n, 1);
    for (let i = 0; i < 6; i++) {
      await hub.tickAll();
      hub.now += HANDOVER_FALLBACK_MS;
    }
    expect(hub.handoversFrom(stay)).toBe(3);
    // One sealed under the current epoch does stop them.
    const m = await newcomer(hub);
    const before = hub.log.length;
    hub.readable(m, 2);
    for (let i = 0; i < 4; i++) {
      await hub.tickAll();
      hub.now += HANDOVER_FALLBACK_MS;
    }
    expect(hub.handoversFrom(stay, before)).toBe(0);
  });

  it("a handover whose confirmation is not the room's is still shown as refused by the others", async () => {
    const { hub, stay } = await rotatedRoom(3);
    const [a, b, c] = stay;
    const n = await newcomer(hub);
    const h = header(FT.EPOCH_KEY, hub.epoch);
    const forged = await encodeEpochKey(
      h,
      {
        kind: "handover",
        from: hub.epoch,
        to: hub.epoch,
        root: 0,
        sender: c.id.slice(),
        roster: new Uint8Array(32),
        confirm: new Uint8Array(16).fill(9),
        wraps: [{ p: n.id.slice(), iv: new Uint8Array(12), ct: new Uint8Array(48) }],
      },
      c.identity,
    );
    hub.relayEpochKey(c, h, forged);
    await hub.flush();
    expect(a.statuses.at(-1)).toBe("refused");
    expect(b.statuses.at(-1)).toBe("refused");
    for (let i = 0; i < 3; i++) {
      await hub.tickAll([a, b, n]);
      hub.now += HANDOVER_FALLBACK_MS;
    }
    expect(n.keyring.current.epoch).toBe(1);
  });
});
