// What the new link opens after a link change (PROTOCOL.md amendment K). Whole
// sessions, with their real sockets, coordinators and documents, against a
// stand-in for the server that keeps the parts of it that matter here: the
// log, who may compact it, the re-root and the PONG that says where the log
// stands. The server's own tests hold the real one to the same rules.
import { createHash } from "node:crypto";
import * as Y from "yjs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FrameCipher } from "./crypto/aead";
import { wrapWithLengthAndPad } from "./doc/ydoc";
import { decodeCommit } from "./evict/frame";
import { deriveRoomKeys, encryptRoomConfig, parseFragment, randomLinkSecret, randomSalt } from "./keys-session";
import { ROOT_TURN_MS, rootTurnMs, Session, type SessionEvents } from "./session";
import { buildJsonFrame, concatBytes, encodeHeader, FT, HEADER_LEN } from "./transport/frame";
import { fromB64, splitIntoParts, toB64 } from "./transport/socket";

const ROOM_HEX = "5a".repeat(16);
const ROOM = new Uint8Array(16).fill(0x5a);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const epochOf = (f: Uint8Array) => new DataView(f.buffer, f.byteOffset).getUint32(20, false);
const u64 = (n: number) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false);
  return b;
};
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

/// Real time, for tests that speed up the pages' clocks.
const realNow = performance.now.bind(performance);

async function until(what: string, f: () => boolean, ms = 8_000): Promise<void> {
  const from = realNow();
  while (!f()) {
    if (realNow() - from > ms) throw new Error(`timed out: ${what}`);
    await sleep(5);
  }
}

interface Entry {
  sender: Uint8Array;
  epoch: number;
  frame: Uint8Array;
}

class Server {
  static current: Server;
  conns: Conn[] = [];
  seq = 1;
  epoch = 0;
  root = 0;
  verifier = "";
  config = "";
  logId = "log";
  base = 0;
  snapshot: Entry | null = null;
  entries: Entry[] = [];
  /// Snapshots offered, by the peer that sent each, and whether it was taken.
  offers: { by: Conn; taken: boolean; covers: number }[] = [];
  /// While set, no snapshot from this connection is taken, as for a page that
  /// cannot make one.
  deaf: Conn | null = null;
  /// This connection's edits, still on their way to the server.
  held: { from: Conn; frames: Uint8Array[] } | null = null;

  get len(): number {
    return this.base + this.entries.length;
  }

  /// One past the last thing sealed before the root, or null.
  get beforeRoot(): number | null {
    for (let i = this.entries.length - 1; i >= 0; i--) if (this.entries[i].epoch < this.root) return this.base + i + 1;
    return this.snapshot && this.snapshot.epoch < this.root ? this.base : null;
  }

  roster() {
    return this.conns.map((c) => ({ peer_id: toB64(c.id), pubkey: c.join.pubkey, kx_pubkey: c.join.kx_pubkey, kx_sig: c.join.kx_sig, joined_at_seq: c.seq }));
  }

  relay(from: Conn, frame: Uint8Array, index?: number): void {
    const mid = index === undefined ? from.id : concatBytes(from.id, u64(index));
    for (const c of this.conns) if (c !== from) c.push(concatBytes(frame.slice(0, HEADER_LEN), mid, frame.slice(HEADER_LEN)));
  }

  event(ft: number, body: object, except?: Conn): void {
    for (const c of this.conns) if (c !== except) c.push(buildJsonFrame(ft, ROOM, 0, body));
  }

  drop(c: Conn, reason?: number): void {
    if (!this.conns.includes(c)) return;
    this.conns = this.conns.filter((x) => x !== c);
    this.event(FT.PEER_LEAVE, { peer_id: toB64(c.id), reason });
  }

  receive(c: Conn, f: Uint8Array): void {
    const ft = f[3];
    const body = f.slice(HEADER_LEN);
    const json = () => JSON.parse(new TextDecoder().decode(body)) as Record<string, never>;
    if (ft === FT.JOIN) {
      const join = json() as unknown as Conn["join"];
      if (sha(fromB64(join.auth_key)) !== this.verifier) {
        c.push(buildJsonFrame(FT.ERROR, ROOM, 0, { code: 4001 }));
        return;
      }
      c.join = join;
      c.seq = this.seq++;
      this.conns.push(c);
      c.push(
        buildJsonFrame(FT.JOIN_ACK, ROOM, 0, {
          peer_id: toB64(c.id), epoch: this.epoch, root_epoch: this.root, log_len: this.len, base_index: this.base,
          has_snapshot: this.snapshot !== null, older_root: this.beforeRoot !== null, ttl: { kind: "none", secs: 0 }, elapsed_secs: 1,
          ceiling_optout: false, config_blob: this.config, roster: this.roster(), acks: true, indexed: true, heartbeat: true, log_id: this.logId,
        }),
      );
      this.event(FT.PEER_JOIN, this.roster().at(-1)!, c);
      return;
    }
    if (!this.conns.includes(c)) return;
    if (ft === FT.DOC_UPDATE && this.held?.from === c) {
      this.held.frames.push(f);
      return;
    }
    if (ft === FT.PING) c.push(buildJsonFrame(FT.PONG, ROOM, 0, { roster: this.roster(), older_root: this.beforeRoot !== null }));
    else if (ft === FT.DOC_UPDATE) {
      const index = this.len;
      this.entries.push({ sender: c.id, epoch: epochOf(f), frame: f });
      this.relay(c, f, index);
      c.push(buildJsonFrame(FT.DOC_ACK, ROOM, 0, { ok: true, index }));
    } else if (ft === FT.SNAPSHOT) {
      const covers = Number(new DataView(body.buffer, body.byteOffset).getBigUint64(0, false));
      const elected = this.conns.every((x) => x.seq >= c.seq);
      const pays = this.beforeRoot !== null && covers >= this.beforeRoot;
      const taken = this.deaf !== c && epochOf(f) === this.epoch && covers >= this.base && covers <= this.len && (elected || pays);
      this.offers.push({ by: c, taken, covers });
      if (!taken) {
        c.push(buildJsonFrame(FT.ERROR, ROOM, 0, { code: 4005 }));
        return;
      }
      this.entries.splice(0, covers - this.base);
      this.base = covers;
      this.snapshot = { sender: c.id, epoch: epochOf(f), frame: f };
      this.relay(c, f);
    } else if (ft === FT.DOC_SYNC_REQ) {
      const from = Number(json().from_index);
      const s = this.snapshot;
      if (s && from <= this.base) c.push(concatBytes(s.frame.slice(0, HEADER_LEN), s.sender, s.frame.slice(HEADER_LEN)));
      this.entries.forEach((e, i) => {
        const at = this.base + i;
        if (at >= from) c.push(concatBytes(e.frame.slice(0, HEADER_LEN), e.sender, u64(at), e.frame.slice(HEADER_LEN)));
      });
    } else if (ft === FT.EVICT_COMMIT) {
      const d = decodeCommit(body)!;
      this.verifier = Buffer.from(d.clear.verifier).toString("hex");
      this.config = toB64(d.clear.config);
      this.epoch += 1;
      this.root = this.epoch;
      this.relay(c, f);
      c.push(concatBytes(f.slice(0, HEADER_LEN), c.id, body));
    } else if (ft !== FT.PURGE_ACK) this.relay(c, f);
  }
}

/// Stands in for the browser's WebSocket and is the server's end of it too.
class Conn {
  static readonly OPEN = 1;
  readyState = 0;
  binaryType = "";
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: ArrayBuffer }) => void) | null = null;
  onclose: ((ev: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;
  readonly id = crypto.getRandomValues(new Uint8Array(16));
  readonly server = Server.current;
  join = { auth_key: "", pubkey: "", kx_pubkey: "", kx_sig: "" };
  seq = 0;
  constructor() {
    setTimeout(() => {
      this.readyState = 1;
      this.onopen?.();
    }, 0);
  }
  push(f: Uint8Array): void {
    const data = f.slice().buffer;
    setTimeout(() => this.readyState === 1 && this.onmessage?.({ data }), 0);
  }
  send(f: Uint8Array): void {
    this.server.receive(this, f.slice());
  }
  close(): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.server.drop(this);
    setTimeout(() => this.onclose?.({ code: 1000 }), 0);
  }
}

interface Way {
  link: Uint8Array;
  salt: Uint8Array;
}

interface Page {
  session: Session;
  conn: () => Conn;
  owed: (string | null)[];
  missing: boolean[];
  tempers: string[];
  prompts: string[];
  fragments: string[];
  /// Refused for good, told it was left out (and whether for certain), and
  /// told to wait for the room (and whether the text stays either way).
  gone: number[];
  leftOut: boolean[];
  awaited: (boolean | undefined)[];
  text: () => string;
}

let pages: Page[] = [];
let server: Server;
const realWebSocket = globalThis.WebSocket;

beforeEach(() => {
  server = Server.current = new Server();
  (globalThis as { WebSocket: unknown }).WebSocket = Conn;
});

afterEach(() => {
  for (const p of pages) p.session.destroySession();
  pages = [];
  (globalThis as { WebSocket: unknown }).WebSocket = realWebSocket;
});

async function makeRoom(): Promise<Way> {
  const way = { link: randomLinkSecret(), salt: randomSalt() };
  const { authKey, contentKey } = await deriveRoomKeys(null, way.link, way.salt);
  server.verifier = sha(authKey);
  server.config = toB64(await encryptRoomConfig(contentKey, { kind: "none", secs: 0 }, false, "everyday"));
  return way;
}

async function open(way: Way): Promise<Page> {
  const keys = await deriveRoomKeys(null, way.link, way.salt);
  const p = { owed: [], missing: [], tempers: [], prompts: [], fragments: [], gone: [], leftOut: [], awaited: [] } as unknown as Page;
  let joined = false;
  const noop = () => {};
  const events: SessionEvents = {
    onJoinAck: () => void (joined = true),
    onPeersChanged: noop,
    onTemper: (t) => void p.tempers.push(t),
    onShredPrompt: noop,
    onShredState: noop,
    onPurge: noop,
    onCountdown: noop,
    onTtlMismatch: noop,
    onShredRejected: noop,
    onHistoryPressure: noop,
    onDivergence: noop,
    onRoomUnavailable: (code) => void p.gone.push(code),
    onLeftOut: (certain) => void p.leftOut.push(certain),
    onRoomAwaited: (waiting, keeps) => void (waiting && p.awaited.push(keeps)),
    onServerRestart: noop,
    onConnectionRefused: noop,
    onReloadRequired: noop,
    onEvictPrompt: (q) => void p.prompts.push(q.id),
    onReRooted: (r) => void p.fragments.push(r.fragment!),
    onRootOwed: (s) => void p.owed.push(s),
    onEarlierMissing: (m) => void p.missing.push(m),
  };
  p.session = await Session.create({ url: "ws://relay", roomIdHex: ROOM_HEX, ...keys, wayKind: "link", insecureAllowed: true }, events);
  // Time the tests speed up is not time without an answer (`hurry`).
  (p.session.socket as unknown as { opts: { ackTimeoutMs: number } }).opts.ackTimeoutMs = 600_000;
  p.conn = () => (p.session.socket as unknown as { ws: Conn }).ws;
  p.text = () => p.session.doc.value;
  pages.push(p);
  await until("a page joins", () => joined);
  return p;
}

const type = (p: Page, text: string) => p.session.doc.ydoc.transact(() => p.session.doc.text.insert(p.session.doc.text.length, text), "local");
const leave = (p: Page) => {
  p.session.destroySession();
  pages = pages.filter((x) => x !== p);
};
const after = (p: Page): Way => {
  const k = parseFragment(p.fragments.at(-1)!)!;
  return { link: k.linkSecret!, salt: k.roomSalt };
};
const paid = () => server.root > 0 && server.beforeRoot === null;

/// `by` asks for a new link and everyone else agrees.
async function relink(by: Page, others: Page[] = []): Promise<void> {
  const at = others.map((p) => p.prompts.length);
  expect(await by.session.proposeEviction(null)).toBeNull();
  for (const [i, p] of others.entries()) {
    await until("the question", () => p.prompts.length > at[i]);
    await p.session.respondToEviction(p.prompts.at(-1)!, "APPROVE");
  }
}

describe("after a link change the new link opens the whole document (audit SC-1)", () => {
  it("at once, in a room opened less than a minute ago, even if everyone then leaves", async () => {
    const a = await open(await makeRoom());
    type(a, "Everything written so far.");
    await until("stored", () => server.len === 1);
    await relink(a);
    await until("saved under the new link", paid, 1_000);
    leave(a);
    const b = await open(after(a));
    await until("the text", () => b.text() === "Everything written so far.");
    expect(b.missing).toEqual([]);
  });

  it("in a quiet room whose history was just compacted, and after a second change with nothing written between", async () => {
    const a = await open(await makeRoom());
    type(a, "Written long ago.");
    await until("stored", () => server.len === 1);
    // The regular snapshot, which covers everything there is.
    const s = a.session as unknown as { internals: { joinPerfMs: number }; trySnapshot(force: boolean): void };
    s.internals.joinPerfMs = -1e9;
    // It waits for this tab to have read that its edit was stored.
    await until("the ack", () => a.session.socket.readyForSnapshot());
    s.trySnapshot(true);
    await until("compacted", () => server.base === 1);
    for (let i = 1; i <= 2; i++) {
      await relink(a);
      await until("the change", () => server.root === i && a.fragments.length === i);
      await until("saved under the new link", paid, 1_000);
    }
    leave(a);
    const b = await open(after(a));
    await until("the text", () => b.text() === "Written long ago.");
  });

  it("with an edit a slower member wrote under the old key while it was still applying the change", async () => {
    const way = await makeRoom();
    const a = await open(way);
    const b = await open(way);
    type(a, "Before. ");
    await until("both have it", () => b.text() === "Before. ");
    // Argon2id takes seconds on a phone. B goes on typing meanwhile.
    const ev = b.session.evict as unknown as { receiveCommit(...x: unknown[]): Promise<void> };
    const real = ev.receiveCommit.bind(ev);
    ev.receiveCommit = async (...x) => {
      await sleep(400);
      return real(...x);
    };
    await relink(a, [b]);
    await until("A's snapshot", paid);
    type(b, "B, under the old key.");
    await until("an old entry lands behind the snapshot", () => server.beforeRoot !== null);
    // Written under the new key, and read by B only once it has that key.
    type(a, " A, under the new one.");
    await until("B applies the change", () => b.fragments.length === 1);
    await until("covered again", paid, 3_000);
    await until("both agree", () => a.text() === b.text() && a.text().includes("B, under") && a.text().includes("A, under"), 3_000);
    const text = a.text();
    leave(a);
    leave(b);
    const c = await open(after(a));
    await until("the newcomer has all of it", () => c.text() === text);
  });

  it("with this tab's own edit, sent before the change and stored after it, when nobody else is left to notice", async () => {
    const way = await makeRoom();
    const a = await open(way);
    const b = await open(way);
    type(a, "Before. ");
    await until("both have it", () => b.text() === "Before. ");
    server.held = { from: b.conn(), frames: [] };
    type(b, "On its way.");
    await until("B's edit is on its way", () => server.held!.frames.length === 1);
    await relink(a, [b]);
    await until("B has applied the change, and it is saved", () => b.fragments.length === 1 && paid());
    leave(a);
    await until("B thinks so too", () => b.owed.at(-1) === null);
    const { from, frames } = server.held;
    server.held = null;
    for (const f of frames) server.receive(from, f);
    expect(server.beforeRoot).not.toBeNull();
    await until("covered", paid, 3_000);
    leave(b);
    const c = await open(after(a));
    await until("all of it", () => c.text() === "Before. On its way.");
  });

  it("says nothing while nothing is owed, and asks to keep the tab open only until the server has taken it", async () => {
    const a = await open(await makeRoom());
    type(a, "text");
    await until("stored", () => server.len === 1);
    expect(a.owed).toEqual([]);
    server.deaf = a.conn();
    await relink(a);
    await until("it says so", () => a.owed.length === 1);
    expect(a.owed).toEqual(["owed"]);
    // Refused: it goes on trying about every second.
    await until("a second try", () => server.offers.length >= 2, 3_000);
    expect(a.owed).toEqual(["owed"]);
    server.deaf = null;
    await until("saved", paid, 4_000);
    await until("and says it is", () => a.owed.at(-1) === null, 3_000);
    // A refused offer is no alarm.
    expect(a.tempers).not.toContain("WATCH");
  }, 20_000);

  it("stops warning when the tab ends or is left out itself", async () => {
    const a = await open(await makeRoom());
    type(a, "text");
    await until("stored", () => server.len === 1);
    server.deaf = a.conn();
    await relink(a);
    await until("owed", () => a.owed.at(-1) === "owed");
    a.session.destroySession();
    expect(a.owed).toEqual(["owed", null]);
  });

  it("says when the document is too large to be handed on", async () => {
    const a = await open(await makeRoom());
    type(a, "text");
    await until("stored, and this tab knows", () => server.len === 1 && a.session.socket.readyForSnapshot());
    (a.session.socket as unknown as { limits: { maxFrameBytes: number } }).limits.maxFrameBytes = 100;
    await relink(a);
    await until("too large", () => a.owed.at(-1) === "too-large");
    expect(server.offers).toEqual([]);
  });
});

describe("when the member who should save it does not (audit SC-1)", () => {
  /// A joined first, then B, and the room holds one edit.
  async function two(): Promise<{ a: Page; b: Page }> {
    const way = await makeRoom();
    const a = await open(way);
    const b = await open(way);
    type(a, "Shared text.");
    await until("both have it", () => b.text() === "Shared text.");
    return { a, b };
  }

  it("another member takes over once its turn has come, and is not told off for it", async () => {
    const { a, b } = await two();
    server.deaf = a.conn();
    const from = Date.now();
    await relink(a, [b]);
    await until("B saves it", paid, ROOT_TURN_MS + 3_000);
    expect(Date.now() - from).toBeGreaterThanOrEqual(ROOT_TURN_MS - 100);
    expect(server.offers.find((o) => o.taken)!.by).toBe(b.conn());
    await until("both stop asking", () => a.owed.at(-1) === null && b.owed.at(-1) === null, 3_000);
    expect(b.tempers).not.toContain("WATCH");
    leave(a);
    leave(b);
    const c = await open(after(a));
    await until("the text", () => c.text() === "Shared text.");
  }, 20_000);

  it("another member takes over at once when it leaves", async () => {
    const { a, b } = await two();
    server.deaf = a.conn();
    await relink(a, [b]);
    await until("B has applied it", () => b.fragments.length === 1);
    expect(paid()).toBe(false);
    leave(a);
    await until("B saves it", paid, 2_000);
  }, 20_000);

  it("a member takes over from someone who joined with the new link and has no text to give", async () => {
    const { a, b } = await two();
    // Nobody's is taken until both have been away and come back behind a
    // newcomer, who is then the one the election picks.
    server.receive = new Proxy(server.receive, {
      apply: (fn, self, [c, f]: [Conn, Uint8Array]) => (f[3] === FT.SNAPSHOT ? undefined : Reflect.apply(fn, self, [c, f])),
    });
    await relink(a, [b]);
    await until("both applied it", () => a.fragments.length === 1 && b.fragments.length === 1);
    leave(a);
    const n = await open(after(a));
    await until("the newcomer is told", () => n.missing.at(-1) === true);
    expect(n.text()).toBe("");
    b.conn().close();
    await until("B is back, behind the newcomer", () => server.conns.length === 2 && server.conns[1].join.pubkey === toB64(b.session.identity.publicKeyRaw));
    server.receive = Server.prototype.receive;
    await until("B saves it", paid, ROOT_TURN_MS + 3_000);
    await until("the newcomer has it", () => n.text() === "Shared text.");
    expect(n.missing).toEqual([true, false]);
    // The newcomer never covered what it could not read.
    expect(server.offers.every((o) => o.by !== n.conn())).toBe(true);
  }, 20_000);

  it("sends one copy of the document in a room that works, whatever its size", async () => {
    const { a, b } = await two();
    await relink(a, [b]);
    await until("saved", paid);
    await until("everyone has stopped", () => a.owed.at(-1) === null && b.owed.at(-1) === null, 3_000);
    await sleep(ROOT_TURN_MS + 500);
    expect(server.offers).toHaveLength(1);
    expect(Y.encodeStateVector(a.session.doc.ydoc)).toEqual(Y.encodeStateVector(b.session.doc.ydoc));
  }, 20_000);
});

describe("when part of a split update from before the change never becomes whole (review C, RC-1)", () => {
  const SPEED = 20;
  /// How many whole documents a room may send before it settles. It takes two
  /// or three. On a slow machine the pages' fast clocks run ahead of what the
  /// room can do, and one goes out again. Before the fix it was over a hundred.
  const FEW = 8;
  let ticking: ReturnType<typeof setInterval> | null = null;

  afterEach(() => {
    if (ticking) clearInterval(ticking);
    ticking = null;
    vi.restoreAllMocks();
  });

  /// From here the pages' clocks run SPEED times as fast, and they look at
  /// what they owe once a second by them. Returns the seconds gone since.
  function hurry(): () => number {
    const p0 = performance.now();
    const d0 = Date.now();
    const perf = performance.now.bind(performance);
    const date = Date.now;
    vi.spyOn(performance, "now").mockImplementation(() => p0 + (perf() - p0) * SPEED);
    vi.spyOn(Date, "now").mockImplementation(() => d0 + (date() - d0) * SPEED);
    ticking = setInterval(() => {
      for (const p of pages) p.session.payRoot();
    }, 1_000 / SPEED);
    return () => (performance.now() - p0) / 1_000;
  }

  const waitFor = async (what: string, f: () => boolean, clock: () => number, secs: number) => {
    const end = clock() + secs;
    while (!f()) {
      if (clock() > end) throw new Error(`not within ${secs} s: ${what}`);
      await sleep(5);
    }
  };

  /// Sends frames of its own making as this member, under any epoch it holds.
  function sender(p: Page): (epoch: number, plaintext: Uint8Array) => Promise<void> {
    const ring = (p.session as unknown as { keyring: { keyFor(e: number): CryptoKey } }).keyring;
    const conn = p.conn();
    const ciphers = new Map<number, FrameCipher>();
    return async (epoch, plaintext) => {
      const c = ciphers.get(epoch) ?? new FrameCipher(ring.keyFor(epoch), conn.id);
      ciphers.set(epoch, c);
      const header = encodeHeader({ version: 1, frameType: FT.DOC_UPDATE, roomId: ROOM, epoch, nonceSess: c.sess, flags: 0 });
      server.receive(conn, concatBytes(header, await c.encrypt(header, plaintext)));
    };
  }

  /// An update that writes `text` at the start of an empty document, in parts.
  function inParts(text: string): Uint8Array[] {
    const doc = new Y.Doc();
    const { ydoc, text: shared } = pages[0].session.doc;
    const name = [...ydoc.share.keys()].find((k) => ydoc.share.get(k) === (shared as unknown))!;
    doc.getText(name).insert(0, text);
    return splitIntoParts(wrapWithLengthAndPad(Y.encodeStateAsUpdate(doc)), 200, crypto.getRandomValues(new Uint8Array(8)));
  }

  /// `n` members who all hold one edit, after a link change that is settled.
  async function changed(n: number): Promise<Page[]> {
    const way = await makeRoom();
    const all: Page[] = [];
    for (let i = 0; i < n; i++) all.push(await open(way));
    type(all[0], "Shared text.");
    await until("all have it", () => all.every((p) => p.text() === "Shared text."));
    await relink(all[0], all.slice(1));
    await until("all moved", () => all.every((p) => p.fragments.length === 1));
    await until("saved", () => paid() && all.every((p) => p.owed.at(-1) === null));
    server.offers = [];
    return all;
  }
  const settled = () => paid() && pages.every((p) => p.owed.at(-1) === null);

  it("the save is over in about a minute with the sender gone, and one page sends the document", async () => {
    const all = await changed(6);
    const clock = hurry();
    await sender(all[5])(0, inParts("x".repeat(400))[0]);
    leave(all[5]);
    await waitFor("owed", () => pages.every((p) => p.owed.at(-1) === "owed"), clock, 20);
    await waitFor("settled", settled, clock, 160);
    // The first member's, once without the missing part and once for good.
    expect(server.offers.length).toBeLessThanOrEqual(FEW);
    // Three seconds behind schedule on the fast clock is 150 ms, and then the
    // next member steps in, so on a slow machine one of these can be theirs.
    expect(server.offers.filter((o) => o.by !== all[0].conn()).length).toBeLessThanOrEqual(2);
    const n = await open(after(all[0]));
    await until("the newcomer has the text", () => n.text() === "Shared text.");
    expect(n.missing).toEqual([]);
  }, 30_000);

  it("a save the server drops in silence because a key step landed goes out again at once, not in five minutes", async () => {
    const [a, b] = await changed(2);
    const clock = hurry();
    await sender(b)(0, inParts("x".repeat(400))[0]);
    leave(b);
    // The server has taken the step the save was sealed before, and says
    // nothing about a save sealed under the epoch it left.
    let steps = 0;
    const epoch = a.session.socket.currentEpoch;
    vi.spyOn(a.session.socket, "currentEpoch", "get").mockImplementation(() => epoch + steps);
    const receive = server.receive.bind(server);
    vi.spyOn(server, "receive").mockImplementation((c, f) => {
      if (steps === 0 && f[3] === FT.SNAPSHOT && clock() > 50) steps = 1;
      else receive(c, f);
    });
    await waitFor("owed", () => a.owed.at(-1) === "owed", clock, 20);
    await waitFor("settled", settled, clock, 100);
    expect(steps).toBe(1);
  }, 30_000);

  it("and with someone sending the same part again all along", async () => {
    const all = await changed(3);
    const send = sender(all[2]);
    const part = inParts("x".repeat(400))[0];
    const clock = hurry();
    await send(0, part);
    let again = true;
    const loop = (async () => {
      while (again) {
        await sleep(20_000 / SPEED);
        await send(1, part);
      }
    })();
    try {
      await waitFor("settled", settled, clock, 200);
      // Not the sender's own page, which never sees what is sent in its name.
      const honest = () => server.offers.filter((o) => o.by !== all[2].conn()).length;
      const sent = honest();
      expect(sent).toBeLessThanOrEqual(FEW);
      await waitFor("a while longer", () => false, clock, 100).catch(() => undefined);
      expect(honest()).toBe(sent);
      expect(settled()).toBe(true);
    } finally {
      again = false;
      await loop;
    }
  }, 40_000);

  it("and with hundreds of them, more than a page keeps at once", async () => {
    const all = await changed(3);
    const send = sender(all[2]);
    const parts = Array.from({ length: 400 }, () => inParts("x".repeat(400))[0]);
    const clock = hurry();
    for (const p of parts) await send(0, p);
    leave(all[2]);
    await waitFor("settled", settled, clock, 200);
    expect(server.offers.length).toBeLessThanOrEqual(FEW);
    const n = await open(after(all[0]));
    await until("the newcomer has the text", () => n.text() === "Shared text.");
  }, 40_000);

  it("the text still arrives if the rest comes after that, for someone who opens the new link later too", async () => {
    const all = await changed(3);
    const send = sender(all[2]);
    const parts = inParts("Pasted. ".repeat(60));
    const clock = hurry();
    await send(0, parts[0]);
    await waitFor("settled without it", () => server.offers.length > 0 && settled(), clock, 100);
    expect(all[0].text()).toBe("Shared text.");
    for (const p of parts.slice(1)) await send(1, p);
    await until("here", () => all[0].text().includes("Pasted. ") && all[1].text() === all[0].text());
    // The regular snapshot follows, since the last one left the text out.
    const s = all[0].session as unknown as { internals: { joinPerfMs: number }; trySnapshot(force: boolean): void; snapshotAsked: number; snapshotPaid: number };
    expect(s.snapshotAsked).toBeGreaterThan(s.snapshotPaid);
    s.internals.joinPerfMs = -1e9;
    await until("stored", () => server.base === server.len);
    const text = all[0].text();
    const way = after(all[0]);
    for (const p of all) leave(p);
    const n = await open(way);
    await until("the newcomer has it", () => n.text() === text);
  }, 40_000);

  it("a large paste still going out by then is sent again from its first part, so a newcomer gets all of it", async () => {
    const way = await makeRoom();
    const a = await open(way);
    const b = await open(way);
    type(a, "Shared text. ");
    await until("both have it", () => b.text() === "Shared text. ");
    // A slow line: about one part in ten seconds.
    const sock = b.session.socket as unknown as { limits: object; bucket: { frames: number; bytes: number; at: number } };
    sock.limits = { maxFrameBytes: 4_096, framesPerSec: 100, bytesPerSec: 4_096 };
    sock.bucket = { frames: 100, bytes: 0, at: performance.now() };
    const before = server.len;
    const paste = Array.from({ length: 2_500 }, (_, i) => `${i} `.padStart(16, "p")).join("");
    const clock = hurry();
    type(b, paste);
    await until("its first part", () => server.len > before);
    await relink(a, [b]);
    await until("both applied it", () => a.fragments.length === 1 && b.fragments.length === 1);
    // What the first member can offer meanwhile lacks the paste.
    await waitFor("given up on", () => server.offers.some((o) => o.taken && o.by === a.conn() && o.covers > before), clock, 90);
    expect(b.session.socket.hasQueued).toBe(true);
    const n = await open(after(a));
    const offers = server.offers.length;
    await until("the newcomer has it", () => n.text() === b.text() && n.text().includes(paste), 40_000);
    expect(a.text()).toBe(b.text());
    // From the parts, not from the snapshot that follows.
    expect(server.offers).toHaveLength(offers);
  }, 90_000);

  it("an update that is whole in the log is read again, not counted, by a page that missed part of it", async () => {
    const all = await changed(2);
    const parts = inParts("Pasted. ".repeat(60));
    const send = sender(all[1]);
    const clock = hurry();
    await send(0, parts[0]);
    await until("the first page has a part", () => (all[0].session.socket as unknown as { reassembly: Map<string, unknown> }).reassembly.size === 1);
    // As when a crowd of other updates pushes this one out.
    const sock = all[0].session.socket as unknown as { reassembly: Map<string, unknown>; lapse(k: string, g: unknown): void; askFrom: number | null; askedAt: number };
    sock.askedAt = Infinity;
    const [[key, group]] = [...sock.reassembly];
    sock.lapse(key, group);
    for (const p of parts.slice(1)) await send(0, p);
    await waitFor("time for it to be counted", () => false, clock, 80).catch(() => undefined);
    expect(server.offers.filter((o) => o.taken && o.covers === server.len)).toEqual([]);
    sock.askedAt = -Infinity;
    await waitFor("read", () => all[0].text().includes("Pasted. "), clock, 60);
    await waitFor("settled", settled, clock, 60);
    const n = await open(after(all[0]));
    await until("the newcomer has it", () => n.text() === all[0].text());
  }, 40_000);

  it("a server that always says older entries are left gets the document a few times from each page, not with every keystroke", async () => {
    const all = await changed(3);
    Object.defineProperty(server, "beforeRoot", { get: () => server.len });
    const clock = hurry();
    for (const p of all) p.session.olderRoot(true);
    const end = clock() + 100;
    while (clock() < end) {
      type(all[1], "x");
      await sleep(20);
    }
    // At first, and after a refusal, 1, 2, 4 seconds and so on later.
    for (const p of all) expect(server.offers.filter((o) => o.by === p.conn()).length).toBeLessThanOrEqual(8);
  }, 30_000);

  it("the members take their turns further apart the larger the document", () => {
    const MIB = 1024 * 1024;
    expect(rootTurnMs(0, MIB)).toBe(0);
    expect(rootTurnMs(1, 0)).toBe(ROOT_TURN_MS);
    // Eight seconds for the one ahead to send it.
    expect(rootTurnMs(1, MIB)).toBe(ROOT_TURN_MS + 8_000);
    for (let r = 1; r < 32; r++) expect(rootTurnMs(r, MIB) - rootTurnMs(r - 1, MIB)).toBeGreaterThanOrEqual(2_000);
    expect(rootTurnMs(31, MIB)).toBeLessThan(120_000);
  });
});

describe("a member who agreed to a change and lost the connection before hearing of it (review C)", () => {
  afterEach(() => void vi.restoreAllMocks());

  /// B has the text, and A has asked for a new link.
  async function asked(): Promise<{ a: Page; b: Page }> {
    const way = await makeRoom();
    const a = await open(way);
    const b = await open(way);
    type(b, "B's own text.");
    await until("both have it", () => a.text() === "B's own text.");
    expect(await a.session.proposeEviction(null)).toBeNull();
    await until("the question", () => b.prompts.length === 1);
    return { a, b };
  }
  /// Nothing more reaches this page on its connection.
  const mute = (p: Page) => void (p.conn().push = () => {});
  /// The tab comes back, is refused, and the time it goes on asking runs out.
  async function comesBackInVain(p: Page): Promise<void> {
    await until("refused", () => p.awaited.length > 0);
    (p.session as unknown as { missingSince: number }).missingSince = -1e9;
    p.session.socket.resume();
    await until("the end", () => p.gone.length + p.leftOut.length > 0);
  }

  it("keeps the text, and is told that the link has changed or the room is gone", async () => {
    const { a, b } = await asked();
    await b.session.respondToEviction(b.prompts[0], "APPROVE");
    mute(b);
    await until("A has the new link", () => a.fragments.length === 1);
    // The room was to end at a fixed time, and this copy with it.
    (globalThis as { document?: unknown }).document ??= { addEventListener() {}, removeEventListener() {} };
    const s = b.session as unknown as { armExpiryClock(m: object): void; purgeNow(): Promise<void> };
    let wiped = 0;
    s.purgeNow = async () => void (wiped += 1);
    s.armExpiryClock({ kind: "absolute", deadlinePerfMs: performance.now() + 1_500, anchor: { perfAt: 0, wallAt: 0, remainingMs: 0 } });
    b.conn().close();
    await comesBackInVain(b);
    expect(wiped).toBe(0);
    expect(b.awaited).toEqual([true]);
    expect(b.leftOut).toEqual([false]);
    expect(b.gone).toEqual([]);
    expect(b.text()).toBe("B's own text.");
    expect(b.session.socket.isStopped).toBe(true);
    // As for any tab that was left out: it asks the room for nothing more.
    expect(await b.session.proposeEviction(null)).toBe("failed");
    await until("the deadline still holds", () => wiped === 1, 3_000);
  });

  it("also when the page had given up on the vote before it noticed the connection was dead", async () => {
    const { a, b } = await asked();
    await b.session.respondToEviction(b.prompts[0], "APPROVE");
    mute(b);
    await until("A has the new link", () => a.fragments.length === 1);
    // A phone asleep for an hour, whose timers run once more as it wakes.
    const perf = performance.now.bind(performance);
    const date = Date.now;
    vi.spyOn(performance, "now").mockImplementation(() => perf() + 3_600_000);
    vi.spyOn(Date, "now").mockImplementation(() => date() + 3_600_000);
    await b.session.evict.tick();
    expect(b.session.evict.isOpen()).toBe(false);
    b.conn().close();
    await comesBackInVain(b);
    expect(b.leftOut).toEqual([false]);
    expect(b.gone).toEqual([]);
  });

  it("but not a member who was asked and had not agreed", async () => {
    const { b } = await asked();
    mute(b);
    server.verifier = "none";
    b.conn().close();
    await comesBackInVain(b);
    expect(b.awaited).toEqual([false]);
    expect(b.leftOut).toEqual([]);
    expect(b.gone).toEqual([4001]);
  });

  it("nor one who had agreed to shred the room", async () => {
    const { a, b } = await asked();
    await b.session.requestShred();
    await b.session.respondToEviction(b.prompts[0], "APPROVE");
    mute(b);
    await until("A has the new link", () => a.fragments.length === 1);
    b.conn().close();
    await comesBackInVain(b);
    expect(b.leftOut).toEqual([]);
    expect(b.gone).toEqual([4001]);
  });

  it("nor one who has been back in the room since, or whose vote was long over", async () => {
    const { a, b } = await asked();
    // A's page never hears the answer, so nothing changes.
    const push = a.conn().push.bind(a.conn());
    a.conn().push = (f) => void (f[3] !== FT.EVICT_VOTE && push(f));
    await b.session.respondToEviction(b.prompts[0], "APPROVE");
    const first = b.conn();
    first.close();
    await until("B is back", () => b.conn() !== first && b.session.socket.isConnected);
    await until("its vote is over", () => !b.session.evict.isOpen());
    server.verifier = "none";
    b.conn().close();
    await comesBackInVain(b);
    expect(b.leftOut).toEqual([]);
    expect(b.gone).toEqual([4001]);
  });
});

describe("a newcomer still missing the earlier text when a restart brings the room back (review C)", () => {
  /// A has the text but the server never gets its copy under the new link,
  /// and N joined with that link.
  async function missing(): Promise<{ a: Page; n: Page }> {
    const a = await open(await makeRoom());
    type(a, "Earlier text.");
    await until("stored", () => server.len === 1);
    server.deaf = a.conn();
    await relink(a);
    await until("A has the new link", () => a.fragments.length === 1);
    const n = await open(after(a));
    await until("told", () => n.missing.at(-1) === true);
    return { a, n };
  }
  /// Everyone is cut off, and the room comes back with an empty log.
  function restart(): Conn[] {
    const old = server;
    server = Server.current = new Server();
    Object.assign(server, { epoch: old.epoch, root: old.root, verifier: old.verifier, config: old.config, logId: "log after" });
    const were = [...old.conns];
    return were;
  }

  it("is still told so while nobody who has the text is back, and no longer once they are", async () => {
    const { a, n } = await missing();
    const text = a.text();
    const [ofA, ofN] = restart();
    ofN.close();
    await until("N is back alone", () => server.conns.length === 1 && server.len === 1);
    await sleep(100);
    expect(n.missing).toEqual([true]);
    expect(n.text()).toBe("");
    // Its own copy read again on another connection is not the missing text.
    n.conn().close();
    await until("N is back again", () => server.conns.length === 1 && n.session.socket.isConnected);
    await sleep(100);
    expect(n.missing).toEqual([true]);
    ofA.close();
    await until("the text", () => n.text() === text);
    expect(n.missing).toEqual([true, false]);
  }, 20_000);
});
