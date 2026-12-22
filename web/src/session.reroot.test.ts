// What the new link opens after a link change (PROTOCOL.md amendment K). Whole
// sessions, with their real sockets, coordinators and documents, against a
// stand-in for the server that keeps the parts of it that matter here: the
// log, who may compact it, the re-root and the PONG that says where the log
// stands. The server's own tests hold the real one to the same rules.
import { createHash } from "node:crypto";
import * as Y from "yjs";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { decodeCommit } from "./evict/frame";
import { deriveRoomKeys, encryptRoomConfig, parseFragment, randomLinkSecret, randomSalt } from "./keys-session";
import { ROOT_TURN_MS, Session, type SessionEvents } from "./session";
import { buildJsonFrame, concatBytes, FT, HEADER_LEN } from "./transport/frame";
import { fromB64, toB64 } from "./transport/socket";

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

async function until(what: string, f: () => boolean, ms = 8_000): Promise<void> {
  const from = Date.now();
  while (!f()) {
    if (Date.now() - from > ms) throw new Error(`timed out: ${what}`);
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
          ceiling_optout: false, config_blob: this.config, roster: this.roster(), acks: true, indexed: true, heartbeat: true, log_id: "log",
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
  const p = { owed: [], missing: [], tempers: [], prompts: [], fragments: [] } as unknown as Page;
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
    onRoomUnavailable: noop,
    onServerRestart: noop,
    onConnectionRefused: noop,
    onReloadRequired: noop,
    onEvictPrompt: (q) => void p.prompts.push(q.id),
    onReRooted: (r) => void p.fragments.push(r.fragment!),
    onRootOwed: (s) => void p.owed.push(s),
    onEarlierMissing: (m) => void p.missing.push(m),
  };
  p.session = await Session.create({ url: "ws://relay", roomIdHex: ROOM_HEX, ...keys, wayKind: "link", insecureAllowed: true }, events);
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
