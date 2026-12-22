import { afterEach, describe, expect, it, vi } from "vitest";
import { fingerprintWords } from "./crypto/fingerprint";
import { EPOCH_OVERLAP_MS } from "./epoch/rotation";
import { handleFromPubkey } from "./doc/awareness";
import type { ReRooted } from "./evict/coordinator";
import { KEY_STATUS_TEXT, keyStatusReporter, keyStatusText, Session } from "./session";
import { hexOf } from "./evict/statement";
import { toB64 } from "./transport/socket";

/// What a Session's eviction wiring touches, built without a network. Each
/// collaborator records what was asked of it.
function fakeSession(opts: { throwingPage?: boolean; wayKind?: "link" | "pass" } = {}) {
  const calls: string[] = [];
  const shown: { reRooted: unknown[]; removed: number; leftOut: number; ignored: string[]; prompts: unknown[]; keyStatus: (string | null)[] } = {
    reRooted: [],
    removed: 0,
    leftOut: 0,
    ignored: [],
    prompts: [],
    keyStatus: [],
  };
  const boom = (): never => {
    throw new Error("page callback threw");
  };
  const socket = {
    authKey: null as Uint8Array | null,
    replaceAuthKey(k: Uint8Array) {
      calls.push("replaceAuthKey");
      this.authKey = k;
    },
    adoptEpoch(e: number) {
      calls.push(`adoptEpoch ${e}`);
    },
    stopReconnecting() {
      calls.push("stopReconnecting");
    },
    close() {
      calls.push("close");
    },
    dropKeys() {
      calls.push("dropKeys");
    },
    readyForSnapshot: () => false,
  };
  const events = {
    onShredState: (s: string) => {
      calls.push(`onShredState ${s}`);
      if (opts.throwingPage) boom();
    },
    onReRooted: (r: unknown) => {
      shown.reRooted.push(r);
      if (opts.throwingPage) boom();
    },
    onRemoved: () => {
      shown.removed += 1;
      if (opts.throwingPage) boom();
    },
    onLeftOut: () => {
      shown.leftOut += 1;
    },
    onEvictIgnored: (reason: string) => shown.ignored.push(reason),
    onEvictPrompt: (p: unknown) => shown.prompts.push(p),
    onKeyStatus: (m: string | null) => {
      shown.keyStatus.push(m);
      if (opts.throwingPage) boom();
    },
    onTemper: () => {},
  };
  const keyring = {
    forgot: 0,
    forgetBeforeRoot() {
      this.forgot += 1;
    },
  };
  const s = Object.create(Session.prototype) as Record<string, unknown>;
  Object.assign(s, {
    cfg: { roomIdHex: "07".repeat(16), contentKey: "old-content", chainKey: "old-chain", wayKind: opts.wayKind ?? "link" },
    socket,
    events,
    keyring,
    keyStatus: keyStatusReporter(events),
    securityLevel: "highest",
    sealed: null,
    rerootAt: null,
    rootDebt: null,
    rootSaid: null,
    missingBelow: 0,
    removedSaid: false,
    destroyed: false,
    snapshotSoonTimer: null,
    snapshotAsked: 0,
    snapshotPaid: 0,
    machine: {
      reset: () => calls.push("shred reset"),
    },
    coordinator: {
      reRooted: () => {
        calls.push("reRooted");
        // As the real one does: it reports "ok" last.
        (s as unknown as { reportKeyStatus(x: string): void }).reportKeyStatus("ok");
      },
      exclusive: <T>(fn: () => Promise<T>) => fn(),
    },
    internals: { roster: new Map(), myPeerId: "" },
    doc: {
      destroy: () => calls.push("doc destroy"),
    },
  });
  return { s, session: s as unknown as SessionPrivates, socket, calls, shown, keyring };
}

interface SessionPrivates {
  applyReRoot(r: ReRooted): void;
  forgetOldRoot(): Promise<void>;
  olderRoot(held: boolean): void;
  payRoot(): void;
  removedFromRoom(): void;
  evictRefused(reason: string): void;
  evictStateChanged(state: string, reason?: string, vote?: { id: string; mine: boolean }): void;
  respondToEviction(id: string, choice: "APPROVE" | "REJECT"): Promise<void>;
  raiseEvictPrompt(p: { requestId: Uint8Array; proposerKey: Uint8Array; target: Uint8Array | null; targetKey: Uint8Array | null; targetAbsent?: boolean }): Promise<void>;
  proposeEviction(targetKey: Uint8Array | null, passphrase?: string): Promise<string | null>;
  sealedConfig(): { ttl: { kind: string; secs: number }; ceilingOptout: boolean; level: string };
  carryOver(): boolean;
}

function reRooted(kind: "link" | "pass", targetKey: Uint8Array | null): { r: ReRooted; authKey: Uint8Array; seedCopy: Uint8Array } {
  const authKey = new Uint8Array(32).fill(7);
  const fingerprintSeed = new Uint8Array(32).fill(9);
  const r: ReRooted = {
    root: 5,
    way: { kind, secret: new Uint8Array(32).fill(3), salt: new Uint8Array(16).fill(4), phrase: kind === "pass" ? "correct horse battery staple" : "" },
    keys: {
      authKey,
      verifier: new Uint8Array(32),
      contentKey: "new-content" as unknown as CryptoKey,
      chainKey: "new-chain" as unknown as CryptoKey,
      confirm: new Uint8Array(32),
      fingerprintSeed,
    },
    target: targetKey ? new Uint8Array(16).fill(2) : null,
    targetKey,
    handedTo: [new Uint8Array(16).fill(3)],
    listed: [],
  };
  return { r, authKey, seedCopy: fingerprintSeed.slice() };
}

afterEach(() => {
  vi.useRealTimers();
});

describe("a re-root this tab applied", () => {
  it("hands the socket the new auth key, opens the room with the new keys, and ends any shred vote, all before it returns", () => {
    const { s, session, socket, calls } = fakeSession();
    const { r, authKey } = reRooted("link", null);
    session.applyReRoot(r);
    expect(calls.slice(0, 5)).toEqual(["replaceAuthKey", "adoptEpoch 5", "reRooted", "shred reset", "onShredState IDLE"]);
    expect(socket.authKey).toBe(authKey);
    // The socket owns it now: nothing here zeroed it.
    expect(authKey.every((b) => b === 7)).toBe(true);
    const cfg = s.cfg as { contentKey: unknown; chainKey: unknown };
    expect(cfg.contentKey).toBe("new-content");
    expect(cfg.chainKey).toBe("new-chain");
  });

  it("wipes the way in and the fingerprint seed before it returns, and shows the new link and fingerprint once", async () => {
    const { session, shown } = fakeSession();
    const { r, seedCopy } = reRooted("link", null);
    session.applyReRoot(r);
    expect(r.way.secret.every((b) => b === 0)).toBe(true);
    expect(r.keys.fingerprintSeed.every((b) => b === 0)).toBe(true);
    await vi.waitFor(() => expect(shown.reRooted).toHaveLength(1));
    const got = shown.reRooted[0] as { fragment: string; passphrase: string | null; fingerprint: string; removed: string | null };
    expect(got.fragment).toMatch(/^#k=.+&s=.+$/);
    expect(got.passphrase).toBeNull();
    expect(got.removed).toBeNull();
    expect(got.fingerprint).toBe(fingerprintWords(seedCopy).join("-").toUpperCase());
  });

  it("shows a shared room's new passphrase, and names who was removed by their key", async () => {
    const { session, shown } = fakeSession({ wayKind: "pass" });
    const targetKey = new Uint8Array(32).fill(42);
    const { r } = reRooted("pass", targetKey);
    session.applyReRoot(r);
    expect(r.way.phrase).toBe("");
    await vi.waitFor(() => expect(shown.reRooted).toHaveLength(1));
    const got = shown.reRooted[0] as { fragment: string | null; passphrase: string | null; removed: string | null };
    expect(got.fragment).toBeNull();
    expect(got.passphrase).toBe("correct horse battery staple");
    expect(got.removed).toBe(await handleFromPubkey(targetKey));
    expect((got as { removedAbsent?: boolean }).removedAbsent).toBe(false);
  });

  it("says the removed person was not connected when nobody held their key (audit V4, review M1)", async () => {
    const { session, shown } = fakeSession();
    const { r } = reRooted("link", new Uint8Array(32).fill(42));
    session.applyReRoot({ ...r, targetAbsent: true } as ReRooted);
    await vi.waitFor(() => expect(shown.reRooted).toHaveLength(1));
    expect((shown.reRooted[0] as { removedAbsent?: boolean }).removedAbsent).toBe(true);
  });

  it("never throws, and still finishes, when every page callback throws", async () => {
    const { session, socket, calls, shown } = fakeSession({ throwingPage: true });
    const { r, authKey } = reRooted("link", new Uint8Array(32).fill(1));
    expect(() => session.applyReRoot(r)).not.toThrow();
    expect(socket.authKey).toBe(authKey);
    expect(authKey.every((b) => b === 7)).toBe(true);
    expect(calls).toContain("reRooted");
    expect(calls).toContain("shred reset");
    expect(r.way.secret.every((b) => b === 0)).toBe(true);
    expect(r.keys.fingerprintSeed.every((b) => b === 0)).toBe(true);
    await vi.waitFor(() => expect(shown.reRooted).toHaveLength(1));
  });
});

describe("a re-root this tab applied (fix wave 1)", () => {
  it("does not hide a failure to switch the send cipher: the socket stops, the secrets are wiped, and the throw reaches the coordinator", () => {
    const { session, socket, calls } = fakeSession();
    socket.adoptEpoch = () => {
      throw new Error("no cipher");
    };
    const { r } = reRooted("link", null);
    expect(() => session.applyReRoot(r)).toThrow("no cipher");
    expect(calls).toContain("stopReconnecting");
    expect(r.way.secret.every((b) => b === 0)).toBe(true);
    expect(r.keys.fingerprintSeed.every((b) => b === 0)).toBe(true);
  });

  it("keeps no reference to the old auth key, which the socket zeroed", () => {
    const { s, session } = fakeSession();
    const old = new Uint8Array(32).fill(1);
    (s.cfg as Record<string, unknown>).authKey = old;
    const { r, authKey } = reRooted("link", null);
    session.applyReRoot(r);
    expect((s.cfg as { authKey: Uint8Array }).authKey).toBe(authKey);
  });

  it("queues the forgetting of old keys at most once while the epoch queue is held up", async () => {
    vi.useFakeTimers();
    const { s, session, keyring } = fakeSession();
    let release: () => void = () => {};
    const blocker = new Promise<void>((res) => (release = res));
    let queued = 0;
    (s.coordinator as { exclusive: unknown }).exclusive = <T>(fn: () => Promise<T>): Promise<T> => {
      queued += 1;
      return blocker.then(fn);
    };
    session.applyReRoot(reRooted("link", null).r);
    session.olderRoot(false);
    vi.advanceTimersByTime(EPOCH_OVERLAP_MS);
    const runs = [session.forgetOldRoot(), session.forgetOldRoot(), session.forgetOldRoot()];
    expect(queued).toBe(1);
    release();
    await Promise.all(runs);
    expect(keyring.forgot).toBe(1);
  });

  it("says in a shared room that its passphrase changed, never its link", () => {
    const shown: (string | null)[] = [];
    const report = keyStatusReporter({ onKeyStatus: (m) => shown.push(m), onTemper: () => {} }, keyStatusText("pass"));
    report("left-out");
    expect(shown[0]).toMatch(/passphrase changed/);
    expect(shown[0]).not.toMatch(/\blink\b/);
    expect(keyStatusText("link")["left-out"]).toMatch(/link changed/);
    expect(keyStatusText("link")["left-out"]).not.toMatch(/passphrase/);
    for (const t of [...Object.values(keyStatusText("pass")), ...Object.values(keyStatusText("link"))]) {
      if (t === null) continue;
      expect(t).not.toMatch(/\u2014/);
      expect(t).not.toMatch(/\bwe\b/i);
    }
  });
});

describe("the keys from before a re-root", () => {
  it("are kept until the server's log holds nothing older and the overlap has passed", async () => {
    vi.useFakeTimers();
    const { session, keyring } = fakeSession();
    session.applyReRoot(reRooted("link", null).r);
    await session.forgetOldRoot();
    expect(keyring.forgot).toBe(0);
    // The overlap passes, but the log still holds something from before.
    vi.advanceTimersByTime(EPOCH_OVERLAP_MS);
    await session.forgetOldRoot();
    expect(keyring.forgot).toBe(0);
    // A snapshot took its place.
    session.olderRoot(false);
    await session.forgetOldRoot();
    expect(keyring.forgot).toBe(1);
    // Once is enough.
    await session.forgetOldRoot();
    expect(keyring.forgot).toBe(1);
  });

  it("are kept while the overlap runs, even once nothing older is left", async () => {
    vi.useFakeTimers();
    const { session, keyring } = fakeSession();
    session.applyReRoot(reRooted("link", null).r);
    session.olderRoot(false);
    vi.advanceTimersByTime(EPOCH_OVERLAP_MS - 1);
    await session.forgetOldRoot();
    expect(keyring.forgot).toBe(0);
    vi.advanceTimersByTime(1);
    await session.forgetOldRoot();
    expect(keyring.forgot).toBe(1);
  });

  it("are not forgotten for what the server said before the latest re-root", async () => {
    vi.useFakeTimers();
    const { session, keyring } = fakeSession();
    session.applyReRoot(reRooted("link", null).r);
    session.olderRoot(false);
    // A second re-root starts the wait again.
    session.applyReRoot(reRooted("link", null).r);
    vi.advanceTimersByTime(EPOCH_OVERLAP_MS);
    await session.forgetOldRoot();
    expect(keyring.forgot).toBe(0);
  });

  it("are not forgotten because this tab sent a snapshot, only once the server says nothing older is left", async () => {
    vi.useFakeTimers();
    const { s, session, keyring } = fakeSession();
    const me = new Uint8Array(16).fill(1);
    const covers: bigint[] = [];
    Object.assign(s, {
      internals: { roster: new Map([[toB64(me), { peerId: me, joinedAtSeq: 1 }]]), myPeerId: toB64(me), joinPerfMs: 0 },
      doc: { cursor: { watermark: 10, hasGap: false }, createSnapshot: async (c: bigint) => (covers.push(c), true) },
    });
    Object.assign(s.socket as object, { canOfferSnapshot: () => true, serverHasRead: async () => true, endOlderSplits: () => {}, olderRootEnd: 10 });
    session.applyReRoot(reRooted("link", null).r);
    expect(covers).toEqual([10n]);
    // The server read it, and an old edit is still in the log behind it.
    session.olderRoot(true);
    await vi.advanceTimersByTimeAsync(EPOCH_OVERLAP_MS);
    await session.forgetOldRoot();
    expect(keyring.forgot).toBe(0);
    // What the server said before a second change does not count after it.
    session.olderRoot(false);
    session.applyReRoot(reRooted("link", null).r);
    await vi.advanceTimersByTimeAsync(EPOCH_OVERLAP_MS);
    await session.forgetOldRoot();
    expect(keyring.forgot).toBe(0);
    session.olderRoot(false);
    await session.forgetOldRoot();
    expect(keyring.forgot).toBe(1);
  });

  it("are forgotten on the epoch queue, after a task already queued there", async () => {
    vi.useFakeTimers();
    const { s, session, keyring } = fakeSession();
    let release: () => void = () => {};
    const blocker = new Promise<void>((res) => (release = res));
    let tail: Promise<unknown> = Promise.resolve();
    (s.coordinator as { exclusive: unknown }).exclusive = <T>(fn: () => Promise<T>): Promise<T> => {
      const run = tail.then(fn, fn);
      tail = run.catch(() => undefined);
      return run;
    };
    const queued = (s.coordinator as { exclusive<T>(fn: () => Promise<T>): Promise<T> }).exclusive(() => blocker);
    session.applyReRoot(reRooted("link", null).r);
    session.olderRoot(false);
    vi.advanceTimersByTime(EPOCH_OVERLAP_MS);
    const forgetting = session.forgetOldRoot();
    await Promise.resolve();
    expect(keyring.forgot).toBe(0);
    release();
    await queued;
    await forgetting;
    expect(keyring.forgot).toBe(1);
  });

  it("are kept when another re-root lands while the forgetting waits on the queue", async () => {
    vi.useFakeTimers();
    const { s, session, keyring } = fakeSession();
    let release: () => void = () => {};
    const blocker = new Promise<void>((res) => (release = res));
    let tail: Promise<unknown> = Promise.resolve();
    const exclusive = <T>(fn: () => Promise<T>): Promise<T> => {
      const run = tail.then(fn, fn);
      tail = run.catch(() => undefined);
      return run;
    };
    (s.coordinator as { exclusive: unknown }).exclusive = exclusive;
    const queued = exclusive(() => blocker);
    session.applyReRoot(reRooted("link", null).r);
    session.olderRoot(false);
    vi.advanceTimersByTime(EPOCH_OVERLAP_MS);
    // The next commit is applied by a task already queued when the timer
    // finds the old keys due.
    void exclusive(async () => session.applyReRoot(reRooted("link", null).r));
    const forgetting = session.forgetOldRoot();
    release();
    await queued;
    await forgetting;
    expect(keyring.forgot).toBe(0);
  });
});

describe("a tab the room removed", () => {
  it("stops reconnecting and says so once, whether 4014, a commit naming its key, or both reached it", () => {
    const { session, calls, shown } = fakeSession();
    session.removedFromRoom();
    session.removedFromRoom();
    expect(shown.removed).toBe(1);
    expect(calls.filter((c) => c === "stopReconnecting")).toHaveLength(1);
  });

  it("keeps the document it holds: nothing is destroyed, closed or wiped", () => {
    const { session, calls } = fakeSession();
    session.removedFromRoom();
    expect(calls).not.toContain("doc destroy");
    expect(calls).not.toContain("close");
    expect(calls).not.toContain("dropKeys");
  });

  it("does not throw when the page's callback does", () => {
    const { session } = fakeSession({ throwingPage: true });
    expect(() => session.removedFromRoom()).not.toThrow();
  });

  it("does not try to bring the room back after a restart", () => {
    const { s, session } = fakeSession();
    Object.assign(s.socket as object, { heldRestartTicket: () => ({ ticket: "t", at: Date.now() }) });
    (s.cfg as Record<string, unknown>).restoreRoom = async () => "restored";
    session.removedFromRoom();
    expect(session.carryOver()).toBe(false);
  });
});

describe("what the session says about eviction frames", () => {
  it("shows a commit that failed its checks as a refused key change", () => {
    const { session, shown } = fakeSession();
    session.evictRefused("commit-signature");
    expect(shown.keyStatus).toEqual([KEY_STATUS_TEXT.refused]);
    expect(shown.ignored).toEqual([]);
  });

  // The server had already applied every one of these: it relays a commit
  // only then. Whatever this tab makes of it, its old key opens nothing now,
  // and it used to reconnect with that key, be refused, and let the text go.
  it.each(["malformed-commit", "commit-signature", "commit-policy", "commit-keys", "commit-config", "commit-kdf"])(
    "stops, and keeps its text, after refusing a commit the room took (%s, audit SC-2)",
    (reason) => {
      const { session, calls, shown } = fakeSession();
      session.evictRefused(reason);
      session.evictRefused(reason);
      expect(calls.filter((c) => c === "stopReconnecting")).toHaveLength(1);
      expect(calls).not.toContain("doc destroy");
      expect(shown.leftOut).toBe(1);
      expect((session as unknown as { awaitRoom(): boolean }).awaitRoom()).toBe(false);
    },
  );

  it("stops the same way, with no alarm, when the commit it refuses is its own", () => {
    const { session, calls, shown } = fakeSession();
    session.evictStateChanged("FAILED", "commit-config");
    session.evictRefused("commit-config");
    expect(calls).toContain("stopReconnecting");
    expect(shown.leftOut).toBe(1);
    expect(shown.keyStatus).toEqual([]);
  });

  it("says it was left out, not that someone interfered, when Argon2id could not run here", () => {
    const { session, shown } = fakeSession();
    session.evictRefused("commit-kdf");
    expect(shown.keyStatus).toEqual([KEY_STATUS_TEXT["left-out"]]);
  });

  it("goes on when a commit only lost a race, or a request was ignored", () => {
    const { session, calls } = fakeSession();
    session.evictRefused("commit-stale");
    session.evictRefused("roster-mismatch");
    expect(calls).not.toContain("stopReconnecting");
  });

  it("passes on any other refusal as a request ignored", () => {
    const { session, shown } = fakeSession();
    session.evictRefused("roster-mismatch");
    expect(shown.ignored).toEqual(["roster-mismatch"]);
    expect(shown.keyStatus).toEqual([]);
  });

  it("names who asked and who would be removed by their keys", async () => {
    const { session, shown } = fakeSession();
    const proposerKey = new Uint8Array(32).fill(5);
    const targetKey = new Uint8Array(32).fill(6);
    await session.raiseEvictPrompt({ requestId: new Uint8Array(16), proposerKey, target: new Uint8Array(16), targetKey });
    expect(shown.prompts).toEqual([
      { id: toB64(new Uint8Array(16)), by: await handleFromPubkey(proposerKey), who: await handleFromPubkey(targetKey), absent: false },
    ]);
  });

  it("says when nobody in the room holds the key a request names (audit V4, review M1)", async () => {
    const { session, shown } = fakeSession();
    const proposerKey = new Uint8Array(32).fill(5);
    const targetKey = new Uint8Array(32).fill(6);
    await session.raiseEvictPrompt({ requestId: new Uint8Array(16), proposerKey, target: new Uint8Array(16), targetKey, targetAbsent: true });
    expect(shown.prompts).toEqual([
      { id: toB64(new Uint8Array(16)), by: await handleFromPubkey(proposerKey), who: await handleFromPubkey(targetKey), absent: true },
    ]);
  });

  it("tells a tab left out of a re-root what happened without the tampering alarm", () => {
    // Controller's decision (fix wave 1, M4): the alarm means possible
    // tampering and sticks over a later SECURE. A member left out of a
    // re-root, or one that joined after the request, was not tampered with.
    const tempers: string[] = [];
    const shown: { m: string | null; alarming: boolean }[] = [];
    const report = keyStatusReporter({ onKeyStatus: (m, alarming) => shown.push({ m, alarming }), onTemper: (t) => tempers.push(t) });
    report("left-out");
    expect(report.alarming()).toBe(false);
    expect(tempers).toEqual([]);
    expect(shown).toEqual([{ m: KEY_STATUS_TEXT["left-out"], alarming: false }]);
  });

  it("does not raise the alarm for a commit that lost a race to another one", () => {
    const { session, shown } = fakeSession();
    session.evictRefused("commit-stale");
    expect(shown.keyStatus).toEqual([]);
    expect(shown.ignored).toEqual([]);
  });

  it("does not raise the alarm when this tab's own commit fails, and still does for anyone else's", async () => {
    const { session, shown } = fakeSession();
    // The coordinator ends this tab's vote, then refuses the commit, in one go.
    session.evictStateChanged("FAILED", "commit-keys");
    session.evictRefused("commit-keys");
    expect(shown.keyStatus).toEqual([]);
    // Someone else's commit with the same fault, straight after.
    session.evictRefused("commit-keys");
    expect(shown.keyStatus).toEqual([KEY_STATUS_TEXT.refused]);
  });

  it("forgets that its own commit failed once the coordinator's task is over", async () => {
    const { session, shown } = fakeSession();
    session.evictStateChanged("FAILED", "commit-config");
    await Promise.resolve();
    session.evictRefused("commit-config");
    expect(shown.keyStatus).toEqual([KEY_STATUS_TEXT.refused]);
  });

  it("raises no prompt for a vote that ended while the names were worked out", async () => {
    const { s, session, shown } = fakeSession();
    const requestId = new Uint8Array(16).fill(3);
    const machine = { state: "VOTING", current: () => ({ request: { id: requestId } }) };
    // Open and collecting answers: the one request the machine holds.
    s.evict = { isVoting: (id: Uint8Array) => machine.state === "VOTING" && hexOf(machine.current().request.id) === hexOf(id) };
    const prompt = { requestId, proposerKey: new Uint8Array(32).fill(5), target: null, targetKey: null };
    const raising = session.raiseEvictPrompt(prompt);
    machine.state = "CANCELLED";
    await raising;
    expect(shown.prompts).toEqual([]);
    machine.state = "VOTING";
    await session.raiseEvictPrompt(prompt);
    expect(shown.prompts).toHaveLength(1);
    // A different request open now is not the one asked about.
    await session.raiseEvictPrompt({ ...prompt, requestId: new Uint8Array(16).fill(4) });
    expect(shown.prompts).toHaveLength(1);
  });
});

describe("answering one of several open votes (V1)", () => {
  it("raises a prompt for each open request, naming it, and answers the request the prompt named", async () => {
    const { s, session, shown } = fakeSession();
    const first = new Uint8Array(16).fill(3);
    const second = new Uint8Array(16).fill(4);
    const vote = vi.fn(async () => undefined);
    s.evict = { isVoting: () => true, vote };
    const proposerKey = new Uint8Array(32).fill(5);
    await session.raiseEvictPrompt({ requestId: first, proposerKey, target: null, targetKey: null });
    await session.raiseEvictPrompt({ requestId: second, proposerKey, target: null, targetKey: null });
    expect((shown.prompts as { id: string }[]).map((p) => p.id)).toEqual([toB64(first), toB64(second)]);
    await session.respondToEviction(toB64(second), "REJECT");
    expect(vote).toHaveBeenCalledWith(second, "REJECT");
  });

  it("passes on which request a state is about, and whether it is this tab's own", () => {
    const { s, session } = fakeSession();
    const states: unknown[][] = [];
    (s.events as Record<string, unknown>).onEvictState = (...args: unknown[]) => states.push(args);
    session.evictStateChanged("REJECTED", undefined, { id: "AAAA", mine: false });
    expect(states).toEqual([["REJECTED", undefined, { id: "AAAA", mine: false }]]);
  });
});

describe("asking the room", () => {
  it("holds a shared room's new passphrase to the create form's strength check before anyone is asked", async () => {
    const { s, session } = fakeSession({ wayKind: "pass" });
    const propose = vi.fn();
    s.evict = { propose };
    expect(await session.proposeEviction(null, "short")).toBe("weak-passphrase");
    expect(await session.proposeEviction(null)).toBe("weak-passphrase");
    expect(propose).not.toHaveBeenCalled();
  });

  it("says the person has left when no connection holds their key", async () => {
    const { s, session } = fakeSession();
    const other = { peerId: new Uint8Array(16).fill(8), pubkey: new Uint8Array(32).fill(2), joinedAtSeq: 2 };
    (s.internals as { roster: Map<string, unknown> }).roster.set(toB64(other.peerId), other);
    const propose = vi.fn();
    s.evict = { propose };
    expect(await session.proposeEviction(new Uint8Array(32).fill(1))).toBe("target-gone");
    expect(propose).not.toHaveBeenCalled();
  });

  it("finds the person by their key when the connection the dialog showed has gone (audit V4)", async () => {
    const { s, session } = fakeSession();
    // The dialog listed them under one connection; only another, under the
    // same key, is listed now.
    const now = { peerId: new Uint8Array(16).fill(9), pubkey: new Uint8Array(32).fill(1), joinedAtSeq: 5 };
    (s.internals as { roster: Map<string, unknown> }).roster.set(toB64(now.peerId), now);
    const propose = vi.fn(async () => null);
    s.evict = { propose };
    expect(await session.proposeEviction(new Uint8Array(32).fill(1))).toBeNull();
    expect((propose.mock.calls[0] as unknown as [unknown])[0]).toBe(now);
  });

  it("lists each other person once, by key, however many connections they hold (audit V4)", async () => {
    const { s, session } = fakeSession();
    const mine = new Uint8Array(32).fill(7);
    s.identity = { publicKeyRaw: mine };
    (s.internals as { myPeerId: string }).myPeerId = toB64(new Uint8Array(16).fill(1));
    const roster = (s.internals as { roster: Map<string, unknown> }).roster;
    const entries = [
      { peerId: new Uint8Array(16).fill(1), pubkey: mine, joinedAtSeq: 1 },
      { peerId: new Uint8Array(16).fill(2), pubkey: new Uint8Array(32).fill(3), joinedAtSeq: 2 },
      { peerId: new Uint8Array(16).fill(3), pubkey: new Uint8Array(32).fill(4), joinedAtSeq: 3 },
      { peerId: new Uint8Array(16).fill(4), pubkey: new Uint8Array(32).fill(3), joinedAtSeq: 4 },
      { peerId: new Uint8Array(16).fill(5), pubkey: mine, joinedAtSeq: 5 },
    ];
    for (const e of entries) roster.set(toB64(e.peerId), e);
    const rows = await (session as unknown as { evictCandidates(): Promise<{ key: Uint8Array; handle: string }[]> }).evictCandidates();
    expect(rows.map((r) => r.key[0])).toEqual([3, 4]);
  });

  it("hands a private room's new link to the coordinator with the listed member", async () => {
    const { s, session } = fakeSession();
    const target = { peerId: new Uint8Array(16).fill(8), pubkey: new Uint8Array(32).fill(1), joinedAtSeq: 2 };
    (s.internals as { roster: Map<string, unknown> }).roster.set(toB64(target.peerId), target);
    const propose = vi.fn(async () => null);
    s.evict = { propose };
    expect(await session.proposeEviction(target.pubkey.slice())).toBeNull();
    expect(propose).toHaveBeenCalledTimes(1);
    const [victim, way] = propose.mock.calls[0] as unknown as [unknown, { kind: string; secret: Uint8Array }];
    expect(victim).toBe(target);
    expect(way.kind).toBe("link");
    expect(way.secret).toHaveLength(32);
  });

  it("seals the room's own config into a commit, or the strictest one when none opened", () => {
    const { s, session } = fakeSession();
    expect(session.sealedConfig()).toEqual({ ttl: { kind: "none", secs: 0 }, ceilingOptout: false, level: "highest" });
    s.sealed = { ttl: { kind: "absolute", secs: 86_400 }, ceilingOptout: true, level: "everyday" };
    expect(session.sealedConfig()).toEqual({ ttl: { kind: "absolute", secs: 86_400 }, ceilingOptout: true, level: "everyday" });
  });
});
