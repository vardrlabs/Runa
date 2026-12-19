import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import fc from "fast-check";
import { generateIdentity, type Identity } from "../crypto/identity";
import { rosterHash, type RosterEntry } from "./roster";
import {
  cancelApplies,
  SEEN_REQUEST_LIMIT,
  SHRED_DEADLINE_MAX_MS,
  ShredMachine,
  type MachineHooks,
  type ShredRequest,
  type ShredVote,
} from "./machine";

function toB64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

interface Harness {
  machine: ShredMachine;
  identities: Map<string, Identity>;
  roster: RosterEntry[];
  hooks: MachineHooks & {
    approvals: string[];
    rejections: string[];
    expirations: string[];
    stalls: [string, string[]][];
    guardRejects: string[];
  };
}

async function makeHarness(peerCount: number): Promise<Harness> {
  const roster: RosterEntry[] = [];
  const identities = new Map<string, Identity>();
  for (let i = 0; i < peerCount; i++) {
    const identity = await generateIdentity();
    const peerIdB64 = toB64(new Uint8Array(16).fill(i + 1));
    identities.set(peerIdB64, identity);
    roster.push({ peerId: new Uint8Array(16).fill(i + 1), pubkey: identity.publicKeyRaw, joinedAtSeq: i + 1 });
  }
  const hooks = {
    approvals: [] as string[],
    rejections: [] as string[],
    expirations: [] as string[],
    stalls: [] as [string, string[]][],
    guardRejects: [] as string[],
    onApproved(id: string) { this.approvals.push(id); },
    onRejected(id: string) { this.rejections.push(id); },
    onExpired(id: string) { this.expirations.push(id); },
    onStalled(id: string, waiting: string[]) { this.stalls.push([id, waiting]); },
    onVoteRejectedByGuard(reason: string) { this.guardRejects.push(reason); },
  };
  const initiatorB64 = [...identities.keys()][0];
  const machine = new ShredMachine(identities.get(initiatorB64)!, initiatorB64, () => roster, hooks);
  return { machine, identities, roster, hooks };
}

describe("shred consensus machine fails closed (spec §5.6)", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("unanimous approves only when every frozen-roster peer approves", async () => {
    const h = await makeHarness(3);
    const req = await h.machine.createRequest("room", 0, 60_000);
    expect(h.machine.state).toBe("VOTING");
    const others = [...h.identities.keys()].slice(1);
    for (const [i, key] of others.entries()) {
      await h.machine.onVoteIncoming(await makeVote(h, key, req.requestId, "APPROVE"));
      const isLast = i === others.length - 1;
      expect(h.hooks.approvals.length).toBe(isLast ? 1 : 0);
      expect(h.machine.state).toBe(isLast ? "APPROVED" : "VOTING");
    }
    expect(h.machine.state).toBe("APPROVED");
    expect(h.hooks.approvals).toEqual([req.requestId]);
  });

  it("any reject ends a unanimous request immediately", async () => {
    const h = await makeHarness(4);
    const req = await h.machine.createRequest("room", 0, 60_000);
    await h.machine.onVoteIncoming(await makeVote(h, [...h.identities.keys()][1], req.requestId, "APPROVE"));
    await h.machine.onVoteIncoming(await makeVote(h, [...h.identities.keys()][2], req.requestId, "REJECT"));
    expect(h.machine.state).toBe("REJECTED");
    expect(h.hooks.rejections).toEqual([req.requestId]);
    const late = await makeVote(h, [...h.identities.keys()][3], req.requestId, "APPROVE");
    await h.machine.onVoteIncoming(late);
    expect(h.hooks.approvals.length).toBe(0);
  });

  it("forged signatures are dropped with a warning, never counted", async () => {
    const h = await makeHarness(2);
    const req = await h.machine.createRequest("room", 0, 60_000);
    const forged = await makeVote(h, [...h.identities.keys()][1], req.requestId, "APPROVE");
    forged.sig = forged.sig.slice(0, -4) + "AAAA";
    await h.machine.onVoteIncoming(forged);
    expect(h.machine.state).toBe("VOTING");
    expect(h.hooks.guardRejects).toContain("bad-signature");
  });

  it("duplicate votes are dropped", async () => {
    const h = await makeHarness(2);
    const req = await h.machine.createRequest("room", 0, 60_000);
    const v1 = await makeVote(h, [...h.identities.keys()][1], req.requestId, "REJECT");
    await h.machine.onVoteIncoming(v1);
    const v2 = await makeVote(h, [...h.identities.keys()][1], req.requestId, "APPROVE");
    await h.machine.onVoteIncoming(v2);
    expect(h.machine.state).toBe("REJECTED");
    expect(h.machine.tally().approvals).toBe(1);
  });

  it("votes from peers outside the frozen roster never count", async () => {
    const h = await makeHarness(2);
    const outsider = await generateIdentity();
    const req = await h.machine.createRequest("room", 0, 60_000);
    const vote: ShredVote = {
      type: "SHRED_VOTE",
      requestId: req.requestId,
      roomIdB64: "room",
      epoch: 0,
      voterPeerIdB64: toB64(outsider.publicKeyRaw.slice(0, 16)),
      voterPubKeyB64: toB64(outsider.publicKeyRaw),
      vote: "APPROVE",
      rosterHash: req.rosterHash,
      alg: outsider.alg,
      sig: "",
    };
    vote.sig = await signAs(outsider, vote);
    await h.machine.onVoteIncoming({ ...vote } as ShredVote);
    expect(h.machine.state).toBe("VOTING");
    expect(h.hooks.guardRejects).toContain("unknown-voter");
  });

  it("roster mismatch blocks a request outright", async () => {
    const h = await makeHarness(3);
    const attacker = await generateIdentity();
    const hiddenRoster = h.roster.slice(0, 2);
    const maliciousReq = {
      type: "SHRED_REQUEST" as const,
      requestId: "fake",
      roomIdB64: "room",
      epoch: 0,
      policy: "UNANIMOUS" as const,
      threshold: null,
      rosterHash: await rosterHash(hiddenRoster),
      initiatorPeerIdB64: [...h.identities.keys()][0],
      initiatorPubKeyB64: toB64(attacker.publicKeyRaw),
      alg: attacker.alg,
      issuedAt: Date.now(),
      deadlineMs: 60_000,
      sig: "",
    };
    const accepted = await h.machine.onRequestIncoming(maliciousReq);
    expect(accepted).toBe(false);
    expect(h.machine.state).toBe("IDLE");
  });

  it("deadline expiry fails closed", async () => {
    const h = await makeHarness(3);
    await h.machine.createRequest("room", 0, 5000);
    vi.advanceTimersByTime(6000);
    expect(h.machine.state).toBe("EXPIRED");
    expect(h.hooks.approvals.length).toBe(0);
  });

  it("unreachable peers stall unanimous requests instead of counting as approval", async () => {
    const h = await makeHarness(3);
    const keys = [...h.identities.keys()];
    const req = await h.machine.createRequest("room", 0, 60_000);
    await h.machine.onVoteIncoming(await makeVote(h, keys[1], req.requestId, "APPROVE"));
    h.machine.markUnreachable(keys[2]);
    expect(h.machine.state).toBe("STALLED");
    expect(h.hooks.approvals.length).toBe(0);
    await h.machine.onVoteIncoming(await makeVote(h, keys[2], req.requestId, "APPROVE"));
    expect(h.machine.state).toBe("APPROVED");
  });

  it("refuses an INITIATOR request from an older or hostile peer", async () => {
    // The policy is gone from this build, but nothing stops a peer putting it
    // on the wire. Receiving one must not approve anything.
    const h = await makeHarness(3);
    const initiator = [...h.identities.keys()][1];
    const forged = {
      type: "SHRED_REQUEST",
      requestId: "forged",
      roomIdB64: "room",
      epoch: 0,
      policy: "INITIATOR",
      threshold: null,
      rosterHash: await rosterHash(h.roster),
      initiatorPeerIdB64: initiator,
      initiatorPubKeyB64: "",
      alg: "Ed25519",
      issuedAt: Date.now(),
      deadlineMs: 60_000,
      sig: "",
    } as unknown as Parameters<typeof h.machine.onRequestIncoming>[0];
    expect(await h.machine.onRequestIncoming(forged)).toBe(false);
    expect(h.hooks.approvals.length).toBe(0);
    expect(h.machine.state).toBe("IDLE");
  });

  it("model check: no random sequence of valid/forged/duplicate/unreachable events ever destroys without meeting policy", async () => {
    const h = await makeHarness(4);
    const keys = [...h.identities.keys()];
    const req = await h.machine.createRequest("room", 0, 60_000);

    const voteArb = fc.record({
      which: fc.nat(keys.length),
      kind: fc.constantFrom("approve", "reject", "forge", "duplicate", "unreachable", "heartbeat") as fc.Arbitrary<
        "approve" | "reject" | "forge" | "duplicate" | "unreachable" | "heartbeat"
      >,
    });

    await fc.assert(
      fc.asyncProperty(fc.array(voteArb, { maxLength: 40 }), async (cmds) => {
        const fresh = await makeHarness(4);
        const freshKeys = [...fresh.identities.keys()];
        const r = await fresh.machine.createRequest("room", 0, 60_000);
        for (const cmd of cmds) {
          const voter = freshKeys[cmd.which % freshKeys.length];
          switch (cmd.kind) {
            case "approve":
              await fresh.machine.onVoteIncoming(await makeVote(fresh, voter, r.requestId, "APPROVE"));
              break;
            case "reject":
              await fresh.machine.onVoteIncoming(await makeVote(fresh, voter, r.requestId, "REJECT"));
              break;
            case "forge": {
              const v = await makeVote(fresh, voter, r.requestId, "APPROVE");
              v.sig = "QUFBQQ==";
              await fresh.machine.onVoteIncoming(v);
              break;
            }
            case "duplicate": {
              const v1 = await makeVote(fresh, voter, r.requestId, "APPROVE");
              await fresh.machine.onVoteIncoming(v1);
              break;
            }
            case "unreachable":
              fresh.machine.markUnreachable(voter);
              break;
            case "heartbeat":
              fresh.machine.noteHeartbeat(voter);
              break;
          }
          const t = fresh.machine.tally();
          if (fresh.machine.state === "APPROVED") {
            const everyoneReachableOrVoted =
              t.approvals >= t.total && fresh.hooks.rejections.length === 0;
            expect(everyoneReachableOrVoted || t.total === 0).toBe(true);
          }
        }
        expect(["IDLE", "VOTING", "STALLED", "REJECTED", "EXPIRED", "APPROVED"]).toContain(
          fresh.machine.state,
        );
      }),
      { numRuns: 30 },
    );
    void req;
  });
});

async function makeVote(
  h: Harness,
  voterPeerIdB64: string,
  requestId: string,
  choice: "APPROVE" | "REJECT",
): Promise<ShredVote> {
  const identity = h.identities.get(voterPeerIdB64)!;
  const vote: ShredVote = {
    type: "SHRED_VOTE",
    requestId,
    roomIdB64: "room",
    epoch: 0,
    voterPeerIdB64,
    voterPubKeyB64: toB64(identity.publicKeyRaw),
    vote: choice,
    rosterHash: await rosterHash(h.roster),
    alg: identity.alg,
    sig: "",
  };
  vote.sig = await signAs(identity, vote);
  return vote;
}

/// A request signed by `from`, with any field replaced, including ones this
/// build would never make.
async function signedRequest(
  h: Harness,
  from: string,
  over: Record<string, unknown>,
): Promise<ShredRequest> {
  const identity = h.identities.get(from)!;
  const req = {
    type: "SHRED_REQUEST",
    requestId: toB64(crypto.getRandomValues(new Uint8Array(16))),
    roomIdB64: "room",
    epoch: 0,
    policy: "UNANIMOUS",
    threshold: null,
    rosterHash: await rosterHash(h.roster),
    initiatorPeerIdB64: from,
    initiatorPubKeyB64: toB64(identity.publicKeyRaw),
    alg: identity.alg,
    issuedAt: Date.now(),
    deadlineMs: 60_000,
    sig: "",
    ...over,
  } as unknown as ShredRequest;
  req.sig = await signAs(identity, req);
  return req;
}

async function signAs(identity: Identity, value: object): Promise<string> {
  const cbor2 = await import("cbor2");
  const { sig, ...rest } = value as { sig?: string } & Record<string, unknown>;
  void sig;
  const bytes = cbor2.encode(rest);
  const { signPayload } = await import("../crypto/identity");
  const signature = await signPayload(identity, bytes);
  return toB64(signature);
}

describe("shred consensus — review fixes", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("two-peer unanimous: BOTH sides reach APPROVED (responder counts initiator + own ballot)", async () => {
    const h = await makeHarness(2);
    const keys = [...h.identities.keys()];
    const initiator = await h.machine.createRequest("room", 0, 60_000);

    // Responder's machine receives the request…
    const responderHooks = h.hooks;
    void responderHooks;
    const responderMachine = new ShredMachine(
      h.identities.get(keys[1])!,
      keys[1],
      () => h.roster,
      {
        onApproved: () => {},
        onRejected: () => {},
        onExpired: () => {},
        onStalled: () => {},
        onVoteRejectedByGuard: () => {},
      },
    );
    const accepted = await responderMachine.onRequestIncoming(initiator);
    expect(accepted).toBe(true);
    // …and casts its own APPROVE. Its machine must immediately reach
    // APPROVED (initiator implicit + own ballot = 2/2), not stall to EXPIRED.
    const vote = await responderMachine.castMyVote(initiator.requestId, "APPROVE");
    expect(vote).not.toBeNull();
    expect(responderMachine.state).toBe("APPROVED");

    // The initiator's machine approves once the signed vote arrives.
    await h.machine.onVoteIncoming(vote!);
    expect(h.machine.state).toBe("APPROVED");
  });

  it("vote with mismatched rosterHash is blocked (A-08 tripwire)", async () => {
    const h = await makeHarness(2);
    const keys = [...h.identities.keys()];
    const req = await h.machine.createRequest("room", 0, 60_000);
    const vote = await makeVote(h, keys[1], req.requestId, "APPROVE");
    const forgedHash = await (async () => {
      const { rosterHash } = await import("./roster");
      return rosterHash([{ peerId: new Uint8Array(16).fill(9), joinedAtSeq: 99 }]);
    })();
    vote.rosterHash = forgedHash;
    vote.sig = await signAs(h.identities.get(keys[1])!, vote);
    await h.machine.onVoteIncoming(vote);
    expect(h.machine.state).toBe("VOTING");
    expect(h.hooks.guardRejects).toContain("roster-mismatch");
  });
});

describe("machine hardening", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  /// A machine belonging to the second peer, sharing the harness roster.
  function responderFor(h: Harness): ShredMachine {
    const key = [...h.identities.keys()][1];
    return new ShredMachine(h.identities.get(key)!, key, () => h.roster, h.hooks);
  }

  it("accepts a fresh request after a settled one", async () => {
    const h = await makeHarness(2);
    const responder = responderFor(h);

    const first = await h.machine.createRequest("room", 0, 60_000);
    expect(await responder.onRequestIncoming(first)).toBe(true);
    await responder.castMyVote(first.requestId, "REJECT");
    expect(responder.state).toBe("REJECTED");

    // Previously this returned false with "busy" forever: nothing resets the
    // machine after a settled vote, so the room could never shred again.
    const second = await h.machine.createRequest("room", 0, 60_000);
    expect(await responder.onRequestIncoming(second)).toBe(true);
    expect(responder.state).toBe("VOTING");
  });

  it("refuses a malformed request without changing state", async () => {
    const h = await makeHarness(2);
    const responder = responderFor(h);
    const req = await h.machine.createRequest("room", 0, 60_000);

    for (const bad of [
      { ...req, requestId: "" },
      { ...req, requestId: "x".repeat(200) },
      { ...req, policy: "WHATEVER" as never },
      { ...req, deadlineMs: Number.NaN },
      { ...req, deadlineMs: -1 },
      { ...req, deadlineMs: 7_200_000 },
    ]) {
      expect(await responder.onRequestIncoming(bad)).toBe(false);
      expect(responder.state).toBe("IDLE");
    }
    expect(h.hooks.guardRejects).toContain("malformed-request");
  });
});

describe("a settled vote stays settled", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  /// A asks under UNANIMOUS, B approves, the third peer holds back, and the
  /// deadline passes.
  async function expired() {
    const h = await makeHarness(3);
    const keys = [...h.identities.keys()];
    const req = await h.machine.createRequest("room", 0, 60_000);
    await h.machine.onVoteIncoming(await makeVote(h, keys[1], req.requestId, "APPROVE"));
    vi.advanceTimersByTime(60_001);
    expect(h.machine.state).toBe("EXPIRED");
    return { h, keys, req };
  }

  it("an expired vote stays expired across presence ticks", async () => {
    const { h, keys } = await expired();
    const stallsBefore = h.hooks.stalls.length;
    // What the session's ten-second tick does for every roster peer.
    h.machine.noteHeartbeat(keys[1]);
    h.machine.noteHeartbeat(keys[2]);
    expect(h.machine.state).toBe("EXPIRED");
    h.machine.markUnreachable(keys[2]);
    expect(h.machine.state).toBe("EXPIRED");
    h.machine.noteHeartbeat(keys[2]);
    expect(h.machine.state).toBe("EXPIRED");
    expect(h.hooks.stalls.length).toBe(stallsBefore);
  });

  it("an approval held back past the deadline does not complete the vote", async () => {
    const { h, keys, req } = await expired();
    h.machine.noteHeartbeat(keys[1]);
    h.machine.noteHeartbeat(keys[2]);
    vi.advanceTimersByTime(3_600_000);
    await h.machine.onVoteIncoming(await makeVote(h, keys[2], req.requestId, "APPROVE"));
    expect(h.machine.state).toBe("EXPIRED");
    expect(h.hooks.approvals).toEqual([]);
    expect(h.hooks.guardRejects).toContain("state-EXPIRED");
  });

  it("a late click on an expired prompt casts nothing", async () => {
    const h = await makeHarness(2);
    const keys = [...h.identities.keys()];
    const responder = new ShredMachine(h.identities.get(keys[1])!, keys[1], () => h.roster, h.hooks);
    const req = await h.machine.createRequest("room", 0, 60_000);
    expect(await responder.onRequestIncoming(req)).toBe(true);
    vi.advanceTimersByTime(60_001);
    expect(responder.state).toBe("EXPIRED");
    // The initiator's approval is implicit, so counting this ballot would
    // reach two of two and wipe the responder's tab after the deadline.
    expect(await responder.castMyVote(req.requestId, "APPROVE")).toBeNull();
    expect(responder.state).toBe("EXPIRED");
    expect(h.hooks.approvals).toEqual([]);
  });

  it("takes a new request after an expired one, presence ticks in between", async () => {
    const { h, keys } = await expired();
    h.machine.noteHeartbeat(keys[1]);
    h.machine.markUnreachable(keys[2]);
    const other = new ShredMachine(h.identities.get(keys[1])!, keys[1], () => h.roster, {
      ...h.hooks,
      onApproved() {},
      onStalled() {},
    });
    const next = await other.createRequest("room", 0, 60_000);
    expect(await h.machine.onRequestIncoming(next)).toBe(true);
    expect(h.machine.state).toBe("VOTING");
    expect(h.hooks.guardRejects).not.toContain("busy");
  });
});

describe("each layer that keeps a settled vote settled", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  /// A asks, B approves, the third peer is marked unreachable, and the
  /// deadline passes.
  async function expiredWhileStalled() {
    const h = await makeHarness(3);
    const keys = [...h.identities.keys()];
    const req = await h.machine.createRequest("room", 0, 60_000);
    await h.machine.onVoteIncoming(await makeVote(h, keys[1], req.requestId, "APPROVE"));
    h.machine.markUnreachable(keys[2]);
    expect(h.machine.state).toBe("STALLED");
    vi.advanceTimersByTime(60_001);
    expect(h.machine.state).toBe("EXPIRED");
    return { h, keys };
  }

  it("a heartbeat after the deadline leaves the expired vote's record alone", async () => {
    const { h, keys } = await expiredWhileStalled();
    const before = { waiting: h.machine.waitingOn(), tally: h.machine.tally() };
    h.machine.noteHeartbeat(keys[2]);
    expect(h.machine.waitingOn()).toEqual(before.waiting);
    expect(h.machine.tally()).toEqual(before.tally);
  });

  it("an unreachable mark after the deadline leaves the expired vote's record alone", async () => {
    const h = await makeHarness(3);
    const keys = [...h.identities.keys()];
    await h.machine.createRequest("room", 0, 60_000);
    vi.advanceTimersByTime(60_001);
    expect(h.machine.state).toBe("EXPIRED");
    const before = { waiting: h.machine.waitingOn(), tally: h.machine.tally() };
    h.machine.markUnreachable(keys[1]);
    expect(h.machine.waitingOn()).toEqual(before.waiting);
    expect(h.machine.tally()).toEqual(before.tally);
  });

  it("evaluating an expired vote changes nothing, even when nothing else stops the call", async () => {
    const { h } = await expiredWhileStalled();
    const stalls = h.hooks.stalls.length;
    (h.machine as unknown as { evaluate(): void }).evaluate();
    expect(h.machine.state).toBe("EXPIRED");
    expect(h.hooks.stalls.length).toBe(stalls);
  });
});

describe("a refused request changes nothing", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("leaves a settled vote as it was when the next request is refused", async () => {
    const h = await makeHarness(2);
    const keys = [...h.identities.keys()];
    const responder = new ShredMachine(h.identities.get(keys[1])!, keys[1], () => h.roster, h.hooks);
    const first = await h.machine.createRequest("room", 0, 60_000);
    expect(await responder.onRequestIncoming(first)).toBe(true);
    await responder.castMyVote(first.requestId, "REJECT");
    expect(responder.state).toBe("REJECTED");

    const bad = [
      await signedRequest(h, keys[0], { deadlineMs: 600_000 }),
      await signedRequest(h, keys[0], { policy: "MAJORITY" }),
      await signedRequest(h, keys[0], { rosterHash: "not-this-room" }),
      { ...(await signedRequest(h, keys[0], {})), sig: "QUFBQQ==" },
    ];
    for (const req of bad) {
      expect(await responder.onRequestIncoming(req)).toBe(false);
      expect(responder.state).toBe("REJECTED");
      expect(responder.currentRequest()?.requestId).toBe(first.requestId);
    }

    // A request that passes every check still replaces it.
    const next = await h.machine.createRequest("room", 0, 60_000);
    expect(await responder.onRequestIncoming(next)).toBe(true);
    expect(responder.state).toBe("VOTING");
  });
});

describe("two requests arriving together", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("accepts only one of two valid requests checked at the same time", async () => {
    const h = await makeHarness(3);
    const keys = [...h.identities.keys()];
    const fromB = await signedRequest(h, keys[1], {});
    const fromC = await signedRequest(h, keys[2], {});
    const accepted = await Promise.all([h.machine.onRequestIncoming(fromB), h.machine.onRequestIncoming(fromC)]);
    expect(accepted.filter(Boolean).length).toBe(1);
    expect(h.hooks.guardRejects).toContain("busy");
    // The vote open is the one that was accepted, with only its initiator's
    // implicit approval in it.
    const winner = accepted[0] ? fromB : fromC;
    expect(h.machine.currentRequest()?.requestId).toBe(winner.requestId);
    expect(h.machine.tally().approvals).toBe(1);
    expect(h.machine.waitingOn()).not.toContain(winner.initiatorPeerIdB64);
  });

  it("still takes a request when a cancel only cleared a settled vote during its checks", async () => {
    const h = await makeHarness(3);
    const keys = [...h.identities.keys()];
    await h.machine.createRequest("room", 0, 60_000);
    vi.advanceTimersByTime(60_001);
    expect(h.machine.state).toBe("EXPIRED");
    const pending = h.machine.onRequestIncoming(await signedRequest(h, keys[1], {}));
    h.machine.reset();
    expect(await pending).toBe(true);
    expect(h.machine.state).toBe("VOTING");
  });
});

describe("a request id is used once", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  async function pair(peers = 3) {
    const h = await makeHarness(peers);
    const keys = [...h.identities.keys()];
    const responder = new ShredMachine(h.identities.get(keys[1])!, keys[1], () => h.roster, h.hooks);
    return { h, keys, responder };
  }

  it("refuses a request it has already taken, after that vote ended", async () => {
    const { h, responder } = await pair();
    const req = await h.machine.createRequest("room", 0, 60_000);
    expect(await responder.onRequestIncoming({ ...req })).toBe(true);
    // The initiator withdraws it, which resets every receiver.
    responder.reset();
    expect(await responder.onRequestIncoming({ ...req })).toBe(false);
    expect(responder.state).toBe("IDLE");
    expect(h.hooks.guardRejects).toContain("replayed-request");
  });

  it("refuses a new request, signed again on other terms, that reuses a settled id", async () => {
    const { h, keys, responder } = await pair();
    const req = await h.machine.createRequest("room", 0, 60_000);
    expect(await responder.onRequestIncoming({ ...req })).toBe(true);
    await responder.castMyVote(req.requestId, "REJECT");
    expect(responder.state).toBe("REJECTED");

    const again: ShredRequest = { ...req, deadlineMs: 30_000, issuedAt: req.issuedAt + 3_600_000, sig: "" };
    again.sig = await signAs(h.identities.get(keys[0])!, again);
    expect(await responder.onRequestIncoming(again)).toBe(false);
    expect(h.hooks.guardRejects).toContain("replayed-request");
    // Refused before anything else, so the settled vote is left as it was.
    expect(responder.state).toBe("REJECTED");
  });

  it("refuses someone else's request that reuses the id of one this tab made", async () => {
    const { h, keys, responder } = await pair();
    const mine = await responder.createRequest("room", 0, 60_000);
    responder.reset();
    const theirs = await h.machine.createRequest("room", 0, 60_000);
    const reused: ShredRequest = { ...theirs, requestId: mine.requestId, sig: "" };
    reused.sig = await signAs(h.identities.get(keys[0])!, reused);
    expect(await responder.onRequestIncoming(reused)).toBe(false);
    expect(h.hooks.guardRejects).toContain("replayed-request");
  });

  it("keeps a bounded record that lets the oldest ids go first", async () => {
    const { h, responder } = await pair(2);
    const sent: ShredRequest[] = [];
    for (let i = 0; i < SEEN_REQUEST_LIMIT + 1; i++) {
      const req = await h.machine.createRequest("room", 0, 60_000);
      expect(await responder.onRequestIncoming({ ...req })).toBe(true);
      responder.reset();
      sent.push(req);
    }
    // The newest is still remembered; the first has been let go.
    expect(await responder.onRequestIncoming({ ...sent[sent.length - 1] })).toBe(false);
    expect(await responder.onRequestIncoming({ ...sent[0] })).toBe(true);
  });
});

describe("a vote counts only for the request it was cast in", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("refuses a vote naming another room or epoch", async () => {
    const h = await makeHarness(2);
    const keys = [...h.identities.keys()];
    const req = await h.machine.createRequest("room", 0, 60_000);
    for (const change of [{ roomIdB64: "another-room" }, { epoch: 7 }]) {
      const vote = { ...(await makeVote(h, keys[1], req.requestId, "APPROVE")), ...change, sig: "" };
      vote.sig = await signAs(h.identities.get(keys[1])!, vote);
      await h.machine.onVoteIncoming(vote);
      expect(h.machine.state).toBe("VOTING");
    }
    expect(h.hooks.approvals).toEqual([]);
    expect(h.hooks.guardRejects.filter((r) => r === "vote-not-for-request").length).toBe(2);
    // The same voter's honest vote still counts.
    await h.machine.onVoteIncoming(await makeVote(h, keys[1], req.requestId, "APPROVE"));
    expect(h.machine.state).toBe("APPROVED");
  });
});

describe("shred asks everyone, for at most two minutes", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("refuses a MAJORITY or THRESHOLD request from an older or hostile peer", async () => {
    // Those policies counted connections, so one person with more tabs than
    // the rest of the room together could pass a shred they asked for. A
    // member can still put either on the wire, signed; nobody honours it.
    const h = await makeHarness(4);
    const keys = [...h.identities.keys()];
    for (const [policy, threshold] of [["MAJORITY", null], ["THRESHOLD", 3]] as const) {
      const req = await signedRequest(h, keys[1], { policy, threshold });
      expect(await h.machine.onRequestIncoming(req)).toBe(false);
      expect(h.machine.state).toBe("IDLE");
    }
    expect(h.hooks.guardRejects.filter((r) => r === "policy-not-permitted").length).toBe(2);
  });

  it("one person's extra connections cannot pass a shred the others never answered", async () => {
    // The audit's reproduction: A and B, and three connections of M under one
    // key. M asks under MAJORITY and its other connections approve.
    const A = await generateIdentity();
    const B = await generateIdentity();
    const M = await generateIdentity();
    const roster: RosterEntry[] = [
      { peerId: new Uint8Array(16).fill(1), pubkey: A.publicKeyRaw, joinedAtSeq: 1 },
      { peerId: new Uint8Array(16).fill(2), pubkey: B.publicKeyRaw, joinedAtSeq: 2 },
    ];
    for (let i = 0; i < 3; i++) {
      roster.push({ peerId: new Uint8Array(16).fill(10 + i), pubkey: M.publicKeyRaw, joinedAtSeq: 3 + i });
    }
    const approvals: string[] = [];
    const hooks: MachineHooks = {
      onApproved: (id) => approvals.push(id),
      onRejected() {},
      onExpired() {},
      onStalled() {},
      onVoteRejectedByGuard() {},
    };
    const a = new ShredMachine(A, toB64(roster[0].peerId), () => roster, hooks);
    const req: ShredRequest = {
      type: "SHRED_REQUEST",
      requestId: "sockpuppets",
      roomIdB64: "room",
      epoch: 0,
      policy: "MAJORITY" as never,
      threshold: null,
      rosterHash: await rosterHash(roster),
      initiatorPeerIdB64: toB64(roster[2].peerId),
      initiatorPubKeyB64: toB64(M.publicKeyRaw),
      alg: M.alg,
      issuedAt: Date.now(),
      deadlineMs: 60_000,
      sig: "",
    };
    req.sig = await signAs(M, req);
    expect(await a.onRequestIncoming(req)).toBe(false);
    for (const conn of roster.slice(3)) {
      const vote: ShredVote = {
        type: "SHRED_VOTE",
        requestId: req.requestId,
        roomIdB64: "room",
        epoch: 0,
        voterPeerIdB64: toB64(conn.peerId),
        voterPubKeyB64: toB64(M.publicKeyRaw),
        vote: "APPROVE",
        rosterHash: req.rosterHash,
        alg: M.alg,
        sig: "",
      };
      vote.sig = await signAs(M, vote);
      await a.onVoteIncoming(vote);
    }
    expect(a.state).toBe("IDLE");
    expect(approvals).toEqual([]);
  });

  it("refuses a request that would stay open for more than two minutes", async () => {
    const h = await makeHarness(2);
    const keys = [...h.identities.keys()];
    for (const deadlineMs of [120_001, 600_000, 3_600_000]) {
      expect(await h.machine.onRequestIncoming(await signedRequest(h, keys[1], { deadlineMs }))).toBe(false);
      expect(h.machine.state).toBe("IDLE");
    }
    expect(h.hooks.guardRejects.filter((r) => r === "malformed-request").length).toBe(3);
    expect(await h.machine.onRequestIncoming(await signedRequest(h, keys[1], { deadlineMs: 120_000 }))).toBe(true);
  });

  it("never asks for more than two minutes, and always asks everyone", async () => {
    const h = await makeHarness(2);
    await expect(h.machine.createRequest("room", 0, 120_001)).rejects.toThrow(RangeError);
    expect(h.machine.state).toBe("IDLE");
    const req = await h.machine.createRequest("room", 0, 120_000);
    expect(req.policy).toBe("UNANIMOUS");
    expect(req.threshold).toBeNull();
    expect(req.deadlineMs).toBe(SHRED_DEADLINE_MAX_MS);
  });
});

describe("cancelling a shred request", () => {
  const current = { requestId: "req-1", initiatorPeerIdB64: "alice" };

  it("is honoured from the peer who made it, for that request", () => {
    expect(cancelApplies(current, { requestId: "req-1" }, "alice")).toBe(true);
  });

  it("is ignored from anyone else, so one member cannot end another member's request", () => {
    expect(cancelApplies(current, { requestId: "req-1" }, "mallory")).toBe(false);
  });

  it("is ignored for another request, or with no request open", () => {
    expect(cancelApplies(current, { requestId: "req-0" }, "alice")).toBe(false);
    expect(cancelApplies(current, {}, "alice")).toBe(false);
    expect(cancelApplies(null, { requestId: "req-1" }, "alice")).toBe(false);
  });
});
