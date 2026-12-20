// A vote is checked against the request that is open when its frame arrives,
// then its signature is checked (an await), then it is counted. Frames are
// handled concurrently, so a cancel and a new request can be handled while one
// signature check is still running. These tests hold one signature check or
// one signing open across that and make sure the vote is not counted in the
// request that replaced the one it answered.
import { describe, expect, it, vi } from "vitest";
import * as cbor2 from "cbor2";

// Holds the first verify or sign of a payload the test marks until released.
const gate: {
  verify: Uint8Array | null;
  sign: Uint8Array | null;
  release: (() => void) | null;
} = { verify: null, sign: null, release: null };

function same(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

vi.mock("../crypto/identity", async (orig) => {
  const real = (await orig()) as typeof import("../crypto/identity");
  return {
    ...real,
    verifyPayload: async (...args: Parameters<typeof real.verifyPayload>) => {
      const payload = args[3];
      if (gate.verify && same(payload, gate.verify)) {
        gate.verify = null;
        await new Promise<void>((r) => (gate.release = r));
      }
      return real.verifyPayload(...args);
    },
    signPayload: async (...args: Parameters<typeof real.signPayload>) => {
      const payload = args[1];
      if (gate.sign && same(payload, gate.sign)) {
        gate.sign = null;
        await new Promise<void>((r) => (gate.release = r));
      }
      return real.signPayload(...args);
    },
  };
});

import { generateIdentity, signPayload, type Identity } from "../crypto/identity";
import { rosterHash, type RosterEntry } from "./roster";
import { ShredMachine, type ShredRequest, type ShredVote } from "./machine";

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));

async function sign(id: Identity, v: Record<string, unknown>): Promise<string> {
  const { sig, ...rest } = v;
  void sig;
  return b64(await signPayload(id, cbor2.encode(rest)));
}

function unsigned(v: Record<string, unknown>): Uint8Array {
  const { sig, ...rest } = v;
  void sig;
  return cbor2.encode(rest);
}

/// Member C's machine in a room of M (the initiator), B and C.
async function room() {
  const ids: Identity[] = [];
  const roster: RosterEntry[] = [];
  for (let i = 0; i < 3; i++) {
    const id = await generateIdentity();
    ids.push(id);
    roster.push({ peerId: new Uint8Array(16).fill(i + 1), pubkey: id.publicKeyRaw, joinedAtSeq: i + 1 });
  }
  const [M, B, C] = ids;
  const pid = (i: number) => b64(roster[i].peerId);
  const guards: string[] = [];
  const approved: string[] = [];
  const machine = new ShredMachine(C, pid(2), () => roster, {
    onApproved: (id) => approved.push(id),
    onRejected: () => {},
    onExpired: () => {},
    onStalled: () => {},
    onVoteRejectedByGuard: (r) => guards.push(r),
  });
  const hash = await rosterHash(roster);
  const request = async (): Promise<ShredRequest> => {
    const r = {
      type: "SHRED_REQUEST",
      requestId: b64(crypto.getRandomValues(new Uint8Array(16))),
      roomIdB64: "room",
      epoch: 0,
      policy: "UNANIMOUS",
      threshold: null,
      rosterHash: hash,
      initiatorPeerIdB64: pid(0),
      initiatorPubKeyB64: b64(M.publicKeyRaw),
      alg: M.alg,
      issuedAt: Date.now(),
      deadlineMs: 60_000,
      sig: "",
    } as unknown as ShredRequest;
    r.sig = await sign(M, r as unknown as Record<string, unknown>);
    return r;
  };
  return { M, B, C, pid, hash, guards, approved, machine, request };
}

describe("a vote counts only in the request it answered", () => {
  it("an approval whose check outlives its request is not counted in the next one", async () => {
    const { B, pid, hash, guards, approved, machine, request } = await room();
    const r1 = await request();
    expect(await machine.onRequestIncoming(r1)).toBe(true);

    const vote = {
      type: "SHRED_VOTE",
      requestId: r1.requestId,
      roomIdB64: "room",
      epoch: 0,
      voterPeerIdB64: pid(1),
      voterPubKeyB64: b64(B.publicKeyRaw),
      vote: "APPROVE",
      rosterHash: hash,
      alg: B.alg,
      sig: "",
    } as ShredVote;
    vote.sig = await sign(B, vote as unknown as Record<string, unknown>);
    gate.release = null;
    gate.verify = unsigned(vote as unknown as Record<string, unknown>);

    // B's approval of R1 is being checked when M's cancel and M's next
    // request R2 are handled.
    const counting = machine.onVoteIncoming(vote);
    await new Promise((r) => setTimeout(r, 0));
    expect(gate.release).not.toBeNull();
    machine.reset();
    const r2 = await request();
    expect(await machine.onRequestIncoming(r2)).toBe(true);
    expect(machine.tally().approvals).toBe(1);

    gate.release!();
    await counting;
    // B never approved R2.
    expect(machine.tally().approvals).toBe(1);
    expect(machine.waitingOn()).toContain(pid(1));
    expect(guards).toEqual(["unknown-request"]);

    // C's own approval of R2 leaves the vote waiting on B, not approved.
    expect(await machine.castMyVote(r2.requestId, "APPROVE")).not.toBeNull();
    expect(machine.state).toBe("VOTING");
    expect(approved).toEqual([]);
  });

  it("an approval whose check outlives a settled vote is not counted", async () => {
    const { B, pid, hash, guards, machine, request } = await room();
    const r1 = await request();
    expect(await machine.onRequestIncoming(r1)).toBe(true);
    const vote = {
      type: "SHRED_VOTE",
      requestId: r1.requestId,
      roomIdB64: "room",
      epoch: 0,
      voterPeerIdB64: pid(1),
      voterPubKeyB64: b64(B.publicKeyRaw),
      vote: "APPROVE",
      rosterHash: hash,
      alg: B.alg,
      sig: "",
    } as ShredVote;
    vote.sig = await sign(B, vote as unknown as Record<string, unknown>);
    gate.release = null;
    gate.verify = unsigned(vote as unknown as Record<string, unknown>);
    const counting = machine.onVoteIncoming(vote);
    await new Promise((r) => setTimeout(r, 0));
    expect(gate.release).not.toBeNull();
    // C refuses meanwhile, which settles the vote.
    expect(await machine.castMyVote(r1.requestId, "REJECT")).not.toBeNull();
    expect(machine.state).toBe("REJECTED");
    gate.release!();
    await counting;
    expect(machine.state).toBe("REJECTED");
    expect(machine.tally().approvals).toBe(1);
    expect(guards).toEqual(["state-REJECTED"]);
  });

  it("my own approval signed for R1 is not counted in R2 and is not sent", async () => {
    const { C, pid, hash, approved, machine, request } = await room();
    const r1 = await request();
    expect(await machine.onRequestIncoming(r1)).toBe(true);

    // The exact bytes castMyVote will sign for R1.
    const mine = {
      type: "SHRED_VOTE",
      requestId: r1.requestId,
      roomIdB64: "room",
      epoch: 0,
      voterPeerIdB64: pid(2),
      voterPubKeyB64: b64(C.publicKeyRaw),
      vote: "APPROVE",
      rosterHash: hash,
      alg: C.alg,
      sig: "",
    };
    gate.release = null;
    gate.sign = unsigned(mine);

    const casting = machine.castMyVote(r1.requestId, "APPROVE");
    await new Promise((r) => setTimeout(r, 0));
    expect(gate.release).not.toBeNull();
    machine.reset();
    const r2 = await request();
    expect(await machine.onRequestIncoming(r2)).toBe(true);

    gate.release!();
    const cast = await casting;
    // Nothing goes out for a request that is no longer open, and R2 has
    // only M's implicit approval.
    expect(cast).toBeNull();
    expect(machine.tally().approvals).toBe(1);
    expect(machine.waitingOn()).toContain(pid(2));
    expect(machine.state).toBe("VOTING");
    expect(approved).toEqual([]);
  });
});
