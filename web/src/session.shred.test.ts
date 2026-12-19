import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as cbor2 from "cbor2";
import { generateIdentity, signPayload, type Identity } from "./crypto/identity";
import { rosterHash, type RosterEntry } from "./shred/roster";
import { ShredMachine, type ShredRequest, type ShredVote } from "./shred/machine";
import { Session } from "./session";
import { FT } from "./transport/frame";
import { toB64 } from "./transport/socket";

const ROOM_HEX = "00112233445566778899aabbccddeeff";
const ROOM_B64 = toB64(Uint8Array.from(ROOM_HEX.match(/../g)!.map((h) => parseInt(h, 16))));

async function sign(id: Identity, value: Record<string, unknown>): Promise<string> {
  const { sig, ...rest } = value;
  void sig;
  return toB64(await signPayload(id, cbor2.encode(rest)));
}

interface Member {
  id: Identity;
  peerId: Uint8Array;
  peerB64: string;
}

async function member(n: number): Promise<Member> {
  const peerId = new Uint8Array(16).fill(n);
  return { id: await generateIdentity(), peerId, peerB64: toB64(peerId) };
}

/// One tab: a real ShredMachine inside a Session whose only live parts are
/// the shred frame handler and the purge it leads to. The purge is recorded
/// rather than run.
function tab(me: Member, roster: RosterEntry[]) {
  const log: string[] = [];
  const s = Object.create(Session.prototype) as Record<string, unknown>;
  const machine = new ShredMachine(me.id, me.peerB64, () => roster, {
    onApproved: (rid) => (s as unknown as { markPurgeApproved(r: string): void }).markPurgeApproved(rid),
    onRejected: () => log.push("REJECTED"),
    onExpired: () => log.push("EXPIRED"),
    onStalled: () => {},
    onVoteRejectedByGuard: (r) => log.push(`refused:${r}`),
  });
  Object.assign(s, {
    machine,
    pendingPurge: null,
    cfg: { roomIdHex: ROOM_HEX },
    internals: { roster: new Map(), myPeerId: me.peerB64 },
    events: {
      onShredPrompt: () => log.push("prompt"),
      onShredState: (st: string) => log.push(`state:${st}`),
      onShredRejected: (r: string) => log.push(`refused:${r}`),
    },
  });
  s.purgeNow = async () => {
    log.push("WIPE");
  };
  const handle = (ft: number, sender: Uint8Array, payload: object) =>
    (s as unknown as {
      handleShredFrame(ft: number, sender: Uint8Array, pt: Uint8Array): Promise<void>;
    }).handleShredFrame(ft, sender, cbor2.encode(payload));
  return { machine, log, handle };
}

async function room() {
  const A = await member(1);
  const B = await member(2);
  const M = await member(3);
  const roster: RosterEntry[] = [A, B, M].map((m, i) => ({
    peerId: m.peerId,
    pubkey: m.id.publicKeyRaw,
    joinedAtSeq: i + 1,
  }));
  return { A, B, M, roster, hash: await rosterHash(roster) };
}

async function request(
  from: Member,
  hash: string,
  over: Partial<ShredRequest> = {},
): Promise<ShredRequest> {
  const req: ShredRequest = {
    type: "SHRED_REQUEST",
    requestId: toB64(crypto.getRandomValues(new Uint8Array(16))),
    roomIdB64: ROOM_B64,
    epoch: 0,
    policy: "UNANIMOUS",
    threshold: null,
    rosterHash: hash,
    initiatorPeerIdB64: from.peerB64,
    initiatorPubKeyB64: toB64(from.id.publicKeyRaw),
    alg: from.id.alg,
    issuedAt: Date.now(),
    deadlineMs: 60_000,
    sig: "",
    ...over,
  };
  req.sig = await sign(from.id, { ...req });
  return req;
}

async function vote(
  from: Member,
  req: ShredRequest,
  choice: "APPROVE" | "REJECT",
  over: Partial<ShredVote> = {},
): Promise<ShredVote> {
  const v: ShredVote = {
    type: "SHRED_VOTE",
    requestId: req.requestId,
    roomIdB64: req.roomIdB64,
    epoch: req.epoch,
    voterPeerIdB64: from.peerB64,
    voterPubKeyB64: toB64(from.id.publicKeyRaw),
    vote: choice,
    rosterHash: req.rosterHash,
    alg: from.id.alg,
    sig: "",
    ...over,
  };
  v.sig = await sign(from.id, { ...v });
  return v;
}

describe("shred frames are bound to the connection that sent them", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("a member cannot reuse another member's approval in a request of its own", async () => {
    // The audit's reproduction: M asks under UNANIMOUS, B approves and A
    // refuses. M then asks again under MAJORITY with the same request id and
    // sends B's old approval from its own connection.
    const { A, B, M, roster, hash } = await room();
    const tabA = tab(A, roster);
    const tabB = tab(B, roster);

    const first = await request(M, hash);
    await tabA.handle(FT.SHRED_REQUEST, M.peerId, first);
    await tabB.handle(FT.SHRED_REQUEST, M.peerId, first);
    const voteB = (await tabB.machine.castMyVote(first.requestId, "APPROVE"))!;
    const voteA = (await tabA.machine.castMyVote(first.requestId, "REJECT"))!;
    await tabA.handle(FT.SHRED_VOTE, B.peerId, voteB);
    await tabB.handle(FT.SHRED_VOTE, A.peerId, voteA);
    expect(tabA.machine.state).toBe("REJECTED");
    expect(tabB.machine.state).toBe("REJECTED");

    const again = await request(M, hash, {
      requestId: first.requestId,
      policy: "MAJORITY",
      issuedAt: first.issuedAt + 3_600_000,
    });
    for (const t of [tabA, tabB]) {
      await t.handle(FT.SHRED_REQUEST, M.peerId, again);
      await t.handle(FT.SHRED_VOTE, M.peerId, voteB);
      expect(t.machine.state).not.toBe("APPROVED");
      expect(t.log).not.toContain("WIPE");
      expect(t.log).toContain("refused:replayed-request");
      expect(t.log).toContain("refused:vote-not-from-sender");
    }
    expect(tabA.log.filter((l) => l === "prompt").length).toBe(1);
  });

  it("refuses a genuine vote for the open request when it comes from someone else's connection", async () => {
    const { A, B, M, roster, hash } = await room();
    const tabA = tab(A, roster);
    const req = await request(M, hash, { policy: "MAJORITY" });
    await tabA.handle(FT.SHRED_REQUEST, M.peerId, req);
    const voteB = await vote(B, req, "APPROVE");

    await tabA.handle(FT.SHRED_VOTE, M.peerId, voteB);
    expect(tabA.log).toContain("refused:vote-not-from-sender");
    expect(tabA.machine.state).toBe("VOTING");
    expect(tabA.machine.tally().approvals).toBe(1);

    // The same vote from B's own connection counts.
    await tabA.handle(FT.SHRED_VOTE, B.peerId, voteB);
    expect(tabA.machine.state).toBe("APPROVED");
    expect(tabA.log).toContain("WIPE");
  });

  it("refuses a request sent on behalf of the member it names", async () => {
    const { A, B, M, roster, hash } = await room();
    const tabB = tab(B, roster);
    const reqA = await request(A, hash);

    await tabB.handle(FT.SHRED_REQUEST, M.peerId, reqA);
    expect(tabB.log).toEqual(["refused:request-not-from-sender"]);
    expect(tabB.machine.state).toBe("IDLE");

    // From A's own connection it is a request.
    await tabB.handle(FT.SHRED_REQUEST, A.peerId, reqA);
    expect(tabB.machine.state).toBe("VOTING");
    expect(tabB.log).toContain("prompt");
  });

  it("does not prompt again for a request its initiator withdrew, whoever re-sends it", async () => {
    const { A, B, M, roster, hash } = await room();
    const tabB = tab(B, roster);
    const reqA = await request(A, hash);
    await tabB.handle(FT.SHRED_REQUEST, A.peerId, reqA);
    await tabB.handle(FT.SHRED_CANCEL, A.peerId, { type: "SHRED_CANCEL", requestId: reqA.requestId });
    expect(tabB.machine.state).toBe("IDLE");

    await tabB.handle(FT.SHRED_REQUEST, M.peerId, reqA);
    await tabB.handle(FT.SHRED_REQUEST, A.peerId, reqA);
    expect(tabB.machine.state).toBe("IDLE");
    expect(tabB.log.filter((l) => l === "prompt").length).toBe(1);
    expect(tabB.log).toContain("refused:request-not-from-sender");
    expect(tabB.log).toContain("refused:replayed-request");
  });

  it("refuses a request or a vote that names another room", async () => {
    const { A, B, M, roster, hash } = await room();
    const tabA = tab(A, roster);
    const elsewhere = toB64(new Uint8Array(16).fill(9));

    await tabA.handle(FT.SHRED_REQUEST, M.peerId, await request(M, hash, { roomIdB64: elsewhere }));
    expect(tabA.machine.state).toBe("IDLE");
    expect(tabA.log).toEqual(["refused:request-wrong-room"]);

    const req = await request(M, hash, { policy: "MAJORITY" });
    await tabA.handle(FT.SHRED_REQUEST, M.peerId, req);
    await tabA.handle(FT.SHRED_VOTE, B.peerId, await vote(B, req, "APPROVE", { roomIdB64: elsewhere }));
    expect(tabA.log).toContain("refused:vote-wrong-room");
    expect(tabA.machine.state).toBe("VOTING");
    expect(tabA.log).not.toContain("WIPE");
  });
});
