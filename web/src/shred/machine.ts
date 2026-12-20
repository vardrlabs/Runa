import * as cbor2 from "cbor2";
import { signPayload, verifyPayload, type Identity, type SignatureAlg } from "../crypto/identity";
import { rosterHash, type RosterEntry } from "./roster";

/// Shred asks everyone. INITIATOR was removed because it let one participant
/// destroy work everyone else was still doing. MAJORITY and THRESHOLD were
/// removed because they counted connections: one person who opened more tabs
/// than the rest of the room together could pass a shred they asked for
/// themselves. Under UNANIMOUS an extra tab is one more member who has to
/// agree, so it can refuse but never outvote anyone. Older or hostile peers
/// can still put the other names on the wire; receivers refuse them.
export type Policy = "UNANIMOUS";

export const POLICIES: readonly Policy[] = ["UNANIMOUS"];

/// The longest a shred vote may stay open, in milliseconds. A receiver refuses
/// a request asking for longer, and this side never asks for it. A vote has to
/// settle inside the window in which the server still remembers who was
/// present when the request passed through it.
export const SHRED_DEADLINE_MAX_MS = 120_000;

export interface ShredRequest {
  type: "SHRED_REQUEST";
  requestId: string;
  roomIdB64: string;
  epoch: number;
  /// Always UNANIMOUS, and `threshold` always null. Both stay in the signed
  /// payload so requests keep the shape older builds sign and check.
  policy: Policy;
  threshold: number | null;
  rosterHash: string;
  initiatorPeerIdB64: string;
  initiatorPubKeyB64: string;
  alg: SignatureAlg;
  issuedAt: number;
  deadlineMs: number;
  sig: string;
}

export interface ShredVote {
  type: "SHRED_VOTE";
  requestId: string;
  roomIdB64: string;
  epoch: number;
  voterPeerIdB64: string;
  voterPubKeyB64: string;
  vote: "APPROVE" | "REJECT";
  rosterHash: string;
  alg: SignatureAlg;
  sig: string;
}

export type MachineState =
  | "IDLE"
  | "VOTING"
  | "STALLED"
  | "APPROVED"
  | "REJECTED"
  | "EXPIRED"
  | "PURGING"
  | "GONE";

const encoder = new TextEncoder();

function canonicalBytes(value: Record<string, unknown>): Uint8Array {
  return cbor2.encode(value);
}

async function signObject(identity: Identity, value: Record<string, unknown>): Promise<string> {
  const { sig, ...rest } = value;
  void sig;
  const bytes = canonicalBytes(rest);
  const signature = await signPayload(identity, bytes);
  let s = "";
  for (const b of signature) s += String.fromCharCode(b);
  return btoa(s);
}

async function verifyObject(
  value: Record<string, unknown>,
  pubkeyRaw: Uint8Array,
): Promise<boolean> {
  const { sig, ...rest } = value;
  if (typeof sig !== "string") return false;
  const signature = Uint8Array.from(atob(sig), (c) => c.charCodeAt(0));
  return verifyPayload(rest.alg as SignatureAlg, pubkeyRaw, signature, canonicalBytes(rest));
}

/// Whether a SHRED_CANCEL may end the request this client is voting on: only
/// the request it names, and only from the peer who made it.
///
/// Any cancel used to reset the vote, whoever sent it and whichever request it
/// named. Under MAJORITY or THRESHOLD that let a member who was being outvoted
/// end every request the moment it opened — the veto those policies exist not
/// to give anyone. Rejecting is how a member says no.
///
/// The sender is the peer id the relay attached, which the frame's AEAD binds:
/// a member cannot claim someone else's without the relay's help.
export function cancelApplies(
  current: Pick<ShredRequest, "requestId" | "initiatorPeerIdB64"> | null,
  cancel: { requestId?: unknown },
  senderPeerIdB64: string,
): boolean {
  return (
    !!current &&
    typeof cancel.requestId === "string" &&
    cancel.requestId === current.requestId &&
    senderPeerIdB64 === current.initiatorPeerIdB64
  );
}

export function randomRequestId(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  let s = "";
  for (const byte of b) s += String.fromCharCode(byte);
  return btoa(s);
}

export function toB64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export interface MachineHooks {
  onRosterMismatch?(requestId?: string): void;
  onApproved(requestId: string): void;
  onRejected(requestId: string): void;
  onExpired(requestId: string): void;
  onStalled(requestId: string, waitingOn: string[]): void;
  onVoteRejectedByGuard(reason: string): void;
}

interface FrozenRequest extends ShredRequest {
  frozenRoster: RosterEntry[];
}

/// How many request ids a machine remembers. A vote signs only the request id,
/// so an id taken twice would let the votes cast in the first request count in
/// the second. Shred frames are relayed live and never replayed, and a request
/// id is 16 random bytes, so an honest client never meets the same id twice.
/// The bound keeps the record from growing without limit; the oldest go first.
export const SEEN_REQUEST_LIMIT = 256;

export class ShredMachine {
  state: MachineState = "IDLE";
  private frozen: FrozenRequest | null = null;
  private votes = new Map<string, "APPROVE" | "REJECT">();
  private unreachable = new Set<string>();
  private deadlineTimer: ReturnType<typeof setTimeout> | null = null;
  /// Every request id this session has made or taken, oldest first. Kept
  /// across reset(), which is what ends one request before the next.
  private seenRequestIds = new Set<string>();

  setMyPeerId(peerIdB64: string): void {
    this.myPeerIdB64 = peerIdB64;
  }

  currentRequest(): ShredRequest | null {
    return this.frozen ? { ...this.frozen } : null;
  }

  constructor(
    private identity: Identity,
    private myPeerIdB64: string,
    private rosterProvider: () => RosterEntry[],
    private hooks: MachineHooks,
  ) {}

  reset(): void {
    this.state = "IDLE";
    this.frozen = null;
    this.votes.clear();
    this.unreachable.clear();
    if (this.deadlineTimer) clearTimeout(this.deadlineTimer);
    this.deadlineTimer = null;
  }

  async createRequest(roomIdB64: string, epoch: number, deadlineMs: number): Promise<ShredRequest> {
    if (!Number.isFinite(deadlineMs) || deadlineMs < 0 || deadlineMs > SHRED_DEADLINE_MAX_MS) {
      throw new RangeError(`a shred vote stays open for at most ${SHRED_DEADLINE_MAX_MS} ms`);
    }
    this.reset();
    const roster = this.rosterProvider();
    const hash = await rosterHash(roster);
    const request: ShredRequest = {
      type: "SHRED_REQUEST",
      requestId: randomRequestId(),
      roomIdB64,
      epoch,
      policy: "UNANIMOUS",
      threshold: null,
      rosterHash: hash,
      initiatorPeerIdB64: this.myPeerIdB64,
      initiatorPubKeyB64: toB64(this.identity.publicKeyRaw),
      alg: this.identity.alg,
      issuedAt: Date.now(),
      deadlineMs,
      sig: "",
    };
    request.sig = await signObject(this.identity, { ...request });
    this.rememberRequestId(request.requestId);
    this.frozen = { ...request, frozenRoster: roster };
    this.state = "VOTING";
    this.votes.set(this.myPeerIdB64, "APPROVE");
    this.armDeadline(deadlineMs);
    this.evaluate();
    return request;
  }

  async castMyVote(requestId: string, choice: "APPROVE" | "REJECT"): Promise<ShredVote | null> {
    if (!this.frozen || this.frozen.requestId !== requestId) return null;
    // A prompt answered after its vote has ended casts nothing. Counting it
    // would let a late click complete a vote that had already failed closed.
    if (!this.isOpen()) return null;
    const rosterEntry = this.frozen.frozenRoster.find((r) => toB64(r.peerId) === this.myPeerIdB64);
    if (!rosterEntry?.pubkey || !this.identity.keypair.privateKey) {
      return null;
    }
    const vote: ShredVote = {
      type: "SHRED_VOTE",
      requestId,
      roomIdB64: this.frozen.roomIdB64,
      epoch: this.frozen.epoch,
      voterPeerIdB64: this.myPeerIdB64,
      voterPubKeyB64: toB64(this.identity.publicKeyRaw),
      vote: choice,
      rosterHash: this.frozen.rosterHash,
      alg: this.identity.alg,
      sig: "",
    };
    const frozen = this.frozen;
    vote.sig = await signObject(this.identity, { ...vote });
    // Signing waits, and a cancel and a new request can be handled meanwhile.
    // A ballot signed for a request that is no longer the open one is neither
    // counted nor sent: it used to be counted in whichever request was open
    // by then, which this member never saw.
    if (this.frozen !== frozen || !this.isOpen()) return null;
    // The voter's own machine must count its own ballot immediately,
    // otherwise a two-peer unanimous request approves on one side while
    // stalling on the other.
    this.votes.set(this.myPeerIdB64, choice);
    this.evaluate();
    return vote;
  }

  async onRequestIncoming(request: ShredRequest): Promise<boolean> {
    // Checked before anything else, so a replay cannot even end a settled
    // vote. Only ids that passed every check below, or that this tab made,
    // are recorded, so nobody can fill the record with ids they never signed.
    if (typeof request.requestId === "string" && this.seenRequestIds.has(request.requestId)) {
      this.hooks.onVoteRejectedByGuard("replayed-request");
      return false;
    }
    // A settled vote is not a vote in progress. Refusing every later request
    // until something calls reset() left the room unable to shred at all
    // after one rejection or timeout. It is cleared only once the new request
    // has passed every check below, so a refused frame changes nothing.
    const settled = this.state === "REJECTED" || this.state === "EXPIRED";
    if (this.state !== "IDLE" && !settled) {
      this.hooks.onVoteRejectedByGuard("busy");
      return false;
    }
    const frozenAtEntry = this.frozen;
    if (
      typeof request.requestId !== "string" ||
      !request.requestId ||
      request.requestId.length > 128 ||
      typeof request.deadlineMs !== "number" ||
      !Number.isFinite(request.deadlineMs) ||
      request.deadlineMs < 0 ||
      request.deadlineMs > SHRED_DEADLINE_MAX_MS
    ) {
      this.hooks.onVoteRejectedByGuard("malformed-request");
      return false;
    }
    // Refuse a policy this build no longer offers. An older or hostile peer
    // can still put INITIATOR, MAJORITY or THRESHOLD on the wire; nobody has
    // to honour it.
    if (!POLICIES.includes(request.policy)) {
      this.hooks.onVoteRejectedByGuard("policy-not-permitted");
      return false;
    }
    const roster = this.rosterProvider();
    const localHash = await rosterHash(roster);
    if (localHash !== request.rosterHash) {
      this.hooks.onVoteRejectedByGuard("roster-mismatch");
      return false;
    }
    const initiator = roster.find((r) => toB64(r.peerId) === request.initiatorPeerIdB64);
    if (!initiator?.pubkey) {
      this.hooks.onVoteRejectedByGuard("unknown-initiator");
      return false;
    }
    const ok = await verifyObject({ ...request }, initiator.pubkey);
    if (!ok) {
      this.hooks.onVoteRejectedByGuard("bad-signature");
      return false;
    }
    // The checks above wait on hashing and on the signature check, and another
    // request, or this tab's own, can open a vote in the meantime. Two valid
    // requests arriving close together were both accepted, the second
    // replacing the first under everyone's prompt. Whichever opened first
    // keeps the vote. A cancel that cleared the settled vote meanwhile leaves
    // nothing open, so it does not count as busy.
    const stillFree = this.state === "IDLE" || this.state === "REJECTED" || this.state === "EXPIRED";
    if (!stillFree || (this.frozen !== frozenAtEntry && this.frozen !== null)) {
      this.hooks.onVoteRejectedByGuard("busy");
      return false;
    }
    if (this.state !== "IDLE") this.reset();
    this.rememberRequestId(request.requestId);
    this.frozen = { ...request, frozenRoster: roster };
    this.state = "VOTING";
    // The initiator's approval is implicit in signing the request.
    this.votes.set(request.initiatorPeerIdB64, "APPROVE");
    this.armDeadline(request.deadlineMs);
    this.evaluate();
    return true;
  }

  async onVoteIncoming(rawVote: ShredVote): Promise<void> {
    const vote: ShredVote = rawVote;
    if (!this.frozen || vote.requestId !== this.frozen.requestId) {
      this.hooks.onVoteRejectedByGuard("unknown-request");
      return;
    }
    if (this.state !== "VOTING" && this.state !== "STALLED") {
      this.hooks.onVoteRejectedByGuard(`state-${this.state}`);
      return;
    }
    // An honest vote copies both from the request it answers (castMyVote).
    if (vote.roomIdB64 !== this.frozen.roomIdB64 || vote.epoch !== this.frozen.epoch) {
      this.hooks.onVoteRejectedByGuard("vote-not-for-request");
      return;
    }
    const voterKey = vote.voterPeerIdB64 as string;
    if (this.votes.has(voterKey)) {
      this.hooks.onVoteRejectedByGuard("duplicate-vote");
      return;
    }
    if (vote.rosterHash !== this.frozen.rosterHash) {
      // A-08 tripwire: a relay hiding peers shifts one client's roster hash.
      // Block the vote and surface it loudly.
      this.hooks.onRosterMismatch?.();
      this.hooks.onVoteRejectedByGuard("roster-mismatch");
      return;
    }
    const rosterEntry = this.frozen.frozenRoster.find((r) => toB64(r.peerId) === voterKey);
    if (!rosterEntry?.pubkey) {
      this.hooks.onVoteRejectedByGuard("unknown-voter");
      return;
    }
    if ((vote.voterPubKeyB64 as string) !== toB64(rosterEntry.pubkey)) {
      this.hooks.onVoteRejectedByGuard("voter-key-mismatch");
      return;
    }
    const frozen = this.frozen;
    const ok = await verifyObject({ ...vote }, rosterEntry.pubkey);
    if (!ok) {
      this.hooks.onVoteRejectedByGuard("bad-signature");
      return;
    }
    // The checks above were made against the request open when the frame
    // arrived, and the signature check waits. A cancel and a new request
    // handled meanwhile used to have this vote counted in the new request,
    // which the voter never saw. It counts only if the same request is still
    // open and the voter has not voted in it since.
    // Both are what honest use produces when a vote crosses a cancel, so
    // they report the same quiet codes as a vote that arrives late.
    if (this.frozen !== frozen) {
      this.hooks.onVoteRejectedByGuard("unknown-request");
      return;
    }
    if (!this.isOpen()) {
      this.hooks.onVoteRejectedByGuard(`state-${this.state}`);
      return;
    }
    if (this.votes.has(voterKey)) {
      this.hooks.onVoteRejectedByGuard("duplicate-vote");
      return;
    }
    this.unreachable.delete(voterKey);
    this.votes.set(voterKey, vote.vote);
    this.evaluate();
  }

  /// Presence only matters to a vote in progress. The session calls these for
  /// every peer every ten seconds whatever the state, and they used to
  /// re-evaluate a vote that had expired, which put it back to VOTING with no
  /// deadline: a held-back approval could then complete it at any later time,
  /// and every new request was refused as busy.
  noteHeartbeat(peerIdB64: string): void {
    if (!this.isOpen()) return;
    this.unreachable.delete(peerIdB64);
    this.evaluate();
  }

  markUnreachable(peerIdB64: string): void {
    if (!this.isOpen()) return;
    if (this.frozen && this.frozen.frozenRoster.some((r) => toB64(r.peerId) === peerIdB64)) {
      this.unreachable.add(peerIdB64);
      this.evaluate();
    }
  }

  private armDeadline(deadlineMs: number): void {
    if (this.deadlineTimer) clearTimeout(this.deadlineTimer);
    this.deadlineTimer = setTimeout(() => {
      if (this.state === "VOTING" || this.state === "STALLED") {
        this.state = "EXPIRED";
        this.hooks.onExpired(this.frozen!.requestId);
      }
    }, Math.max(0, deadlineMs));
  }

  tally(): { approvals: number; rejections: number; total: number; reachableTotal: number } {
    let approvals = 0;
    let rejections = 0;
    for (const v of this.votes.values()) {
      if (v === "APPROVE") approvals += 1;
      else rejections += 1;
    }
    const total = this.frozen?.frozenRoster.length ?? 0;
    const reachableTotal = total - this.unreachable.size;
    return { approvals, rejections, total, reachableTotal };
  }

  waitingOn(): string[] {
    if (!this.frozen) return [];
    return this.frozen.frozenRoster
      .map((r) => toB64(r.peerId))
      .filter((id) => !this.votes.has(id) && !this.unreachable.has(id));
  }

  private isOpen(): boolean {
    return this.state === "VOTING" || this.state === "STALLED";
  }

  private rememberRequestId(requestId: string): void {
    this.seenRequestIds.delete(requestId);
    this.seenRequestIds.add(requestId);
    while (this.seenRequestIds.size > SEEN_REQUEST_LIMIT) {
      const oldest = this.seenRequestIds.values().next().value;
      if (oldest === undefined) break;
      this.seenRequestIds.delete(oldest);
    }
  }

  /// Settles only a vote that is still open. A settled vote stays settled:
  /// nothing after its outcome, a deadline included, may move it again.
  private evaluate(): void {
    if (!this.frozen || !this.isOpen()) return;
    const req = this.frozen;
    const { approvals, rejections, total } = this.tally();

    // Spec §5.6 rule 8: a single REJECT makes the outcome impossible, so do
    // not wait out the clock.
    if (rejections > 0) {
      this.state = "REJECTED";
      this.clearDeadline();
      this.hooks.onRejected(req.requestId);
      return;
    }

    // Every entry in the frozen roster approved.
    if (total > 0 && approvals >= total) {
      this.state = "APPROVED";
      this.clearDeadline();
      this.hooks.onApproved(req.requestId);
      return;
    }

    // Anything else stays open until the deadline, which fails closed.
    if (this.unreachable.size > 0) {
      this.state = "STALLED";
      this.hooks.onStalled(req.requestId, [...this.unreachable]);
    } else {
      this.state = "VOTING";
      this.hooks.onStalled(req.requestId, []);
    }
  }

  beginPurge(): void {
    this.state = "PURGING";
    this.clearDeadline();
  }

  finishPurge(): void {
    this.state = "GONE";
  }

  private clearDeadline(): void {
    if (this.deadlineTimer) clearTimeout(this.deadlineTimer);
    this.deadlineTimer = null;
  }
}

export { encoder };
