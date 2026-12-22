import { confirmsEqual, randomEpochSecret, stepKeys } from "../crypto/epoch";
import { verifyPayload, type Identity } from "../crypto/identity";
import { algForPubkey, kxStatement, openWrap, sealWrap, wrapKey, type KxPair } from "../crypto/kx";
import { canonicalRosterBytes } from "../shred/roster";
import {
  decodeEpochKey,
  encodeEpochKey,
  MAX_HANDOVER_SECRETS,
  verifyEpochKey,
  type EpochKeyBody,
  type Wrap,
} from "./frame";
import type { Keyring } from "./keyring";
import {
  DepartureTracker,
  HANDOVER_FALLBACK_MS,
  rankOf,
  ROTATOR_FALLBACK_MS,
  turnHasCome,
} from "./rotation";

/// Rotation for one session (PROTOCOL.md amendment J): notices departures in
/// a Highest-security room, sends a step when it is this member's turn,
/// applies the steps the server echoes, and hands newcomers the secrets.
/// Everything that touches the network or the clock comes in through `deps`.

export interface MemberView {
  peerId: Uint8Array;
  pubkey?: Uint8Array;
  kxPub?: Uint8Array;
  kxSig?: Uint8Array;
  joinedAtSeq: number;
}

export type KeyStatus =
  | "ok"
  | "waiting"
  | "unreadable"
  | "refused"
  | "roster-mismatch"
  | "server-behind"
  | "left-out";

/// The close and error code of a peer the room removed (amendment K).
export const EVICTED_CODE = 4014;

export interface CoordinatorDeps {
  roomId: Uint8Array;
  identity: Identity;
  kx: KxPair;
  keyring: Keyring;
  now(): number;
  /// The server-assigned peer id, once joined.
  me(): Uint8Array | null;
  /// The roster, this member included.
  members(): MemberView[];
  /// Whether the room's sealed config says Highest security.
  highest(): boolean;
  header(epoch: number): Uint8Array;
  send(header: Uint8Array, body: Uint8Array): boolean;
  adopt(epoch: number): void;
  rejoin(): void;
  status(s: KeyStatus): void;
  snapshotSoon(): void;
  /// True while a vote to remove someone or change the link is open: a
  /// step waits, since the re-root that follows cuts the leaver out anyway.
  stepsHeld?(): boolean;
}

const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

function eq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/// What this member knew of a frame's sender when the frame arrived: its
/// roster entry, if listed, and the roster itself, each copied.
export interface Arrival {
  from: MemberView | undefined;
  roster: MemberView[];
}

function copyView(m: MemberView): MemberView {
  return {
    peerId: m.peerId.slice(),
    pubkey: m.pubkey?.slice(),
    kxPub: m.kxPub?.slice(),
    kxSig: m.kxSig?.slice(),
    joinedAtSeq: m.joinedAtSeq,
  };
}

/// Exported for the evict coordinator, which reads a commit's sender the
/// same way.
export function arrivalOf(members: MemberView[], sender: Uint8Array): Arrival {
  const roster = members.map(copyView);
  return { from: roster.find((m) => eq(m.peerId, sender)), roster };
}

async function rosterDigest(members: MemberView[]): Promise<Uint8Array> {
  const bytes = canonicalRosterBytes(members);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
}

export class EpochCoordinator {
  private tracker = new DepartureTracker();
  /// Signing key (hex) of each departed member, mapped to its peer id (hex).
  private departed = new Map<string, string>();
  private dueSince: number | null = null;
  private pendingStep: { to: number; secret: Uint8Array; confirm: Uint8Array; sentAt: number } | null = null;
  /// Newcomers waiting for a handover: peer id (hex) to when they arrived.
  private handovers = new Map<string, number>();
  /// Key-agreement keys whose signature checked out, by peer id (hex).
  private verifiedKx = new Map<string, Uint8Array>();
  /// Signing keys (hex) of members this tab has already seen in the room, from
  /// PEER_JOIN or an earlier roster. A reconnect hands keys only to members
  /// not in here: the rest were either handed them by someone who was present
  /// or were here to be, and a big room would otherwise get one handover per
  /// member in a single tick.
  private seen = new Set<string>();
  /// Peer ids (hex) of the connections the latest re-root cut out (amendment
  /// K). Their departure, whenever it is reported, needs no step. By
  /// connection, never by signing key: a removed person let back in under the
  /// same key joins on a connection of its own, and that one's departure
  /// counts like anyone's, however this tab came to hear of it.
  private cutOut = new Set<string>();
  private awaitingEpoch: number | null = null;
  /// False when the JOIN_ACK had no `root_epoch`: that server predates
  /// amendment J, never advances a room or echoes a step, so nothing is sent
  /// and nothing received is followed.
  private serverRotates = true;
  private busy = false;
  /// EPOCH_KEY frames are handled one at a time, in the order they arrived,
  /// so two steps for the same epoch cannot both pass the epoch checks.
  private receiving: Promise<unknown> = Promise.resolve();

  constructor(private d: CoordinatorDeps) {}

  /// The member's key-agreement key once its signature checks out, or null.
  /// Kept for later only while the member is listed: a frame whose sender has
  /// left since it arrived is still opened with the key it came with, but
  /// that key is not remembered for a connection that is gone.
  private async noteMember(m: MemberView): Promise<Uint8Array | null> {
    const id = hex(m.peerId);
    const known = this.verifiedKx.get(id);
    if (known) return known;
    if (!m.pubkey || !m.kxPub || !m.kxSig) return null;
    const alg = algForPubkey(m.pubkey);
    if (!alg || m.kxPub.length !== 65 || m.kxPub[0] !== 0x04) return null;
    try {
      if (!(await verifyPayload(alg, m.pubkey, m.kxSig, kxStatement(this.d.roomId, m.kxPub)))) return null;
    } catch {
      // Left unverified: no one wraps for this member, and it rejoins.
      return null;
    }
    if (this.d.members().some((r) => eq(r.peerId, m.peerId))) this.verifiedKx.set(id, m.kxPub);
    return m.kxPub;
  }

  /// Drop a step this member sent once the keyring has reached its epoch,
  /// whichever step got it there.
  private settlePending(reached: number): void {
    if (this.pendingStep && reached >= this.pendingStep.to) {
      this.pendingStep.secret.fill(0);
      this.pendingStep = null;
    }
  }

  private othersPresent(): boolean {
    const me = this.d.me();
    return this.d.members().some((m) => !me || !eq(m.peerId, me));
  }

  memberJoined(m: MemberView): void {
    this.noteMember(m).catch(() => undefined);
    if (m.pubkey) {
      const key = hex(m.pubkey);
      this.tracker.returned(key);
      this.departed.delete(key);
      this.seen.add(key);
    }
    const me = this.d.me();
    if (me && !eq(m.peerId, me) && this.d.keyring.current.epoch > this.d.keyring.rootEpoch) {
      this.handovers.set(hex(m.peerId), this.d.now());
    }
  }

  memberLeft(m: MemberView, reason?: number): void {
    this.handovers.delete(hex(m.peerId));
    this.verifiedKx.delete(hex(m.peerId));
    // A connection the re-root cut out holds nothing of the new root.
    if (reason === EVICTED_CODE || this.cutOut.has(hex(m.peerId))) return;
    if (this.d.highest() && m.pubkey) {
      const key = hex(m.pubkey);
      // A late PEER_LEAVE for a connection the member has already replaced:
      // the same signing key is still here under a new peer id.
      if (this.d.members().some((r) => r.pubkey && hex(r.pubkey) === key && !eq(r.peerId, m.peerId))) return;
      // Gone for good: if it comes back it is a newcomer again.
      this.seen.delete(key);
      this.tracker.left(key, this.d.now());
      this.departed.set(key, hex(m.peerId));
    }
  }

  /// A frame from `peerId` opened under `epoch`'s key. The room's current key
  /// is one only a handover or a step can have given a newcomer, so one seen
  /// writing under it needs no handover from this member. An older key above
  /// the root proves less (the socket opens the epoch before for a while after
  /// a step), so it does not count.
  memberReads(peerId: Uint8Array, epoch: number): void {
    if (epoch >= this.d.keyring.current.epoch && epoch > this.d.keyring.rootEpoch) this.handovers.delete(hex(peerId));
  }

  restartNotice(inSecs: number): void {
    this.tracker.noteRestartNotice(this.d.now(), inSecs);
  }

  /// After JOIN_ACK: check everyone's key-agreement key, and say whether this
  /// tab can read the room yet.
  async joined(roomEpoch: number, serverRotates = true): Promise<void> {
    this.serverRotates = serverRotates;
    await Promise.all(this.d.members().map((m) => this.noteMember(m)));
    // Anyone listed now is present, whatever this tab believed while it was
    // away: a departure that came back meanwhile must not cause a rotation.
    for (const m of this.d.members()) {
      if (!m.pubkey) continue;
      const key = hex(m.pubkey);
      this.tracker.returned(key);
      this.departed.delete(key);
    }
    const held = this.d.keyring.current.epoch;
    if (roomEpoch === held) {
      this.awaitingEpoch = null;
      this.d.status("ok");
    } else if (roomEpoch < held) {
      this.awaitingEpoch = null;
      this.d.status("server-behind");
    } else {
      this.awaitingEpoch = roomEpoch;
      this.d.status(this.othersPresent() ? "waiting" : "unreadable");
    }
    // Newcomers that arrived while this tab was away were never announced to
    // it, and may be waiting for a handover nobody else can send. Only members
    // whose signing key this tab has not seen get one: the rest were here
    // before, and a member that already holds the epoch ignores a redundant one.
    const me = this.d.me();
    const members = this.d.members();
    if (me && held > this.d.keyring.rootEpoch) {
      const now = this.d.now();
      for (const m of members) {
        const id = hex(m.peerId);
        if (eq(m.peerId, me) || this.handovers.has(id)) continue;
        if (m.pubkey && this.seen.has(hex(m.pubkey))) continue;
        this.handovers.set(id, now);
      }
    }
    for (const m of members) if (m.pubkey) this.seen.add(hex(m.pubkey));
  }

  /// Once a second.
  async tick(): Promise<void> {
    if (this.busy) return;
    this.busy = true;
    try {
      const now = this.d.now();
      // A departure whose signing key is back in the roster, however that was
      // learned, is not a departure.
      const present = new Set(this.d.members().flatMap((m) => (m.pubkey ? [hex(m.pubkey)] : [])));
      for (const key of this.tracker.pendingKeys()) {
        if (!present.has(key)) continue;
        this.tracker.returned(key);
        this.departed.delete(key);
      }
      // A departure that came back, or a rejoin, can clear the deadlines
      // after one fell due.
      if (!this.tracker.isDue(now)) this.dueSince = null;
      else if (this.dueSince === null) this.dueSince = now;
      if (this.awaitingEpoch !== null) this.d.status(this.othersPresent() ? "waiting" : "unreadable");
      const me = this.d.me();
      if (!me || !this.serverRotates) return;
      if (this.pendingStep && now - this.pendingStep.sentAt > ROTATOR_FALLBACK_MS) {
        // Never echoed: another step won, or the server refused this one.
        this.pendingStep.secret.fill(0);
        this.pendingStep = null;
      }
      // A member still waiting for the room's key has nothing current to
      // step from or hand over.
      if (this.awaitingEpoch !== null) return;
      // Asked now, not only when the departure was noted: the level can be a
      // stale default until the sealed config has opened.
      if (this.dueSince !== null && !this.pendingStep && this.d.highest() && !this.d.stepsHeld?.()) {
        const rank = rankOf(this.d.members(), me);
        if (turnHasCome(rank, now - this.dueSince, ROTATOR_FALLBACK_MS)) await this.sendStep(me);
      }
      for (const [peer, since] of [...this.handovers]) {
        const members = this.d.members();
        if (!members.some((m) => hex(m.peerId) === peer)) {
          this.handovers.delete(peer);
          continue;
        }
        const rank = rankOf(members.filter((m) => hex(m.peerId) !== peer), me);
        if (turnHasCome(rank, now - since, HANDOVER_FALLBACK_MS)) {
          this.handovers.delete(peer);
          if (!(await this.sendHandover(me, peer))) {
            // Not sent (socket down, no verified key yet): forget the member
            // so the next joined() schedules it again.
            const lost = members.find((m) => hex(m.peerId) === peer);
            if (lost?.pubkey) this.seen.delete(hex(lost.pubkey));
          }
        }
      }
    } catch {
      // Whatever failed is tried again on the next tick.
    } finally {
      this.busy = false;
    }
  }

  private async sendStep(me: Uint8Array): Promise<void> {
    const ring = this.d.keyring;
    const cur = ring.current;
    const to = cur.epoch + 1;
    const header = this.d.header(to);
    const secret = randomEpochSecret();
    let kept = false;
    try {
      const next = await stepKeys(cur, secret);
      const wraps: Wrap[] = [];
      for (const m of this.d.members()) {
        if (eq(m.peerId, me)) continue;
        const kxPub = await this.noteMember(m);
        if (!kxPub) continue;
        try {
          const key = await wrapKey(this.d.kx, kxPub, this.d.roomId, to, me, m.peerId);
          const { iv, ct } = await sealWrap(key, header, secret);
          wraps.push({ p: m.peerId.slice(), iv, ct });
        } catch {
          // A key no one can agree with (off the curve, say). This member is
          // left out of the step and rejoins to be handed the key.
        }
      }
      const body = await encodeEpochKey(
        header,
        {
          kind: "step",
          from: cur.epoch,
          to,
          root: ring.rootEpoch,
          sender: me.slice(),
          roster: await rosterDigest(this.d.members()),
          confirm: next.confirm,
          wraps,
        },
        this.d.identity,
      );
      // A step landed while this one was being built: it is stale. A vote
      // that opened meanwhile holds it, as it would have before the build.
      if (this.d.keyring.current.epoch !== cur.epoch || this.d.stepsHeld?.()) return;
      // Recorded before sending: the server echoes the step back, and the echo
      // must find the secret waiting.
      this.pendingStep = { to, secret, confirm: next.confirm, sentAt: this.d.now() };
      kept = true;
      if (!this.d.send(header, body)) {
        this.pendingStep = null;
        kept = false;
      }
    } finally {
      if (!kept) secret.fill(0);
    }
  }

  /// True when the frame went out.
  private async sendHandover(me: Uint8Array, peerHex: string): Promise<boolean> {
    const target = this.d.members().find((m) => hex(m.peerId) === peerHex);
    if (!target) return true;
    const kxPub = await this.noteMember(target);
    if (!kxPub) return false;
    const ring = this.d.keyring;
    const cur = ring.current;
    // Read with the secrets, before any await: they are the secrets since
    // this root.
    const root = ring.rootEpoch;
    const blob = ring.secretsBlob();
    try {
      if (blob.length === 0 || blob.length / 32 > MAX_HANDOVER_SECRETS) return false;
      const header = this.d.header(cur.epoch);
      const key = await wrapKey(this.d.kx, kxPub, this.d.roomId, cur.epoch, me, target.peerId);
      const { iv, ct } = await sealWrap(key, header, blob);
      const body = await encodeEpochKey(
        header,
        {
          kind: "handover",
          from: cur.epoch,
          to: cur.epoch,
          root,
          sender: me.slice(),
          roster: await rosterDigest(this.d.members()),
          confirm: cur.confirm,
          wraps: [{ p: target.peerId.slice(), iv, ct }],
        },
        this.d.identity,
      );
      return this.d.send(header, body);
    } catch {
      // A newcomer whose key no one can agree with (off the curve, say) is
      // skipped, and the rest of the tick carries on.
      return false;
    } finally {
      blob.fill(0);
    }
  }

  /// Runs `fn` after every EPOCH_KEY and every other exclusive task queued
  /// before it, and before any queued after it. The evict coordinator runs
  /// all its work here, so a commit and a step are never applied at once.
  exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.receiving.then(fn, fn);
    this.receiving = run.catch(() => undefined);
    return run;
  }

  /// Handles one EPOCH_KEY after every earlier one has settled. Never rejects.
  ///
  /// The sender and the roster are read here, when the frame arrives, not
  /// when its turn on the queue comes. The server relays a frame before the
  /// PEER_LEAVE of a sender that closes straight after it, and the socket
  /// hands both over at once, so by the frame's turn its sender may be gone
  /// from the roster although the server applied what it sent.
  receive(header: Uint8Array, headerEpoch: number, sender: Uint8Array, bytes: Uint8Array): Promise<void> {
    let arrival: Arrival;
    try {
      arrival = arrivalOf(this.d.members(), sender);
    } catch {
      return Promise.resolve();
    }
    return this.exclusive(() => this.receiveNow(header, headerEpoch, sender, bytes, arrival)).catch(() => undefined);
  }

  /// A member's key-agreement key, once its signature has checked out.
  async kxOf(m: MemberView): Promise<Uint8Array | null> {
    return this.noteMember(m);
  }

  /// The room re-rooted (amendment K): a step this member was building is
  /// moot, and nobody needs a handover from the old root. `handedTo` are the
  /// peer ids the commit handed the new way in to: its sender and every member
  /// it wrapped for. `listed` is the roster as the commit arrived: everyone in
  /// it who is not in `handedTo` (the removed person's connections, and any
  /// that joined during the vote) was cut out. A connection this tab hears of
  /// after that joined the new root, even if it did so while this tab was
  /// still running Argon2id for the commit.
  ///
  /// A departure is cut out by the re-root only if the departed connection
  /// was not one of those. A member the commit was for that left while the
  /// commit was on its way here, or still being checked here, holds the new
  /// root, so its departure keeps its deadline and a step follows, as one
  /// noted while a step was being built does in `receiveStep`.
  reRooted(listed: MemberView[], handedTo: Uint8Array[]): void {
    this.pendingStep?.secret.fill(0);
    this.pendingStep = null;
    const holdsRoot = new Set(handedTo.map(hex));
    const settled = this.tracker.pendingKeys().filter((key) => {
      const peer = this.departed.get(key);
      return peer === undefined || !holdsRoot.has(peer);
    });
    this.tracker.cover(settled);
    for (const k of settled) this.departed.delete(k);
    for (const [key, peer] of [...this.departed]) if (!holdsRoot.has(peer)) this.departed.delete(key);
    this.handovers.clear();
    this.dueSince = null;
    this.awaitingEpoch = null;
    const out = listed.filter((m) => !holdsRoot.has(hex(m.peerId)));
    this.cutOut = new Set(out.map((m) => hex(m.peerId)));
    // Whoever of them comes back is a newcomer, to be handed the keys.
    for (const m of out) if (m.pubkey) this.seen.delete(hex(m.pubkey));
    this.d.status("ok");
  }

  private async receiveNow(header: Uint8Array, headerEpoch: number, sender: Uint8Array, bytes: Uint8Array, arrival: Arrival): Promise<void> {
    if (!this.serverRotates) return;
    const decoded = decodeEpochKey(bytes);
    if (!decoded) return;
    const { body } = decoded;
    if (body.to !== headerEpoch || !eq(body.sender, sender)) return;
    const from = arrival.from;
    if (!from?.pubkey) {
      // Nobody this member knew sent it. A handover is no business of this
      // member's, but a step the server took leaves it behind, so that shows.
      if (body.kind === "step" && body.to > this.d.keyring.current.epoch) this.d.status("refused");
      return;
    }
    const alg = algForPubkey(from.pubkey);
    if (!alg || !(await verifyEpochKey(header, decoded, alg, from.pubkey))) {
      this.d.status("refused");
      return;
    }
    const me = this.d.me();
    if (!me) return;
    if (body.kind === "handover") await this.receiveHandover(header, body, from, me);
    else await this.receiveStep(header, body, from, me, arrival.roster);
  }

  private async unwrapFrom(header: Uint8Array, body: EpochKeyBody, from: MemberView, me: Uint8Array): Promise<Uint8Array | null> {
    const wrap = body.wraps.find((w) => eq(w.p, me));
    if (!wrap) return null;
    const kxPub = await this.noteMember(from);
    if (!kxPub) return null;
    try {
      const key = await wrapKey(this.d.kx, kxPub, this.d.roomId, body.to, from.peerId, me);
      return await openWrap(key, header, wrap.iv, wrap.ct);
    } catch {
      return null;
    }
  }

  /// `roster` is the roster as it stood when the step arrived.
  private async receiveStep(header: Uint8Array, body: EpochKeyBody, from: MemberView, me: Uint8Array, roster: MemberView[]): Promise<void> {
    const ring = this.d.keyring;
    if (body.to <= ring.current.epoch) return; // already held: a late duplicate
    // Left out of the winning step for this epoch or an earlier one: the
    // server relays a later step for the same epoch like a handover, and
    // following it would land on a key nobody else holds.
    if (this.awaitingEpoch !== null && body.to <= this.awaitingEpoch) return;
    const mine = eq(from.peerId, me);
    const pending = this.pendingStep;
    // This member's own echo is only followable with the secret it was built from: a
    // step this tab gave up on, or an earlier one for the same epoch, is not.
    const ownSecret = mine && pending?.to === body.to && confirmsEqual(pending.confirm, body.confirm);
    if (mine && !ownSecret && pending?.to === body.to) {
      // The room took another step for this epoch: the secret is no use now.
      pending.secret.fill(0);
      this.pendingStep = null;
    }
    if (body.to > ring.current.epoch + 1 || (mine && !ownSecret) || (!mine && !body.wraps.some((w) => eq(w.p, me)))) {
      // The room moved somewhere this member cannot follow. Join again and be
      // handed the keys as a newcomer.
      this.awaitingEpoch = body.to;
      this.d.status("waiting");
      this.d.rejoin();
      return;
    }
    let secret: Uint8Array | null;
    if (mine) {
      // Taken over from pendingStep here, and zeroed below whatever happens.
      secret = pending!.secret;
      this.pendingStep = null;
    } else {
      secret = await this.unwrapFrom(header, body, from, me);
      if (!secret) {
        this.d.status("refused");
        return;
      }
    }
    let applied;
    try {
      applied = await ring.applyStep(body.to, secret, body.confirm);
    } finally {
      secret.fill(0);
    }
    if (applied) this.settlePending(applied.epoch);
    if (!applied) {
      this.d.status("refused");
      return;
    }
    this.d.adopt(applied.epoch);
    // Departures this step cut out are settled. One that happened while it was
    // being built was wrapped for, and keeps its own deadline.
    const wrapped = new Set(body.wraps.map((w) => hex(w.p)));
    wrapped.add(hex(from.peerId));
    const covered = [...this.departed].filter(([, peer]) => !wrapped.has(peer)).map(([key]) => key);
    this.tracker.cover(covered);
    for (const k of covered) this.departed.delete(k);
    this.dueSince = null;
    this.awaitingEpoch = null;
    // Compared with the roster the step arrived in: a stepper that left
    // straight after sending it was still listed by the room it stepped.
    const digest = await rosterDigest(roster);
    this.d.status(eq(digest, body.roster) ? "ok" : "roster-mismatch");
    this.d.snapshotSoon();
  }

  private async receiveHandover(header: Uint8Array, body: EpochKeyBody, from: MemberView, me: Uint8Array): Promise<void> {
    const ring = this.d.keyring;
    const cur = ring.current;
    if (!body.wraps.some((w) => eq(w.p, me))) {
      // Its sender chose the confirmation, so a member holding the link could
      // hand a newcomer secrets of its own with a confirmation to match. One
      // that is not the room's is shown.
      if (body.to === cur.epoch && !confirmsEqual(body.confirm, cur.confirm)) this.d.status("refused");
      // Either way this member still sends its own when its turn comes: it
      // cannot open someone else's wrap, so it cannot tell whether that one
      // opens, and a member that sent junk under the room's confirmation
      // would otherwise keep the newcomer out without anyone being told. The
      // turn is dropped once the newcomer is seen reading (`memberReads`).
      return;
    }
    if (body.to === cur.epoch && body.root === ring.rootEpoch && !confirmsEqual(body.confirm, cur.confirm)) {
      // Two handovers for this epoch disagree, so one of them was not the
      // room's. The first one applied is kept, and the conflict is shown.
      this.d.status("refused");
      return;
    }
    if (body.to <= cur.epoch || body.root !== ring.rootEpoch) return;
    const blob = await this.unwrapFrom(header, body, from, me);
    if (!blob) {
      this.d.status("refused");
      return;
    }
    let applied;
    try {
      applied = await ring.applyHandover(body.to, blob, body.confirm);
    } finally {
      blob.fill(0);
    }
    if (!applied) {
      this.d.status("refused");
      return;
    }
    this.settlePending(applied.epoch);
    this.awaitingEpoch = null;
    this.d.adopt(applied.epoch);
    this.d.status("ok");
  }

  wipe(): void {
    this.pendingStep?.secret.fill(0);
    this.pendingStep = null;
    this.handovers.clear();
    this.tracker.clear();
    this.departed.clear();
    this.seen.clear();
    this.cutOut.clear();
  }
}
