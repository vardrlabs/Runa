import * as cbor2 from "cbor2";
import { LEFT_OUT, RELOAD_REQUIRED, RunaSocket, fromB64, type JoinAck, type UnsentState, type WireRoster } from "./transport/socket";

export { RELOAD_REQUIRED };
import { FT } from "./transport/frame";
import { RunaDoc, wrapWithLengthAndPad, mergeWrapped } from "./doc/ydoc";
import { bindMonaco, type Binding } from "./doc/binding";
import { AwarenessHub, handleFromPubkey } from "./doc/awareness";
import { STEADY_INTERVAL_MS, STEADY_MIN_BYTES, SteadySlots } from "./doc/steady";
import { generateIdentity, signPayload, type Identity } from "./crypto/identity";
import { generateKx, kxStatement } from "./crypto/kx";
import { EpochCoordinator, type KeyStatus } from "./epoch/coordinator";
import { Keyring } from "./epoch/keyring";
import {
  ShredMachine,
  cancelApplies,
  type ShredRequest,
} from "./shred/machine";
import type { RosterEntry } from "./shred/roster";
import { executeWipe } from "./shred/wipe";
import { parseSecurityLevel, securityLevelOf, type SecurityLevel } from "./security-level";
import { KdfUnavailableError } from "./crypto/kdf";
import { fingerprintWords } from "./crypto/fingerprint";
import { estimatePassphrase, phraseEnterable } from "./crypto/passphrase";
import { EPOCH_OVERLAP_MS, rankOf } from "./epoch/rotation";
import { EvictCoordinator, type EvictPrompt, type ReRooted, type SealedConfig } from "./evict/coordinator";
import { newLinkWayIn, newPassWayIn, wayFragment, wipeWayIn, type WayIn, type WayKind } from "./evict/reroot";
import { bytesEqual } from "./evict/statement";

/// A divergence warning is only meaningful once the document has stopped
/// moving. Two peers mid-keystroke legitimately hold different states.
const DIVERGENCE_QUIET_MS = 5_000;

/// How long a repair is given to work before the disagreement is called real.
/// Long enough for the server's replay to arrive and apply: the presence
/// heartbeat that re-evaluates this runs every ten seconds.
const DIVERGENCE_REPAIR_SETTLE_MS = 15_000;

export type DivergenceAction = "none" | "repair" | "warn" | "clear";

/// What the page does with an ERROR code from the server. "unavailable"
/// replaces the room with the "this room is gone" screen; "reload" keeps the
/// editor and its text where they are, read-only, and asks for a reload.
/// The same mapping as 0.5.6, so both versions answer 4016 alike.
export function socketErrorAction(code: number): "unavailable" | "reload" | "history-full" | "room-full" | "watch" {
  if (code === 4003) return "room-full";
  if (code === RELOAD_REQUIRED) return "reload";
  if (code === 4001 || code === 4010 || code === 4011) return "unavailable";
  if (code === 4004) return "history-full";
  return "watch";
}

/// What the reload notice (4016) says, word for word as 0.5.6 says it. Every
/// room is told to keep its link, since the reload has to find the room
/// again; a Highest-security room is told why it matters most there, because
/// its key lives only in this tab.
export function reloadNoticeText(highest: boolean): string {
  const base =
    "RÚNA was updated while this tab was open, so this tab can no longer send your edits. " +
    "Copy anything you need from it, and the room's link, then reload this tab.";
  return highest
    ? base + " This tab is the only place that holds this room's key, so without the link a reload cannot find the room again."
    : base;
}

/// Whether the reload notice should use its Highest-security wording. Once
/// the room has said its level, that decides. Before it has (a 4016 that
/// answers the very first JOIN), an unlisted room's key is in this tab's
/// memory only, exactly as in a Highest room, since `keyhandoff` keeps a
/// key in the tab's saved state only once the room says it may; so a reload
/// would lose it, and the Highest wording is the true one. A shared room's
/// key comes from its passphrase, so it gets the everyday wording.
export function reloadNoticeIsHighest(level: SecurityLevel | null, shared: boolean): boolean {
  if (level !== null) return level === "highest";
  return !shared;
}

/// Whether the tab's own expiry clock stops when the reload notice arrives.
/// An idle room's clock runs on activity the tab can no longer see, so left
/// running it would wipe the tab while the room may be alive on the newer
/// server. An absolute deadline is the same on every clock, so it stays.
export function stopsOnReloadNotice(kind: "none" | "absolute" | "idle"): boolean {
  return kind === "idle";
}

/// What the page says while the room's log does not have something this tab
/// wrote, and when that takes more space than the room had left.
export const UNSENT_TEXT: Record<UnsentState, string> = {
  trying:
    "This room is full and your latest edits did not reach anyone. This tab goes on trying to send them, " +
    "and this notice goes away once it has. Copy your work out in case it can't.",
  "too-large":
    "Something you added is too large for the space this room had left, so nobody else has it, or anything you wrote after it. " +
    "If you take it out, this tab sends the rest within seconds. Otherwise it tries again now and then, at most about an hour apart, " +
    "and this notice goes away once everything has arrived. Copy your work out in case it doesn't.",
};

/// How often someone who dismissed the second of those and goes on writing is
/// told again.
const TOO_LARGE_AGAIN_MS = 120_000;

/// What to do about a disagreement, given what has already been tried.
///
/// The warning used to be the whole response: it appeared and sat there, and
/// the only thing that actually fixed a stale copy was reloading the page.
/// But the relay can already repair this: `tail_from(0)` returns the snapshot
/// and the entire tail, and applying it twice is harmless because Yjs is
/// idempotent, so the first response to a disagreement should be to fix it,
/// and the warning should be what happens when fixing it did not work.
///
/// Pulled out of the heartbeat so the policy can be tested without a socket, a
/// server, or two browsers.
export function divergenceAction(input: {
  diverged: boolean;
  reported: boolean;
  repairAttemptedAt: number;
  now: number;
  settleMs?: number;
}): DivergenceAction {
  const settleMs = input.settleMs ?? DIVERGENCE_REPAIR_SETTLE_MS;
  if (!input.diverged) return input.reported ? "clear" : "none";
  // Nothing tried yet: repair silently rather than announcing a problem the
  // client is about to solve on its own.
  if (input.repairAttemptedAt === 0) return "repair";
  // A repair is in flight. Saying nothing here is deliberate; a warning that
  // appears and disappears on its own is worse than one that waits.
  if (input.now - input.repairAttemptedAt < settleMs) return "none";
  return input.reported ? "none" : "warn";
}

/// Has the server shortened an absolute TTL behind the encrypted config?
///
/// `reported.secs` is the time *remaining*, which for a 24-hour room is
/// necessarily less than the 86 400 the config blob records, so comparing the
/// two directly reported every such room as tampered with, seconds after it
/// was made. A warning that is always on is worse than none: it teaches people
/// to dismiss the one banner that should stop them.
///
/// The total the server is claiming is `remaining + elapsed`, and elapsed
/// comes from the server rather than the local clock so that a disagreement
/// between the two cannot look like tampering. A room may legitimately be
/// *extended*: effective_ttl_secs is the configured value plus any
/// extensions, so only a claim shorter than the configured duration is a
/// contradiction.
///
/// Without `elapsedSecs` the shortening cannot be checked at all, and this
/// says so by returning false rather than guessing. A kind mismatch is checked
/// separately and still catches the cruder substitutions.
export function absoluteTtlShortened(
  cfg: { kind: string; secs: number },
  reported: { kind: string; secs: number },
  elapsedSecs: number | undefined,
): boolean {
  if (cfg.kind !== "absolute" || reported.kind !== "absolute") return false;
  if (typeof elapsedSecs !== "number" || !Number.isFinite(elapsedSecs) || elapsedSecs < 0) {
    return false;
  }
  const claimedTotal = reported.secs + elapsedSecs;
  return claimedTotal < cfg.secs - 1;
}

/// How far below what this tab already knows a server's word on an absolute
/// expiry may fall before it is taken as a shortening. It absorbs network
/// delay and whole-second rounding, both well under this. It is not a budget
/// a server can spend again and again: a value inside it never moves the
/// deadline earlier, it only goes unremarked.
export const TTL_SLACK_MS = 30_000;

/// Where an absolute expiry stood when this tab last set it: `remainingMs`
/// left at `perfAt` on performance.now() and `wallAt` on Date.now().
export interface ExpiryAnchor {
  perfAt: number;
  wallAt: number;
  remainingMs: number;
}

/// What an absolute expiry certainly still has left now. The time since the
/// anchor is the larger of the two clocks' readings: performance.now() stops
/// while some machines sleep, and Date.now() can be set back, but neither
/// runs fast, so the larger one never says less time has passed than did.
export function remainingAtLeastMs(a: ExpiryAnchor, perfNow: number, wallNow: number): number {
  const since = Math.max(0, perfNow - a.perfAt, wallNow - a.wallAt);
  return a.remainingMs - since;
}

/// Whether a server's figure for an expiry can be used at all: a finite
/// number of seconds, not negative.
function validSecs(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v) && v >= 0;
}

/// Replace a roster with the server's authoritative one.
///
/// This existed inline as a loop that only ever called `set`, so a JOIN_ACK
/// was merged into whatever the client already held. A peer id is minted per
/// connection, so every reconnect left the previous connection's id behind for
/// good: switching tabs twice left four entries where two people were.
///
/// The roster is not decoration. It is the consensus denominator: a shred
/// then asked three of four to approve with two people present, and its hash
/// travels inside a shred request, so an inflated roster hashed differently
/// from everybody else's and every receiver rejected the request as
/// `roster-mismatch` and never showed the prompt. Reloading the page appeared
/// to cure it because a reload builds a fresh session around an empty map.
///
/// Entries the server no longer lists are gone: they left while this client
/// was disconnected, so no PEER_LEAVE could be delivered.
export function replaceRoster(
  target: Map<string, RosterEntry>,
  authoritative: WireRoster,
): void {
  target.clear();
  for (const r of authoritative) {
    target.set(r.peer_id, {
      peerId: fromB64(r.peer_id),
      pubkey: r.pubkey ? fromB64(r.pubkey) : undefined,
      kxPub: r.kx_pubkey ? fromB64(r.kx_pubkey) : undefined,
      kxSig: r.kx_sig ? fromB64(r.kx_sig) : undefined,
      joinedAtSeq: r.joined_at_seq,
    });
  }
}

/// Who is gone from the roster, by signing key. A peer id is minted per
/// connection, so a member that reconnected is not a departure; its signing
/// key, which lives as long as its tab, is how it is recognised.
export function departedMembers(before: RosterEntry[], after: RosterEntry[]): RosterEntry[] {
  const still = new Set(after.filter((r) => r.pubkey).map((r) => toB64(r.pubkey!)));
  return before.filter((r) => r.pubkey && !still.has(toB64(r.pubkey)));
}

export const KEY_STATUS_TEXT: Record<KeyStatus, string | null> = {
  ok: null,
  waiting: "Waiting for someone in this room to give this tab the room's current key.",
  unreadable:
    "This room's key changed after the last people left, so what was written since can't be opened here.",
  refused:
    "A key change in this room failed its checks and was refused. Someone may be interfering with the room, so copy your work out.",
  "roster-mismatch":
    "The latest key change was made with a different list of people than this tab sees. Someone may be hidden from this room.",
  "server-behind":
    "The server has lost track of this room's key changes, so this tab has stopped sending. Copy your work out and reload.",
  "left-out":
    "This room's link changed, and this tab was not given the new one. Ask someone in the room for the new link or passphrase.",
};

/// `KEY_STATUS_TEXT` for a room opened the way `way` says: a shared room is
/// told that its passphrase changed, never its link.
export function keyStatusText(way: WayKind): Record<KeyStatus, string | null> {
  const word = way === "pass" ? "passphrase" : "link";
  return {
    ...KEY_STATUS_TEXT,
    "left-out": `This room's ${word} changed, and this tab was not given the new one. Ask someone in the room for the new ${word}.`,
  };
}

/// Passes a key status on only when it changes. The coordinator repeats
/// "waiting" every second, and each report re-renders the room page.
export type KeyStatusReporter = ((s: KeyStatus) => void) & {
  /// Whether the last status reported was an alarming one.
  alarming(): boolean;
};

/// The states that may mean tampering. The alarm they raise sticks over a
/// later SECURE. "left-out" is not one of them: a member left out of a
/// re-root, or one that joined after the request, was not tampered with, and
/// its text says what happened and what to do.
const isAlarming = (s: KeyStatus | null): boolean =>
  s === "refused" || s === "roster-mismatch" || s === "server-behind";

export function keyStatusReporter(
  events: Pick<SessionEvents, "onKeyStatus" | "onTemper">,
  text: Record<KeyStatus, string | null> = KEY_STATUS_TEXT,
): KeyStatusReporter {
  let last: KeyStatus | null = null;
  const report = ((s: KeyStatus) => {
    if (s === last) return;
    last = s;
    const alarming = isAlarming(s);
    events.onKeyStatus?.(text[s], alarming);
    if (alarming) events.onTemper("WATCH");
  }) as KeyStatusReporter;
  report.alarming = () => isAlarming(last);
  return report;
}

/// The log index a snapshot taken now may claim to cover, or null when there
/// is nothing new to cover.
///
/// Against a server that sends indexes this is exactly what the copy holds.
/// Without them it can only be this client's own stored updates on top of its
/// last snapshot, an undercount that falls further behind the more other
/// people type, and that the server refuses outright once it is below a
/// snapshot someone else made, since a snapshot may never move backwards. A
/// room whose oldest member mostly read therefore never compacted, and a long
/// session filled its log until edits were refused.
export function snapshotCover(s: {
  indexed: boolean;
  watermark: number;
  lastCovered: number;
  baseIndex: number;
  storedCount: number;
}): number | null {
  if (!s.indexed) return s.baseIndex + s.storedCount;
  return s.watermark > s.lastCovered ? s.watermark : null;
}

/// What has to change to turn `local` into the server's roster: who joined
/// and who left without this client being told. Applied through the same
/// handlers as PEER_JOIN and PEER_LEAVE, so a correction looks exactly like
/// the event that was missed.
///
/// JOIN_ACK was the only full roster a client ever received, so one that
/// missed an event stayed wrong until it next reconnected. Every PONG now
/// carries the server's roster (amendment G).
export function rosterChanges(
  local: Iterable<string>,
  authoritative: WireRoster,
): { joined: WireRoster; left: string[] } {
  const have = new Set(local);
  const want = new Set(authoritative.map((r) => r.peer_id));
  return {
    joined: authoritative.filter((r) => !have.has(r.peer_id)),
    left: [...have].filter((id) => !want.has(id)),
  };
}

/// After a re-root, how long each member waits for the one ahead of it in the
/// join order before it offers the room the snapshot the new link needs, on
/// top of the time that one has for sending the document (`rootTurnMs`). The
/// first tries at once.
export const ROOT_TURN_MS = 3_000;
/// Past this many places the turns come closer together, so a full room with
/// many newcomers ahead does not wait long for someone who has the text.
const ROOT_TURNS_FULL = 5;
/// A refused offer is made again after a second, then two, and so on up to
/// this, and so is one the server took that turned out not to be enough. It
/// carries the whole document each time. All 32 members of a full room doing
/// so with a 1 MiB document use a tenth of what the room may send.
const ROOT_RETRY_MAX_MS = 300_000;
const ROOT_TOO_LARGE_RETRY_MS = 15_000;
/// Whatever makes the next one due, a tab sends no more than this many bytes a
/// second of them on average: an eighth of what the room may send (1 MiB a
/// second), so old edits landing one after another leave room for everyone's
/// writing.
const ROOT_BYTES_PER_SEC = 128 * 1024;
const ROOM_BYTES_PER_SEC = 1024 * 1024;

/// How long the member in place `rank` waits before it offers a snapshot of
/// about `bytes`, so that the ones ahead have had time to send theirs.
export function rootTurnMs(rank: number, bytes: number): number {
  const full = ROOT_TURN_MS + (bytes / ROOT_BYTES_PER_SEC) * 1_000;
  const close = ROOT_TURN_MS / 3 + (bytes / ROOM_BYTES_PER_SEC) * 1_000;
  return Math.min(rank, ROOT_TURNS_FULL) * full + Math.max(0, rank - ROOT_TURNS_FULL) * close;
}

/// What the room still needs after a re-root this tab applied: until a
/// snapshot under the new root covers everything sealed before it, whoever
/// holds only the new link is missing text (amendment K).
interface RootDebt {
  /// Since when this tab's copy covers everything it knows was sealed before
  /// the root (up to `end`), on performance.now(). Null while it does not.
  since: number | null;
  end: number;
  /// What the last offer covered, whether that was everything up to `end`,
  /// and when to make one that adds nothing to it.
  offered: { covers: number; end: number; whole: boolean } | null;
  tries: number;
  next: number;
  busy: boolean;
  tooLarge: boolean;
}

/// How long a roster entry counts as present before it has to prove itself by
/// broadcasting. Must exceed the ten-second presence heartbeat.
const ROSTER_JOIN_GRACE_MS = 15_000;

export type LadderPhase =
  | { kind: "none" }
  | { kind: "normal"; remainingMs: number }
  | { kind: "watch"; remainingMs: number }
  | { kind: "armed"; remainingMs: number }
  | { kind: "burn"; remainingMs: number };

type ExpiryModel =
  | { kind: "none" }
  | { kind: "absolute"; deadlinePerfMs: number; anchor: ExpiryAnchor }
  | { kind: "idle"; windowMs: number; lastActivityPerfMs: number };

export interface SessionEvents {
  onJoinAck(ack: JoinAck): void;
  onPeersChanged(count: number): void;
  onTemper(temper: "COLD" | "SECURE" | "WATCH" | "ARMED" | "BURN"): void;
  onShredPrompt(request: ShredRequest): void;
  onShredState(state: string, waitingOnPeerId?: string): void;
  onPurge(reason: string): void;
  onCountdown(phase: LadderPhase): void;
  onTtlMismatch(): void;
  /// This client declined to take part in a shred vote, and why.
  onShredRejected(reason: string): void;
  /// A shred this person asked for or agreed to did not happen here, and why.
  /// Nothing was wiped.
  onShredFailed?(why: ShredFailure): void;
  /// Edits are no longer reaching other people, or soon will not be. Null
  /// once the room has everything this tab wrote again.
  onHistoryPressure(message: string | null): void;
  /// Raised with true when this copy is genuinely behind or ahead of an
  /// agreed-upon document, and with false when that resolves. It must be able
  /// to clear: a warning that latches on the first transient mismatch is
  /// indistinguishable from one that is always on.
  onDivergence(diverged: boolean): void;
  /// What somebody sent takes long to take in, and what others write shows
  /// only after it. False once it is all in.
  onSlowUpdate?(slow: boolean): void;
  onRoomUnavailable(code: number): void;
  /// The server does not know this room any more, though this tab was in it a
  /// moment ago (true): the tab keeps its text and tries again for about a
  /// minute, then says `onRoomUnavailable`. False once it is back in.
  /// `keeps`: if it is not let back in it keeps the text all the same, as
  /// `onLeftOut(false)` says then.
  onRoomAwaited?(waiting: boolean, keeps?: boolean): void;
  /// The server stops in this many seconds. With `handover`, the room comes
  /// back on the new process for anyone who keeps it open; without, it ends.
  onServerRestart(inSecs: number, handover: boolean): void;
  /// The room came back after a restart, and this copy is being sent to it.
  onRoomCarriedOver?(): void;
  /// Why the server is refusing this connection, or null once it is accepted.
  onConnectionRefused(message: string | null): void;
  /// The server will not take this page any more (ERROR 4016): it is older
  /// than the server accepts, and only a reload helps. The socket has
  /// stopped; the text stays on screen, nothing is wiped and the key is kept.
  onReloadRequired(): void;
  /// How the room asks for its key to be kept, from its sealed config. Raised
  /// on every join.
  onSecurityLevel?(level: SecurityLevel): void;
  /// Where this tab stands with the room's key (amendment J), as a sentence
  /// to show, or null when there is nothing to say. `alarming` marks the
  /// states that may mean tampering.
  onKeyStatus?(message: string | null, alarming: boolean): void;
  /// Someone asks this member to agree to removing someone, or to changing
  /// the link (amendment K). `who` is null for a link change, and `id` names
  /// the request, which the answer names in turn: several votes can be open
  /// at once.
  ///
  /// Raised after the names are worked out, which awaits. The session does
  /// not raise it for a vote that is no longer open by then. A page that has
  /// already shown a terminal state (REJECTED, EXPIRED, CANCELLED, FAILED,
  /// DONE) for that request ignores a prompt for it that comes after. Answering
  /// one anyway is harmless, since the coordinator refuses a vote for a closed
  /// request.
  /// `absent`: nobody in the room held the key the request names when it
  /// arrived, so the person is not connected and nobody present is removed.
  onEvictPrompt?(p: { id: string; by: string; who: string | null; absent: boolean }): void;
  /// Where a vote to remove someone or change the link stands. `vote` names
  /// the request and says whether it is this tab's own; it is left out only
  /// for a tab left out of a re-root with no vote open.
  onEvictState?(state: string, reason?: string, vote?: { id: string; mine: boolean }): void;
  /// A request this member ignored, and why.
  onEvictIgnored?(reason: string): void;
  /// The room has a new link or passphrase, to show once.
  /// `removedAbsent`: nobody in the room held the removed key when the
  /// request arrived here.
  onReRooted?(r: { fragment: string | null; passphrase: string | null; fingerprint: string; removed: string | null; removedAbsent: boolean }): void;
  /// The room removed this member. Said once, whether ERROR 4014, a close
  /// with 4014 or a commit naming this tab's key came first.
  onRemoved?(): void;
  /// The room's way in changed and this tab was not given the new one: it can
  /// no longer take part, and what it holds is all it has. The socket stops
  /// and does not reconnect, as for a removed tab, and the document stays.
  /// Said once, whichever way the evict coordinator found out: a commit this
  /// tab could place but held no usable wrap in, or could not place at all
  /// (raised after `onEvictState("FAILED", "left-out")`), or a member's
  /// commit for an epoch this tab has not reached (with that state only if a
  /// vote was open here).
  ///
  /// `certain` is false when the connection went while a vote this tab had
  /// agreed to could still pass, and the server then knew no such room: either
  /// the way in changed, or the room is gone, and the tab cannot tell which.
  onLeftOut?(certain: boolean): void;
  /// The room's way in changed and the document is not saved under the new
  /// one yet, so whoever opens the new link is missing text, and closing this
  /// tab may lose it for them ("owed"); or it cannot be, because it no longer
  /// fits in one frame ("too-large"). Null once it is.
  onRootOwed?(state: "owed" | "too-large" | null): void;
  /// Part of what was written before the room's way in changed has not been
  /// saved under the new one, and this tab, which has only the new one, cannot
  /// open it (true). False once it has come through.
  onEarlierMissing?(missing: boolean): void;
}

/// Why a shred did not happen on this tab (`shredFailureText` has the words):
/// it was not connected when asked, it holds no key to ask the others with,
/// the connection went before the server answered its ack, its answer to
/// someone else's request did not arrive, or that vote was already over.
export type ShredFailure = "offline" | "no-key" | "unconfirmed" | "answer-not-sent" | "vote-over";

/// What the server said to a restart ticket: the room is back (whoever
/// brought it back), try again shortly, or it is not coming back.
export type RestoreResult = "restored" | "retry" | "gone" | "name-taken";

export interface SessionConfig {
  url: string;
  roomIdHex: string;
  authKey: Uint8Array;
  contentKey: CryptoKey;
  chainKey: CryptoKey;
  /// How this room is opened: a link (private rooms) or a passphrase
  /// (shared-name rooms). A re-root makes a new one of the same kind.
  wayKind: WayKind;
  insecureAllowed?: boolean;
  /// Present a restart ticket to the new process. Without it, a room ends at
  /// a restart as it always did.
  restoreRoom?: (ticket: string) => Promise<RestoreResult>;
}

/// How long to keep presenting a ticket the server has not yet been able to
/// take, a new process still starting, say. The server stops honouring one
/// after ten minutes anyway.
const TICKET_PATIENCE_MS = 9 * 60_000;

/// How long a tab that was in a room, and is told on its way back that there
/// is no such room, keeps its text and goes on asking. After a restart the
/// room comes back when a member who was handed a ticket presents it, and a
/// tab that was not handed one (its connection was down, or its own ticket
/// did not get through) can get there seconds before them.
const ROOM_GRACE_MS = 60_000;
/// How often it asks meanwhile. The server takes five tries a minute at one
/// room and thirty from one address, and a try that finds no room counts.
const ROOM_RETRY_MS = 15_000;
/// A vote that ended here this long or less before the server was last heard
/// from may still have passed: a member stops waiting for the change before
/// the server stops taking it.
const VOTE_JUST_ENDED_MS = 30_000;

/// How long an idle room's end waits, after the server's answer, for edits
/// that arrived ahead of that answer to be decrypted.
const IDLE_OPENING_MS = 500;

/// The longest a server's word keeps this tab from asking for a removal or a
/// link change after a restart. That wait is a minute, so a server that says
/// more is not believed past it.
const REMOVAL_WAIT_MAX_SECS = 60;

/// How long a departed peer is still shown as "away" rather than gone. A
/// phone that locks its screen drops the websocket within seconds, so without
/// this the person simply vanishes and the rest of the room can reach quorum
/// without ever knowing they were excluded.
const AWAY_GRACE_MS = 10 * 60_000;

export interface AwayPeer {
  peerIdB64: string;
  /// The two-word handle their presence was broadcasting, so the shred
  /// dialog can say who is missing rather than "someone".
  handle: string;
  leftAt: number;
}

interface SocketInternals {
  ws?: WebSocket;
  roster: Map<string, RosterEntry>;
  away: Map<string, { handle: string; leftAt: number }>;
  myPeerId: string;
  myJoinedSeq: number;
  joinPerfMs: number;
}

export class Session {
  readonly doc: RunaDoc;
  readonly socket: RunaSocket;
  readonly identity: Identity;
  awareness: AwarenessHub | null = null;
  coordinator!: EpochCoordinator;
  evict!: EvictCoordinator;
  private keyring!: Keyring;
  /// The room's sealed config as this tab last opened it, for a commit to
  /// seal again under the new key.
  private sealed: SealedConfig | null = null;
  /// `sealed` came from a config blob that opened, at this join or before.
  private sealedFromBlob = false;
  /// When the last re-root was applied, until the keys before it are dropped.
  private rerootAt: number | null = null;
  /// What the room still needs since then, or null once the server's log
  /// holds nothing from before it.
  private rootDebt: RootDebt | null = null;
  /// When the next offer may go out, on performance.now() (ROOT_BYTES_PER_SEC).
  private rootPacedUntil = 0;
  private rootSaid: "owed" | "too-large" | null = null;
  /// One past the highest log index sealed before the root this tab opened
  /// the room with, while no snapshot under it has covered that index.
  /// Infinity in a room brought back after a restart, whose log has none of it
  /// until someone's whole copy comes in.
  private missingBelow = 0;
  /// Every peer id this tab has had in the room, so that its own entries, read
  /// back on a later connection, are not taken for someone else's.
  private ownPeerIds = new Set<string>();
  /// The room removed this tab (amendment K).
  private removedSaid = false;
  /// This tab was left out of a re-root (amendment K): it has stopped, like a
  /// removed tab, and nothing brings it back.
  private leftOutSaid = false;
  /// A forgetting of the old root's keys is queued on the epoch queue.
  private forgetting = false;
  /// The reason this tab's own commit just failed with, while the evict
  /// coordinator's task that failed it is still running: the refusal it
  /// reports next is of this tab's own commit.
  private ownCommitFailed: string | null = null;
  securityLevel: SecurityLevel = "highest";
  private epochTimer: ReturnType<typeof setInterval> | null = null;
  /// A JOIN_ACK arrived while this tab held no key for the room's epoch, so
  /// the sync request waits for the handover.
  private syncDeferred = false;
  private keyStatus: KeyStatusReporter;
  /// The snapshot a rotation asks for, while it waits to run.
  private snapshotSoonTimer: ReturnType<typeof setTimeout> | null = null;
  /// Rotations that asked for a snapshot, and how many of those asks a sent
  /// snapshot has answered. While one is outstanding the regular loop forces
  /// its snapshot, so an ask that came too early is not lost.
  private snapshotAsked = 0;
  private snapshotPaid = 0;

  private binding: Binding | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private machine: ShredMachine;
  private internals: SocketInternals;
  private destroyed = false;
  wipeContext: WipeContext = {};
  private snapshotTimer: ReturnType<typeof setInterval> | null = null;
  private cursorTimerRef: (() => void) | null = null;
  private steady: SteadySlots | null = null;
  private ownHash = "";
  /// The log this client last joined, from JOIN_ACK.
  private logId: string | null = null;
  /// Relayed updates carry their log index, so snapshots cover exactly what
  /// this copy holds (amendment H).
  private indexed = false;
  /// The index the last snapshot this client saw or made covers.
  private lastCovered = 0;
  private carryingOver = false;

  private constructor(
    private cfg: SessionConfig,
    identity: Identity,
    doc: RunaDoc,
    socket: RunaSocket,
    machine: ShredMachine,
    internals: SocketInternals,
    private events: SessionEvents,
  ) {
    this.identity = identity;
    this.doc = doc;
    this.socket = socket;
    this.machine = machine;
    this.internals = internals;
    this.keyStatus = keyStatusReporter(events, keyStatusText(cfg.wayKind));
  }

  static async create(cfg: SessionConfig, events: SessionEvents): Promise<Session> {
    const identity = await generateIdentity();
    const roomId = hexToBytes(cfg.roomIdHex);
    const kx = await generateKx();
    const kxSig = await signPayload(identity, kxStatement(roomId, kx.publicKeyRaw));
    const keyring = await Keyring.fromRoot(0, cfg.contentKey, cfg.chainKey);
    const roster = new Map<string, RosterEntry>();
    const away = new Map<string, { handle: string; leftAt: number }>();
    const internals: SocketInternals = { roster, away, myPeerId: "", myJoinedSeq: 0, joinPerfMs: 0 };
    let sessionRef: Session | null = null;
    let reloadAsked = false;

    const peerJoined = (entry: RosterEntry): void => {
      const id = toB64(entry.peerId);
      roster.set(id, entry);
      sessionRef?.coordinator?.memberJoined(entry);
      sessionRef?.noteRosterSeen(id);
      // Names come from the key the roster binds to this peer, never from
      // what the peer says its name is.
      if (entry.pubkey) {
        void handleFromPubkey(entry.pubkey).then((h) =>
          sessionRef?.awareness?.setHandle(id, h),
        );
      }
      // They are back; stop showing them as away.
      away.delete(id);
      // Say hello immediately. Presence is broadcast on the ten-second
      // heartbeat and on cursor movement, so without this a newcomer who
      // joins and sits still is invisible to everyone, and everyone is
      // invisible to them, for up to ten seconds. Measured at 10-12s
      // before this line existed.
      void sessionRef?.announcePresence();
      events.onPeersChanged(roster.size);
      // Someone arriving is activity for everyone here. Without this a quiet
      // tab's idle clock ran from the last edit it saw and the newcomer's
      // from its own join, so the first tab said the room was destroyed while
      // the second was still in it.
      sessionRef?.refreshActivity();
    };

    const peerLeft = (peerId: Uint8Array, reason?: number): void => {
      const id = toB64(peerId);
      const entry = roster.get(id);
      if (roster.delete(id)) {
        if (entry) {
          sessionRef?.coordinator?.memberLeft(entry, reason);
          void sessionRef?.evict?.memberLeft(entry);
        }
        // Remember them briefly, by name. A locked phone is
        // indistinguishable on the wire from someone closing the tab, and
        // the difference matters when a shred is about to be proposed.
        // The handle comes from their last presence broadcast; if they
        // never sent one, fall back to a short form of their peer id.
        // Derive from their roster key, captured before the entry goes.
        const pubkey = entry?.pubkey;
        away.set(id, { handle: id.slice(0, 6), leftAt: Date.now() });
        if (pubkey) {
          void handleFromPubkey(pubkey).then((h) => {
            const rec = away.get(id);
            if (rec) rec.handle = h;
          });
        }
      }
      events.onPeersChanged(roster.size);
    };

    const socket = new RunaSocket({
      url: cfg.url,
      roomId,
      authKey: cfg.authKey,
      identity,
      keyring,
      kx: { publicKeyRaw: kx.publicKeyRaw, sig: kxSig },
      insecureAllowed: cfg.insecureAllowed,
      compactUpdates: mergeWrapped,
      refusedUpdates: {
        note: (wrapped) => doc.noteRefused(wrapped),
        asOne: (minBytes): Uint8Array => doc.refusedAsOne(minBytes),
        clear: () => doc.clearRefused(),
      },
      // A ticket from a restart close goes to the server before the next
      // JOIN, so the newest stop's ticket wins even when an older one's way
      // in still opens the room (audit S6). `carryOver` still handles a 4001.
      presentTicket: cfg.restoreRoom,
      events: {
        onJoinAck: (ack) => sessionRef?.handleJoinAck(ack),
        onUpdatesStored: (count) => sessionRef?.noteUpdatesStored(count),
        onRestartNotice: (inSecs, handover) => {
          if (handover) sessionRef?.coordinator?.restartNotice(inSecs);
          events.onServerRestart(inSecs, handover);
        },
        onEpochKey: (header, epoch, sender, body) =>
          void sessionRef?.coordinator?.receive(header, epoch, sender, body),
        onEvictFrame: (ft, sender, pt) => void sessionRef?.evict?.receiveFrame(ft, sender, pt),
        onEvictCommit: (header, epoch, sender, body) =>
          void sessionRef?.evict?.receiveCommit(header, epoch, sender, body),
        onEntriesTaken: (indexes) => {
          // Once they are in, which is now unless something before them takes
          // long. By then the room may have started a new log.
          const log = sessionRef?.logId;
          sessionRef?.doc.whenTaken(() => {
            if (sessionRef?.logId !== log) return;
            for (const i of indexes) sessionRef?.doc.cursor.note(i);
          });
        },
        onRoster: (list) => {
          const { joined, left } = rosterChanges(roster.keys(), list);
          for (const id of left) peerLeft(fromB64(id));
          for (const r of joined) {
            peerJoined({
              peerId: fromB64(r.peer_id),
              pubkey: r.pubkey ? fromB64(r.pubkey) : undefined,
              kxPub: r.kx_pubkey ? fromB64(r.kx_pubkey) : undefined,
              kxSig: r.kx_sig ? fromB64(r.kx_sig) : undefined,
              joinedAtSeq: r.joined_at_seq,
            });
          }
        },
        onRefused: (code) => sessionRef?.connectionRefused(code),
        onUnsent: (state) => sessionRef?.unsentChanged(state),
        onDocUpdate: (sender, envelope) => {
          sessionRef?.handleRemoteUpdate(envelope);
          sessionRef?.doc.whenTaken(() => sessionRef?.copyArrived(sender));
        },
        onSnapshot: (sender, covers, blob, epoch) => sessionRef?.handleSnapshot(sender, covers, blob, epoch),
        onAwareness: (sender, pt) => sessionRef?.awareness?.receive(sender, pt),
        onOpened: (sender, epoch) => sessionRef?.coordinator?.memberReads(sender, epoch),
        onShredFrame: (ft, sender, pt) => void sessionRef?.handleShredFrame(ft, sender, pt),
        onUncoveredText: () => sessionRef?.snapshotSoon(),
        onOlderRootEntry: () => sessionRef?.owesRoot(),
        onOlderRoot: (held) => sessionRef?.olderRoot(held),
        onSealedBeforeRoot: (end) => sessionRef?.sealedBeforeRoot(end),
        onPeerJoin: (entry) => peerJoined(entry),
        onPeerLeave: (peerId, reason) => peerLeft(peerId, reason),
        onPurge: (reason) => {
          // This tab's own shred, answered by the room's end: the wipe that
          // follows leads to the same page, and clears the tab first.
          if (sessionRef?.finishing) return;
          if (sessionRef) sessionRef.roomEnded = true;
          events.onPurge(reason);
        },
        onTtlExtended: (remaining, added, addedBy, kind) =>
          sessionRef?.handleTtlExtended(remaining, added, addedBy, kind),
        onError: (code) => {
          // Any other answer means that the room is not merely full.
          if (code !== 4003) events.onConnectionRefused(null);
          // Removed from the room (amendment K): its old key opens nothing,
          // so trying again would only ever be refused.
          if (code === 4014) {
            sessionRef?.removedFromRoom();
            return;
          }
          // The room's way in changed while this tab, which joined after
          // everyone was asked, was in it: the same ending as a commit that
          // holds nothing for this tab.
          if (code === LEFT_OUT) {
            sessionRef?.reportKeyStatus("left-out");
            sessionRef?.leftOutOfReRoot();
            return;
          }
          // The server turns this page away as too old for it (ERROR 4016).
          // Only a reload helps; nothing here is wiped and the key is kept,
          // so the person can copy what they typed and reload.
          const action = socketErrorAction(code);
          if (action === "reload") {
            if (reloadAsked) return;
            reloadAsked = true;
            socket.stopReconnecting();
            sessionRef?.holdForReload();
            sessionRef?.rootSettled();
            events.onReloadRequired();
            return;
          }
          // 4001 after a successful join means the room is gone, not that the
          // key is wrong. Discarding the code left the UI on "connecting"
          // while the socket retried forever.
          if (code === 4001 && sessionRef?.carryOver()) return;
          if (code === 4001 && sessionRef?.awaitRoom()) return;
          if (code === 4001 && sessionRef?.endWithoutRoom()) return;
          if (action === "unavailable") {
            socket.stopReconnecting();
            events.onRoomUnavailable(code);
            return;
          }
          if (action === "room-full") {
            // Through 0.5.6 the page stayed on "connecting", or in the room
            // with a cold dot, and gave no reason.
            sessionRef?.connectionRefused(code);
            return;
          }
          if (action === "history-full") {
            // The room's history is full, so this edit was neither stored nor
            // relayed. The socket says so from the answer to the edit itself
            // (`unsentChanged`). A server that gives none has only this.
            if (socket.acknowledges) return;
            sessionRef?.unsentChanged("trying");
          }
          events.onTemper("WATCH");
        },
        onEpochStale: () => events.onTemper("WATCH"),
        onSnapshotTooLarge: () => {
          if (sessionRef?.rootTooLarge()) return;
          // Its "editing still works" is not true while the room lacks edits.
          if (sessionRef?.unsent) return;
          events.onHistoryPressure(
            "This document has grown too large to compact its edit history. " +
              "Editing still works, but consider splitting it across rooms.",
          );
        },
        onDisconnected: () => {
          sessionRef?.connectionEnded();
          events.onTemper("COLD");
        },
      },
    });

    const doc = new RunaDoc({
      onSlow: (slow) => events.onSlowUpdate?.(slow),
      transport: {
        sendUpdate: async (wrapped) => {
          if (sessionRef) {
            sessionRef.refreshActivity();
            sessionRef.wroteSinceUnsent = true;
          }
          await socket.sendUpdate(wrapped);
        },
        sendSnapshot: async (state, covers, offered) => socket.sendSnapshot(state, covers, offered),
        sendSyncRequest: (fromIndex) => socket.sendSyncRequest(fromIndex),
      },
    });

    const machine = new ShredMachine(identity, "", () => [...roster.values()], {
      // Record only. Wiping here would tear down the socket inside
      // castMyVote(), before respondToShred() has had a chance to transmit
      // the very ballot that produced the approval, so the last peer to
      // approve would destroy its own copy while everyone else sat one vote
      // short. The session flushes this once the wire is clear.
      onApproved: (requestId) => sessionRef?.markPurgeApproved(requestId),
      onRejected: () => events.onShredState("REJECTED"),
      onExpired: () => events.onShredState("EXPIRED"),
      onStalled: (_id, waiting) =>
        events.onShredState(waiting.length ? "STALLED" : "VOTING", waiting[0]),
      // Refusing to take part in a shred vote was discarded entirely: an empty
      // function, no log, no message. When a drifted roster made every peer
      // reject a request, the initiator sat in VOTING forever and nobody,
      // initiator or receiver, was told anything at all. A guard that fires
      // in silence cannot be diagnosed from the outside, which is exactly what
      // happened.
      onVoteRejectedByGuard: (reason) => {
        events.onShredRejected(reason);
      },
    });

    const session = new Session(cfg, identity, doc, socket, machine, internals, events);
    sessionRef = session;
    session.coordinator = new EpochCoordinator({
      roomId,
      identity,
      kx,
      keyring,
      now: () => Date.now(),
      me: () => (internals.myPeerId ? fromB64(internals.myPeerId) : null),
      members: () => [...roster.values()],
      highest: () => session.securityLevel === "highest",
      header: (epoch) => socket.epochKeyHeader(epoch),
      send: (header, body) => socket.sendEpochKey(header, body),
      adopt: (epoch) => session.keysAdopted(epoch),
      rejoin: () => socket.reconnectNow(),
      status: (st) => session.reportKeyStatus(st),
      snapshotSoon: () => session.snapshotSoon(),
      stepsHeld: () => session.evict?.isOpen() ?? false,
    });
    session.keyring = keyring;
    session.evict = new EvictCoordinator({
      roomId,
      identity,
      kx,
      keyring,
      now: () => Date.now(),
      me: () => (internals.myPeerId ? fromB64(internals.myPeerId) : null),
      members: () => [...roster.values()],
      exclusive: <T>(fn: () => Promise<T>): Promise<T> => session.coordinator.exclusive(fn),
      kxOf: (m) => session.coordinator.kxOf(m),
      header: (ft, epoch) => socket.frameHeader(ft, epoch),
      sendSealed: (ft, pt) => socket.sendEvictFrame(ft, pt),
      sendSigned: (h, b) => socket.sendSigned(h, b),
      sealedConfig: () => session.sealedConfig(),
      wayKind: () => cfg.wayKind,
      applyReRoot: (r) => session.applyReRoot(r),
      prompt: (p) => void session.raiseEvictPrompt(p),
      state: (st, reason, vote) => session.evictStateChanged(st, reason, vote ? { id: toB64(vote.requestId), mine: vote.mine } : undefined),
      refused: (reason) => session.evictRefused(reason),
      leftOut: () => {
        session.reportKeyStatus("left-out");
        session.leftOutOfReRoot();
      },
      // This tab was the one removed, under an earlier connection or with no
      // 4014 reaching it: the same ending as ERROR 4014.
      removed: () => session.removedFromRoom(),
    });
    session.epochTimer = setInterval(() => {
      void session.coordinator.tick();
      void session.evict.tick();
      void session.forgetOldRoot();
      session.payRoot();
    }, 1_000);
    void socket.connect().catch(() => {
      events.onTemper("COLD");
    });
    return session;
  }

  /// Count entries this client has actually added to the room log. The
  /// snapshot index is estimated from it, so it has to count what the server
  /// stored rather than what was typed: several queued edits can go out as one
  /// merged update, and one large edit as several parts.
  noteUpdatesStored(count: number): void {
    this.doc.noteStored(count);
    // The others' idle clocks start again when the room takes an edit, which
    // may be long after it was written here.
    this.refreshActivity();
  }

  /// What this tab wrote that the room does not have, as the socket last said,
  /// and when the page was told.
  private unsent: UnsentState | null = null;
  private unsentSaidAt = 0;
  /// Something was written since that was last said.
  private wroteSinceUnsent = false;

  /// The socket knows whether the room has everything this tab wrote. It
  /// repeats itself for as long as the room does not, so someone who has read
  /// and dismissed the notice is told again only when it says something new, or
  /// once they have written more. Not taken from ERROR 4004, which can be lost,
  /// or come for an edit that is sent again on a new connection and stored.
  private unsentChanged(state: UnsentState | null): void {
    if (this.destroyed) return;
    const before = this.unsent;
    this.unsent = state;
    if (state === null) {
      if (before === null) return;
      this.events.onHistoryPressure(null);
      if (this.socket.isConnected && !this.socket.isStopped && !this.keyStatus.alarming()) this.events.onTemper("SECURE");
      return;
    }
    const now = performance.now();
    if (state === before) {
      if (!this.wroteSinceUnsent) return;
      if (state === "too-large" && now - this.unsentSaidAt < TOO_LARGE_AGAIN_MS) return;
    }
    this.wroteSinceUnsent = false;
    this.unsentSaidAt = now;
    this.events.onHistoryPressure(UNSENT_TEXT[state]);
    this.events.onTemper("WATCH");
  }

  /// Why the server turned the current connection away, if it did.
  private turnedAway = false;

  private connectionRefused(code: number): void {
    this.turnedAway = true;
    this.events.onConnectionRefused(
      code === 4003
        ? "This room is full: as many people as it can hold are connected. " +
            "This tab keeps trying, and nothing you write here reaches the others until it gets in."
        : code === 4007
          ? "Your network already has as many connections to this server as one address may. Retrying…"
          : "This server is at its connection limit. Retrying…",
    );
  }

  /// The connection ended. If the server did not turn it away, what it said to
  /// an earlier one is no longer what keeps this tab out.
  private connectionEnded(): void {
    // A page can take a while to notice that its connection is dead, and may
    // have given up on the vote meanwhile.
    if (this.evict?.mayHavePassed(VOTE_JUST_ENDED_MS + this.socket.silentMs)) this.voteUnsettled = true;
    if (!this.turnedAway) this.events.onConnectionRefused(null);
    this.turnedAway = false;
  }

  /// The connection went while a vote this tab had agreed to was open, or had
  /// only just ended without a change, and no join has succeeded since.
  private voteUnsettled = false;
  /// This tab has agreed to shred this room, or asked for it.
  private shredAgreed = false;

  /// Whether the refusal "no such room" may mean that the way in changed in a
  /// vote this tab agreed to and never heard the end of. It then keeps the
  /// text, as a tab that saw itself left out does: through review C the member
  /// who had approved a change and lost the connection a second too early lost
  /// the text a minute later. Not where this tab had agreed to destroy the
  /// text, or was told that the room ended.
  private keepsWithoutRoom(): boolean {
    return this.voteUnsettled && !this.shredAgreed && !this.roomEnded && !this.ackSent && !this.destroyed;
  }

  /// The room is not coming back for this tab. False if the text goes too.
  private endWithoutRoom(): boolean {
    if (!this.keepsWithoutRoom()) return false;
    this.missingSince = null;
    this.events.onRoomAwaited?.(false);
    this.leftOutOfReRoot(false);
    return true;
  }

  /// A join refused as "no such room" while holding a restart ticket is the
  /// new process not knowing the room yet: present the ticket, then join
  /// again. Returns false when there is no ticket to present, and the refusal
  /// means what it always meant.
  ///
  /// Nothing queued is discarded while this runs. The first join after it
  /// sees a new log and sends this whole copy anyway.
  carryOver(): boolean {
    const held = this.socket.heldRestartTicket();
    const restore = this.cfg.restoreRoom;
    if (!held || !restore || this.destroyed || this.removedSaid || this.leftOutSaid) return false;
    if (this.carryingOver) return true;
    this.carryingOver = true;
    void (async () => {
      let wait = 1_000;
      try {
        while (!this.destroyed && Date.now() - held.at < TICKET_PATIENCE_MS) {
          let result: RestoreResult;
          try {
            result = await restore(held.ticket);
          } catch {
            result = "retry";
          }
          if (result === "restored") {
            this.socket.dropRestartTicket();
            // Removed or left out meanwhile: such a tab stays stopped.
            if (this.removedSaid || this.leftOutSaid) return;
            this.socket.resume();
            return;
          }
          if (result !== "retry") break;
          await new Promise((r) => setTimeout(r, wait));
          wait = Math.min(wait * 2, 15_000);
        }
        this.socket.dropRestartTicket();
        if (this.destroyed || this.endWithoutRoom()) return;
        this.socket.stopReconnecting();
        this.events.onRoomUnavailable(4001);
      } finally {
        this.carryingOver = false;
      }
    })();
    return true;
  }

  /// When the first of a run of refusals came (`awaitRoom`), on
  /// performance.now().
  private missingSince: number | null = null;
  /// The server said the room is over.
  private roomEnded = false;
  /// This tab's PURGE_ACK went out, and no join has succeeded since.
  private ackSent = false;

  /// A join refused with 4001, with no ticket to present, by a server whose
  /// room this tab was in. The same code answers a shredded room, an expired
  /// one and one whose link changed, and the tab cannot tell them from one
  /// that is about to be brought back, so it keeps its text and asks again
  /// for ROOM_GRACE_MS. Through 0.5.6 it dropped the text at once. False when
  /// there is nothing to wait for, or no longer.
  awaitRoom(): boolean {
    if (this.destroyed || this.removedSaid || this.leftOutSaid) return false;
    // Never joined: a wrong key or a room that is not there. Ended, or
    // shredded from here with only the answer lost: it is not coming back.
    if (!this.internals.myPeerId || this.roomEnded || this.ackSent) return false;
    const now = performance.now();
    this.missingSince ??= now;
    if (now - this.missingSince >= ROOM_GRACE_MS) return false;
    // Spread a little, so tabs that were refused together do not all ask at
    // once, and never sooner.
    this.socket.retryIn(ROOM_RETRY_MS + (crypto.getRandomValues(new Uint32Array(1))[0] % 1_000));
    this.events.onRoomAwaited?.(true, this.keepsWithoutRoom());
    return true;
  }

  /// Until when, on performance.now(), the room takes no removal and no link
  /// change: the first minute after a restart ticket brought it back. The
  /// server drops a request made then without a word, so this tab does not
  /// make one.
  private removalsFrom = 0;
  /// Which JOIN_ACK is the latest. An earlier one still being worked through
  /// when it came is dropped, or it would put back what that connection knew.
  private joinSeq = 0;
  /// Members the server no longer listed at a join, not yet reported as gone.
  private departedAtJoin: RosterEntry[] = [];

  private async handleJoinAck(ack: JoinAck): Promise<void> {
    const seq = ++this.joinSeq;
    this.removalsFrom = validSecs(ack.removal_wait_secs)
      ? performance.now() + Math.min(ack.removal_wait_secs, REMOVAL_WAIT_MAX_SECS) * 1000
      : 0;
    this.events.onConnectionRefused(null);
    this.ackSent = false;
    this.voteUnsettled = false;
    if (this.missingSince !== null) {
      this.missingSince = null;
      this.events.onRoomAwaited?.(false);
    }
    this.indexed = ack.indexed === true;
    // A new log under the same room id is a room brought back after a
    // restart (amendment I). It holds nothing yet (the server never had
    // anything it could read), so this copy is the room now, as much as
    // anyone's is: send all of it. Yjs merges it with everyone else's and
    // drops what repeats. Before any await, so it replaces the backlog before
    // the socket starts sending it.
    const newLog = this.logId !== null && ack.log_id !== undefined && ack.log_id !== this.logId;
    if (ack.log_id !== undefined) this.logId = ack.log_id;
    if (newLog) {
      this.doc.cursor.reset();
      this.doc.baseIndex = 0;
      this.doc.storedCount = 0;
      this.lastCovered = 0;
      this.socket.replaceBacklogWith(
        wrapWithLengthAndPad(this.doc.wholeCopy(), 256, this.steady ? STEADY_MIN_BYTES : 0),
      );
      // Something from the old log is still going in here, and may be in
      // nobody's copy yet.
      if (this.doc.busy) this.doc.whenTaken(() => this.doc.sendWholeCopy());
      this.events.onRoomCarriedOver?.();
      // The earlier text this tab was missing is not in a log that starts
      // empty. Whoever has it sends a whole copy as they come back, as this tab
      // has just done, so the notice goes with the first copy from someone
      // else. Through review C it went at once, with nobody there to bring
      // the text.
      if (this.missingBelow > 0) this.missingBelow = Infinity;
    }
    // Before any await too: an old edit relayed right behind this one makes
    // it out of date.
    if (typeof ack.older_root === "boolean") this.olderRoot(ack.older_root);
    const previousPeerId = this.internals.myPeerId;
    this.internals.myPeerId = ack.peer_id;
    this.ownPeerIds.add(ack.peer_id);
    // Joined again under a new peer id: a vote that named the previous one
    // cannot finish (amendment K).
    if (previousPeerId && previousPeerId !== ack.peer_id) void this.evict?.rejoined(fromB64(previousPeerId));
    this.internals.myJoinedSeq = ack.roster.find((r) => r.peer_id === ack.peer_id)?.joined_at_seq ?? 0;
    this.internals.joinPerfMs = performance.now();
    this.machine.setMyPeerId(ack.peer_id);
    // JOIN_ACK carries the server's complete current roster, so it replaces
    // what this client holds rather than being merged into it. Extracted so
    // the replacement can be asserted directly: reproducing it through the
    // network needs a real socket close, and a brief offline blip does not
    // produce one, so an end-to-end test of it passes whether or not the fix
    // is present.
    //
    // Merging is what shipped, and every reconnect therefore left the previous
    // session's peer ids behind for good: a peer id is minted per connection,
    // so switching tabs twice left four entries where two people were. That
    // was not merely a wrong occupant count. The roster is the consensus
    // denominator, so a shred asked three of four to approve when two people
    // were present; and the roster hash travels inside a shred request, so an
    // inflated roster hashed differently from everyone else's and every
    // receiver rejected the request as `roster-mismatch` and never showed the
    // prompt. Reloading the page appeared to fix it because a reload builds a
    // fresh session around an empty map.
    //
    // Peers this client held that the server no longer lists are gone: they
    // left while it was disconnected and no PEER_LEAVE could be delivered.
    const rosterBefore = [...this.internals.roster.values()];
    replaceRoster(this.internals.roster, ack.roster);
    this.departedAtJoin.push(...departedMembers(rosterBefore, [...this.internals.roster.values()]));
    for (const r of ack.roster) this.noteRosterSeen(r.peer_id);
    this.events.onPeersChanged(this.internals.roster.size);

    // The AEAD-protected room config is authoritative over the cleartext
    // TTL the server reports (spec §5.9.3). A server that contradicts it
    // gets the mismatch banner AND loses the dispute. On a first join, a
    // server that omits the blob is taken at its clear value, and one whose
    // blob will not open gets the banner and no local deadline; on a
    // reconnect, the config this page already holds stands in for either.
    let effectiveTtl = ack.ttl;
    // How this room wants its key kept comes only from the sealed config. A
    // config that is missing or will not open is treated as the strictest
    // level, so a server cannot strip it to have a highest-security room's
    // key written into the tab's saved state.
    const opened = ack.config_blob ? await this.decryptConfigBlob(ack.config_blob) : null;
    // The connection dropped and joined again during that: the later JOIN_ACK
    // is the one that counts, for this and everything below.
    if (this.destroyed || seq !== this.joinSeq) return;
    // On a reconnect the sealed config this page already holds stands in for
    // one the server leaves out or that does not open, and the server's word
    // is checked against it. Through 0.5.5 such a join took the server's
    // clear values instead, so a reconnect without the blob could change the
    // kind of expiry and end the room a second later with no warning.
    const kept = this.sealed;
    const cfg = opened?.ttl ? opened : kept;
    const level = securityLevelOf(cfg);
    // Said at most once per join, however many checks below disagree.
    let mismatchSaid = false;
    const sayMismatch = () => {
      if (!mismatchSaid) this.events.onTtlMismatch();
      mismatchSaid = true;
    };
    // A blob that will not open, or one left out once this page has seen the
    // room's, is a contradiction in itself.
    if ((ack.config_blob && !opened?.ttl) || (!ack.config_blob && this.sealedFromBlob)) sayMismatch();
    const cfgTtl = cfg?.ttl;
    if (cfgTtl) {
      const kindMismatch =
        cfgTtl.kind === "none" ? ack.ttl.kind !== "none" : cfgTtl.kind !== ack.ttl.kind;
      const shortenedAbsolute = absoluteTtlShortened(cfgTtl, ack.ttl, ack.elapsed_secs);
      // Without the room's age the sum cannot be checked, and a claim that
      // cannot be checked is not taken: through 0.5.5 leaving the age out
      // let one number end the room at any moment, with no warning.
      const uncheckedAbsolute =
        cfgTtl.kind === "absolute" &&
        ack.ttl.kind === "absolute" &&
        (!validSecs(ack.elapsed_secs) || !validSecs(ack.ttl.secs));
      // An idle room's window is the sealed one plus any extensions, so a
      // shorter one is a contradiction. Through 0.5.5 it was never compared.
      const shrunkIdle =
        cfgTtl.kind !== "none" &&
        cfgTtl.kind !== "absolute" &&
        cfgTtl.kind === ack.ttl.kind &&
        !(validSecs(ack.ttl.secs) && ack.ttl.secs >= cfgTtl.secs);
      if (kindMismatch || shortenedAbsolute || uncheckedAbsolute || shrunkIdle) {
        sayMismatch();
        effectiveTtl =
          cfgTtl.kind === "none"
            ? { kind: "none", secs: 0 }
            : { kind: cfgTtl.kind as typeof ack.ttl.kind, secs: cfgTtl.secs };
      }
    } else if (ack.config_blob) {
      // A first join whose blob does not open has nothing to hold the server
      // to. The page keeps the kind the server names but sets no local
      // deadline of its own: an unverifiable figure ends nothing early.
      effectiveTtl = { kind: ack.ttl.kind, secs: Infinity };
    }
    // A first join without a blob takes the server's clear values as they
    // are; THREAT_MODEL.md says so. The room's own expiry is all the server
    // offers then, and the page has nothing else to compare it with.
    this.events.onSecurityLevel?.(level);
    this.securityLevel = level;
    // What a commit seals again under the new key. A commit cannot change
    // the room's expiry or level, so a re-root that lands during the await
    // above changes nothing read here.
    // Once a page holds a sealed config it keeps it until a blob that opens
    // replaces it; the server's clear values are used only on a first join
    // without a usable blob. The coordinator's check of a commit's config
    // compares only the expiry and the level.
    this.sealed = cfg
      ? { ttl: cfg.ttl, ceilingOptout: cfg.ceilingOptout, level }
      : { ttl: { kind: ack.ttl.kind, secs: ack.ttl.secs }, ceilingOptout: ack.ceiling_optout, level };
    if (opened?.ttl) this.sealedFromBlob = true;
    // Members who left while this tab was away count as departures, the same
    // as a PEER_LEAVE it saw (amendment J), and an open vote they were part
    // of fails as voter-left now rather than at its deadline (amendment K).
    // Those of a join this one overtook are still to be said, unless they are
    // back.
    for (const gone of departedMembers(this.departedAtJoin.splice(0), [...this.internals.roster.values()])) {
      this.coordinator.memberLeft(gone);
      void this.evict?.memberLeft(gone);
    }
    // A JOIN_ACK without root_epoch comes from a server that predates
    // amendment J: it never advances a room, so no step is sent or followed.
    await this.coordinator.joined(typeof ack.epoch === "number" ? ack.epoch : 0, ack.root_epoch !== undefined);
    if (this.destroyed || seq !== this.joinSeq) return;
    // A tab that comes back already holding the keys says hello at once: the
    // members would otherwise each hand it the keys in turn until its next
    // heartbeat. One still waiting for keys says it when they arrive.
    if (!this.socket.isAwaitingKeys) void this.announcePresence();

    // A tab that was here before already knows where the expiry stood, and
    // a join does not take time off it: on a reconnect a server could
    // otherwise inflate the room's age and cut what is left by as much, with
    // the sum still matching the sealed duration.
    const before = this.expiry;
    // Nor does a join change the kind of expiry a page already keeps.
    const kindNow = effectiveTtl.kind === "none" ? "none" : effectiveTtl.kind === "absolute" ? "absolute" : "idle";
    if (before.kind !== "none" && kindNow !== before.kind) {
      sayMismatch();
      this.armExpiryClock(before);
    } else switch (effectiveTtl.kind) {
      case "none":
        this.armExpiryClock({ kind: "none" });
        break;
      case "absolute": {
        const perfNow = performance.now();
        const wallNow = Date.now();
        // A figure that is not a number of seconds ends nothing early.
        let remainingMs = validSecs(effectiveTtl.secs) ? effectiveTtl.secs * 1000 : Infinity;
        if (before.kind === "absolute") {
          const floor = remainingAtLeastMs(before.anchor, perfNow, wallNow);
          if (remainingMs < floor - TTL_SLACK_MS) sayMismatch();
          remainingMs = Math.max(remainingMs, floor);
        }
        this.armExpiryClock({
          kind: "absolute",
          deadlinePerfMs: perfNow + remainingMs,
          anchor: { perfAt: perfNow, wallAt: wallNow, remainingMs },
        });
        break;
      }
      default: {
        let windowMs = validSecs(effectiveTtl.secs) ? effectiveTtl.secs * 1000 : Infinity;
        if (before.kind === "idle") {
          if (windowMs < before.windowMs) sayMismatch();
          windowMs = Math.max(windowMs, before.windowMs);
        }
        this.armExpiryClock({
          kind: "idle",
          windowMs,
          lastActivityPerfMs: performance.now(),
        });
        break;
      }
    }

    this.events.onPeersChanged(this.internals.roster.size);
    // The connection may have gone during the awaits above, and the page has
    // been told so.
    if (this.socket.isConnected) this.events.onTemper("SECURE");
    // SECURE must not hide an alarm the coordinator raised a moment ago.
    // Nor that the room still lacks something this tab wrote.
    if (this.keyStatus.alarming() || this.unsent) this.events.onTemper("WATCH");
    this.events.onJoinAck(ack);
    // Resume rather than replay: asking from 0 on every reconnect pulls the
    // entire room log down again each time. With indexes, resume from exactly
    // what this copy holds.
    if (this.socket.isAwaitingKeys) {
      this.syncDeferred = true;
    } else {
      this.syncDeferred = false;
      this.socket.sendSyncRequest(this.indexed ? this.doc.cursor.watermark : this.doc.syncFrom());
    }
    // Anything this client wrote that the room never stored is resent by the
    // socket itself, once it has confirmed the join.
  }

  /// A step or handover has given this tab the keys for `epoch`.
  keysAdopted(epoch: number): void {
    const waited = this.socket.isAwaitingKeys;
    this.socket.adoptEpoch(epoch);
    // A tab handed the keys says hello at once: it sent nothing while it
    // waited, and a presence frame under the room's key is how the members
    // still due to hand it the keys learn that they need not.
    if (waited && !this.socket.isAwaitingKeys) void this.announcePresence();
    // A step does not end a vote, but a commit this tab sent before it names
    // an epoch the room has left, and is built again (amendment K). Called
    // from inside the task that applied the step, so it is only queued.
    void this.evict?.stepped();
    this.syncAfterKeys();
  }

  /// This tab holds a key it did not a moment ago. The log is asked for again
  /// when an entry under this key arrived before the key did: it was dropped
  /// unread, and nothing else asks for it.
  private syncAfterKeys(): void {
    const missed = this.socket.takeMissedAhead();
    if (this.syncDeferred && !this.socket.isAwaitingKeys) {
      this.syncDeferred = false;
      this.socket.sendSyncRequest(this.indexed ? this.doc.cursor.watermark : this.doc.syncFrom());
    } else if (missed && !this.syncDeferred) {
      this.socket.sendSyncRequest(this.indexed ? this.doc.cursor.watermark : this.doc.syncFrom());
    }
  }

  reportKeyStatus(s: KeyStatus): void {
    this.keyStatus(s);
  }

  sealedConfig(): SealedConfig {
    return this.sealed ?? { ttl: { kind: "none", secs: 0 }, ceilingOptout: false, level: this.securityLevel };
  }

  /// Everyone else in the room, once per signing key, in the order their
  /// first listed connection joined, with the handle that key gives them. A
  /// person is their key: several tabs or a reconnect are one row, and a
  /// removal names the key. A connection holding this tab's own key (an
  /// earlier connection not yet gone) is not someone else.
  async evictCandidates(): Promise<{ key: Uint8Array; handle: string }[]> {
    const me = this.internals.myPeerId;
    const others = [...this.internals.roster.values()]
      .filter((r) => r.pubkey && toB64(r.peerId) !== me && !bytesEqual(r.pubkey, this.identity.publicKeyRaw))
      .sort((a, b) => a.joinedAtSeq - b.joinedAtSeq || cmpBytes(a.peerId, b.peerId));
    const keys: Uint8Array[] = [];
    for (const r of others) if (!keys.some((k) => bytesEqual(k, r.pubkey!))) keys.push(r.pubkey!.slice());
    return Promise.all(keys.map(async (key) => ({ key, handle: await handleFromPubkey(key) })));
  }

  /// Ask the room to remove the person holding the signing key `targetKey`,
  /// or nobody (a link change). A shared
  /// room's new passphrase is held to the create form's strength check and
  /// run through Argon2id here, before anyone is asked. Returns null once the
  /// request is out, or a code for `proposeErrorText`. The new way in belongs
  /// to the evict coordinator from the moment it is handed over: it wipes it
  /// on every path that does not keep it.
  async proposeEviction(targetKey: Uint8Array | null, passphrase?: string): Promise<string | null> {
    // A removed or left-out tab holds no way in the room still opens.
    if (this.destroyed || this.removedSaid || this.leftOutSaid) return "failed";
    // Said before the new keys are made, which takes seconds, and before
    // anyone is asked. The server would drop the request, and a minute later
    // the vote would end blaming people who never saw it.
    if (performance.now() < this.removalsFrom) return "just-restarted";
    // Any connection listed under the key: the one the dialog showed may
    // have gone while another of theirs is here.
    const victim = targetKey
      ? ([...this.internals.roster.values()].find((r) => r.pubkey !== undefined && bytesEqual(r.pubkey, targetKey)) ?? null)
      : null;
    if (targetKey && !victim) return "target-gone";
    let way: WayIn;
    if (this.cfg.wayKind === "pass") {
      if (!passphrase || !estimatePassphrase(passphrase).ok) return "weak-passphrase";
      // Every member refuses one it could not pass on exactly as shown.
      if (!phraseEnterable(passphrase, { refuseUnassigned: true })) return "unenterable-passphrase";
      try {
        way = await newPassWayIn(passphrase);
      } catch (e) {
        return e instanceof KdfUnavailableError ? "kdf-unavailable" : "failed";
      }
    } else {
      way = newLinkWayIn();
    }
    // Argon2id takes seconds: the tab may have been removed, left out or
    // closed since.
    if (this.destroyed || this.removedSaid || this.leftOutSaid) {
      wipeWayIn(way);
      return "failed";
    }
    // Nor may the server have restarted since.
    if (performance.now() < this.removalsFrom) {
      wipeWayIn(way);
      return "just-restarted";
    }
    // The coordinator looks the key up in the roster again, on its queue,
    // so a person with no connection left after Argon2id is refused there.
    return this.evict.propose(victim, way);
  }

  /// This member's answer to the request the prompt `id` showed.
  respondToEviction(id: string, choice: "APPROVE" | "REJECT"): Promise<void> {
    let requestId: Uint8Array;
    try {
      requestId = fromB64(id);
    } catch {
      return Promise.resolve();
    }
    return this.evict.vote(requestId, choice);
  }

  cancelEviction(): Promise<void> {
    return this.evict.cancel();
  }

  /// A commit this tab applied (amendment K): JOIN with the new key from now
  /// on, open the room's config with the new content key, send under the new
  /// root, end any shred vote, snapshot under the new key as soon as the
  /// snapshotter can, and show the new way in once.
  ///
  /// Called synchronously inside the queue task that re-rooted the keyring,
  /// so it never awaits. The socket gets the key first, and every page
  /// callback after it is fenced off. Switching the send cipher is not: if it
  /// failed, the socket would go on sending under the old root, which a
  /// removed member holds. Then the socket stops, the secrets here are wiped,
  /// and the throw reaches the coordinator, which zeroes the auth key the
  /// stopped socket no longer uses.
  private applyReRoot(r: ReRooted): void {
    this.socket.replaceAuthKey(r.keys.authKey);
    // The socket owns this array and zeroes it at its final close. The
    // session holds the same reference, as it did for the first key, and
    // none to the old one, which the socket zeroed.
    this.cfg.authKey = r.keys.authKey;
    this.cfg.contentKey = r.keys.contentKey;
    this.cfg.chainKey = r.keys.chainKey;
    try {
      this.socket.adoptEpoch(r.root);
    } catch (e) {
      quietly(() => this.socket.stopReconnecting());
      r.keys.fingerprintSeed.fill(0);
      wipeWayIn(r.way);
      quietly(() => this.events.onTemper("COLD"));
      throw e;
    }
    // Clears the departures the re-root cut out, keeps those of anyone it
    // handed the new way in to, and reports "ok", which reaches the page.
    quietly(() => this.coordinator.reRooted(r.listed, r.handedTo));
    quietly(() => this.machine.reset());
    quietly(() => this.events.onShredState("IDLE"));
    this.rerootAt = Date.now();
    // What the others wrote under the new root while this tab was working
    // the change out (Argon2id takes seconds on a phone) came before the key.
    quietly(() => this.syncAfterKeys());
    this.rootDebt = null;
    quietly(() => this.owesRoot());
    quietly(() => this.payRoot());
    // Whose turn it is not yet asks where the room stands: a slower tab may
    // get here after someone else has seen to it.
    quietly(() => void this.socket.serverHasRead());
    // What the page shows once. Strings cannot be zeroed: these two are the
    // copies the person is shown, and nothing here keeps them.
    let fragment: string | null = null;
    let passphrase: string | null = null;
    let fingerprint = "";
    try {
      fragment = wayFragment(r.way);
      passphrase = r.way.kind === "pass" ? r.way.phrase : null;
      fingerprint = fingerprintWords(r.keys.fingerprintSeed).join("-").toUpperCase();
    } catch {
      // Shown without them; the room has moved either way.
    } finally {
      r.keys.fingerprintSeed.fill(0);
      wipeWayIn(r.way);
    }
    const targetKey = r.targetKey ? r.targetKey.slice() : null;
    const removedAbsent = targetKey !== null && r.targetAbsent === true;
    // Outside the queue: naming the removed member awaits a digest.
    void (async () => {
      let removed: string | null = null;
      try {
        removed = targetKey ? await handleFromPubkey(targetKey) : null;
      } catch {
        removed = null;
      }
      quietly(() => this.events.onReRooted?.({ fragment, passphrase, fingerprint, removed, removedAbsent }));
    })();
  }

  /// The keys from before the last re-root are kept until nothing in the
  /// room's log is sealed under them and the overlap has passed, so edits
  /// written just before it can still be read. The keyring is changed on the epoch
  /// queue, like every other change to it, and the conditions are read again
  /// there.
  ///
  /// The timer asks every second: while a forgetting waits on the queue, it
  /// is not queued again.
  private forgetOldRoot(): Promise<void> {
    if (this.forgetting || !this.oldRootDue()) return Promise.resolve();
    this.forgetting = true;
    let queued: Promise<void>;
    try {
      queued = this.coordinator.exclusive(async () => {
        if (!this.oldRootDue()) return;
        this.keyring.forgetBeforeRoot();
        this.rerootAt = null;
      });
    } catch {
      queued = Promise.resolve();
    }
    return queued
      .catch(() => undefined)
      .finally(() => {
        this.forgetting = false;
      });
  }

  private oldRootDue(): boolean {
    if (this.rerootAt === null || this.rootDebt !== null) return false;
    return Date.now() - this.rerootAt >= EPOCH_OVERLAP_MS;
  }

  /// The room needs a snapshot under its new root, and this tab, which was
  /// there for the change, holds the text for one. Called when it applies a
  /// re-root, and again whenever an entry sealed under an older root is read:
  /// someone wrote it before their own tab had applied the change, and a
  /// snapshot already in does not hold it.
  owesRoot(): void {
    if (this.rerootAt === null || this.destroyed || this.removedSaid || this.leftOutSaid || this.rootDebt) return;
    const now = performance.now();
    this.rootDebt = { since: null, end: -1, offered: null, tries: 0, next: now, busy: false, tooLarge: false };
    this.sayRoot();
  }

  /// The server's word on whether its log still holds anything sealed before
  /// the room's root. It is the only one who knows: a snapshot sent may have
  /// been refused, lost, or overtaken by an old edit. A server that lies here
  /// could as well throw the snapshot away.
  olderRoot(held: boolean): void {
    if (held) this.owesRoot();
    else this.rootSettled();
  }

  /// Nothing is owed any more, or nothing this tab can do about it is left.
  private rootSettled(): void {
    this.rootDebt = null;
    this.sayRoot();
  }

  private sayRoot(): void {
    const say = this.rootDebt ? (this.rootDebt.tooLarge ? "too-large" : "owed") : null;
    if (say === this.rootSaid) return;
    this.rootSaid = say;
    quietly(() => this.events.onRootOwed?.(say));
  }

  /// The document no longer fits in one frame. While a snapshot is owed the
  /// page is told so in place of the general warning about compaction.
  rootTooLarge(): boolean {
    if (!this.rootDebt) return false;
    this.rootDebt.tooLarge = true;
    this.sayRoot();
    return true;
  }

  /// While the new root's snapshot is owed: offer one, ask the server whether
  /// that was enough, and go on until it says so. Called when the debt is
  /// incurred and then every second, not on the snapshot loop: closed before
  /// this is done, the last tab that holds the text takes it along.
  ///
  /// The members take turns in join order, so in a room that works only the
  /// first sends anything. Whichever of them can takes over when those ahead
  /// have left, are slow, or joined with the new link and have no text to
  /// offer; the server takes this one snapshot from any member. The turns
  /// count from when this copy last came to hold everything needed, so members
  /// who were all waiting for the same entry do not all send at once.
  ///
  /// The document goes out again only when that can change something: more
  /// was sealed before the root than the last offer covered, or time has
  /// passed (ROOT_RETRY_MAX_MS). Through the first version of this every
  /// page sent it every 15 seconds for as long as one stray part of a split
  /// update held it up, which was for good (review C, RC-1).
  payRoot(): void {
    const d = this.rootDebt;
    if (!d || d.busy || this.destroyed || !this.socket.canOfferSnapshot()) return;
    const now = performance.now();
    this.socket.endOlderSplits(this.doc.cursor.watermark, (i) => this.doc.cursor.has(i));
    const covers = this.doc.cursor.watermark;
    const end = this.socket.olderRootEnd;
    const whole = covers >= end;
    if (!whole) d.since = null;
    else if (d.since === null || end !== d.end) d.since = now;
    d.end = end;
    const me = this.internals.myPeerId;
    const rank = me ? rankOf([...this.internals.roster.values()], fromB64(me)) : -1;
    if (rank < 0) return;
    // From anyone but the elected member the server takes only one that
    // leaves nothing out. The elected member's own is of use before that: it
    // gives the new link all but what is still missing.
    if (rank > 0 && (d.since === null || now - d.since < rootTurnMs(rank, this.doc.snapshotSize))) return;
    const adds = d.offered === null || (whole ? !d.offered.whole || end > d.offered.end : covers > d.offered.covers);
    if (now < (adds ? this.rootPacedUntil : Math.max(d.next, this.rootPacedUntil))) return;
    d.tries = adds ? 1 : d.tries + 1;
    const again = Math.min(1_000 * 2 ** (d.tries - 1), ROOT_RETRY_MAX_MS);
    d.next = now + again;
    d.offered = { covers, end, whole };
    d.busy = true;
    // Taken now: a rotation that comes later is not answered by this one.
    const asked = this.snapshotAsked;
    void (async () => {
      const sealedAt = this.socket.currentEpoch;
      try {
        // Someone ahead may have settled it already, and this carries the
        // whole document.
        if (rank > 0 && (!(await this.socket.serverHasRead()) || this.rootDebt !== d)) return;
        d.tooLarge = false;
        if (!(await this.doc.createSnapshot(BigInt(covers), true))) {
          // Too large: nothing went out, so looking again soon costs the room
          // nothing, and someone may have made it smaller.
          if (d.tooLarge) d.next = Math.min(d.next, performance.now() + ROOT_TOO_LARGE_RETRY_MS);
          return;
        }
        this.rootPacedUntil = performance.now() + (this.doc.snapshotSize / ROOT_BYTES_PER_SEC) * 1_000;
        // The PONG says where the room stands, before this resolves.
        if (!(await this.socket.serverHasRead())) return;
        if (this.rootDebt === d) {
          // Taken, and not enough: the same again would not be either. One
          // sealed just before a key step landed was not taken: the server
          // drops it without an answer.
          const taken = !this.socket.offerRefused && this.socket.currentEpoch === sealedAt;
          if (taken) d.next = performance.now() + ROOT_RETRY_MAX_MS;
          return;
        }
        this.lastCovered = Math.max(this.lastCovered, covers);
        this.snapshotPaid = Math.max(this.snapshotPaid, asked);
      } finally {
        d.busy = false;
        this.sayRoot();
      }
    })().catch(() => undefined);
  }

  /// This tab opened the room with a link or passphrase that came after what
  /// was just relayed to it, and cannot open it. Said until a snapshot under
  /// the new root has covered it: an empty page would look like an empty room.
  sealedBeforeRoot(end: number): void {
    if (!Number.isSafeInteger(end) || end <= this.doc.cursor.watermark || end <= this.missingBelow) return;
    if (this.missingBelow === 0) quietly(() => this.events.onEarlierMissing?.(true));
    this.missingBelow = end;
  }

  /// Something someone else wrote came in, in a room brought back after a
  /// restart: their whole copy is the first thing each of them sends there.
  private copyArrived(sender: Uint8Array): void {
    if (this.missingBelow === Infinity && !this.ownPeerIds.has(toB64(sender))) this.earlierArrived();
  }

  private earlierArrived(): void {
    if (this.missingBelow === 0) return;
    this.missingBelow = 0;
    quietly(() => this.events.onEarlierMissing?.(false));
  }

  /// The room removed this tab (amendment K), by ERROR or close 4014, or by
  /// a commit naming its key. It stops reconnecting and says so once. What
  /// it holds stays in the tab: the document, the editor and its contents
  /// are left as they are, so they can still be read and copied. Only the
  /// socket's send and receive queues go, which hold copies of edits already
  /// in the document and pieces of frames that can no longer arrive whole.
  private removedFromRoom(): void {
    if (this.removedSaid) return;
    this.removedSaid = true;
    this.rootSettled();
    quietly(() => this.holdIdleClock());
    quietly(() => this.socket.stopReconnecting());
    quietly(() => this.events.onRemoved?.());
  }

  private async raiseEvictPrompt(p: EvictPrompt): Promise<void> {
    try {
      const by = await handleFromPubkey(p.proposerKey);
      const who = p.targetKey ? await handleFromPubkey(p.targetKey) : null;
      // The vote may have ended during the awaits above.
      if (this.evict && !this.evict.isVoting(p.requestId)) return;
      this.events.onEvictPrompt?.({ id: toB64(p.requestId), by, who, absent: who !== null && p.targetAbsent === true });
    } catch {
      // A page that cannot show the prompt leaves the vote to its deadline.
    }
  }

  /// Where a vote stands, from the evict coordinator. When it fails this
  /// tab's own commit, it reports FAILED with the commit's fault and then
  /// refuses the commit with the same reason, in the same task: that refusal
  /// is noted here as this tab's own.
  private evictStateChanged(state: string, reason?: string, vote?: { id: string; mine: boolean }): void {
    this.ownCommitFailed = state === "FAILED" && reason?.startsWith("commit-") ? reason : null;
    if (this.ownCommitFailed !== null) {
      queueMicrotask(() => {
        this.ownCommitFailed = null;
      });
    }
    this.events.onEvictState?.(state, reason, vote);
    if (state === "FAILED" && reason === "left-out") this.leftOutOfReRoot();
  }

  /// This tab was left out of a re-root. It holds no key the room opens
  /// now, so, like a removed tab, it stops its socket and never reconnects:
  /// connected, it would sit in every later vote's list of people without
  /// being able to answer, and block them all. Its document stays on screen.
  /// Said once.
  private leftOutOfReRoot(certain = true): void {
    if (this.leftOutSaid) return;
    this.leftOutSaid = true;
    this.rootSettled();
    quietly(() => this.holdIdleClock());
    quietly(() => this.socket.stopReconnecting());
    quietly(() => this.events.onLeftOut?.(certain));
  }

  /// A commit that failed a check may mean tampering: it is a key change
  /// refused, and raises the alarm. Three commit faults do not: `commit-stale`
  /// (the keyring had already moved, a benign race with another commit),
  /// `commit-kdf` (this device could not run Argon2id to check a new
  /// passphrase), and any fault in this tab's own commit, whose vote the page
  /// was already told failed. Anything else is a request ignored.
  ///
  /// The server relays a commit only once it has applied it, and it cannot
  /// read most of what is checked here. So whatever the fault, but for
  /// `commit-stale`, the room has moved to a way in this tab does not hold,
  /// and the tab stops as a left-out one does. It used to go on: its next
  /// frame past the overlap was refused, it joined again with the old key,
  /// was told there is no such room, and about a minute later let go of the
  /// text (second audit, SC-2).
  private evictRefused(reason: string): void {
    const own = this.ownCommitFailed !== null && reason === this.ownCommitFailed;
    this.ownCommitFailed = null;
    const commit = reason.startsWith("commit-") || reason === "malformed-commit";
    if (!commit) {
      this.events.onEvictIgnored?.(reason);
      return;
    }
    if (reason === "commit-stale") return;
    if (!own) this.reportKeyStatus(reason === "commit-kdf" ? "left-out" : "refused");
    this.leftOutOfReRoot();
  }

  /// After a rotation the elected member snapshots straight away, so the log
  /// soon holds nothing under an older key.
  snapshotSoon(): void {
    this.snapshotAsked += 1;
    if (this.snapshotSoonTimer) clearTimeout(this.snapshotSoonTimer);
    this.snapshotSoonTimer = setTimeout(() => {
      this.snapshotSoonTimer = null;
      this.trySnapshot(true);
    }, 1_000);
  }

  private cancelSnapshotSoon(): void {
    if (this.snapshotSoonTimer) clearTimeout(this.snapshotSoonTimer);
    this.snapshotSoonTimer = null;
  }

  private async decryptConfigBlob(
    blobB64: string,
  ): Promise<{ ttl: { kind: string; secs: number }; level: SecurityLevel; ceilingOptout: boolean } | null> {
    try {
      const blob = fromB64(blobB64);
      const iv = blob.slice(0, 12);
      const ct = blob.slice(12);
      const pt = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv },
        this.cfg.contentKey,
        ct,
      );
      const parsed = JSON.parse(new TextDecoder().decode(pt)) as {
        ttl: { kind: string; secs: number };
        level?: unknown;
        ceilingOptout?: unknown;
      };
      return { ttl: parsed.ttl, level: parseSecurityLevel(parsed.level), ceilingOptout: parsed.ceilingOptout === true };
    } catch {
      return null;
    }
  }

  private expiry: ExpiryModel = { kind: "none" };
  private expiryTimer: ReturnType<typeof setInterval> | null = null;
  private wiped = false;

  /// Absolute TTL anchors at join against the AEAD-protected config value
  /// when present. Idle TTL is an activity-driven window: any local edit,
  /// remote update or arrival refreshes it, it does not run while this tab is
  /// out of the room, and at its end the server is asked first, so a tab
  /// never self-destructs mid-session while others are active in the room.
  private visibilityHandler: (() => void) | null = null;

  private armExpiryClock(model: ExpiryModel): void {
    this.expiry = model;
    // Re-armed on every JOIN_ACK, so every reconnect used to add another
    // listener that was never removed.
    this.stopExpiryClock();
    if (model.kind === "none" || this.destroyed) return;
    // Stopped for good while its last JOIN_ACK was still being worked through.
    if (this.idleHeld && model.kind === "idle") return;
    this.expiryTimer = setInterval(() => this.tickExpiry(), 250);
    this.visibilityHandler = () => this.tickExpiry();
    document.addEventListener("visibilitychange", this.visibilityHandler);
    this.tickExpiry();
  }

  /// The server can no longer take this tab's edits (4016).
  holdForReload(): void {
    this.holdIdleClock();
  }

  /// This tab has stopped for good and an idle room's clock with it.
  private idleHeld = false;

  /// Stops an idle room's clock in a tab that will not be in the room again:
  /// one that has to be reloaded, was removed, or was left out. The clock runs
  /// on activity such a tab can no longer see. Left running, it wiped the
  /// text the page had just said it would keep, and said that the room was
  /// destroyed while others were writing in it. An absolute deadline is the
  /// same for everyone and keeps running.
  private holdIdleClock(): void {
    this.idleHeld = true;
    if (!stopsOnReloadNotice(this.expiry.kind)) return;
    this.stopExpiryClock();
    // Or the last countdown would stay on the page, never moving.
    this.events.onCountdown({ kind: "none" });
  }

  private stopExpiryClock(): void {
    if (this.expiryTimer) clearInterval(this.expiryTimer);
    this.expiryTimer = null;
    if (this.visibilityHandler) {
      document.removeEventListener("visibilitychange", this.visibilityHandler);
      this.visibilityHandler = null;
    }
  }

  refreshActivity(): void {
    if (this.expiry.kind === "idle") {
      this.expiry.lastActivityPerfMs = performance.now();
    }
  }

  private tickExpiry(): void {
    if (this.wiped || this.confirmingIdle) return;
    // Out of the room this tab cannot see whether anyone is active in it. The
    // next JOIN_ACK starts the clock again, or says that the room is gone.
    if (this.expiry.kind === "idle" && !this.socket.isConnected) {
      this.events.onCountdown({ kind: "normal", remainingMs: this.expiry.windowMs });
      return;
    }
    let remaining: number;
    switch (this.expiry.kind) {
      case "none":
        return;
      case "absolute":
        remaining = this.expiry.deadlinePerfMs - performance.now();
        break;
      case "idle":
        remaining =
          this.expiry.lastActivityPerfMs + this.expiry.windowMs - performance.now();
        break;
    }
    if (remaining <= 0 && this.expiry.kind === "idle") {
      void this.endIdleRoom();
      return;
    }
    if (remaining <= 0) {
      this.wiped = true;
      if (this.expiryTimer) clearInterval(this.expiryTimer);
      void this.purgeNow();
      return;
    }
    if (remaining <= 10_000) {
      this.events.onCountdown({ kind: "burn", remainingMs: remaining });
    } else if (remaining <= 60_000) {
      this.events.onCountdown({ kind: "armed", remainingMs: remaining });
    } else if (remaining <= 5 * 60_000) {
      this.events.onCountdown({ kind: "watch", remainingMs: remaining });
    } else {
      this.events.onCountdown({ kind: "normal", remainingMs: remaining });
    }
  }

  private confirmingIdle = false;

  /// The idle window ran out here. A connection can be dead without the
  /// browser knowing (a laptop that just woke), and others may have been
  /// writing all along, so the server has to answer first. Whatever it relayed
  /// before its answer has arrived by then, and counts once it is opened.
  private async endIdleRoom(): Promise<void> {
    this.confirmingIdle = true;
    let alive = false;
    try {
      alive = await this.socket.serverHasRead();
      if (alive) await new Promise((r) => setTimeout(r, IDLE_OPENING_MS));
    } finally {
      this.confirmingIdle = false;
    }
    if (!alive || this.destroyed || this.wiped || this.idleHeld || this.expiry.kind !== "idle") return;
    if (this.expiry.lastActivityPerfMs + this.expiry.windowMs > performance.now()) return;
    this.wiped = true;
    if (this.expiryTimer) clearInterval(this.expiryTimer);
    await this.purgeNow();
  }

  /// `remainingSecs` is what the server says is left, not what we asked for.
  /// The server clamps extensions at a ceiling, so adding our own request to
  /// the local clock would drift past the real deadline, and the extender
  /// used to count its own request twice, once locally and once from the
  /// broadcast it also receives.
  ///
  /// The frame is the server's and nothing authenticates it, so it may only
  /// move the expiry later (amendment D). Through 0.5.5 it was taken as it
  /// came: one frame saying a second was left ended a day-long room a second
  /// later on every page, with no warning, past the sealed-config check that
  /// JOIN_ACK gets. Now a frame that would end the room earlier than this tab
  /// already knows it ends, shrink an idle window, or name another kind of
  /// expiry than the room's changes nothing and raises the same mismatch
  /// warning as a JOIN_ACK that contradicts the sealed config. What this tab
  /// knows already respects the sealed config, since JOIN_ACK checked it.
  handleTtlExtended(remainingSecs: number, addSecs: number, addedBy: string, kind?: string): void {
    const sealedKind = this.sealed?.ttl.kind;
    if (kind !== undefined && sealedKind !== undefined && kind !== sealedKind) {
      this.events.onTtlMismatch();
      return;
    }
    // What it really added, which is less than was asked for once the server
    // has cut it at the most a room may be extended.
    let addedMs = addSecs * 1000;
    if (this.expiry.kind === "absolute") {
      const perfNow = performance.now();
      const wallNow = Date.now();
      const floor = remainingAtLeastMs(this.expiry.anchor, perfNow, wallNow);
      const claimed = remainingSecs * 1000;
      if (claimed < floor - TTL_SLACK_MS) {
        this.events.onTtlMismatch();
        return;
      }
      const remainingMs = Math.max(claimed, floor);
      addedMs = Math.min(addedMs, remainingMs - floor);
      this.expiry.deadlinePerfMs = perfNow + remainingMs;
      this.expiry.anchor = { perfAt: perfNow, wallAt: wallNow, remainingMs };
    } else if (this.expiry.kind === "idle") {
      const claimed = remainingSecs * 1000;
      if (claimed < this.expiry.windowMs) {
        this.events.onTtlMismatch();
        return;
      }
      addedMs = Math.min(addedMs, claimed - this.expiry.windowMs);
      this.expiry.windowMs = claimed;
      this.refreshActivity();
    }
    this.wiped = false;
    const minutes = Math.round(addedMs / 60_000);
    this.events.onShredState(
      minutes > 0 ? `EXTENDED +${minutes}m by ${addedBy.slice(0, 6)}…` : "This room can't be extended any further.",
    );
  }

  /// Returns whether it was asked for. Then fire and wait: the server echoes
  /// the authoritative deadline back to every peer, this one included.
  extendExpiry(addSecs = 1800): boolean {
    return this.socket.sendTtlExtend(addSecs);
  }

  tallySummary(): { approved: number; total: number; waitingOn?: string } {
    const t = this.machine.tally();
    const waiting = this.machine.waitingOn()[0];
    return { approved: t.approvals, total: t.total, waitingOn: waiting };
  }

  private handleRemoteUpdate(envelope: Uint8Array): void {
    if (envelope.length < 4) return;
    const len = new DataView(envelope.buffer, envelope.byteOffset, envelope.byteLength)
      .getUint32(0, false);
    if (len === 0) return;
    // A peer holding the room key can still send a malformed CRDT update.
    // These handlers run from an unawaited promise, so a throw here becomes
    // an unhandled rejection and silently stops the rest of the pipeline.
    try {
      this.doc.applyRemote(envelope);
    } catch {
      return;
    }
    this.refreshActivity();
    this.doc.whenTaken(() => void this.refreshOwnHash());
  }

  /// `epoch` is the epoch the snapshot was sealed under, from its frame.
  private handleSnapshot(sender: Uint8Array, covers: bigint, blobWithPrefix: Uint8Array, epoch?: number): void {
    try {
      this.doc.applyRemote(blobWithPrefix);
    } catch {
      return;
    }
    const log = this.logId;
    this.doc.whenTaken(() => {
      if (this.logId === log) this.snapshotTaken(sender, covers, epoch);
    });
  }

  private snapshotTaken(sender: Uint8Array, covers: bigint, epoch?: number): void {
    const c = Number(covers);
    this.doc.cursor.noteBelow(c);
    this.copyArrived(sender);
    // Only one sealed under the current root is any use to someone who has
    // only the new way in (amendment K). One sealed under the old root, sent
    // just before the commit and delivered after it, is not.
    if (epoch !== undefined && epoch >= this.keyring.rootEpoch) {
      if (c >= this.missingBelow) this.earlierArrived();
      // Someone else's may have been all the room needed: ask.
      if (this.rootDebt) void this.socket.serverHasRead();
    }
    if (Number.isSafeInteger(c)) this.lastCovered = Math.max(this.lastCovered, c);
    void this.refreshOwnHash();
  }

  /// Deterministic snapshot election (spec §5.8): the peer with the lowest
  /// (joined_at_seq, peer_id) snapshots when thresholds fire.
  private startSnapshotLoop(): void {
    if (this.snapshotTimer) return;
    this.snapshotTimer = setInterval(() => this.trySnapshot(this.snapshotAsked > this.snapshotPaid), 30_000);
  }

  private trySnapshot(force: boolean): void {
    // `payRoot` sends the one a re-root needs, and this would only repeat it.
    if (this.rootDebt) return;
    if (performance.now() - this.internals.joinPerfMs < 60_000) return;
    // A snapshot claims to cover the log up to an index. Taken while this
    // client still has updates the room has not stored, or parts of one it is
    // still receiving, that claim would be wrong.
    if (!this.socket.readyForSnapshot()) return;
    // Without indexes it goes by how many came, and not all of them are in.
    if (!this.indexed && this.doc.busy) return;
    const roster = [...this.internals.roster.values()];
    if (!roster.length) return;
    const me = toB64(hexToBytes(this.cfg.roomIdHex)) && this.internals.myPeerId;
    const elected = [...roster].sort((a, b) =>
      a.joinedAtSeq !== b.joinedAtSeq
        ? a.joinedAtSeq - b.joinedAtSeq
        : cmpBytes(a.peerId, b.peerId),
    )[0];
    if (toB64(elected.peerId) !== me) return;
    const covers = snapshotCover({
      indexed: this.indexed,
      watermark: this.doc.cursor.watermark,
      lastCovered: this.lastCovered,
      baseIndex: this.doc.baseIndex,
      storedCount: this.doc.storedCount,
    });
    if (covers === null) return;
    if (!force && !this.doc.shouldSnapshot(BigInt(Math.max(covers, 1)))) return;
    // Taken now, so only a rotation that came before this snapshot counts as
    // answered by it.
    const asked = this.snapshotAsked;
    void this.doc.createSnapshot(BigInt(covers)).then((made) => {
      if (!made) return;
      this.lastCovered = Math.max(this.lastCovered, covers);
      this.snapshotPaid = Math.max(this.snapshotPaid, asked);
    });
  }

  /// Steady mode (audit C1). Through 0.5.4 this only added a padded cover
  /// frame every 400 ms, while edits still went out on the 80 ms coalescing
  /// timer and every cursor move sent an unpadded presence frame, so typing
  /// rhythm stayed readable between the cover frames. Now edits are held for
  /// the tick, presence waits for a tick with no edit, and each tick sends
  /// exactly one frame padded to the same size. Turning it off sends what
  /// was held at once and goes back to the coalescing timer.
  setSteadyTraffic(on: boolean, intervalMs = STEADY_INTERVAL_MS): void {
    const waiting = this.steady?.stop() ?? null;
    this.steady = null;
    if (!on || this.destroyed) {
      this.socket.setSteady(null);
      this.doc.release();
      if (waiting && !this.destroyed) void this.socket.sendAwareness(waiting).catch(() => {});
      return;
    }
    this.doc.hold(STEADY_MIN_BYTES);
    // The outbox drains one frame per tick too: what was queued across a
    // reconnect or a key handover is merged into the next tick's update, at
    // least the minimum size, and does not go out as a burst.
    this.socket.setSteady(STEADY_MIN_BYTES);
    this.steady = new SteadySlots({
      editWaiting: () => this.doc.hasPending || this.socket.hasQueued,
      sendEdit: async () => {
        await this.doc.flush();
        return this.socket.sendQueuedOne();
      },
      sendAwareness: (pt) => this.socket.sendAwareness(pt),
    });
    if (waiting) this.steady.offerPresence(waiting);
    this.steady.start(intervalMs);
  }

  /// Every presence frame this tab sends comes through here: at once, or
  /// with Steady on, at the next tick that has no edit to carry.
  sendPresence(plaintext: Uint8Array): Promise<void> {
    if (this.steady) {
      this.steady.offerPresence(plaintext);
      return Promise.resolve();
    }
    return this.socket.sendAwareness(plaintext);
  }

  /// When each roster entry was first seen by this client. Presence is
  /// broadcast on a heartbeat, so a peer who has just arrived and not yet
  /// spoken is genuinely absent from the awareness map: measured at 10-12
  /// seconds before a peer became visible by liveness alone. Counting them
  /// during that window is what stops a correct arrival looking like a
  /// disconnection.
  private rosterSeenAt = new Map<string, number>();
  private hashPending = false;
  private lastDocChangeAt = Date.now();
  private divergenceReported = false;

  private async refreshOwnHash(): Promise<void> {
    // Digesting the whole document on every remote update is O(doc) per
    // keystroke. One in flight at a time is enough for a divergence check.
    if (this.hashPending) return;
    this.hashPending = true;
    try {
      await this.computeOwnHash();
    } finally {
      this.hashPending = false;
    }
  }

  private async computeOwnHash(): Promise<void> {
    const text = this.doc.value;
    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(text) as BufferSource,
    );
    this.ownHash = Array.from(new Uint8Array(digest).slice(0, 8))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  /// Compared on the heartbeat rather than on every update, and only once the
  /// document has been still for a while.
  ///
  /// The previous version compared the local hash *at this instant* against
  /// hashes peers had broadcast up to a heartbeat earlier, on every single
  /// remote update. Two people typing are never at the same state at the same
  /// moment, so that fires constantly during ordinary editing, and because
  /// the banner latched and never cleared, one transient mismatch left it up
  /// for the rest of the session. Measured: two clients whose documents were
  /// byte-identical both showed the warning.
  ///
  /// Requiring agreement among a majority of reporters is kept: one peer
  /// broadcasting a made-up hash must not be able to tell everyone else they
  /// have diverged.
  private repairAttemptedAt = 0;

  private evaluateDivergence(): void {
    // Out of the room, what the others last reported is old, and there is
    // nobody to ask for a repair. One asked for before counts for nothing, so
    // back in the room the first answer to a disagreement is to ask again.
    if (!this.socket.isConnected) {
      if (!this.divergenceReported) this.repairAttemptedAt = 0;
      return;
    }
    if (Date.now() - this.lastDocChangeAt < DIVERGENCE_QUIET_MS || this.doc.busy) return;
    const counts = this.awareness?.foreignHashCounts();
    const reporters = counts ? [...counts.values()].reduce((a, b) => a + b, 0) : 0;
    if (!counts || reporters === 0) return;
    const agreed = [...counts.entries()].sort((a, b) => b[1] - a[1])[0];
    const diverged = !!agreed && agreed[0] !== this.ownHash && agreed[1] * 2 > reporters;

    switch (
      divergenceAction({
        diverged,
        reported: this.divergenceReported,
        repairAttemptedAt: this.repairAttemptedAt,
        now: Date.now(),
      })
    ) {
      case "repair":
        this.repairAttemptedAt = Date.now();
        this.doc.resyncFromStart();
        break;
      case "warn":
        this.divergenceReported = true;
        this.events.onDivergence(true);
        break;
      case "clear":
        this.divergenceReported = false;
        this.repairAttemptedAt = 0;
        this.events.onDivergence(false);
        break;
      case "none":
        break;
    }
  }

  /// Ask the relay for everything again, on request.
  ///
  /// Returns false only when there was no connection to ask on. The server allows one replay per
  /// connection at a time and drops the rest without a reply. That is correct,
  /// since otherwise a peer could make it clone the whole log at the frame
  /// rate. So a request that arrives during another replay simply does not happen,
  /// and there is no way from here to tell which occurred. The caller must say
  /// it asked, not that it worked.
  resyncNow(): boolean {
    if (!this.socket.isConnected) return false;
    this.repairAttemptedAt = Date.now();
    this.doc.resyncFromStart();
    return true;
  }

  ownDocumentHash(): string {
    return this.ownHash;
  }

  private async handleShredFrame(frameType: number, sender: Uint8Array, plaintext: Uint8Array): Promise<void> {
    let decoded: Record<string, unknown>;
    try {
      decoded = cbor2.decode(plaintext) as Record<string, unknown>;
    } catch {
      return;
    }
    if (!decoded || typeof decoded !== "object") return;
    // A request or a vote counts only from the connection of the peer it
    // names, and only for this room. The sender is the peer id the relay
    // attached, which the frame's AEAD binds, as for SHRED_CANCEL. A vote
    // signs only its request id, so without this a member could send a new
    // request reusing an old id and then replay another member's old
    // approval from its own connection.
    const senderB64 = toB64(sender);
    const roomB64 = toB64(hexToBytes(this.cfg.roomIdHex));
    if (frameType === FT.SHRED_REQUEST) {
      const request = decoded as unknown as ShredRequest;
      if (request.initiatorPeerIdB64 === this.internals.myPeerId) return;
      if (request.initiatorPeerIdB64 !== senderB64) {
        this.events.onShredRejected("request-not-from-sender");
        return;
      }
      if (request.roomIdB64 !== roomB64) {
        this.events.onShredRejected("request-wrong-room");
        return;
      }
      const accepted = await this.machine.onRequestIncoming(request);
      if (accepted) this.events.onShredPrompt(request);
      return;
    }
    if (frameType === FT.SHRED_VOTE) {
      if (decoded.voterPeerIdB64 !== senderB64) {
        this.events.onShredRejected("vote-not-from-sender");
        return;
      }
      if (decoded.roomIdB64 !== roomB64) {
        this.events.onShredRejected("vote-wrong-room");
        return;
      }
      await this.machine.onVoteIncoming(decoded as never);
      await this.flushPendingPurge();
      return;
    }
    if (frameType === FT.SHRED_CANCEL) {
      if (!cancelApplies(this.machine.currentRequest(), decoded, toB64(sender))) {
        this.events.onShredRejected("cancel-not-from-initiator");
        return;
      }
      this.machine.reset();
      this.events.onShredState("IDLE");
    }
  }

  async attachEditor(
    monaco: typeof import("monaco-editor"),
    editor: import("monaco-editor").editor.IStandaloneCodeEditor,
  ): Promise<void> {
    const model = editor.getModel();
    if (!model) return;
    const seeded = this.doc.value;
    if (seeded && model.getValue() !== seeded) {
      model.setValue(seeded);
    }
    this.binding = bindMonaco(monaco, model, this.doc.ydoc, this.doc.text, editor);
    // refreshOwnHash used to run only for remote updates, so after typing the
    // local hash described a document that no longer existed and compared
    // unequal against everyone else by construction. This covers both
    // directions, and gives the quiet window something to measure.
    this.doc.ydoc.on("update", () => {
      this.lastDocChangeAt = Date.now();
      void this.refreshOwnHash();
    });
    this.awareness = await AwarenessHub.create(
      (pt) => this.sendPresence(pt),
      this.identity.publicKeyRaw,
    );
    // Announce on arrival rather than waiting for the first heartbeat.
    void this.announcePresence();
    // Heartbeat is an awareness ping (not a sync request): it drives peer
    // liveness detection and divergence comparison without re-requesting
    // the entire log every 10 seconds (review R-3/R-7/R-8).
    const lastLine = 1;
    const lastCol = 1;
    this.heartbeatTimer = setInterval(() => {
      void this.awareness?.broadcastCursor(lastLine, lastCol, this.ownDocumentHash());
      const seen = new Set(
        (this.awareness?.snapshot() ?? []).map((s) => s.senderId),
      );
      const machine = this.machine;
      for (const peerIdB64 of this.internals.roster.keys()) {
        if (peerIdB64 === this.internals.myPeerId) continue;
        if (seen.has(peerIdB64)) machine.noteHeartbeat(peerIdB64);
        else machine.markUnreachable(peerIdB64);
      }
      void this.flushPendingPurge();
      this.evaluateDivergence();
    }, 10_000);

    this.startSnapshotLoop();
    // Every cursor movement used to mean an AEAD encrypt plus a websocket
    // frame, and typing moves the cursor on every keystroke, so the editor
    // was doing crypto per character. Coalesce to at most one frame per
    // 120 ms; presence does not need to be sharper than that.
    let cursorTimer: ReturnType<typeof setTimeout> | null = null;
    let latest: { line: number; column: number } | null = null;
    editor.onDidChangeCursorPosition((e) => {
      latest = { line: e.position.lineNumber, column: e.position.column };
      if (cursorTimer) return;
      cursorTimer = setTimeout(() => {
        cursorTimer = null;
        const p = latest;
        if (p) void this.awareness?.broadcastCursor(p.line, p.column, this.ownDocumentHash());
      }, 120);
    });
    this.cursorTimerRef = () => {
      if (cursorTimer) clearTimeout(cursorTimer);
    };
  }

  setWipeContext(ctx: WipeContext): void {
    this.wipeContext = ctx;
  }

  setInsecure(insecure: boolean): void {
    if (insecure) this.events.onTemper("WATCH");
  }

  dropKeys(): void {
    // CryptoKey references are dropped so the runtime can reclaim the last
    // handles; non-extractable keys cannot be serialised out of the tab.
    // The socket and its cipher hold their own references, so clearing only
    // the session's copy left the key reachable for the tab's lifetime.
    const cfg = (this as unknown as { cfg: { contentKey: CryptoKey | null; chainKey: CryptoKey | null } }).cfg;
    cfg.contentKey = null;
    cfg.chainKey = null;
    this.socket.dropKeys();
    this.coordinator?.wipe();
    this.evict?.wipe();
    if (this.epochTimer) clearInterval(this.epochTimer);
    this.cancelSnapshotSoon();
    this.awareness?.dispose();
    this.awareness = null;
  }

  noteRosterSeen(peerIdB64: string): void {
    if (!this.rosterSeenAt.has(peerIdB64)) this.rosterSeenAt.set(peerIdB64, Date.now());
  }

  /// One presence broadcast, used on arrival and whenever somebody else
  /// arrives. Cheap (it is the same frame the heartbeat sends), and it is
  /// what makes a liveness-derived count appear in about a second instead of
  /// on the next ten-second beat.
  async announcePresence(): Promise<void> {
    try {
      await this.awareness?.broadcastCursor(1, 1, this.ownDocumentHash());
    } catch {
      return;
    }
  }

  /// The roster size. A shred request freezes the roster, and every entry in
  /// it has to approve, so this is how many people the dialog says must agree.
  get peerCount(): number {
    return this.internals.roster.size;
  }

  /// Who is actually here, as opposed to who the roster still lists.
  ///
  /// The roster is a snapshot taken when this client joined, patched with the
  /// PEER_JOIN and PEER_LEAVE events it happened to receive afterwards. Miss
  /// one, during a disconnect, say, and it over-counts for the rest of the
  /// session with nothing to correct it. Four devices in one room reported 5,
  /// 3, 3 and 3 people at the same moment, all from the same server.
  ///
  /// Awareness state expires on its own after PRESENCE_TIMEOUT_MS, so counting
  /// live presence is self-healing and every client converges on the same
  /// number because they are all watching the same traffic. A device that
  /// reconnects stops broadcasting under its old identity and drops out
  /// without anything having to recognise that it is the same device, which
  /// is how this avoids introducing a linkable cross-session identifier into a
  /// tool that deliberately stores nothing.
  ///
  /// +1 for this client, which never appears in its own awareness map.
  get livePeerCount(): number {
    const live = new Set((this.awareness?.snapshot() ?? []).map((p) => p.senderId));
    const now = Date.now();
    let others = 0;
    for (const id of this.internals.roster.keys()) {
      if (id === this.internals.myPeerId) continue;
      // In the roster and speaking, or in the roster and new enough that it
      // has not had to speak yet. The grace must exceed the heartbeat, or a
      // peer who joins and sits still flickers out and back.
      const seen = this.rosterSeenAt.get(id) ?? 0;
      if (live.has(id) || now - seen < ROSTER_JOIN_GRACE_MS) others += 1;
    }
    return others + 1;
  }

  /// Peers who were here within the grace window and are not now. Shown to
  /// whoever is about to start a shred, so the choice to proceed without them
  /// is made deliberately rather than by accident of timing.
  awayPeers(): AwayPeer[] {
    const cutoff = Date.now() - AWAY_GRACE_MS;
    const out: AwayPeer[] = [];
    for (const [peerIdB64, rec] of this.internals.away) {
      if (rec.leftAt < cutoff) this.internals.away.delete(peerIdB64);
      else out.push({ peerIdB64, handle: rec.handle, leftAt: rec.leftAt });
    }
    return out;
  }

  /// Set when consensus is reached; acted on only once whatever frame
  /// produced it has actually been sent.
  private pendingPurge: string | null = null;

  markPurgeApproved(requestId: string): void {
    this.pendingPurge = requestId;
  }

  /// Safe to call anywhere; does nothing unless consensus was reached.
  private async flushPendingPurge(): Promise<void> {
    if (!this.pendingPurge) return;
    this.pendingPurge = null;
    await this.finishShred();
  }

  /// Between this tab's PURGE_ACK and the server's answer to it.
  private finishing = false;

  /// Everyone agreed. The tab wipes itself, and its tombstone says the room
  /// is destroyed, so first the server has to have read this tab's ack.
  /// Through 0.5.6 the wipe never looked: someone alone who pressed Shred
  /// while the connection was down (a laptop just woken, say) was shown the
  /// tombstone although nothing had left the tab, and the room stayed open to
  /// anyone with the link.
  private async finishShred(): Promise<void> {
    if (this.finishing) return;
    this.finishing = true;
    this.machine.beginPurge();
    let told = false;
    try {
      this.ackSent = this.socket.sendPurgeAck("consensus");
      told = this.ackSent && (await this.socket.serverHasRead());
    } finally {
      this.finishing = false;
    }
    // The page was closed, or its own expiry wiped it, meanwhile.
    if (this.destroyed) return;
    if (told) {
      await this.purgeNow(true);
      return;
    }
    this.shredFailed("unconfirmed");
  }

  /// Ends the vote here and says why. The frozen roster names a connection
  /// that is gone, so the vote cannot be picked up again, only asked anew.
  private shredFailed(why: ShredFailure): void {
    this.pendingPurge = null;
    this.machine.reset();
    this.events.onShredFailed?.(why);
  }

  async requestShred(deadlineMs = 60_000): Promise<void> {
    if (this.finishing) return;
    // Not kept for later: by the time the connection is back, who is in the
    // room may have changed, and they were never asked.
    if (!this.socket.isConnected) {
      this.shredFailed("offline");
      return;
    }
    const roomB64 = toB64(hexToBytes(this.cfg.roomIdHex));
    const request = await this.machine.createRequest(roomB64, 0, deadlineMs);
    // The request goes out before any purge it leads to: someone alone in the
    // room is approved the instant they ask, and the server has to see the
    // request before the ack.
    const sent = await this.socket.sendShredFrame(FT.SHRED_REQUEST, cbor2.encode({ ...request }));
    // Someone alone has nobody to ask, so a request that could not be sealed
    // (a room whose key can no longer be handed over) stops nothing: what
    // ends the room is the ack.
    if (!sent && !this.pendingPurge) {
      this.shredFailed(this.socket.isConnected ? "no-key" : "offline");
      return;
    }
    this.shredAgreed = true;
    await this.flushPendingPurge();
  }

  async respondToShred(request: ShredRequest, choice: "APPROVE" | "REJECT"): Promise<void> {
    if (this.finishing) return;
    // Checked before the ballot is counted here: this member's approval can
    // be the last one its own machine waits for, and one that never left the
    // tab must not wipe it.
    if (!this.socket.isConnected) {
      this.shredFailed("answer-not-sent");
      return;
    }
    const vote = await this.machine.castMyVote(request.requestId, choice);
    if (!vote) {
      // The vote ended, or this tab joined again since under another peer id.
      this.events.onShredFailed?.("vote-over");
      return;
    }
    if (!(await this.socket.sendShredFrame(FT.SHRED_VOTE, cbor2.encode({ ...vote })))) {
      this.shredFailed("answer-not-sent");
      return;
    }
    if (choice === "APPROVE") this.shredAgreed = true;
    if (this.pendingPurge) {
      await this.flushPendingPurge();
      return;
    }
    // Others are still to answer. If this ballot never arrived, their
    // approvals must not wipe this tab later: the vote cannot pass without
    // it, and the room stays.
    if (await this.socket.serverHasRead()) return;
    if (this.destroyed || this.finishing || this.machine.currentRequest()?.requestId !== request.requestId) return;
    this.shredFailed("answer-not-sent");
  }

  cancelShred(): void {
    // The ack is out, and the server may be ending the room already.
    if (this.finishing) return;
    const current = this.machine.currentRequest();
    if (current) {
      void this.socket.sendShredFrame(
        FT.SHRED_CANCEL,
        cbor2.encode({ type: "SHRED_CANCEL", requestId: current.requestId }),
      );
    }
    this.machine.reset();
    this.events.onShredState("IDLE");
  }

  /// Wipes this tab. `acked` when the server has already read its PURGE_ACK;
  /// a room that ran out of time is wiped whether or not one can be sent,
  /// since the server ends it by its own clock.
  async purgeNow(acked = false): Promise<void> {
    this.machine.beginPurge();
    if (!acked) {
      try {
        this.socket.sendPurgeAck("consensus");
      } catch {
        void 0;
      }
    }
    await executeWipe(browserHost(this));
  }

  destroySession(): void {
    if (this.destroyed) return;
    this.destroyed = true;
    // Before the page is taken elsewhere: nothing is left to warn about.
    this.rootSettled();
    // Left running, a deadline reached after this page had moved on to another
    // room took that one away.
    this.stopExpiryClock();
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    if (this.snapshotTimer) clearInterval(this.snapshotTimer);
    this.steady?.stop();
    this.steady = null;
    if (this.epochTimer) clearInterval(this.epochTimer);
    this.cancelSnapshotSoon();
    this.coordinator?.wipe();
    this.evict?.wipe();
    this.cursorTimerRef?.();
    this.binding?.dispose();
    this.doc.destroy();
    this.socket.close();
  }
}

interface WipeContext {
  editor?: import("monaco-editor").editor.IStandaloneCodeEditor | null;
  model?: import("monaco-editor").editor.ITextModel | null;
  previewEl?: HTMLElement | null;
  /// Ends the preview's render worker, which holds a copy of the text.
  stopPreviewWorker?: () => void;
}

export function browserHost(session: Session): import("./shred/wipe").WipeHost {
  const ctx: WipeContext = session.wipeContext ?? {};
  let keyboardBlocked = false;

  return {
    editorDetach() {
      try {
        ctx.editor?.updateOptions({ readOnly: true });
        ctx.model?.pushEOL("LF" as never);
      } catch {
        void 0;
      }
    },
    blockKeyboard() {
      if (keyboardBlocked) return;
      keyboardBlocked = true;
      document.addEventListener(
        "keydown",
        (e) => {
          e.preventDefault();
          e.stopPropagation();
        },
        { capture: true },
      );
      document.addEventListener(
        "beforeinput",
        (e) => {
          e.preventDefault();
          e.stopPropagation();
        },
        { capture: true },
      );
    },
    cancelNetwork() {
      try {
        session.socket.close();
      } catch {
        void 0;
      }
    },
    ydocDestroy() {
      session.destroySession();
    },
    modelDispose() {
      try {
        ctx.model?.dispose();
      } catch {
        void 0;
      }
    },
    editorDispose() {
      try {
        ctx.editor?.dispose();
      } catch {
        void 0;
      }
    },
    previewRootReplaceChildren() {
      ctx.previewEl?.replaceChildren();
      ctx.stopPreviewWorker?.();
    },
    dropKeys() {
      session.dropKeys();
    },
    socketClose() {
      try {
        session.socket.close();
      } catch {
        void 0;
      }
    },
    async clearCaches() {
      if ("caches" in window) {
        const keys = await caches.keys();
        await Promise.all(keys.map((k) => caches.delete(k)));
      }
      try {
        // The wipe sequence is the one legitimate use of storage clearing:
        // it removes anything a prior bug might have leaked (spec §7.8 step 7).
        // eslint-disable-next-line no-restricted-globals
        sessionStorage.clear();
        // eslint-disable-next-line no-restricted-globals
        localStorage?.clear?.();
      } catch {
        void 0;
      }
      const idb = (window as unknown as { indexedDB?: { databases(): Promise<unknown[]>; deleteDatabase(n: string): void } }).indexedDB;
      if (idb && typeof idb.databases === "function") {
        const dbs = (await idb.databases()) as { name?: string }[];
        for (const db of dbs) {
          if (db.name) idb.deleteDatabase(db.name);
        }
      }
    },
    async unregisterServiceWorkers() {
      const regs = navigator.serviceWorker ? await navigator.serviceWorker.getRegistrations() : [];
      await Promise.all(regs.map((r) => r.unregister()));
    },
    navigate(href: string) {
      window.location.replace(href);
    },
  };
}

function toB64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function cmpBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

/// Runs a callback whose failure must not stop the caller.
function quietly(fn: () => void): void {
  try {
    fn();
  } catch {
    // Ignored on purpose.
  }
}
