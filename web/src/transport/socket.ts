import { FrameCipher, decryptEnvelope } from "../crypto/aead";
import type { Identity } from "../crypto/identity";
import type { Keyring } from "../epoch/keyring";
import { EPOCH_OVERLAP_MS } from "../epoch/rotation";
import {
  concatBytes,
  encodeHeader,
  FT,
  HEADER_LEN,
  PROTOCOL_VERSION,
  buildJsonFrame,
  parseFrame,
  stripEnvelope,
  type EnvelopedFrame,
  type FrameHeader,
} from "./frame";

/// ERROR or close code 4016: the server no longer takes this page and asks
/// for a reload (PROTOCOL.md).
export const RELOAD_REQUIRED = 4016;

/// ERROR or close code 4017: the room's way in changed and this connection was
/// not given the new one (amendment K).
export const LEFT_OUT = 4017;

export interface RosterEntry {
  peerId: Uint8Array;
  pubkey?: Uint8Array;
  joinedAtSeq: number;
  /// The peer's ECDH P-256 key and its signature over it (amendment J), as
  /// the server relayed them. Unverified here; the coordinator checks them.
  kxPub?: Uint8Array;
  kxSig?: Uint8Array;
}

export type WireRoster = {
  peer_id: string;
  pubkey?: string;
  joined_at_seq: number;
  kx_pubkey?: string | null;
  kx_sig?: string | null;
}[];

export interface JoinAck {
  peer_id: string;
  epoch: number;
  log_len: number;
  base_index: number;
  has_snapshot: boolean;
  /// The log holds something sealed before the room's latest root, which
  /// whoever has only the link in use now cannot open (amendment K).
  older_root?: boolean;
  ttl: { kind: string; secs: number };
  /// How long the room has been alive. For an absolute TTL `ttl.secs` is the
  /// time remaining, so this is what makes the original duration recoverable.
  /// Optional because a server that predates it simply will not send one.
  elapsed_secs?: number;
  ceiling_optout: boolean;
  kdf: { alg: string; m_kib: number; t: number; p: number; salt: string };
  config_blob?: string;
  roster: WireRoster;
  /// True when the server acknowledges every DOC_UPDATE it stores. A server
  /// that predates acks omits it, and its updates are sent once and trusted.
  acks?: boolean;
  /// What this connection is held to, so a resend can be paced under it.
  limits?: { max_frame_bytes: number; frames_per_sec: number; bytes_per_sec: number };
  /// Relayed updates carry their log index (amendment H).
  indexed?: boolean;
  /// PING is answered with PONG (amendment G).
  heartbeat?: boolean;
  /// Seconds left in which the room takes no removal and no link change,
  /// after a restart ticket brought it back (amendment I). Left out when it
  /// takes them, and by a server that predates the field.
  removal_wait_secs?: number;
  /// Which log the room has. It changes only when the room was brought back
  /// after a restart with a new, empty one (amendment I).
  log_id?: string;
  /// The epoch of the room's current root (amendment J). Absent from a
  /// server that predates it, which means 0.
  root_epoch?: number;
}

export interface SocketEvents {
  onJoinAck(ack: JoinAck): void;
  onDocUpdate(sender: Uint8Array, envelope: Uint8Array): void;
  /// `epoch` is the epoch of the frame the snapshot came in, the one it was
  /// sealed under, so a re-root can tell a snapshot under its new root from
  /// one sealed under the old root and delivered late (amendment K).
  onSnapshot(sender: Uint8Array, covers: bigint, envelope: Uint8Array, epoch: number): void;
  onAwareness(sender: Uint8Array, plaintext: Uint8Array): void;
  /// A live frame from `sender` opened under `epoch`'s key: the sender holds
  /// that key (amendment J uses it to stop handing a newcomer keys).
  onOpened?(sender: Uint8Array, epoch: number): void;
  onShredFrame(frameType: number, sender: Uint8Array, plaintext: Uint8Array): void;
  onPeerJoin(entry: RosterEntry): void;
  onPeerLeave(peerId: Uint8Array, reason?: number): void;
  onPurge(reason: string): void;
  /// The server extended the room's expiry. `remainingSecs` is what it says
  /// is left (for an idle room, the window), `addSecs` what was asked for,
  /// `kind` the kind of expiry it names. All of it is the server's word.
  onTtlExtended(remainingSecs: number, addSecs: number, addedBy: string, kind?: string): void;
  onError(code: number): void;
  /// The document has outgrown a single snapshot frame, so its edit history
  /// can no longer be compacted.
  onSnapshotTooLarge(bytes: number): void;
  onEpochStale(epoch: number): void;
  /// An EPOCH_KEY, unopened: the coordinator verifies and applies it.
  onEpochKey?(header: Uint8Array, headerEpoch: number, sender: Uint8Array, body: Uint8Array): void;
  /// EVICT_REQUEST, EVICT_VOTE or EVICT_CANCEL, opened (amendment K).
  onEvictFrame?(frameType: number, sender: Uint8Array, plaintext: Uint8Array): void;
  /// An EVICT_COMMIT, unopened: the evict coordinator checks and applies it.
  onEvictCommit?(header: Uint8Array, headerEpoch: number, sender: Uint8Array, body: Uint8Array): void;
  onDisconnected(): void;
  /// This many of our document frames are now in the room log, or, against
  /// a server without acks, have been sent. The snapshot index is estimated
  /// from it.
  onUpdatesStored?(count: number): void;
  /// These log entries are now in the document, or can never be: applied,
  /// ours and stored, or unreadable. Reported only against a server that
  /// sends indexes.
  onEntriesTaken?(indexes: number[]): void;
  /// A split update has just been applied after a snapshot had already covered
  /// some of its entries without it, so the log holds its text only once
  /// another snapshot does.
  onUncoveredText?(): void;
  /// An entry sealed under a root the room has left is in the log: written
  /// by someone who had not applied the change yet, this tab included.
  onOlderRootEntry?(): void;
  /// An entry or a snapshot sealed before the root this tab opened the room
  /// with, which it will never hold the key for. `end` is one past the last
  /// log index it covers.
  onSealedBeforeRoot?(end: number): void;
  /// Whether the server's log holds anything sealed before the room's latest
  /// root, as of the last thing this connection sent. With every PONG.
  onOlderRoot?(held: boolean): void;
  /// The server stops in this many seconds. `handover` says whether it will
  /// hand out tickets that bring the room back on the next process.
  onRestartNotice?(inSecs: number, handover: boolean): void;
  /// The ticket that brings this room back after the restart (amendment I).
  onRestartTicket?(ticket: string): void;
  /// The server's current roster, sent with every PONG.
  onRoster?(roster: WireRoster): void;
  /// The server turned this connection away: 4007 when this address holds as
  /// many connections as one address may, 4008 when the server is full, 4003
  /// when the room is.
  onRefused?(code: number): void;
  /// Whether the log has refused something of this client's that it still does
  /// not have, raised at each refusal and each time it is found too large to
  /// send now: "trying" while it goes out again within minutes, "too-large"
  /// while it takes several frames and waits longer (`splitRepairDue`). Null
  /// once the log has all of it, or once this socket has stopped for good.
  onUnsent?(state: UnsentState | null): void;
}

export type UnsentState = "trying" | "too-large";

/// Where the socket keeps track of what the log refused (`RunaDoc`).
export interface RefusedUpdates {
  note(wrapped: Uint8Array): void;
  /// Everything noted, as one wrapped update of at least `minBytes`.
  asOne(minBytes: number): Uint8Array;
  clear(): void;
}

export interface SocketOptions {
  url: string;
  roomId: Uint8Array;
  authKey: Uint8Array;
  identity: Identity;
  /// Every epoch key this member holds (amendment J). The socket encrypts
  /// under the epoch it last adopted and reads each frame under the key of
  /// the epoch in that frame's header.
  keyring: Keyring;
  /// This session's key-agreement key and the session's signature over it,
  /// sent in JOIN.
  kx: { publicKeyRaw: Uint8Array; sig: Uint8Array };
  /// How long frames from the epoch just left are still read. Tests shorten it.
  epochOverlapMs?: number;
  events: SocketEvents;
  insecureAllowed?: boolean;
  maxBackoffMs?: number;
  /// Merge queued updates before a backlog is resent. Takes and returns
  /// wrapped payloads, padded to at least `minBytes`; without it every queued
  /// update goes out on its own.
  compactUpdates?: (wrapped: Uint8Array[], minBytes: number) => Uint8Array[];
  /// With it, what the log refused is sent again later (`tryRepair`). Without
  /// it, a refused update is dropped.
  refusedUpdates?: RefusedUpdates;
  /// The first wait before that, and the wait after a refused split update.
  /// Tests shorten them.
  repairMs?: number;
  splitRepairMs?: number;
  /// How long a sent update may go unacknowledged before the connection it
  /// went out on is treated as dead. Also how long a PING may go unanswered.
  ackTimeoutMs?: number;
  /// How often a quiet connection is asked to prove it is alive.
  heartbeatMs?: number;
  /// The longest the server's HELD notices may put off giving up on a
  /// connection, counted from the first of them. Tests shorten it.
  heldMaxPauseMs?: number;
  /// Present a held restart ticket to the server (amendment I). With it, a
  /// ticket from a restart close is presented before the next JOIN, not only
  /// after a 4001, so a newer ticket replaces a room brought back from an
  /// older one even when the older one's key still opens it (audit S6).
  presentTicket?: (ticket: string) => Promise<"restored" | "retry" | "gone" | "name-taken">;
}

const textDecoder = new TextDecoder();

/// How long after it arrived a held restart ticket is still presented before
/// a JOIN. The server honours one for ten minutes after it was issued.
const TICKET_PRESENT_MS = 9 * 60_000;

interface Limits {
  maxFrameBytes: number;
  framesPerSec: number;
  bytesPerSec: number;
}

/// The server's defaults. Used until a JOIN_ACK says otherwise, and against a
/// server that predates advertising its limits.
const DEFAULT_LIMITS: Limits = {
  maxFrameBytes: 1024 * 1024,
  framesPerSec: 100,
  bytesPerSec: 1024 * 1024,
};

/// What encryption adds to a DOC_UPDATE plaintext on the wire: the header,
/// the nonce session and counter, and the GCM tag.
const DOC_FRAME_OVERHEAD = HEADER_LEN + 4 + 8 + 16;

/// An update unacknowledged for this long means the connection it went out on
/// has died without the browser noticing. A browser keeps such a socket OPEN
/// until TCP gives up, which takes minutes, and everything sent into it in
/// that time is lost.
const ACK_TIMEOUT_MS = 10_000;

/// How long after the log refused an update what it refused is sent again.
/// It doubles up to the second figure while the log goes on refusing.
const REPAIR_MS = 10_000;
const REPAIR_MAX_MS = 120_000;

/// One that takes several frames costs the room when it is refused: the parts
/// before the refused one stay in the log, useless to everyone, until a
/// snapshot covers them, and meanwhile nobody else's edits may fit. So it
/// waits longer, about as long as receivers take to give those parts up. Each
/// refusal doubles that, up to twelve times as long, an hour: it never stops
/// trying, since the room may be given space again without any sign of it, and
/// a room that never has enough loses little to it. One that has become much
/// smaller does not wait.
const SPLIT_REPAIR_MS = 300_000;
const SPLIT_REPAIR_MAX_TIMES = 12;

/// How often a connection is pinged. Acks only cover a connection something
/// is being sent on, so one that died while nobody typed was noticed at the
/// next keystroke, and until then the page said it was connected while
/// everyone else's edits went nowhere.
const HEARTBEAT_MS = 15_000;

/// While the room's budget holds a frame this connection sent, the server
/// stops reading the connection until the room can take it, so an ack, or
/// the PONG for a PING sent behind it, waits too. The server says so with a
/// HELD frame after a second and every few seconds after that, and the
/// deadlines above then count from the latest one: a connection that is only
/// waiting its turn behind someone else's flood is not given up for dead.
/// Each pending thing (the oldest unacknowledged frame, an unanswered PING)
/// counts from no later than this long after it was sent, so a server that
/// kept sending HELD and never took anything cannot keep a page waiting on
/// it for good. HELD is not otherwise a sign of life: any other frame from
/// the server resets an unanswered PING's deadline, HELD never does. Two
/// minutes is the longest vote.
const HELD_MAX_PAUSE_MS = 120_000;

/// Split updates this client has finished assembling, by sender and id,
/// remembered so that a part the same connection sends again afterwards (a
/// restart after a stall) is recognised instead of starting an assembly that
/// can never complete. A sender that reconnects sends every part again under
/// its new peer id, which completes again and applies twice, harmlessly.
const COMPLETED_PARTS_REMEMBERED = 256;

/// Updates queued while disconnected are merged once there are this many,
/// rather than holding one entry per keystroke for the whole outage.
const COMPACT_WHILE_OFFLINE_AT = 256;

/// Split updates being put back together, across all senders, bound memory
/// here; one sender (one connection, so one peer id) may hold only a few at a
/// time. An honest sender has one open at a time, so the per-sender bound
/// only ever removes a sender's own, and one connection's orphaned parts
/// cannot push out another's update. Through 0.5.5 the bound was 32 groups
/// in all, oldest first, so a member who sent 32 one-part orphans between the
/// parts of someone else's large paste made every receiver drop the paste,
/// live and on every replay. A group's list of part slots counts toward the
/// byte bound as well as the data.
const REASSEMBLY_MAX_BYTES = 64 * 1024 * 1024;
const REASSEMBLY_MAX_GROUPS = 128;
const REASSEMBLY_MAX_GROUPS_PER_SENDER = 4;
const REASSEMBLY_SLOT_BYTES = 8;
/// A message none of whose parts has arrived for this long, counted on the
/// page's awake clock (`aliveNow`), lapses. The first time, nothing is
/// counted: the log is asked for again from its first part, since the rest
/// may well be there (this page was busy, or a key was late). Only a message
/// that lapses again after the server answered that ask has its entries
/// counted as taken (`lapse`). Through 0.5.5 a lapsed message was dropped and
/// never counted, so its first part held the watermark for the room's life.
const REASSEMBLY_STALE_MS = 120_000;
/// The awake clock only counts the time between two looks at it that are at
/// most this far apart, on whichever of performance.now() and Date.now()
/// moved further. A page that is frozen, asleep or offline is not waiting
/// for parts it could have received. A hidden tab that Chrome wakes about
/// once a minute is still counted as awake.
const ALIVE_GAP_MS = 75_000;
/// After a re-root, a split update that has not completed by this long later
/// stops holding back the snapshot the new link needs (`endOlderSplits`).
/// The server stores nothing more under the old key once the overlap (30 s) is
/// over. An update begun before that and sent as fast as a room may send
/// (1 MiB a second) is whole within another 32 s, even one as large as the
/// whole log.
const OLDER_SPLIT_MS = EPOCH_OVERLAP_MS + 32_000;
/// Asks for the log again go out at most this often; the lowest index
/// wanted meanwhile is asked for.
const REASK_MIN_MS = 10_000;
/// And at most this many in any REASK_WINDOW_MS of awake time, whatever the
/// room's members send, so no burst of parts can keep a page replaying.
const REASK_BUDGET = 6;
const REASK_WINDOW_MS = 600_000;
/// Lapsed messages remembered, so a later part of one asks for the log again
/// from its first part instead of starting a message that cannot complete.
const GIVEN_UP_REMEMBERED = 1024;
/// A split update whose previous part went out this long ago, on whichever
/// of the two clocks moved further (the monotonic one stops while some
/// machines sleep), starts again from its first part. It sits below the 120 s
/// receivers wait, less a margin for delivery, and well above the minute a
/// hidden tab's throttled timers can take between parts, so a throttled tab
/// still makes progress. Each such gap restarts it once.
const SPLIT_RESTART_GAP_MS = 100_000;

/// A DOC_UPDATE too large for one frame travels as parts. Each part's
/// plaintext opens with a length no real payload can have, so a client that
/// predates parts reads one as a corrupt update and drops it rather than
/// applying half of something:
///
///   u32 0xFFFFFFFF ‖ message id (8 B) ‖ index u16 ‖ total u16 ‖ data length u32 ‖ data ‖ zero pad
///
/// The id is random and stays with the message across reconnects, so a part
/// that is sent twice is recognised as the same part.
export const PART_MARKER = 0xffffffff;
export const PART_HEADER_LEN = 20;

export function splitIntoParts(wrapped: Uint8Array, maxData: number, id: Uint8Array): Uint8Array[] {
  if (id.length !== 8) throw new Error("part id must be 8 bytes");
  const size = Math.max(1, Math.floor(maxData));
  const total = Math.ceil(wrapped.length / size);
  if (total < 2) throw new Error("an update that fits in one frame is not split");
  if (total > 0xffff) throw new Error("update too large to split");
  const parts: Uint8Array[] = [];
  for (let i = 0; i < total; i++) {
    const data = wrapped.subarray(i * size, Math.min(wrapped.length, (i + 1) * size));
    const unpadded = PART_HEADER_LEN + data.length;
    const rem = unpadded % 256;
    const out = new Uint8Array(unpadded + (rem === 0 ? 0 : 256 - rem));
    const view = new DataView(out.buffer);
    view.setUint32(0, PART_MARKER, false);
    out.set(id, 4);
    view.setUint16(12, i, false);
    view.setUint16(14, total, false);
    view.setUint32(16, data.length, false);
    out.set(data, PART_HEADER_LEN);
    parts.push(out);
  }
  return parts;
}

export interface Part {
  id: string;
  index: number;
  total: number;
  data: Uint8Array;
}

function isPart(plaintext: Uint8Array): boolean {
  return (
    plaintext.length >= 4 &&
    new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength).getUint32(0, false) ===
      PART_MARKER
  );
}

/// Null for anything that is not a well-formed part.
export function readPart(plaintext: Uint8Array): Part | null {
  if (plaintext.length < PART_HEADER_LEN || !isPart(plaintext)) return null;
  const view = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
  const index = view.getUint16(12, false);
  const total = view.getUint16(14, false);
  const len = view.getUint32(16, false);
  if (total < 2 || index >= total || PART_HEADER_LEN + len > plaintext.length) return null;
  let id = "";
  for (let i = 4; i < 12; i++) id += plaintext[i].toString(16).padStart(2, "0");
  return { id, index, total, data: plaintext.slice(PART_HEADER_LEN, PART_HEADER_LEN + len) };
}

function hex(b: Uint8Array): string {
  let out = "";
  for (const x of b) out += x.toString(16).padStart(2, "0");
  return out;
}

/// Lexicographic order of two equal-length number lists.
function compareRanks(a: number[], b: number[]): number {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return 0;
}

/// One update this client has written, held until the room has stored it.
interface Pending {
  wrapped: Uint8Array;
  /// Built the first time the update is found too large for one frame.
  parts: Uint8Array[] | null;
  /// Frames the server has confirmed storing.
  acked: number;
  /// Frames sent on the current connection, acknowledged or not.
  sent: number;
  /// The log refused it, or it builds on one that was. It is not sent again.
  refused: boolean;
  /// It carries everything the log refused before it (`tryRepair`). Kept when
  /// queued updates are merged.
  repair?: boolean;
  /// For a split update: when its last part went out on this connection,
  /// on both clocks.
  partAt?: { perf: number; wall: number };
  /// For a split update: the lowest log index any of its parts was stored at
  /// since it was last sent from the first.
  firstAt?: number;
  /// It is to go out again from its first part (`snapshotCovered`), as soon
  /// as no part of it is on its way through `pump`. That happens once for
  /// each root, so a member who sends such snapshots one after another cannot
  /// keep an update from ever being whole.
  again?: boolean;
  againUnder?: number;
}

/// A split update this page lapsed (`lapse`).
interface GivenUp {
  sender: string;
  /// Where the log is asked for again from.
  first: number;
  /// Entries not yet counted; empty once counted.
  indexes: number[];
  /// The entries counted for it, once it has been. A part at one of these is
  /// not news: a replay brings them all again.
  counted: Set<number> | null;
  /// On the awake clock: when it lapsed or was last asked for.
  at: number;
  /// The server answered an ask for it: a replay that began at or below
  /// `first` has delivered an entry at or past its last index.
  served: boolean;
  /// A counted message asks for the log once more at most, for a part at an
  /// index it has not counted.
  reasked: boolean;
}

interface Group {
  /// Hex of the peer id that sent it. Groups are keyed by this and the
  /// message id together, and the per-sender bound counts by it.
  sender: string;
  total: number;
  parts: (Uint8Array | undefined)[];
  have: number;
  /// Part data plus the part-slot list.
  bytes: number;
  /// On the awake clock (`aliveNow`).
  at: number;
  /// Lapsed before and asked for again (`lapse`).
  struck: boolean;
  /// Log indexes of the entries that carried these parts, reported once the
  /// whole update has been applied, or once it is given up.
  indexes: number[];
  /// Those of them whose part was dropped with an earlier group (`lapse`) and
  /// has not been read again yet.
  unread: Set<number>;
  /// Entries of it have left the log, or may have, without its text: they
  /// were counted while it was incomplete (`endOlderSplits`), or a snapshot
  /// covered them.
  uncovered: boolean;
}

function limitsFrom(raw: JoinAck["limits"]): Limits {
  const pick = (v: unknown, fallback: number, lo: number, hi: number) =>
    typeof v === "number" && Number.isFinite(v) ? Math.min(hi, Math.max(lo, Math.floor(v))) : fallback;
  return {
    maxFrameBytes: pick(raw?.max_frame_bytes, DEFAULT_LIMITS.maxFrameBytes, 4096, 8 * 1024 * 1024),
    framesPerSec: pick(raw?.frames_per_sec, DEFAULT_LIMITS.framesPerSec, 2, 1_000_000),
    bytesPerSec: pick(raw?.bytes_per_sec, DEFAULT_LIMITS.bytesPerSec, 4096, 2 ** 31),
  };
}

export class RunaSocket {
  private ws: WebSocket | null = null;
  private cipher: FrameCipher;
  private backoffMs = 250;
  private maxBackoffMs: number;
  private closedByUs = false;
  private epoch = 0;
  /// The room's epoch, from JOIN_ACK and from every step adopted since.
  private roomEpoch = 0;
  /// When this socket started sending under its current epoch.
  private switchedAt = 0;
  /// The room is at an epoch this member holds no key for, or the server has
  /// fallen behind this member. Nothing encrypted is sent until a step or a
  /// handover settles it (amendment J).
  private awaitingKeys = false;
  /// Steady mode: the minimum plaintext size, and the sign that document
  /// frames leave only through sendQueuedOne, one per tick.
  private steadyMin: number | null = null;
  private peerId: Uint8Array = new Uint8Array(16);
  private joined = false;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  readonly events: SocketEvents;

  /// Bumped whenever a connection starts or is lost, so work that awaited
  /// across the change can tell it is stale.
  private generation = 0;
  private acksEnabled = false;
  private limits: Limits = DEFAULT_LIMITS;
  private outbox: Pending[] = [];
  /// One entry per frame sent on the current connection and not yet
  /// acknowledged, in send order. The server acknowledges in the order it
  /// reads, so the head is always the frame an ack refers to.
  /// `oldestAt` is when the entry became the head, the one an ack would be
  /// for: its HELD allowance runs from then (see `deadlineFrom`).
  /// `epoch` is the one it was sealed under.
  private inflight: { item: Pending; sentAt: number; oldestAt: number; epoch: number }[] = [];
  private pumping = false;
  /// The log refused an update of ours and does not have it yet. Every later
  /// one builds on it, so the others could apply none of them, and none is
  /// sent until what was refused goes out again.
  private gap = false;
  /// What was refused since `gap` was set took several frames.
  private gapIsLarge = false;
  private repairTimer: ReturnType<typeof setTimeout> | null = null;
  private repairWaitMs = 0;
  /// Something was written since `tryRepair` last looked.
  private wroteInGap = false;
  /// How large the missing part was when that found it too large to send now.
  private tooLargeBytes = 0;
  /// Split updates the log has refused in a row: how many, when the last one
  /// was, and the size of the smallest.
  private splitRefusals = { count: 0, at: 0, smallest: Infinity };
  private bucket = { frames: 0, bytes: 0, at: 0 };
  private livenessTimer: ReturnType<typeof setInterval> | null = null;
  private reassembly = new Map<string, Group>();
  private reassemblyBytes = 0;
  /// A document entry under an epoch ahead of the keyring arrived and could
  /// not be read yet.
  private missedAhead = false;
  /// Lapsed split updates, oldest first.
  private givenUp = new Map<string, GivenUp>();
  /// The lowest index the log is to be asked for again from, and when the
  /// last asks went out, on the awake clock.
  private askFrom: number | null = null;
  private askedAt = -Infinity;
  private askTimes: number[] = [];
  /// The highest log index relayed to this page so far, and the last sync
  /// request still waiting for a sign that the server answered it: an entry
  /// at or above `from` that the log already held when it was asked.
  private maxSeenIndex = -1;
  private syncProbe: { from: number; upTo: number; lowest: number } | null = null;
  /// The awake clock (`aliveNow`).
  private alive = { ms: 0, perf: 0, wall: 0, on: false };
  /// The log the half-received updates above came from (amendment I).
  private reassemblyLog: string | null = null;
  private completedParts: string[] = [];
  private completedPartsSet = new Set<string>();
  private indexed = false;
  private heartbeat = false;
  private pingSentAt: number | null = null;
  private lastPingAt = 0;
  /// PINGs sent and answered on this connection, and who is waiting for the
  /// answer to a particular one (`serverHasRead`).
  private pings = { sent: 0, answered: 0 };
  private readWaiters: { ping: number; sentAt: number; done: (read: boolean) => void }[] = [];
  /// The PING whose PONG ends the time a refusal of a snapshot this tab
  /// offered is expected, or null (`sendSnapshot`).
  private offerUntilPing: number | null = null;
  private offerWasRefused = false;
  /// When the server last sent anything but HELD on this connection. Any
  /// such frame shows the connection is alive, so a PING is only given up on
  /// once nothing else has arrived for the timeout (HELD stretches it only
  /// within HELD_MAX_PAUSE_MS).
  private lastFrameAt = 0;
  private lastFrameWall = 0;
  /// The latest HELD on this connection (see HELD_MAX_PAUSE_MS). An ack
  /// does not clear it: the next frame in flight may be held too, and its
  /// next HELD can be up to three seconds away.
  private lastHeldAt: number | null = null;
  /// The ticket the last process handed over as it stopped, until a join
  /// succeeds. Kept past that, a room shredded after coming back could be
  /// brought back again by a second restart inside the ticket's lifetime.
  private restartTicket: { ticket: string; at: number; logId: string | undefined } | null = null;
  /// The `log_id` of the room this connection joined, from its JOIN_ACK.
  private joinedLogId: string | undefined = undefined;
  /// Whether the server has taken the held ticket, so it is not presented
  /// again before every reconnect. Reset when a new ticket arrives.
  private ticketPresented = false;
  /// Bumped by every `connect`, so one that awaited a ticket presentation
  /// can tell that a later one has started and step aside.
  private connectSeq = 0;
  /// The room removed this member (amendment K). Said once, whether the
  /// ERROR or the close arrives first.
  private removed = false;
  /// The server said this page is older than it accepts (4016). Said once.
  private reloadAsked = false;
  /// When this socket started sending under the keyring's current root, if
  /// it got there by a re-root (amendment K). Once the overlap after it has
  /// passed, a live update under an older root is not read.
  private rootSince: number | null = null;
  /// One past the highest log index known to this page, its own acknowledged
  /// updates included, and one past the highest one sealed before the
  /// keyring's root. A snapshot has to reach the second to be the one a
  /// re-root needs.
  private logKnown = 0;
  private olderEnd = 0;
  /// The log's length when this connection joined, from JOIN_ACK: a sync
  /// response holds entries below it, and nothing relayed live does.
  private joinLogLen = 0;
  /// The sync response this connection asked for: the next log index it can
  /// hold and the index it ends before. Its entries come in index order.
  private replay: { next: number; end: number } | null = null;

  constructor(private opts: SocketOptions) {
    this.maxBackoffMs = opts.maxBackoffMs ?? 15_000;
    this.cipher = new FrameCipher(opts.keyring.current.contentKey, opts.identity.publicKeyRaw);
    this.epoch = opts.keyring.current.epoch;
    this.events = opts.events;
  }

  get sessionId(): Uint8Array {
    return this.cipher.sess;
  }

  get currentEpoch(): number {
    return this.epoch;
  }

  get serverEpoch(): number {
    return this.roomEpoch;
  }

  /// Not trying to be in the room: closed, turned away for good, or waiting
  /// for `resume`.
  get isStopped(): boolean {
    return this.closedByUs;
  }

  /// The server answers every document update, so a refusal is known from the
  /// answer (`onUnsent`) and not only from an ERROR.
  get acknowledges(): boolean {
    return this.acksEnabled;
  }

  get isAwaitingKeys(): boolean {
    return this.awaitingKeys;
  }

  /// Joined, on a connection the browser still calls open. That can be a dead
  /// one: only `serverHasRead` says that something sent has arrived.
  get isConnected(): boolean {
    return this.joined && this.ws?.readyState === WebSocket.OPEN;
  }

  /// How long ago the server last sent anything, on whichever clock moved
  /// further: one of them stops while some machines sleep.
  get silentMs(): number {
    return Math.max(performance.now() - this.lastFrameAt, Date.now() - this.lastFrameWall);
  }

  /// Whether the server has read everything sent on this connection so far.
  ///
  /// A frame handed to a connection that has died without the browser
  /// noticing (a laptop that just woke) vanishes, and nothing says so. The
  /// server reads a connection's frames in order, so the PONG for a PING sent
  /// now proves it has read what went before. False when the connection drops
  /// first, or when no answer comes in the time an ack would be given. A
  /// server without heartbeats cannot be asked, and is taken at the socket's
  /// word, as every server was through 0.5.6.
  serverHasRead(): Promise<boolean> {
    if (!this.isConnected) return Promise.resolve(false);
    if (!this.heartbeat) return Promise.resolve(true);
    if (!this.sendPing()) return Promise.resolve(false);
    const ping = this.pings.sent;
    const sentAt = performance.now();
    return new Promise((done) => this.readWaiters.push({ ping, sentAt, done }));
  }

  private sendPing(): boolean {
    if (!this.rawSend(buildJsonFrame(FT.PING, this.opts.roomId, this.epoch, {}))) return false;
    this.pings.sent += 1;
    return true;
  }

  /// Answers everyone waiting on `serverHasRead` whom `which` picks.
  private settleReads(read: boolean, which: (w: { ping: number; sentAt: number }) => boolean = () => true): void {
    const due = this.readWaiters.filter(which);
    if (due.length === 0) return;
    this.readWaiters = this.readWaiters.filter((w) => !due.includes(w));
    for (const w of due) w.done(read);
  }

  /// Whether a document entry arrived under a key this tab did not hold yet
  /// since the last time this was asked, or since the last join (whose sync
  /// request covers it). Asking clears it.
  takeMissedAhead(): boolean {
    const missed = this.missedAhead;
    this.missedAhead = false;
    return missed;
  }

  /// Start encrypting under `epoch`, which the keyring now holds as current.
  /// A new key gets a new cipher, so its nonce stream starts fresh; a cipher
  /// is never rebuilt for a key it has already used, which would repeat nonces.
  adoptEpoch(epoch: number): void {
    const keys = this.opts.keyring.current;
    if (keys.epoch !== epoch || epoch === this.epoch) return;
    // Before JOIN_ACK the sender label is this session's public key, so receivers refuse
    // anything sent early; JOIN_ACK relabels it with bindPeerId.
    this.cipher = new FrameCipher(keys.contentKey, this.joined ? this.peerId : this.opts.identity.publicKeyRaw);
    this.epoch = epoch;
    this.switchedAt = performance.now();
    if (epoch === this.opts.keyring.rootEpoch) {
      this.rootSince = this.switchedAt;
      this.olderEnd = this.logKnown;
    }
    if (epoch >= this.roomEpoch) {
      this.roomEpoch = epoch;
      this.awaitingKeys = false;
    }
    void this.pump();
  }

  /// The header of a frame this member signs rather than seals: EPOCH_KEY
  /// and EVICT_COMMIT.
  frameHeader(frameType: number, epoch: number): Uint8Array {
    return encodeHeader({
      version: PROTOCOL_VERSION,
      frameType,
      roomId: this.opts.roomId,
      epoch,
      nonceSess: new Uint8Array(4),
      flags: 0,
    });
  }

  epochKeyHeader(epoch: number): Uint8Array {
    return this.frameHeader(FT.EPOCH_KEY, epoch);
  }

  /// Returns whether it went out.
  sendSigned(header: Uint8Array, body: Uint8Array): boolean {
    if (!this.joined) return false;
    return this.rawSend(concatBytes(header, body));
  }

  sendEpochKey(header: Uint8Array, body: Uint8Array): boolean {
    return this.sendSigned(header, body);
  }

  /// The room's link changed (amendment K): every later JOIN presents this.
  replaceAuthKey(next: Uint8Array): void {
    if (next !== this.opts.authKey) this.opts.authKey.fill(0);
    this.opts.authKey = next;
  }

  /// Drop this connection and join again, to be handed the room's keys as a
  /// newcomer. For a member that saw the room move to an epoch it cannot follow.
  reconnectNow(): void {
    // A removed tab stays stopped, and its page was already told it is
    // disconnected.
    if (this.removed) return;
    this.abandonConnection();
  }

  /// A live DOC_UPDATE under a root the room has left, once the overlap after
  /// the re-root has passed (amendment K). The person a re-root removed still
  /// holds the old root's keys, and a server that will not enforce the
  /// removal could relay what they write. Entries inside a sync response are
  /// read under whatever key they were written with, as before.
  private oldRootUpdate(frameEpoch: number, index: number | null): boolean {
    if (frameEpoch >= this.opts.keyring.rootEpoch || this.rootSince === null) return false;
    const overlap = this.opts.epochOverlapMs ?? EPOCH_OVERLAP_MS;
    if (performance.now() - this.rootSince < overlap) return false;
    const r = this.replay;
    if (r && index !== null && index >= r.next && index < r.end) {
      r.next = index + 1;
      return false;
    }
    return true;
  }

  private isStale(frameEpoch: number): boolean {
    // Only an epoch below the one this socket sends under can be stale. One above it is
    // live: the keyring has moved on and the adoption has not run yet.
    if (frameEpoch >= this.epoch) return false;
    const overlap = this.opts.epochOverlapMs ?? EPOCH_OVERLAP_MS;
    return !(frameEpoch === this.epoch - 1 && performance.now() - this.switchedAt < overlap);
  }

  async connect(): Promise<void> {
    if (this.closedByUs) return;
    const seq = ++this.connectSeq;
    const held = this.ticketToPresent();
    if (held) {
      const result = await this.presentHeldTicket(held);
      if (this.closedByUs || seq !== this.connectSeq) return;
      // The server is still starting, or stopping, or busy: a JOIN now could
      // only reach the stopping process or be refused, so try again later with
      // the ticket kept.
      if (result === "retry") {
        this.scheduleReconnect();
        return;
      }
    }
    const url = this.opts.url;
    if (url.startsWith("ws://") && !this.opts.insecureAllowed) {
      throw new Error("insecure ws:// refused; RUNA_ALLOW_INSECURE=1 required");
    }
    const ws = new WebSocket(url);
    this.ws = ws;
    ws.binaryType = "arraybuffer";
    this.joined = false;
    this.generation += 1;
    ws.onopen = () => {
      void this.sendJoin();
    };
    ws.onmessage = (ev) => {
      void this.handleMessage(new Uint8Array(ev.data as ArrayBuffer));
    };
    ws.onclose = (ev) => {
      if (this.ws === ws) this.connectionLost();
      const code = (ev as CloseEvent | undefined)?.code;
      if (code === 4003 || code === 4007 || code === 4008) this.events.onRefused?.(code);
      // Removed from the room: the ERROR before this close says so, but a
      // close that arrives alone means the same.
      if (code === 4014) {
        this.closedByUs = true;
        if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
        if (!this.removed) {
          this.removed = true;
          this.events.onError(4014);
        }
      }
      // Closed by a change of the room's way in that did not include this
      // tab. The session says so once, whichever of the two arrives.
      if (code === LEFT_OUT) {
        this.closedByUs = true;
        if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
        this.events.onError(LEFT_OUT);
      }
      // The server will not take this page any more: only a reload helps,
      // so it stops trying. The ERROR before this close says so too.
      if (code === RELOAD_REQUIRED) {
        this.closedByUs = true;
        if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
        if (!this.reloadAsked) {
          this.reloadAsked = true;
          this.events.onError(RELOAD_REQUIRED);
        }
      }
      this.events.onDisconnected();
      if (!this.closedByUs) this.scheduleReconnect();
    };
    ws.onerror = () => {};
  }

  /// Before joining with a restart ticket in hand, give the ticket to the
  /// server first. It answers 200 when the room is already back from a ticket
  /// of the same stop, 201 when it restored it or replaced one brought back
  /// from an older stop, and either way the JOIN that follows finds the room
  /// at its newest state. Anything else, a network error included, leaves
  /// the JOIN to go ahead as it always did, with the 4001 path behind it.
  private async presentHeldTicket(held: {
    ticket: string;
    at: number;
  }): Promise<"restored" | "retry" | "gone" | "name-taken" | "unreached"> {
    const present = this.opts.presentTicket;
    if (!present) return "unreached";
    let result: "restored" | "retry" | "gone" | "name-taken";
    try {
      result = await present(held.ticket);
    } catch {
      // Never reached a server: the JOIN goes ahead, as it always did.
      return "unreached";
    }
    if (result === "restored" && this.restartTicket === held) this.ticketPresented = true;
    return result;
  }

  /// The held ticket, when one should be presented before the next JOIN.
  /// Checked without awaiting, so a connect with nothing to present opens its
  /// socket at once, as it always did.
  private ticketToPresent(): { ticket: string; at: number } | null {
    const held = this.restartTicket;
    if (!held || !this.opts.presentTicket || this.ticketPresented) return null;
    // The server stops honouring a ticket ten minutes after it was issued.
    if (Date.now() - held.at > TICKET_PRESENT_MS) return null;
    return held;
  }

  private scheduleReconnect(): void {
    if (this.closedByUs || this.reconnectTimer) return;
    const jitterBytes = new Uint32Array(1);
    crypto.getRandomValues(jitterBytes);
    // `% 0` is NaN, and setTimeout(NaN) fires immediately: a hot reconnect
    // loop for any backoff under ~4 ms.
    const spread = Math.max(1, Math.floor(this.backoffMs * 0.3));
    const jitter = jitterBytes[0] % spread;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.backoffMs = Math.min(this.backoffMs * 2, this.maxBackoffMs);
      this.cipher = new FrameCipher(this.opts.keyring.current.contentKey, this.opts.identity.publicKeyRaw);
      this.epoch = this.opts.keyring.current.epoch;
      void this.connect().catch(() => this.scheduleReconnect());
    }, this.backoffMs + jitter);
  }

  /// Everything a connection held that dies with it. Queued updates survive:
  /// they are resent on the next connection.
  private connectionLost(): void {
    this.aliveNow();
    this.joined = false;
    this.replay = null;
    this.syncProbe = null;
    this.generation += 1;
    this.inflight = [];
    this.offerUntilPing = null;
    this.stopLiveness();
  }

  /// Give up on a connection that has stopped acknowledging, without waiting
  /// for the browser to agree that it is dead. Closing it asks for a closing
  /// handshake the other end will never answer, and browsers wait up to a
  /// minute for that before reporting the close, so its handlers are detached
  /// and the reconnect starts now.
  private abandonConnection(): void {
    const ws = this.ws;
    if (!ws) return;
    this.ws = null;
    ws.onopen = null;
    ws.onmessage = null;
    ws.onclose = null;
    ws.onerror = null;
    try {
      ws.close();
    } catch {
      /* already closing */
    }
    this.connectionLost();
    this.events.onDisconnected();
    this.scheduleReconnect();
  }

  /// Forget everything queued or half-received. For when the room is gone or
  /// being wiped: there is nowhere left to send it, and it is document text.
  private discardQueues(): void {
    for (const item of this.outbox) {
      item.wrapped.fill(0);
      for (const p of item.parts ?? []) p.fill(0);
    }
    const owed = this.owesRefused();
    this.outbox = [];
    this.inflight = [];
    this.endGap();
    if (owed) this.events.onUnsent?.(null);
    this.clearReassembly();
    this.stopLiveness();
  }

  /// The restart ticket held since the last process stopped, if no join has
  /// succeeded since.
  heldRestartTicket(): { ticket: string; at: number } | null {
    return this.restartTicket;
  }

  dropRestartTicket(): void {
    this.restartTicket = null;
  }

  /// Start again after the room was brought back on a new process: the join
  /// that found it missing stopped the retries, and nothing queued was
  /// discarded (amendment I).
  resume(): void {
    // A removed tab stays stopped.
    if (this.removed) return;
    const old = this.ws;
    if (old) {
      // The refused connection, closed or about to be. Its handlers must not
      // fire into the new one's state.
      this.ws = null;
      old.onopen = null;
      old.onmessage = null;
      old.onclose = null;
      old.onerror = null;
      try {
        old.close();
      } catch {
        /* already closed */
      }
    }
    this.closedByUs = false;
    this.backoffMs = 250;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.cipher = new FrameCipher(this.opts.keyring.current.contentKey, this.opts.identity.publicKeyRaw);
    this.epoch = this.opts.keyring.current.epoch;
    void this.connect().catch(() => this.scheduleReconnect());
  }

  /// Join again after `ms`, although the last join was refused for good: the
  /// room may come back (`Session.awaitRoom`). Unlike a socket stopped for
  /// good, this one goes on queueing what is typed meanwhile.
  retryIn(ms: number): void {
    if (this.removed) return;
    this.closedByUs = false;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    // Holding the timer's place is also what keeps the close that follows
    // the refusal from starting the usual, faster reconnects.
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (!this.closedByUs) this.resume();
    }, ms);
  }

  /// Replace everything queued with one update: this client's whole document,
  /// for a room whose log is new. It contains every queued update already, and
  /// the new log has none of what was sent to the old one.
  replaceBacklogWith(wrapped: Uint8Array): void {
    const owed = this.owesRefused();
    for (const item of this.outbox) {
      item.wrapped.fill(0);
      for (const p of item.parts ?? []) p.fill(0);
    }
    this.endGap();
    this.outbox = [{ wrapped, parts: null, acked: 0, sent: 0, refused: false, repair: owed }];
    this.inflight = [];
  }

  /// Stop retrying without tearing down keys, used when the server says the
  /// room is gone, where reconnecting can only ever fail again.
  stopReconnecting(): void {
    this.closedByUs = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.discardQueues();
    try {
      this.ws?.close();
    } catch {
      /* already closing */
    }
    this.ws = null;
  }

  close(): void {
    this.closedByUs = true;
    this.joined = false;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    this.discardQueues();
    this.ws?.close();
    this.ws = null;
    // Final teardown is the only point at which the auth key may be wiped.
    this.opts.authKey.fill(0);
  }

  /// Release this socket's handle on the content key during a wipe. The
  /// session clearing its own copy did not reach this one.
  ///
  /// Best-effort by nature: the cipher object keeps its own reference, and
  /// nulling that would leave every send path dereferencing null. What
  /// actually ends the key's life is the navigation to the tombstone that
  /// follows immediately: the keys are non-extractable `CryptoKey` handles,
  /// so they cannot leave the tab in the first place, and tearing down the
  /// realm takes them with it.
  dropKeys(): void {
    this.closedByUs = true;
    this.discardQueues();
    this.opts.keyring.wipe();
  }

  private async sendJoin(): Promise<void> {
    // Copy the key into the frame; the original must survive reconnects
    // (every reconnect re-runs the JOIN handshake). Zero the copy only.
    const keyCopy = this.opts.authKey.slice();
    const body = {
      auth_key: toB64(keyCopy),
      pubkey: toB64(this.opts.identity.publicKeyRaw),
      client_version: "runa/1.0",
      acks: true,
      indexed: true,
      heartbeat: true,
      kx_pubkey: toB64(this.opts.kx.publicKeyRaw),
      kx_sig: toB64(this.opts.kx.sig),
      // This page understands ERROR 4016 (reload required): a server that
      // will not take it any more can ask it to be reloaded.
      reload_notice: true,
    };
    keyCopy.fill(0);
    const frame = buildJsonFrame(FT.JOIN, this.opts.roomId, this.epoch, body);
    this.ws?.send(frame);
  }

  private async handleMessage(bytes: Uint8Array): Promise<void> {
    this.aliveNow();
    const parsed = parseFrame(bytes);
    if (!parsed) return;
    // HELD is not a sign of life: it stretches the deadlines of what is in
    // flight, each within its own bound (`deadlineFrom`), and counted here
    // it would let a server that answers nothing but HELD keep a page with
    // nothing in flight on its connection for good (final client review, M1).
    if (parsed.header.frameType !== FT.HELD) {
      this.lastFrameAt = performance.now();
      this.lastFrameWall = Date.now();
    }
    const { header } = parsed;
    if (header.version !== PROTOCOL_VERSION) {
      this.events.onError(4005);
      return;
    }
    // Server-authored event frames carry epoch 0 by construction, so they
    // must be exempt from the staleness check or every one of them would be
    // dropped the moment the room's epoch advanced.
    const isServerEvent =
      header.frameType === FT.JOIN_ACK ||
      header.frameType === FT.ERROR ||
      header.frameType === FT.PEER_JOIN ||
      header.frameType === FT.PEER_LEAVE ||
      header.frameType === FT.PURGE ||
      header.frameType === FT.TTL_EXTEND ||
      header.frameType === FT.DOC_ACK ||
      header.frameType === FT.RESTART_NOTICE ||
      header.frameType === FT.RESTART_TICKET ||
      header.frameType === FT.PONG ||
      header.frameType === FT.HELD;
    // Presence and shred traffic is live-only, so a copy from before the
    // overlap is stale and said so. Stored entries are not checked here: a
    // replayed log spans epochs, and each is read under its own key below.
    const liveOnly =
      header.frameType === FT.AWARENESS ||
      header.frameType === FT.SHRED_REQUEST ||
      header.frameType === FT.SHRED_VOTE ||
      header.frameType === FT.SHRED_CANCEL ||
      header.frameType === FT.EVICT_REQUEST ||
      header.frameType === FT.EVICT_VOTE ||
      header.frameType === FT.EVICT_CANCEL;
    if (!isServerEvent && liveOnly && this.opts.keyring.has(header.epoch) && this.isStale(header.epoch)) {
      this.events.onEpochStale(header.epoch);
      return;
    }
    if (header.frameType === FT.JOIN_ACK) {
      // Exactly one JOIN_ACK per connection. A relay that replays it could
      // otherwise rewind this connection's nonce stream, and nonce reuse
      // under a shared AES-GCM key hands the relay the plaintext.
      if (this.joined) return;
      let ack: JoinAck;
      try {
        ack = JSON.parse(textDecoder.decode(parsed.body)) as JoinAck;
      } catch {
        return;
      }
      this.aliveNow();
      this.joined = true;
      // The ticket is done with once the room has come back, which a new log
      // says (amendment I). A JOIN_ACK with the log the ticket was issued
      // under is the stopping process still answering (audit H1): keeping the
      // ticket is what lets the member bring the room back on the next one.
      // A server that sends no log id is treated as before.
      const sameLog =
        this.restartTicket !== null && ack.log_id !== undefined && ack.log_id === this.restartTicket.logId;
      if (!sameLog) this.restartTicket = null;
      this.joinedLogId = ack.log_id;
      this.replay = null;
      this.joinLogLen = typeof ack.log_len === "number" && Number.isSafeInteger(ack.log_len) && ack.log_len >= 0 ? ack.log_len : 0;
      // Ahead of this member: a member must hand it the key. Behind: the
      // server has lost track of the room's rotations, and sending under an
      // older key would hand new writing to whoever left. Either way, hold.
      // A keyring nothing has moved holds the root its link opens, which is
      // the epoch the room names as its root (amendment K). Nothing has been
      // sealed under it yet, so relabelling it here changes no frame.
      if (typeof ack.root_epoch === "number" && this.opts.keyring.relabelRoot(ack.root_epoch)) {
        this.epoch = this.opts.keyring.current.epoch;
      }
      this.roomEpoch = typeof ack.epoch === "number" ? ack.epoch : 0;
      // Compared with the epoch the cipher sends under, not the keyring's: a
      // keyring that advanced before adoptEpoch ran must not send under a key
      // the room has left.
      this.awaitingKeys = this.roomEpoch !== this.epoch;
      // The AEAD sender component must be the server-assigned 16-byte peer id
      // (what receivers read from the envelope), not our public key. Re-label
      // in place: the nonce stream must never restart.
      this.peerId = fromB64(ack.peer_id);
      this.cipher.bindPeerId(this.peerId);
      // A successful join is what ends a run of failed attempts. The backoff
      // used to only ever grow, so a session that had reconnected a handful
      // of times waited fifteen seconds on every reconnect after that.
      this.backoffMs = 250;
      this.acksEnabled = ack.acks === true;
      this.indexed = ack.indexed === true;
      this.heartbeat = ack.heartbeat === true;
      this.limits = limitsFrom(ack.limits);
      this.bucket = { frames: this.limits.framesPerSec, bytes: this.limits.bytesPerSec, at: performance.now() };
      // A split update goes out whole again, every part, acknowledged or not.
      // Receivers may have given up what they had of it (REASSEMBLY_STALE_MS)
      // and counted those entries, and a snapshot may have covered them, so
      // completing it must not depend on parts sent before. Through 0.5.5
      // only the unacknowledged parts went out, which could never complete
      // once receivers had dropped the rest. Receivers that still hold the
      // earlier parts ignore the copies.
      for (const item of this.outbox) {
        if (item.parts) {
          item.sent = 0;
          item.acked = 0;
          item.partAt = undefined;
          item.firstAt = undefined;
          item.again = false;
        } else {
          item.sent = item.acked;
        }
      }
      // Half-received updates from a log that has been replaced (a room
      // brought back after a restart) carry that log's indexes, which must
      // never be counted against the new one.
      if (ack.log_id !== undefined) {
        if (this.reassemblyLog !== null && ack.log_id !== this.reassemblyLog) this.clearReassembly();
        this.reassemblyLog = ack.log_id;
      }
      // The sync request every join sends covers whatever was missed before,
      // and resumes from the watermark, which is below every message not
      // yet counted.
      this.missedAhead = false;
      this.askFrom = null;
      this.compactOutbox();
      if (this.acksEnabled || this.heartbeat) this.startLiveness();
      this.events.onJoinAck(ack);
      void this.pump();
      return;
    }
    if (header.frameType === FT.DOC_ACK) {
      this.handleAck(parsed.body);
      return;
    }
    if (header.frameType === FT.HELD) {
      this.lastHeldAt = performance.now();
      return;
    }
    if (header.frameType === FT.RESTART_NOTICE) {
      try {
        const { in_secs, handover } = JSON.parse(textDecoder.decode(parsed.body)) as {
          in_secs: unknown;
          handover?: unknown;
        };
        if (typeof in_secs === "number" && Number.isFinite(in_secs) && in_secs >= 0) {
          this.events.onRestartNotice?.(Math.min(in_secs, 3600), handover === true);
        }
      } catch {
        return;
      }
      return;
    }
    if (header.frameType === FT.RESTART_TICKET) {
      try {
        const { ticket } = JSON.parse(textDecoder.decode(parsed.body)) as { ticket: unknown };
        if (typeof ticket === "string" && ticket.length > 0 && ticket.length <= 64 * 1024) {
          this.restartTicket = { ticket, at: Date.now(), logId: this.joinedLogId };
          this.ticketPresented = false;
          this.events.onRestartTicket?.(ticket);
        }
      } catch {
        return;
      }
      return;
    }
    if (header.frameType === FT.PONG) {
      this.pingSentAt = null;
      if (this.pings.answered < this.pings.sent) this.pings.answered += 1;
      if (this.offerUntilPing !== null && this.pings.answered >= this.offerUntilPing) this.offerUntilPing = null;
      this.settleReads(true, (w) => w.ping <= this.pings.answered);
      try {
        const body = JSON.parse(textDecoder.decode(parsed.body)) as { roster: unknown; older_root?: unknown };
        if (Array.isArray(body.roster)) this.events.onRoster?.(body.roster as WireRoster);
        if (typeof body.older_root === "boolean") this.events.onOlderRoot?.(body.older_root);
      } catch {
        return;
      }
      return;
    }
    if (header.frameType === FT.ERROR) {
      let code = 4005;
      try {
        ({ code } = JSON.parse(textDecoder.decode(parsed.body)) as { code: number });
      } catch {
        /* malformed error frame: treat as a protocol error */
      }
      if (code === 4006) {
        // A frame of ours was refused for its epoch. Joining again resends everything not yet stored, and
        // waits for a handover if the room has moved on (amendment J).
        this.abandonConnection();
        return;
      }
      // The answer to a snapshot this tab offered (`sendSnapshot`), and the
      // PONG that follows says where that leaves the room.
      if (code === 4005 && this.offerUntilPing !== null) {
        this.offerWasRefused = true;
        return;
      }
      // 4001 covers "wrong key" and "no such room": both are terminal. Left
      // to reconnect, a purged room turned every open tab into a client that
      // hammered the server every 15 seconds indefinitely.
      if (code === 4001 || code === 4010 || code === 4011 || code === 4014 || code === LEFT_OUT || code === RELOAD_REQUIRED) {
        this.closedByUs = true;
        if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      if (code === 4014) {
        if (this.removed) return;
        this.removed = true;
      }
      if (code === RELOAD_REQUIRED) {
        if (this.reloadAsked) return;
        this.reloadAsked = true;
      }
      this.events.onError(code);
      return;
    }
    if (header.frameType === FT.TTL_EXTEND) {
      try {
        const j = JSON.parse(textDecoder.decode(parsed.body)) as Record<string, unknown>;
        const secs = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : null);
        // The server clamps extensions at a ceiling, so re-anchor on the
        // value it computed rather than adding our own request locally. A
        // server that predates `remaining_secs` sent only the total, which
        // for an idle room is the window and for an absolute one errs late.
        const remaining = secs(j.remaining_secs) ?? secs(j.effective_secs);
        if (remaining === null) return;
        // `add_secs` is the amount asked for. Through 0.5.5 the total
        // lifetime was passed here, so a half-hour extension of a day-long
        // room read "EXTENDED +1470m".
        this.events.onTtlExtended(
          remaining,
          secs(j.add_secs) ?? 0,
          typeof j.added_by === "string" ? j.added_by : "",
          typeof j.kind === "string" ? j.kind : undefined,
        );
      } catch {
        return;
      }
      return;
    }
    if (header.frameType === FT.PURGE) {
      try {
        const { reason } = JSON.parse(textDecoder.decode(parsed.body)) as { reason: string };
        this.closedByUs = true;
        if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
        // The room is over, which is all an ack still waiting to be read
        // could have asked for.
        this.settleReads(true);
        this.events.onPurge(reason);
      } catch {
        return;
      }
      return;
    }
    if (header.frameType === FT.PEER_JOIN) {
      try {
        const j = JSON.parse(textDecoder.decode(parsed.body)) as {
          peer_id: string;
          pubkey?: string;
          joined_at_seq: number;
          kx_pubkey?: string | null;
          kx_sig?: string | null;
        };
        this.events.onPeerJoin({
          peerId: fromB64(j.peer_id),
          pubkey: j.pubkey ? fromB64(j.pubkey) : undefined,
          joinedAtSeq: j.joined_at_seq,
          kxPub: j.kx_pubkey ? fromB64(j.kx_pubkey) : undefined,
          kxSig: j.kx_sig ? fromB64(j.kx_sig) : undefined,
        });
      } catch {
        return;
      }
      return;
    }
    if (header.frameType === FT.PEER_LEAVE) {
      try {
        const j = JSON.parse(textDecoder.decode(parsed.body)) as { peer_id: string; reason?: number };
        this.events.onPeerLeave(fromB64(j.peer_id), j.reason);
      } catch {
        return;
      }
      return;
    }

    let env: EnvelopedFrame | null;
    try {
      env = stripEnvelope(bytes);
    } catch {
      return;
    }
    if (!env) return;
    const { senderId } = env;

    if (header.frameType === FT.EPOCH_KEY) {
      this.events.onEpochKey?.(bytes.slice(0, HEADER_LEN), header.epoch, senderId, env.body);
      return;
    }
    if (header.frameType === FT.EVICT_COMMIT) {
      this.events.onEvictCommit?.(bytes.slice(0, HEADER_LEN), header.epoch, senderId, env.body);
      return;
    }
    // An epoch this member holds no key for is read from the log later, once
    // a member hands the key over; it is not counted as taken meanwhile.
    // "Later" has to be asked for: a live entry under a key that is still on
    // its way is marked here, and the session asks for the log again once the
    // key is in (`takeMissedAhead`). Through 0.5.5 nothing asked, so an edit
    // that overtook the step it was written under stayed missing until a
    // reconnect or a divergence repair, and held the watermark meanwhile.
    const key = this.opts.keyring.keyFor(header.epoch);
    if (!key) {
      if (
        (header.frameType === FT.DOC_UPDATE || header.frameType === FT.SNAPSHOT) &&
        header.epoch > this.opts.keyring.current.epoch
      ) {
        this.missedAhead = true;
      }
      // Older than the root this tab knows the room by: it opened the room
      // with a link that came after it, and no key it will be handed opens it.
      if (header.epoch < this.opts.keyring.rootEpoch && env.body.length >= 8) {
        const n = Number(snapshotCoversOf(env.body));
        if (header.frameType === FT.SNAPSHOT) this.events.onSealedBeforeRoot?.(n);
        else if (header.frameType === FT.DOC_UPDATE && this.indexed) this.events.onSealedBeforeRoot?.(n + 1);
      }
      return;
    }

    switch (header.frameType) {
      case FT.DOC_UPDATE: {
        // Against a server sending indexes, the entry's log index sits
        // between the sender envelope and the body (amendment H).
        let index: number | null = null;
        let body = env.body;
        if (this.indexed) {
          if (body.length < 8) return;
          const i = new DataView(body.buffer, body.byteOffset, 8).getBigUint64(0, false);
          if (i > BigInt(Number.MAX_SAFE_INTEGER)) return;
          index = Number(i);
          body = body.slice(8);
          this.noteRelayedIndex(index);
          this.noteLogEntry(index, header.epoch);
        }
        if (this.oldRootUpdate(header.epoch, index)) return;
        let taken: number[];
        try {
          const pt = await decryptEnvelope(key, bytes.slice(0, HEADER_LEN), senderId, body);
          const accepted = this.acceptPlaintext(pt, index, senderId);
          if (accepted.whole) this.events.onDocUpdate(senderId, accepted.whole);
          if (accepted.uncovered) this.events.onUncoveredText?.();
          taken = accepted.taken;
        } catch {
          // Nothing will ever read this entry, here or anywhere: it can be
          // covered without losing anything, and must not hold back every
          // snapshot after it.
          taken = index === null ? [] : [index];
        }
        if (taken.length) this.events.onEntriesTaken?.(taken);
        if (header.epoch < this.opts.keyring.rootEpoch) this.events.onOlderRootEntry?.();
        return;
      }
      case FT.SNAPSHOT: {
        if (env.body.length < 8) return;
        const covers = snapshotCoversOf(env.body);
        try {
          const pt = await decryptEnvelope(
            key,
            bytes.slice(0, HEADER_LEN),
            senderId,
            env.body.slice(8),
            snapshotCoversOf(env.body),
          );
          this.events.onSnapshot(senderId, covers, pt, header.epoch);
          this.snapshotCovered(covers);
        } catch {
          return;
        }
        return;
      }
      case FT.AWARENESS: {
        try {
          const pt = await decryptEnvelope(
            key,
            bytes.slice(0, HEADER_LEN),
            senderId,
            env.body,
          );
          this.events.onAwareness(senderId, pt);
          this.events.onOpened?.(senderId, header.epoch);
        } catch {
          return;
        }
        return;
      }
      case FT.SHRED_REQUEST:
      case FT.SHRED_VOTE:
      case FT.SHRED_CANCEL: {
        try {
          const pt = await decryptEnvelope(
            key,
            bytes.slice(0, HEADER_LEN),
            senderId,
            env.body,
          );
          this.events.onShredFrame(header.frameType, senderId, pt);
        } catch {
          return;
        }
        return;
      }
      case FT.EVICT_REQUEST:
      case FT.EVICT_VOTE:
      case FT.EVICT_CANCEL: {
        try {
          const pt = await decryptEnvelope(key, bytes.slice(0, HEADER_LEN), senderId, env.body);
          this.events.onEvictFrame?.(header.frameType, senderId, pt);
        } catch {
          return;
        }
        return;
      }
      default:
        return;
    }
  }

  private handleAck(body: Uint8Array): void {
    let parsed: { ok?: unknown; index?: unknown; epoch?: unknown };
    try {
      parsed = JSON.parse(textDecoder.decode(body)) as { ok?: unknown; index?: unknown; epoch?: unknown };
    } catch {
      return;
    }
    const ok = parsed.ok === true;
    if (!ok && typeof parsed.epoch === "number") {
      // Refused for its epoch, not because the log is full. See ERROR 4006.
      this.abandonConnection();
      return;
    }
    // An ack answers a frame of ours. Through 0.5.6 one that answered
    // nothing still had its index counted as taken, so a server could move
    // this page's place in the log past entries it had never sent, and the
    // next sync, or a snapshot from here, would have left them out.
    const entry = this.inflight.shift();
    if (!entry) return;
    const index = parsed.index;
    // Our own update is in our own document already, so its entry is taken
    // in the moment the server says where it went.
    if (ok && this.indexed && typeof index === "number") {
      if (Number.isSafeInteger(index)) this.noteLogEntry(index, entry.epoch);
      this.events.onEntriesTaken?.([index]);
    }
    if (ok && entry.epoch < this.opts.keyring.rootEpoch) this.events.onOlderRootEntry?.();
    if (this.inflight[0]) this.inflight[0].oldestAt = performance.now();
    const { item } = entry;
    if (item.refused) return;
    if (ok && item.parts && item.acked >= 0 && typeof index === "number") item.firstAt = Math.min(item.firstAt ?? index, index);
    if (!ok) {
      // The log is full. Sending it again now cannot help.
      this.noteRefusal(item);
      return;
    }
    item.acked += 1;
    this.events.onUpdatesStored?.(1);
    if (item.acked >= this.framesFor(item).length && !item.again) {
      this.removeFromOutbox(item);
      if (item.repair) this.repairStored();
    }
  }

  /// Whether the log has refused something it still does not have: held back
  /// (`gap`), or on its way again in a queued update.
  private owesRefused(): boolean {
    return this.gap || this.outbox.some((i) => i.repair);
  }

  /// An update that carries what the log refused is stored. That settles only
  /// what was refused before it was built. Merging and splitting reorder the
  /// queue, so something the log refused since may have been ahead of it, and
  /// then the gap stays, with everything noted, until the next one is stored.
  private repairStored(): void {
    if (this.owesRefused()) return;
    this.endGap();
    this.events.onUnsent?.(null);
  }

  /// The log refused `item`. It may have room again later: someone else's
  /// room gave some back, a snapshot compacted this one, or what was too large
  /// was deleted. Until then nothing of ours is sent, since the others could
  /// not apply it. Through 0.5.6 the refused update was dropped and later
  /// ones were sent on top of it: the log took them, no other tab could read
  /// them, and nothing this tab wrote reached anyone again.
  private noteRefusal(item: Pending): void {
    item.refused = true;
    this.removeFromOutbox(item);
    const refused = this.opts.refusedUpdates;
    if (!refused) return;
    refused.note(item.wrapped);
    // Never sent, and built on it. What has gone out in part goes on: its
    // parts in the log are of use only once the rest is there.
    for (const i of this.outbox) {
      if (i.sent !== 0 || i.acked !== 0) continue;
      i.refused = true;
      refused.note(i.wrapped);
    }
    this.outbox = this.outbox.filter((i) => !i.refused);
    if (item.parts) {
      const s = this.splitRefusals;
      this.splitRefusals = { count: s.count + 1, at: performance.now(), smallest: Math.min(s.smallest, item.wrapped.length) };
    }
    this.gapIsLarge = item.parts !== null || (this.gap && this.gapIsLarge);
    this.gap = true;
    // After a split one the next look is soon, since it only sends what has
    // become much smaller or has waited its turn (`splitRepairDue`).
    this.armRepair(item.parts === null);
    this.events.onUnsent?.(this.gapIsLarge ? "too-large" : "trying");
  }

  /// `backOff` when the log has just refused something. A check that could
  /// not send comes back after the first wait. Spread a little, so the tabs of
  /// a full room do not all try at once.
  private armRepair(backOff: boolean): void {
    if (this.repairTimer) return;
    const first = this.opts.repairMs ?? REPAIR_MS;
    const wait = backOff ? this.repairWaitMs || first : first;
    if (backOff) this.repairWaitMs = Math.min(wait * 2, REPAIR_MAX_MS);
    const spread = (crypto.getRandomValues(new Uint32Array(1))[0] % 1000) / 5000;
    this.repairTimer = setTimeout(() => {
      this.repairTimer = null;
      this.tryRepair();
    }, wait * (1 + spread));
  }

  /// Queue everything the log refused, as the document has it now. It goes
  /// out like any edit, on the Steady tick if that is on and under whatever
  /// key the room has by then. At most one is out at a time, and the timer is
  /// never cut short by a reconnect, so a server that refuses everything gets
  /// one frame every ten seconds at first and every two minutes soon after.
  private tryRepair(): void {
    const refused = this.opts.refusedUpdates;
    if (!this.gap || !refused) return;
    // What went out before has to be answered first, so that once this one is
    // taken nothing refused is outstanding.
    if (this.closedByUs || !this.canSendDocuments() || this.outbox.length > 0 || this.inflight.length > 0) {
      this.armRepair(false);
      return;
    }
    // Too large the last time and unchanged since: not worth building again.
    const known = this.wroteInGap ? 0 : this.tooLargeBytes;
    let wrapped: Uint8Array | null = null;
    if (known === 0 || this.splitRepairDue(known)) wrapped = refused.asOne(this.steadyMin ?? 0);
    if (!wrapped || (wrapped.length + DOC_FRAME_OVERHEAD > this.limits.maxFrameBytes && !this.splitRepairDue(wrapped.length))) {
      if (wrapped) this.tooLargeBytes = wrapped.length;
      this.wroteInGap = false;
      this.events.onUnsent?.("too-large");
      // Nothing was sent, so this may look again soon: whoever takes out what
      // was too large should not wait minutes for the rest to arrive.
      this.armRepair(false);
      return;
    }
    this.gap = false;
    this.wroteInGap = false;
    this.tooLargeBytes = 0;
    this.outbox.push({ wrapped, parts: null, acked: 0, sent: 0, refused: false, repair: true });
    void this.pump();
  }

  /// Whether what the log refused may go out in parts again (SPLIT_REPAIR_MS).
  private splitRepairDue(bytes: number): boolean {
    const s = this.splitRefusals;
    if (s.count === 0 || bytes <= s.smallest / 2) return true;
    const wait = (this.opts.splitRepairMs ?? SPLIT_REPAIR_MS) * Math.min(2 ** (s.count - 1), SPLIT_REPAIR_MAX_TIMES);
    return performance.now() - s.at >= wait;
  }

  private endGap(): void {
    this.gap = false;
    if (this.repairTimer) clearTimeout(this.repairTimer);
    this.repairTimer = null;
    this.repairWaitMs = 0;
    this.wroteInGap = false;
    this.tooLargeBytes = 0;
    this.splitRefusals = { count: 0, at: 0, smallest: Infinity };
    this.opts.refusedUpdates?.clear();
  }

  /// Receive one DOC_UPDATE plaintext, with its log index when the server
  /// sends them. Returns a whole update to apply, or null while a split one is
  /// still arriving, and the log indexes that are taken in once it is applied.
  ///
  /// An incomplete split update holds back its indexes, and so the watermark
  /// at its first part, until it completes, or until it has lapsed twice and
  /// its entries are counted (`lapse`).
  private acceptPlaintext(
    pt: Uint8Array,
    index: number | null,
    sender: Uint8Array,
  ): { whole: Uint8Array | null; taken: number[]; uncovered?: boolean } {
    const own = index === null ? [] : [index];
    if (!isPart(pt)) return { whole: pt, taken: own };
    const part = readPart(pt);
    if (!part) return { whole: null, taken: own };
    // A message is its sender's: parts are put together per (sender, id).
    // Through 0.5.5 the id alone named it, so a member who had read part 0 of
    // someone's update could send a part of their own under its id, or a
    // whole fake message first, and every receiver assembled garbage or
    // ignored the real parts. A sender that reconnects has a new peer id and
    // sends every part again from the new one, so nothing honest spans two.
    const from = hex(sender);
    const key = `${from}:${part.id}`;
    if (this.completedPartsSet.has(key)) return { whole: null, taken: own };
    // An entry already counted for a message this page gave up is not news:
    // every replay brings it again. Through ac8dce8 it started the message
    // again and asked for the log, so a member could keep every page
    // replaying with a burst of parts.
    const gaveUp = this.givenUp.get(key);
    if (gaveUp?.counted && index !== null && gaveUp.counted.has(index)) return { whole: null, taken: own };
    this.pruneReassembly();
    let group = this.reassembly.get(key);
    if (group && group.total !== part.total) return { whole: null, taken: own };
    if (!group) {
      group = {
        sender: from,
        total: part.total,
        parts: new Array(part.total),
        have: 0,
        bytes: part.total * REASSEMBLY_SLOT_BYTES,
        at: this.aliveNow(),
        struck: false,
        indexes: [],
        unread: new Set(),
        uncovered: false,
      };
      this.reassemblyBytes += group.bytes;
      // A part of a message this page gave up starts it again, already
      // struck once. One not yet counted takes over its entries (the ask
      // that lapse sent is what brings the rest). One counted asks once more
      // at most, from the lowest index it has not counted: a sender that
      // stalled sends every part again anyway (SPLIT_RESTART_GAP_MS).
      if (gaveUp) {
        group.struck = true;
        if (gaveUp.counted) {
          if (!gaveUp.reasked && index !== null) {
            gaveUp.reasked = true;
            this.askFor(index);
          }
        } else {
          this.givenUp.delete(key);
          group.indexes.push(...gaveUp.indexes);
          group.unread = new Set(gaveUp.indexes);
        }
      }
      this.reassembly.set(key, group);
    }
    // A part read again (a replay, or a restarted round) arrives at an index
    // already held or at a new one; each entry is listed once.
    for (const i of own) {
      if (!group.indexes.includes(i)) group.indexes.push(i);
      group.unread.delete(i);
    }
    // Any part keeps it alive, one already held too: a sender starting again
    // from its first part (SPLIT_RESTART_GAP_MS) resends parts this one has,
    // and the group must not lapse while they arrive.
    group.at = this.aliveNow();
    if (group.parts[part.index]) return { whole: null, taken: [] };
    group.parts[part.index] = part.data;
    group.have += 1;
    group.bytes += part.data.length;
    this.reassemblyBytes += part.data.length;
    if (group.have < group.total) {
      this.enforceReassemblyBounds(key);
      return { whole: null, taken: [] };
    }
    this.dropGroup(key, group);
    this.completedParts.push(key);
    this.completedPartsSet.add(key);
    while (this.completedParts.length > COMPLETED_PARTS_REMEMBERED) {
      this.completedPartsSet.delete(this.completedParts.shift() as string);
    }
    return { whole: concatBytes(...(group.parts as Uint8Array[])), taken: group.indexes, uncovered: group.uncovered };
  }

  private noteLogEntry(index: number, epoch: number): void {
    this.logKnown = Math.max(this.logKnown, index + 1);
    if (epoch < this.opts.keyring.rootEpoch) this.olderEnd = Math.max(this.olderEnd, index + 1);
  }

  /// One past the last entry sealed before the room's root, as far as this
  /// page knows: a snapshot covering less leaves the new link without text.
  get olderRootEnd(): number {
    return this.olderEnd;
  }

  /// A split update that never completes holds the watermark at its first
  /// part, and with it the snapshot the new link needs. Someone who closes the
  /// tab in the middle of a large paste leaves one, and one part sent again
  /// every minute or two kept it from lapsing for good (review C, RC-1).
  ///
  /// So OLDER_SPLIT_MS after the re-root its entries below `olderEnd` are
  /// counted, whoever goes on sending parts of it. Two things keep that from
  /// losing text. Nothing is counted until this page has read every entry up
  /// to `olderEnd` and still holds each part among them, so what is
  /// incomplete here is incomplete in the log. And the parts are kept: if the
  /// rest comes after all, the update is applied as usual, and the session
  /// then has a snapshot made that holds it (`onUncoveredText`), since the
  /// one before left it out.
  ///
  /// `taken` says whether an entry is in the document already.
  endOlderSplits(watermark: number, taken: (index: number) => boolean): void {
    if (this.rootSince === null || performance.now() - this.rootSince < OLDER_SPLIT_MS) return;
    if (!this.indexed || !this.joined || watermark >= this.olderEnd || !this.mayCount()) return;
    const held = new Set<number>();
    for (const g of this.reassembly.values()) {
      // What lies below the watermark has been covered, and is not coming.
      if ([...g.unread].some((i) => i >= watermark)) continue;
      for (const i of g.indexes) held.add(i);
    }
    const counted: number[] = [];
    for (let i = watermark; i < this.olderEnd; i++) {
      if (taken(i)) continue;
      if (!held.has(i)) {
        this.askFor(i);
        return;
      }
      counted.push(i);
    }
    for (const g of this.reassembly.values()) {
      const rest = g.indexes.filter((i) => i >= this.olderEnd);
      if (rest.length === g.indexes.length) continue;
      g.indexes = rest;
      g.uncovered = true;
    }
    this.events.onEntriesTaken?.(counted);
  }

  private dropGroup(id: string, group: Group): void {
    this.reassembly.delete(id);
    this.reassemblyBytes -= group.bytes;
  }

  /// The awake clock: milliseconds this page has spent joined and looking,
  /// for timing out half-received messages. Each look adds the time since
  /// the one before, on whichever of performance.now() and Date.now() moved
  /// further, but only when this page was joined at the earlier look and the
  /// two looks are at most ALIVE_GAP_MS apart. A page frozen, asleep or
  /// offline across a gap has not been waiting for parts it could receive,
  /// and through the first H2 fix it counted that time and gave messages up
  /// that were complete in the log.
  private aliveNow(): number {
    const perf = performance.now();
    const wall = Date.now();
    const a = this.alive;
    if (a.on) {
      const d = Math.max(perf - a.perf, wall - a.wall);
      if (d > 0 && d <= ALIVE_GAP_MS) a.ms += d;
    }
    a.perf = perf;
    a.wall = wall;
    a.on = this.joined;
    return a.ms;
  }

  /// Ask for the log again from `index`, at most every REASK_MIN_MS, from
  /// the lowest index wanted meanwhile. Offline, the next join's sync request
  /// covers it: it resumes from the watermark, which is below every message
  /// not yet counted.
  private askFor(index: number): void {
    if (!this.indexed) return;
    this.askFrom = this.askFrom === null ? index : Math.min(this.askFrom, index);
    this.flushAsk();
  }

  private flushAsk(): void {
    if (this.askFrom === null || !this.joined) return;
    const now = this.aliveNow();
    if (now - this.askedAt < REASK_MIN_MS) return;
    this.askTimes = this.askTimes.filter((t) => now - t < REASK_WINDOW_MS);
    if (this.askTimes.length >= REASK_BUDGET) return;
    this.askTimes.push(now);
    this.askedAt = now;
    const from = this.askFrom;
    this.askFrom = null;
    this.sendSyncRequest(from);
  }

  /// Whether a lapsed message may be counted now. Not while this page is
  /// waiting for a key, or has dropped an entry under a key it does not hold
  /// yet: the rest of the message may be in what it could not read.
  private mayCount(): boolean {
    return !this.awaitingKeys && !this.missedAhead;
  }

  /// A split update stopped arriving, or a bound pushed it out. The first
  /// time, its entries stay uncounted and the log is asked for again from
  /// its first part; the replay brings whatever of it the log holds, which
  /// starts it again, struck. Its entries are counted as taken only when a
  /// struck one lapses again, or when the server answered an ask from at or
  /// below its first part and none of it came back. Asks the server never
  /// answered (it drops a sync request while a replay is running) count for
  /// nothing.
  ///
  /// Counting then cannot lose text the page could have had: the log has
  /// been read again from its first part, and what it held of the message
  /// was not enough. The rest can only come from the sender, which keeps the
  /// update until every part is stored, and sends every part again on a new
  /// connection and after its parts stall (SPLIT_RESTART_GAP_MS).
  private lapse(key: string, group: Group): void {
    this.dropGroup(key, group);
    for (const p of group.parts) p?.fill(0);
    if (!this.indexed || group.indexes.length === 0) return;
    const first = Math.min(...group.indexes);
    const known = this.givenUp.get(key);
    if (group.struck && this.mayCount()) {
      this.events.onEntriesTaken?.(group.indexes);
      const counted = known?.counted ?? new Set<number>();
      for (const i of group.indexes) counted.add(i);
      this.remember(key, {
        sender: group.sender,
        first: Math.min(first, known?.first ?? first),
        indexes: [],
        counted,
        at: this.aliveNow(),
        served: false,
        reasked: known?.reasked ?? false,
      });
      return;
    }
    if (known?.counted) {
      // A message already counted, started again by a part at a new index
      // and gone quiet: it is not asked for again.
      known.indexes.push(...group.indexes);
      known.at = this.aliveNow();
      return;
    }
    this.remember(key, { sender: group.sender, first, indexes: group.indexes, counted: null, at: this.aliveNow(), served: false, reasked: false });
    this.askFor(first);
  }

  private remember(key: string, g: GivenUp): void {
    this.givenUp.delete(key);
    this.givenUp.set(key, g);
    while (this.givenUp.size > GIVEN_UP_REMEMBERED) {
      // Counted ones go first, oldest first. Then the oldest of the sender
      // with the most, counted now: only a flood of lapsed messages gets
      // here, and the flood's own sender holds the most.
      let victim: [string, GivenUp] | null = null;
      for (const e of this.givenUp) {
        if (e[1].counted) {
          victim = e;
          break;
        }
      }
      // A counted one may still hold entries waiting to be counted: they are
      // counted now rather than forgotten.
      if (victim && victim[1].indexes.length) this.events.onEntriesTaken?.(victim[1].indexes);
      if (!victim) {
        const load = new Map<string, number>();
        for (const r of this.givenUp.values()) load.set(r.sender, (load.get(r.sender) ?? 0) + 1);
        for (const e of this.givenUp) if (!victim || load.get(e[1].sender)! > load.get(victim[1].sender)!) victim = e;
        if (victim && victim[1].indexes.length) this.events.onEntriesTaken?.(victim[1].indexes);
      }
      this.givenUp.delete(victim![0]);
    }
  }

  /// Called with the index of every relayed DOC_UPDATE before it is opened.
  /// An entry in [from, upTo] of the last sync request is the server's
  /// replay (the log already held it when it was asked, so it is not live),
  /// and it has read the log again as far as that entry: every message given
  /// up whose entries all lie between `from` and it has been answered, as
  /// long as some entry at or below the message's first has come back since
  /// the ask. That last part tells this request's replay from one already
  /// running from a higher index, which the server kept while it dropped
  /// this request; through c535e6a the running replay answered for it. Only
  /// replayed DOC_UPDATEs are evidence. A replayed snapshot looks exactly like
  /// the elected member's snapshot relayed live (the server marks neither),
  /// so a snapshot answers nothing; one that covers a message's entries moves
  /// the watermark past them anyway. Through 8696cda any snapshot, and the
  /// first entry of a replay, answered every message at once.
  private noteRelayedIndex(index: number): void {
    const p = this.syncProbe;
    if (p && index >= p.from && index <= p.upTo) {
      p.lowest = Math.min(p.lowest, index);
      for (const r of this.givenUp.values()) {
        if (r.counted || r.served || r.first < p.from || p.lowest > r.first) continue;
        if (Math.max(...r.indexes) <= index) r.served = true;
      }
      if (index >= p.upTo) this.syncProbe = null;
    }
    if (index > this.maxSeenIndex) this.maxSeenIndex = index;
  }

  /// A snapshot covering everything below `covers` came in. A message given
  /// up whose entries all lie below it is forgotten and its entries counted:
  /// the log no longer holds them, so asking again would only bring the
  /// snapshot back each time (through c535e6a, at the budget's ceiling in a
  /// quiet room), and the snapshot already moved the watermark past them.
  private snapshotCovered(covers: bigint): void {
    if (covers > BigInt(Number.MAX_SAFE_INTEGER)) return;
    const c = Number(covers);
    // Parts of an update of ours that is still going out have left the log,
    // so the rest of them would be of no use to someone who joins now. It goes
    // out again whole. Only a snapshot that gave up on it after a re-root
    // covers any (`endOlderSplits`): others stop at its first part.
    const root = this.opts.keyring.rootEpoch;
    for (const item of this.outbox) {
      if (this.rootSince === null || item.firstAt === undefined || item.firstAt >= c || item.againUnder === root) continue;
      item.again = true;
      item.againUnder = root;
    }
    if (this.outbox.some((i) => i.again)) void this.pump();
    for (const g of this.reassembly.values()) if (g.indexes.some((i) => i < c)) g.uncovered = true;
    for (const [key, r] of this.givenUp) {
      let highest = r.first;
      for (const i of r.indexes) highest = Math.max(highest, i);
      for (const i of r.counted ?? []) highest = Math.max(highest, i);
      if (highest >= c) continue;
      if (r.indexes.length) this.events.onEntriesTaken?.(r.indexes);
      this.givenUp.delete(key);
    }
  }

  /// Forget every half-received update without counting anything: for a log
  /// that has been replaced, whose indexes mean nothing in the new one.
  private clearReassembly(): void {
    for (const g of this.reassembly.values()) for (const p of g.parts) p?.fill(0);
    this.reassembly.clear();
    this.reassemblyBytes = 0;
    this.givenUp.clear();
    this.askFrom = null;
    this.maxSeenIndex = -1;
    this.syncProbe = null;
    this.logKnown = 0;
    this.olderEnd = 0;
  }

  private pruneReassembly(): void {
    const now = this.aliveNow();
    for (const [id, g] of this.reassembly) {
      if (now - g.at > REASSEMBLY_STALE_MS) this.lapse(id, g);
    }
    for (const [id, r] of this.givenUp) {
      if (now - r.at <= REASSEMBLY_STALE_MS) continue;
      if (r.counted) {
        // Entries of a counted message whose later group lapsed while this
        // page could not count (`lapse`): counted once it can. Through
        // 8696cda they were never counted, and held the watermark for good.
        if (r.indexes.length && this.mayCount()) {
          this.events.onEntriesTaken?.(r.indexes);
          for (const i of r.indexes) r.counted.add(i);
          r.indexes = [];
        }
        continue;
      }
      if (!r.served || !this.mayCount()) {
        // Not answered yet: ask again (within the budget).
        r.at = now;
        this.askFor(r.first);
      } else {
        // Answered, and none of it came back: the log no longer holds it.
        this.events.onEntriesTaken?.(r.indexes);
        this.givenUp.set(id, { ...r, indexes: [], counted: new Set(r.indexes) });
      }
    }
    this.flushAsk();
  }

  /// Keep reassembly inside its bounds after `current` grew. A sender over
  /// its own bound loses its own least recently fed group. Over the bounds
  /// for everyone, the sender holding the most (groups, or bytes when bytes
  /// are the pressure) loses one first, and among equals the smallest and
  /// then the least recently fed group goes, so a large update from someone
  /// else outlasts a crowd of small orphans. A group pushed out lapses
  /// (`lapse`): it is read again before it can be counted, unless it was
  /// started again from a replay already.
  private enforceReassemblyBounds(current: string): void {
    const cur = this.reassembly.get(current);
    if (!cur) return;
    for (;;) {
      let oldest: [string, Group] | null = null;
      let count = 0;
      for (const e of this.reassembly) {
        // A group started again from a replay is not pushed out by its
        // sender's bound: that would ask for the log once more each time.
        // It lapses on time, and the overall bounds still hold it.
        if (e[1].sender !== cur.sender || e[0] === current || e[1].struck) continue;
        count += 1;
        if (!oldest || e[1].at < oldest[1].at) oldest = e;
      }
      if (!oldest || count < REASSEMBLY_MAX_GROUPS_PER_SENDER) break;
      this.lapse(oldest[0], oldest[1]);
    }
    while (this.reassembly.size > REASSEMBLY_MAX_GROUPS || this.reassemblyBytes > REASSEMBLY_MAX_BYTES) {
      const byBytes = this.reassemblyBytes > REASSEMBLY_MAX_BYTES;
      const load = new Map<string, { groups: number; bytes: number }>();
      for (const g of this.reassembly.values()) {
        const l = load.get(g.sender) ?? { groups: 0, bytes: 0 };
        l.groups += 1;
        l.bytes += g.bytes;
        load.set(g.sender, l);
      }
      const rank = (g: Group): number[] => {
        const l = load.get(g.sender)!;
        return byBytes ? [l.bytes, -g.at] : [l.groups, -g.bytes, -g.at];
      };
      let victim: [string, Group] | null = null;
      let victimRank: number[] = [];
      for (const e of this.reassembly) {
        if (e[0] === current) continue;
        const r = rank(e[1]);
        if (!victim || compareRanks(r, victimRank) > 0) {
          victim = e;
          victimRank = r;
        }
      }
      if (!victim) {
        this.lapse(current, cur);
        return;
      }
      this.lapse(victim[0], victim[1]);
    }
  }

  private ownHeader(frameType: number): Uint8Array {
    return encodeHeader({
      version: PROTOCOL_VERSION,
      frameType,
      roomId: this.opts.roomId,
      epoch: this.epoch,
      nonceSess: this.cipher.sess,
      flags: 0,
    });
  }

  /// Nothing encrypted may leave before JOIN_ACK. Until then the cipher is
  /// labelled with this client's public key instead of the peer id receivers
  /// will check it against, so every receiver rejects the frame, while the
  /// server, which cannot tell, stores a document update in the log for good
  /// and would compact history under a snapshot nobody can read.
  private canSendDocuments(): boolean {
    return this.joined && !this.awaitingKeys && this.ws?.readyState === WebSocket.OPEN;
  }

  /// Queue an update for the room. It is sent once the connection is joined,
  /// and kept, across reconnects, until the server says it stored it.
  async sendUpdate(plaintext: Uint8Array): Promise<void> {
    if (this.closedByUs) return;
    if (this.gap) {
      this.wroteInGap = true;
      this.opts.refusedUpdates?.note(plaintext);
      return;
    }
    this.outbox.push({ wrapped: plaintext, parts: null, acked: 0, sent: 0, refused: false });
    if (!this.joined && this.outbox.length >= COMPACT_WHILE_OFFLINE_AT) this.compactOutbox();
    void this.pump();
  }

  /// Whether a snapshot taken now would cover what it claims to: joined, with
  /// nothing of ours still unstored and, without indexes, nothing of anyone's
  /// half-received.
  ///
  /// Against a server sending indexes, a half-received update does not stop
  /// a snapshot: its parts are not counted, so the watermark, which is what a
  /// snapshot covers, stays below its first part anyway. Waiting for it as
  /// well let a member who kept one orphaned part open at all times stop
  /// every snapshot. Without indexes the cover is an estimate, and waiting is
  /// what keeps it honest.
  readyForSnapshot(): boolean {
    this.pruneReassembly();
    return (
      this.canSendDocuments() &&
      this.outbox.length === 0 &&
      this.inflight.length === 0 &&
      (this.indexed || this.reassembly.size === 0)
    );
  }

  /// Whether this connection can carry a snapshot now. `readyForSnapshot`
  /// also waits for this tab's own edits to be stored, which someone who
  /// goes on typing may keep from happening. Against a server sending indexes
  /// that wait is a courtesy: a snapshot claims only what the watermark says,
  /// and holding more than it claims loses nothing.
  canOfferSnapshot(): boolean {
    // Half-received updates lapse here too: the snapshot loop, which sees to
    // it otherwise, does not run while a snapshot is owed.
    this.pruneReassembly();
    return this.indexed && this.canSendDocuments();
  }

  private framesFor(item: Pending): Uint8Array[] {
    if (item.parts) return item.parts;
    if (item.wrapped.length + DOC_FRAME_OVERHEAD <= this.limits.maxFrameBytes) return [item.wrapped];
    const id = new Uint8Array(8);
    crypto.getRandomValues(id);
    const room = this.limits.maxFrameBytes - DOC_FRAME_OVERHEAD - PART_HEADER_LEN - 255;
    item.parts = splitIntoParts(item.wrapped, Math.max(1024, Math.min(room, Math.floor(this.limits.bytesPerSec / 2))), id);
    return item.parts;
  }

  /// Called as each frame goes out. A split update whose previous part went
  /// out more than SPLIT_RESTART_GAP_MS ago, on whichever clock moved further
  /// (the tab was frozen, or the machine slept with the connection up, which
  /// stops performance.now() on some machines), starts again from its first
  /// part: receivers may have given up on it before this part arrived. Acks
  /// still due for parts already in flight are counted off first, so the
  /// update leaves the outbox only once every part of the new round is
  /// stored. The restarted round's first part resets the gap, so one long
  /// gap restarts it once.
  private restartIfStalled(item: Pending): void {
    if (!item.parts) return;
    const now = { perf: performance.now(), wall: Date.now() };
    const last = item.partAt;
    item.partAt = now;
    if (last === undefined || !this.outbox.includes(item)) return;
    if (Math.max(now.perf - last.perf, now.wall - last.wall) <= SPLIT_RESTART_GAP_MS) return;
    this.restartSplit(item);
  }

  private restartSplit(item: Pending): void {
    item.sent = 0;
    item.acked = -this.inflight.filter((e) => e.item === item).length;
    item.firstAt = undefined;
    item.again = false;
  }

  private removeFromOutbox(item: Pending): void {
    const i = this.outbox.indexOf(item);
    if (i >= 0) this.outbox.splice(i, 1);
  }

  /// Steady mode on (with its minimum plaintext size) or off (null). While it
  /// is on, nothing drains the outbox by itself, not a reconnect and not keys
  /// arriving: the Steady tick sends one frame at a time through
  /// sendQueuedOne, which merges a backlog into one first, so it leaves on
  /// the tick grid and not as a burst.
  /// Off drains whatever is queued at once, as before.
  setSteady(minBytes: number | null): void {
    this.steadyMin = minBytes;
    if (minBytes === null) void this.pump();
  }

  /// Whether a document frame is queued and not yet sent.
  get hasQueued(): boolean {
    return this.outbox.some((i) => !i.refused && (i.again === true || i.sent < (i.parts ? i.parts.length : 1)));
  }

  /// Send the next queued document frame, if the connection can take it,
  /// and say whether one went out. With Steady on, everything still unsent is
  /// merged into one first, so a backlog (from a key handover, say) goes out
  /// whole at the next tick instead of one item per tick behind the edits
  /// still being typed. With Steady on it also never waits for the rate
  /// limit: a part of a large update that the limit holds back waits for a
  /// later tick, and this tick carries something else. Waiting here sent the
  /// part between ticks and left the tick, or the next ones, with no frame.
  async sendQueuedOne(): Promise<boolean> {
    if (this.steadyMin !== null && !this.pumping) this.compactUnsent();
    return (await this.pump(1, this.steadyMin !== null)) > 0;
  }

  /// Merge every queued item that has never gone out on this connection into
  /// one, in the place of the first. Unlike compactOutbox, which runs when
  /// `sent` has just been reset, this runs mid-connection, so it must leave
  /// out anything sent and awaiting its ack: folding that into a new item
  /// would send it twice. Not while a send is in progress, which holds an
  /// item it has not yet marked sent.
  private compactUnsent(): void {
    const compact = this.opts.compactUpdates;
    if (!compact) return;
    const loose = this.outbox.filter((i) => i.sent === 0 && i.acked === 0 && !i.parts && !i.refused);
    if (loose.length < 2) return;
    let merged: Uint8Array[];
    try {
      merged = compact(loose.map((i) => i.wrapped), this.steadyMin ?? 0);
    } catch {
      return;
    }
    this.putMerged(loose, merged);
  }

  /// Puts `merged` in the queue where the first of the items it replaces was.
  private putMerged(loose: Pending[], merged: Uint8Array[]): void {
    const gone = new Set(loose);
    const repair = loose.some((i) => i.repair);
    const items = merged.map((wrapped) => ({ wrapped, parts: null, acked: 0, sent: 0, refused: false, repair }));
    this.outbox = this.outbox.flatMap((i) => (i === loose[0] ? items : gone.has(i) ? [] : [i]));
  }

  /// Merge updates that have not been partly stored into fewer. A backlog of
  /// keystrokes resent one frame each is slow at a paced rate, and a split
  /// update keeps its parts so a resend completes the message it started.
  private compactOutbox(): void {
    const compact = this.opts.compactUpdates;
    if (!compact) return;
    const loose = this.outbox.filter((i) => i.acked === 0 && !i.parts && !i.refused);
    if (loose.length < 2) return;
    let merged: Uint8Array[];
    try {
      merged = compact(loose.map((i) => i.wrapped), this.steadyMin ?? 0);
    } catch {
      return;
    }
    this.putMerged(loose, merged);
  }

  /// Send queued frames, one at a time and in order, for as long as the
  /// connection is joined. Order matters twice over: acks are matched to
  /// frames by position, and a part must not overtake the parts before it.
  /// Returns how many frames it sent. With `noWait`, it stops instead of
  /// waiting for the rate limit.
  private async pump(limit = Infinity, noWait = false): Promise<number> {
    if (this.pumping) return 0;
    // Steady mode sends only what its tick asks for.
    if (this.steadyMin !== null && limit === Infinity) return 0;
    this.pumping = true;
    let sentNow = 0;
    try {
      // The Steady gate is checked on every pass: turning Steady on stops a
      // drain that was already running.
      while (sentNow < limit && this.canSendDocuments() && !(limit === Infinity && this.steadyMin !== null)) {
        for (const i of this.outbox) if (i.again) this.restartSplit(i);
        const item = this.outbox.find((i) => !i.refused && i.sent < this.framesFor(i).length);
        if (!item) return sentNow;
        const plaintext = this.framesFor(item)[item.sent];
        const gen = this.generation;
        if (noWait) {
          if (!this.tryPace(plaintext.length + DOC_FRAME_OVERHEAD)) return sentNow;
        } else {
          await this.pace(plaintext.length + DOC_FRAME_OVERHEAD);
          // Steady was turned on while this drain waited for the rate limit.
          // From now on only the tick sends, so this frame waits for one, and
          // the room it took in the rate bucket goes back.
          if (limit === Infinity && this.steadyMin !== null) {
            this.bucket.frames += 1;
            this.bucket.bytes += plaintext.length + DOC_FRAME_OVERHEAD;
            return sentNow;
          }
        }
        if (gen !== this.generation || item.refused || !this.outbox.includes(item)) continue;
        if (!this.canSendDocuments()) return sentNow;
        const epoch = this.epoch;
        const header = this.ownHeader(FT.DOC_UPDATE);
        const envelope = await this.cipher.encrypt(header, plaintext);
        if (gen !== this.generation || item.refused) continue;
        // The same for Steady turned on while this frame was being sealed. Its
        // nonce is never used again; a gap in the counter is harmless, as for
        // a frame dropped by the generation check just above.
        if (limit === Infinity && this.steadyMin !== null) {
          this.bucket.frames += 1;
          this.bucket.bytes += plaintext.length + DOC_FRAME_OVERHEAD;
          return sentNow;
        }
        if (!this.rawSend(concatBytes(header, envelope))) return sentNow;
        sentNow += 1;
        item.sent += 1;
        if (this.acksEnabled) {
          const now = performance.now();
          this.inflight.push({ item, sentAt: now, oldestAt: this.inflight.length === 0 ? now : 0, epoch });
        } else {
          item.acked = item.sent;
          this.events.onUpdatesStored?.(1);
          if (item.acked >= this.framesFor(item).length) {
            this.removeFromOutbox(item);
            if (item.repair) this.repairStored();
          }
        }
        this.restartIfStalled(item);
      }
    } finally {
      this.pumping = false;
      // Steady was turned off while one tick's frame was going out: drain
      // the rest now rather than at the next update.
      if (limit !== Infinity && this.steadyMin === null && this.hasQueued) void this.pump();
    }
    return sentNow;
  }

  /// Hold to half of the rate the server enforces. The rest is headroom for
  /// presence, shred frames and sync requests, which share the same limit.
  private async pace(bytes: number): Promise<void> {
    const frameRate = this.limits.framesPerSec / 2;
    const byteRate = this.limits.bytesPerSec / 2;
    for (;;) {
      if (this.tryPace(bytes)) return;
      const waitFrames = this.bucket.frames >= 1 ? 0 : (1 - this.bucket.frames) / frameRate;
      const waitBytes = this.bucket.bytes >= bytes ? 0 : (bytes - this.bucket.bytes) / byteRate;
      await new Promise((r) => setTimeout(r, Math.max(1, Math.ceil(Math.max(waitFrames, waitBytes) * 1000))));
    }
  }

  /// What the deadline of something sent at `sentAt` counts from: when it
  /// was sent, or the latest HELD, but never later than HELD_MAX_PAUSE_MS
  /// after `since`: when it was sent for a PING, when it became the oldest
  /// in flight for a frame. Nothing restarts it (flood review 2, R2: a run of
  /// HELD used to restart at every PONG, so a server answering PINGs could
  /// hold an edit for good). Frames count from when they became the oldest
  /// because each waits its turn after the one before: counted from when it
  /// was sent, the eleventh part of a long paste under a flood outlived its
  /// allowance (round 2, N2). A server that takes nothing still cannot hold
  /// the page: the oldest frame's two minutes run all the same.
  private deadlineFrom(sentAt: number, since: number): number {
    if (this.lastHeldAt === null) return sentAt;
    return Math.max(sentAt, Math.min(this.lastHeldAt, since + (this.opts.heldMaxPauseMs ?? HELD_MAX_PAUSE_MS)));
  }

  /// Take room for one frame of `bytes` from the rate bucket if it has it
  /// now, without waiting. Says whether it did.
  private tryPace(bytes: number): boolean {
    const frameRate = this.limits.framesPerSec / 2;
    const byteRate = this.limits.bytesPerSec / 2;
    const frameCap = this.limits.framesPerSec;
    const byteCap = Math.max(bytes, this.limits.bytesPerSec);
    const now = performance.now();
    const dt = Math.max(0, now - this.bucket.at) / 1000;
    this.bucket.at = now;
    this.bucket.frames = Math.min(frameCap, this.bucket.frames + dt * frameRate);
    this.bucket.bytes = Math.min(byteCap, this.bucket.bytes + dt * byteRate);
    if (this.bucket.frames >= 1 && this.bucket.bytes >= bytes) {
      this.bucket.frames -= 1;
      this.bucket.bytes -= bytes;
      return true;
    }
    return false;
  }

  private startLiveness(): void {
    this.stopLiveness();
    const timeout = this.opts.ackTimeoutMs ?? ACK_TIMEOUT_MS;
    const beat = this.opts.heartbeatMs ?? HEARTBEAT_MS;
    const gen = this.generation;
    this.pingSentAt = null;
    this.pings = { sent: 0, answered: 0 };
    this.lastPingAt = performance.now();
    this.lastFrameAt = this.lastPingAt;
    this.lastHeldAt = null;
    this.livenessTimer = setInterval(() => {
      if (gen !== this.generation) {
        this.stopLiveness();
        return;
      }
      this.aliveNow();
      const now = performance.now();
      // Judged by their own PING alone: other people's traffic keeps the
      // connection from being given up, and proves nothing about these.
      this.settleReads(false, (w) => now - this.deadlineFrom(w.sentAt, w.sentAt) > timeout);
      const oldest = this.inflight[0];
      if (oldest && now - this.deadlineFrom(oldest.sentAt, oldest.oldestAt || oldest.sentAt) > timeout) {
        this.abandonConnection();
        return;
      }
      if (!this.heartbeat) return;
      if (this.pingSentAt !== null) {
        if (now - Math.max(this.deadlineFrom(this.pingSentAt, this.pingSentAt), this.lastFrameAt) > timeout) this.abandonConnection();
        return;
      }
      if (now - this.lastPingAt >= beat) {
        this.lastPingAt = now;
        if (this.sendPing()) this.pingSentAt = now;
      }
    }, Math.max(25, Math.min(1000, Math.floor(Math.min(timeout, beat) / 4))));
  }

  private stopLiveness(): void {
    if (this.livenessTimer) clearInterval(this.livenessTimer);
    this.livenessTimer = null;
    // The connection is gone or being let go, and its answers with it.
    this.settleReads(false);
  }

  async sendAwareness(plaintext: Uint8Array): Promise<void> {
    if (!this.canSendDocuments()) return;
    const header = this.ownHeader(FT.AWARENESS);
    const envelope = await this.cipher.encrypt(header, plaintext);
    this.rawSend(concatBytes(header, envelope));
  }

  /// Returns whether it went out, on the connection it was sealed for.
  async sendShredFrame(frameType: number, plaintext: Uint8Array): Promise<boolean> {
    if (!this.canSendDocuments()) return false;
    const gen = this.generation;
    const header = this.ownHeader(frameType);
    const envelope = await this.cipher.encrypt(header, plaintext);
    if (gen !== this.generation) return false;
    return this.rawSend(concatBytes(header, envelope));
  }

  /// Returns whether it went out.
  async sendEvictFrame(frameType: number, plaintext: Uint8Array): Promise<boolean> {
    if (!this.canSendDocuments()) return false;
    const gen = this.generation;
    const header = this.ownHeader(frameType);
    const envelope = await this.cipher.encrypt(header, plaintext);
    // On a later connection nobody could open it: it is sealed under the
    // peer id of this one.
    if (gen !== this.generation) return false;
    return this.rawSend(concatBytes(header, envelope));
  }

  /// Throws when nothing was sent, so the caller does not move its sync index
  /// past history the server still holds.
  ///
  /// `offered` for a snapshot after a re-root (amendment K), which several
  /// members may send at once and the server takes one of. The ERROR 4005
  /// each of the others is answered with says nothing the page should show,
  /// so one that comes before the PONG for the next PING is dropped. The
  /// caller asks for that PONG (`serverHasRead`).
  async sendSnapshot(plaintext: Uint8Array, covers: bigint, offered = false): Promise<void> {
    if (!this.canSendDocuments()) throw new Error("not joined");
    // The truncation index rides outside the ciphertext but inside the AEAD:
    // a relay that rewrites it breaks authentication (amendment B).
    const header = this.ownHeader(FT.SNAPSHOT);
    const envelope = await this.cipher.encrypt(header, plaintext, covers);
    const body = new Uint8Array(8 + envelope.length);
    new DataView(body.buffer).setBigUint64(0, covers, false);
    body.set(envelope, 8);
    // The header sealed into the AAD, not a fresh one: an epoch adopted while
    // the encrypt was awaited must not relabel a ciphertext made under the old key.
    const frame = concatBytes(header, body);
    if (frame.length > this.limits.maxFrameBytes) {
      // Skipping leaves the log uncompacted, which is a slow problem.
      // Sending it closes the connection, which is an immediate one.
      this.events.onSnapshotTooLarge(frame.length);
      throw new Error("snapshot too large");
    }
    if (!this.rawSend(frame)) throw new Error("snapshot not sent");
    if (offered && this.heartbeat) this.offerUntilPing = this.pings.sent + 1;
    if (offered) this.offerWasRefused = false;
  }

  /// Whether the server refused the snapshot this tab offered last. Known once
  /// `serverHasRead`, asked after it, has said yes.
  get offerRefused(): boolean {
    return this.offerWasRefused;
  }

  sendSyncRequest(fromIndex: number): void {
    // Without indexes nothing tells a sync response from a live update; such a
    // server predates re-roots.
    // The log holds at least what this connection has seen relayed, which
    // mid-session is past its length at join: through ac8dce8 a re-ask's
    // replay treated an old-root entry written after the join as live and
    // dropped it once the overlap had passed.
    if (this.indexed) {
      this.replay = { next: Math.max(0, fromIndex), end: Math.max(this.joinLogLen, this.maxSeenIndex + 1) };
      this.syncProbe = { from: fromIndex, upTo: this.maxSeenIndex, lowest: Infinity };
    }
    this.rawSend(
      buildJsonFrame(FT.DOC_SYNC_REQ, this.opts.roomId, this.epoch, { from_index: fromIndex }),
    );
  }

  /// Returns whether it went out.
  sendTtlExtend(addSecs: number): boolean {
    return this.isConnected && this.rawSend(buildJsonFrame(FT.TTL_EXTEND, this.opts.roomId, this.epoch, { add_secs: addSecs }));
  }

  /// Returns whether it went out. `serverHasRead` says whether it arrived.
  sendPurgeAck(requestId: string): boolean {
    return this.isConnected && this.rawSend(buildJsonFrame(FT.PURGE_ACK, this.opts.roomId, this.epoch, { request_id: requestId }));
  }

  /// Returns whether the bytes actually went out.
  private rawSend(bytes: Uint8Array): boolean {
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(bytes);
      return true;
    }
    return false;
  }
}

function snapshotCoversOf(envelope: Uint8Array): bigint {
  let c = 0n;
  for (let i = 0; i < 8; i++) c = (c << 8n) | BigInt(envelope[i]);
  return c;
}

export function toB64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function fromB64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export type { FrameHeader };
export { HEADER_LEN };
