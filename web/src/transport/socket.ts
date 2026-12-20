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
  onShredFrame(frameType: number, sender: Uint8Array, plaintext: Uint8Array): void;
  onPeerJoin(entry: RosterEntry): void;
  onPeerLeave(peerId: Uint8Array, reason?: number): void;
  onPurge(reason: string): void;
  onTtlExtended(addSecs: number, effectiveSecs: number, addedBy: string): void;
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
  /// The server stops in this many seconds. `handover` says whether it will
  /// hand out tickets that bring the room back on the next process.
  onRestartNotice?(inSecs: number, handover: boolean): void;
  /// The ticket that brings this room back after the restart (amendment I).
  onRestartTicket?(ticket: string): void;
  /// The server's current roster, sent with every PONG.
  onRoster?(roster: WireRoster): void;
  /// The server turned this connection away: 4007 when this address holds as
  /// many connections as one address may, 4008 when the server is full.
  onRefused?(code: number): void;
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
/// it for good, whatever else it answers. Two minutes is the longest vote.
const HELD_MAX_PAUSE_MS = 120_000;

/// Split updates this client has finished assembling, remembered so that a
/// part arriving again afterwards (a resend of one whose ack was lost) is
/// recognised instead of starting an assembly that can never complete.
const COMPLETED_PARTS_REMEMBERED = 256;

/// Updates queued while disconnected are merged once there are this many,
/// rather than holding one entry per keystroke for the whole outage.
const COMPACT_WHILE_OFFLINE_AT = 256;

const REASSEMBLY_MAX_BYTES = 64 * 1024 * 1024;
const REASSEMBLY_MAX_GROUPS = 32;
/// A message whose parts stop arriving is abandoned after this long. Parts
/// can be orphaned legitimately: a sender whose connection died mid-message,
/// or a snapshot that compacted away the first parts of one already applied.
const REASSEMBLY_STALE_MS = 120_000;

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

/// One update this client has written, held until the room has stored it.
interface Pending {
  wrapped: Uint8Array;
  /// Built the first time the update is found too large for one frame.
  parts: Uint8Array[] | null;
  /// Frames the server has confirmed storing.
  acked: number;
  /// Frames sent on the current connection, acknowledged or not.
  sent: number;
  /// The log refused it. Resending cannot help.
  refused: boolean;
}

interface Group {
  total: number;
  parts: (Uint8Array | undefined)[];
  have: number;
  bytes: number;
  at: number;
  /// Log indexes of the entries that carried these parts, reported once the
  /// whole update has been applied.
  indexes: number[];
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
  private inflight: { item: Pending; sentAt: number; oldestAt: number }[] = [];
  private pumping = false;
  private bucket = { frames: 0, bytes: 0, at: 0 };
  private livenessTimer: ReturnType<typeof setInterval> | null = null;
  private reassembly = new Map<string, Group>();
  private reassemblyBytes = 0;
  private completedParts: string[] = [];
  private completedPartsSet = new Set<string>();
  private indexed = false;
  private heartbeat = false;
  private pingSentAt: number | null = null;
  private lastPingAt = 0;
  /// When the server last sent anything on this connection. Any frame shows
  /// the connection is alive, so a PING is only given up on once nothing at
  /// all has arrived for the timeout.
  private lastFrameAt = 0;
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

  get isAwaitingKeys(): boolean {
    return this.awaitingKeys;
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
    if (epoch === this.opts.keyring.rootEpoch) this.rootSince = this.switchedAt;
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
      if (code === 4007 || code === 4008) this.events.onRefused?.(code);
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
      // The server will not take this page any more: only a reload helps,
      // so it stops trying. The ERROR before this close says so too.
      if (code === 4016) {
        this.closedByUs = true;
        if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
        if (!this.reloadAsked) {
          this.reloadAsked = true;
          this.events.onError(4016);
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
    this.joined = false;
    this.replay = null;
    this.generation += 1;
    this.inflight = [];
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
    this.outbox = [];
    this.inflight = [];
    for (const g of this.reassembly.values()) for (const p of g.parts) p?.fill(0);
    this.reassembly.clear();
    this.reassemblyBytes = 0;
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

  /// Replace everything queued with one update: this client's whole document,
  /// for a room whose log is new. It contains every queued update already, and
  /// the new log has none of what was sent to the old one.
  replaceBacklogWith(wrapped: Uint8Array): void {
    for (const item of this.outbox) {
      item.wrapped.fill(0);
      for (const p of item.parts ?? []) p.fill(0);
    }
    this.outbox = [{ wrapped, parts: null, acked: 0, sent: 0, refused: false }];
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
    const parsed = parseFrame(bytes);
    if (!parsed) return;
    this.lastFrameAt = performance.now();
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
      for (const item of this.outbox) item.sent = item.acked;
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
      try {
        const { roster } = JSON.parse(textDecoder.decode(parsed.body)) as { roster: unknown };
        if (Array.isArray(roster)) this.events.onRoster?.(roster as WireRoster);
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
      // 4001 covers "wrong key" and "no such room": both are terminal. Left
      // to reconnect, a purged room turned every open tab into a client that
      // hammered the server every 15 seconds indefinitely.
      if (code === 4001 || code === 4010 || code === 4011 || code === 4014 || code === 4016) {
        this.closedByUs = true;
        if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      if (code === 4014) {
        if (this.removed) return;
        this.removed = true;
      }
      if (code === 4016) {
        if (this.reloadAsked) return;
        this.reloadAsked = true;
      }
      this.events.onError(code);
      return;
    }
    if (header.frameType === FT.TTL_EXTEND) {
      try {
        const j = JSON.parse(textDecoder.decode(parsed.body)) as {
          add_secs: number;
          effective_secs: number;
          remaining_secs?: number;
          added_by: string;
        };
        // The server clamps extensions at a ceiling, so re-anchor on the
        // value it computed rather than adding our own request locally.
        this.events.onTtlExtended(j.remaining_secs ?? j.effective_secs, j.effective_secs, j.added_by);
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
    const key = this.opts.keyring.keyFor(header.epoch);
    if (!key) return;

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
        }
        if (this.oldRootUpdate(header.epoch, index)) return;
        let taken: number[];
        try {
          const pt = await decryptEnvelope(key, bytes.slice(0, HEADER_LEN), senderId, body);
          const accepted = this.acceptPlaintext(pt, index);
          if (accepted.whole) this.events.onDocUpdate(senderId, accepted.whole);
          taken = accepted.taken;
        } catch {
          // Nothing will ever read this entry, here or anywhere: it can be
          // covered without losing anything, and must not hold back every
          // snapshot after it.
          taken = index === null ? [] : [index];
        }
        if (taken.length) this.events.onEntriesTaken?.(taken);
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
    const index = parsed.index;
    // Our own update is in our own document already, so its entry is taken
    // in the moment the server says where it went.
    if (ok && this.indexed && typeof index === "number") this.events.onEntriesTaken?.([index]);
    const entry = this.inflight.shift();
    if (!entry) return;
    if (this.inflight[0]) this.inflight[0].oldestAt = performance.now();
    const { item } = entry;
    if (item.refused) return;
    if (!ok) {
      // The log is full. Resending cannot help, and the ERROR sent alongside
      // this has already told the person their edits did not reach anyone.
      item.refused = true;
      this.removeFromOutbox(item);
      return;
    }
    item.acked += 1;
    this.events.onUpdatesStored?.(1);
    if (item.acked >= this.framesFor(item).length) this.removeFromOutbox(item);
  }

  /// Receive one DOC_UPDATE plaintext, with its log index when the server
  /// sends them. Returns a whole update to apply, or null while a split one is
  /// still arriving, and the log indexes that are taken in once it is applied.
  ///
  /// An incomplete split update holds back its indexes, and so every snapshot
  /// from its first part on, for as long as it stays incomplete. That is the
  /// price of never claiming to cover half of something.
  private acceptPlaintext(pt: Uint8Array, index: number | null): { whole: Uint8Array | null; taken: number[] } {
    const own = index === null ? [] : [index];
    if (!isPart(pt)) return { whole: pt, taken: own };
    const part = readPart(pt);
    if (!part) return { whole: null, taken: own };
    if (this.completedPartsSet.has(part.id)) return { whole: null, taken: own };
    this.pruneReassembly();
    let group = this.reassembly.get(part.id);
    if (group && group.total !== part.total) return { whole: null, taken: own };
    if (!group) {
      group = { total: part.total, parts: new Array(part.total), have: 0, bytes: 0, at: performance.now(), indexes: [] };
      this.reassembly.set(part.id, group);
    }
    group.indexes.push(...own);
    if (group.parts[part.index]) return { whole: null, taken: [] };
    group.parts[part.index] = part.data;
    group.have += 1;
    group.bytes += part.data.length;
    group.at = performance.now();
    this.reassemblyBytes += part.data.length;
    if (group.have < group.total) {
      this.enforceReassemblyBounds(part.id);
      return { whole: null, taken: [] };
    }
    this.dropGroup(part.id, group);
    this.completedParts.push(part.id);
    this.completedPartsSet.add(part.id);
    while (this.completedParts.length > COMPLETED_PARTS_REMEMBERED) {
      this.completedPartsSet.delete(this.completedParts.shift() as string);
    }
    return { whole: concatBytes(...(group.parts as Uint8Array[])), taken: group.indexes };
  }

  private dropGroup(id: string, group: Group): void {
    this.reassembly.delete(id);
    this.reassemblyBytes -= group.bytes;
  }

  private pruneReassembly(): void {
    const now = performance.now();
    for (const [id, g] of this.reassembly) {
      if (now - g.at > REASSEMBLY_STALE_MS) this.dropGroup(id, g);
    }
  }

  private enforceReassemblyBounds(current: string): void {
    while (this.reassembly.size > REASSEMBLY_MAX_GROUPS || this.reassemblyBytes > REASSEMBLY_MAX_BYTES) {
      let oldest: [string, Group] | null = null;
      for (const e of this.reassembly) {
        if (e[0] !== current && (!oldest || e[1].at < oldest[1].at)) oldest = e;
      }
      if (!oldest) {
        const g = this.reassembly.get(current);
        if (g) this.dropGroup(current, g);
        return;
      }
      this.dropGroup(oldest[0], oldest[1]);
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
    this.outbox.push({ wrapped: plaintext, parts: null, acked: 0, sent: 0, refused: false });
    if (!this.joined && this.outbox.length >= COMPACT_WHILE_OFFLINE_AT) this.compactOutbox();
    void this.pump();
  }

  /// Whether a snapshot taken now would cover what it claims to: joined, with
  /// nothing of ours still unstored and nothing of anyone's half-received.
  readyForSnapshot(): boolean {
    this.pruneReassembly();
    return (
      this.canSendDocuments() &&
      this.outbox.length === 0 &&
      this.inflight.length === 0 &&
      this.reassembly.size === 0
    );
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
    return this.outbox.some((i) => !i.refused && i.sent < (i.parts ? i.parts.length : 1));
  }

  /// Send the next queued document frame, if the connection can take it.
  /// With Steady on, everything still unsent is merged into one first, so a
  /// backlog (from a key handover, say) goes out whole at the next tick
  /// instead of one item per tick behind the edits still being typed.
  async sendQueuedOne(): Promise<void> {
    if (this.steadyMin !== null && !this.pumping) this.compactUnsent();
    await this.pump(1);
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
    const looseSet = new Set(loose);
    const at = this.outbox.indexOf(loose[0]);
    const rest = this.outbox.filter((i) => !looseSet.has(i));
    const before = rest.filter((i) => this.outbox.indexOf(i) < at);
    const after = rest.filter((i) => this.outbox.indexOf(i) > at);
    this.outbox = [
      ...before,
      ...merged.map((wrapped) => ({ wrapped, parts: null, acked: 0, sent: 0, refused: false })),
      ...after,
    ];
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
    const looseSet = new Set(loose);
    this.outbox = [
      ...this.outbox.filter((i) => !looseSet.has(i)),
      ...merged.map((wrapped) => ({ wrapped, parts: null, acked: 0, sent: 0, refused: false })),
    ];
  }

  /// Send queued frames, one at a time and in order, for as long as the
  /// connection is joined. Order matters twice over: acks are matched to
  /// frames by position, and a part must not overtake the parts before it.
  private async pump(limit = Infinity): Promise<void> {
    if (this.pumping) return;
    // Steady mode sends only what its tick asks for.
    if (this.steadyMin !== null && limit === Infinity) return;
    this.pumping = true;
    let sentNow = 0;
    try {
      // The Steady gate is checked on every pass: turning Steady on stops a
      // drain that was already running.
      while (sentNow < limit && this.canSendDocuments() && !(limit === Infinity && this.steadyMin !== null)) {
        const item = this.outbox.find((i) => !i.refused && i.sent < this.framesFor(i).length);
        if (!item) return;
        const plaintext = this.framesFor(item)[item.sent];
        const gen = this.generation;
        await this.pace(plaintext.length + DOC_FRAME_OVERHEAD);
        if (gen !== this.generation || item.refused || !this.outbox.includes(item)) continue;
        if (!this.canSendDocuments()) return;
        const header = this.ownHeader(FT.DOC_UPDATE);
        const envelope = await this.cipher.encrypt(header, plaintext);
        if (gen !== this.generation) continue;
        if (!this.rawSend(concatBytes(header, envelope))) return;
        sentNow += 1;
        item.sent += 1;
        if (this.acksEnabled) {
          const now = performance.now();
          this.inflight.push({ item, sentAt: now, oldestAt: this.inflight.length === 0 ? now : 0 });
        } else {
          item.acked = item.sent;
          this.events.onUpdatesStored?.(1);
          if (item.acked >= this.framesFor(item).length) this.removeFromOutbox(item);
        }
      }
    } finally {
      this.pumping = false;
      // Steady was turned off while one tick's frame was going out: drain
      // the rest now rather than at the next update.
      if (limit !== Infinity && this.steadyMin === null && this.hasQueued) void this.pump();
    }
  }

  /// Hold to half of the rate the server enforces. The rest is headroom for
  /// presence, shred frames and sync requests, which share the same limit.
  private async pace(bytes: number): Promise<void> {
    const frameRate = this.limits.framesPerSec / 2;
    const byteRate = this.limits.bytesPerSec / 2;
    const frameCap = this.limits.framesPerSec;
    const byteCap = Math.max(bytes, this.limits.bytesPerSec);
    for (;;) {
      const now = performance.now();
      const dt = Math.max(0, now - this.bucket.at) / 1000;
      this.bucket.at = now;
      this.bucket.frames = Math.min(frameCap, this.bucket.frames + dt * frameRate);
      this.bucket.bytes = Math.min(byteCap, this.bucket.bytes + dt * byteRate);
      if (this.bucket.frames >= 1 && this.bucket.bytes >= bytes) {
        this.bucket.frames -= 1;
        this.bucket.bytes -= bytes;
        return;
      }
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

  private startLiveness(): void {
    this.stopLiveness();
    const timeout = this.opts.ackTimeoutMs ?? ACK_TIMEOUT_MS;
    const beat = this.opts.heartbeatMs ?? HEARTBEAT_MS;
    const gen = this.generation;
    this.pingSentAt = null;
    this.lastPingAt = performance.now();
    this.lastFrameAt = this.lastPingAt;
    this.lastHeldAt = null;
    this.livenessTimer = setInterval(() => {
      if (gen !== this.generation) {
        this.stopLiveness();
        return;
      }
      const now = performance.now();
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
        if (this.rawSend(buildJsonFrame(FT.PING, this.opts.roomId, this.epoch, {}))) this.pingSentAt = now;
      }
    }, Math.max(25, Math.min(1000, Math.floor(Math.min(timeout, beat) / 4))));
  }

  private stopLiveness(): void {
    if (this.livenessTimer) clearInterval(this.livenessTimer);
    this.livenessTimer = null;
  }

  async sendAwareness(plaintext: Uint8Array): Promise<void> {
    if (!this.canSendDocuments()) return;
    const header = this.ownHeader(FT.AWARENESS);
    const envelope = await this.cipher.encrypt(header, plaintext);
    this.rawSend(concatBytes(header, envelope));
  }

  async sendShredFrame(frameType: number, plaintext: Uint8Array): Promise<void> {
    if (!this.canSendDocuments()) return;
    const header = this.ownHeader(frameType);
    const envelope = await this.cipher.encrypt(header, plaintext);
    this.rawSend(concatBytes(header, envelope));
  }

  /// Returns whether it went out.
  async sendEvictFrame(frameType: number, plaintext: Uint8Array): Promise<boolean> {
    if (!this.canSendDocuments()) return false;
    const header = this.ownHeader(frameType);
    const envelope = await this.cipher.encrypt(header, plaintext);
    return this.rawSend(concatBytes(header, envelope));
  }

  /// Throws when nothing was sent, so the caller does not move its sync index
  /// past history the server still holds.
  async sendSnapshot(plaintext: Uint8Array, covers: bigint): Promise<void> {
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
  }

  sendSyncRequest(fromIndex: number): void {
    // Without indexes nothing tells a sync response from a live update; such a
    // server predates re-roots.
    if (this.indexed) this.replay = { next: Math.max(0, fromIndex), end: this.joinLogLen };
    this.rawSend(
      buildJsonFrame(FT.DOC_SYNC_REQ, this.opts.roomId, this.epoch, { from_index: fromIndex }),
    );
  }

  sendTtlExtend(addSecs: number): void {
    this.rawSend(buildJsonFrame(FT.TTL_EXTEND, this.opts.roomId, this.epoch, { add_secs: addSecs }));
  }

  sendPurgeAck(requestId: string): void {
    this.rawSend(buildJsonFrame(FT.PURGE_ACK, this.opts.roomId, this.epoch, { request_id: requestId }));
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
