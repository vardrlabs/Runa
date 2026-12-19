import { padPresence } from "./awareness";
import { wrapWithLengthAndPad } from "./ydoc";

/// How often Steady mode sends a frame.
export const STEADY_INTERVAL_MS = 400;

/// The plaintext size every Steady frame is padded to, so cover, cursor and
/// a small edit are the same length on the wire (572 bytes with the 32-byte
/// header, 12-byte nonce fields and 16-byte tag). Measured merged Yjs
/// updates for one tick of editing in a document with twenty authors: four
/// to eight typed characters 50 to 140 bytes, a word selected and retyped
/// 115, three characters at each of three cursors 152, a 400-character paste
/// 426. 256 would hold ordinary typing with little room; 512 also holds
/// fast typing with corrections, multi-cursor edits and a pasted paragraph,
/// for 1.4 KB a second of upload.
export const STEADY_MIN_BYTES = 512;

/// A cursor waits for a tick with no edit, but not longer than this. Someone
/// who types without pause has an edit at every tick, and a peer whose
/// presence stops for 30 seconds is pruned and counted unreachable.
export const PRESENCE_MAX_WAIT_MS = 2000;

export interface SteadyLinks {
  /// Whether the document holds an edit not yet handed to the transport.
  editWaiting(): boolean;
  /// Hand the held edit to the transport (RunaDoc.flush while held) and send
  /// the next queued document frame. Resolves to whether a frame went out:
  /// one can be held back for a later tick, a part of a large update by the
  /// rate limit, say.
  sendEdit(): Promise<boolean>;
  sendAwareness(plaintext: Uint8Array): Promise<void>;
}

/// Steady mode's clock. While it runs, exactly one frame of typing activity
/// leaves per tick: every edit not yet sent, merged, if there are any,
/// otherwise the latest cursor if it moved, otherwise cover. Each is padded
/// to the same minimum. Frames that are not typing (shred, removal, keys,
/// snapshots, sync) do not pass through here and keep going out at once.
export class SteadySlots {
  private timer: ReturnType<typeof setInterval> | null = null;
  private presence: Uint8Array | null = null;
  private presenceSince = 0;

  constructor(
    private links: SteadyLinks,
    private minBytes = STEADY_MIN_BYTES,
  ) {}

  start(intervalMs = STEADY_INTERVAL_MS): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = setInterval(() => this.tick(), intervalMs);
  }

  /// Stops the clock and hands back the cursor frame still waiting, as it
  /// was offered, for the caller to send now or drop.
  stop(): Uint8Array | null {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    const waiting = this.presence;
    this.presence = null;
    return waiting;
  }

  /// The latest cursor replaces any that has not gone out yet.
  offerPresence(plaintext: Uint8Array): void {
    if (!this.presence) this.presenceSince = Date.now();
    this.presence = plaintext;
  }

  private tick(): void {
    const overdue = this.presence !== null && Date.now() - this.presenceSince >= PRESENCE_MAX_WAIT_MS;
    let send: Promise<void>;
    if (!overdue && this.links.editWaiting()) {
      // A tick whose edit frame is held back still sends one frame, the
      // cursor or cover, so no tick goes empty.
      send = this.links.sendEdit().then((sent) => (sent ? undefined : this.sendOther()));
    } else {
      send = this.sendOther();
    }
    send.catch(() => {});
  }

  /// The latest cursor if it moved, otherwise cover.
  private sendOther(): Promise<void> {
    let send: Promise<void>;
    if (this.presence) {
      const pt = this.presence;
      this.presence = null;
      let padded: Uint8Array;
      try {
        padded = padPresence(pt, this.minBytes);
      } catch {
        // Not a JSON object, so not something this tab wrote; cover instead.
        padded = wrapWithLengthAndPad(new Uint8Array(0), 256, this.minBytes);
      }
      send = this.links.sendAwareness(padded);
    } else {
      // Cover goes out as AWARENESS, never DOC_UPDATE: the server stores
      // every DOC_UPDATE in the room log, so cover sent as one would eat the
      // log budget. Receivers fail to parse it as presence and drop it.
      send = this.links.sendAwareness(wrapWithLengthAndPad(new Uint8Array(0), 256, this.minBytes));
    }
    return send;
  }
}
