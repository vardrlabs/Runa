import { useEffect, useRef } from "react";
import type { DialPeer } from "./dial";

export interface ShredModalProps {
  open: boolean;
  /// How many people are in the room. Every one of them has to agree, and the
  /// dialog says how many that is rather than a constant that stopped being
  /// true as people joined.
  peerCount: number;
  /// Handles of people who were in the room within the last few minutes and
  /// are not connected now. A locked phone looks exactly like a closed tab.
  awayNames?: string[];
  peers: DialPeer[];
  waitingOnHandle?: string;
  state: string;
  /// Why the last try did not shred anything, said until the next one.
  failure?: string | null;
  onConfirm(): void;
  onCancel(): void;
}

const LIMIT_COPY =
  "This destroys the shared copy and the keys. It cannot reach copies other people already made.";

/// When the server's own copy goes. It waits for someone who left a moment
/// before the vote ended, and treats everyone as having just left when it has
/// restarted, so that nobody can shred a room behind the back of a member
/// whose connection dropped (PROTOCOL.md, amendment A). A reload counts as
/// leaving. Whoever opens the link during the wait never saw the vote, and the
/// room then stays: someone checking that it is really gone would bring about
/// the opposite, so it is said before they confirm.
const SERVER_COPY =
  "The server normally destroys its encrypted copy at once. If anyone left or reconnected in the last 30 seconds, this tab included, or the server has just restarted, it can take up to a minute, and opening the link again in that time can keep the room.";

export function ShredModal(props: ShredModalProps) {
  const { open } = props;
  const dialogRef = useRef<HTMLDivElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);

  // Kept in a ref so the effect below can depend on `open` alone. Depending
  // on `props` re-ran it on every render, and the expiry countdown ticks four
  // times a second, so focus was yanked back to Cancel continuously and
  // nobody could tab to Shred.
  const onCancelRef = useRef(props.onCancel);
  onCancelRef.current = props.onCancel;

  useEffect(() => {
    if (!open) return;
    cancelRef.current?.focus();
    const trap = (e: KeyboardEvent) => {
      if (e.key === "Escape") onCancelRef.current();
      if (e.key === "Tab" && dialogRef.current) {
        const focusables = dialogRef.current.querySelectorAll("button");
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener("keydown", trap);
    return () => document.removeEventListener("keydown", trap);
  }, [open]);

  if (!open) return null;

  return (
    <div className="modal-backdrop">
      <div
        className="modal"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="shred-title"
        aria-describedby="shred-desc"
        ref={dialogRef}
      >
        <h2 id="shred-title" className="micro-label">SHRED</h2>
        <p id="shred-desc">{LIMIT_COPY}</p>
        {props.state === "IDLE" && (props.awayNames?.length ?? 0) > 0 && (
          <p className="error-text" role="alert">
            <strong>{formatNames(props.awayNames ?? [])}</strong>{" "}
            {props.awayNames?.length === 1 ? "was" : "were"} here a moment ago
            and {props.awayNames?.length === 1 ? "is" : "are"} not connected
            now. A locked phone looks the same as a closed tab. Nobody can vote
            while away, so shredding now decides without them.
          </p>
        )}
        {props.failure ? (
          <p className="error-text" role="alert">{props.failure}</p>
        ) : props.state === "IDLE" ? (
          <>
            <p className="hint">{whoDecides(props.peerCount)}</p>
            <p className="hint">{SERVER_COPY}</p>
          </>
        ) : (
          <p className="hint">
            Any one person can block this.
            {props.waitingOnHandle ? ` Waiting on ${props.waitingOnHandle}.` : ""}
          </p>
        )}
        <div style={{ margin: "14px 0" }}>
          <QuorumInline peers={props.peers} />
          {humanState(props.state) && (
            <p className="micro-label">{humanState(props.state)}</p>
          )}
        </div>
        <div className="row" style={{ justifyContent: "flex-end" }}>
          <button ref={cancelRef} onClick={props.onCancel}>Cancel</button>
          <button className="danger" onClick={() => props.onConfirm()}>Shred</button>
        </div>
      </div>
    </div>
  );
}

/// Shred asks everyone, so the only thing to say before confirming is who
/// that is. The count is of connections, which is what the vote counts, so
/// the sentence says that a second tab is a second person.
function whoDecides(peerCount: number): string {
  if (peerCount <= 1) {
    return "You are the only one here, so nobody else has to agree.";
  }
  return `Every one of the ${peerCount} people connected right now has to agree, and any one of them can say no. Each open tab counts as one person.`;
}

/// "COPPER-LANTERN", "COPPER-LANTERN and TIN-HARBOUR", "A, B and C".
function formatNames(names: string[]): string {
  if (names.length === 1) return names[0];
  if (names.length === 2) return `${names[0]} and ${names[1]}`;
  return `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/// The machine's state names are for the machine. Anything unrecognised is
/// passed through, because the session also routes human messages (an
/// extension notice, say) down this same channel.
function humanState(state: string): string {
  switch (state) {
    case "IDLE":
      return "";
    case "VOTING":
      return "Waiting for everyone to decide…";
    case "STALLED":
      return "Waiting on someone who is away";
    case "APPROVED":
      return "Everyone agreed. Destroying the room.";
    case "REJECTED":
      return "Someone declined. The room stays.";
    case "EXPIRED":
      // Also said when some did answer, or answered while this tab was away.
      return "Not everyone answered in time. The room stays.";
    case "PURGING":
    case "GONE":
      return "Destroying the room";
    default:
      return state;
  }
}

function QuorumInline({ peers }: { peers: DialPeer[] }) {
  if (peers.length === 0) return null;
  return (
    <span className="quorum-dial">
      {peers.map((p, i) => (
        <span key={i}>{p.unreachable ? "◑" : p.approved ? "●" : "◯"}</span>
      ))}
    </span>
  );
}
