import type { ShredFailure } from "../session";

/// What the page says when this tab ignores a shred frame. The machine and the
/// session report a short code; a person reads a sentence about this tab.
///
/// A refusal that nobody sees looks exactly like a request that was never
/// sent, so each one that points at a mixed-version room, a mistake or someone
/// misbehaving is announced. In a room where some people still run an older
/// version, "policy-not-permitted" is the one people will meet.
const TEXT: Record<string, string> = {
  "policy-not-permitted":
    "This tab ignored a shred request from an older version of RÚNA that doesn't ask everyone in the room.",
  "request-not-from-sender": "This tab ignored a shred request that someone sent in another person's name.",
  "vote-not-from-sender": "This tab ignored a shred vote that someone sent in another person's name.",
  "request-wrong-room": "This tab ignored a shred request meant for a different room.",
  "vote-wrong-room": "This tab ignored a shred vote meant for a different room.",
  "vote-not-for-request": "This tab ignored a shred vote that doesn't match the request it answers.",
  "replayed-request": "This tab ignored a shred request it had already seen once.",
  "malformed-request": "This tab ignored a shred request that was malformed or asked to stay open too long.",
  "roster-mismatch":
    "This tab ignored a shred request because its list of people in this room doesn't match the sender's.",
  "cancel-not-from-initiator":
    "This tab ignored an attempt to cancel the shred vote by someone who didn't start it.",
  busy: "This tab ignored a new shred request because another one is still open.",
  "duplicate-vote": "This tab ignored a second shred vote from someone who had already voted.",
  "unknown-voter": "This tab ignored a shred vote from someone who wasn't in the room when it was asked.",
  "voter-key-mismatch": "This tab ignored a shred vote signed with a key that doesn't belong to the person it names.",
  "bad-signature": "This tab ignored a shred message whose signature didn't check out.",
  "unknown-initiator": "This tab ignored a shred request from someone who isn't in its list of people here.",
};

/// Null for what honest use produces all the time: a vote that arrives after
/// its request was withdrawn (`unknown-request`), or after the vote had
/// already ended (`state-REJECTED`, `state-EXPIRED` and the other `state-`
/// codes). Saying those out loud would only teach people to ignore the rest.
export function shredRefusalText(reason: string): string | null {
  if (reason === "unknown-request" || reason.startsWith("state-")) return null;
  return TEXT[reason] ?? `This tab ignored a shred message (${reason}).`;
}

/// What the page says when a shred this person asked for, or agreed to, did
/// not happen on this tab. Each one says that the room or this tab's copy is
/// still there, which is what they would otherwise have to guess.
const FAILURE_TEXT: Record<ShredFailure, string> = {
  offline: "This tab isn't connected to the room right now, so nothing was shredded. You can shred it once the tab is connected again.",
  "no-key":
    "This tab is still waiting for the room's current key, so it couldn't ask the others. Nothing was shredded.",
  unconfirmed:
    "The connection dropped before the server confirmed the shred, so the room may still be there. If it's still open once this tab is connected again, shred it again.",
  "answer-not-sent":
    "This tab lost its connection, so your answer to the shred vote may not have arrived. Nothing was shredded on this tab.",
  "vote-over":
    "That shred vote had already ended, or this tab had reconnected since it was asked, so your answer wasn't counted. Nothing was shredded on this tab.",
};

export function shredFailureText(why: ShredFailure): string {
  return FAILURE_TEXT[why];
}
