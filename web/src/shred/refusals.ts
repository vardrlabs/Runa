/// What the page says when this tab ignores a shred frame. The machine and the
/// session report a short code; a person reads a sentence. The tab speaks for
/// itself, since it is the one that decided.
///
/// A refusal that nobody sees looks exactly like a request that was never
/// sent, so each one is announced. In a room where some people still run an
/// older version, "policy-not-permitted" is the one people will meet.
const TEXT: Record<string, string> = {
  "policy-not-permitted":
    "I ignored a shred request from an older version of RÚNA that doesn't ask everyone in the room.",
  "request-not-from-sender": "I ignored a shred request that someone sent in another person's name.",
  "vote-not-from-sender": "I ignored a shred vote that someone sent in another person's name.",
  "request-wrong-room": "I ignored a shred request meant for a different room.",
  "vote-wrong-room": "I ignored a shred vote meant for a different room.",
  "vote-not-for-request": "I ignored a shred vote that doesn't match the request it answers.",
  "replayed-request": "I ignored a shred request this tab had already seen once.",
  "malformed-request": "I ignored a shred request that was malformed or asked to stay open too long.",
  "roster-mismatch": "I ignored a shred request because my list of people in this room doesn't match the sender's.",
  "cancel-not-from-initiator": "I ignored an attempt to cancel the shred vote by someone who didn't start it.",
  busy: "I ignored a new shred request because another one is still open.",
};

export function shredRefusalText(reason: string): string {
  return TEXT[reason] ?? `I ignored a shred message (${reason}).`;
}
