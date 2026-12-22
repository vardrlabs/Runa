import { describe, expect, it } from "vitest";
import { shredFailureText, shredRefusalText } from "./refusals";

/// Every reason a tab gives for ignoring a shred frame that points at a
/// mixed-version room, a mistake or someone misbehaving.
const SAID = [
  "policy-not-permitted",
  "request-not-from-sender",
  "vote-not-from-sender",
  "request-wrong-room",
  "vote-wrong-room",
  "vote-not-for-request",
  "replayed-request",
  "malformed-request",
  "roster-mismatch",
  "cancel-not-from-initiator",
  "busy",
  "duplicate-vote",
  "unknown-voter",
  "voter-key-mismatch",
  "bad-signature",
  "unknown-initiator",
];

/// Reasons that honest use produces all the time: a vote arriving after the
/// request was withdrawn, or after someone had already refused.
const QUIET = [
  "unknown-request",
  "state-REJECTED",
  "state-EXPIRED",
  "state-APPROVED",
  "state-PURGING",
  "state-GONE",
  "state-IDLE",
];

describe("what a tab says when it ignores a shred frame", () => {
  it("says each reason worth hearing as a sentence about this tab, never as the raw code", () => {
    for (const code of SAID) {
      const text = shredRefusalText(code);
      expect(text).not.toBeNull();
      expect(text).not.toContain(code);
      expect(text).toMatch(/^This tab ignored /);
      expect(text).not.toMatch(/\bI\b|\bmy\b/);
      expect(text!.endsWith(".")).toBe(true);
      expect(text).not.toContain("\u2014");
    }
  });

  it("gives each of those reasons its own sentence", () => {
    const texts = SAID.map(shredRefusalText);
    expect(new Set(texts).size).toBe(SAID.length);
  });

  it("says nothing for what honest use triggers", () => {
    for (const code of QUIET) expect(shredRefusalText(code)).toBeNull();
  });

  it("still names a reason it has no sentence for, so it can be reported", () => {
    const text = shredRefusalText("something-new");
    expect(text).toContain("something-new");
    expect(text).toMatch(/^This tab ignored /);
    expect(text).not.toContain("\u2014");
  });
});

describe("what a tab says when a shred did not happen on it", () => {
  it("says in each case that something is still there, and never that the room is gone", () => {
    const all = (["offline", "no-key", "unconfirmed", "answer-not-sent", "vote-over"] as const).map(shredFailureText);
    expect(new Set(all).size).toBe(all.length);
    for (const text of all) {
      expect(text).toMatch(/nothing was shredded|may still be there/i);
      expect(text).not.toMatch(/destroyed|gone/);
      expect(text).not.toContain("\u2014");
      expect(text.endsWith(".")).toBe(true);
    }
  });
});
