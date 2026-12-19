import { describe, expect, it } from "vitest";
import { shredRefusalText } from "./refusals";

/// Every reason a tab gives for ignoring a shred frame that someone in a room
/// on a mixed or hostile set of versions can expect to see.
const CODES = [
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
];

describe("what a tab says when it ignores a shred frame", () => {
  it("says each known reason as a sentence, never as the raw code", () => {
    for (const code of CODES) {
      const text = shredRefusalText(code);
      expect(text).not.toContain(code);
      expect(text).toMatch(/^I [a-z]/);
      expect(text.endsWith(".")).toBe(true);
      expect(text).not.toContain("\u2014");
    }
  });

  it("gives each known reason its own sentence", () => {
    const texts = CODES.map(shredRefusalText);
    expect(new Set(texts).size).toBe(CODES.length);
  });

  it("still names a reason it has no sentence for, so it can be reported", () => {
    expect(shredRefusalText("bad-signature")).toContain("bad-signature");
    expect(shredRefusalText("bad-signature")).not.toContain("\u2014");
  });
});
