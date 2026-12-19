import { describe, expect, it } from "vitest";
import { estimatePassphrase, phraseEnterable } from "./passphrase";
import { generateDicewarePassphrase } from "./fingerprint";
import { deriveFromPassphrase } from "./kdf";

describe("passphrase strength floor (spec §3.9.2)", () => {
  it("rejects four diceware words and accepts five", () => {
    // Four words is 44 bits. That holds against the join endpoint, which is
    // rate limited — but not against someone who has taken the server and is
    // grinding the captured verifier offline, where 44 bits is a few years
    // and 55 is longer than the room could conceivably matter. The Generate
    // button produces five words for exactly this reason.
    expect(estimatePassphrase("copper lantern harbor thistle").ok).toBe(false);
    expect(estimatePassphrase("copper lantern harbor thistle quartz").ok).toBe(true);
  });

  it("refuses common weak passphrases outright", () => {
    for (const p of ["password", "123456789012", "correct horse", "abc", ""]) {
      expect(estimatePassphrase(p).ok).toBe(false);
    }
  });

  it("accepts long mixed-charset phrases", () => {
    const v = estimatePassphrase("correct-horse-battery-staple-42!");
    expect(v.ok).toBe(true);
  });

  it("three diceware words still clear the floor (33+ bits? no: 33 bits refuses)", () => {
    const three = estimatePassphrase("harbor thistle quartz");
    expect(three.dicewareWords).toBe(3);
    expect(three.ok).toBe(false);
  });
});

describe("what the estimate credits", () => {
  it("credits a repeated word once, and a word shorter than three letters not at all", () => {
    for (const p of ["a a a a a", "the the the the the", "password password password password password", "ox ox ox ox ox ox"]) {
      expect(estimatePassphrase(p).ok).toBe(false);
    }
    expect(estimatePassphrase("copper lantern copper lantern copper").ok).toBe(false);
  });

  it("is not fooled by one character added at the end", () => {
    for (const p of ["a a a a a!", "a a a a a1", "the the the the the!", "ox ox ox ox ox ox!", "abcabcabc!", "Aa1!Aa1!Aa1!x"]) {
      expect(estimatePassphrase(p).ok, p).toBe(false);
    }
    expect(estimatePassphrase("Xk9#mP2$qL").ok).toBe(true);
    expect(estimatePassphrase("hello world 2024!").ok).toBe(true);
  });

  it("reports only the words it counted", () => {
    expect(estimatePassphrase("go to the big red barn now").dicewareWords).toBe(5);
  });

  it("credits a repeated pattern once", () => {
    for (const p of ["Aa1!Aa1!Aa1!", "Xy9#Xy9#Xy9#Xy9#", "abc123abc123abc123"]) {
      expect(estimatePassphrase(p).ok).toBe(false);
    }
  });

  it("still accepts what Generate makes, every time", () => {
    for (let i = 0; i < 2000; i++) {
      const p = generateDicewarePassphrase(5);
      expect(new Set(p.split(" ")).size).toBe(5);
      expect(estimatePassphrase(p).ok).toBe(true);
    }
  });
});

describe("a passphrase a person can type back", () => {
  it("accepts ordinary passphrases, other scripts included", () => {
    for (const p of ["violet harbour copper lantern meadow quartz", "correct-horse-battery-staple-42!", "Ünïcödé wörds hère ok", "日本語のパスフレーズ"]) {
      expect(phraseEnterable(p)).toBe(true);
    }
  });

  it("refuses spacing and characters a password field changes or nobody can see", () => {
    const bad = [
      "",
      " leading space",
      "trailing space ",
      "double  space",
      "new\nline",
      "tab\there",
      "no\u00a0break",
      "zero\u200bwidth",
      "right\u202eto left",
      "line\u2028separator",
      "lone \ud800 surrogate",
      "e\u0301 not composed",
      "hangul\u3164filler",
      "grapheme\u034fjoiner",
      "braille\u2800blank",
      "khmer\u17b4vowel",
    ];
    for (const p of bad) expect(phraseEnterable(p), JSON.stringify(p)).toBe(false);
  });
});

describe("characters this browser does not know", () => {
  it("are refused by the page that makes the passphrase, not by the members who receive it", () => {
    const unassigned = "new \u0378 char";
    expect(phraseEnterable(unassigned)).toBe(true);
    expect(phraseEnterable(unassigned, { refuseUnassigned: true })).toBe(false);
  });
});

describe("KDF integration", () => {
  it("same passphrase and salt give the same material; different salt does not", async () => {
    const s1 = new Uint8Array(16).fill(1);
    const s2 = new Uint8Array(16).fill(2);
    const small = { mKib: 8192 };
    const a = await deriveFromPassphrase("test phrase", s1, small);
    const b = await deriveFromPassphrase("test phrase", s1, small);
    const c = await deriveFromPassphrase("test phrase", s2, small);
    const hex = (b: Uint8Array) => Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
    expect(hex(a.material)).toBe(hex(b.material));
    expect(hex(a.material)).not.toBe(hex(c.material));
  });
});
