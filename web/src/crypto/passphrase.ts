/// Raised from 40.
///
/// Forty bits is ample against the join endpoint, which allows five attempts
/// per room per minute. It is not the binding case. An attacker who reaches
/// the server captures three things at once: the room's ciphertext log, its
/// salt, and its verifier. From there the passphrase is ground offline at
/// whatever rate they can afford, and the room being ephemeral does not help
/// — they already hold the bytes.
///
/// Against Argon2id at 64 MiB / t=3, a serious farm managing ~10^5 guesses a
/// second clears a 40-bit space in about four months. Fifty bits puts the
/// same effort past three centuries. The Generate button produces five
/// diceware words (55 bits), so the default comfortably clears the new bar;
/// what this rejects is a four-word passphrase someone typed themselves.
export const MIN_PASSPHRASE_BITS = 50;

const CHAR_POOLS = [
  { re: /[a-z]/, bits: 26 },
  { re: /[A-Z]/, bits: 26 },
  { re: /[0-9]/, bits: 10 },
  { re: /[^a-zA-Z0-9]/, bits: 33 },
];

/// Compact common-password blocklist. Not exhaustive — the point is to
/// refuse the obvious candidates before the entropy estimate even runs.
const COMMON = new Set([
  "password", "password1", "password123", "123456789012", "qwertyuiop",
  "letmein123", "welcome1", "admin123", "master123", "login123",
]);

export interface PassphraseVerdict {
  ok: boolean;
  bits: number;
  dicewareWords: number;
}

export function estimatePassphrase(passphrase: string): PassphraseVerdict {
  const trimmed = passphrase.trim();
  const lower = trimmed.toLowerCase();
  if (lower && COMMON.has(lower.replace(/[0-9!@#$%^&*()]+$/, ""))) {
    return { ok: false, bits: 8, dicewareWords: 0 };
  }

  const words = trimmed.length ? trimmed.split(/[\s-]+/).filter(Boolean) : [];
  const allDiceware = words.length >= 3 && words.every((w) => /^[a-z]+$/.test(w.toLowerCase()));
  // A word counts once however often it is repeated, and only if it has at
  // least three letters, as every word Generate draws from does. Counting
  // every word let "a a a a a" or one word typed five times through.
  const counted = new Set(words.map((w) => w.toLowerCase()).filter((w) => w.length >= 3)).size;
  let bits: number;
  if (allDiceware) {
    bits = counted * 11;
  } else if (words.length === 2 && words.every((w) => /^[a-z]+$/.test(w))) {
    bits = Math.max(counted * 11 - 1, 0);
  } else if (words.length >= 1 && words.every((w) => /^[a-z]+$/.test(w))) {
    // All-lowercase single-word or short-word passphrases are dictionary-
    // attackable regardless of what a pool-size estimate claims.
    bits = Math.max(Math.min(counted * 11 - 4, trimmed.length), 0);
  } else {
    let pool = 0;
    for (const p of CHAR_POOLS) if (p.re.test(passphrase)) pool += p.bits;
    const unique = new Set(passphrase).size;
    // A pattern repeated end to end is worth one copy of it.
    const len = shortestPeriod(passphrase);
    // Each distinct character is worth little more than once: "a a a a a!"
    // must not score as ten fresh characters.
    const effectiveLen = Math.min(len, unique + 2);
    bits = passphrase.length === 0 ? 0 : effectiveLen * Math.log2(Math.max(pool, 2));
  }
  return {
    ok: bits >= MIN_PASSPHRASE_BITS,
    bits: Math.round(bits),
    dicewareWords: allDiceware ? counted : 0,
  };
}

/// The length of the shortest piece that, repeated, makes up all of `s`.
function shortestPeriod(s: string): number {
  for (let k = 1; k <= s.length / 2; k++) {
    if (s.length % k === 0 && s.slice(0, k).repeat(s.length / k) === s) return k;
  }
  return s.length;
}

/// Whether a person can type this passphrase back exactly as it is shown: in
/// composed form, with single ordinary spaces and none at either end, and
/// with nothing invisible or that a password field would drop or change
/// (line breaks, tabs, non-breaking or zero-width spaces, direction marks,
/// other format and control characters, unpaired surrogates). A new
/// passphrase made when someone is removed is shown to every member to pass
/// on, so the page that makes one and every member that receives one hold it
/// to this. Letters from other scripts that look alike cannot be told apart
/// here without refusing honest passphrases in those scripts; the page's Copy
/// button is the reliable way to pass one on.
///
/// Characters this browser's Unicode tables do not know are refused only when
/// `refuseUnassigned` is set, by the page that makes the passphrase. A member
/// on an older browser would otherwise refuse a character a newer one made,
/// and be left out of a change everyone approved.
export function phraseEnterable(p: string, opts?: { refuseUnassigned?: boolean }): boolean {
  if (!p || p !== p.trim() || p.includes("  ")) return false;
  if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(p)) return false;
  if (p !== p.normalize("NFC")) return false;
  if (/[\p{Cc}\p{Cf}\p{Co}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]/u.test(p)) return false;
  if (opts?.refuseUnassigned && /\p{Cn}/u.test(p)) return false;
  // Any whitespace other than U+0020.
  if (/[^\S ]/u.test(p)) return false;
  return true;
}
