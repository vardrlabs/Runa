import { WORDS } from "./fingerprint";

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

/// The alphabet a random character is drawn from: every class the passphrase
/// uses.
const CHAR_POOLS = [
  { re: /[a-z]/, size: 26 },
  { re: /[A-Z]/, size: 26 },
  { re: /[0-9]/, size: 10 },
  { re: /[^a-zA-Z0-9]/, size: 33 },
];

/// The words Generate draws from. A whole word from this list is worth
/// log2(2048) = 11 bits, always: Generate picks five different ones, so what it
/// makes scores 55 and passes, whatever the words look like.
const LIST = new Set(WORDS);
const LIST_WORD_BITS = 11;

/// A typed word that is not on the Generate list. Nothing here can tell a real
/// word from a made-up one, so every such word is taken to be a dictionary
/// word a person chose: about a thousand three-letter words, and a choice
/// among some thousands of longer ones. Five such words of four letters or
/// more reach the floor; a patterned one is worth less (below).
function typedWordBits(length: number): number {
  if (length < 3) return 0;
  return length === 3 ? 8 : 10;
}

/// Words passwords are built from. A short list of the commonest, not a
/// dictionary: it is what lets "Summer2024!", "P@ssw0rd!" and "Tr0ub4dor&3"
/// (the last from a well-known comic about passwords) be seen for what they
/// are. A word that is on neither list is scored as random characters when it
/// is part of a longer token, so a l33t spelling of an uncommon word is not
/// caught.
const COMMON_WORDS = [
  "password", "passwd", "pass", "admin", "administrator", "root", "user", "guest", "login", "welcome",
  "letmein", "master", "secret", "default", "changeme", "test", "qwerty", "qwertz", "azerty", "asdf",
  "iloveyou", "love", "lover", "angel", "baby", "princess", "sunshine", "shadow", "dragon", "monkey",
  "tiger", "hunter", "killer", "soccer", "football", "baseball", "basketball", "hockey", "jordan",
  "michael", "jennifer", "jessica", "ashley", "charlie", "thomas", "daniel", "robert", "superman",
  "batman", "starwars", "pokemon", "matrix", "freedom", "whatever", "trustno", "nothing", "hello",
  "computer", "internet", "google", "apple", "orange", "banana", "cherry", "chocolate", "cookie",
  "flower", "purple", "silver", "golden", "diamond", "money", "bitcoin", "troubador", "troubadour",
  "summer", "winter", "spring", "autumn", "january", "february", "march", "april", "june", "july",
  "august", "september", "october", "november", "december", "monday", "tuesday", "wednesday",
  "thursday", "friday", "saturday", "sunday", "world", "family", "forever", "mustang",
];

/// Number words, worth little in a row: "one two three four five" is five of
/// about thirty.
const NUMBER_WORDS = [
  "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven",
  "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen",
  "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety", "hundred",
  "thousand", "million",
];

/// Characters read as the letters they stand for in l33t spelling. Both a
/// known word and the text it is looked for in are folded the same way.
const FOLD: Record<string, string> = {
  "4": "a", "@": "a", "8": "b", "(": "c", "3": "e", "6": "g", "9": "g", "1": "i", "!": "i", "|": "i",
  l: "i", "0": "o", "5": "s", $: "s", "7": "t", "+": "t", "2": "z",
};

function foldChar(lower: string): string {
  return FOLD[lower] ?? lower;
}

/// Every known word, folded, with what it is worth before case and l33t.
const KNOWN = new Map<string, number>();
function addKnown(words: readonly string[], bits: number): void {
  for (const w of words) {
    const key = Array.from(w, foldChar).join("");
    KNOWN.set(key, Math.min(KNOWN.get(key) ?? Infinity, bits));
  }
}
addKnown(WORDS, LIST_WORD_BITS);
addKnown(COMMON_WORDS, Math.log2(new Set(COMMON_WORDS).size));
addKnown(NUMBER_WORDS, Math.log2(NUMBER_WORDS.length));
const KNOWN_MAX = Math.max(...[...KNOWN.keys()].map((k) => k.length));

/// Key positions on a US QWERTY keyboard, unshifted and shifted: row, and
/// column with each row's offset, so neighbours on the next row are within
/// three quarters of a key.
const KEYS = new Map<string, { row: number; x: number; shift: boolean }>();
for (const [row, plain, shifted, offset] of [
  [0, "1234567890-=", "!@#$%^&*()_+", 0],
  [1, "qwertyuiop[]\\", "QWERTYUIOP{}|", 0.5],
  [2, "asdfghjkl;'", "ASDFGHJKL:\"", 0.75],
  [3, "zxcvbnm,./", "ZXCVBNM<>?", 1.25],
] as const) {
  for (let i = 0; i < plain.length; i++) {
    KEYS.set(plain[i], { row, x: i + offset, shift: false });
    KEYS.set(shifted[i], { row, x: i + offset, shift: true });
  }
}

/// The step from one key to the next, or null if they are not neighbours.
function keyStep(a: string, b: string): string | null {
  const ka = KEYS.get(a);
  const kb = KEYS.get(b);
  if (!ka || !kb) return null;
  const dy = kb.row - ka.row;
  const dx = kb.x - ka.x;
  if (dy === 0 && Math.abs(dx) === 1) return `0${Math.sign(dx)}`;
  if (Math.abs(dy) === 1 && Math.abs(dx) <= 0.75) return `${dy}${Math.sign(dx)}`;
  return null;
}

/// How many ways of capitalising a word give this one: nothing for all lower
/// case, one bit for a capital first letter or all capitals, more for capitals
/// scattered through it.
function caseBits(chars: string[]): number {
  let letters = 0;
  let upper = 0;
  let firstUpper = false;
  for (const c of chars) {
    if (c.toLowerCase() === c.toUpperCase()) continue;
    const isUpper = c !== c.toLowerCase();
    if (letters === 0) firstUpper = isUpper;
    letters += 1;
    if (isUpper) upper += 1;
  }
  if (upper === 0) return 0;
  if (upper === letters || (upper === 1 && firstUpper)) return 1;
  let ways = 0;
  let c = 1;
  for (let i = 1; i <= Math.min(upper, letters - upper); i++) {
    c = (c * (letters - i + 1)) / i;
    ways += c;
  }
  return Math.log2(ways);
}

/// The longest stretch of one token this looks at. Anything after it adds
/// nothing to the estimate, so "a" repeated five thousand times and then a "b"
/// is judged by its first 256 characters.
const MAX_TOKEN = 256;
/// The longest piece whose repetition is described piece by piece.
const MAX_PIECE = 32;
/// The longest passphrase this looks at, for the same reason.
const MAX_INPUT = 4096;

/// The cheapest way to describe one token as a run of pieces, in bits: random
/// characters, known words (with their capitals and l33t spellings), runs like
/// "abc" or "321", walks along the keyboard, digits and years, and pieces
/// repeated end to end. This is the method of pattern-matching estimators
/// such as zxcvbn, much reduced; it errs low.
function tokenBits(raw: string[], charBits: number, memo: Map<string, number>): number {
  const chars = raw.slice(0, MAX_TOKEN);
  const key = chars.join("\u0000");
  const hit = memo.get(key);
  if (hit !== undefined) return hit;
  const n = chars.length;
  const lower = chars.map((c) => c.toLowerCase());
  const folded = lower.map(foldChar);
  const isLetter = (i: number) => i >= 0 && i < n && /^[a-z]$/.test(lower[i]);
  const best = new Array<number>(n + 1).fill(Infinity);
  best[0] = 0;
  const relax = (end: number, cost: number) => {
    if (cost < best[end]) best[end] = cost;
  };
  // run[p][k]: how many characters from k on equal the one p further on.
  const run: Int32Array[] = [];
  for (let p = 1; 2 * p <= n; p++) {
    const r = new Int32Array(n + 1);
    for (let k = n - p - 1; k >= 0; k--) r[k] = chars[k] === chars[k + p] ? r[k + 1] + 1 : 0;
    run[p] = r;
  }
  for (let i = 0; i < n; i++) {
    const here = best[i];
    // One character from the whole passphrase's alphabet.
    relax(i + 1, here + charBits);
    // A known word, folded. Three letters count only as a whole word, so
    // three random letters inside a longer token are not mistaken for one.
    for (let j = i + 3; j <= Math.min(n, i + KNOWN_MAX); j++) {
      const word = KNOWN.get(folded.slice(i, j).join(""));
      if (word === undefined) continue;
      if (j - i === 3 && (isLetter(i - 1) || isLetter(j))) continue;
      let subs = 0;
      for (let k = i; k < j; k++) if (!/^[a-z]$/.test(lower[k])) subs += 1;
      relax(j, here + word + caseBits(chars.slice(i, j)) + subs);
    }
    // A run up or down the alphabet or the digits: abc, cba, 123, 987.
    for (const [re, size] of [[/^[a-z]$/, 26], [/^[0-9]$/, 10]] as const) {
      if (!re.test(lower[i]) || i + 1 >= n || !re.test(lower[i + 1])) continue;
      const step = lower[i + 1].charCodeAt(0) - lower[i].charCodeAt(0);
      if (Math.abs(step) !== 1) continue;
      let j = i + 2;
      while (j < n && re.test(lower[j]) && lower[j].charCodeAt(0) - lower[j - 1].charCodeAt(0) === step) j++;
      for (let e = i + 3; e <= j; e++) relax(e, here + Math.log2(size) + 1 + Math.log2(e - i));
    }
    // A walk along neighbouring keys: qwerty, asdf, 1qaz, zxcvbn.
    {
      let turns = 0;
      let shift = KEYS.get(chars[i])?.shift ?? false;
      let last: string | null = null;
      for (let j = i + 1; j < n; j++) {
        const step = keyStep(chars[j - 1], chars[j]);
        if (!step) break;
        if (last !== null && step !== last) turns += 1;
        last = step;
        shift ||= KEYS.get(chars[j])?.shift ?? false;
        if (j + 1 - i >= 3) relax(j + 1, here + Math.log2(47) + Math.log2(j + 1 - i) + 2 * turns + (shift ? 1 : 0));
      }
    }
    // Digits: a year, or a number, worth what its digits are worth alone.
    if (/^[0-9]$/.test(lower[i])) {
      let j = i;
      while (j < n && /^[0-9]$/.test(lower[j])) j++;
      for (let e = i + 2; e <= j; e++) relax(e, here + (e - i) * Math.log2(10));
      if (j - i >= 4) {
        const year = Number(lower.slice(i, i + 4).join(""));
        if (year >= 1900 && year <= 2099) relax(i + 4, here + Math.log2(200));
      }
    }
    // A piece repeated end to end: aaa, abab, Aa1!Aa1!. Worth one copy of
    // the piece and the count.
    for (let p = 1; i + 2 * p <= n; p++) {
      const reps = 1 + Math.floor(run[p][i] / p);
      if (reps < 2) continue;
      // A long piece is priced as random characters, which is already far
      // past the floor; describing it piece by piece only costs time.
      const piece = p <= MAX_PIECE ? tokenBits(chars.slice(i, i + p), charBits, memo) : p * charBits;
      for (let r = 2; r <= reps; r++) relax(i + r * p, here + piece + Math.log2(r));
    }
  }
  memo.set(key, best[n]);
  return best[n];
}

/// Whether a token looks like a word someone typed: letters only, in lower
/// case, with a capital first letter, or in capitals. Letters in random case
/// are scored as random characters instead.
function wordShaped(token: string): boolean {
  return /^[a-z]+$/.test(token) || /^[A-Z][a-z]*$/.test(token) || /^[A-Z]+$/.test(token);
}

export interface PassphraseVerdict {
  ok: boolean;
  bits: number;
  dicewareWords: number;
}

/// An estimate of how many guesses a passphrase would take, in bits. It is a
/// heuristic: it knows the Generate word list, a short list of common password
/// words, number words, l33t spellings, runs like "abc" and "123", walks along
/// a QWERTY keyboard, years, repetition, and a word that only extends another
/// in the same phrase. Anything it does not recognise is scored as random
/// characters, or as a dictionary word if it is a word made of letters. It
/// stops the patterns people reach for; it cannot promise a typed passphrase
/// is as strong as it scores.
export function estimatePassphrase(passphrase: string): PassphraseVerdict {
  const trimmed = passphrase.trim().slice(0, MAX_INPUT);
  const tokens = trimmed.length ? trimmed.split(/[\s-]+/).filter(Boolean) : [];
  let pool = 0;
  for (const p of CHAR_POOLS) if (p.re.test(trimmed)) pool += p.size;
  const charBits = Math.log2(Math.max(pool, 2));
  const memo = new Map<string, number>();

  const seen: string[] = [];
  let bits = 0;
  for (const token of tokens) {
    const low = token.toLowerCase();
    // A word counts once however often it is repeated.
    if (seen.includes(low)) continue;
    let cost: number;
    if (/^[a-zA-Z]+$/.test(token) && LIST.has(low)) {
      cost = LIST_WORD_BITS + caseBits(Array.from(token));
    } else {
      cost = tokenBits(Array.from(token), charBits, memo);
      if (wordShaped(token)) cost = Math.min(cost, typedWordBits(token.length) + caseBits(Array.from(token)));
      // A word that only extends one already in the phrase, or is the start
      // of one: "aaa aaaa aaaaa", "abc abcd abcde", "qwe qwer qwert".
      for (const before of seen) {
        if (low.startsWith(before)) {
          cost = Math.min(cost, 1 + tokenBits(Array.from(token).slice(Array.from(before).length), charBits, memo));
        } else if (before.startsWith(low)) {
          cost = Math.min(cost, Math.log2(Array.from(before).length));
        }
      }
    }
    seen.push(low);
    bits += cost;
  }
  const dicewareWords =
    tokens.length > 0 && tokens.every((t) => /^[a-z]+$/.test(t) && LIST.has(t)) ? new Set(tokens).size : 0;
  return {
    ok: bits >= MIN_PASSPHRASE_BITS,
    bits: Math.round(bits),
    dicewareWords,
  };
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
