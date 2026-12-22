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

/// What letters typed as words are worth by their number: one word, or, past
/// what a word can hold, words typed without spaces.
function lettersBits(length: number): number {
  return length <= MAX_WORD ? typedWordBits(length) : length * GLUED_BITS_PER_LETTER;
}

/// Letters of a script without capitals (Japanese, Chinese, Korean, Arabic,
/// Hebrew, Thai, Devanagari and others) with the marks written on them. In a
/// cased script lower case is what makes a run of letters look like a word;
/// here there is nothing to look at, so every run is taken for words. Through
/// 0.5.6 each of these letters was priced as a random symbol, and one
/// everyday phrase of ten of them passed.
const CASELESS_CHAR = /^[\p{Lo}\p{Lm}\p{M}]$/u;
const CASELESS_RUN = /^(?=.*\p{Lo})[\p{Lo}\p{Lm}\p{M}]+$/u;

/// The same text with every decimal digit of another script as the ASCII
/// one, so runs, years and keyboard walks are seen whatever the digits look
/// like. Unicode lays each script's digits out in order from zero, and sets
/// that touch are whole tens.
function asciiDigits(text: string): string {
  return text.replace(/(?![0-9])\p{Nd}/gu, (d) => {
    const at = d.codePointAt(0)!;
    let zero = at;
    while (/^\p{Nd}$/u.test(String.fromCodePoint(zero - 1))) zero -= 1;
    return String((at - zero) % 10);
  });
}

/// Words passwords are built from. A short list of the commonest, not a
/// dictionary: it is what lets "Summer2024!", "P@ssw0rd!" and "Tr0ub4dor&3"
/// (the last from a well-known comic about passwords) be seen for what they
/// are. A word on neither list that is spelled with l33t substitutions
/// ("L1v3rp00l") is scored as random characters, so it is not caught.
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

/// The commonest words of one and two letters. They count as words when
/// deciding whether a passphrase pulled apart is made of words.
const SHORT_WORDS = new Set([
  "a", "i", "o", "am", "an", "as", "at", "be", "by", "do", "go", "he", "hi", "if", "in", "is", "it", "me", "my",
  "no", "of", "oh", "ok", "on", "or", "so", "to", "up", "us", "we", "ya", "yo",
  // What is left of a contraction once its apostrophe is taken out.
  "s", "t", "d", "m", "ll", "re", "ve",
]);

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

/// Every known word, folded, with what it is worth before case and l33t. A
/// Generate-list word is worth its list word's 11 bits however it is joined,
/// even when it is also a common password word or a number word ("google",
/// "twelve"): Generate draws it as one of 2048, and pricing it as one of
/// thirty wherever it stood made some camel-case Generate phrases score 48.
/// Number words are cheap in a row instead (`NUMBER_KEYS`, in `tokenBits`).
const KNOWN = new Map<string, number>();
function fold(w: string): string {
  return Array.from(w, foldChar).join("");
}
function addKnown(words: readonly string[], bits: number): void {
  for (const w of words) {
    const key = fold(w);
    KNOWN.set(key, Math.min(KNOWN.get(key) ?? Infinity, bits));
  }
}
const LIST_KEYS = new Set(WORDS.map(fold));
addKnown(WORDS, LIST_WORD_BITS);
addKnown(
  COMMON_WORDS.filter((w) => !LIST_KEYS.has(fold(w))),
  Math.log2(new Set(COMMON_WORDS).size),
);
const NUMBER_BITS = Math.log2(NUMBER_WORDS.length);
addKnown(
  NUMBER_WORDS.filter((w) => !LIST_KEYS.has(fold(w))),
  NUMBER_BITS,
);
const KNOWN_MAX = Math.max(...[...KNOWN.keys()].map((k) => k.length));
/// Number words, folded, for runs of them: "onetwothree". Three or more in a
/// row are worth one of about thirty each, list words included; fewer are
/// worth what their own list says.
const NUMBER_KEYS = new Set(NUMBER_WORDS.map(fold));
const NUMBER_MAX = Math.max(...[...NUMBER_KEYS].map((k) => k.length));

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

/// The steps from `a` to `b` that can be part of a pattern, as bits: to a
/// neighbouring key in one of six directions, and one letter or digit down,
/// the same, or up.
const STEP_BITS: Record<string, number> = { "0-1": 1, "01": 2, "1-1": 4, "11": 8, "-1-1": 16, "-11": 32 };
function patternSteps(a: string, b: string): number {
  let out = 0;
  const key = keyStep(a, b);
  if (key !== null) out |= STEP_BITS[key] ?? 0;
  const x = a.toLowerCase();
  const y = b.toLowerCase();
  const sameClass = (/^[a-z]$/.test(x) && /^[a-z]$/.test(y)) || (/^[0-9]$/.test(x) && /^[0-9]$/.test(y));
  const d = y.charCodeAt(0) - x.charCodeAt(0);
  if (sameClass && Math.abs(d) <= 1) out |= 1 << (7 + d);
  return out;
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
/// The most words this looks at. Sixty-four words is far past the floor for
/// anything but a pattern, and the bound keeps the work per keystroke small.
const MAX_TOKENS = 64;
/// The longest word of letters treated as one dictionary word. A longer run
/// of letters in one case is taken to be words typed without spaces.
const MAX_WORD = 12;
/// What one letter of words typed without spaces is worth. English text
/// carries about one to one and a half bits a letter, and a phrase people
/// know carries less. At 1.5, "tobeornottobethatisthequestion" scores 45 and
/// is refused, and random lower-case letters need 34 to pass.
const GLUED_BITS_PER_LETTER = 1.5;
/// What choosing how the words are joined is worth: an underscore, a dot or
/// other mark, or capitals with nothing between. About thirty-two ways.
const SEPARATOR_BITS = 5;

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
  // runs[4k + c]: the cheapest way to reach character k with a run of c
  // number words just before it (c = 3 for three or more), from where the
  // run began at best[] cost. c = 0 is a run starting at k.
  const runs = new Float64Array(4 * (n + 1)).fill(Infinity);
  const relax = (end: number, cost: number) => {
    if (cost < best[end]) best[end] = cost;
  };
  // weave[k]: the pattern steps from character k - 2 to character k.
  const weave = new Int32Array(n);
  for (let k = 2; k < n; k++) weave[k] = patternSteps(chars[k - 2], chars[k]);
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
    // Number words in a row, three or more, at a number word's worth each:
    // "onetwothree", "OneTwoThree", "TwelveSixteenNineteen". A list word that
    // is a number word is cheap only here. Number words off the list are
    // already cheap one at a time, so a run only changes the price of the
    // three that are on it ("twelve", "sixteen", "nineteen"), and two of
    // those side by side, as Generate can draw them, keep their 11 bits each.
    // The cheapest run of number words that ends at each place, carried
    // forward a word at a time with the word's own capitals and l33t
    // characters, by how many words it holds (1, 2, then 3 or more), so the
    // search is linear in the token. It used to walk every run again for
    // each of its ends, which a crafted 4 KB input made the slowest path
    // (estimator review round 4, E3).
    if (here < Infinity) runs[4 * i] = Math.min(runs[4 * i], here);
    if (/^[a-z]$/.test(folded[i])) {
      for (let q = i + 3; q <= Math.min(n, i + NUMBER_MAX); q++) {
        if (!NUMBER_KEYS.has(folded.slice(i, q).join(""))) continue;
        let subs = 0;
        for (let k = i; k < q; k++) if (!/^[a-z]$/.test(lower[k])) subs += 1;
        const word = NUMBER_BITS + caseBits(chars.slice(i, q)) + subs;
        for (let c = 0; c < 4; c++) {
          const from = runs[4 * i + c];
          if (from === Infinity) continue;
          const to = 4 * q + Math.min(c + 1, 3);
          if (from + word < runs[to]) runs[to] = from + word;
        }
        relax(q, runs[4 * q + 3]);
      }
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
    // Letters of a script without capitals, up to where the run ends: worth
    // what words of that length are. One or two of them beside other
    // characters are worth a three-letter word, or a random character each if
    // that is less, and not nothing, as a lone word that short would be.
    if (CASELESS_CHAR.test(chars[i]) && !(i > 0 && CASELESS_CHAR.test(chars[i - 1]))) {
      let j = i;
      while (j < n && CASELESS_CHAR.test(chars[j])) j++;
      if (CASELESS_RUN.test(chars.slice(i, j).join(""))) relax(j, here + lettersBits(Math.max(3, j - i)));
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
    // Two patterns woven together a character at a time: q1w2e3r4, a1b2c3,
    // 1a2a3a. Each half takes the same step every time: to the next key in
    // one direction, or one letter or digit up or down, or the same again.
    // Worth two short walks.
    {
      const steps = [~0, ~0];
      let j = i + 2;
      for (; j < n; j++) {
        const half = (j - i) % 2;
        const still = steps[half] & weave[j];
        if (!still) break;
        steps[half] = still;
      }
      for (let e = i + 6; e <= j; e++) relax(e, here + 2 * Math.log2(47) + Math.log2(e - i) + 1);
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
/// case, with a capital first letter, or in capitals, or letters of a script
/// that has no capitals. Letters in random case are scored as random
/// characters instead.
function wordShaped(token: string): boolean {
  return CASELESS_RUN.test(token) || /^\p{Ll}+$/u.test(token) || /^\p{Lu}\p{Ll}*$/u.test(token) || /^\p{Lu}+$/u.test(token);
}

/// Whether letters could be an English word by their vowels (a, e, i, o, u
/// or y): one up to eight letters ("strength", "Schmidt"), and one in five
/// beyond. Letters outside ASCII are given the benefit of the doubt. Without a
/// dictionary this is a weak test: random letters pass it about as often as
/// words do, which is why the pieces it accepts are priced as words and the
/// lower score is kept, never the higher.
function hasVowel(word: string): boolean {
  if (/\P{ASCII}/u.test(word)) return true;
  const vowels = (word.match(/[aeiouy]/gi) ?? []).length;
  return vowels > 0 && (word.length <= 8 || 5 * vowels >= word.length);
}

/// Whether a piece of a passphrase pulled apart is taken for a word: three
/// letters or more with vowels, a common short word, or any letters of a
/// script without capitals, where one and two are often whole words.
function couldBeWord(piece: string): boolean {
  if (CASELESS_RUN.test(piece)) return true;
  return Array.from(piece).length >= 3 ? hasVowel(piece) : SHORT_WORDS.has(piece.toLowerCase());
}

/// The fewest Generate-list words that make up `low` exactly, or null.
function listWordCount(low: string): number | null {
  const n = low.length;
  const best = new Array<number>(n + 1).fill(Infinity);
  best[0] = 0;
  for (let i = 0; i < n; i++) {
    if (best[i] === Infinity) continue;
    for (let j = i + 3; j <= Math.min(n, i + 9); j++) {
      if (LIST.has(low.slice(i, j)) && best[i] + 1 < best[j]) best[j] = best[i] + 1;
    }
  }
  return best[n] === Infinity ? null : best[n];
}

/// Scores a list of words, each on its own and against the words before it.
class Phrase {
  private memo = new Map<string, number>();
  /// `apart`: the words came from pulling a passphrase apart, so only a piece
  /// that looks like a word (a common short word, or three letters or more
  /// with vowels) is taken for one.
  constructor(
    private charBits: number,
    private apart = false,
  ) {}

  private dp(chars: string[]): number {
    return tokenBits(chars, this.charBits, this.memo);
  }

  bits(tokens: string[]): number {
    const seen: { low: string; chars: string[] }[] = [];
    let total = 0;
    for (const token of tokens.slice(0, MAX_TOKENS)) {
      const low = token.toLowerCase();
      // A word counts once however often it is repeated.
      if (seen.some((s) => s.low === low)) continue;
      const chars = Array.from(token);
      total += this.word(token, low, chars, seen);
      seen.push({ low, chars });
    }
    return total;
  }

  private word(token: string, low: string, chars: string[], seen: { low: string; chars: string[] }[]): number {
    if (/^[a-zA-Z]+$/.test(token) && LIST.has(low)) return LIST_WORD_BITS + caseBits(chars);
    const whole = this.dp(chars);
    let cost = whole;
    const wordLike = !this.apart || couldBeWord(token);
    if (wordShaped(token) && wordLike) {
      const letters = chars.length;
      const caps = caseBits(chars);
      if (letters <= MAX_WORD) {
        cost = Math.min(cost, typedWordBits(letters) + caps);
      } else {
        // Words typed without spaces. Generate's words are recognised and
        // worth what they are; anything else is about a dictionary word for
        // every five letters, not a random letter each.
        const listed = listWordCount(low);
        const glued = listed !== null ? listed * LIST_WORD_BITS : lettersBits(letters);
        cost = Math.min(cost, glued + caps);
      }
    }
    // A word that only extends an earlier one ("aaa aaaa", "abc abcd", "qwe
    // qwer") is worth what its new characters add in context, and a word that
    // is the start of an earlier one is worth little more than its length.
    // Only the longest earlier word it extends is tried, which keeps this to
    // one more description per word.
    let longest: { low: string; chars: string[] } | null = null;
    for (const before of seen) {
      if (low.length > before.low.length && low.startsWith(before.low)) {
        if (!longest || before.low.length > longest.low.length) longest = before;
      } else if (before.low.startsWith(low)) {
        cost = Math.min(cost, Math.log2(before.chars.length));
      }
    }
    if (longest) cost = Math.min(cost, 1 + Math.max(0, whole - this.dp(longest.chars)));
    return cost;
  }
}

/// The same passphrase with its words pulled apart: marks and underscores
/// between words become spaces, words written together in capitals
/// ("TheCatSat") are split, and so are words from the digits next to them
/// ("Butterfly2024"). Null when nothing changes, or when what comes apart
/// does not look like words, so a random password keeps its random score.
/// Also returns what the way of joining is worth: one choice among about
/// thirty-two, and every other mark at a symbol's worth.
function pulledApart(trimmed: string): { tokens: string[]; bits: number } | null {
  const marks = new Map<string, number>();
  let changed = false;
  const tokens: string[] = [];
  for (const raw of trimmed.split(/[\s-]+/).filter(Boolean)) {
    const pieces = raw.split(/[^\p{L}\p{N}]+/u);
    if (pieces.length > 1 || pieces[0] !== raw) {
      changed = true;
      for (const m of raw.match(/[^\p{L}\p{N}]/gu) ?? []) marks.set(m, (marks.get(m) ?? 0) + 1);
    }
    for (const piece of pieces.filter(Boolean)) {
      // Letters from digits, where the letters are three or more.
      const parts = piece
        .replace(/(\p{L}{3,})(?=\p{N})/gu, "$1 ")
        .replace(/(\p{N})(?=\p{L}{3,})/gu, "$1 ")
        .split(" ");
      if (parts.length > 1) changed = true;
      for (const part of parts) {
        // Capitals between words, when most of what that gives is a word of
        // three letters or more.
        // Only true camel case: an optional word in lower case, then words
        // that each start with a capital and go on in lower case, at least
        // two of them words of three letters or more. Every other piece must
        // be a common short word ("I", "On", "Be"), except for one stray piece
        // of up to three letters ("JohnFKennedy"), which is priced as random
        // characters. Random letters rarely look like that.
        const segs = /^\p{L}+$/u.test(part) ? (part.match(/\p{Lu}?\p{Ll}+|\p{Lu}(?=\p{Lu}\p{Ll}|$)/gu) ?? [part]) : [part];
        const long = segs.filter((g) => g.length >= 3 && hasVowel(g)).length;
        const stray = segs.filter((g) => !(g.length >= 3 ? hasVowel(g) : SHORT_WORDS.has(g.toLowerCase())));
        const camel =
          segs.length > 1 &&
          segs.join("") === part &&
          segs.every((g, k) => k === 0 || /^\p{Lu}/u.test(g)) &&
          long >= 2 &&
          stray.length <= 1 &&
          stray.every((g) => g.length <= 3);
        if (camel) {
          changed = true;
          // The capitals are the way of joining, paid for once below.
          tokens.push(...segs.map((g) => g.toLowerCase()));
        } else {
          tokens.push(part);
        }
      }
    }
  }
  if (!changed) return null;
  // Only when the pieces look like a phrase: each piece a word (a common
  // short word, or three letters or more with a vowel, in one case or with a
  // capital first) or digits alone, with at least one word of three letters
  // or more. One stray piece is allowed and priced as random characters: a
  // single character beside at least one word ("Butterfly2024!x"), or up to
  // three characters beside at least two ("John_F_Kennedy_1963"). A random
  // password usually leaves more than that, and keeps its first score.
  const isWord = (t: string) => wordShaped(t) && couldBeWord(t);
  const stray = tokens.filter((t) => !(/^\p{N}+$/u.test(t) || isWord(t)));
  const longWords = tokens.filter((t) => (Array.from(t).length >= 3 || CASELESS_RUN.test(t)) && isWord(t)).length;
  if (longWords === 0 || stray.length > 1) return null;
  if (stray.length === 1) {
    const len = Array.from(stray[0]).length;
    if (len > 3 || (len > 1 && longWords < 2)) return null;
  }
  let bits = SEPARATOR_BITS;
  const counts = [...marks.values()].sort((a, b) => b - a);
  for (const c of counts.slice(1)) bits += c * Math.log2(33);
  return { tokens, bits };
}

export interface PassphraseVerdict {
  ok: boolean;
  bits: number;
  dicewareWords: number;
}

/// An estimate of how many guesses a passphrase would take, in bits. It is a
/// heuristic: it knows the Generate word list, a short list of common password
/// words, number words, l33t spellings, runs like "abc" and "123", walks along
/// a QWERTY keyboard and two of them woven together, years, repetition, a word
/// that only extends another in the same phrase, and words joined by marks,
/// underscores, capitals or digits instead of spaces. A word of letters it does
/// not know is taken to be a dictionary word, and so is a run of letters from a
/// script without capitals; anything else it does not recognise is scored as random characters. It stops the patterns people
/// reach for; it cannot promise a typed passphrase is as strong as it scores.
export function estimatePassphrase(passphrase: string): PassphraseVerdict {
  const typed = passphrase.trim().slice(0, MAX_INPUT);
  // Compatibility forms folded (full-width "ｐａｓｓ" reads as "pass"), for the
  // estimate only: the passphrase itself, and what the key is derived from,
  // stay exactly as typed. The lower of the two scores counts, because NFKC
  // also expands some single characters into many ("ﷺ" into eighteen), which
  // must not buy eighteen characters' worth of bits.
  const folded = passphrase.normalize("NFKC").trim().slice(0, MAX_INPUT);
  let bits = scoreText(asciiDigits(typed));
  if (folded !== typed) bits = Math.min(bits, scoreText(asciiDigits(folded)));

  const tokens = typed.length ? typed.split(/[\s-]+/).filter(Boolean) : [];
  const dicewareWords =
    tokens.length > 0 && tokens.every((t) => /^[a-z]+$/.test(t) && LIST.has(t)) ? new Set(tokens).size : 0;
  return {
    ok: bits >= MIN_PASSPHRASE_BITS,
    bits: Math.round(bits),
    dicewareWords,
  };
}

/// The estimate for one form of the passphrase, already trimmed.
function scoreText(trimmed: string): number {
  const tokens = trimmed.length ? trimmed.split(/[\s-]+/).filter(Boolean) : [];
  let pool = 0;
  for (const p of CHAR_POOLS) if (p.re.test(trimmed)) pool += p.size;
  const charBits = Math.log2(Math.max(pool, 2));

  let bits = new Phrase(charBits).bits(tokens);
  // Scored again with the words pulled apart, and the lower score counts:
  // "the_cat_sat_on_the_mat" is the same guess as "the cat sat on the mat".
  const apart = pulledApart(trimmed);
  if (apart) bits = Math.min(bits, new Phrase(charBits, true).bits(apart.tokens) + apart.bits);
  return bits;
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
