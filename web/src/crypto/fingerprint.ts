import WORDLIST from "./wordlist2048.txt?raw";

export const WORDS: readonly string[] = WORDLIST.trim().split("\n").map((w) => w.trim());

if (WORDS.length !== 2048) {
  throw new Error(`wordlist must contain exactly 2048 words, found ${WORDS.length}`);
}

export const FP_WORD_COUNT = 6;

function bitsFrom(seed: Uint8Array): number[] {
  const bits: number[] = [];
  for (const byte of seed) {
    for (let i = 7; i >= 0; i--) bits.push((byte >> i) & 1);
  }
  return bits;
}

function wordsFromBits(seed: Uint8Array, count: number, offset = 0): string[] {
  const bits = bitsFrom(seed);
  const out: string[] = [];
  for (let i = 0; i < count; i++) {
    let idx = 0;
    for (let b = 0; b < 11; b++) {
      idx = (idx << 1) | (bits[offset + i * 11 + b] ?? 0);
    }
    out.push(WORDS[idx]);
  }
  return out;
}

export function fingerprintWords(fingerprintSeed: Uint8Array): string[] {
  return wordsFromBits(fingerprintSeed, FP_WORD_COUNT);
}

export function randomWordIndices(count: number): number[] {
  const raw = new Uint16Array(count);
  crypto.getRandomValues(raw);
  return Array.from(raw, (v) => v & 2047);
}

/// Four hex characters. Exported so the suffix can be added or removed from
/// a name someone has already typed, rather than regenerating the whole name
/// and throwing their words away.
export function randomHexSuffix(): string {
  const b = new Uint8Array(2);
  crypto.getRandomValues(b);
  return Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
}

export function generateRoomName(withSuffix: boolean): string {
  const [a, b] = randomWordIndices(2);
  if (!withSuffix) return `${WORDS[a]}-${WORDS[b]}`;
  const suffixBytes = new Uint8Array(2);
  crypto.getRandomValues(suffixBytes);
  const hex4 = Array.from(suffixBytes)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
  return `${WORDS[a]}-${WORDS[b]}-${hex4.slice(0, 4)}`;
}

/// Distinct words: the strength estimate counts a repeated word once, so a
/// draw that repeated one would come out weaker than it says.
export function generateDicewarePassphrase(words = 4): string {
  if (!Number.isInteger(words) || words < 1 || words > WORDS.length) throw new RangeError("word count out of range");
  const picked = new Set<number>();
  while (picked.size < words) {
    for (const i of randomWordIndices(words - picked.size)) picked.add(i);
  }
  return [...picked].map((i) => WORDS[i]).join(" ");
}
