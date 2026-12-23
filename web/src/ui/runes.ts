/// The runes in the sky behind the front page, as straight strokes on the
/// Vardr Runes grid: units of 1/700 of the letter's height, y up from the
/// baseline.
///
/// Only the four that spell RÚNA, and that is deliberate. A random pick from
/// the whole alphabet also draws the few that hate groups use as badges.
export interface Rune {
  name: string;
  width: number;
  strokes: [number, number][][];
}

export const CAP = 700;

export const RUNES: Rune[] = [
  { name: "R", width: 320, strokes: [[[0, 0], [0, 700]], [[0, 700], [290, 525], [0, 350]], [[0, 350], [320, 0]]] },
  { name: "U", width: 340, strokes: [[[0, 0], [0, 700], [340, 440], [340, 0]]] },
  { name: "N", width: 280, strokes: [[[140, 0], [140, 700]], [[0, 450], [280, 250]]] },
  { name: "A", width: 280, strokes: [[[0, 0], [0, 700]], [[0, 700], [280, 440]], [[0, 440], [280, 180]]] },
];

/// `n` points spread evenly along the strokes, in letter heights, y down.
export function pointsAlong(rune: Rune, n: number): [number, number][] {
  const segments: { a: [number, number]; b: [number, number]; length: number }[] = [];
  let total = 0;
  for (const stroke of rune.strokes) {
    for (let i = 1; i < stroke.length; i++) {
      const [a, b] = [stroke[i - 1], stroke[i]];
      const length = Math.hypot(b[0] - a[0], b[1] - a[1]);
      segments.push({ a, b, length });
      total += length;
    }
  }
  const out: [number, number][] = [];
  for (let i = 0; i < n; i++) {
    let along = (i / n) * total;
    for (const { a, b, length } of segments) {
      if (along <= length) {
        const f = along / length;
        out.push([(a[0] + (b[0] - a[0]) * f) / CAP, 1 - (a[1] + (b[1] - a[1]) * f) / CAP]);
        break;
      }
      along -= length;
    }
  }
  return out;
}

export interface Box {
  left: number;
  top: number;
  right: number;
  bottom: number;
}

const MARGIN = 14;
const TRIES = 60;
const SMALLEST = 56;

/// Somewhere on a `w` by `h` page where a rune up to `height` tall touches
/// none of `taken`, or null when there is no room for one: text is never drawn
/// over. `random` gives numbers from 0 up to 1.
export function freeSpot(
  w: number,
  h: number,
  height: number,
  taken: Box[],
  random: () => number,
): { x: number; y: number; height: number } | null {
  for (let i = 0; i < TRIES; i++) {
    // It settles for a smaller one after a while.
    if (i > TRIES / 3) height = Math.max(SMALLEST, height * 0.97);
    const width = height / 2; // the widest of the four is just under half its height
    if (w < width + 2 * MARGIN || h < height + 2 * MARGIN) continue;
    const x = MARGIN + random() * (w - width - 2 * MARGIN);
    const y = MARGIN + random() * (h - height - 2 * MARGIN);
    const hit = taken.some(
      (b) => x < b.right + MARGIN && x + width > b.left - MARGIN && y < b.bottom + MARGIN && y + height > b.top - MARGIN,
    );
    if (!hit) return { x, y, height };
  }
  return null;
}
