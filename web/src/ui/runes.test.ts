import { describe, expect, it } from "vitest";
import { CAP, RUNES, freeSpot, pointsAlong, type Box } from "./runes";

/// The same numbers every run, so a failure can be looked at.
function sequence(seed: number): () => number {
  return () => {
    seed = (seed * 1664525 + 1013904223) % 4294967296;
    return seed / 4294967296;
  };
}

describe("the runes behind the front page", () => {
  it("are the four that spell RÚNA and no others", () => {
    expect(RUNES.map((r) => r.name).join("")).toBe("RUNA");
  });

  it("are no wider than the room freeSpot keeps for them", () => {
    for (const r of RUNES) expect(r.width, r.name).toBeLessThanOrEqual(CAP / 2);
  });

  it("are drawn whole: points from the top to the baseline, inside the letter", () => {
    for (const r of RUNES) {
      const points = pointsAlong(r, 200);
      expect(points).toHaveLength(200);
      const ys = points.map((p) => p[1]);
      expect(Math.min(...ys), r.name).toBeLessThan(0.02);
      expect(Math.max(...ys), r.name).toBeGreaterThan(0.98);
      for (const [x, y] of points) {
        expect(x).toBeGreaterThanOrEqual(0);
        expect(x).toBeLessThanOrEqual(r.width / CAP);
        expect(y).toBeGreaterThanOrEqual(0);
        expect(y).toBeLessThanOrEqual(1);
      }
    }
  });
});

describe("where a rune may stand", () => {
  const form: Box = { left: 300, top: 100, right: 900, bottom: 700 };

  it("never over the text, and never past the edge", () => {
    const random = sequence(7);
    let found = 0;
    for (let i = 0; i < 500; i++) {
      const s = freeSpot(1200, 800, 180, [form], random);
      if (!s) continue;
      found++;
      const right = s.x + s.height / 2;
      const bottom = s.y + s.height;
      expect(s.x >= 0 && s.y >= 0 && right <= 1200 && bottom <= 800).toBe(true);
      expect(s.x < form.right && right > form.left && s.y < form.bottom && bottom > form.top).toBe(false);
    }
    expect(found).toBeGreaterThan(400);
  });

  it("nowhere, when the text fills the page", () => {
    const all: Box = { left: 0, top: 0, right: 390, bottom: 844 };
    expect(freeSpot(390, 844, 120, [all], sequence(1))).toBeNull();
    expect(freeSpot(40, 40, 120, [], sequence(1))).toBeNull();
  });
});
