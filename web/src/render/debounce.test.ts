import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { debounceWithCeiling } from "./debounce";

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

describe("the preview's pause before drawing", () => {
  it("draws the newest text once edits pause", () => {
    const ran: string[] = [];
    const d = debounceWithCeiling(150, 1000, (v: string) => ran.push(v));
    d.push("a");
    vi.advanceTimersByTime(100);
    d.push("ab");
    vi.advanceTimersByTime(149);
    expect(ran).toEqual([]);
    vi.advanceTimersByTime(1);
    expect(ran).toEqual(["ab"]);
  });

  it("still draws every edit within a second while edits keep arriving", () => {
    // Someone typing without a pause used to keep the preview from drawing
    // at all, for as long as they kept going.
    const ran: Array<{ at: number; v: string }> = [];
    const d = debounceWithCeiling(150, 1000, (v: string) => ran.push({ at: Date.now(), v }));
    const pushedAt: number[] = [];
    let text = "";
    for (let t = 0; t < 5000; t += 60) {
      text += "x";
      d.push(text);
      pushedAt.push(Date.now());
      vi.advanceTimersByTime(60);
    }
    expect(ran.length).toBeGreaterThanOrEqual(4);
    // Every edit is on screen within a second of arriving...
    for (const [i, at] of pushedAt.entries()) {
      const drawn = ran.find((r) => r.v.length >= i + 1);
      if (drawn) expect(drawn.at - at).toBeLessThanOrEqual(1000);
    }
    // ...each draw takes the newest text there is...
    for (const r of ran) expect(r.v).toBe(text.slice(0, pushedAt.filter((p) => p < r.at).length));
    // ...and the last edit is drawn once they stop.
    vi.advanceTimersByTime(150);
    expect(ran.at(-1)?.v).toBe(text);
  });

  it("draws nothing after it is cancelled", () => {
    const ran: string[] = [];
    const d = debounceWithCeiling(150, 1000, (v: string) => ran.push(v));
    d.push("a");
    d.cancel();
    vi.advanceTimersByTime(5000);
    expect(ran).toEqual([]);
    d.push("b");
    vi.advanceTimersByTime(150);
    expect(ran).toEqual(["b"]);
  });
});
