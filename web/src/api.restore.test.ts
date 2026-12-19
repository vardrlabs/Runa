import { afterEach, describe, expect, it, vi } from "vitest";
import { Api, RESTORE_TIMEOUT_MS } from "./api";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("presenting a restart ticket", () => {
  /// A presentation that hangs must give up, so the page falls back to the
  /// JOIN instead of sitting on "connecting" until the browser gives up.
  it("gives up after a bounded time", async () => {
    let signal: AbortSignal | undefined;
    vi.stubGlobal(
      "fetch",
      vi.fn((_url: string, init: RequestInit) => {
        signal = init.signal ?? undefined;
        return Promise.resolve(new Response(null, { status: 201 }));
      }),
    );
    expect(await new Api("https://relay.invalid").restoreRoom("t")).toBe("restored");
    expect(signal).toBeInstanceOf(AbortSignal);
    expect(RESTORE_TIMEOUT_MS).toBeLessThanOrEqual(10_000);
  });

  it("reads 200 and 201 alike, and asks for a retry on 503", async () => {
    for (const [status, want] of [
      [200, "restored"],
      [201, "restored"],
      [503, "retry"],
      [410, "gone"],
      [409, "name-taken"],
    ] as const) {
      vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(new Response(null, { status }))));
      expect(await new Api("https://relay.invalid").restoreRoom("t")).toBe(want);
    }
  });
});
