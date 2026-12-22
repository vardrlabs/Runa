import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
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

  /// Older browsers can run the page but lack `AbortSignal.timeout`. Calling
  /// it threw before anything was sent, so the ticket was never presented.
  describe("in a browser without AbortSignal.timeout", () => {
    const real = AbortSignal.timeout;
    beforeEach(() => {
      Object.defineProperty(AbortSignal, "timeout", { value: undefined, configurable: true, writable: true });
      vi.useFakeTimers();
    });
    afterEach(() => {
      Object.defineProperty(AbortSignal, "timeout", { value: real, configurable: true, writable: true });
      vi.useRealTimers();
    });

    it("still presents the ticket, and leaves no timer behind", async () => {
      const fetched = vi.fn(() => Promise.resolve(new Response(null, { status: 201 })));
      vi.stubGlobal("fetch", fetched);
      expect(await new Api("https://relay.invalid").restoreRoom("t")).toBe("restored");
      expect(fetched).toHaveBeenCalledTimes(1);
      expect(vi.getTimerCount()).toBe(0);
    });

    it("still gives up after the same time", async () => {
      vi.stubGlobal(
        "fetch",
        vi.fn(
          (_url: string, init: RequestInit) =>
            new Promise((_, reject) => init.signal!.addEventListener("abort", () => reject(new Error("aborted")))),
        ),
      );
      let gaveUp = false;
      const asking = new Api("https://relay.invalid").restoreRoom("t").catch(() => (gaveUp = true));
      await vi.advanceTimersByTimeAsync(RESTORE_TIMEOUT_MS - 1);
      expect(gaveUp).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await asking;
      expect(gaveUp).toBe(true);
    });
  });
});
