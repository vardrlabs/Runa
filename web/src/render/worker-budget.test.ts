import { Worker } from "node:worker_threads";
import { fileURLToPath } from "node:url";
import { dirname } from "node:path";
import { build } from "esbuild";
import { beforeAll, describe, expect, it } from "vitest";
import { PreviewRenderer, type PreviewOutcome, type WorkerLike } from "./preview";

/// The real pipeline, in a real thread, behind the real renderer: the same
/// shape as the browser, where `worker.ts` runs `handleRenderRequest` in a
/// module Worker. The inputs are the ones the December 2026 audit used (R2);
/// on the main thread, 50 KB of the first froze a peer's tab for 7 seconds.
const HOSTILE: Record<string, string> = {
  emphMixed: "*_".repeat(25_000),
  emphasis: "*a_".repeat(16_666),
  tableRows: "|a|b|\n|-|-|\n" + "|b\n".repeat(33_333),
  lazyQuote: ">a\nb\n".repeat(20_000),
  nestedListCompact: "- ".repeat(12_500) + "x",
};

const BUDGET_MS = 1500;
let code = "";

beforeAll(async () => {
  // The thread runs a bundle, as the browser does, so it needs nothing from
  // vitest's transform and nothing from the Node version's TypeScript support.
  const out = await build({
    stdin: {
      contents: `
        import { parentPort } from "node:worker_threads";
        import { handleRenderRequest } from "./protocol";
        parentPort.on("message", (m) => {
          void handleRenderRequest(m).then((r) => { if (r) parentPort.postMessage(r); });
        });
        parentPort.postMessage({ type: "ready" });
      `,
      resolveDir: dirname(fileURLToPath(import.meta.url)),
      loader: "ts",
    },
    bundle: true,
    format: "esm",
    platform: "node",
    write: false,
    logLevel: "silent",
  });
  code = out.outputFiles[0].text;
}, 60_000);

class ThreadWorker implements WorkerLike {
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onerror: ((e: unknown) => void) | null = null;
  private readonly w = new Worker(new URL(`data:text/javascript;base64,${Buffer.from(code).toString("base64")}`));
  constructor() {
    this.w.on("message", (data) => this.onmessage?.({ data }));
    this.w.on("error", (e) => this.onerror?.(e));
  }
  postMessage(m: unknown): void {
    this.w.postMessage(m);
  }
  terminate(): void {
    void this.w.terminate();
  }
}

/// Renders once, and measures how long this thread went without running a
/// timer meanwhile: the stand-in for a frozen tab.
async function renderOnce(source: string): Promise<{ outcome: PreviewOutcome; ms: number; longestStallMs: number }> {
  let last = performance.now();
  let longestStallMs = 0;
  const probe = setInterval(() => {
    const now = performance.now();
    longestStallMs = Math.max(longestStallMs, now - last);
    last = now;
  }, 20);
  const started = performance.now();
  try {
    const outcome = await new Promise<PreviewOutcome>((resolve) => {
      const r = new PreviewRenderer(
        () => new ThreadWorker(),
        (o) => {
          r.dispose();
          resolve(o);
        },
        { budgetMs: BUDGET_MS, startupMs: 20_000 },
      );
      r.render(source);
    });
    return { outcome, ms: performance.now() - started, longestStallMs };
  } finally {
    clearInterval(probe);
  }
}

describe("a hostile document in the preview", () => {
  for (const [name, source] of Object.entries(HOSTILE)) {
    it(`is stopped at the budget without freezing the page: ${name}, ${source.length} bytes`, async () => {
      const { outcome, ms, longestStallMs } = await renderOnce(source);
      expect(outcome).toEqual({ kind: "too-complex" });
      // The budget starts when the worker says it is ready, so allow for the
      // bundle loading in a fresh thread on a slow machine.
      expect(ms).toBeLessThan(BUDGET_MS + 8000);
      expect(longestStallMs).toBeLessThan(500);
    });
  }

  it("still renders an ordinary 50 KB document, sanitised", async () => {
    const source = ("Some **bold** text and a [link](https://example.org).\n\n<img src=x onerror=alert(1)>\n\n").repeat(600);
    const { outcome, longestStallMs } = await renderOnce(source);
    expect(outcome.kind).toBe("rendered");
    const html = outcome.kind === "rendered" ? outcome.html : "";
    expect(html).toContain("<strong>bold</strong>");
    expect(html).toContain('rel="noopener noreferrer nofollow"');
    expect(html).not.toMatch(/onerror|<img/i);
    expect(longestStallMs).toBeLessThan(500);
  });
});
