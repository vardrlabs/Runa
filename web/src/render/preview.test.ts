import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_BUDGET, PreviewRenderer, type PreviewOutcome, type WorkerLike } from "./preview";

const RETRY_MS = DEFAULT_BUDGET.retryMs;

/// A stand-in for the render worker that answers only when told to.
class FakeWorker implements WorkerLike {
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onerror: ((e: unknown) => void) | null = null;
  sent: { id: number; source: string }[] = [];
  terminated = false;
  postMessage(m: { id: number; source: string }): void {
    this.sent.push(m);
  }
  terminate(): void {
    this.terminated = true;
  }
  ready(): void {
    this.onmessage?.({ data: { type: "ready" } });
  }
  answer(html: string, index = this.sent.length - 1): void {
    this.onmessage?.({ data: { type: "rendered", id: this.sent[index].id, html } });
  }
}

function setup(budgetMs = 1500) {
  const workers: FakeWorker[] = [];
  const outcomes: PreviewOutcome[] = [];
  const r = new PreviewRenderer(
    () => {
      const w = new FakeWorker();
      workers.push(w);
      return w;
    },
    (o) => outcomes.push(o),
    { ...DEFAULT_BUDGET, budgetMs, startupMs: 10_000 },
  );
  return { r, workers, outcomes };
}

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

describe("the preview renderer", () => {
  it("hands the document to its worker and shows what comes back", () => {
    const { r, workers, outcomes } = setup();
    r.render("# hi");
    workers[0].ready();
    expect(workers[0].sent).toEqual([{ id: 1, source: "# hi" }]);
    workers[0].answer("<h1>hi</h1>");
    expect(outcomes).toEqual([{ kind: "rendered", html: "<h1>hi</h1>", source: "# hi" }]);
  });

  it("stops a render that runs past its budget, starts a fresh worker, and says why", () => {
    const { r, workers, outcomes } = setup(1500);
    r.render("*_".repeat(25_000));
    workers[0].ready();
    vi.advanceTimersByTime(1499);
    expect(outcomes).toEqual([]);
    vi.advanceTimersByTime(1);
    expect(workers[0].terminated).toBe(true);
    expect(outcomes).toEqual([{ kind: "too-complex" }]);
    r.render("fine");
    expect(workers).toHaveLength(2);
    workers[1].ready();
    workers[1].answer("<p>fine</p>");
    expect(outcomes.at(-1)).toEqual({ kind: "rendered", html: "<p>fine</p>", source: "fine" });
  });

  it("does not count the worker's own start-up against the budget", () => {
    const { r, workers, outcomes } = setup(1500);
    r.render("a");
    vi.advanceTimersByTime(5000);
    expect(outcomes).toEqual([]);
    workers[0].ready();
    workers[0].answer("<p>a</p>");
    expect(outcomes).toEqual([{ kind: "rendered", html: "<p>a</p>", source: "a" }]);
  });

  it("stops a worker that never starts, says so, and tries again by itself", () => {
    // A slow network or a loaded phone at join can keep the worker from
    // loading in time. Nothing else would ask for a render until someone
    // edits, so the preview stayed blank and the PDF refused.
    const { r, workers, outcomes } = setup();
    r.render("a");
    vi.advanceTimersByTime(10_000);
    expect(workers[0].terminated).toBe(true);
    expect(outcomes).toEqual([{ kind: "not-started", retrying: true }]);
    vi.advanceTimersByTime(RETRY_MS[0] - 1);
    expect(workers).toHaveLength(1);
    vi.advanceTimersByTime(1);
    expect(workers).toHaveLength(2);
    workers[1].ready();
    expect(workers[1].sent.map((m) => m.source)).toEqual(["a"]);
    workers[1].answer("<p>a</p>");
    expect(outcomes.at(-1)).toEqual({ kind: "rendered", html: "<p>a</p>", source: "a" });
  });

  it("counts a worker script that fails to load as not started", () => {
    const { r, workers, outcomes } = setup();
    r.render("a");
    workers[0].onerror?.(new Event("error"));
    expect(outcomes).toEqual([{ kind: "not-started", retrying: true }]);
    vi.advanceTimersByTime(RETRY_MS[0]);
    expect(workers).toHaveLength(2);
  });

  it("tries a bounded number of times, waiting longer each time, then says it has stopped", () => {
    const { r, workers, outcomes } = setup();
    r.render("a");
    for (const wait of RETRY_MS) {
      vi.advanceTimersByTime(10_000);
      const before = workers.length;
      vi.advanceTimersByTime(wait - 1);
      expect(workers).toHaveLength(before);
      vi.advanceTimersByTime(1);
      expect(workers).toHaveLength(before + 1);
    }
    vi.advanceTimersByTime(10_000);
    expect(outcomes.at(-1)).toEqual({ kind: "not-started", retrying: false });
    expect(workers).toHaveLength(RETRY_MS.length + 1);
    vi.advanceTimersByTime(10 * 60_000);
    expect(workers).toHaveLength(RETRY_MS.length + 1);
    // An edit still starts one, as it always did.
    r.render("b");
    expect(workers).toHaveLength(RETRY_MS.length + 2);
  });

  it("starts afresh at once for an edit made while it waits to try again", () => {
    const { r, workers } = setup();
    r.render("a");
    vi.advanceTimersByTime(10_000);
    r.render("b");
    expect(workers).toHaveLength(2);
    expect(workers[1].sent.map((m) => m.source)).toEqual(["b"]);
    workers[1].ready();
    workers[1].answer("<p>b</p>");
    vi.advanceTimersByTime(60_000);
    // The wait was for "a", which "b" replaced: no second start for it.
    expect(workers.flatMap((w) => w.sent.map((m) => m.source))).toEqual(["a", "b"]);
  });

  it("does not try again after a worker that had started crashes", () => {
    // A crash while drawing is most likely the document's doing; the next
    // edit starts a new worker, as before.
    const { r, workers, outcomes } = setup();
    r.render("x");
    workers[0].ready();
    workers[0].onerror?.(new Event("error"));
    expect(outcomes).toEqual([{ kind: "failed" }]);
    vi.advanceTimersByTime(10 * 60_000);
    expect(workers).toHaveLength(1);
  });

  it("keeps one render in flight and renders only the newest text after it", () => {
    const { r, workers, outcomes } = setup();
    r.render("one");
    workers[0].ready();
    r.render("two");
    r.render("three");
    expect(workers[0].sent.map((m) => m.source)).toEqual(["one"]);
    workers[0].answer("<p>one</p>");
    expect(workers[0].sent.map((m) => m.source)).toEqual(["one", "three"]);
    workers[0].answer("<p>three</p>");
    expect(outcomes.map((o) => (o.kind === "rendered" ? o.html : o.kind))).toEqual(["<p>one</p>", "<p>three</p>"]);
  });

  it("says which text each render was drawn from, so an export can tell it is current", () => {
    // "two" was overtaken while "one" was drawing, and never drawn. What is
    // on screen after the second answer is "three", not "two".
    const { r, workers, outcomes } = setup();
    r.render("one");
    workers[0].ready();
    r.render("two");
    r.render("three");
    workers[0].answer("<p>one</p>");
    workers[0].answer("<p>three</p>");
    expect(outcomes.map((o) => (o.kind === "rendered" ? o.source : o.kind))).toEqual(["one", "three"]);
  });

  it("moves on to the newest text after a render is stopped", () => {
    const { r, workers, outcomes } = setup();
    r.render("slow");
    workers[0].ready();
    r.render("next");
    vi.advanceTimersByTime(1500);
    expect(outcomes).toEqual([{ kind: "too-complex" }]);
    expect(workers[1].sent.map((m) => m.source)).toEqual(["next"]);
  });

  it("empties at once for an empty document, and drops an answer still on its way", () => {
    const { r, workers, outcomes } = setup();
    r.render("old");
    workers[0].ready();
    r.render("");
    expect(outcomes).toEqual([{ kind: "rendered", html: "", source: "" }]);
    workers[0].answer("<p>old</p>", 0);
    expect(outcomes).toEqual([{ kind: "rendered", html: "", source: "" }]);
  });

  it("reports a render that failed, and ignores answers it did not ask for", () => {
    const { r, workers, outcomes } = setup();
    r.render("x");
    workers[0].ready();
    workers[0].onmessage?.({ data: { type: "rendered", id: 99, html: "<p>stale</p>" } });
    workers[0].onmessage?.({ data: { type: "rendered", id: 1, html: 42 } });
    workers[0].onmessage?.({ data: "junk" });
    expect(outcomes).toEqual([]);
    workers[0].onmessage?.({ data: { type: "failed", id: 1 } });
    expect(outcomes).toEqual([{ kind: "failed" }]);
  });

  it("reports a worker that crashed, and starts a new one for the next change", () => {
    const { r, workers, outcomes } = setup();
    r.render("x");
    workers[0].ready();
    workers[0].onerror?.(new Event("error"));
    expect(workers[0].terminated).toBe(true);
    expect(outcomes).toEqual([{ kind: "failed" }]);
    r.render("y");
    expect(workers).toHaveLength(2);
  });

  it("stops its worker for good when disposed", () => {
    const { r, workers, outcomes } = setup();
    r.render("x");
    workers[0].ready();
    r.dispose();
    expect(workers[0].terminated).toBe(true);
    vi.advanceTimersByTime(5000);
    r.render("y");
    expect(workers).toHaveLength(1);
    expect(outcomes).toEqual([]);
  });

  it("keeps the last render and says why when the HTML would be too large", () => {
    const { r, workers, outcomes } = setup();
    r.render("a");
    workers[0].ready();
    workers[0].answer("<p>a</p>");
    r.render("[a] ".repeat(1000));
    workers[0].onmessage?.({ data: { type: "too-large", id: workers[0].sent[1].id } });
    expect(outcomes).toEqual([{ kind: "rendered", html: "<p>a</p>", source: "a" }, { kind: "too-large" }]);
    // The worker answered, so it is kept for the next render.
    expect(workers[0].terminated).toBe(false);
    r.render("b");
    expect(workers).toHaveLength(1);
    expect(workers[0].sent.at(-1)?.source).toBe("b");
  });
});

describe("a render for the PDF export", () => {
  it("renders the text it was given in the same worker, and answers only the export", async () => {
    const { r, workers, outcomes } = setup();
    const result = r.snapshot("# exported");
    workers[0].ready();
    expect(workers[0].sent.map((m) => m.source)).toEqual(["# exported"]);
    workers[0].answer("<h1>exported</h1>");
    await expect(result).resolves.toEqual({ kind: "rendered", html: "<h1>exported</h1>", source: "# exported" });
    // The preview did not see it: what it shows is still its own last render.
    expect(outcomes).toEqual([]);
  });

  it("goes ahead of preview text waiting, and after the render already in flight", async () => {
    const { r, workers, outcomes } = setup();
    r.render("one");
    workers[0].ready();
    r.render("two");
    const result = r.snapshot("now");
    // The preview's answer for "one" is not the export's.
    workers[0].answer("<p>one</p>");
    expect(workers[0].sent.map((m) => m.source)).toEqual(["one", "now"]);
    workers[0].answer("<p>now</p>");
    await expect(result).resolves.toEqual({ kind: "rendered", html: "<p>now</p>", source: "now" });
    expect(workers[0].sent.map((m) => m.source)).toEqual(["one", "now", "two"]);
    workers[0].answer("<p>two</p>");
    expect(outcomes.map((o) => (o.kind === "rendered" ? o.source : o.kind))).toEqual(["one", "two"]);
  });

  it("is held to the same budget, and its stall is the export's alone", async () => {
    const { r, workers, outcomes } = setup(1500);
    r.render("fine");
    workers[0].ready();
    workers[0].answer("<p>fine</p>");
    const result = r.snapshot("*_".repeat(25_000));
    vi.advanceTimersByTime(1500);
    await expect(result).resolves.toEqual({ kind: "too-complex" });
    expect(workers[0].terminated).toBe(true);
    // The preview still shows "fine" and was not told it stalled.
    expect(outcomes).toEqual([{ kind: "rendered", html: "<p>fine</p>", source: "fine" }]);
  });

  it("passes on the worker's refusal of HTML that is too large", async () => {
    const { r, workers } = setup();
    const result = r.snapshot("[a] ".repeat(1000));
    workers[0].ready();
    workers[0].onmessage?.({ data: { type: "too-large", id: workers[0].sent[0].id } });
    await expect(result).resolves.toEqual({ kind: "too-large" });
  });

  it("is not dropped when the preview empties, and is not retried as preview text", async () => {
    const { r, workers, outcomes } = setup();
    const result = r.snapshot("kept");
    r.render("");
    expect(outcomes).toEqual([{ kind: "rendered", html: "", source: "" }]);
    vi.advanceTimersByTime(10_000);
    await expect(result).resolves.toEqual({ kind: "not-started", retrying: false });
    vi.advanceTimersByTime(60_000);
    expect(workers.flatMap((w) => w.sent.map((m) => m.source))).toEqual(["kept"]);
    expect(outcomes).toHaveLength(1);
  });

  it("answers at once for an empty document, and fails once disposed", async () => {
    const { r, workers } = setup();
    await expect(r.snapshot("")).resolves.toEqual({ kind: "rendered", html: "", source: "" });
    const result = r.snapshot("x");
    r.dispose();
    await expect(result).resolves.toEqual({ kind: "failed" });
    await expect(r.snapshot("y")).resolves.toEqual({ kind: "failed" });
    expect(workers).toHaveLength(1);
  });
});
