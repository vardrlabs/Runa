import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PreviewRenderer, type PreviewOutcome, type WorkerLike } from "./preview";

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
    { budgetMs, startupMs: 10_000 },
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

  it("gives up on a worker that never starts", () => {
    const { r, workers, outcomes } = setup();
    r.render("a");
    vi.advanceTimersByTime(10_000);
    expect(workers[0].terminated).toBe(true);
    expect(outcomes).toEqual([{ kind: "failed" }]);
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
