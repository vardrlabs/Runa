/// Renders the preview off the page's thread, within a time budget.
///
/// The page hands each new text to a render worker (`worker.ts`) and keeps
/// showing the last good render until the answer comes. One render is in
/// flight at a time; text that arrives meanwhile waits, and only the newest
/// is rendered next. A render that runs past the budget is stopped by
/// terminating the worker, which works however busy it is, and the next
/// render starts a fresh one. The page is told the document is too complex
/// to preview rather than freezing, and every member's tab stays usable,
/// including for a vote to remove the member who wrote it.

import type { RenderRequest } from "./protocol";

export type PreviewOutcome =
  /// `source` is the text this HTML was drawn from, so the page can tell
  /// whether what it shows is the text in the editor now.
  | { kind: "rendered"; html: string; source: string }
  | { kind: "too-complex" }
  | { kind: "too-large" }
  /// The worker did not load in time, or its script failed to load. With
  /// `retrying`, a new one is on its way; without, it has stopped trying
  /// until the next edit.
  | { kind: "not-started"; retrying: boolean }
  | { kind: "failed" };

/// The part of `Worker` this uses, so a test can stand in for it.
export interface WorkerLike {
  onmessage: ((e: { data: unknown }) => void) | null;
  onerror: ((e: unknown) => void) | null;
  postMessage(message: RenderRequest): void;
  terminate(): void;
}

export interface PreviewBudget {
  /// How long one render may take once the worker is running.
  budgetMs: number;
  /// How long a new worker may take to load before it counts as broken.
  startupMs: number;
  /// How long to wait before each new try after a worker did not start,
  /// one entry per try.
  retryMs: readonly number[];
}

/// 1.5 s is ten times what an ordinary long document takes (a 50 KB
/// document renders in well under 150 ms), and the inputs the audit used
/// take several seconds at 25 KB and grow with the square of their size.
///
/// A worker that does not load (a slow network, a loaded phone at join) is
/// tried again three times, 2, 8 and 30 seconds later: nothing else would ask
/// for a render until someone edits.
export const DEFAULT_BUDGET: PreviewBudget = { budgetMs: 1500, startupMs: 15_000, retryMs: [2000, 8000, 30_000] };

/// Vite finds this exact `new Worker(new URL(...))` form at build time and
/// emits the worker as a same-origin file of its own.
export function createPreviewWorker(): WorkerLike {
  const worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
  const like: WorkerLike = {
    onmessage: null,
    onerror: null,
    postMessage: (message) => worker.postMessage(message),
    terminate: () => worker.terminate(),
  };
  worker.onmessage = (e) => like.onmessage?.({ data: e.data });
  worker.onerror = (e) => like.onerror?.(e);
  worker.onmessageerror = (e) => like.onerror?.(e);
  return like;
}

interface Job {
  id: number;
  source: string;
  timer: ReturnType<typeof setTimeout> | null;
  /// Overtaken by an empty document: its answer is no longer wanted.
  discard: boolean;
  /// Set for a render the PDF export asked for (`snapshot`): its outcome goes
  /// to the export alone, never to the preview. Every job has its own id, so
  /// an answer for one can never be taken for another's.
  forExport: ((outcome: PreviewOutcome) => void) | null;
}

export class PreviewRenderer {
  private worker: WorkerLike | null = null;
  private ready = false;
  private startupTimer: ReturnType<typeof setTimeout> | null = null;
  private job: Job | null = null;
  private pending: string | null = null;
  /// Renders the PDF export is waiting for. They go before preview text.
  private exports: Array<{ source: string; resolve: (outcome: PreviewOutcome) => void }> = [];
  private nextId = 1;
  private disposed = false;
  /// Workers in a row that did not start; a worker that does resets it.
  private startupFailures = 0;
  private retryTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(
    private readonly createWorker: () => WorkerLike,
    private readonly onOutcome: (outcome: PreviewOutcome) => void,
    private readonly budget: PreviewBudget = DEFAULT_BUDGET,
  ) {}

  /// Render this text when the worker is free. An empty document needs no
  /// worker: it empties the preview at once.
  render(source: string): void {
    if (this.disposed) return;
    this.cancelRetry();
    if (source === "") {
      this.pending = null;
      if (this.job && !this.job.forExport) this.job.discard = true;
      this.onOutcome({ kind: "rendered", html: "", source: "" });
      return;
    }
    this.pending = source;
    this.pump();
  }

  /// Draws this text for the PDF export, in the same worker, under the same
  /// budget and size cap, with the same sanitiser as the preview, and answers
  /// only the export: the preview neither shows the result nor hears of a
  /// stall. It goes ahead of preview text waiting, after the render in
  /// flight. A worker that does not start is not tried again for it; the
  /// export says so instead.
  snapshot(source: string): Promise<PreviewOutcome> {
    if (this.disposed) return Promise.resolve({ kind: "failed" });
    if (source === "") return Promise.resolve({ kind: "rendered", html: "", source: "" });
    return new Promise((resolve) => {
      this.exports.push({ source, resolve });
      this.pump();
    });
  }

  dispose(): void {
    this.disposed = true;
    this.pending = null;
    this.cancelRetry();
    const job = this.job;
    this.stopWorker();
    job?.forExport?.({ kind: "failed" });
    for (const waiting of this.exports.splice(0)) waiting.resolve({ kind: "failed" });
  }

  private pump(): void {
    if (this.disposed || this.job) return;
    const next = this.exports.shift();
    let source: string;
    if (next) {
      source = next.source;
    } else if (this.pending !== null) {
      source = this.pending;
      this.pending = null;
    } else {
      return;
    }
    const worker = this.worker ?? this.startWorker();
    this.job = { id: this.nextId++, source, timer: null, discard: false, forExport: next?.resolve ?? null };
    worker.postMessage({ id: this.job.id, source });
    if (this.ready) this.armBudget();
  }

  /// Hands an outcome to whoever asked for this job.
  private report(job: Job, outcome: PreviewOutcome): void {
    if (job.forExport) job.forExport(outcome);
    else if (!job.discard) this.onOutcome(outcome);
  }

  private startWorker(): WorkerLike {
    const worker = this.createWorker();
    this.worker = worker;
    this.ready = false;
    worker.onmessage = (e) => this.onMessage(worker, e.data);
    worker.onerror = () => {
      if (this.worker !== worker) return;
      if (this.ready) this.finish({ kind: "failed" });
      else this.notStarted();
    };
    this.startupTimer = setTimeout(() => {
      if (this.worker === worker && !this.ready) this.notStarted();
    }, this.budget.startupMs);
    return worker;
  }

  private armBudget(): void {
    const job = this.job;
    if (!job || job.timer) return;
    job.timer = setTimeout(() => {
      if (this.job === job) this.finish({ kind: "too-complex" });
    }, this.budget.budgetMs);
  }

  private onMessage(worker: WorkerLike, data: unknown): void {
    if (this.worker !== worker || typeof data !== "object" || data === null) return;
    const m = data as { type?: unknown; id?: unknown; html?: unknown };
    if (m.type === "ready") {
      this.ready = true;
      this.startupFailures = 0;
      if (this.startupTimer) clearTimeout(this.startupTimer);
      this.startupTimer = null;
      this.armBudget();
      return;
    }
    const job = this.job;
    if (!job || m.id !== job.id) return;
    if (m.type === "rendered" && typeof m.html === "string") {
      this.complete(job, { kind: "rendered", html: m.html, source: job.source });
    } else if (m.type === "too-large") {
      this.complete(job, { kind: "too-large" });
    } else if (m.type === "failed") {
      this.complete(job, { kind: "failed" });
    }
  }

  /// The worker answered: keep it for the next render.
  private complete(job: Job, outcome: PreviewOutcome): void {
    if (job.timer) clearTimeout(job.timer);
    this.job = null;
    this.report(job, outcome);
    this.pump();
  }

  /// The worker is stuck, broken or never started: stop it, report, and
  /// let the next render start a fresh one.
  private finish(outcome: PreviewOutcome): void {
    const job = this.job;
    this.stopWorker();
    if (job) this.report(job, outcome);
    this.pump();
  }

  /// The worker never started: stop it, and try the same text again after a
  /// wait, unless newer text is already waiting (it starts a worker at once)
  /// or the tries are used up.
  private notStarted(): void {
    const job = this.job;
    // Only preview text is tried again; an export is told at once.
    const source = job && !job.discard && !job.forExport ? job.source : null;
    this.stopWorker();
    const wait = this.budget.retryMs[this.startupFailures];
    this.startupFailures++;
    const retrying = this.pending !== null || (source !== null && wait !== undefined);
    if (source !== null && this.pending === null && wait !== undefined) {
      this.retryTimer = setTimeout(() => {
        this.retryTimer = null;
        this.render(source);
      }, wait);
    }
    if (job?.forExport) job.forExport({ kind: "not-started", retrying: false });
    else if (source !== null) this.onOutcome({ kind: "not-started", retrying });
    this.pump();
  }

  private cancelRetry(): void {
    if (this.retryTimer) clearTimeout(this.retryTimer);
    this.retryTimer = null;
  }

  private stopWorker(): void {
    if (this.job?.timer) clearTimeout(this.job.timer);
    this.job = null;
    if (this.startupTimer) clearTimeout(this.startupTimer);
    this.startupTimer = null;
    if (this.worker) {
      this.worker.onmessage = null;
      this.worker.onerror = null;
      this.worker.terminate();
    }
    this.worker = null;
    this.ready = false;
  }
}
