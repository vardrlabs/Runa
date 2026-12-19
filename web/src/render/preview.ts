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
}

/// 1.5 s is ten times what an ordinary long document takes (a 50 KB
/// document renders in well under 150 ms), and the inputs the audit used
/// take several seconds at 25 KB and grow with the square of their size.
export const DEFAULT_BUDGET: PreviewBudget = { budgetMs: 1500, startupMs: 15_000 };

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
}

export class PreviewRenderer {
  private worker: WorkerLike | null = null;
  private ready = false;
  private startupTimer: ReturnType<typeof setTimeout> | null = null;
  private job: Job | null = null;
  private pending: string | null = null;
  private nextId = 1;
  private disposed = false;

  constructor(
    private readonly createWorker: () => WorkerLike,
    private readonly onOutcome: (outcome: PreviewOutcome) => void,
    private readonly budget: PreviewBudget = DEFAULT_BUDGET,
  ) {}

  /// Render this text when the worker is free. An empty document needs no
  /// worker: it empties the preview at once.
  render(source: string): void {
    if (this.disposed) return;
    if (source === "") {
      this.pending = null;
      if (this.job) this.job.discard = true;
      this.onOutcome({ kind: "rendered", html: "", source: "" });
      return;
    }
    this.pending = source;
    this.pump();
  }

  dispose(): void {
    this.disposed = true;
    this.pending = null;
    this.stopWorker();
  }

  private pump(): void {
    if (this.disposed || this.job || this.pending === null) return;
    const source = this.pending;
    this.pending = null;
    const worker = this.worker ?? this.startWorker();
    this.job = { id: this.nextId++, source, timer: null, discard: false };
    worker.postMessage({ id: this.job.id, source });
    if (this.ready) this.armBudget();
  }

  private startWorker(): WorkerLike {
    const worker = this.createWorker();
    this.worker = worker;
    this.ready = false;
    worker.onmessage = (e) => this.onMessage(worker, e.data);
    worker.onerror = () => {
      if (this.worker === worker) this.finish({ kind: "failed" });
    };
    this.startupTimer = setTimeout(() => {
      if (this.worker === worker && !this.ready) this.finish({ kind: "failed" });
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
    if (!job.discard) this.onOutcome(outcome);
    this.pump();
  }

  /// The worker is stuck, broken or never started: stop it, report, and
  /// let the next render start a fresh one.
  private finish(outcome: PreviewOutcome): void {
    const job = this.job;
    this.stopWorker();
    if (job && !job.discard) this.onOutcome(outcome);
    this.pump();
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
