/// The messages between the page and the preview's render worker
/// (`worker.ts`). Kept apart from the worker's global wiring so a test can
/// drive the same handler in a thread of its own.
import { renderMarkdown } from "./pipeline";

export interface RenderRequest {
  id: number;
  source: string;
}

export type RenderReply =
  | { type: "rendered"; id: number; html: string }
  | { type: "failed"; id: number };

/// Sent once, when the worker has loaded the pipeline and can start.
export interface WorkerReady {
  type: "ready";
}

export type WorkerMessage = WorkerReady | RenderReply;

/// One request, one reply. The HTML is the whole pipeline's output, so the
/// sanitiser has run inside the worker before anything comes back; the page
/// never sees an unsanitised tree. A render that throws (a stack overflow
/// on deep nesting, say) is reported, not dropped, so the page can say so.
export async function handleRenderRequest(data: unknown): Promise<RenderReply | null> {
  if (typeof data !== "object" || data === null) return null;
  const { id, source } = data as Partial<RenderRequest>;
  if (typeof id !== "number" || typeof source !== "string") return null;
  try {
    const { html } = await renderMarkdown(source);
    return { type: "rendered", id, html };
  } catch {
    return { type: "failed", id };
  }
}
