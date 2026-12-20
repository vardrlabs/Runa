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
  | { type: "too-large"; id: number }
  | { type: "failed"; id: number };

/// The most HTML the preview takes from one render, in UTF-16 code units.
///
/// The time budget limits the work, not the size of what comes back. One
/// reference definition with a 20 KB address, used two thousand times, is
/// 40 KB of markdown and 100 MB of HTML, rendered in about a second; every
/// member's tab then held that string several times over (the copy sent
/// from the worker, the page's state, the DOM built from it) and rebuilt it
/// on every edit, which risks running a phone out of memory. The most an
/// honest document produced inside the budget in my measurements was 7
/// million characters, from 1 MB of highlighted code in 1.4 s (math and
/// tables expand about eight times, prose about two and a half). 16 million
/// leaves a faster machine more than twice that, and cuts the amplified
/// input above by six.
export const MAX_PREVIEW_HTML_CHARS = 16_000_000;

/// Sent once, when the worker has loaded the pipeline and can start.
export interface WorkerReady {
  type: "ready";
}

export type WorkerMessage = WorkerReady | RenderReply;

/// One request, one reply. The HTML is the whole pipeline's output, so the
/// sanitiser has run inside the worker before anything comes back; the page
/// never sees an unsanitised tree. A render that throws (a stack overflow
/// on deep nesting, say) is reported, not dropped, so the page can say so,
/// and so is HTML too large for the page to hold.
export async function handleRenderRequest(data: unknown): Promise<RenderReply | null> {
  if (typeof data !== "object" || data === null) return null;
  const { id, source } = data as Partial<RenderRequest>;
  if (typeof id !== "number" || typeof source !== "string") return null;
  try {
    const { html } = await renderMarkdown(source);
    if (html.length > MAX_PREVIEW_HTML_CHARS) return { type: "too-large", id };
    return { type: "rendered", id, html };
  } catch {
    return { type: "failed", id };
  }
}
