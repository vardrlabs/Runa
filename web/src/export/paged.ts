import type { PreviewOutcome } from "../render/preview";

const CONFIRM_COPY =
  "This writes an unencrypted file to your computer. RÚNA cannot shred that copy.";

let confirmedThisSession = false;
let pagedLoader: Promise<PagedModule> | null = null;

/// How much text goes on a page.
///
/// The print stylesheet set page size, margins and break rules but never
/// touched type size, so the PDF inherited the preview's 16px screen
/// typography and there was no way to change it. A 2 500-line document came
/// out at sixty-odd pages with no recourse.
///
/// Margins move with the type rather than being held fixed. On A4 the margins
/// are a large share of the page, so shrinking the type alone buys far less
/// than it looks like it should — the two have to travel together to make a
/// real difference to the page count.
export type ExportDensity = "compact" | "normal" | "roomy";

const DENSITY: Record<
  ExportDensity,
  { body: string; line: string; mono: string; margin: string }
> = {
  compact: { body: "8.5pt", line: "1.3", mono: "7.5pt", margin: "1cm 1.1cm 1.4cm" },
  normal: { body: "10.5pt", line: "1.5", mono: "9.5pt", margin: "1.5cm 1.6cm 2cm" },
  roomy: { body: "12.5pt", line: "1.7", mono: "11pt", margin: "1.9cm 2cm 2.3cm" },
};

export function printCss(density: ExportDensity): string {
  const d = DENSITY[density] ?? DENSITY.normal;
  return `
@page {
  size: A4;
  margin: ${d.margin};
  @bottom-center { content: counter(page) " / " counter(pages); }
}
@page :first { @bottom-center { content: none; } }
.preview-body, .pagedjs_page { font-size: ${d.body}; line-height: ${d.line}; }
pre, code, kbd, samp { font-size: ${d.mono}; tab-size: 2; white-space: pre-wrap; word-break: break-word; }
pre { break-inside: avoid; }
table, blockquote, figure, .katex-display, math[display="block"] { break-inside: avoid; }
h1, h2, h3, h4 { break-after: avoid; }
p, li { orphans: 3; widows: 3; }
a[href^="http"]::after { content: " (" attr(href) ")"; font-size: 0.8em; }
.pagedjs_page { background: white; }
`;
}

interface PagedPreviewer {
  preview(
    content: string,
    styles: Array<string | { textContent: string }>,
    renderTo: Element | Document,
  ): Promise<unknown>;
}

interface PagedModule {
  Previewer?: new () => PagedPreviewer;
}

async function loadPaged(): Promise<PagedModule> {
  pagedLoader ??= import("pagedjs").then((m) => m as unknown as PagedModule);
  try {
    return await pagedLoader;
  } catch (e) {
    // Not kept, or one failed download would fail every later export.
    pagedLoader = null;
    throw e;
  }
}

/// Said instead of printing when the text in the editor could not be drawn.
export const PDF_REFUSED_COPY =
  "This version of the document couldn't be drawn, so there is no PDF of it. Markdown export writes what is in the editor now.";

/// Said instead of printing when the pages could not be laid out.
export const LAYOUT_FAILED_PDF_COPY =
  "The pages of the PDF couldn't be laid out, so nothing was printed. Markdown export writes what is in the editor now.";

/// Said while the export draws and lays out the pages.
export const PREPARING_PDF_COPY = "Preparing the PDF...";

/// Said instead of printing when the preview's worker never loaded: the
/// document is not the reason.
export const NOT_LOADED_PDF_COPY =
  "The part of RÚNA that draws documents hasn't loaded, so there is no PDF yet. Try again in a moment. Markdown export writes what is in the editor now.";

let exportRunning = false;

/// Said instead of printing a document that draws to nothing.
export const EMPTY_PDF_COPY = "This document is empty, so there is nothing to put in a PDF.";

/// Prints the text in the editor at the click (`source`), drawn by `draw`:
/// the preview's own worker, budget, size cap and sanitiser
/// (`PreviewRenderer.snapshot`), not what the preview happens to show.
///
/// The PDF used to be printed from the preview, so it was exact only once the
/// preview had caught up with the editor: never while someone kept typing,
/// and never once the preview had stalled, which any member can bring about
/// at a moment they choose by appending a slow tail. Every edit since would
/// have been missing from the PDF with nothing to say so. Now the export
/// draws the text itself, prints that render and nothing else, and when the
/// text can't be drawn it prints nothing and says why.
export async function exportPdf(
  density: ExportDensity,
  source: string,
  draw: (source: string) => Promise<PreviewOutcome>,
): Promise<void> {
  // One export at a time. The page is hidden while one runs, so a second
  // click can't land on an Export button; this covers any other way in.
  if (exportRunning) return;
  if (!confirmedThisSession && !window.confirm(CONFIRM_COPY)) return;
  confirmedThisSession = true;
  exportRunning = true;

  // The render can take a moment (up to the time budget, after any render
  // already in flight), and with the page still on screen a second click
  // started a second export: both laid out their pages, the first PDF held
  // the document twice, and the second printed the page itself. So the page
  // goes away at once, with a line saying what is happening.
  document.body.classList.add("paged-mode");
  const status = document.createElement("p");
  status.className = "paged-status";
  status.setAttribute("role", "status");
  status.textContent = PREPARING_PDF_COPY;
  document.body.append(status);

  let host: HTMLElement | null = null;
  let refusal: string | null = null;
  try {
    const outcome = await draw(source);
    if (outcome.kind !== "rendered" || outcome.source !== source) {
      refusal = outcome.kind === "not-started" ? NOT_LOADED_PDF_COPY : PDF_REFUSED_COPY;
    } else if (!outcome.html) {
      // Printing the page instead would print the preview, which may be behind.
      refusal = EMPTY_PDF_COPY;
    } else {
      host = pagesHost();
      document.body.append(host);
      let laidOut = false;
      try {
        const { Previewer } = await loadPaged();
        if (!Previewer) throw new Error("pagedjs Previewer unavailable");
        await new Previewer().preview(outcome.html, [{ textContent: printCss(density) }], host);
        await new Promise((r) => setTimeout(r, 250));
        laidOut = true;
      } catch {
        // Whatever pages there are may be missing the end of the document,
        // or all of it, and a PDF would not say so.
        refusal = LAYOUT_FAILED_PDF_COPY;
      }
      if (laidOut) {
        status.remove();
        window.print();
        await new Promise((r) => setTimeout(r, 400));
      }
    }
  } catch {
    refusal = PDF_REFUSED_COPY;
  } finally {
    // Also when the layout failed, which used to leave the pages, and their
    // links, on the page for good.
    status.remove();
    host?.remove();
    document.body.classList.remove("paged-mode");
    exportRunning = false;
  }
  if (refusal !== null) window.alert(refusal);
}

/// The element one export lays its pages out in.
function pagesHost(): HTMLElement {
  const host = document.createElement("div");
  host.id = "runa-paged-host";
  // The pages carry a second copy of the document's links, outside the
  // preview and its link handler (`ui/follow-link.ts`), and they are on
  // screen while pagedjs lays them out and for a moment after the print
  // dialog closes. Inert, nothing in them can be clicked or focused, so a
  // link there cannot move the room's tab or skip the question about
  // another site. Printing is unaffected.
  host.setAttribute("inert", "");
  return host;
}

export function defaultFilename(): string {
  return "runa-export.pdf";
}
