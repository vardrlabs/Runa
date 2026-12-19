// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/// What pagedjs was handed, and where: the stand-in records the host it laid
/// the pages out in, as it was at that moment.
const laidOut: Array<{ content: string; host: Element; inert: boolean; inDocument: boolean }> = [];
let layoutFails = false;
vi.mock("pagedjs", () => ({
  Previewer: class {
    async preview(content: string, _styles: unknown, renderTo: Element) {
      laidOut.push({
        content,
        host: renderTo,
        inert: renderTo.hasAttribute("inert"),
        inDocument: document.body.contains(renderTo),
      });
      if (layoutFails) throw new Error("layout failed");
      return {};
    }
  },
}));

// The module remembers that the warning was accepted, so each test loads a
// fresh copy.
async function fresh() {
  vi.resetModules();
  return import("./paged");
}

/// A preview that shows the text in the editor now.
const CURRENT = { shown: { source: "x", html: `<p>x</p><a href="/r/abc">a link</a>` }, current: "x", stalled: false };

let printed: number;
let alerted: string[];
beforeEach(() => {
  laidOut.length = 0;
  layoutFails = false;
  printed = 0;
  alerted = [];
  document.body.innerHTML = `<div class="preview-body"><p>An older version</p><a href="/r/abc">a link</a></div>`;
  vi.spyOn(window, "confirm").mockReturnValue(true);
  vi.spyOn(window, "print").mockImplementation(() => {
    printed++;
  });
  vi.spyOn(window, "alert").mockImplementation((m?: unknown) => {
    alerted.push(String(m));
  });
});
afterEach(() => {
  vi.restoreAllMocks();
  document.body.innerHTML = "";
});

describe("PDF export", () => {
  it("prints the preview when it shows the document as it is", async () => {
    const { exportPdf } = await fresh();
    await exportPdf("normal", { shown: { source: "now", html: "<p>Now</p>" }, current: "now", stalled: false });
    expect(laidOut).toHaveLength(1);
    expect(laidOut[0].content).toBe("<p>Now</p>");
    expect(printed).toBe(1);
    expect(alerted).toEqual([]);
  });

  it("refuses, and says why, while the preview shows an older version", async () => {
    // A member can freeze everyone's preview at a moment they choose by
    // appending text too complex to draw in time. A PDF then would silently
    // leave out every later edit, by anyone.
    const { exportPdf, STALE_PDF_COPY } = await fresh();
    await exportPdf("normal", { shown: { source: "old", html: "<p>Old</p>" }, current: "old and slow", stalled: true });
    expect(printed).toBe(0);
    expect(laidOut).toEqual([]);
    expect(alerted).toEqual([STALE_PDF_COPY]);
    expect(STALE_PDF_COPY).toMatch(/older/);
    expect(STALE_PDF_COPY).toMatch(/Markdown/);
  });

  it("refuses, and says why, while the preview is still drawing the latest text", async () => {
    // Between an edit and its render (the pause before drawing, a render in
    // flight, and the one queued behind it), the preview holds the previous
    // text, and it has not stalled. A PDF then would leave the edit out.
    const { exportPdf, BEHIND_PDF_COPY } = await fresh();
    await exportPdf("normal", { shown: { source: "before", html: "<p>Before</p>" }, current: "before, after", stalled: false });
    expect(printed).toBe(0);
    expect(laidOut).toEqual([]);
    expect(alerted).toEqual([BEHIND_PDF_COPY]);
    expect(BEHIND_PDF_COPY).toMatch(/Markdown/);
  });

  it("prints a render that matches the text now, even after a stall it has recovered from", async () => {
    // Someone took the slow tail out again: the text is back to what the
    // preview drew, so the PDF is exact, whatever the stall note says.
    const { exportPdf, pdfRefusal } = await fresh();
    const preview = { shown: { source: "same", html: "<p>Same</p>" }, current: "same", stalled: true };
    expect(pdfRefusal(preview)).toBeNull();
    await exportPdf("compact", preview);
    expect(laidOut.map((l) => l.content)).toEqual(["<p>Same</p>"]);
    expect(printed).toBe(1);
  });

  it("lays the pages out where a click on a link does nothing", async () => {
    // The pages hold a second copy of the document's links, outside the
    // preview's link handler, and they are on screen while pagedjs works and
    // for a moment after the print dialog closes. A click there used to move
    // the room's tab to a path on this server, or open another site without
    // the question the preview asks.
    const { exportPdf } = await fresh();
    await exportPdf("normal", CURRENT);
    expect(laidOut).toHaveLength(1);
    expect(laidOut[0].inDocument).toBe(true);
    expect(laidOut[0].inert).toBe(true);
    expect(document.getElementById("runa-paged-host")).toBeNull();
  });

  it("takes the pages away even when the layout fails", async () => {
    layoutFails = true;
    const { exportPdf } = await fresh();
    await exportPdf("normal", CURRENT);
    expect(printed).toBe(1);
    expect(document.getElementById("runa-paged-host")).toBeNull();
    expect(document.body.classList.contains("paged-mode")).toBe(false);
  });
});
