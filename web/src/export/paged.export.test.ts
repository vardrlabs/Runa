// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PreviewOutcome } from "../render/preview";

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

/// Stands in for the preview's worker: records each text it is asked to
/// draw, and answers with what the test says.
function drawer(answer: (source: string) => PreviewOutcome) {
  const asked: string[] = [];
  const draw = (source: string) => {
    asked.push(source);
    return Promise.resolve(answer(source));
  };
  return { asked, draw };
}
const drawn = (source: string): PreviewOutcome => ({ kind: "rendered", html: `<p>${source}</p><a href="/r/abc">a link</a>`, source });

describe("PDF export", () => {
  it("draws the text in the editor at the click, and prints exactly that", async () => {
    const { exportPdf } = await fresh();
    const d = drawer(drawn);
    await exportPdf("normal", "Now, with the latest edit", d.draw);
    expect(d.asked).toEqual(["Now, with the latest edit"]);
    expect(laidOut.map((l) => l.content)).toEqual([`<p>Now, with the latest edit</p><a href="/r/abc">a link</a>`]);
    expect(printed).toBe(1);
    expect(alerted).toEqual([]);
  });

  it("never prints what the preview shows", async () => {
    // The page holds an older render in `.preview-body` (beforeEach).
    const { exportPdf } = await fresh();
    await exportPdf("normal", "x", drawer(drawn).draw);
    expect(laidOut[0].content).not.toContain("An older version");
  });

  it("refuses an answer drawn from any other text", async () => {
    const { exportPdf, PDF_REFUSED_COPY } = await fresh();
    await exportPdf("normal", "mine", drawer(() => drawn("someone else's")).draw);
    expect(printed).toBe(0);
    expect(laidOut).toEqual([]);
    expect(alerted).toEqual([PDF_REFUSED_COPY]);
  });

  it.each(["too-complex", "too-large", "failed"] as const)("refuses, and says why, when the text is %s to draw", async (kind) => {
    // A member can make the document too complex to draw in time at a moment
    // they choose. A PDF of an older render would then silently leave out
    // every later edit, by anyone, so nothing is printed.
    const { exportPdf, PDF_REFUSED_COPY } = await fresh();
    await exportPdf("normal", "slow", drawer(() => ({ kind })).draw);
    expect(printed).toBe(0);
    expect(laidOut).toEqual([]);
    expect(alerted).toEqual([PDF_REFUSED_COPY]);
    expect(PDF_REFUSED_COPY).toMatch(/Markdown/);
  });

  it("refuses when the drawing worker could not start", async () => {
    const { exportPdf, PDF_REFUSED_COPY } = await fresh();
    await exportPdf("normal", "x", drawer(() => ({ kind: "not-started", retrying: false })).draw);
    expect(printed).toBe(0);
    expect(alerted).toEqual([PDF_REFUSED_COPY]);
  });

  it("prints nothing for a document that draws to nothing, rather than the page", async () => {
    // Printing the page would print the preview, which may still be behind.
    const { exportPdf, EMPTY_PDF_COPY } = await fresh();
    for (const source of ["", "<!-- only a comment -->"]) {
      await exportPdf("normal", source, drawer((s) => ({ kind: "rendered", html: "", source: s })).draw);
    }
    expect(laidOut).toEqual([]);
    expect(printed).toBe(0);
    expect(alerted).toEqual([EMPTY_PDF_COPY, EMPTY_PDF_COPY]);
  });

  it("asks nothing to be drawn when the warning is declined", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(false);
    const { exportPdf } = await fresh();
    const d = drawer(drawn);
    await exportPdf("normal", "x", d.draw);
    expect(d.asked).toEqual([]);
    expect(printed).toBe(0);
  });

  it("lays the pages out where a click on a link does nothing", async () => {
    // The pages hold a second copy of the document's links, outside the
    // preview's link handler, and they are on screen while pagedjs works and
    // for a moment after the print dialog closes. A click there used to move
    // the room's tab to a path on this server, or open another site without
    // the question the preview asks.
    const { exportPdf } = await fresh();
    await exportPdf("normal", "x", drawer(drawn).draw);
    expect(laidOut).toHaveLength(1);
    expect(laidOut[0].inDocument).toBe(true);
    expect(laidOut[0].inert).toBe(true);
    expect(document.getElementById("runa-paged-host")).toBeNull();
  });

  it("takes the pages away even when the layout fails", async () => {
    layoutFails = true;
    const { exportPdf } = await fresh();
    await exportPdf("normal", "x", drawer(drawn).draw);
    expect(printed).toBe(1);
    expect(document.getElementById("runa-paged-host")).toBeNull();
    expect(document.body.classList.contains("paged-mode")).toBe(false);
  });
});
