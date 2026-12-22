// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PreviewOutcome } from "../render/preview";

/// What pagedjs was handed, and where: the stand-in records the host it laid
/// the pages out in, as it was at that moment.
const laidOut: Array<{ content: string; host: Element; inert: boolean; inDocument: boolean; css: string }> = [];
let layoutFails = false;
/// Whether the text of a layout with this stylesheet ends below its paper.
let runsOff: (css: string) => boolean = () => false;
let stylesLeft = 0;
vi.mock("pagedjs", () => ({
  Previewer: class {
    polisher = { destroy: () => void stylesLeft-- };
    async preview(content: string, styles: Array<{ textContent: string }>, renderTo: Element) {
      stylesLeft++;
      laidOut.push({
        content,
        host: renderTo,
        inert: renderTo.hasAttribute("inert"),
        inDocument: document.body.contains(renderTo),
        css: styles[0].textContent,
      });
      const page = document.createElement("div");
      page.className = "pagedjs_pagebox";
      page.innerHTML = '<div class="pagedjs_page_content"><p>text</p></div>';
      renderTo.append(page);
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
  runsOff = () => false;
  stylesLeft = 0;
  // jsdom lays nothing out: every page is 100 by 100.
  const rect = (bottom: number) => ({ left: 0, top: 0, right: 100, bottom, width: 100, height: bottom }) as DOMRect;
  vi.spyOn(Element.prototype, "getBoundingClientRect").mockImplementation(() => rect(100));
  Range.prototype.getClientRects = () => [rect(runsOff(laidOut.at(-1)!.css) ? 150 : 90)] as unknown as DOMRectList;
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

  it("refuses when the drawing worker could not start, without blaming the document", async () => {
    const { exportPdf, NOT_LOADED_PDF_COPY } = await fresh();
    await exportPdf("normal", "x", drawer(() => ({ kind: "not-started", retrying: false })).draw);
    expect(printed).toBe(0);
    expect(alerted).toEqual([NOT_LOADED_PDF_COPY]);
    expect(NOT_LOADED_PDF_COPY).toMatch(/hasn't loaded/);
    expect(NOT_LOADED_PDF_COPY).not.toMatch(/document couldn't/);
    expect(NOT_LOADED_PDF_COPY).toMatch(/Markdown/);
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

  it("prints nothing when the layout fails, says so, and takes the pages away", async () => {
    // It used to print however many pages were done, or none of them, as if
    // that were the document.
    layoutFails = true;
    const { exportPdf, LAYOUT_FAILED_PDF_COPY } = await fresh();
    await exportPdf("normal", "x", drawer(drawn).draw);
    expect(printed).toBe(0);
    expect(alerted).toEqual([LAYOUT_FAILED_PDF_COPY]);
    expect(LAYOUT_FAILED_PDF_COPY).toMatch(/Markdown/);
    expect(document.getElementById("runa-paged-host")).toBeNull();
    expect(document.body.classList.contains("paged-mode")).toBe(false);
  });
});

describe("a document that does not fit on the pages", () => {
  // Such a PDF used to end in the middle of a row or lack columns, and
  // nothing said so.
  it("is laid out once, as before, when it fits", async () => {
    const { exportPdf, printCss } = await fresh();
    await exportPdf("normal", "x", drawer(drawn).draw);
    expect(laidOut.map((l) => l.css)).toEqual([printCss("normal")]);
    expect(printed).toBe(1);
    expect(stylesLeft).toBe(0);
  });

  it("is laid out again with everything allowed to wrap, and printed without a word when that is enough", async () => {
    const { exportPdf, printCss } = await fresh();
    const ask = vi.spyOn(window, "confirm");
    runsOff = (css) => css === printCss("compact");
    await exportPdf("compact", "x", drawer(drawn).draw);
    expect(laidOut.map((l) => l.css)).toEqual([printCss("compact"), printCss("compact", true)]);
    expect(printed).toBe(1);
    // Only the warning about an unencrypted file.
    expect(ask).toHaveBeenCalledTimes(1);
    expect(stylesLeft).toBe(0);
  });

  it("is said to be cut when nothing helps, and printed only if the person wants it so", async () => {
    const { exportPdf, CUT_PDF_COPY } = await fresh();
    runsOff = () => true;
    let pages = -1;
    const ask = vi.spyOn(window, "confirm").mockImplementation((m) => {
      if (m !== CUT_PDF_COPY) return true;
      pages = document.querySelectorAll(".pagedjs_pagebox").length;
      return false;
    });
    await exportPdf("normal", "x", drawer(drawn).draw);
    expect(ask).toHaveBeenLastCalledWith(CUT_PDF_COPY);
    expect(CUT_PDF_COPY).toMatch(/Markdown export has all of it/);
    // The first try's pages are gone, or the document would be there twice.
    expect(pages).toBe(1);
    expect(printed).toBe(0);
    expect(alerted).toEqual([]);
    expect(document.body.classList.contains("paged-mode")).toBe(false);
    ask.mockReturnValue(true);
    await exportPdf("normal", "x", drawer(drawn).draw);
    expect(printed).toBe(1);
  });
});

describe("what the pages leave out", () => {
  /// Pages of one paragraph each, 100 by 100, where each letter is a line of
  /// its own, 10 high: the first ten are on the paper.
  function pages(...paragraphs: Array<{ ref: string; text: string }>): Element {
    const host = document.createElement("div");
    for (const { ref, text } of paragraphs) {
      const page = document.createElement("div");
      page.className = "pagedjs_pagebox";
      page.innerHTML = `<div class="pagedjs_page_content"><p data-ref="${ref}">${text}</p></div>`;
      host.append(page);
    }
    Range.prototype.getClientRects = function (this: Range) {
      const rects = [];
      for (let i = this.startOffset; i < (this.endContainer.nodeType === 3 ? this.endOffset : this.toString().length); i++) {
        rects.push({ left: 0, right: 10, top: i * 10, bottom: i * 10 + 10, width: 10, height: 10 });
      }
      return rects as unknown as DOMRectList;
    };
    return host;
  }

  it("is nothing when every page holds its own", async () => {
    const { leavesTextOut } = await fresh();
    expect(leavesTextOut(pages({ ref: "a", text: "0123456789" }, { ref: "b", text: "xyz" }))).toBe(false);
  });

  it("is what runs off a page and is on no other", async () => {
    const { leavesTextOut } = await fresh();
    expect(leavesTextOut(pages({ ref: "a", text: "0123456789lost" }, { ref: "b", text: "lost" }))).toBe(true);
    // Twice, and off the paper both times: a table row taller than a page.
    expect(leavesTextOut(pages({ ref: "a", text: "0123456789lost" }, { ref: "a", text: "0123456789lost" }))).toBe(true);
  });

  it("is not what pagedjs left on one page and put whole on the next, as it does with ordinary tables", async () => {
    const { leavesTextOut } = await fresh();
    expect(leavesTextOut(pages({ ref: "a", text: "0123456789next" }, { ref: "a", text: "next" }))).toBe(false);
  });

  it("is also what pagedjs dropped from the pages altogether", async () => {
    const { leavesTextOut } = await fresh();
    const source = document.createElement("div");
    source.textContent = "0123 and the end";
    expect(leavesTextOut(pages({ ref: "a", text: "0123" }), source)).toBe(true);
    source.textContent = " 0 1 2 3 ";
    expect(leavesTextOut(pages({ ref: "a", text: "0123" }), source)).toBe(false);
  });
});

describe("PDF export clicked again while one is under way", () => {
  /// A draw that answers when the test says, so a second click can land
  /// while the first export waits for it.
  function slowDrawer() {
    const waiting: Array<() => void> = [];
    const asked: string[] = [];
    const draw = (source: string) =>
      new Promise<PreviewOutcome>((resolve) => {
        asked.push(source);
        waiting.push(() => resolve(drawn(source)));
      });
    return { asked, draw, answerAll: () => waiting.splice(0).forEach((go) => go()) };
  }

  it("says at once that it has started, and takes the page away", async () => {
    // The export waits for its render before it lays out the pages. With
    // nothing on screen meanwhile, the Export buttons stayed live.
    document.body.innerHTML = `<div id="root"><button>Export</button></div>`;
    const { exportPdf, PREPARING_PDF_COPY } = await fresh();
    const d = slowDrawer();
    const running = exportPdf("normal", "x", d.draw);
    expect(document.body.classList.contains("paged-mode")).toBe(true);
    const status = document.querySelector('[role="status"]');
    expect(status?.textContent).toBe(PREPARING_PDF_COPY);
    expect(status?.closest("[inert]")).toBeNull();
    d.answerAll();
    await running;
    expect(document.querySelector('[role="status"]')).toBeNull();
    expect(document.body.classList.contains("paged-mode")).toBe(false);
  });

  it("runs one export, prints once with one set of pages, and keeps the page hidden throughout", async () => {
    document.body.innerHTML = `<div id="root"><div class="preview-body"><p>BEHIND PREVIEW</p></div></div>`;
    const prints: Array<{ pagedMode: boolean; hosts: number; status: boolean }> = [];
    vi.spyOn(window, "print").mockImplementation(() => {
      prints.push({
        pagedMode: document.body.classList.contains("paged-mode"),
        hosts: document.querySelectorAll("#runa-paged-host").length,
        status: document.querySelector('[role="status"]') !== null,
      });
    });
    const { exportPdf } = await fresh();
    const d = slowDrawer();
    const first = exportPdf("normal", "CLICK-1", d.draw);
    const second = exportPdf("normal", "CLICK-2", d.draw);
    d.answerAll();
    await Promise.all([first, second]);
    expect(d.asked).toEqual(["CLICK-1"]);
    expect(prints).toEqual([{ pagedMode: true, hosts: 1, status: false }]);
    expect(laidOut.map((l) => l.content)).toEqual([`<p>CLICK-1</p><a href="/r/abc">a link</a>`]);
    expect(document.body.classList.contains("paged-mode")).toBe(false);
    expect(document.getElementById("runa-paged-host")).toBeNull();
    // Once it is over, the next click exports again.
    const third = exportPdf("normal", "CLICK-3", d.draw);
    d.answerAll();
    await third;
    expect(d.asked).toEqual(["CLICK-1", "CLICK-3"]);
    expect(prints).toHaveLength(2);
  });

  it("gives the page back before it says why it refused", async () => {
    const { exportPdf, PDF_REFUSED_COPY } = await fresh();
    const seenAtAlert: boolean[] = [];
    vi.spyOn(window, "alert").mockImplementation((m?: unknown) => {
      alerted.push(String(m));
      seenAtAlert.push(document.body.classList.contains("paged-mode") || document.querySelector('[role="status"]') !== null);
    });
    await exportPdf("normal", "slow", drawer(() => ({ kind: "too-complex" })).draw);
    expect(alerted).toEqual([PDF_REFUSED_COPY]);
    expect(seenAtAlert).toEqual([false]);
    // And it can be tried again.
    const d = drawer(drawn);
    await exportPdf("normal", "fine", d.draw);
    expect(d.asked).toEqual(["fine"]);
    expect(printed).toBe(1);
  });
});
