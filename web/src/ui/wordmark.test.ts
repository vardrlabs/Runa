import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { WORDMARK_PATH, WORDMARK_VIEWBOX } from "./Wordmark";

describe("the wordmark", () => {
  it("is the same drawing on the page a shred leaves behind", () => {
    const gone = readFileSync(new URL("../../gone.html", import.meta.url), "utf8");
    expect(gone).toContain(`viewBox="${WORDMARK_VIEWBOX}"`);
    expect(gone).toContain(`d="${WORDMARK_PATH}"`);
  });
});
