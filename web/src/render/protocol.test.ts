import { describe, expect, it } from "vitest";
import { handleRenderRequest, MAX_PREVIEW_HTML_CHARS } from "./protocol";

/// One reference definition with a long address, then many uses of it: each
/// use repeats the whole address in the HTML. The December 2026 review turned
/// 40 KB of this into 100 MB of HTML in about a second, inside the time
/// budget, for every member to hold in memory and lay out on every edit.
function amplifier(uses: number): string {
  return `[a]: https://example.org/${"x".repeat(20_000)}\n\n${"[a] ".repeat(uses)}`;
}

describe("the render worker's answer", () => {
  it("is the sanitised HTML for an ordinary document", async () => {
    const reply = await handleRenderRequest({ id: 7, source: "# Hello\n\n<script>alert(1)</script>" });
    expect(reply).toMatchObject({ type: "rendered", id: 7 });
    const html = reply && reply.type === "rendered" ? reply.html : "";
    expect(html).toMatch(/<h1[^>]*>Hello<\/h1>/);
    expect(html).not.toContain("<script");
  });

  it("is no HTML at all when the HTML would be too large to hold", async () => {
    const source = amplifier(1000);
    expect(source.length).toBeLessThan(25_000);
    const reply = await handleRenderRequest({ id: 8, source });
    expect(reply).toEqual({ type: "too-large", id: 8 });
  });

  it("still draws a large honest document", async () => {
    // About 400 KB of code: highlighted, it comes to roughly 2.8 MB of HTML,
    // more than an ordinary document of that size and well under the cap.
    const block = '```ts\nconst x: number = foo("bar", 42) + baz.qux[1];\nif (x > 3) { return { a: 1, b: [2, 3] }; }\n```\n\n';
    const reply = await handleRenderRequest({ id: 9, source: block.repeat(4000) });
    expect(reply?.type).toBe("rendered");
    const html = reply && reply.type === "rendered" ? reply.html : "";
    expect(html.length).toBeGreaterThan(2_000_000);
    expect(html.length).toBeLessThan(MAX_PREVIEW_HTML_CHARS / 4);
  });
});
