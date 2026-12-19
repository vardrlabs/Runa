import { describe, expect, it } from "vitest";
import { createLinkFollower, editorLinkHref, type EditorLinkUri, type LinkHost } from "./follow-link";

const ROOM = "https://runa.example.com/r/2cbc36d4e6f0fb26d9278c0c93d34c01";
const OTHER = "e6f9e6f9e6f9e6f9e6f9e6f9e6f9b69b";
const KEY = "#k=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&s=AAAAAAAAAAAAAAAAAAAAAA";

function host(answer = true, here = ROOM) {
  const seen = { asked: [] as string[], opened: [] as string[] };
  const h: LinkHost = {
    here,
    confirm: (m) => {
      seen.asked.push(m);
      return answer;
    },
    openNewTab: (u) => {
      seen.opened.push(u);
    },
  };
  return { h, seen };
}

describe("a link clicked in the preview", () => {
  it("never moves the room tab for a fragment link, a key fragment included", () => {
    const follow = createLinkFollower();
    for (const href of [KEY, "#section", "#", "\t#k=x", `${ROOM}${KEY}`]) {
      const { h, seen } = host();
      expect(follow(href, h)).toBe(false);
      expect(seen.opened).toEqual([]);
      expect(seen.asked).toEqual([]);
    }
  });

  it("does nothing for a footnote link, whose target the preview never has", () => {
    // The sanitiser allows no `id`, so a footnote's link and its way back
    // point at nothing. They must still never reach the address.
    const follow = createLinkFollower();
    for (const href of ["#user-content-fn-1", "#user-content-fnref-1", "#caf%C3%A9"]) {
      const { h, seen } = host();
      expect(follow(href, h)).toBe(false);
      expect(seen).toEqual({ asked: [], opened: [] });
    }
  });

  it("asks before a path on this server, and opens it in a new tab, never this one", () => {
    const follow = createLinkFollower();
    for (const href of [`/r/${OTHER}${KEY}`, "/gone.html", "/", "relative", "https:evil.example", "?q=1", ""]) {
      const { h, seen } = host(true);
      expect(follow(href, h)).toBe(false);
      expect(seen.asked).toHaveLength(1);
      expect(seen.opened).toHaveLength(1);
      expect(new URL(seen.opened[0]).origin).toBe("https://runa.example.com");
    }
  });

  it("asks every time for a path on this server, and does nothing when told no", () => {
    const follow = createLinkFollower();
    const { h, seen } = host(false);
    expect(follow(`/r/${OTHER}${KEY}`, h)).toBe(false);
    expect(follow(`/r/${OTHER}${KEY}`, h)).toBe(false);
    expect(seen.asked).toHaveLength(2);
    expect(seen.opened).toEqual([]);
  });

  it("names the path it opens, and never shows a key in the question", () => {
    const { h, seen } = host(true);
    createLinkFollower()(`/r/${OTHER}${KEY}`, h);
    expect(seen.asked[0]).toContain(`/r/${OTHER}`);
    expect(seen.asked[0]).not.toContain("#k=");
  });

  it("asks once per page before another site, then opens it without an opener", () => {
    const follow = createLinkFollower();
    const first = host(true);
    expect(follow("https://example.org/a", first.h)).toBe(false);
    expect(first.seen.asked).toEqual(["This leaves RÚNA and tells that site you were here."]);
    expect(first.seen.opened).toEqual(["https://example.org/a"]);
    const second = host(true);
    expect(follow("//example.org/b", second.h)).toBe(false);
    expect(second.seen.asked).toEqual([]);
    expect(second.seen.opened).toEqual(["https://example.org/b"]);
  });

  it("opens nothing when another site is declined", () => {
    const { h, seen } = host(false);
    expect(createLinkFollower()("https://example.org/a", h)).toBe(false);
    expect(seen.opened).toEqual([]);
  });

  it("leaves mail links to the browser, and swallows any other scheme", () => {
    const follow = createLinkFollower();
    const mail = host();
    expect(follow("mailto:someone@example.org", mail.h)).toBe(true);
    for (const href of ["javascript:alert(1)", "file:///etc/passwd", "data:text/html,x", "blob:https://runa.example.com/x"]) {
      const { h, seen } = host();
      expect(follow(href, h)).toBe(false);
      expect(seen.opened).toEqual([]);
    }
  });
});

/// Monaco's own `Uri`, the object its link opener hands over. Loaded by a
/// path the type checker does not follow: the package ships no types for its
/// internals.
async function monacoUri(): Promise<{ parse(value: string): EditorLinkUri }> {
  const path = "monaco-editor/esm/vs/base/common/uri.js";
  const mod = (await import(/* @vite-ignore */ path)) as { URI: { parse(value: string): EditorLinkUri } };
  return mod.URI;
}

describe("a link Cmd/Ctrl-clicked in the editor", () => {
  it("keeps a query's = and & as written", async () => {
    const URI = await monacoUri();
    expect(editorLinkHref(URI.parse("https://example.org/s?q=1&b=2"))).toBe("https://example.org/s?q=1&b=2");
  });

  it("keeps a room link's key fragment readable, so the new tab can join", async () => {
    const URI = await monacoUri();
    const href = editorLinkHref(URI.parse(`https://runa.example.com/r/${OTHER}${KEY}`));
    expect(href).toBe(`https://runa.example.com/r/${OTHER}${KEY}`);
    const { h, seen } = host(true);
    createLinkFollower()(href ?? "", h);
    expect(seen.opened).toEqual([`https://runa.example.com/r/${OTHER}${KEY}`]);
  });

  it("encodes each part once, never twice", async () => {
    const URI = await monacoUri();
    // An escaped # in the path stays one escaped #, an escaped % in the query
    // stays one escaped %, and spaces are escaped as a browser would.
    expect(editorLinkHref(URI.parse("https://a.org/x%23y?z=%2523#f%20g"))).toBe("https://a.org/x%23y?z=%2523#f%20g");
    expect(editorLinkHref(URI.parse("https://a.org/a b?c d#e f"))).toBe("https://a.org/a%20b?c%20d#e%20f");
    expect(editorLinkHref(URI.parse("mailto:someone@example.org"))).toBe("mailto:someone@example.org");
  });

  it("opens nothing for a link it cannot write down", () => {
    const parts = { scheme: "https", authority: "a.org", query: "", fragment: "" };
    expect(editorLinkHref({ ...parts, path: "/\ud800" })).toBeNull();
  });
});
