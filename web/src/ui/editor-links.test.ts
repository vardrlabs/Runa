// @vitest-environment jsdom
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { StandaloneServices } from "monaco-editor/esm/vs/editor/standalone/browser/standaloneServices.js";
import { IOpenerService, type OpenerService } from "monaco-editor/esm/vs/platform/opener/common/opener.js";
import { computeLinks } from "monaco-editor/esm/vs/editor/common/languages/linkComputer.js";
import { Uri } from "monaco-editor/esm/vs/editor/editor.api";
import { createLinkFollower, LEAVING_RUNA, type LinkHost } from "./follow-link";
import { routeEditorLinks } from "./editor-links";

const ROOM = "https://runa.example.com/r/2cbc36d4e6f0fb26d9278c0c93d34c01";
const KEY = "#k=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&s=AAAAAAAAAAAAAAAAAAAAAA";

/// Links whose escapes change what they mean. Each must open exactly as
/// written, as the browser opens it from the preview.
const ESCAPED = [
  "https://www.example.com/search?q=c%2B%2B",
  "https://www.example.com/search?q=a%26b%3Dc",
  "https://login.example.com/auth?next=%2Fpath%3Fa%3D1%26b%3D2",
  "https://example.com/files/a%2Fb",
  "https://example.com/wiki/AT%26T",
  "https://example.com/what%3Fnot?x=1",
  "https://example.com/a%23b#c",
];

let openers: OpenerService;
const routed: Array<{ dispose(): void }> = [];

beforeAll(() => {
  // jsdom has no matchMedia, and Monaco's theme service asks it about high
  // contrast when its services start.
  if (typeof window.matchMedia !== "function") {
    window.matchMedia = ((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    })) as typeof window.matchMedia;
  }
  openers = StandaloneServices.get(IOpenerService);
});

afterEach(() => {
  for (const r of routed.splice(0)) r.dispose();
});

/// Routes the editor's links as Room does, behind a spy that stands for
/// Monaco's own openers: it sees whatever the follower leaves to Monaco.
function route(answer = true) {
  const seen = { asked: [] as string[], opened: [] as string[], monaco: [] as unknown[] };
  routed.push(
    openers.registerOpener({
      open: (target) => {
        seen.monaco.push(target);
        return Promise.resolve(true);
      },
    }),
  );
  const host = (): LinkHost => ({
    here: ROOM,
    confirm: (m) => {
      seen.asked.push(m);
      return answer;
    },
    openNewTab: (u) => {
      seen.opened.push(u);
    },
  });
  routed.push(routeEditorLinks(createLinkFollower(), host));
  return seen;
}

/// What Monaco's link detector does on a Cmd/Ctrl-click: it opens the link
/// with the text it found, a string (`contrib/links/browser/links.js`).
async function click(line: string): Promise<boolean> {
  const links = computeLinks({ getLineCount: () => 1, getLineContent: () => line });
  expect(links).toHaveLength(1);
  return openers.open(links[0].url, { fromUserGesture: true, allowContributedOpeners: true, allowCommands: true });
}

describe("a link Cmd/Ctrl-clicked in the editor", () => {
  it("is found by Monaco as the text written, escapes and all", () => {
    for (const href of ESCAPED) {
      const links = computeLinks({ getLineCount: () => 1, getLineContent: () => `see ${href} here` });
      expect(links.map((l) => l.url)).toEqual([href]);
    }
  });

  it.each(ESCAPED)("opens %s exactly as written", async (href) => {
    const seen = route(true);
    expect(await click(`see ${href} here`)).toBe(true);
    expect(seen.opened).toEqual([href]);
    expect(seen.monaco).toEqual([]);
  });

  it("goes to the host the preview would, for an escaped slash before an @", async () => {
    // A browser reads `evil.example%2F` as a user name, so this is a link to
    // this server, and the question names its path.
    const seen = route(true);
    expect(await click("https://evil.example%2F@runa.example.com/r/x")).toBe(true);
    expect(seen.asked).toHaveLength(1);
    expect(seen.asked[0]).not.toBe(LEAVING_RUNA);
    expect(seen.asked[0]).toContain("/r/x");
    expect(seen.opened).toEqual(["https://evil.example%2F@runa.example.com/r/x"]);
    expect(new URL(seen.opened[0]).host).toBe("runa.example.com");
  });

  it("keeps a query's = and & and a room link's key fragment as written", async () => {
    const seen = route(true);
    await click("https://example.org/s?q=1&b=2");
    await click(`https://runa.example.com/r/e6f9e6f9e6f9e6f9e6f9e6f9e6f9b69b${KEY}`);
    expect(seen.opened).toEqual([
      "https://example.org/s?q=1&b=2",
      `https://runa.example.com/r/e6f9e6f9e6f9e6f9e6f9e6f9e6f9b69b${KEY}`,
    ]);
  });

  it("opens nothing, and leaves nothing to Monaco, for any other scheme", async () => {
    for (const href of [
      "javascript:alert(1)",
      "JaVaScRiPt:alert(1)",
      "javascript://%0aalert(1)",
      "data:text/html,x",
      "file:///etc/passwd",
      "blob:https://runa.example.com/x",
      "vscode://x",
      "command:editor.action.selectAll",
    ]) {
      const seen = route(true);
      expect(await openers.open(href, { fromUserGesture: true, allowCommands: true })).toBe(true);
      expect(seen).toEqual({ asked: [], opened: [], monaco: [] });
    }
  });

  it("does nothing for a link to this room's own key", async () => {
    const seen = route(true);
    expect(await click(`${ROOM}${KEY}`)).toBe(true);
    expect(seen).toEqual({ asked: [], opened: [], monaco: [] });
  });

  it("leaves a mail link to Monaco, which opens it as the browser would", async () => {
    // Monaco's own detector finds only web and file links; a mail link
    // reaches the opener from other providers.
    const seen = route(true);
    expect(await openers.open("mailto:someone@example.org", { fromUserGesture: true })).toBe(true);
    expect(seen.opened).toEqual([]);
    expect(seen.monaco).toEqual(["mailto:someone@example.org"]);
  });

  it("still writes a Uri from Monaco's other callers back as an address", async () => {
    const seen = route(true);
    expect(await openers.open(Uri.parse("https://example.org/s?q=1&b=2#f"), { fromUserGesture: true })).toBe(true);
    expect(seen.opened).toEqual(["https://example.org/s?q=1&b=2#f"]);
    expect(seen.monaco).toEqual([]);
  });
});
