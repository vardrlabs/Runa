// @vitest-environment jsdom
// The room page itself, with Monaco, the preview worker and the session stood
// in for: what it shows and offers for each thing the session reports.
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SessionEvents } from "../session";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const fake = vi.hoisted(() => ({ events: null as unknown, calls: [] as string[], answers: { extend: true, resync: true } }));

vi.mock("monaco-editor", () => ({}));
vi.mock("@monaco-editor/react", () => ({
  loader: { config: () => {} },
  default: ({ options }: { options: { readOnly?: boolean } }) =>
    createElement("div", { "data-testid": "editor", "data-readonly": String(options.readOnly === true) }, "the text"),
}));
vi.mock("../ui/editor-links", () => ({ routeEditorLinks: () => {} }));
vi.mock("../render/preview", () => ({
  createPreviewWorker: () => null,
  PreviewRenderer: class {
    render() {}
    dispose() {}
  },
}));
vi.mock("../session", async (importOriginal) => {
  const real = await importOriginal<typeof import("../session")>();
  const say = (name: string) => () => void fake.calls.push(name);
  const session = {
    livePeerCount: 1,
    awayPeers: () => [],
    tallySummary: () => ({ approved: 1, total: 1 }),
    setInsecure: () => {},
    destroySession: () => {},
    requestShred: async () => void fake.calls.push("requestShred"),
    cancelShred: say("cancelShred"),
    respondToEviction: async (_id: string, choice: string) => void fake.calls.push(`respondToEviction ${choice}`),
    respondToShred: async (_req: unknown, choice: string) => void fake.calls.push(`respondToShred ${choice}`),
    evictCandidates: async () => [],
    extendExpiry: () => {
      fake.calls.push("extendExpiry");
      return fake.answers.extend;
    },
    resyncNow: () => {
      fake.calls.push("resyncNow");
      return fake.answers.resync;
    },
  };
  return {
    ...real,
    Session: {
      create: async (_cfg: unknown, events: unknown) => {
        fake.events = events;
        return session;
      },
    },
  };
});

const { MONACO_OPTIONS, Room } = await import("./Room");

let root: Root | null = null;

beforeEach(() => {
  fake.calls = [];
  fake.answers = { extend: true, resync: true };
});

afterEach(() => {
  if (root) act(() => root!.unmount());
  root = null;
  document.body.innerHTML = "";
  vi.unstubAllGlobals();
});

const events = () => fake.events as SessionEvents;
const page = () => document.body.textContent ?? "";
const buttons = () => [...document.querySelectorAll("button")].map((b) => b.textContent ?? "");
const button = (label: string) => [...document.querySelectorAll("button")].find((b) => b.textContent === label);
const banners = () => [...document.querySelectorAll(".banner")].map((b) => b.textContent ?? "");
const editor = () => document.querySelector('[data-testid="editor"]') as HTMLElement | null;
const click = async (label: string) => {
  await act(async () => {
    button(label)!.click();
  });
};

/// The page of a private room this tab has joined.
async function live() {
  fake.events = null;
  const { fragmentWithKey } = await import("../keys-session");
  const fragment = fragmentWithKey(new Uint8Array(32).fill(3), new Uint8Array(16).fill(4));
  const container = document.createElement("div");
  document.body.appendChild(container);
  root = createRoot(container);
  await act(async () => {
    root!.render(createElement(Room, { roomIdHex: "07".repeat(16), fragment }));
  });
  await act(async () => {
    await vi.waitFor(() => expect(fake.events).not.toBeNull());
  });
  await act(async () => {
    events().onJoinAck({} as never);
    events().onTemper("SECURE");
  });
  expect(editor()).not.toBeNull();
}

describe("a tab the server will not take any more (4016)", () => {
  const ROOM_ACTIONS = ["Steady", "Remove someone", "Change link", "Shred", "Shred now", "Extend +30m", "Resync"];

  it("says one thing to do, keeps its text, and offers only what still works", async () => {
    await live();
    await act(async () => {
      events().onServerRestart(0, true);
      events().onCountdown({ kind: "watch", remainingMs: 200_000 });
      events().onDivergence(true);
    });
    expect(page()).toContain("Keep this tab open");
    for (const label of ROOM_ACTIONS) expect(buttons().map((b) => b.trim()), label).toContain(label);

    await act(async () => events().onReloadRequired());
    expect(page()).toContain("then reload this tab");
    expect(page()).not.toContain("Keep this tab open");
    for (const label of ROOM_ACTIONS) expect(buttons().map((b) => b.trim()), label).not.toContain(label);
    // What the notice asks for: the text, and the link.
    expect(editor()!.dataset.readonly).toBe("true");
    expect(buttons()).toContain("Copy link");
    expect(buttons()).toContain("Export");
    expect((document.querySelector('[title="Bold"]') as HTMLButtonElement).disabled).toBe(true);
    // The room's own deadline is still true, and still shown.
    expect(page()).toContain("This room expires in");
  });

  it("closes a shred dialog that was open, and opens none for a request that arrives late", async () => {
    await live();
    await click("Shred");
    expect(document.querySelector('[role="alertdialog"]')).not.toBeNull();
    await act(async () => events().onReloadRequired());
    expect(document.querySelector('[role="alertdialog"]')).toBeNull();
    await act(async () => events().onShredFailed?.("unconfirmed"));
    expect(document.querySelector('[role="alertdialog"]')).toBeNull();
  });

  it("stops saying that it is waiting for the room", async () => {
    await live();
    await act(async () => events().onRoomAwaited?.(true));
    expect(page()).toContain("The server can't find this room right now");
    await act(async () => events().onReloadRequired());
    expect(page()).not.toContain("The server can't find this room right now");
  });
});

describe("the fingerprint after the link changed", () => {
  it("stays the new one when the connection drops and comes back (audit SC-5)", async () => {
    const { hkdfBits, INFO_FP } = await import("../crypto/keys");
    const { fingerprintWords } = await import("../crypto/fingerprint");
    const { fragmentWithKey } = await import("../keys-session");
    const seed = await hkdfBits(new Uint8Array(32).fill(3), new Uint8Array(16).fill(4), INFO_FP, 32);
    const old = fingerprintWords(seed).join("-").toUpperCase();
    await live();
    await act(async () => void (await new Promise((r) => setTimeout(r, 50))));
    expect(page()).toContain(old);

    const fragment = fragmentWithKey(new Uint8Array(32).fill(5), new Uint8Array(16).fill(6));
    await act(async () => events().onReRooted?.({ fragment, passphrase: null, fingerprint: "NEW-FINGERPRINT", removed: null, removedAbsent: false }));
    await click("Done");
    expect(page()).toContain("NEW-FINGERPRINT");
    await act(async () => {
      events().onJoinAck({} as never);
      await new Promise((r) => setTimeout(r, 50));
    });
    expect(page()).toContain("NEW-FINGERPRINT");
    expect(page()).not.toContain(old);
  });
});

describe("a document not saved under the new link yet (audit SC-1)", () => {
  /// Whether the browser would ask before closing the tab.
  const asks = () => {
    const e = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(e);
    return e.defaultPrevented;
  };

  it("asks for the tab to be kept open, and warns on closing it, only until it is saved", async () => {
    await live();
    expect(asks()).toBe(false);
    await act(async () => events().onRootOwed?.("owed"));
    expect(banners().some((b) => b.includes("Keep this tab open"))).toBe(true);
    expect(asks()).toBe(true);
    await act(async () => events().onRootOwed?.(null));
    expect(banners().some((b) => b.includes("Keep this tab open"))).toBe(false);
    expect(asks()).toBe(false);
  });

  it("does not hold up a page the session is taking away", async () => {
    await live();
    await act(async () => events().onRootOwed?.("owed"));
    // Before the page has rendered again, as when a wipe ends the session and
    // leaves for the tombstone in one go.
    events().onRootOwed?.(null);
    expect(asks()).toBe(false);
    await act(async () => {});
  });

  it("says it in the notice that shows the new link, which covers the banner", async () => {
    await live();
    await act(async () => {
      events().onRootOwed?.("owed");
      events().onReRooted?.({ fragment: "#k=a&s=b", passphrase: null, fingerprint: "NEW", removed: null, removedAbsent: false });
    });
    expect(document.querySelector('[role="dialog"] [data-root-owed]')?.textContent).toContain("Keep this tab open");
  });

  it("tells someone who opened the new link too early that text is missing, until it arrives", async () => {
    await live();
    await act(async () => events().onEarlierMissing?.(true));
    expect(banners().some((b) => b.includes("may look empty or incomplete"))).toBe(true);
    await act(async () => events().onEarlierMissing?.(false));
    expect(banners().some((b) => b.includes("may look empty or incomplete"))).toBe(false);
  });
});

describe("the keyboard in the page's dialogs", () => {
  /// jsdom lays nothing out, and focus is only given back to what is on screen.
  beforeEach(() => {
    vi.spyOn(HTMLElement.prototype, "getClientRects").mockReturnValue([{}] as never);
  });
  afterEach(() => vi.restoreAllMocks());

  const focused = () => document.activeElement as HTMLElement;
  const dialogs = () => [...document.querySelectorAll('[aria-modal="true"]')].map((d) => d.querySelector("h2")!.textContent);
  /// Presses a key where the focus is. True when the page let the browser act on it.
  const press = async (key: string, shiftKey = false) => {
    let left = true;
    await act(async () => {
      left = focused().dispatchEvent(new KeyboardEvent("keydown", { key, shiftKey, bubbles: true, cancelable: true }));
    });
    return left;
  };
  const request = { requestId: "r", initiatorPeerIdB64: "b" } as never;

  it("Export takes the focus, keeps Tab in the dialog, and gives the focus back", async () => {
    await live();
    button("Export")!.focus();
    const opener = focused();
    await click("Export");
    expect(focused().getAttribute("role")).toBe("dialog");
    const seen: (string | null)[] = [];
    for (let i = 0; i < 6; i++) {
      // Taken by the dialog, so that it never reaches the editor.
      expect(await press("Tab")).toBe(false);
      seen.push(focused().textContent);
    }
    expect(seen).toEqual(["Markdown (.md)", "Compact", "Normal", "Large", "Cancel", "Markdown (.md)"]);
    await press("Tab", true);
    expect(focused().textContent).toBe("Cancel");
    await press("Escape");
    expect(dialogs()).toEqual([]);
    expect(focused()).toBe(opener);
  });

  it("someone else's shred request shows one dialog, and no button in it has the focus", async () => {
    await live();
    const typing = document.createElement("textarea");
    document.body.appendChild(typing);
    typing.focus();
    await act(async () => events().onShredPrompt(request));
    expect(dialogs()).toEqual(["SHRED REQUESTED BY A PEER"]);
    expect(focused().getAttribute("role")).toBe("alertdialog");
    await press("Escape");
    expect(dialogs()).toEqual(["SHRED REQUESTED BY A PEER"]);
    expect(fake.calls).toEqual([]);
    await press("Tab");
    expect(focused().textContent).toBe("Reject");
    await press("Tab");
    expect(focused().textContent).toBe("Approve");
    await press("Tab");
    expect(focused().textContent).toBe("Reject");
    await click("Approve");
    expect(fake.calls).toEqual(["respondToShred APPROVE"]);
    expect(dialogs()).toEqual([]);
    expect(focused()).toBe(typing);
  });

  it("the request on top has the keys, and Export under it stays as it was", async () => {
    await live();
    await click("Export");
    await act(async () => events().onShredPrompt(request));
    await press("Escape");
    expect(dialogs()).toEqual(["EXPORT", "SHRED REQUESTED BY A PEER"]);
    await press("Tab");
    expect(focused().textContent).toBe("Reject");
    await click("Reject");
    expect(dialogs()).toEqual(["EXPORT"]);
    expect(focused().getAttribute("aria-labelledby")).toBe("export-title");
  });

  const linkChange = { id: "v", by: "TIN-HARBOUR", who: null, absent: false };
  const onPage = () => {
    const el = document.createElement("textarea");
    document.body.appendChild(el);
    el.focus();
    return el;
  };
  const role = () => focused().getAttribute("role");

  it("a request to remove someone or change the link is not answered by whoever is typing when it comes", async () => {
    await live();
    const typing = onPage();
    await act(async () => events().onEvictPrompt!(linkChange));
    // On Refuse, the next space ended the vote for the whole room.
    expect(role()).toBe("alertdialog");
    await press("Escape");
    expect(dialogs()).toHaveLength(1);
    const seen: (string | null)[] = [];
    for (let i = 0; i < 5; i++) {
      expect(await press("Tab")).toBe(false);
      seen.push(focused().textContent);
    }
    expect(seen).toEqual(["Refuse", "Agree", "Remove someone", "Change link", "Refuse"]);
    await act(async () => document.getElementById("evict-reject")!.click());
    expect(fake.calls).toEqual(["respondToEviction REJECT"]);
    expect(focused()).toBe(typing);
  });

  it("Escape in a request on top does not withdraw this tab's own shred under it", async () => {
    await live();
    button("Shred")!.focus();
    const opener = focused();
    await click("Shred");
    expect(dialogs()).toEqual(["SHRED"]);
    expect(role()).toBe("alertdialog");
    await act(async () => events().onShredState("VOTING"));
    await act(async () => events().onEvictPrompt!(linkChange));
    expect(dialogs()).toHaveLength(2);
    await press("Escape");
    expect(dialogs()).toHaveLength(2);
    expect(fake.calls).toEqual([]);
    // Answered, the dialog under it has the keys again, and gives them back.
    await act(async () => document.getElementById("evict-approve")!.click());
    expect(dialogs()).toEqual(["SHRED"]);
    expect(focused().getAttribute("aria-labelledby")).toBe("shred-title");
    await press("Escape");
    expect(fake.calls).toEqual(["respondToEviction APPROVE", "cancelShred"]);
    expect(focused()).toBe(opener);
  });

  it("a dialog that opens under another does not take the keys from it, and gets them when that closes", async () => {
    await live();
    const typing = onPage();
    await act(async () => events().onShredPrompt(request));
    await act(async () => events().onEvictPrompt!(linkChange));
    expect(focused().getAttribute("aria-labelledby")).toBe("vote-title");
    await click("Reject");
    expect(focused().getAttribute("aria-labelledby")).toBe("evict-vote-title");
    await act(async () => document.getElementById("evict-reject")!.click());
    expect(focused()).toBe(typing);
  });

  it("the notice with the new link, or with nothing to copy, puts no button under the next space", async () => {
    for (const fragment of ["k=new", null]) {
      await live();
      const typing = onPage();
      await act(async () => events().onReRooted!({ fragment, passphrase: null, fingerprint: "A-B", removed: null, removedAbsent: false }));
      expect(focused().getAttribute("aria-labelledby")).toBe("reroot-title");
      expect(document.getElementById(focused().getAttribute("aria-describedby")!)!.textContent).toMatch(/Send it to anyone|could not show the new one/);
      await act(async () => document.getElementById("reroot-done")!.click());
      expect(focused()).toBe(typing);
      act(() => root!.unmount());
      root = null;
      document.body.innerHTML = "";
    }
  });

  it("a second shred request does not find the focus on Approve", async () => {
    await live();
    await act(async () => events().onShredPrompt(request));
    button("Approve")!.focus();
    await act(async () => events().onShredPrompt({ requestId: "r2", initiatorPeerIdB64: "c" } as never));
    expect(dialogs()).toEqual(["SHRED REQUESTED BY A PEER"]);
    expect(role()).toBe("alertdialog");
  });

  it("says in every request and in the shred dialog what it is about, for a screen reader too", async () => {
    const described = () =>
      (focused().getAttribute("aria-describedby") ?? "").split(" ").map((id) => document.getElementById(id)?.textContent ?? "").join(" ");
    await live();
    await click("Shred");
    expect(described()).toMatch(/You are the only one here.*it can take up to a minute/);
    await press("Escape");
    await act(async () => events().onShredPrompt(request));
    expect(described()).toMatch(/destroys the shared copy/);
  });

  it("says why a shred failed in the dialog again, once the request is off the screen", async () => {
    await live();
    await act(async () => events().onShredPrompt(request));
    await act(async () => events().onShredFailed!("offline"));
    expect(dialogs()).toEqual(["SHRED"]);
  });
});

describe("the editor's settings", () => {
  it("keep Monaco from asking about unusual line ends in a dialog, which any member's paste could open for everyone", () => {
    expect(MONACO_OPTIONS.unusualLineTerminators).toBe("off");
  });
});

describe("a room the server cannot find for the moment", () => {
  it("keeps the editor on screen under a notice, and lets go of it only when the room is given up", async () => {
    await live();
    await act(async () => events().onRoomAwaited?.(true));
    expect(editor()).not.toBeNull();
    expect(editor()!.dataset.readonly).toBe("false");
    expect(banners().some((b) => b.includes("keeps your text"))).toBe(true);
    await act(async () => events().onRoomAwaited?.(false));
    expect(banners().some((b) => b.includes("keeps your text"))).toBe(false);
    await act(async () => events().onRoomUnavailable(4001));
    expect(editor()).toBeNull();
    expect(page()).toContain("THIS ROOM IS GONE");
  });
});

describe("a shred that did not happen", () => {
  it("is said in the dialog, which stays open for another try", async () => {
    await live();
    await click("Shred");
    await act(async () => {
      ([...document.querySelectorAll('[role="alertdialog"] button')].find((b) => b.textContent === "Shred") as HTMLElement).click();
    });
    expect(fake.calls).toEqual(["requestShred"]);
    await act(async () => events().onShredFailed?.("offline"));
    const dialog = document.querySelector('[role="alertdialog"]')!;
    expect(dialog.textContent).toContain("nothing was shredded");
    expect(dialog.textContent).not.toContain("Waiting for everyone");
    expect(editor()).not.toBeNull();
  });

  it("does not leave the page saying SECURE when its connection is down", async () => {
    await live();
    await click("Shred");
    await act(async () => events().onTemper("COLD"));
    await click("Cancel");
    const status = [...document.querySelectorAll(".statusbar .micro-label")].map((e) => e.textContent);
    expect(status).toContain("COLD");
    expect(status).not.toContain("SECURE");
  });
});

describe("what the page says it did", () => {
  const toasts = () => [...document.querySelectorAll(".toast")].map((t) => t.textContent ?? "");
  const clipboard = (writeText: () => Promise<void>) =>
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });

  it("says the link is copied only once it is, and what to do when the browser refuses", async () => {
    await live();
    clipboard(() => Promise.reject(new Error("denied")));
    await click("Copy link");
    expect(toasts().join()).not.toContain("Copied");
    expect(toasts().join()).toContain("The browser did not let this page copy");
    clipboard(() => Promise.resolve());
    await click("Copy link");
    expect(toasts().join()).toContain("Copied. The part after the # is the key.");
  });

  it("says so when an extension or a resync could not be asked for", async () => {
    await live();
    await act(async () => {
      events().onCountdown({ kind: "watch", remainingMs: 200_000 });
      events().onDivergence(true);
    });
    await click("Extend +30m");
    expect(toasts()).toEqual([]);
    fake.answers = { extend: false, resync: false };
    await click("Extend +30m");
    expect(toasts().join()).toContain("the room was not extended");
    await click("Resync");
    expect(toasts().join()).toContain("could not ask for a full copy");
    expect(toasts().join()).not.toContain("Asked the room");
  });

  it("does not blame an old restart for a room that ended later", async () => {
    await live();
    await act(async () => events().onServerRestart(0, true));
    await act(async () => events().onRoomCarriedOver?.());
    await act(async () => events().onRoomUnavailable(4001));
    expect(page()).toContain("THIS ROOM IS GONE");
    expect(page()).not.toContain("could not be brought back");
  });
});

describe("the countdown", () => {
  it("gives the editor and the status back when it ends early", async () => {
    await live();
    await act(async () => events().onCountdown({ kind: "burn", remainingMs: 9_000 }));
    expect(editor()!.dataset.readonly).toBe("true");
    expect(page()).toContain("BURN");
    await act(async () => events().onCountdown({ kind: "normal", remainingMs: 3_600_000 }));
    expect(editor()!.dataset.readonly).toBe("false");
    expect(page()).not.toContain("BURN");
    // Monaco changes only what it is given: left out, the editor would stay
    // as the countdown set it.
    expect(MONACO_OPTIONS.readOnly).toBe(false);
  });

  it("still shows in a removed tab, which its deadline clears too, with nothing it cannot do", async () => {
    await live();
    await act(async () => {
      events().onRemoved?.();
      events().onCountdown({ kind: "watch", remainingMs: 200_000 });
    });
    expect(banners().some((b) => b.includes("This room expires in"))).toBe(true);
    for (const label of ["Extend +30m", "Shred now"]) expect(buttons()).not.toContain(label);
  });

  it("takes notices about sending down in a tab that sends nothing any more", async () => {
    await live();
    await act(async () => events().onHistoryPressure("Editing still works"));
    expect(page()).toContain("Editing still works");
    await act(async () => events().onRemoved?.());
    expect(page()).not.toContain("Editing still works");
  });

  it("says after a restart that ends the room that this tab still has the text", async () => {
    await live();
    await act(async () => events().onServerRestart(-1, false));
    expect(page()).toContain("this room ends with it. Export what you need from this tab now.");
    expect(page()).not.toContain("is gone");
  });
});

describe("the passphrase page", () => {
  const enter = async (resolve: () => Promise<Response>) => {
    // The page looks the name up by itself first; that answer is not the one
    // under test.
    let calls = 0;
    vi.stubGlobal("fetch", () => (calls++ === 0 ? Promise.reject(new Error("offline")) : resolve()));
    const container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => root!.render(createElement(Room, { name: "standup" })));
    await click("Enter room");
    await act(async () => void (await new Promise((r) => setTimeout(r, 20))));
  };

  it("does not call a passphrase wrong that was never tried", async () => {
    await enter(() => Promise.reject(new Error("offline")));
    expect(page()).toContain("The server did not answer, so the passphrase was not tried.");
    expect(button("Enter room")?.disabled).toBe(false);
    vi.stubGlobal("fetch", () => Promise.resolve(new Response(null, { status: 429 })));
    await click("Enter room");
    await act(async () => void (await new Promise((r) => setTimeout(r, 20))));
    expect(page()).toContain("too many requests from your network");
    expect(page()).not.toContain("did not answer");
    // An answer all the same: a fault, or a proxy's page in place of one.
    for (const answer of [() => new Response(null, { status: 502 }), () => new Response("<html>", { status: 200 })]) {
      vi.stubGlobal("fetch", () => Promise.resolve(answer()));
      await click("Enter room");
      await act(async () => void (await new Promise((r) => setTimeout(r, 20))));
      expect(page()).toContain("The server could not look this room up, so the passphrase was not tried.");
      expect(page()).not.toContain("did not answer");
    }
  });

  it("still says so when the server knows no such room", async () => {
    await enter(() => Promise.resolve(new Response(JSON.stringify({ found: false }), { status: 200 })));
    expect(page()).toContain("no longer exists");
  });
});
