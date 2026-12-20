import { describe, expect, it } from "vitest";
import { RELOAD_REQUIRED, reloadNoticeText, socketErrorAction, stopsOnReloadNotice } from "./session";

describe("what the page does with an error code from the server", () => {
  it("asks for a reload on 4016 and keeps the room on screen, unlike a room that is gone", () => {
    expect(RELOAD_REQUIRED).toBe(4016);
    expect(socketErrorAction(4016)).toBe("reload");
    // A gone room replaces the editor with the "unavailable" screen; a reload
    // notice must not, so the text stays where the person can copy it.
    expect(socketErrorAction(4001)).toBe("unavailable");
    expect(socketErrorAction(4010)).toBe("unavailable");
    expect(socketErrorAction(4011)).toBe("unavailable");
  });

  it("keeps the other codes as they were", () => {
    expect(socketErrorAction(4004)).toBe("history-full");
    expect(socketErrorAction(4002)).toBe("watch");
  });
});

describe("the reload notice's words", () => {
  it("asks for what the person needs from the tab, and the room's link, before the reload", () => {
    const text = reloadNoticeText(false);
    expect(text).toContain("RÚNA was updated while this tab was open");
    expect(text).toContain("Copy anything you need from it");
    expect(text).toContain("the room's link");
    expect(text).not.toContain("since then");
    expect(text).not.toContain("\u2014");
  });

  it("says plainly in a Highest-security room that the link is the only way back", () => {
    const text = reloadNoticeText(true);
    expect(text).toContain("the room's link");
    expect(text).toContain("key");
    expect(text.length).toBeGreaterThan(reloadNoticeText(false).length);
    expect(text).not.toContain("\u2014");
  });
});

describe("the tab's own expiry clock once the notice arrives", () => {
  it("stops an idle room's clock, since the tab can no longer see activity", () => {
    expect(stopsOnReloadNotice("idle")).toBe(true);
  });

  it("keeps an absolute deadline, which is the same on every clock", () => {
    expect(stopsOnReloadNotice("absolute")).toBe(false);
    expect(stopsOnReloadNotice("none")).toBe(false);
  });
});
