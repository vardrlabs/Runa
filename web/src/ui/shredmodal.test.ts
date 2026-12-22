// @vitest-environment jsdom
import { readFileSync } from "node:fs";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, describe, expect, it } from "vitest";
import { ShredModal } from "./ShredModal";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let root: Root | null = null;

afterEach(() => {
  if (root) act(() => root!.unmount());
  root = null;
  document.body.innerHTML = "";
});

function render(peerCount: number, state = "IDLE", failure: string | null = null): string[] {
  const calls: string[] = [];
  const container = document.createElement("div");
  document.body.appendChild(container);
  root = createRoot(container);
  act(() =>
    root!.render(
      createElement(ShredModal, {
        open: true,
        peerCount,
        peers: [],
        state,
        failure,
        onConfirm: (...args: unknown[]) => calls.push(`confirm with ${args.length}`),
        onCancel: () => calls.push("cancel"),
      }),
    ),
  );
  return calls;
}

const dialog = () => document.querySelector('[role="alertdialog"]') as HTMLElement;

describe("the shred dialog", () => {
  it("offers no choice of policy, and says everyone here has to agree", () => {
    render(3);
    expect(dialog().querySelector("select")).toBeNull();
    expect(dialog().textContent).toContain("Every one of the 3 people connected right now has to agree");
    // The count is of connections, so the dialog says so.
    expect(dialog().textContent).toContain("Each open tab counts as one person.");
    expect(dialog().textContent).not.toMatch(/majority|two-thirds|half/i);
  });

  it("says plainly when the person asking is alone", () => {
    render(1);
    expect(dialog().textContent).toContain("You are the only one here, so nobody else has to agree.");
  });

  it("does not promise that the server's copy is gone at once, and says what can keep it", () => {
    // The server waits when someone has just left or it has just restarted.
    // Someone alone who reloaded, shredded and opened the link again to check
    // was let in, and their looking is what kept the room.
    for (const people of [1, 3]) {
      render(people);
      const said = dialog().textContent!;
      expect(said).not.toMatch(/as soon as you confirm/);
      expect(said).toContain("If anyone left or reconnected in the last 30 seconds, this tab included, or the server has just restarted, it can take up to a minute");
      expect(said).toContain("opening the link again in that time can keep the room");
      act(() => root!.unmount());
      root = null;
      document.body.innerHTML = "";
    }
  });

  it("is not contradicted by the page that comes after", () => {
    const gone = readFileSync("gone.html", "utf8").replace(/<!--[\s\S]*?-->/g, "").replace(/\s+/g, " ");
    expect(gone).toContain("the server can take up to a minute to destroy its encrypted copy, and opening the link again in that time can keep the room");
    expect(gone).not.toContain("\u2014");
  });

  it("confirms without a policy", () => {
    const calls = render(2);
    const shred = [...document.querySelectorAll("button")].find((b) => b.textContent === "Shred")!;
    act(() => shred.click());
    expect(calls).toEqual(["confirm with 0"]);
  });

  it("says why the last try shredded nothing, and leaves out what confirming would do", () => {
    render(1, "IDLE", "This tab isn't connected.");
    expect(dialog().querySelector('[role="alert"]')?.textContent).toBe("This tab isn't connected.");
    expect(dialog().textContent).not.toContain("The server normally destroys");
  });

  it("does not say that nobody answered when a vote runs out, since some may have", () => {
    render(3, "EXPIRED");
    expect(dialog().textContent).toContain("Not everyone answered in time. The room stays.");
  });

  it("has no em dash in what it says", () => {
    for (const state of ["IDLE", "VOTING", "STALLED", "APPROVED", "REJECTED", "EXPIRED"]) {
      render(3, state);
      expect(dialog().textContent).not.toContain("\u2014");
      act(() => root!.unmount());
      root = null;
      document.body.innerHTML = "";
    }
  });
});
