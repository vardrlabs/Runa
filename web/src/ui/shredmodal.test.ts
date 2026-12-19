// @vitest-environment jsdom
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

function render(peerCount: number, state = "IDLE"): string[] {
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
    expect(dialog().textContent).toContain("You are the only one here");
  });

  it("confirms without a policy", () => {
    const calls = render(2);
    const shred = [...document.querySelectorAll("button")].find((b) => b.textContent === "Shred")!;
    act(() => shred.click());
    expect(calls).toEqual(["confirm with 0"]);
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
