import { useEffect, useRef, type RefObject } from "react";

// Of a group of radio buttons only the chosen one: the arrow keys move in it.
const CAN_FOCUS =
  "button:not(:disabled), input:not([type=radio]):not(:disabled), input[type=radio]:checked:not(:disabled), select:not(:disabled), textarea:not(:disabled), a[href]";

/// The dialog on top, if any is open. They share one layer, so it is the last
/// in the document.
export function topDialog(): HTMLElement | null {
  return [...document.querySelectorAll<HTMLElement>('[aria-modal="true"]')].pop() ?? null;
}

/// The keyboard stays in a dialog while it is the one on top: Tab goes round
/// its controls, and `onEscape`, if there is one, answers Escape.
///
/// Tab out of a dialog leads into the editor under it, which keeps Tab for
/// itself: the dialog could not be reached again, and every further Tab typed
/// spaces into the shared document. A dialog under another one leaves the keys
/// alone, so Escape does not close what the person cannot see.
export function useDialogKeys(dialog: RefObject<HTMLElement | null>, onEscape?: () => void): void {
  const escapeRef = useRef(onEscape);
  escapeRef.current = onEscape;
  useEffect(() => {
    const onKey = (e: KeyboardEvent): void => {
      const el = dialog.current;
      if (!el || topDialog() !== el) return;
      if (e.key === "Escape") {
        escapeRef.current?.();
        return;
      }
      if (e.key !== "Tab") return;
      // Every step is taken here and none left to the browser: Safari passes
      // over buttons on Tab unless a system setting says otherwise.
      e.preventDefault();
      e.stopPropagation();
      const stops = [...el.querySelectorAll<HTMLElement>(CAN_FOCUS)];
      if (stops.length === 0) {
        // Everything in it is disabled for the moment.
        el.focus();
        return;
      }
      const at = stops.indexOf(document.activeElement as HTMLElement);
      const next = at === -1 ? (e.shiftKey ? stops.length - 1 : 0) : (at + (e.shiftKey ? -1 : 1) + stops.length) % stops.length;
      stops[next].focus();
    };
    // Before the editor sees it, in case the focus is still there.
    document.addEventListener("keydown", onKey, true);
    return () => document.removeEventListener("keydown", onKey, true);
  }, [dialog]);
}
