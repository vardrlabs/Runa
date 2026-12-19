/// The preview's pause before drawing.
///
/// It draws once edits pause for `waitMs`, so typing doesn't ask the worker
/// for a render on every keystroke. A plain pause, though, never ends while
/// someone keeps typing: their edits arrive every few tens of milliseconds,
/// each one restarted the wait, and the preview didn't draw at all for as long
/// as they kept going. So it also asks for a render at least every
/// `maxWaitMs` while edits keep arriving, each time with the newest text it
/// has. The renderer runs one render at a time, so one asked for while
/// another is under way starts when that one ends.
export interface Debouncer<T> {
  push(value: T): void;
  cancel(): void;
}

export function debounceWithCeiling<T>(waitMs: number, maxWaitMs: number, run: (value: T) => void): Debouncer<T> {
  let timer: ReturnType<typeof setTimeout> | null = null;
  // When the oldest edit not yet drawn arrived.
  let firstAt: number | null = null;
  let latest: T;
  const fire = () => {
    timer = null;
    firstAt = null;
    run(latest);
  };
  return {
    push(value) {
      latest = value;
      const now = Date.now();
      firstAt ??= now;
      if (timer) clearTimeout(timer);
      timer = setTimeout(fire, Math.max(0, Math.min(waitMs, firstAt + maxWaitMs - now)));
    },
    cancel() {
      if (timer) clearTimeout(timer);
      timer = null;
      firstAt = null;
    },
  };
}
