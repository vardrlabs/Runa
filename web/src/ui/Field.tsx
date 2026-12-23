import { useEffect, useRef } from "react";
import { RUNES, freeSpot, pointsAlong, type Box } from "./runes";

/// The sky behind the front page and the notices: northern lights, with dust
/// that gathers into the runes of RÚNA, holds for a few seconds and lets go.
/// That is the product: a room holds together for a while and then does not.
///
/// Written against a bare 2D canvas rather than a library. The CSP is
/// `script-src 'self'` and `check-origins.mjs` refuses third-party origins, so
/// anything from a CDN would be blocked at runtime; bundling three.js would
/// put ~600 KB into an artefact whose SRI digest is a published attestation.
const FRAME_MS = 33; // it drifts, so 30 frames a second are as good as 60
const SKY_MS = 100; // and the lights are slower still
const SKY_W = 240; // the lights are painted this small and stretched, which also blurs them
const SKY_H = 135;
const RUNE_LIFE = 14; // seconds from the first dust to the last
const HOLD_UNTIL = 9;
const STILL_AT = 20; // the moment drawn for people who asked for no motion

const DUST = ["169,203,230", "90,208,242", "142,128,255", "96,226,196"];
const LIGHTS = ["52,120,190", "40,176,196", "104,88,214"];

/// Uniform floats in [0,1) from the CSPRNG. Nothing here is security
/// relevant, but the lint rule that forbids Math.random is blanket by design:
/// an exception costs a future reader a judgement call, and drawing from
/// crypto costs one array.
const pool = new Uint32Array(512);
let used = pool.length;
function random(): number {
  if (used === pool.length) {
    crypto.getRandomValues(pool);
    used = 0;
  }
  return pool[used++] / 4294967296;
}
const between = (a: number, b: number) => a + random() * (b - a);
const pick = <T,>(from: T[]): T => from[Math.floor(random() * from.length)];
const ease = (v: number) => {
  const c = Math.min(1, Math.max(0, v));
  return c * c * (3 - 2 * c);
};

interface Grain {
  x: number; // where it belongs in the rune
  y: number;
  dx: number; // how far off it starts
  dy: number;
  size: number;
  delay: number;
}
interface StandingRune {
  since: number;
  x: number;
  y: number;
  height: number;
  colour: string;
  grains: Grain[];
}
interface Mote {
  x: number;
  y: number;
  speed: number;
  size: number;
  alpha: number;
  phase: number;
  colour: string;
}

/// One pixel wide: nothing at the top, brightest near the lower hem.
function curtain(rgb: string): HTMLCanvasElement {
  const c = document.createElement("canvas");
  c.width = 1;
  c.height = 128;
  const g = c.getContext("2d");
  if (g) {
    const fade = g.createLinearGradient(0, 0, 0, 128);
    fade.addColorStop(0, `rgba(${rgb},0)`);
    fade.addColorStop(0.62, `rgba(${rgb},0.34)`);
    fade.addColorStop(0.9, `rgba(${rgb},0.85)`);
    fade.addColorStop(1, `rgba(${rgb},0)`);
    g.fillStyle = fade;
    g.fillRect(0, 0, 1, 128);
  }
  return c;
}

export function Field() {
  const skyRef = useRef<HTMLCanvasElement | null>(null);
  const ref = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = ref.current;
    const ctx = canvas?.getContext("2d");
    const light = skyRef.current?.getContext("2d");
    if (!canvas || !ctx || !light) return;

    const still = window.matchMedia("(prefers-reduced-motion: reduce)");
    const curtains = LIGHTS.map(curtain);
    let runes: (StandingRune | null)[] = [];
    let motes: Mote[] = [];
    let raf = 0;
    let last = 0;
    let looked = 0;
    let lit = -1;
    let w = 0;
    let h = 0;

    /// The text on the page, in the canvas's own coordinates.
    const text = (): Box[] => {
      const o = canvas.getBoundingClientRect();
      return [...document.querySelectorAll("[data-keep-clear]")].map((e) => {
        const r = e.getBoundingClientRect();
        return { left: r.left - o.left, top: r.top - o.top, right: r.right - o.left, bottom: r.bottom - o.top };
      });
    };

    const newRune = (t: number): StandingRune | null => {
      const others = runes.flatMap((r) =>
        r ? [{ left: r.x, top: r.y, right: r.x + r.height / 2, bottom: r.y + r.height }] : [],
      );
      const spot = freeSpot(w, h, between(80, 200) * Math.min(1, Math.max(0.6, w / 1200)), [...text(), ...others], random);
      if (!spot) return null;
      const grains = pointsAlong(pick(RUNES), Math.round(60 + spot.height * 0.7)).map(([x, y]) => ({
        x: x * spot.height,
        y: y * spot.height,
        dx: between(-1.3, 1.3) * spot.height,
        dy: between(-0.4, 1.5) * spot.height,
        size: between(0.8, 1.9),
        delay: between(0, 1.4),
      }));
      return { since: t, ...spot, colour: pick(DUST), grains };
    };

    /// The forms change size, and one that grows over a standing rune would
    /// cut it in half, so that rune lets go early.
    const makeWay = (t: number) => {
      const boxes = text();
      for (const r of runes) {
        if (!r || t - r.since >= HOLD_UNTIL) continue;
        const covered = boxes.some(
          (b) => r.x < b.right && r.x + r.height / 2 > b.left && r.y < b.bottom && r.y + r.height > b.top,
        );
        if (covered) r.since = t - HOLD_UNTIL;
      }
    };

    /// New dust and new runes, for a page of this size. They start at
    /// different ages, so they do not all come and go at once.
    const seed = (t: number) => {
      const count = Math.max(3, Math.min(9, Math.round((w * h) / 150_000)));
      runes = [];
      for (let i = 0; i < count; i++) {
        const r = newRune(t);
        if (r) r.since = t - (i / count) * HOLD_UNTIL;
        runes.push(r);
      }
      motes = Array.from({ length: Math.round((w * h) / 9000) }, () => ({
        x: between(0, w),
        y: between(0, h),
        speed: between(0.05, 0.28),
        size: between(0.8, 1.8),
        alpha: between(0.15, 0.6),
        phase: between(0, 6),
        colour: pick(DUST),
      }));
    };

    const paintSky = (t: number) => {
      if (lit >= 0 && t >= lit && (t - lit) * 1000 < SKY_MS) return;
      lit = t;
      light.globalCompositeOperation = "source-over";
      light.globalAlpha = 1;
      light.clearRect(0, 0, SKY_W, SKY_H);
      light.globalCompositeOperation = "lighter";
      curtains.forEach((strip, k) => {
        for (let i = 0; i < SKY_W; i++) {
          const u = i / SKY_W;
          const hem = 46 + k * 20 + Math.sin(u * 3.1 + t * 0.11 * (k + 1) + k * 2) * 20 + Math.sin(u * 7.3 - t * 0.17 + k) * 8;
          const ray = 0.55 + 0.45 * Math.sin(u * 46 + Math.sin(u * 9 + t * 0.2) * 4 + t * 0.35 + k * 1.7);
          const swell = 0.5 + 0.5 * Math.sin(u * 4.2 - t * 0.09 + k * 2.3);
          const length = 52 + ray * 30;
          light.globalAlpha = 0.55 * (0.22 + 0.78 * swell) * (0.55 + 0.45 * ray);
          light.drawImage(strip, i, hem - length, 1, length + 10);
        }
      });
    };

    const paintRunes = (t: number) => {
      runes.forEach((r, i) => {
        // A place with no room gets another try now and then: forms change size.
        if (!r ? random() < 0.01 : t - r.since > RUNE_LIFE) r = runes[i] = newRune(t);
        if (!r) return;
        const age = t - r.since;
        ctx.fillStyle = `rgb(${r.colour})`;
        for (const g of r.grains) {
          const gathered = ease((age - g.delay) / 3.2);
          const gone = ease((age - HOLD_UNTIL - g.delay) / 3.4);
          const alpha = (0.12 + 0.62 * gathered) * (1 - gone) * ease(age / 1.2);
          if (alpha < 0.01) continue;
          ctx.globalAlpha = alpha;
          ctx.fillRect(
            r.x + g.x + g.dx * (1 - gathered + 0.4 * gone) + Math.sin(t * 0.8 + g.delay * 9) * 0.8,
            r.y + g.y + g.dy * (1 - gathered) - Math.abs(g.dy) * 0.9 * gone,
            g.size,
            g.size,
          );
        }
      });
    };

    const paintMotes = (t: number) => {
      for (const m of motes) {
        m.y -= m.speed;
        m.x += Math.sin(t * 0.3 + m.phase) * 0.08;
        if (m.y < -4) {
          m.y = h + 4;
          m.x = between(0, w);
        }
        ctx.globalAlpha = m.alpha * (0.6 + 0.4 * Math.sin(t + m.phase));
        ctx.fillStyle = `rgb(${m.colour})`;
        ctx.fillRect(m.x, m.y, m.size, m.size);
      }
    };

    const paint = (t: number) => {
      ctx.globalCompositeOperation = "source-over";
      ctx.globalAlpha = 1;
      ctx.clearRect(0, 0, w, h);
      ctx.globalCompositeOperation = "lighter";
      paintSky(t);
      paintRunes(t);
      paintMotes(t);
    };

    const loop = (ms: number) => {
      raf = requestAnimationFrame(loop);
      if (ms - last < FRAME_MS) return;
      last = ms;
      if (ms - looked > 250) {
        looked = ms;
        makeWay(STILL_AT + ms / 1000);
      }
      paint(STILL_AT + ms / 1000);
    };

    /// Starts, stops or stands still, whichever fits now. A hidden tab should
    /// not be burning a phone battery on decoration, and for people who asked
    /// for no motion one frame is drawn: the texture is part of the page.
    const run = () => {
      cancelAnimationFrame(raf);
      raf = 0;
      if (document.hidden) return;
      if (still.matches) {
        seed(STILL_AT);
        paint(STILL_AT);
      } else {
        raf = requestAnimationFrame(loop);
      }
    };

    const resize = () => {
      const nw = canvas.clientWidth;
      const nh = canvas.clientHeight;
      if (nw === w && nh === h) return;
      // A phone's address bar sliding away changes the height a little, and
      // that is no reason for every rune to start again.
      const fresh = nw !== w || Math.abs(nh - h) > 160;
      w = nw;
      h = nh;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const now = still.matches ? STILL_AT : STILL_AT + performance.now() / 1000;
      if (fresh) seed(now);
      paint(now);
    };

    resize();
    run();
    window.addEventListener("resize", resize);
    document.addEventListener("visibilitychange", run);
    still.addEventListener("change", run);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("resize", resize);
      document.removeEventListener("visibilitychange", run);
      still.removeEventListener("change", run);
    };
  }, []);

  // Two canvases, because the browser stretches the small one over the page at
  // no cost, while drawing it into the large one took longer than all the rest.
  return (
    <>
      <canvas ref={skyRef} width={SKY_W} height={SKY_H} className="ambient-field" aria-hidden="true" />
      <canvas ref={ref} className="ambient-field" aria-hidden="true" />
    </>
  );
}
