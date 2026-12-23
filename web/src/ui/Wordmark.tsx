/// RÚNA in Vardr Runes Machined, the lettering Vardr Labs sets its project
/// names in. It is an outline drawn from that font's stroke tables, the same
/// one as on vardrlabs.com, so there is no font file to fetch and the name
/// looks the same in every browser. `gone.html` carries a copy, because that
/// page runs no script; wordmark.test.ts holds the two together.
export const WORDMARK_VIEWBOX = "0 -235.4 2108.6 935.4";
export const WORDMARK_PATH =
  "M100.0 700.0 100.0 0.0 0.0 0.0 0.0 700.0ZM0.0 28.2 314.2 217.8 365.8 132.2 146.8 0.0 0.0 0.0ZM314.2 132.2 0.0 321.8 0.0 438.6 365.8 217.8ZM365.8 217.8 365.8 132.2 340.0 175.0ZM0.0 369.4 302.3 700.0 370.0 700.0 406.9 666.3 0.0 221.2ZM570.0 0.0 570.0 470.0 670.0 470.0 670.0 0.0ZM578.1 497.3 710.3 700.0 770.0 700.0 811.9 672.7 661.9 442.7ZM829.7 700.0 961.9 497.3 878.1 442.7 728.1 672.7 770.0 700.0ZM970.0 470.0 970.0 0.0 870.0 0.0 870.0 470.0ZM620.0 470.0 570.0 470.0 578.1 497.3ZM920.0 470.0 961.9 497.3 970.0 470.0ZM785.7 -90.0 860.4 -164.6 789.6 -235.4 679.6 -125.4 715.0 -90.0ZM1220.0 700.0 1220.0 0.0 1120.0 0.0 1120.0 700.0ZM1124.0 19.7 1415.6 700.0 1470.0 700.0 1516.0 680.3 1224.4 0.0 1170.0 0.0ZM1520.0 700.0 1520.0 0.0 1420.0 0.0 1420.0 700.0ZM1771.5 700.0 1938.6 11.8 1890.0 0.0 1838.5 0.0 1671.4 688.2 1720.0 700.0ZM1841.4 11.8 2008.5 700.0 2060.0 700.0 2108.6 688.2 1941.5 0.0 1890.0 0.0ZM1712.3 520.0 2067.7 520.0 2043.5 420.0 1736.5 420.0Z";

export function Wordmark() {
  return (
    <svg className="wordmark" viewBox={WORDMARK_VIEWBOX} role="img" aria-label="RÚNA">
      <path fill="currentColor" d={WORDMARK_PATH} />
    </svg>
  );
}
