/**
 * Country flags as small SVGs, for `Flag.svelte`. Emoji flags are not drawn on
 * every OS (Windows shows two letters), so the admin draws its own: each flag
 * is SVG markup in a 30 x 20 box, simplified to read at 18 x 12 (stripes,
 * crosses, a disc or a star; no coats of arms, no lettering).
 *
 * Covered: the censored countries FCP checks from and the usual places nodes
 * run. Any other code gets `null` here, and Flag draws a box with the two
 * letters instead (never a wrong flag).
 *
 * Exports:
 *   normalizeCountry(code)  'gb', ' GB ', 'UK' -> 'GB'; null when not two letters
 *   realCountry(code)       normalizeCountry, and null for the backend's unknown-country code `XX`:
 *                           THE test for "is there a country to draw" (Flag, a node's place)
 *   UNKNOWN_COUNTRY         'XX', what the backend (Remnawave) stores for "no country set"
 *   flagSvg(code)           the inner SVG markup, or null (unknown code)
 *   FLAG_CODES              every code with a drawn flag
 */

const W = 30;
const H = 20;

/** Equal horizontal stripes, top to bottom. */
function h(...colors: string[]): string {
  const s = H / colors.length;
  return colors
    .map(
      (c, i) =>
        `<rect y="${+(i * s).toFixed(3)}" width="${W}" height="${+(s + 0.01).toFixed(3)}" fill="${c}"/>`,
    )
    .join('');
}

/** Horizontal stripes with weights, top to bottom: [[color, weight], ...]. */
function hw(...parts: Array<[string, number]>): string {
  const total = parts.reduce((n, [, w]) => n + w, 0);
  let y = 0;
  return parts
    .map(([c, w]) => {
      const height = (w / total) * H;
      const r = `<rect y="${+y.toFixed(3)}" width="${W}" height="${+(height + 0.01).toFixed(3)}" fill="${c}"/>`;
      y += height;
      return r;
    })
    .join('');
}

/** Equal vertical stripes, hoist to fly. */
function v(...colors: string[]): string {
  const s = W / colors.length;
  return colors
    .map(
      (c, i) =>
        `<rect x="${+(i * s).toFixed(3)}" width="${+(s + 0.01).toFixed(3)}" height="${H}" fill="${c}"/>`,
    )
    .join('');
}

/** A five-pointed star centred at (cx, cy) with outer radius r. */
function star(cx: number, cy: number, r: number, fill: string, rotate = 0): string {
  const pts: string[] = [];
  for (let i = 0; i < 10; i++) {
    const rad = ((i * 36 - 90 + rotate) * Math.PI) / 180;
    const len = i % 2 === 0 ? r : r * 0.4;
    pts.push(`${+(cx + len * Math.cos(rad)).toFixed(2)},${+(cy + len * Math.sin(rad)).toFixed(2)}`);
  }
  return `<polygon points="${pts.join(' ')}" fill="${fill}"/>`;
}

const disc = (cx: number, cy: number, r: number, fill: string) =>
  `<circle cx="${cx}" cy="${cy}" r="${r}" fill="${fill}"/>`;
const rect = (x: number, y: number, w: number, hh: number, fill: string) =>
  `<rect x="${x}" y="${y}" width="${w}" height="${hh}" fill="${fill}"/>`;

/** A crescent opening to the right: a disc with a disc of `bg` cut from it. */
const crescent = (cx: number, cy: number, r: number, fill: string, bg: string) =>
  disc(cx, cy, r, fill) + disc(cx + r * 0.28, cy, r * 0.8, bg);

/** A Nordic cross (off-centre towards the hoist), with an optional border. */
function nordic(bg: string, cross: string, border?: string): string {
  const x = 9;
  const y = 10;
  let out = rect(0, 0, W, H, bg);
  if (border) out += rect(x - 3, 0, 6, H, border) + rect(0, y - 3, W, 6, border);
  out += rect(x - 2, 0, 4, H, cross) + rect(0, y - 2, W, 4, cross);
  return out;
}

/** The Union Jack, filling a w x hh box at the origin. */
function unionJack(w: number, hh: number): string {
  return (
    rect(0, 0, w, hh, '#012169') +
    `<path d="M0,0 L${w},${hh} M${w},0 L0,${hh}" stroke="#fff" stroke-width="${hh / 5}"/>` +
    `<path d="M0,0 L${w},${hh} M${w},0 L0,${hh}" stroke="#c8102e" stroke-width="${hh / 15}"/>` +
    rect(w / 2 - hh / 6, 0, hh / 3, hh, '#fff') +
    rect(0, hh / 2 - hh / 6, w, hh / 3, '#fff') +
    rect(w / 2 - hh / 10, 0, hh / 5, hh, '#c8102e') +
    rect(0, hh / 2 - hh / 10, w, hh / 5, '#c8102e')
  );
}

/** `n` alternating stripes of a and b, top to bottom. */
function stripes(n: number, a: string, b: string): string {
  return h(...Array.from({ length: n }, (_, i) => (i % 2 === 0 ? a : b)));
}

const FLAGS: Record<string, string> = {
  // Censored countries FCP checks from, and their neighbours.
  IR: h('#239f40', '#fff', '#da0000') + disc(15, 10, 1.8, '#da0000'),
  RU: h('#fff', '#0039a6', '#d52b1e'),
  CN:
    rect(0, 0, W, H, '#de2910') +
    star(5, 5, 3, '#ffde00') +
    star(10, 2, 1, '#ffde00') +
    star(12, 4, 1, '#ffde00') +
    star(12, 7, 1, '#ffde00') +
    star(10, 9, 1, '#ffde00'),
  TR:
    rect(0, 0, W, H, '#e30a17') +
    crescent(11, 10, 5, '#fff', '#e30a17') +
    star(16.5, 10, 2.2, '#fff', -18),
  BY: hw(['#c8313e', 2], ['#4aa657', 1]) + rect(0, 0, 3, H, '#fff') + rect(1, 0, 1, H, '#c8313e'),
  TM:
    rect(0, 0, W, H, '#00843d') +
    rect(4, 0, 6, H, '#d22630') +
    crescent(16, 5, 3, '#fff', '#00843d'),
  MM: h('#fecb00', '#34b233', '#ea2839') + star(15, 11, 7, '#fff'),
  KP:
    hw(['#024fa2', 3], ['#fff', 1], ['#ed1c27', 12], ['#fff', 1], ['#024fa2', 3]) +
    disc(10, 10, 4, '#fff') +
    star(10, 10, 3.6, '#ed1c27'),
  VN: rect(0, 0, W, H, '#da251d') + star(15, 10.5, 6, '#ffcd00'),
  PK:
    rect(0, 0, W, H, '#01411c') +
    rect(0, 0, 7.5, H, '#fff') +
    crescent(18, 10, 5.5, '#fff', '#01411c') +
    star(21, 7.5, 1.8, '#fff', 20),
  EG: h('#ce1126', '#fff', '#000') + disc(15, 10, 1.8, '#c09300'),
  SA: rect(0, 0, W, H, '#006c35') + rect(8, 12.5, 14, 1.2, '#fff') + rect(9, 7, 12, 3, '#fff'),
  AE: hw(['#00732f', 1], ['#fff', 1], ['#000', 1]) + rect(0, 0, 8, H, '#ff0000'),
  UZ:
    hw(['#0099b5', 10], ['#ce1126', 1], ['#fff', 9], ['#ce1126', 1], ['#1eb53a', 10]) +
    crescent(5, 3.5, 2.2, '#fff', '#0099b5'),
  KZ: rect(0, 0, W, H, '#00afca') + disc(15, 9, 4, '#fec50c') + rect(2, 0, 1.4, H, '#fec50c'),
  TJ: hw(['#cc0000', 2], ['#fff', 3], ['#006600', 2]) + disc(15, 10, 2, '#f8c300'),
  KG: rect(0, 0, W, H, '#e8112d') + disc(15, 10, 5, '#ffef00') + disc(15, 10, 2.6, '#e8112d'),
  AZ:
    h('#0092bc', '#e4002b', '#00af66') +
    crescent(14, 10, 2.8, '#fff', '#e4002b') +
    star(17, 10, 1.3, '#fff'),
  CU:
    stripes(5, '#002a8f', '#fff') +
    `<polygon points="0,0 13,10 0,20" fill="#cf142b"/>` +
    star(4.5, 10, 2.6, '#fff'),
  VE: h('#ffcc00', '#00247d', '#cf142b'),
  ET:
    h('#078930', '#fcdd09', '#da121a') +
    disc(15, 10, 4.5, '#0f47af') +
    star(15, 10, 3.2, '#fcdd09'),
  IQ: h('#ce1126', '#fff', '#000') + rect(10, 8.8, 10, 2.4, '#007a3d'),
  SY: h('#ce1126', '#fff', '#000') + star(11, 10, 2, '#007a3d') + star(19, 10, 2, '#007a3d'),
  AF: v('#000', '#d32011', '#007a36'),
  // Europe.
  NL: h('#ae1c28', '#fff', '#21468b'),
  DE: h('#000', '#dd0000', '#ffce00'),
  FR: v('#002395', '#fff', '#ed2939'),
  IT: v('#009246', '#fff', '#ce2b37'),
  IE: v('#169b62', '#fff', '#ff883e'),
  BE: v('#000', '#fae042', '#ed2939'),
  RO: v('#002b7f', '#fcd116', '#ce1126'),
  MD: v('#003da5', '#ffd200', '#cc092f'),
  AT: h('#ed2939', '#fff', '#ed2939'),
  PL: h('#fff', '#dc143c'),
  UA: h('#0057b7', '#ffd700'),
  LU: h('#ed2939', '#fff', '#00a1de'),
  HU: h('#ce2939', '#fff', '#477050'),
  BG: h('#fff', '#00966e', '#d62612'),
  LT: h('#fdb913', '#006a44', '#c1272d'),
  LV: hw(['#9e3039', 2], ['#fff', 1], ['#9e3039', 2]),
  EE: h('#0072ce', '#000', '#fff'),
  AM: h('#d90012', '#0033a0', '#f2a800'),
  RS: h('#c6363c', '#0c4076', '#fff'),
  ES: hw(['#aa151b', 1], ['#f1bf00', 2], ['#aa151b', 1]),
  PT:
    rect(0, 0, 12, H, '#006600') +
    rect(12, 0, 18, H, '#ff0000') +
    disc(12, 10, 3.6, '#ffcc00') +
    disc(12, 10, 2.2, '#ff0000'),
  CZ: h('#fff', '#d7141a') + `<polygon points="0,0 15,10 0,20" fill="#11457e"/>`,
  CH: rect(0, 0, W, H, '#da291c') + rect(13, 4, 4, 12, '#fff') + rect(9, 8, 12, 4, '#fff'),
  GB: unionJack(W, H),
  GE: rect(0, 0, W, H, '#fff') + rect(13, 0, 4, H, '#ff0000') + rect(0, 8, W, 4, '#ff0000'),
  GR:
    stripes(9, '#0d5eaf', '#fff') +
    rect(0, 0, 11.1, 11.1, '#0d5eaf') +
    rect(4.45, 0, 2.2, 11.1, '#fff') +
    rect(0, 4.45, 11.1, 2.2, '#fff'),
  SE: nordic('#006aa7', '#fecc00'),
  FI: nordic('#fff', '#002f6c'),
  DK: nordic('#c8102e', '#fff'),
  NO: nordic('#ba0c2f', '#00205b', '#fff'),
  IS: nordic('#02529c', '#dc1e35', '#fff'),
  // Americas.
  US: stripes(13, '#b22234', '#fff') + rect(0, 0, 12, 10.77, '#3c3b6e'),
  CA:
    rect(0, 0, W, H, '#d80621') +
    rect(7.5, 0, 15, H, '#fff') +
    star(15, 9.5, 4.6, '#d80621') +
    rect(14.5, 12, 1, 4, '#d80621'),
  MX: v('#006847', '#fff', '#ce1126') + disc(15, 10, 2.4, '#8c6a3a'),
  BR:
    rect(0, 0, W, H, '#009c3b') +
    `<polygon points="15,2.5 27,10 15,17.5 3,10" fill="#ffdf00"/>` +
    disc(15, 10, 4.4, '#002776'),
  AR: h('#74acdf', '#fff', '#74acdf') + disc(15, 10, 2.2, '#f6b40e'),
  // Asia and Oceania.
  JP: rect(0, 0, W, H, '#fff') + disc(15, 10, 6, '#bc002d'),
  KR:
    rect(0, 0, W, H, '#fff') +
    `<path d="M10,10 A5,5 0 0 1 20,10 Z" fill="#cd2e3a"/><path d="M10,10 A5,5 0 0 0 20,10 Z" fill="#0047a0"/>` +
    rect(3, 3, 3, 1, '#000') +
    rect(24, 3, 3, 1, '#000') +
    rect(3, 16, 3, 1, '#000') +
    rect(24, 16, 3, 1, '#000'),
  SG: h('#ef3340', '#fff') + crescent(6.5, 5, 3.2, '#fff', '#ef3340') + star(10, 5, 1, '#fff'),
  HK: rect(0, 0, W, H, '#de2910') + star(15, 10, 5.5, '#fff', 36),
  TW: rect(0, 0, W, H, '#fe0000') + rect(0, 0, 15, 10, '#000095') + disc(7.5, 5, 2.6, '#fff'),
  IN:
    h('#ff9933', '#fff', '#138808') +
    `<circle cx="15" cy="10" r="2.6" fill="none" stroke="#000080" stroke-width=".9"/>`,
  ID: h('#ce1126', '#fff'),
  MY:
    stripes(14, '#cc0001', '#fff') +
    rect(0, 0, 15, 11.43, '#010066') +
    crescent(5.5, 5.7, 3.6, '#fc0', '#010066') +
    star(10, 5.7, 2, '#fc0'),
  TH: hw(['#a51931', 1], ['#f4f5f8', 1], ['#2d2a4a', 2], ['#f4f5f8', 1], ['#a51931', 1]),
  PH:
    hw(['#0038a8', 1], ['#ce1126', 1]) +
    `<polygon points="0,0 15,10 0,20" fill="#fff"/>` +
    disc(5, 10, 2, '#fcd116'),
  AU:
    rect(0, 0, W, H, '#012169') +
    `<svg width="15" height="10" viewBox="0 0 30 20">${unionJack(W, H)}</svg>` +
    star(7.5, 15, 2.6, '#fff') +
    star(23, 5, 1.2, '#fff') +
    star(20, 10, 1.2, '#fff') +
    star(26, 9, 1.2, '#fff') +
    star(23, 16, 1.2, '#fff'),
  NZ:
    rect(0, 0, W, H, '#012169') +
    `<svg width="15" height="10" viewBox="0 0 30 20">${unionJack(W, H)}</svg>` +
    star(23, 5, 1.4, '#c8102e') +
    star(20, 10, 1.4, '#c8102e') +
    star(26, 9, 1.4, '#c8102e') +
    star(23, 16, 1.4, '#c8102e'),
  // Middle East and Africa.
  IL:
    rect(0, 0, W, H, '#fff') +
    rect(0, 2.5, W, 2.5, '#0038b8') +
    rect(0, 15, W, 2.5, '#0038b8') +
    `<path d="M15,6 L18.5,12 L11.5,12 Z M15,14 L11.5,8 L18.5,8 Z" fill="none" stroke="#0038b8" stroke-width=".9"/>`,
  ZA:
    rect(0, 0, W, 10, '#e03c31') +
    rect(0, 10, W, 10, '#001489') +
    `<path d="M0,0 L13,10 L30,10 M0,20 L13,10" fill="none" stroke="#fff" stroke-width="7"/>` +
    `<path d="M0,0 L13,10 L30,10 M0,20 L13,10" fill="none" stroke="#007749" stroke-width="4.2"/>` +
    `<polygon points="0,3.2 10,10 0,16.8" fill="#ffb81c"/><polygon points="0,5 7.4,10 0,15" fill="#000"/>`,
};

/** Alternative codes people write for the same country. */
const ALIASES: Record<string, string> = { UK: 'GB', EL: 'GR' };

/** A code as an upper-case ISO 3166-1 alpha-2 code; null when it is not two letters. */
export function normalizeCountry(code: string | null | undefined): string | null {
  const c = (code ?? '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(c)) return null;
  return ALIASES[c] ?? c;
}

/** What the backend (Remnawave) stores for a node with no country set. */
export const UNKNOWN_COUNTRY = 'XX';

/**
 * The country a code names, or null: empty, malformed or `XX` (unknown) all mean "no country",
 * so nothing is drawn or written for it (no flag tile, no "XX").
 */
export function realCountry(code: string | null | undefined): string | null {
  const c = normalizeCountry(code);
  return c === UNKNOWN_COUNTRY ? null : c;
}

/** The flag's inner SVG markup (a 30 x 20 box), or null for a code with no drawn flag. */
export function flagSvg(code: string | null | undefined): string | null {
  const c = normalizeCountry(code);
  return c ? (FLAGS[c] ?? null) : null;
}

export const FLAG_CODES: readonly string[] = Object.keys(FLAGS).sort();
