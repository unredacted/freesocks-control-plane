/**
 * One body out of a bundle key's slices ("Automatic", docs/auto-mode-design.md),
 * each slice already rendered at its own node (lib/subscriptionDelivery.ts).
 *
 *  - Link lists: every slice's links, in slice order (the member's country
 *    order of modes, main mode first): an app with no automatic group tries
 *    the first entry first. A name an earlier slice already used gets the
 *    mode's name after it (`… · XHTTP`), so no two entries share a name.
 *    Base64-wrapped when the first slice was.
 *  - Any other format (sing-box, Clash): not merged yet; the first slice alone
 *    (`merged: false`).
 */
import { BUILT_IN_MODE_NAMES_EN } from './connectionModes';
import { decodeBase64Loose, encodeBase64 } from './edges/render/base64';
import { linkRemark } from './nodePinning';

const PROXY_LINE_RE = /^(vless|vmess|trojan|ss|ssr|hy2|hysteria2|tuic):\/\//i;

export interface MergeSlice {
  mode: string;
  content: string;
}

/** A body as its lines, and whether it came base64-wrapped; null when it is not a link list. */
function linkLines(content: string): { lines: string[]; encoded: boolean } | null {
  const trimmed = content.trim();
  if (!trimmed) return { lines: [], encoded: false };
  let body = trimmed;
  let encoded = false;
  if (!PROXY_LINE_RE.test(trimmed)) {
    const decoded = decodeBase64Loose(trimmed);
    if (decoded === null || !PROXY_LINE_RE.test(decoded.trim())) return null;
    body = decoded;
    encoded = true;
  }
  return {
    lines: body
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean),
    encoded,
  };
}

function renamed(line: string, name: string): string {
  const hash = line.indexOf('#');
  const head = hash < 0 ? line : line.slice(0, hash);
  return `${head}#${encodeURIComponent(name)}`;
}

/** The short name a merged entry is told apart by. */
export function modeTag(mode: string, label?: string | null): string {
  return label?.trim() || BUILT_IN_MODE_NAMES_EN[mode] || mode;
}

export function mergeBundleBodies(
  slices: readonly MergeSlice[],
  labels: Readonly<Record<string, string | null>> = {},
): { content: string; merged: boolean } {
  if (slices.length === 0) return { content: '', merged: true };
  if (slices.length === 1) return { content: slices[0]!.content, merged: true };
  const parsed = slices.map((s) => linkLines(s.content));
  if (parsed.some((p) => p === null)) return { content: slices[0]!.content, merged: false };
  const seen = new Set<string>();
  const out: string[] = [];
  parsed.forEach((p, i) => {
    const tag = modeTag(slices[i]!.mode, labels[slices[i]!.mode]);
    for (const line of p!.lines) {
      if (!PROXY_LINE_RE.test(line)) {
        // A comment or a line no codec reads: kept from the first slice only.
        if (i === 0) out.push(line);
        continue;
      }
      const name = linkRemark(line);
      if (name === null) {
        out.push(line);
        continue;
      }
      let unique = name;
      if (seen.has(unique)) unique = `${name} · ${tag}`;
      for (let n = 2; seen.has(unique); n++) unique = `${name} · ${tag} ${n}`;
      seen.add(unique);
      out.push(unique === name ? line : renamed(line, unique));
    }
  });
  const body = out.join('\n');
  return { content: parsed[0]!.encoded ? encodeBase64(body) : body, merged: true };
}
