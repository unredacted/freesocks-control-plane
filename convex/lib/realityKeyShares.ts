/**
 * The REALITY key share a Mihomo body asks for (pure; unit-tested).
 *
 * From Xray-core v26.9.8 on (XTLS/REALITY 8cdf7bf9) a REALITY server lets a
 * client in only when its Client Hello offers an X25519MLKEM768 key share
 * ahead of any X25519 one; any other Client Hello is passed to the target like
 * a probe, and the client fails with `REALITY authentication failed`. Mihomo
 * removes that key share unless the proxy says
 * `reality-opts: {support-x25519mlkem768: true}` (Mihomo v1.19.9 and later;
 * older releases ignore the key and always remove it), and the backend writes
 * the key only for a Host whose Mihomo override is ticked. So every REALITY
 * proxy of a Clash / Mihomo / Stash body gets the key here, and so does the
 * `download-settings` of an XHTTP proxy. A REALITY server that speaks
 * X25519MLKEM768 (Xray v25.5.16 and later) accepts it, so it is safe on the
 * releases before v26.9.8 too. A key the body already sets, true or false, is
 * the operator's own choice on the Host and stays.
 *
 * The key only keeps the share the fingerprint offers: of Mihomo's
 * fingerprints only `chrome` (the backend's default) offers X25519MLKEM768.
 * sing-box sends the share by itself from v1.14.5 (SagerNet/sing-box 39501357);
 * releases before it remove it whatever the configuration says, so no body can
 * let them in (docs/client-compatibility.md § "REALITY client versions").
 *
 * Karing runs its own sing-box fork, which took v1.14.9's fix but removes the
 * share again unless the REALITY entry says `support_x25519mlkem768: true`
 * (KaringX/sing-box `karing_v1.14.9`, option/tls.go `OutboundRealityOptions`).
 * The official sing-box reads its JSON strictly and refuses a key it does not
 * know, so that key goes only into a body served to Karing's User-Agent
 * (`askKaringKeyShare`), never into every sing-box body.
 *
 * It runs on the body the member receives, next to the member-facing names,
 * and asks for the key once, so a cached body goes through it again when it is
 * served. Fail-open: a body it cannot read, or one that already asks
 * everywhere, comes back verbatim.
 */
import YAML from 'yaml';
import { decodeBase64Loose, encodeBase64 } from './edges/render/base64';

/** The Mihomo `reality-opts` key that keeps X25519MLKEM768 in the Client Hello. */
export const MLKEM_KEY_SHARE_OPTION = 'support-x25519mlkem768';

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

export interface KeyShareResult {
  content: string;
  /** `reality-opts` the key was added to (0 = the body came back verbatim). */
  added: number;
}

/** Ask for the key in one `reality-opts` holder (a proxy, or its download settings). */
function askIn(holder: Obj): number {
  const opts = holder['reality-opts'];
  if (!isObj(opts) || MLKEM_KEY_SHARE_OPTION in opts) return 0;
  holder['reality-opts'] = { ...opts, [MLKEM_KEY_SHARE_OPTION]: true };
  return 1;
}

/**
 * Add `support-x25519mlkem768: true` to every `reality-opts` of a Clash-format
 * body that does not set it. Any other body (links, sing-box or Xray JSON, an
 * HTML page), and any parse failure, comes back verbatim.
 */
export function askMlkemKeyShare(content: string): KeyShareResult {
  const verbatim = { content, added: 0 };
  try {
    const trimmed = content.trim();
    if (!trimmed || /^[{[<]/.test(trimmed) || !/^proxies:/m.test(trimmed)) return verbatim;
    const doc = YAML.parse(trimmed) as unknown;
    if (!isObj(doc) || !Array.isArray(doc.proxies)) return verbatim;
    let added = 0;
    for (const p of doc.proxies) {
      if (!isObj(p)) continue;
      added += askIn(p);
      const xhttp = p['xhttp-opts'];
      if (isObj(xhttp) && isObj(xhttp['download-settings']))
        added += askIn(xhttp['download-settings']);
    }
    return added === 0 ? verbatim : { content: YAML.stringify(doc, { lineWidth: 0 }), added };
  } catch {
    return verbatim;
  }
}

/** The `tls.reality` key Karing's sing-box fork needs to keep X25519MLKEM768. */
export const KARING_KEY_SHARE_OPTION = 'support_x25519mlkem768';

/** Karing's User-Agent (`Karing/<version>`, tests/compat/userAgents.ts), as lib/edges/clientFamilies.ts reads it. */
export function isKaringUserAgent(ua: string | null | undefined): boolean {
  return !!ua && /karing/i.test(ua);
}

/**
 * Add `support_x25519mlkem768: true` to the `tls.reality` of every REALITY
 * outbound of a sing-box JSON body that does not set it, for Karing only (see
 * above). Any other body (Clash YAML, links, an HTML page), and any parse
 * failure, comes back verbatim, as does a body where every entry already says.
 */
export function askKaringKeyShare(content: string): KeyShareResult {
  const verbatim = { content, added: 0 };
  try {
    const trimmed = content.trim();
    if (!trimmed.startsWith('{')) return verbatim;
    const doc = JSON.parse(trimmed) as unknown;
    if (!isObj(doc) || !Array.isArray(doc.outbounds)) return verbatim;
    let added = 0;
    for (const o of doc.outbounds) {
      if (!isObj(o) || !isObj(o.tls)) continue;
      const reality = o.tls.reality;
      if (!isObj(reality) || reality.enabled !== true || KARING_KEY_SHARE_OPTION in reality)
        continue;
      o.tls = { ...o.tls, reality: { ...reality, [KARING_KEY_SHARE_OPTION]: true } };
      added++;
    }
    return added === 0 ? verbatim : { content: JSON.stringify(doc, null, 2), added };
  } catch {
    return verbatim;
  }
}

/**
 * The same ask in a share link: Mihomo's link import (common/convert/v.go)
 * reads a non-standard `support-x25519mlkem768` query parameter into the
 * proxy's `reality-opts`. Every other app ignores a parameter it does not
 * know, so it goes on every VLESS REALITY link that does not already say:
 * the links of a link-list body (a Privacy raw config pasted into a Mihomo app
 * included) and the admin's test link. Plain or base64-wrapped, CRLF kept;
 * anything else, or a body where every link already says, comes back verbatim.
 */
export function askMlkemKeyShareInLinks(content: string): KeyShareResult {
  const verbatim = { content, added: 0 };
  const trimmed = content.trim();
  const LINK = /^vless:\/\//im;
  let text = trimmed;
  let encoded = false;
  if (!LINK.test(trimmed)) {
    const decoded = decodeBase64Loose(trimmed);
    if (decoded === null || !LINK.test(decoded)) return verbatim;
    text = decoded;
    encoded = true;
  }
  let added = 0;
  const lines = text.split('\n').map((raw) => {
    const cr = raw.endsWith('\r');
    const line = cr ? raw.slice(0, -1) : raw;
    const next = askInLink(line);
    if (next !== line) added++;
    return cr ? `${next}\r` : next;
  });
  if (added === 0) return verbatim;
  const joined = lines.join('\n');
  return { content: encoded ? encodeBase64(joined) : joined, added };
}

/** One line: a VLESS REALITY link gets the parameter before its remark; any other line stays. */
function askInLink(line: string): string {
  if (!/^vless:\/\//i.test(line.trim())) return line;
  const hash = line.indexOf('#');
  const head = hash < 0 ? line : line.slice(0, hash);
  const tail = hash < 0 ? '' : line.slice(hash);
  const q = head.indexOf('?');
  if (q < 0) return line;
  const params = new URLSearchParams(head.slice(q + 1));
  if (params.get('security') !== 'reality' || params.has(MLKEM_KEY_SHARE_OPTION)) return line;
  return `${head}&${MLKEM_KEY_SHARE_OPTION}=true${tail}`;
}
