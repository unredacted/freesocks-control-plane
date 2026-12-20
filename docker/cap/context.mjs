// Installed as src/events/context.js in the pinned image. The public proxy's
// socket address remains the shared rate-limit bucket; forwarding and geo
// headers are never consulted, even if a dashboard setting changes. The
// exceptions are X-FCP-Country (a two-letter country code) and X-FCP-ASN (the
// visitor's network number), which our Caddy sets itself (overwriting anything
// a client sent) and fills only when the operator trusts a Cloudflare edge
// (CADDY_TRUST_CF_HEADER=true).
import { socketIp } from '#platform';
import { unmapIpv4 } from '../policy/address.js';

export function getClientIp(request, server) {
  const peer = socketIp(request, server);
  return peer ? unmapIpv4(peer) : null;
}

// Kept for the event store's import interface.
export const setVisitorSalt = () => {};
export const maskIp = () => '';

// Cap 4.1.1: upstream hashes salt, address, user agent and language into a
// per-visitor id ("network browser") for account protection and its events.
// Here it is always empty: no visitor id is derived from a request.
export const networkBrowser = () => '';

const blank = {
  fp: '',
  // Cap 4.1.1 keys its per-visitor velocity and account counters on `nb`:
  // empty, like `fp` before it, so every visitor shares one bucket.
  nb: '',
  country: '',
  asn: 0,
  asn_org: '',
  origin: '',
  lang: '',
  platform: '',
  os: '',
  browser: '',
};

// XX is Cloudflare's "unknown"; T1 (Tor) fails the pattern.
const COUNTRY = /^[A-Z]{2}$/;
const countryCode = (value) => {
  const v = typeof value === 'string' ? value.trim() : '';
  return COUNTRY.test(v) && v !== 'XX' ? v : '';
};

// An autonomous system number: 1 to 4294967295, else 0 (unknown).
const asnNumber = (value) => {
  const v =
    typeof value === 'string' ? value.trim() : typeof value === 'number' ? String(value) : '';
  if (!/^\d{1,10}$/.test(v)) return 0;
  const n = Number(v);
  return n >= 1 && n <= 4294967295 ? n : 0;
};

export async function requestContext(request, server) {
  return {
    ip: getClientIp(request, server) || '',
    // UA and headers are used only in memory by protection rules and signed
    // agent verification. Do not derive visitor fingerprints from them.
    ua: request.headers.get('user-agent') || '',
    headers: request.headers,
    ...blank,
    country: countryCode(request.headers.get('x-fcp-country')),
    asn: asnNumber(request.headers.get('x-fcp-asn')),
  };
}

// Cap 4.1.0: the context for a visitor a site's own backend reports (an
// address, user agent and language in the request body, for gate events).
// Nothing here calls that API. What it is given is dropped: no lookup, no
// fingerprint.
export async function ipContext() {
  return { ip: '', ua: '', ...blank };
}

// Families only, never versions. The upstream parser knows no Haiku or BSD.
const OS = [
  [/iPad/, 'iPadOS'],
  [/iPhone/, 'iOS'],
  [/Android/, 'Android'],
  [/CrOS/, 'ChromeOS'],
  [/Macintosh|Mac OS X/, 'macOS'],
  [/Windows/, 'Windows'],
  [/Haiku/, 'Haiku'],
  [/FreeBSD|OpenBSD|NetBSD/, 'BSD'],
  [/Linux/, 'Linux'],
];
const BROWSER = [
  [/HeadlessChrome/, 'HeadlessChrome'],
  [/\bEdg(e|A|iOS)?\//, 'Edge'],
  [/\bOPR\/|\bOpera\b/, 'Opera'],
  [/SamsungBrowser\//, 'Samsung Internet'],
  [/\bFirefox\/|\bFxiOS\//, 'Firefox'],
  [/\bChrome\/|\bCriOS\//, 'Chrome'],
  [/WebPositive\//, 'WebPositive'],
  [/\bVersion\/[\d.]+.*Safari\//, 'Safari'],
  [/^Mozilla\//, 'Other'],
];
const first = (table, ua) => table.find(([re]) => re.test(ua))?.[1] ?? '';
export function parseUA(ua) {
  if (typeof ua !== 'string' || !ua) return { platform: '', os: '', browser: '' };
  let platform = '';
  if (/iPhone|Android.*Mobile|Mobile.*Android/.test(ua)) platform = 'Phone';
  else if (/iPad|Android(?!.*Mobile)|Tablet/.test(ua)) platform = 'Tablet';
  else if (/Macintosh|Windows|Linux|CrOS|X11|Haiku/.test(ua)) platform = 'Desktop';
  return { platform, os: first(OS, ua), browser: first(BROWSER, ua) || 'Non-browser' };
}

// The one shape a stored event may have (patch.mjs (1) puts every event
// through it before Cap buffers it). Kept: the hour, what happened and why,
// the checks that failed, country, network number (ASN), and browser/OS
// families. Dropped: address, network name, city, coordinates, full user
// agent, language, time zone, device fingerprint, token, account, origin,
// path. The hour, not the millisecond,
// so a row cannot be matched to the account FCP created at that moment; the
// id is random (Cap's uuidv7 carries the time).
const HOUR = 3_600_000;
const WORD = /^[\w:.-]{1,64}$/;
const word = (value) => (typeof value === 'string' && WORD.test(value) ? value : '');
export function fcpEvent(raw, now = Date.now()) {
  const solve = Number(raw?.solve_ms);
  return {
    id: crypto.randomUUID(),
    ts: Math.floor(now / HOUR) * HOUR,
    site_key: word(raw?.site_key),
    type: word(raw?.type),
    outcome: word(raw?.outcome),
    reason: word(raw?.reason),
    flags: Array.isArray(raw?.flags) ? raw.flags.map(word).filter(Boolean) : [],
    country: countryCode(raw?.country),
    asn: asnNumber(raw?.asn),
    ...parseUA(raw?.ua),
    solve_ms:
      raw?.solve_ms == null || raw.solve_ms === '' || !Number.isFinite(solve)
        ? null
        : Math.round(solve / 100) * 100,
  };
}
