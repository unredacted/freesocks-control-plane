/**
 * Where an entry connects, read from every shape a body may carry it in: the
 * leak check's input under edge-required delivery (docs/privacy.md §5c).
 *
 * The share-link codec (render/uri.ts) reads only `scheme://userinfo@host:port`;
 * an entry it cannot parse (a `vmess://` base64 JSON blob, a legacy
 * `ss://BASE64(method:password@host:port)` link, a `trojan://` link without a
 * port, an `ssr://` blob) still connects somewhere, so each is decoded here.
 * sing-box and Clash entries carry their address in more than one field
 * (`server`, a WireGuard peer's `server` / `address`, a `direct` outbound's
 * `override_address`), and sing-box keeps WireGuard / Tailscale in a separate
 * `endpoints` list.
 *
 * An entry whose address cannot be read is one FCP cannot show is not the
 * node: the renderers leave it out (`RenderInput.withholdUnaddressed`) and the
 * final check refuses a body that still holds one.
 */
import { decodeBase64Loose } from './base64';
import { canonicalIp } from '../ip';
import { parseProxyUri } from './uri';

/** One address an entry connects to; `port` 0 = the entry gives none. */
export interface EntryAddress {
  address: string;
  port: number;
}

/** What the leak check reads in a body: every readable address, and how many entries had none. */
export interface OutgoingEntries {
  addresses: EntryAddress[];
  unaddressed: number;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

const SCHEME_RE = /^([a-z][a-z0-9+.-]*):\/\//i;
const NAME_RE = /^(?=[^.]*[a-z0-9])[a-z0-9_-]+(?:\.[a-z0-9_-]+)+\.?$/i;

/** A host that can be dialled: an IP literal or a dotted name (never a stray base64 run). */
function plausibleHost(h: string): boolean {
  return h.length > 0 && (canonicalIp(h) !== null || NAME_RE.test(h));
}

function portOf(s: string | undefined): number {
  const n = Number(s);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : 0;
}

/**
 * `host[:port]` (bracketed IPv6 allowed, a bare IPv6 read whole) after the
 * last `@` of an authority; null when no plausible host is there.
 */
function hostPort(authority: string): EntryAddress | null {
  const at = authority.lastIndexOf('@');
  const hp = (at >= 0 ? authority.slice(at + 1) : authority).trim();
  if (hp.startsWith('[')) {
    const close = hp.indexOf(']');
    if (close < 0) return null;
    const host = hp.slice(1, close);
    const rest = hp.slice(close + 1);
    if (rest !== '' && !/^:\d{1,5}$/.test(rest)) return null;
    return plausibleHost(host) ? { address: host, port: portOf(rest.slice(1)) } : null;
  }
  const colons = hp.split(':').length - 1;
  if (colons > 1) {
    // A bare IPv6, possibly followed by a port: the whole first, then without the last group.
    if (canonicalIp(hp) !== null) return { address: hp, port: 0 };
    const i = hp.lastIndexOf(':');
    const host = hp.slice(0, i);
    return canonicalIp(host) !== null ? { address: host, port: portOf(hp.slice(i + 1)) } : null;
  }
  const [host = '', port] = hp.split(':');
  if (colons === 1 && !/^\d{1,5}$/.test(port ?? '')) return null;
  return plausibleHost(host) ? { address: host, port: portOf(port) } : null;
}

/** The text after `scheme://`, cut at the fragment and the query (and a slash just before it). */
function payloadOf(line: string, scheme: string): string {
  const rest = line.slice(scheme.length + 3);
  return rest.split('#')[0]!.split('?')[0]!.replace(/\/+$/, '');
}

/** `vmess://BASE64(JSON)` (v2rayN) or `vmess://BASE64(method:uuid@host:port)` (Shadowrocket). */
function vmessAddress(payload: string): EntryAddress | null {
  const decoded = decodeBase64Loose(payload);
  if (decoded === null) return null;
  try {
    const j: unknown = JSON.parse(decoded);
    if (!isObj(j)) return null;
    const add = typeof j.add === 'string' ? j.add.trim() : '';
    if (!add) return null;
    return { address: add.replace(/^\[|\]$/g, ''), port: portOf(String(j.port ?? '')) };
  } catch {
    return decoded.includes('@') ? hostPort(decoded.trim()) : null;
  }
}

/** Legacy `ss://BASE64(method:password@host:port)`. */
function legacySsAddress(payload: string): EntryAddress | null {
  const decoded = decodeBase64Loose(payload);
  if (decoded === null || !decoded.includes('@')) return null;
  return hostPort(decoded.trim());
}

/** `ssr://BASE64(host:port:protocol:method:obfs:BASE64(password)/?params)`. */
function ssrAddress(payload: string): EntryAddress | null {
  const decoded = decodeBase64Loose(payload);
  if (decoded === null) return null;
  const head = decoded.split('/?')[0]!.trim();
  const parts = head.split(':');
  if (parts.length < 6) return null;
  const host = parts
    .slice(0, -5)
    .join(':')
    .replace(/^\[|\]$/g, '');
  return plausibleHost(host) ? { address: host, port: portOf(parts[parts.length - 5]) } : null;
}

/**
 * Where one share-link line connects; null when it is not a share link or no
 * address can be read from it. Tried in turn: the share-link codec, the
 * scheme's own encoding (vmess, legacy ss, ssr), and last any
 * `scheme://[userinfo@]host[:port]` (a trojan link without its port).
 */
export function linkLineAddress(line: string): EntryAddress | null {
  const t = line.trim();
  const m = SCHEME_RE.exec(t);
  if (!m) return null;
  const scheme = m[1]!.toLowerCase();
  const u = parseProxyUri(t);
  if (u && plausibleHost(u.host)) return { address: u.host, port: u.port };
  const payload = payloadOf(t, m[1]!);
  const decoded =
    scheme === 'vmess'
      ? vmessAddress(payload)
      : scheme === 'ss'
        ? legacySsAddress(payload)
        : scheme === 'ssr'
          ? ssrAddress(payload)
          : null;
  if (decoded) return decoded;
  // Any `[userinfo@]host[:port][/path]`: the userinfo may itself hold a slash.
  const at = payload.lastIndexOf('@');
  return hostPort(payload.slice(at + 1).split('/')[0]!);
}

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0;

/** The peers' addresses of a WireGuard-like entry (`server` in Clash / legacy sing-box, `address` in a sing-box endpoint). */
function peerAddresses(peers: unknown, keys: readonly string[]): EntryAddress[] {
  if (!Array.isArray(peers)) return [];
  const out: EntryAddress[] = [];
  for (const p of peers) {
    if (!isObj(p)) continue;
    const port = [p.server_port, p.port].find((x): x is number => typeof x === 'number') ?? 0;
    for (const k of keys) if (nonEmpty(p[k])) out.push({ address: p[k], port });
  }
  return out;
}

/** sing-box outbound types that route rather than connect. */
export const SINGBOX_ROUTING_TYPES: ReadonlySet<string> = new Set([
  'direct',
  'block',
  'dns',
  'selector',
  'urltest',
]);

/** Every address a sing-box outbound or endpoint connects to. */
export function singboxEntryAddresses(ob: Obj): EntryAddress[] {
  const port = typeof ob.server_port === 'number' ? ob.server_port : 0;
  const out: EntryAddress[] = [];
  if (nonEmpty(ob.server)) out.push({ address: ob.server, port });
  if (nonEmpty(ob.override_address))
    out.push({
      address: ob.override_address,
      port: typeof ob.override_port === 'number' ? ob.override_port : 0,
    });
  out.push(...peerAddresses(ob.peers, ['server', 'address']));
  return out;
}

/** Whether a sing-box outbound is an entry (it connects somewhere rather than routing or grouping). */
export function singboxIsEntry(ob: Obj): boolean {
  return (
    typeof ob.type === 'string' &&
    !SINGBOX_ROUTING_TYPES.has(ob.type) &&
    !Array.isArray(ob.outbounds)
  );
}

/** Clash / Mihomo proxy types that do not connect to a server. */
export const CLASH_LOCAL_TYPES: ReadonlySet<string> = new Set([
  'direct',
  'reject',
  'reject-drop',
  'pass',
  'compatible',
  'dns',
]);

/** Every address a Clash / Mihomo proxy connects to (`server`, a WireGuard peer's `server`). */
export function clashProxyAddresses(p: Obj): EntryAddress[] {
  const port = typeof p.port === 'number' ? p.port : 0;
  const out: EntryAddress[] = [];
  if (nonEmpty(p.server)) out.push({ address: p.server, port });
  out.push(...peerAddresses(p.peers, ['server']));
  return out;
}

/** Whether a Clash proxy is an entry (it connects to a server). */
export function clashIsEntry(p: Obj): boolean {
  return typeof p.type !== 'string' || !CLASH_LOCAL_TYPES.has(p.type.toLowerCase());
}
