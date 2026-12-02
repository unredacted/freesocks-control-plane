/**
 * Egress routes (`egress.*` rows in `appSettings`; docs/servers.md "Egress
 * routes"): the sites a Freedom-mode node sends out through a local Cloudflare
 * WARP proxy instead of its own address, because some sites (Google among
 * them) refuse datacenter addresses. Everything ships DORMANT: no backend is
 * provisioned or active until an admin says so, one backend at a time.
 *
 *  - `rules`: the sites, one Xray domain rule each (`domain:` or `full:`).
 *  - `dropQuic`: drop QUIC (UDP) to those sites, so apps use TCP, which the
 *    WARP proxy carries. Dropped whether or not WARP is up.
 *  - `probeUrl`: what the node's observatory fetches through WARP.
 *  - `revision`: bumped on EVERY change here and to any backend's state; a
 *    profile write carries the revision it was planned at and is never sent
 *    once it moved (an older enable can never re-apply after a disable).
 *  - per backend, `egress.backend.<id>`: `off` | `provision` (the role installs
 *    WARP on the backend's Freedom nodes) | `active` (the backend's profile
 *    routes the sites through it).
 *
 * Only modes of the Freedom family are ever routed or provisioned: that is an
 * invariant of the code, not a setting.
 */
import type { DatabaseReader } from '../_generated/server';
import { normalizeName } from './edges/registration';
import { sanitizeBool } from './edgeConfig';

/** The WARP proxy's loopback port on every node (fixed in v1; the role uses the same). */
export const EGRESS_WARP_PORT = 40000;
/** At most this many rules: each one is matched on every routed connection. */
export const EGRESS_MAX_RULES = 128;

/** Top-level domains a single company owns outright, accepted as bare `domain:` rules. */
const BRAND_TLDS: readonly string[] = ['google', 'youtube', 'goog'];

export const EGRESS_BACKEND_STATES = ['off', 'provision', 'active'] as const;
export type EgressBackendState = (typeof EGRESS_BACKEND_STATES)[number];

/** Every Google site, YouTube included (owner's default, 2026-12-02). */
export const EGRESS_DEFAULT_RULES: readonly string[] = [
  'domain:google.com',
  'domain:googleapis.com',
  'domain:gstatic.com',
  'domain:googleusercontent.com',
  'domain:ggpht.com',
  'domain:gvt1.com',
  'domain:gvt2.com',
  'domain:withgoogle.com',
  'domain:googletagmanager.com',
  // The `.google` top-level domain (gemini.google, deepmind.google, ...).
  'domain:google',
  'domain:deepmind.com',
  'domain:googlevideo.com',
  'domain:youtube.com',
  'domain:ytimg.com',
  'domain:youtu.be',
  'domain:youtube-nocookie.com',
];

export interface EgressConfig {
  rules: string[];
  dropQuic: boolean;
  probeUrl: string;
  revision: number;
}

export const EGRESS_DEFAULTS: EgressConfig = {
  rules: [...EGRESS_DEFAULT_RULES],
  dropQuic: true,
  probeUrl: 'https://www.gstatic.com/generate_204',
  revision: 0,
};

export const EGRESS_KEYS = {
  rules: 'egress.rules',
  dropQuic: 'egress.dropQuic',
  probeUrl: 'egress.probeUrl',
  revision: 'egress.revision',
} as const;

/** The appSettings key of one backend's state. */
export const egressBackendKey = (backendServerId: string): string =>
  `egress.backend.${backendServerId}`;
const BACKEND_PREFIX = 'egress.backend.';
/**
 * The nodes no role runs that an admin acknowledged when routing went on
 * (their backend node uuids): a node that joins later is shown as needing
 * attention, never silently counted as acknowledged.
 */
export const egressAckKey = (backendServerId: string): string => `egress.ack.${backendServerId}`;

/**
 * One rule, normalized, or why it is refused. `geosite:` is refused until the
 * exact category is shown to parse on every node image (docs/servers.md).
 */
export function parseEgressRule(raw: unknown): { rule: string } | { error: string } {
  if (typeof raw !== 'string') return { error: 'not text' };
  const s = raw.trim();
  const m = /^(domain|full):(.+)$/i.exec(s);
  if (!m) {
    if (/^geosite:/i.test(s)) return { error: 'geosite lists are not accepted yet' };
    return { error: 'start with domain: or full:' };
  }
  const kind = m[1]!.toLowerCase();
  const body = m[2]!.trim().toLowerCase().replace(/\.$/, '');
  // A bare top-level domain only for a site's OWN brand domain (`domain:google`):
  // `domain:com` would send half the web through WARP.
  const name = BRAND_TLDS.includes(body) ? body : normalizeName(body);
  if (!name) return { error: 'not a valid domain name' };
  if (!name.includes('.') && kind === 'domain' && !BRAND_TLDS.includes(name))
    return { error: 'a whole top-level domain is not accepted' };
  if (kind === 'full' && !name.includes('.')) return { error: 'full: needs a complete name' };
  return { rule: `${kind}:${name}` };
}

/** The rules as stored: parsed, deduped, capped; anything unusable dropped. */
export function sanitizeEgressRules(v: unknown): string[] | null {
  if (!Array.isArray(v)) return null;
  const out: string[] = [];
  for (const raw of v) {
    const p = parseEgressRule(raw);
    if ('rule' in p && !out.includes(p.rule)) out.push(p.rule);
    if (out.length >= EGRESS_MAX_RULES) break;
  }
  return out;
}

/** An https URL with a host and nothing secret-shaped (no credentials). */
export function sanitizeProbeUrl(v: unknown): string | null {
  if (typeof v !== 'string' || v.length > 256) return null;
  try {
    const u = new URL(v.trim());
    if (u.protocol !== 'https:' || !u.hostname || u.username || u.password) return null;
    return u.toString();
  } catch {
    return null;
  }
}

async function readSetting(db: DatabaseReader, key: string): Promise<unknown> {
  const row = await db
    .query('appSettings')
    .withIndex('by_key', (q) => q.eq('key', key))
    .unique();
  if (!row) return undefined;
  try {
    return JSON.parse(row.value);
  } catch {
    return undefined;
  }
}

export async function resolveEgressConfig(db: DatabaseReader): Promise<EgressConfig> {
  const [rules, dropQuic, probeUrl, revision] = await Promise.all([
    readSetting(db, EGRESS_KEYS.rules),
    readSetting(db, EGRESS_KEYS.dropQuic),
    readSetting(db, EGRESS_KEYS.probeUrl),
    readSetting(db, EGRESS_KEYS.revision),
  ]);
  return {
    rules: sanitizeEgressRules(rules) ?? [...EGRESS_DEFAULTS.rules],
    dropQuic: sanitizeBool(dropQuic, EGRESS_DEFAULTS.dropQuic),
    probeUrl: sanitizeProbeUrl(probeUrl) ?? EGRESS_DEFAULTS.probeUrl,
    revision:
      typeof revision === 'number' && Number.isInteger(revision) && revision >= 0 ? revision : 0,
  };
}

/** Every backend's state that is not `off` (an unreadable value reads as off). */
export async function resolveEgressBackendStates(
  db: DatabaseReader,
): Promise<Map<string, EgressBackendState>> {
  const rows = await db
    .query('appSettings')
    .withIndex('by_key', (q) => q.gte('key', BACKEND_PREFIX).lt('key', `${BACKEND_PREFIX}￿`))
    .take(500);
  const out = new Map<string, EgressBackendState>();
  for (const r of rows) {
    let v: unknown;
    try {
      v = JSON.parse(r.value);
    } catch {
      continue;
    }
    if (v === 'provision' || v === 'active') out.set(r.key.slice(BACKEND_PREFIX.length), v);
  }
  return out;
}

export async function egressBackendState(
  db: DatabaseReader,
  backendServerId: string,
): Promise<EgressBackendState> {
  const v = await readSetting(db, egressBackendKey(backendServerId));
  return v === 'provision' || v === 'active' ? v : 'off';
}

export async function egressAcknowledged(
  db: DatabaseReader,
  backendServerId: string,
): Promise<Set<string>> {
  const v = await readSetting(db, egressAckKey(backendServerId));
  return new Set(Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);
}
