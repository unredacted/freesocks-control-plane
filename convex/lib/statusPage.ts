/**
 * The public network-status projection (`GET /api/v1/status`) + its
 * operator-facing config. Everything here is public-safe by construction:
 * location codes/labels and coarse load BANDS only — never a URL, token, raw
 * user count, or per-node number (the privacy posture, matching the GB-only
 * donation projection).
 *
 * Four inputs, all already collected: backendServers (healthcheck cron),
 * backendNodeInventory (per-node CPU load, for the load bands), the config
 * routes' outcome counters (lib/configFetchHealth.ts: whether members' apps can
 * fetch their configuration, as a coarse state only), and the
 * operator-published `statusIncidents` table. The censorship availability
 * matrix lives in the `appSettings` `status.*` namespace (deliberately NOT in
 * SETTINGS_DEFAULTS — typed validation here, fail-safe resolve), edited from
 * Admin → Status.
 */
import type { DatabaseReader } from '../_generated/server';
import type { Doc } from '../_generated/dataModel';
import { collectLocationCapableServers } from './locations';
import { healthFresh, healthOf } from './serverLoad';
import { byFamilyThenOrder, resolveModeCatalog } from './connectionModes';
import { resolveCensoredCountries } from './censoredCountries';
import { withBundleCells } from './modeSuggestion';
import { computeLocationLoad, HEALTH_FRESH_MS, type LoadBand } from './loadBands';
import {
  publicConfigFetchState,
  resolveConfigFetchHealth,
  type PublicConfigFetchState,
} from './configFetchHealth';

export type { LoadBand };

// ---------------------------------------------------------------------------
// Types (the public wire shape — mirrored by src/shared/contracts/status.ts)
// ---------------------------------------------------------------------------

export interface StatusLocation {
  code: string;
  label: string;
  online: boolean;
  load: LoadBand;
}

export type CensorshipCell = 'available' | 'partial' | 'blocked';

export interface CensorshipRow {
  /** ISO-3166-1 alpha-2, uppercase. */
  countryCode: string;
  /** Optional display override; absent = the SPA renders the code (+ flag). */
  label: string | null;
  cells: Record<string, CensorshipCell>;
}

export interface StatusIncidentView {
  id: string;
  title: string;
  body: string | null;
  severity: 'maintenance' | 'degraded' | 'outage';
  locationCodes: string[];
  startedAt: number;
  resolvedAt: number | null;
}

/** A location on the public page: plus whether its members' apps get their configuration. */
export interface PublicStatusLocation extends StatusLocation {
  configFetch: PublicConfigFetchState;
}

export interface PublicStatusPage {
  generatedAt: string;
  /**
   * Whether members' apps can fetch their configuration, over every config
   * request (a coarse state, never a count; lib/configFetchHealth.ts).
   */
  configFetch: PublicConfigFetchState;
  locations: PublicStatusLocation[];
  censorship: {
    modes: { id: string; label: string | null }[];
    rows: CensorshipRow[];
  };
  incidents: StatusIncidentView[];
}

// ---------------------------------------------------------------------------
// Settings namespace (`status.*`)
// ---------------------------------------------------------------------------

// `status.loadBusyAt` / `status.loadCrowdedAt` (users-per-node thresholds)
// are retired: the bands come from CPU load now (lib/loadBands). Old rows are
// ignored.
export const STATUS_KEYS = {
  censorship: 'status.censorship',
} as const;

const MAX_CENSORSHIP_ROWS = 40;
const MAX_COUNTRY_LABEL = 60;
const CELL_VALUES = new Set<CensorshipCell>(['available', 'partial', 'blocked']);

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

/** Coerce an operator-supplied censorship matrix: unknown countries/modes/cell
 *  values are dropped (never an error), rows are deduped by country code
 *  (last wins), capped, and sorted by code for a stable public order.
 *  `validModeIds` = ALL catalog slugs (enabled or not — cells for a
 *  temporarily-disabled mode are PRESERVED in storage so re-enabling it
 *  restores the column; only genuinely unknown/deleted slugs drop). Kept a
 *  pure sync fn — async callers resolve the set first. */
export function sanitizeCensorshipRows(
  raw: unknown,
  validModeIds: ReadonlySet<string>,
): CensorshipRow[] {
  if (!raw || typeof raw !== 'object') return [];
  const rows = (raw as Record<string, unknown>).rows;
  if (!Array.isArray(rows)) return [];
  const byCode = new Map<string, CensorshipRow>();
  for (const r of rows) {
    if (!r || typeof r !== 'object') continue;
    const o = r as Record<string, unknown>;
    const code = typeof o.countryCode === 'string' ? o.countryCode.trim().toUpperCase() : '';
    if (!/^[A-Z]{2}$/.test(code)) continue;
    const label =
      typeof o.label === 'string' && o.label.trim()
        ? o.label.trim().slice(0, MAX_COUNTRY_LABEL)
        : null;
    const cells: Record<string, CensorshipCell> = {};
    if (o.cells && typeof o.cells === 'object') {
      for (const [modeId, val] of Object.entries(o.cells as Record<string, unknown>)) {
        if (!validModeIds.has(modeId)) continue;
        if (typeof val === 'string' && CELL_VALUES.has(val as CensorshipCell)) {
          cells[modeId] = val as CensorshipCell;
        }
      }
    }
    byCode.set(code, { countryCode: code, label, cells });
  }
  return [...byCode.values()]
    .sort((a, b) => a.countryCode.localeCompare(b.countryCode))
    .slice(0, MAX_CENSORSHIP_ROWS);
}

export interface StatusPageConfig {
  censorshipRows: CensorshipRow[];
}

/** Every catalog mode slug, enabled or not — the matrix-cell validity set. */
export async function resolveValidModeIds(db: DatabaseReader): Promise<Set<string>> {
  return new Set((await resolveModeCatalog(db)).modes.map((m) => m.id));
}

/** Resolve the `status.*` namespace, fail-safe. */
export async function resolveStatusConfig(db: DatabaseReader): Promise<StatusPageConfig> {
  const validModeIds = await resolveValidModeIds(db);
  return {
    censorshipRows: sanitizeCensorshipRows(
      await readSetting(db, STATUS_KEYS.censorship),
      validModeIds,
    ),
  };
}

// ---------------------------------------------------------------------------
// Locations
// ---------------------------------------------------------------------------

/**
 * Group located, active Remnawave instances by location code and decorate each
 * code with health, node counts, and the load band. Shared by the public
 * status projection and (single-code) the member node-status badge.
 */
export async function resolveStatusLocations(db: DatabaseReader): Promise<StatusLocation[]> {
  const servers = await collectLocationCapableServers(db);
  const [nodeRows, health] = await Promise.all([
    db.query('backendNodeInventory').collect(),
    healthOf(db, servers),
  ]);
  const now = Date.now();

  const byCode = new Map<string, typeof servers>();
  for (const s of servers) {
    if (!s.location) continue;
    const list = byCode.get(s.location);
    if (list) list.push(s);
    else byCode.set(s.location, [s]);
  }

  const out: StatusLocation[] = [];
  for (const [code, instances] of byCode) {
    const online = instances.some((s) => healthFresh(health.get(s._id), now, HEALTH_FRESH_MS));
    const label = instances.find((s) => s.locationLabel)?.locationLabel ?? code;
    out.push({
      code,
      label,
      online,
      // Load is a coarse BAND only — exact per-location node counts
      // (fleetStats.nodesOnline/Total) stay internal, same privacy posture as
      // the raw user counts.
      load: computeLocationLoad(
        nodeRows,
        new Set(instances.map((s) => s._id)),
        now,
        HEALTH_FRESH_MS,
      ),
    });
  }
  return out.sort((a, b) => a.code.localeCompare(b.code));
}

/** Single-code convenience for the member node-status badge (A4). Returns null
 *  when the code has no located instances (the caller omits the field). */
export async function resolveLocationLoad(
  db: DatabaseReader,
  code: string,
): Promise<LoadBand | null> {
  const servers = await collectLocationCapableServers(db);
  const instances = servers.filter((s) => s.location === code);
  if (instances.length === 0) return null;
  const nodeRows = await db.query('backendNodeInventory').collect();
  return computeLocationLoad(
    nodeRows,
    new Set(instances.map((s) => s._id)),
    Date.now(),
    HEALTH_FRESH_MS,
  );
}

// ---------------------------------------------------------------------------
// Incidents
// ---------------------------------------------------------------------------

/** Public incident window: unresolved (any age) + resolved within 30 days. */
const RESOLVED_WINDOW_MS = 30 * 86_400_000;
const PUBLIC_INCIDENT_CAP = 50;

function toIncidentView(r: Doc<'statusIncidents'>): StatusIncidentView {
  return {
    id: r._id as string,
    title: r.title,
    body: r.body ?? null,
    severity: r.severity,
    locationCodes: r.locationCodes,
    startedAt: r.startedAt,
    resolvedAt: r.resolvedAt ?? null,
  };
}

export async function resolvePublicIncidents(
  db: DatabaseReader,
  now: number,
): Promise<StatusIncidentView[]> {
  const rows = await db
    .query('statusIncidents')
    .withIndex('by_startedAt')
    .order('desc')
    .take(PUBLIC_INCIDENT_CAP * 2);
  return rows
    .filter((r) => r.resolvedAt == null || now - r.resolvedAt <= RESOLVED_WINDOW_MS)
    .slice(0, PUBLIC_INCIDENT_CAP)
    .map(toIncidentView);
}

// ---------------------------------------------------------------------------
// Admin incident input validation
// ---------------------------------------------------------------------------

const MAX_INCIDENT_TITLE = 120;
const MAX_INCIDENT_BODY = 2000;
const MAX_INCIDENT_LOCATIONS = 20;
const SEVERITIES = new Set(['maintenance', 'degraded', 'outage']);

export interface IncidentInput {
  title: string;
  body?: string;
  severity: 'maintenance' | 'degraded' | 'outage';
  locationCodes: string[];
  startedAt: number;
}

/** Validate an admin create/update payload. Throws Error with a
 *  caller-presentable message on the first invalid field. */
export function validateIncidentInput(raw: unknown): IncidentInput {
  if (!raw || typeof raw !== 'object') throw new Error('incident must be an object');
  const o = raw as Record<string, unknown>;
  const title = typeof o.title === 'string' ? o.title.trim() : '';
  if (!title) throw new Error('title is required');
  if (title.length > MAX_INCIDENT_TITLE) throw new Error('title too long');
  const body =
    typeof o.body === 'string' && o.body.trim()
      ? o.body.trim().slice(0, MAX_INCIDENT_BODY)
      : undefined;
  if (typeof o.severity !== 'string' || !SEVERITIES.has(o.severity)) {
    throw new Error('severity must be maintenance | degraded | outage');
  }
  const locationCodes: string[] = [];
  if (o.locationCodes !== undefined) {
    if (!Array.isArray(o.locationCodes)) throw new Error('locationCodes must be an array');
    for (const c of o.locationCodes) {
      if (typeof c !== 'string') throw new Error('locationCodes must be strings');
      const code = c.trim();
      if (!code) continue;
      if (code.length > 32) throw new Error('location code too long');
      if (!locationCodes.includes(code)) locationCodes.push(code);
      if (locationCodes.length > MAX_INCIDENT_LOCATIONS) throw new Error('too many locations');
    }
  }
  const startedAt =
    typeof o.startedAt === 'number' && Number.isFinite(o.startedAt) ? o.startedAt : NaN;
  if (!Number.isFinite(startedAt) || startedAt < 0 || startedAt > Date.now() + 86_400_000) {
    throw new Error('startedAt must be a sane epoch-ms timestamp');
  }
  return {
    title,
    body,
    severity: o.severity as IncidentInput['severity'],
    locationCodes,
    startedAt,
  };
}

// ---------------------------------------------------------------------------
// The assembled public page
// ---------------------------------------------------------------------------

/**
 * The matrix rows the public page shows: those of countries on the
 * censored-country list, in the list's order. A row whose country left the
 * list stays stored (re-adding the country brings it back) but is not shown.
 */
export function listedCensorshipRows(
  rows: readonly CensorshipRow[],
  listed: readonly string[],
): CensorshipRow[] {
  const byCode = new Map(rows.map((r) => [r.countryCode, r]));
  return listed.flatMap((code) => {
    const r = byCode.get(code);
    return r ? [r] : [];
  });
}

/**
 * The stored matrix after an admin save: the submitted rows of LISTED
 * countries (a row with no cell and no label is dropped: nothing to show),
 * plus the stored rows of countries not on the list, which the editor does not
 * show and must not erase.
 */
export function mergeCensorshipRows(
  submitted: readonly CensorshipRow[],
  stored: readonly CensorshipRow[],
  listed: readonly string[],
): CensorshipRow[] {
  const kept = stored.filter((r) => !listed.includes(r.countryCode));
  const edited = submitted.filter(
    (r) => listed.includes(r.countryCode) && (r.label !== null || Object.keys(r.cells).length > 0),
  );
  return [...edited, ...kept];
}

export async function resolvePublicStatusPage(db: DatabaseReader): Promise<PublicStatusPage> {
  const now = Date.now();
  const [locations, cfg, incidents, catalog, censored, fetchHealth] = await Promise.all([
    resolveStatusLocations(db),
    resolveStatusConfig(db),
    resolvePublicIncidents(db, now),
    resolveModeCatalog(db),
    resolveCensoredCountries(db),
    resolveConfigFetchHealth(db, now),
  ]);
  // States only: the counts behind them stay server-side (Admin → Status).
  const fetchByCode = new Map(fetchHealth.locations.map((l) => [l.code, l.state]));
  // Columns = ENABLED catalog modes in display order (the old compiled-array
  // projection leaked deprecated/disabled columns). Cells stored for a
  // disabled mode survive in the config but are filtered from the public rows
  // until the mode is re-enabled.
  const familyOrder = new Map(catalog.families.map((f) => [f.id, f.order]));
  const columns = catalog.modes.filter((m) => m.enabled).sort(byFamilyThenOrder(familyOrder));
  const columnIds = new Set(columns.map((m) => m.id));
  return {
    generatedAt: new Date(now).toISOString(),
    configFetch: publicConfigFetchState(fetchHealth.state),
    locations: locations.map((l) => ({
      ...l,
      configFetch: publicConfigFetchState(fetchByCode.get(l.code) ?? 'unknown'),
    })),
    censorship: {
      modes: columns.map((m) => ({ id: m.id, label: m.label })),
      rows: listedCensorshipRows(cfg.censorshipRows, censored.codes).map((r) => ({
        ...r,
        // A bundle's column ("Automatic") shows the best of its members' cells.
        cells: Object.fromEntries(
          Object.entries(
            withBundleCells(
              r.cells,
              // Only the members shown (enabled): a disabled one keeps its cell.
              columns.map((m) => ({
                id: m.id,
                bundle: m.bundleModeSlugs.filter((id) => columnIds.has(id)),
              })),
            ),
          ).filter(([modeId]) => columnIds.has(modeId)),
        ),
      })),
    },
    incidents,
  };
}
