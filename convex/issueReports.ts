/**
 * Member issue telemetry: recording (switch-server rides along, report-issue is
 * its own flow), the admin `diagnostics.*` config surface, the Admin → Telemetry
 * aggregations, and the retention sweep. Rows are UNLINKED by design — see the
 * schema note on `issueReports` and docs/privacy.md.
 */
import { attributeReport } from './sniReports';
import { internal } from './_generated/api';
import { internalAction, internalMutation, internalQuery } from './_generated/server';
import type { Doc } from './_generated/dataModel';
import { v } from 'convex/values';
import { writeAuditLog } from './lib/audit';
import { recordHeartbeat } from './cronHeartbeat';
import { currentOrActiveSub } from './subscriptions';
import {
  DIAGNOSTICS_KEYS,
  resolveDiagnosticsConfig,
  sanitizeAsnHeader,
  sanitizeRetentionDays,
  type DiagnosticsConfig,
} from './lib/issueTelemetry';
import { resolveRange } from './lib/timeRange';
import { expireReturnAnswers } from './returnQuestion';
import {
  claimReportMark,
  resolveEdgeAttribution,
  sanitizeConnectionChoice,
  sanitizeConnectionEntry,
} from './edgeAttribution';

const DAY_MS = 86_400_000;
const SWEEP_PAGE = 500;

const telemetryFields = {
  country: v.optional(v.union(v.string(), v.null())),
  city: v.optional(v.union(v.string(), v.null())),
  asn: v.optional(v.union(v.number(), v.null())),
};

/** Insert one telemetry row. Values arrive PRE-SANITIZED (lib/issueTelemetry in
 *  the HTTP layer); this re-checks only the master switch so a disabled
 *  deployment records nothing even if a caller forgets to gate. */
export const record = internalMutation({
  args: {
    // Older switch actions wrote an identified audit before calling record.
    // Accept in-flight calls from those actions without retaining their diagnostics.
    auditIsolated: v.optional(v.literal(true)),
    kind: v.union(v.literal('switch'), v.literal('report')),
    reason: v.string(),
    backend: v.string(),
    locationCode: v.optional(v.union(v.string(), v.null())),
    nodeLabel: v.optional(v.union(v.string(), v.null())),
    connectionModeId: v.optional(v.union(v.string(), v.null())),
    ...telemetryFields,
    detectedCountry: v.optional(v.union(v.string(), v.null())),
    detectedCity: v.optional(v.union(v.string(), v.null())),
    detectedAsn: v.optional(v.union(v.number(), v.null())),
  },
  handler: async (ctx, a): Promise<void> => {
    if (!a.auditIsolated) return;
    const cfg = await resolveDiagnosticsConfig(ctx.db);
    if (!cfg.enabled) return;
    const opt = <T>(x: T | null | undefined): T | undefined => (x === null ? undefined : x);
    await ctx.db.insert('issueReports', {
      auditIsolated: true,
      kind: a.kind,
      reason: a.reason,
      backend: a.backend,
      locationCode: opt(a.locationCode),
      nodeLabel: opt(a.nodeLabel),
      connectionModeId: opt(a.connectionModeId),
      country: opt(a.country),
      city: opt(a.city),
      asn: opt(a.asn),
      detectedCountry: opt(a.detectedCountry),
      detectedCity: opt(a.detectedCity),
      detectedAsn: opt(a.detectedAsn),
    });
  },
});

/**
 * The report-issue flow: resolve the member's live key server-side (backend +
 * location + mode are NEVER client-claimed) and insert the diagnostic row.
 * A member audit here would identify the reporter by timestamp alone.
 */
export const reportIssue = internalMutation({
  args: {
    userId: v.id('users'),
    reason: v.string(),
    ...telemetryFields,
    detectedCountry: v.optional(v.union(v.string(), v.null())),
    detectedCity: v.optional(v.union(v.string(), v.null())),
    detectedAsn: v.optional(v.union(v.number(), v.null())),
    requestId: v.optional(v.string()),
    // Origin attribution (docs/edges.md): which connection the member said
    // failed, and the peppered per-member-per-window dedupe key (computed in
    // the HTTP action; never the member id).
    connectionChoice: v.optional(v.union(v.string(), v.null())),
    // Which of the address's two entries, where the member's body carried an
    // encrypted one and a plain one (edgeAttribution.ts `entryNamesEdge`).
    connectionEntry: v.optional(v.union(v.string(), v.null())),
    markKey: v.optional(v.union(v.string(), v.null())),
  },
  handler: async (ctx, a): Promise<{ ok: boolean }> => {
    const user = await ctx.db.get(a.userId);
    if (!user) return { ok: false };
    const sub = await currentOrActiveSub(ctx.db, user);
    const now = Date.now();
    const choice = sanitizeConnectionChoice(a.connectionChoice);
    const entry = sanitizeConnectionEntry(a.connectionEntry);
    const relay = await resolveEdgeAttribution(ctx.db, sub, choice, now, entry);
    // Fail CLOSED without a dedupe key (no mark pepper configured): the report
    // is stored for the operator but carries weight 0 and no edge attribution,
    // so one member can never move the detector by repeating themselves.
    const dedupable = relay !== null && !!a.markKey;
    const detectorWeight = relay
      ? dedupable
        ? await claimReportMark(ctx.db, a.markKey!, now)
        : 0
      : undefined;
    if (relay && !dedupable) relay.relayEdgeId = null;
    // No key: still a valid report (e.g. "can't connect" before first issue
    // would be odd, but a tombstone-grace member is real) — recorded without
    // node context.
    // A counted report about ONE address also counts, in equal shares, towards
    // the server names this member holds on it (aggregate only, sniReports.ts).
    // The country is only what the member chose to share; never a header.
    if (sub && relay?.relayEdgeId && detectorWeight === 1)
      await attributeReport(ctx, {
        sub,
        edgeId: relay.relayEdgeId,
        consentedCountry: a.country ?? null,
        now,
      });
    const server = sub?.backendServerId ? await ctx.db.get(sub.backendServerId) : null;
    const cfg = await resolveDiagnosticsConfig(ctx.db);
    if (cfg.enabled) {
      const opt = <T>(x: T | null | undefined): T | undefined => (x === null ? undefined : x);
      await ctx.db.insert('issueReports', {
        auditIsolated: true,
        kind: 'report',
        reason: a.reason,
        backend: sub?.backend ?? 'none',
        locationCode: server?.location ?? undefined,
        nodeLabel: undefined,
        connectionModeId: user.connectionModeId ?? undefined,
        country: opt(a.country),
        city: opt(a.city),
        asn: opt(a.asn),
        detectedCountry: opt(a.detectedCountry),
        detectedCity: opt(a.detectedCity),
        detectedAsn: opt(a.detectedAsn),
        ...(relay
          ? {
              relaySlug: relay.relaySlug,
              connectionChoice: choice ?? undefined,
              // Kept only with a named connection: it says which of ITS entries.
              ...(choice && choice !== 'unsure' && entry ? { connectionEntry: entry } : {}),
              relayEdgeId: relay.relayEdgeId ?? undefined,
              refreshNotObserved: relay.refreshNotObserved,
              detectorWeight,
            }
          : {}),
      });
    }
    return { ok: true };
  },
});

// --- admin config -------------------------------------------------------------

export const getConfig = internalQuery({
  args: {},
  handler: (ctx): Promise<DiagnosticsConfig> => resolveDiagnosticsConfig(ctx.db),
});

export const setConfig = internalMutation({
  args: {
    enabled: v.boolean(),
    cloudflareEnabled: v.boolean(),
    collectCountry: v.boolean(),
    collectCity: v.boolean(),
    collectAsn: v.boolean(),
    asnHeader: v.string(),
    retentionDays: v.number(),
    returnQuestion: v.optional(v.boolean()),
    // Optional: a token-authed admin has no adminUsers row to attribute.
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a): Promise<DiagnosticsConfig> => {
    const clean: DiagnosticsConfig = {
      enabled: a.enabled,
      cloudflareEnabled: a.cloudflareEnabled,
      collectCountry: a.collectCountry,
      collectCity: a.collectCity,
      collectAsn: a.collectAsn,
      asnHeader: sanitizeAsnHeader(a.asnHeader),
      retentionDays: sanitizeRetentionDays(a.retentionDays),
      // Absent (an admin page from before the switch): left as it is.
      returnQuestion: a.returnQuestion ?? (await resolveDiagnosticsConfig(ctx.db)).returnQuestion,
    };
    const now = Date.now();
    for (const [field, key] of Object.entries(DIAGNOSTICS_KEYS)) {
      const value = JSON.stringify(clean[field as keyof DiagnosticsConfig]);
      const row = await ctx.db
        .query('appSettings')
        .withIndex('by_key', (q) => q.eq('key', key))
        .unique();
      if (row) await ctx.db.patch(row._id, { value, updatedAt: now });
      else await ctx.db.insert('appSettings', { key, value, updatedAt: now });
    }
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'admin.diagnostics.change',
      targetType: 'app_settings',
      payload: { ...clean },
    });
    return clean;
  },
});

// --- admin aggregation ----------------------------------------------------------

interface ReasonCount {
  reason: string;
  count: number;
}
interface DimensionRow {
  key: string;
  count: number;
  topReason: string | null;
  byReason: Record<string, number>;
}

// The four tallies a summary keeps besides the totals. A tally is an array of
// [key, count] (never an object keyed by data: a Convex value's field names
// cannot start with `$` or `_`, and a reason or a location is free data).
type Tally = [string, number][];
const DIMENSIONS = ['location', 'country', 'asn', 'mode', 'backend'] as const;
type Dimension = (typeof DIMENSIONS)[number];

/** One page's share of a summary: counts only, so pages add up exactly. */
interface SummaryPart {
  rows: number;
  totals: {
    current: number;
    previous: number;
    switch: number;
    report: number;
    withTelemetry: number;
    edited: number;
  };
  reasons: { current: Tally; previous: Tally; switch: Tally; report: Tally };
  /** [bucket index, kind, reason, count] for the current range. */
  buckets: [number, 'switch' | 'report', string, number][];
  /** [dimension, key, reason, count] for the current range. */
  dims: [Dimension, string, string, number][];
}

function bump<K>(m: Map<K, number>, k: K, by = 1): void {
  m.set(k, (m.get(k) ?? 0) + by);
}

function keyOf(dim: Dimension, r: Doc<'issueReports'>): string | null {
  switch (dim) {
    case 'location':
      return r.locationCode ?? r.nodeLabel ?? null;
    case 'country':
      return r.country ?? null;
    case 'asn':
      return r.asn !== undefined ? `AS${r.asn}` : null;
    case 'mode':
      return r.connectionModeId ?? null;
    case 'backend':
      return r.backend;
  }
}

/** Fold one page of rows (any order) into its counts. Exported for tests. */
export function tallyRows(
  rows: Doc<'issueReports'>[],
  w: { since: number; until: number; bucketMs: number },
): SummaryPart {
  const totals = { current: 0, previous: 0, switch: 0, report: 0, withTelemetry: 0, edited: 0 };
  const reasons = {
    current: new Map<string, number>(),
    previous: new Map<string, number>(),
    switch: new Map<string, number>(),
    report: new Map<string, number>(),
  };
  const buckets = new Map<string, [number, 'switch' | 'report', string, number]>();
  const dims = new Map<string, [Dimension, string, string, number]>();
  for (const r of rows) {
    if (r._creationTime >= w.until) continue;
    if (r._creationTime < w.since) {
      totals.previous++;
      bump(reasons.previous, r.reason);
      continue;
    }
    const kind = r.kind === 'switch' ? 'switch' : 'report';
    totals.current++;
    totals[kind]++;
    bump(reasons.current, r.reason);
    bump(reasons[kind], r.reason);
    if (r.country !== undefined || r.city !== undefined || r.asn !== undefined)
      totals.withTelemetry++;
    // "Edited" = the member changed at least one prefilled value before sending
    // (or the CDN saw nothing and they typed it in) — the dirty-data tell.
    if (
      (r.country !== undefined && r.country !== r.detectedCountry) ||
      (r.city !== undefined && r.city !== r.detectedCity) ||
      (r.asn !== undefined && r.asn !== r.detectedAsn)
    )
      totals.edited++;
    const i = Math.floor((r._creationTime - w.since) / w.bucketMs);
    const bk = JSON.stringify([i, kind, r.reason]);
    const b = buckets.get(bk) ?? [i, kind, r.reason, 0];
    b[3]++;
    buckets.set(bk, b);
    for (const dim of DIMENSIONS) {
      const key = keyOf(dim, r);
      // Null keys (field not shared) are skipped, not bucketed — an 'unknown'
      // bar would just chart consent rates.
      if (key === null) continue;
      const dk = JSON.stringify([dim, key, r.reason]);
      const d = dims.get(dk) ?? [dim, key, r.reason, 0];
      d[3]++;
      dims.set(dk, d);
    }
  }
  return {
    rows: rows.length,
    totals,
    reasons: {
      current: [...reasons.current],
      previous: [...reasons.previous],
      switch: [...reasons.switch],
      report: [...reasons.report],
    },
    buckets: [...buckets.values()],
    dims: [...dims.values()],
  };
}

/** Rows one summary page reads: a row is ~20 short fields, so a page stays
 *  far under the 8 MiB a single query may read (docs/project-inventory.md
 *  "Read-limit rule"). */
export const SUMMARY_PAGE = 2_000;
/** Pages one summary reads (current + previous range combined). Far above
 *  realistic volume; past it the response says so (`truncated`) instead of
 *  silently under-counting. */
export const SUMMARY_MAX_PAGES = 100;

/** One page of the range [prevSince, until), newest first, folded into counts. */
export const summaryPage = internalQuery({
  args: {
    since: v.number(),
    until: v.number(),
    prevSince: v.number(),
    bucketMs: v.number(),
    cursor: v.union(v.string(), v.null()),
    numItems: v.optional(v.number()),
  },
  handler: async (ctx, a) => {
    const res = await ctx.db
      .query('issueReports')
      .withIndex('by_audit_isolated', (q) =>
        q.eq('auditIsolated', true).gte('_creationTime', a.prevSince).lt('_creationTime', a.until),
      )
      .order('desc')
      .paginate({
        cursor: a.cursor,
        numItems: Math.min(Math.max(a.numItems ?? SUMMARY_PAGE, 1), SUMMARY_PAGE),
      });
    return {
      part: tallyRows(res.page, a),
      continueCursor: res.continueCursor,
      isDone: res.isDone,
    };
  },
});

function sortedTally(m: Map<string, number>): ReasonCount[] {
  return [...m.entries()].sort((a, b) => b[1] - a[1]).map(([reason, count]) => ({ reason, count }));
}

/** Top-N of a dimension, each with its dominant reason (the "why" behind the
 *  "where") and its full per-reason split (the stacked breakdown chart). */
function topOf(byKey: Map<string, Map<string, number>>, topN = 10): DimensionRow[] {
  return [...byKey.entries()]
    .map(([key, reasons]) => ({
      key,
      reasons,
      count: [...reasons.values()].reduce((s, n) => s + n, 0),
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, topN)
    .map(({ key, reasons, count }) => {
      const top = [...reasons.entries()].sort((a, b) => b[1] - a[1])[0];
      return { key, count, topReason: top ? top[0] : null, byReason: Object.fromEntries(reasons) };
    });
}

/**
 * The Admin → Telemetry aggregation: totals by reason for the CURRENT range,
 * the same for the PREVIOUS equal-length range (trending = the client renders
 * the delta), a time series (hourly for ranges up to 3 days, else daily,
 * aligned to the range start), and top-N breakdowns by node location, country,
 * ASN, connection mode, and backend.
 *
 * An action paging over 2×range (`summaryPage`, newest first): each page is its
 * own query, so a busy range can never cross the per-query read limit and come
 * back as a bare "Server Error"; the pages' counts add up exactly. The pages
 * are not one snapshot (a report landing mid-read may or may not count), which
 * telemetry can live with. Past `SUMMARY_MAX_PAGES` the oldest rows (the
 * previous range first) are left out and `truncated` says so.
 *
 * Range selection: an explicit [sinceMs, untilMs) pair when given (the admin's
 * custom date range), else the trailing `windowMs` ending now. Span clamped to
 * [1h, 366d] — the retention sweep bounds how far back data exists anyway.
 */
export const summary = internalAction({
  args: {
    windowMs: v.optional(v.number()),
    sinceMs: v.optional(v.number()),
    untilMs: v.optional(v.number()),
    /** Tests only: a smaller page, to exercise the paging. */
    pageSize: v.optional(v.number()),
  },
  handler: async (ctx, a) => {
    const { since, until, spanMs: w, prevSince, bucketMs } = resolveRange(a);
    const totals = { current: 0, previous: 0, switch: 0, report: 0, withTelemetry: 0, edited: 0 };
    const reasons = {
      current: new Map<string, number>(),
      previous: new Map<string, number>(),
      switch: new Map<string, number>(),
      report: new Map<string, number>(),
    };
    const n = Math.ceil((until - since) / bucketMs);
    const buckets = Array.from({ length: n }, (_, i) => ({
      start: since + i * bucketMs,
      switch: 0,
      report: 0,
      byReason: {} as Record<string, number>,
    }));
    const dims = new Map<Dimension, Map<string, Map<string, number>>>(
      DIMENSIONS.map((d) => [d, new Map()]),
    );
    let cursor: string | null = null;
    let truncated = false;
    for (let page = 0; ; page++) {
      if (page >= SUMMARY_MAX_PAGES) {
        truncated = true;
        break;
      }
      const res: { part: SummaryPart; continueCursor: string; isDone: boolean } =
        await ctx.runQuery(internal.issueReports.summaryPage, {
          since,
          until,
          prevSince,
          bucketMs,
          cursor,
          ...(a.pageSize !== undefined ? { numItems: a.pageSize } : {}),
        });
      const { part } = res;
      for (const k of Object.keys(totals) as (keyof typeof totals)[]) totals[k] += part.totals[k];
      for (const k of Object.keys(reasons) as (keyof typeof reasons)[])
        for (const [reason, count] of part.reasons[k]) bump(reasons[k], reason, count);
      for (const [i, kind, reason, count] of part.buckets) {
        const b = buckets[i];
        if (!b) continue;
        b[kind] += count;
        b.byReason[reason] = (b.byReason[reason] ?? 0) + count;
      }
      for (const [dim, key, reason, count] of part.dims) {
        const byKey = dims.get(dim)!;
        const at = byKey.get(key) ?? new Map<string, number>();
        bump(at, reason, count);
        byKey.set(key, at);
      }
      if (res.isDone) break;
      cursor = res.continueCursor;
    }

    return {
      windowMs: w,
      sinceMs: since,
      untilMs: until,
      bucketMs,
      buckets,
      totals,
      reasons: {
        current: sortedTally(reasons.current),
        previous: sortedTally(reasons.previous),
        switch: sortedTally(reasons.switch),
        report: sortedTally(reasons.report),
      },
      byLocation: topOf(dims.get('location')!),
      byCountry: topOf(dims.get('country')!),
      byAsn: topOf(dims.get('asn')!),
      byMode: topOf(dims.get('mode')!),
      byBackend: topOf(dims.get('backend')!),
      truncated,
    };
  },
});

/** Newest first. Historical rows can be paired with identified audit entries. */
export const recent = internalQuery({
  args: { cursor: v.optional(v.string()), limit: v.optional(v.number()) },
  handler: async (ctx, { cursor, limit }) => {
    const pageSize = Math.min(Math.max(limit ?? 50, 1), 200);
    const res = await ctx.db
      .query('issueReports')
      .withIndex('by_audit_isolated', (q) => q.eq('auditIsolated', true))
      .order('desc')
      .paginate({ cursor: cursor ?? null, numItems: pageSize });
    return {
      events: res.page.map((r) => ({
        id: r._id as string,
        at: new Date(r._creationTime).toISOString(),
        kind: r.kind,
        reason: r.reason,
        // Deprecated: free text stopped being accepted 2026-09-15; only rows
        // written before then carry it, and the retention sweep drains them.
        detail: r.detail ?? null,
        backend: r.backend,
        locationCode: r.locationCode ?? null,
        connectionModeId: r.connectionModeId ?? null,
        country: r.country ?? null,
        city: r.city ?? null,
        asn: r.asn ?? null,
        detectedCountry: r.detectedCountry ?? null,
        detectedCity: r.detectedCity ?? null,
        detectedAsn: r.detectedAsn ?? null,
        // Origin attribution (operator infrastructure labels on the same unlinked row).
        relaySlug: r.relaySlug ?? null,
        connectionChoice: r.connectionChoice ?? null,
        connectionEntry: r.connectionEntry ?? null,
        relayEdgeId: r.relayEdgeId ?? null,
        detectorWeight: r.detectorWeight ?? null,
      })),
      nextCursor: res.isDone ? null : res.continueCursor,
    };
  },
});

/**
 * A sweep round that deletes a FULL page of anything has more to drain: it
 * re-runs at once (each round is its own transaction) instead of waiting a day
 * for the next cron tick, since one page a day can never catch up once reports
 * arrive faster than that and the retention promise (docs/privacy.md) would
 * break. Bounded like the retention sweeps (convex/retention.ts): a warn names
 * the straggler and the next tick goes on.
 */
const MAX_SWEEP_ROUNDS = 50;

/** Remove legacy report/audit pairs and expire current diagnostics at the configured age. */
export const sweep = internalMutation({
  args: { rounds: v.optional(v.number()) },
  handler: async (ctx, { rounds }): Promise<{ deleted: number; deletedReportAudits: number }> => {
    await recordHeartbeat(ctx, 'issue-telemetry-retention');
    const cfg = await resolveDiagnosticsConfig(ctx.db);
    const cutoff = Date.now() - cfg.retentionDays * DAY_MS;
    const legacy = await ctx.db
      .query('issueReports')
      .withIndex('by_audit_isolated', (q) => q.eq('auditIsolated', undefined))
      .take(SWEEP_PAGE);
    for (const row of legacy) await ctx.db.delete(row._id);
    // Even when the raw report has expired, its old audit timestamp can match
    // the update to a server-name report counter. Preserve other audit actions.
    const reportAudits = await ctx.db
      .query('auditLog')
      .withIndex('by_action', (q) => q.eq('action', 'subscription.issue_reported'))
      .take(SWEEP_PAGE);
    for (const row of reportAudits) await ctx.db.delete(row._id);
    const stale = await ctx.db
      .query('issueReports')
      .withIndex('by_audit_isolated', (q) =>
        q.eq('auditIsolated', true).lt('_creationTime', cutoff),
      )
      .take(SWEEP_PAGE);
    for (const row of stale) await ctx.db.delete(row._id);
    await expireReturnAnswers(ctx, Date.now());
    if (
      legacy.length === SWEEP_PAGE ||
      reportAudits.length === SWEEP_PAGE ||
      stale.length === SWEEP_PAGE
    ) {
      const n = rounds ?? 0;
      if (n >= MAX_SWEEP_ROUNDS)
        console.warn('[issue-telemetry-retention] drain cap hit; remainder next run');
      else await ctx.scheduler.runAfter(0, internal.issueReports.sweep, { rounds: n + 1 });
    }
    return { deleted: legacy.length + stale.length, deletedReportAudits: reportAudits.length };
  },
});
