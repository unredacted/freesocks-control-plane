/**
 * Readiness signals for the two session-security flips the admin dashboard
 * cannot otherwise judge (Session protection card, `adminApi.statusSummary`):
 *
 * 1. Why member sessions stay cookie-only (`POP_REQUIRED`). Every member
 *    session lives a fixed 30 days (no sliding expiry), so an unbound session is
 *    always a RECENT login or sign-up whose browser could not mint a session key
 *    — never a leftover from before PoP shipped. The SPA now says why
 *    (`fsPopUnbound`, src/shared/crypto/pop.ts) and this keeps a per-day,
 *    per-reason tally: no user, no address, no session id. A login with no key
 *    AND no reason is `unreported`: an SPA build from before this change, or a
 *    client that is not the SPA.
 *
 * 2. Whether the admin CMS seals (`FS_HPKE_ADMIN_REQUIRED`). The sealing wrapper
 *    (lib/hpke.ts) stamps when an admin COOKIE session last made a call on a
 *    sealed admin route sealed, and when it last made one that the flag would
 *    have refused. Token (`fsv1_`) callers are never counted: the flag exempts
 *    them. Stamps are coarse (one write per kind per STAMP_EVERY_MS at most).
 *
 * Both rows are small `appState` JSON values; writes are best-effort from the
 * HTTP layer and never fail the request they describe.
 */
import { internalMutation } from './_generated/server';
import type { DatabaseReader } from './_generated/server';
import { v } from 'convex/values';
import { POP_UNBOUND_REASONS } from '../src/shared/crypto/pop';

const DAY_MS = 86_400_000;
/** Matches the member session TTL: older unbound logins have expired anyway. */
export const UNBOUND_KEEP_DAYS = 30;
/** Coarseness of the admin sealing stamps (bounds the write rate). */
export const STAMP_EVERY_MS = 10 * 60_000;
/** An unsealed admin cookie call newer than this keeps the flip "not ready". */
export const ADMIN_UNSEALED_WINDOW_MS = 7 * DAY_MS;

const UNBOUND_KEY = 'stats:popUnboundLogins';
const ADMIN_SEALING_KEY = 'stats:hpkeAdminCookieCalls';

/** Reasons the tally keeps: the client-reported ones plus `unreported`. */
export const UNBOUND_TALLY_REASONS = [...POP_UNBOUND_REASONS, 'unreported'] as const;
export type UnboundTallyReason = (typeof UNBOUND_TALLY_REASONS)[number];

type DayCounts = Partial<Record<UnboundTallyReason, number>>;
/** `days` is keyed by UTC day (YYYY-MM-DD). */
interface UnboundRow {
  days: Record<string, DayCounts>;
}
interface AdminSealingRow {
  lastSealedAt: number | null;
  lastUnsealedAt: number | null;
}

const utcDay = (ms: number) => new Date(ms).toISOString().slice(0, 10);

function parse<T>(raw: string | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    const v = JSON.parse(raw) as unknown;
    return v && typeof v === 'object' ? (v as T) : fallback;
  } catch {
    return fallback;
  }
}

async function rowOf(db: DatabaseReader, key: string) {
  return db
    .query('appState')
    .withIndex('by_key', (q) => q.eq('key', key))
    .unique();
}

/** Count one session that was created without a PoP key. */
export const recordUnboundLogin = internalMutation({
  args: { reason: v.string() },
  handler: async (ctx, args) => {
    const reason = (UNBOUND_TALLY_REASONS as readonly string[]).includes(args.reason)
      ? (args.reason as UnboundTallyReason)
      : 'unreported';
    const now = Date.now();
    const row = await rowOf(ctx.db, UNBOUND_KEY);
    const cur = parse<UnboundRow>(row?.value, { days: {} });
    const days: Record<string, DayCounts> = {};
    const oldest = utcDay(now - (UNBOUND_KEEP_DAYS - 1) * DAY_MS);
    for (const [day, counts] of Object.entries(cur.days ?? {})) {
      if (day >= oldest) days[day] = counts;
    }
    const today = utcDay(now);
    const bucket = { ...(days[today] ?? {}) };
    bucket[reason] = (bucket[reason] ?? 0) + 1;
    days[today] = bucket;
    const value = JSON.stringify({ days } satisfies UnboundRow);
    if (row) await ctx.db.patch(row._id, { value, updatedAt: now });
    else await ctx.db.insert('appState', { key: UNBOUND_KEY, value, updatedAt: now });
    return null;
  },
});

/** Stamp an admin cookie call on a sealed admin route (coarse, see STAMP_EVERY_MS). */
export const recordAdminSealing = internalMutation({
  args: { sealed: v.boolean() },
  handler: async (ctx, { sealed }) => {
    const now = Date.now();
    const row = await rowOf(ctx.db, ADMIN_SEALING_KEY);
    const cur = parse<AdminSealingRow>(row?.value, { lastSealedAt: null, lastUnsealedAt: null });
    const field = sealed ? 'lastSealedAt' : 'lastUnsealedAt';
    const last = cur[field];
    if (typeof last === 'number' && now - last < STAMP_EVERY_MS) return null;
    const next: AdminSealingRow = {
      lastSealedAt: cur.lastSealedAt ?? null,
      lastUnsealedAt: cur.lastUnsealedAt ?? null,
      [field]: now,
    };
    const value = JSON.stringify(next);
    if (row) await ctx.db.patch(row._id, { value, updatedAt: now });
    else await ctx.db.insert('appState', { key: ADMIN_SEALING_KEY, value, updatedAt: now });
    return null;
  },
});

/** Unbound session creations over the last `days` UTC days (today included), per reason. */
export async function readUnboundLogins(
  db: DatabaseReader,
  now: number,
  days = 7,
): Promise<{ days: number; total: number; byReason: Record<UnboundTallyReason, number> }> {
  const row = await rowOf(db, UNBOUND_KEY);
  const cur = parse<UnboundRow>(row?.value, { days: {} });
  const oldest = utcDay(now - (days - 1) * DAY_MS);
  const byReason = Object.fromEntries(UNBOUND_TALLY_REASONS.map((r) => [r, 0])) as Record<
    UnboundTallyReason,
    number
  >;
  for (const [day, counts] of Object.entries(cur.days ?? {})) {
    if (day < oldest) continue;
    for (const r of UNBOUND_TALLY_REASONS) {
      const n = counts?.[r];
      if (typeof n === 'number' && Number.isFinite(n) && n > 0) byReason[r] += n;
    }
  }
  const total = Object.values(byReason).reduce((a, b) => a + b, 0);
  return { days, total, byReason };
}

/**
 * The admin sealing readiness. `readyToEnable` needs positive evidence (the CMS
 * has sealed at least once) and no call the flag would refuse inside the window.
 */
export async function readAdminSealing(
  db: DatabaseReader,
  now: number,
): Promise<{
  lastSealedAt: number | null;
  lastUnsealedAt: number | null;
  readyToEnable: boolean;
}> {
  const row = await rowOf(db, ADMIN_SEALING_KEY);
  const cur = parse<AdminSealingRow>(row?.value, { lastSealedAt: null, lastUnsealedAt: null });
  const lastSealedAt = typeof cur.lastSealedAt === 'number' ? cur.lastSealedAt : null;
  const lastUnsealedAt = typeof cur.lastUnsealedAt === 'number' ? cur.lastUnsealedAt : null;
  const readyToEnable =
    lastSealedAt != null &&
    (lastUnsealedAt == null || now - lastUnsealedAt > ADMIN_UNSEALED_WINDOW_MS);
  return { lastSealedAt, lastUnsealedAt, readyToEnable };
}
