/**
 * The returning-member question (docs/privacy.md §7c): one optional question on
 * the account page for someone back on a key they have not used for two weeks.
 *
 * Only running totals are kept: one row per week and page language, with a
 * count per answer. No row per person, and the route that calls `record` reads
 * no session, so nothing here can name who answered. The switch is
 * `diagnostics.returnQuestion` (Admin → Telemetry), off by default.
 */
import { v } from 'convex/values';
import { internalMutation, internalQuery, type MutationCtx } from './_generated/server';
import { resolveDiagnosticsConfig } from './lib/issueTelemetry';
import { isReturnCounted, isReturnQuestionLocale } from '../src/shared/contracts/returnQuestion';

const DAY_MS = 86_400_000;
/** Weeks older than this are deleted by the daily issue-telemetry sweep. */
export const RETURN_ANSWERS_KEEP_DAYS = 365;
/** More rows than 12 months can hold (54 weeks x page languages). */
const MAX_ROWS = 1_000;

/** The Monday (UTC) of the week `ms` falls in, as YYYY-MM-DD. */
export function weekOf(ms: number): string {
  const day = Math.floor(ms / DAY_MS);
  // 1970-01-01 was a Thursday: day 4 was the first Monday.
  const monday = day - ((((day - 4) % 7) + 7) % 7);
  return new Date(monday * DAY_MS).toISOString().slice(0, 10);
}

/** Count one card shown, skipped or answered. Unknown values and languages count nothing. */
export const record = internalMutation({
  args: { value: v.string(), language: v.string() },
  handler: async (ctx, { value, language }): Promise<null> => {
    if (!isReturnCounted(value) || !isReturnQuestionLocale(language)) return null;
    if (!(await resolveDiagnosticsConfig(ctx.db)).returnQuestion) return null;
    const week = weekOf(Date.now());
    const row = await ctx.db
      .query('returnAnswers')
      .withIndex('by_week', (q) => q.eq('week', week).eq('language', language))
      .unique();
    if (row)
      await ctx.db.patch(row._id, {
        counts: { ...row.counts, [value]: (row.counts[value] ?? 0) + 1 },
      });
    else await ctx.db.insert('returnAnswers', { week, language, counts: { [value]: 1 } });
    return null;
  },
});

/** Admin → Telemetry: the totals over everything kept, whole and by language. */
export const summary = internalQuery({
  args: {},
  handler: async (ctx) => {
    const rows = await ctx.db.query('returnAnswers').withIndex('by_week').take(MAX_ROWS);
    const totals: Record<string, number> = {};
    const languages = new Map<string, Record<string, number>>();
    for (const r of rows) {
      const own = languages.get(r.language) ?? {};
      for (const [value, n] of Object.entries(r.counts)) {
        totals[value] = (totals[value] ?? 0) + n;
        own[value] = (own[value] ?? 0) + n;
      }
      languages.set(r.language, own);
    }
    return {
      since: rows[0]?.week ?? null,
      totals,
      byLanguage: [...languages]
        .map(([language, t]) => ({ language, totals: t }))
        .sort((a, b) => a.language.localeCompare(b.language)),
    };
  },
});

/** Delete the weeks past the kept 12 months (called by the daily issueReports.sweep). */
export async function expireReturnAnswers(ctx: MutationCtx, now: number): Promise<number> {
  const oldest = weekOf(now - RETURN_ANSWERS_KEEP_DAYS * DAY_MS);
  const stale = await ctx.db
    .query('returnAnswers')
    .withIndex('by_week', (q) => q.lt('week', oldest))
    .take(500);
  for (const row of stale) await ctx.db.delete(row._id);
  return stale.length;
}
