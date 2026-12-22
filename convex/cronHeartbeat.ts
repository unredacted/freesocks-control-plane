/**
 * Per-cron liveness heartbeats (W4-B4). Every scheduled job in convex/crons.ts
 * stamps `cronHeartbeats` at the START of its run via one of the two entry
 * points here; `adminApi.statusSummary` joins the rows against CRON_META to
 * flag any job the scheduler has stopped firing (surfaced on the admin
 * dashboard + the shared /api/v1/admin/status snapshot).
 *
 * Why stamp at the START (not the end): the heartbeat answers "is the cron
 * SYSTEM delivering ticks to this job?", which must stay INDEPENDENT of whether
 * the job's work succeeds. A job whose body throws every run is a different
 * alarm (surfaced via logs / backend-drift / healthcheck freshness); an
 * end-stamp would conflate the two, so a wedged backend would make an otherwise
 * healthy cron look dead. Action targets stamp via `heartbeatFromAction`
 * (committed independently of the action's later work, and never allowed to
 * throw into the job); mutation targets call `recordHeartbeat` inline.
 */
import { v } from 'convex/values';
import { internal } from './_generated/api';
import { internalMutation, type ActionCtx, type MutationCtx } from './_generated/server';

const MIN = 60_000;
const HOUR = 3_600_000;
const DAY = 86_400_000;

/**
 * Canonical registry of every job in convex/crons.ts: the heartbeat key (== the
 * cron name), its nominal cadence, and a one-line description for the dashboard.
 * A drift test (cronHeartbeat.test.ts) asserts these names match crons.ts
 * exactly, so a newly-added cron cannot silently escape heartbeat surfacing.
 * Order mirrors crons.ts (frequent intervals first, then the daily sweeps).
 */
export const CRON_META: { name: string; everyMs: number; description: string }[] = [
  {
    name: 'grace-sweep',
    everyMs: 10 * MIN,
    description: 'Lapsed memberships: active → grace → disabled',
  },
  {
    name: 'tombstone-sweep',
    everyMs: 10 * MIN,
    description: 'Hard-delete subscriptions past their 24h grace',
  },
  {
    name: 'account-deletions',
    everyMs: 10 * MIN,
    description: 'Resume member account deletions whose next attempt is due',
  },
  {
    name: 'backend-healthcheck',
    everyMs: 10 * MIN,
    description: 'Ping active backends; stamp health + fleet stats',
  },
  {
    name: 'donation-bonus-reconcile',
    everyMs: HOUR,
    description: 'Re-cap free keys to the current donation bandwidth bonus',
  },
  {
    name: 'logging-privacy',
    everyMs: HOUR,
    description: 'Node logging privacy: check every config profile, turn logging off where found',
  },
  {
    name: 'egress-routes',
    everyMs: HOUR,
    description: 'Egress routes: keep WARP routes on active backends, strip them elsewhere',
  },
  {
    name: 'node-resolver',
    everyMs: HOUR,
    description:
      "Node resolver: keep DNS on each node's own resolver for active backends, strip it elsewhere",
  },
  {
    name: 'revocation-watch',
    everyMs: 5 * MIN,
    description: 'Revoked Hysteria keys: restart a node when one keeps moving bytes',
  },
  {
    name: 'epoch-key-rotate',
    everyMs: MIN,
    description: 'Rotate the HPKE epoch key (CDN-blinding)',
  },
  {
    name: 'billing-pending-sweep',
    everyMs: 15 * MIN,
    description: 'Expire abandoned membership checkouts',
  },
  {
    name: 'billing-gift-reveal-sweep',
    everyMs: HOUR,
    description: 'Clear stale plaintext gift-code reveals',
  },
  {
    name: 'billing-nowpayments-coins',
    everyMs: HOUR,
    description: 'Refresh the NOWPayments coin list for direct checkout',
  },
  { name: 'mirror-refresh', everyMs: 6 * HOUR, description: 'Refresh the S3 subscription mirrors' },
  {
    name: 'mirror-barrier-repair',
    everyMs: 5 * MIN,
    description: 'Repair or withdraw mirror uploads a policy move overtook',
  },
  {
    name: 'mirror-verify',
    everyMs: 15 * MIN,
    description: 'Read mirror copies back through their public URL',
  },
  {
    name: 'deactivate-idle-free',
    everyMs: DAY,
    description: 'Deactivate + retain idle free users (reclaim key, keep row)',
  },
  {
    name: 'user-counts-reconcile',
    everyMs: DAY,
    description: 'Recompute the user-status counter (self-heal)',
  },
  {
    name: 'session-counts-reconcile',
    everyMs: DAY,
    description: 'Recompute the session counter behind the PoP tally (self-heal)',
  },
  {
    name: 'mirror-copies-reconcile',
    everyMs: DAY,
    description: 'Rebuild the mirror sync counter, drop orphaned ledger rows',
  },
  { name: 'session-sweep', everyMs: HOUR, description: 'Drop expired session rows' },
  { name: 'rate-limit-sweep', everyMs: HOUR, description: 'Drop expired rate-limit rows' },
  {
    name: 'config-fetch-sweep',
    everyMs: HOUR,
    description: 'Drop config-route outcome buckets past their two hours',
  },
  {
    name: 'replay-guard-sweep',
    everyMs: HOUR,
    description: 'Drop consumed PoP nonces past their window',
  },
  { name: 'admin-invite-sweep', everyMs: DAY, description: 'Drop expired admin invite tokens' },
  {
    name: 'node-enroll-sweep',
    everyMs: DAY,
    description: 'Drop node installer codes a week after they expired',
  },
  { name: 'epoch-key-sweep', everyMs: DAY, description: 'Destroy long-expired HPKE epoch seeds' },
  {
    name: 'quota-carry-expire',
    everyMs: HOUR,
    description: 'Restore the full traffic limit once a re-issued key’s quota period ends',
  },
  {
    name: 'issue-telemetry-retention',
    everyMs: DAY,
    description: 'Prune issue-telemetry rows past the diagnostics retention window',
  },
  { name: 'retention-audit', everyMs: DAY, description: 'Prune the audit log past its window' },
  { name: 'retention-webhooks', everyMs: DAY, description: 'Prune webhook dedupe records' },
  {
    name: 'retention-telegram-updates',
    everyMs: DAY,
    description: 'Prune Telegram gift shop update ids',
  },
  { name: 'retention-tier-history', everyMs: DAY, description: 'Prune tier-change history' },
  {
    name: 'retention-subscriptions',
    everyMs: DAY,
    description: 'Prune long-deleted subscription rows',
  },
  { name: 'retention-billing-orders', everyMs: DAY, description: 'Prune terminal billing orders' },
  {
    name: 'retention-referrals',
    everyMs: DAY,
    description: 'Prune settled and never-converted referral links',
  },
  {
    name: 'retention-redemption-codes',
    everyMs: DAY,
    description: 'Prune spent and revoked redemption codes',
  },
  {
    name: 'retention-webauthn-auth',
    everyMs: DAY,
    description: 'Prune passkey assertion challenges',
  },
  {
    name: 'retention-webauthn-reg',
    everyMs: DAY,
    description: 'Prune passkey registration challenges',
  },
  {
    name: 'retention-member-webauthn-auth',
    everyMs: DAY,
    description: 'Prune member passkey assertion challenges',
  },
  {
    name: 'retention-member-webauthn-reg',
    everyMs: DAY,
    description: 'Prune member passkey registration challenges',
  },
  {
    name: 'sni-qualify',
    everyMs: 5 * MIN,
    description:
      "Server-name families: check due names against their target; start FCP's test of waiting sends",
  },
  {
    name: 'sni-router',
    everyMs: 5 * MIN,
    description:
      'Server-name families: cover-site routers, their converts and reverts and checks through each node',
  },
  {
    name: 'sni-report-sweep',
    everyMs: DAY,
    description: 'Server-name families: delete attributed report counts older than the window',
  },
  {
    name: 'sni-vantage',
    everyMs: 10 * MIN,
    description: 'Server-name families: check names from inside opted-in countries',
  },
  {
    name: 'sni-hunt',
    everyMs: 10 * MIN,
    description:
      'Finding names: drive the top-sites sweep, check candidates, read certificate logs',
  },
  {
    name: 'config-donations',
    everyMs: 10 * MIN,
    description: 'Config donations: top up, update, replace and withdraw donated configs',
  },
  {
    name: 'edge-networks',
    everyMs: 60 * MIN,
    description: 'Networks: read announced ranges once a day, learn each location’s network',
  },
  {
    name: 'country-lists',
    everyMs: 60 * MIN,
    description: 'Country lists: fetch each list whose source is due',
  },
  {
    name: 'country-lists-sweep',
    everyMs: DAY,
    description: 'Country lists: fail crashed staging, expire undecided versions, prune rows',
  },
  {
    name: 'backend-reconcile',
    everyMs: 5 * MIN,
    description: 'Server management: settle open backend changes by looking at the backend',
  },
  {
    name: 'backend-bootstrap-sweep',
    everyMs: 5 * MIN,
    description:
      'Server management: resume bootstrap workflows an interrupted attempt left pending',
  },
  {
    name: 'edge-reconcile',
    everyMs: 5 * MIN,
    description:
      'Origin edges: re-kick rotations, settle ledgers, health, drain → destroy, pool upkeep',
  },
  {
    name: 'edge-probe',
    everyMs: 5 * MIN,
    description: 'Origin edges: budgeted reachability probes of published edges',
  },
  {
    name: 'edge-country-expiry',
    everyMs: HOUR,
    description: 'Origin edges: per-country results past their window lapse; grades follow',
  },
  {
    name: 'edge-latency',
    everyMs: HOUR,
    description: 'Origin edges: measured member legs per location and country for latency ordering',
  },
  {
    name: 'edge-block-detector',
    everyMs: 5 * MIN,
    description: 'Origin edges: score reports + load + probes per origin; opt-in auto-rotate',
  },
  {
    name: 'edge-trust-sweep',
    everyMs: DAY,
    description: 'Address suspicion: drop expired strikes and exposures of addresses gone',
  },
  {
    name: 'alerts-dispatch',
    everyMs: 5 * MIN,
    description: 'Operator alerts: post new alert-worthy attention items to the webhook (opt-in)',
  },
  {
    name: 'retention-edge-probes',
    everyMs: DAY,
    description: 'Prune settled origin probe runs past the retention window',
  },
  {
    name: 'retention-edges',
    everyMs: DAY,
    description: 'Prune destroyed origin edges past the retention window',
  },
  {
    name: 'retention-edge-rotations',
    everyMs: DAY,
    description: 'Prune terminal origin rotations past the retention window',
  },
  {
    name: 'retention-panel-ops',
    everyMs: DAY,
    description: 'Prune settled backend ledger ops past the retention window',
  },
  {
    name: 'retention-sni-rollouts',
    everyMs: DAY,
    description: 'Prune finished server-name rollouts past the retention window',
  },
  {
    name: 'retention-edge-setup-runs',
    everyMs: DAY,
    description: 'Prune finished guided setup runs past the retention window',
  },
  {
    name: 'retention-activation-runs',
    everyMs: DAY,
    description: 'Prune finished node activation runs whose candidates are gone',
  },
  {
    name: 'retention-edge-host-hides',
    everyMs: DAY,
    description: 'Prune released direct-Host hide rows past the retention window',
  },
  {
    name: 'retention-port-changes',
    everyMs: DAY,
    description: 'Prune finished port changes past the retention window',
  },
  {
    name: 'retention-maintenance-holds',
    everyMs: DAY,
    description: 'Prune released maintenance holds past the retention window',
  },
  {
    name: 'retention-obligations',
    everyMs: DAY,
    description: 'Prune settled backend obligations past the retention window',
  },
  {
    name: 'own-exits-refresh',
    everyMs: HOUR,
    description: "Rebuild FCP's own exit addresses (a member's app refreshing through the tunnel)",
  },
  {
    name: 'region-seen-expire',
    everyMs: DAY,
    description: "Forget members' guessed countries past their sticky window",
  },
  {
    name: 'country-keys-reconcile',
    everyMs: DAY,
    description: 'Recount how many keys are set to each country',
  },
  {
    name: 'node-keys-reconcile',
    everyMs: DAY,
    description: 'Recount how many keys each node carries',
  },
  {
    name: 'retention-check-history',
    everyMs: DAY,
    description: 'Prune check bars nothing wrote to for a day',
  },
];

/**
 * A job is stale once it is overdue by ~1.5 cadences plus 10 min of slack —
 * enough to absorb one missed tick and scheduler jitter without false-alarming
 * (a 10-min cron flags at ~25 min; a daily at ~1.5 days).
 */
export function cronStaleAfterMs(everyMs: number): number {
  return Math.round(everyMs * 1.5) + 10 * MIN;
}

/** Core upsert. Used directly by mutation-context cron targets. Tolerant of any
 *  stray duplicate row (`.first()`, never `.unique()`), so it can never throw. */
export async function recordHeartbeat(ctx: MutationCtx, name: string): Promise<void> {
  const existing = await ctx.db
    .query('cronHeartbeats')
    .withIndex('by_name', (q) => q.eq('name', name))
    .first();
  const now = Date.now();
  if (existing) {
    await ctx.db.patch(existing._id, { lastRunAt: now, runCount: existing.runCount + 1 });
  } else {
    await ctx.db.insert('cronHeartbeats', { name, lastRunAt: now, runCount: 1 });
  }
}

/** Heartbeat entry point for action-context cron targets. Commits independently
 *  of the action's later work, and swallows any error: a heartbeat write must
 *  NEVER break the actual scheduled job. */
export async function heartbeatFromAction(ctx: ActionCtx, name: string): Promise<void> {
  try {
    await ctx.runMutation(internal.cronHeartbeat.stamp, { name });
  } catch {
    // Intentionally ignored — observability must not affect the job it observes.
  }
}

/** The mutation `heartbeatFromAction` calls; also stampable on its own. */
export const stamp = internalMutation({
  args: { name: v.string() },
  handler: async (ctx, { name }) => {
    await recordHeartbeat(ctx, name);
  },
});

/** Core outcome upsert (see the schema note): error=null stamps a success,
 *  error=string records the latest failure message. Never throws. */
export async function recordHeartbeatOutcome(
  ctx: MutationCtx,
  name: string,
  error: string | null,
): Promise<void> {
  const existing = await ctx.db
    .query('cronHeartbeats')
    .withIndex('by_name', (q) => q.eq('name', name))
    .first();
  if (!existing) {
    await ctx.db.insert('cronHeartbeats', {
      name,
      lastRunAt: Date.now(),
      runCount: 0,
      ...(error === null ? { lastOkAt: Date.now() } : { lastError: error.slice(0, 200) }),
    });
    return;
  }
  if (error === null) {
    await ctx.db.patch(existing._id, { lastOkAt: Date.now(), lastError: undefined });
  } else {
    await ctx.db.patch(existing._id, { lastError: error.slice(0, 200) });
  }
}

/** The mutation `heartbeatOkFromAction` calls. */
export const stampOutcome = internalMutation({
  args: { name: v.string(), error: v.union(v.string(), v.null()) },
  handler: async (ctx, { name, error }) => {
    await recordHeartbeatOutcome(ctx, name, error);
  },
});

/**
 * A V8 gate (cronGates.ts) found nothing for its Node action to do: stamp the
 * run the action would have stamped (the start, then a success), without
 * starting it. When there IS work, the gate schedules the action instead and
 * leaves both stamps to its `runWithCronOutcome`, so one tick is one run.
 */
export async function recordSkippedRun(ctx: MutationCtx, name: string): Promise<void> {
  await recordHeartbeat(ctx, name);
  await recordHeartbeatOutcome(ctx, name, null);
}

/**
 * Run an action-context cron job with BOTH stamps: the start-stamp (scheduler
 * liveness, committed independently) AND the outcome stamp (success or the
 * failure message). A job whose body throws every run still shows a fresh
 * lastRunAt from the start-stamp — without the outcome stamp the dashboard
 * can't tell it apart from a healthy job.
 */
export async function runWithCronOutcome<T>(
  ctx: ActionCtx,
  name: string,
  fn: () => Promise<T>,
): Promise<T> {
  await heartbeatFromAction(ctx, name);
  try {
    const out = await fn();
    try {
      await ctx.runMutation(internal.cronHeartbeat.stampOutcome, { name, error: null });
    } catch {
      /* observability must not affect the job it observes */
    }
    return out;
  } catch (err) {
    try {
      await ctx.runMutation(internal.cronHeartbeat.stampOutcome, {
        name,
        error: err instanceof Error ? err.message : String(err),
      });
    } catch {
      /* same */
    }
    throw err;
  }
}
