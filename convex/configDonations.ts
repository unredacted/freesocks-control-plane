/**
 * Config donations (docs/config-donations.md): FCP makes keys of its own under
 * a tier the admin picks and gives each to an outside platform, which hands it
 * to its users. The admin says how many to keep live; the job here makes them,
 * keeps the platform's copy pointing at a working address, replaces the ones
 * that stopped working and withdraws what is no longer wanted.
 *
 * A donated config is PUBLIC, a censor included among those who may be handed
 * it. So it is only ever made on nodes an admin allowed, is only given
 * addresses any new free member may see (the open lane), and never names a
 * node an edge is meant to stand in front of.
 *
 * Nothing here logs, audits or returns a share link or the platform's token.
 */
import { ConvexError, v } from 'convex/values';
import {
  internalAction,
  internalMutation,
  internalQuery,
  type ActionCtx,
  type MutationCtx,
} from './_generated/server';
import type { DatabaseReader } from './_generated/server';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import {
  DONATION_LABELS,
  DONATION_MAX_DAILY,
  DONATION_MAX_NODES,
  DONATION_MAX_TARGET,
  DONATION_PLATFORM_IDS,
  type ConfigDonationsResponse,
  type DonatedConfigView,
  type DonationPlatformId,
  type DonationProblem,
  type DonationTestResult,
  type DonationWithdrawReason,
} from '../src/shared/contracts/configDonations';
import { fetchSubscriptionContentIn } from './backends';
import { runWithCronOutcome } from './cronHeartbeat';
import { decideForSubject, renderContextOf, type SubscriptionRenderDecision } from './edgeRender';
import { writeAuditLog } from './lib/audit';
import { farFutureExpiryIso, resolveTrafficLimitBytes } from './lib/backends/types';
import { boundedUsername } from './lib/backends/username';
import { cleanAdsUrl, donatedLink } from './lib/configDonations/link';
import { donationPlaceOf } from './lib/configDonations/nodes';
import { OPEN_STATES } from './lib/configDonations/open';
import { planDonations, type PlanRow } from './lib/configDonations/plan';
import { DONATION_ADAPTERS } from './lib/configDonations/registry';
import {
  DonationError,
  type DonationClient,
  type DonationErrorCode,
  type RemoteConfig,
  type RemoteRef,
} from './lib/configDonations/types';
import { randomHex, sha256Hex } from './lib/crypto';
import { applyEdgeRender } from './lib/edges/renderPipeline';
import { inLanes } from './lib/lanes';
import { serverAllowsTier } from './lib/locationAccess';
import { resolveSubscriptionSiteName } from './lib/subscriptionTitle';
import { placeholderBody } from './lib/nodePinning';
import { bumpServerKeyCount } from './lib/serverLoad';

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

/** How long a run may work, and how long it holds the platform if it dies. */
const RUN_BUDGET_MS = 4 * MIN;
/**
 * The most of a run one kind of work may take. What is left over goes into the
 * next round, so a backend that hangs on every call holds up its own configs
 * and nothing else.
 */
const STAGE_SHARE_MS = RUN_BUDGET_MS / 4;
/** Calls in a row without an answer before a run leaves a backend alone. */
const BACKEND_SILENT_AFTER = 2;
/** The longest a live config whose link could not be made waits for the next try. */
const LIVE_RETRY_MAX_MS = 30 * MIN;
const LEASE_MS = 9 * MIN;
/** Health, traffic and a full render of every link, whatever the delivery token says. */
const CHECK_EVERY_MS = HOUR;
/** The ten-minute tick an hourly check may come early by. */
const CHECK_SLACK_MS = 10 * MIN;
/** A config this young may still be waiting for the platform's own test. */
const SETTLE_MS = HOUR;
/** The donor limit is asked again after this. */
const QUOTA_PAUSE_MS = DAY;
/** Tries at removing the platform's entry once the key itself is gone. */
const REMOTE_REMOVE_ATTEMPTS = 8;
/** Answers that never came, in a row, before a run leaves the platform alone. */
const UNREACHABLE_STOP = 3;
/** Ended rows are kept this long: the page lists them, and they tell a bad node. */
const ENDED_KEEP_MS = 30 * DAY;
const ENDED_READ = 300;
const ENDED_SHOWN = 30;
const LANES = 2;
export const DONATED_TAG = 'fcp-donated';

const platformValidator = v.union(...DONATION_PLATFORM_IDS.map((p) => v.literal(p)));
const refValidator = v.object({
  id: v.union(v.string(), v.null()),
  hash: v.union(v.string(), v.null()),
});
const problemValidator = v.string();

type Row = Doc<'donatedConfigs'>;
type PlatformRow = Doc<'donationPlatforms'>;
type RowState = Row['state'];

const dayOf = (now: number) => new Date(now).toISOString().slice(0, 10);
const iso = (n: number | undefined) => (n === undefined ? null : new Date(n).toISOString());
const backoffMs = (attempts: number) =>
  Math.min(10 * MIN * 2 ** Math.max(0, attempts - 1), 12 * HOUR);
const invalid = (message: string) => new ConvexError({ code: 'validation', message });

async function platformRow(
  db: DatabaseReader,
  platform: DonationPlatformId,
): Promise<PlatformRow | null> {
  return db
    .query('donationPlatforms')
    .withIndex('by_platform', (q) => q.eq('platform', platform))
    .unique();
}

async function rowsIn(
  db: DatabaseReader,
  platform: DonationPlatformId,
  states: readonly RowState[],
): Promise<Row[]> {
  const parts = await Promise.all(
    states.map((state) =>
      db
        .query('donatedConfigs')
        .withIndex('by_platform_state', (q) => q.eq('platform', platform).eq('state', state))
        .order('desc')
        // Open rows are bounded by the target; ended ones by the newest that matter.
        .take(state === 'done' || state === 'failed' ? ENDED_READ : DONATION_MAX_TARGET * 5),
    ),
  );
  return parts.flat();
}

// --- the admin page -------------------------------------------------------------------------------

export const view = internalQuery({
  args: {},
  handler: async (ctx): Promise<ConfigDonationsResponse> => {
    const now = Date.now();
    const allIntents = await ctx.db.query('panelNodeIntents').collect();
    const nameOf = new Map(allIntents.map((i) => [i._id as string, i.name]));
    const intents = allIntents.filter((i) => i.state !== 'retired');
    const servers = new Map(
      (await ctx.db.query('backendServers').collect()).map((s) => [s._id as string, s]),
    );
    const nodes = await Promise.all(
      intents.map(async (i) => {
        const server = servers.get(i.backendServerId) ?? null;
        const place = await donationPlaceOf(ctx, i, server);
        return {
          id: i._id as string,
          name: i.name,
          server: server?.name ?? '',
          mode: i.mode ?? '',
          reason: place.reason,
          tierIds: server?.allowedTierIds?.length ? server.allowedTierIds.map(String) : null,
          exposesNode: place.exposesNode,
        };
      }),
    );
    const platforms: ConfigDonationsResponse['platforms'] = [];
    const configs: DonatedConfigView[] = [];
    for (const id of DONATION_PLATFORM_IDS) {
      const p = await platformRow(ctx.db, id);
      platforms.push({
        id,
        label: DONATION_LABELS[id],
        enabled: p?.enabled ?? false,
        tokenSet: !!p?.token,
        adsUrl: p?.adsUrl ?? '',
        tierId: p?.tierId ?? null,
        nodeIds: (p?.nodeIntentIds ?? []).map(String),
        target: p?.target ?? 0,
        dailyLimit: p?.dailyLimit ?? 5,
        donatedToday: p?.made?.day === dayOf(now) ? p.made.count : 0,
        pause: pauseNow(p, now) ? { code: p!.pause!.code, until: iso(p!.pause!.until) } : null,
        heldNodeIds: p?.heldNodeIds ?? [],
        lastRunAt: iso(p?.lastRunAt),
        lastHealthAt: iso(p?.lastHealthAt),
      });
      const open = await rowsIn(ctx.db, id, OPEN_STATES);
      const ended = (await rowsIn(ctx.db, id, ['done', 'failed']))
        .sort((a, b) => b.updatedAt - a.updatedAt)
        .slice(0, ENDED_SHOWN);
      configs.push(
        ...[...open.sort((a, b) => b._creationTime - a._creationTime), ...ended].map((r) => ({
          id: r._id as string,
          platform: id,
          name: r.alias,
          node: nameOf.get(r.nodeIntentId) ?? '',
          state: r.state,
          problem: (r.outOfTraffic && r.state === 'live'
            ? 'out_of_traffic'
            : (r.problem ?? null)) as DonationProblem | null,
          withdrawReason: (r.withdrawReason ?? null) as DonationWithdrawReason | null,
          active: r.active ?? null,
          tested: r.tested ?? false,
          healthPercent: r.healthPercent ?? null,
          deliveries: r.deliveries ?? null,
          usedBytes: r.usedBytes ?? null,
          limitBytes: r.trafficLimitBytes,
          createdAt: new Date(r._creationTime).toISOString(),
          updatedAt: new Date(r.updatedAt).toISOString(),
        })),
      );
    }
    return { platforms, nodes: nodes.sort((a, b) => a.name.localeCompare(b.name)), configs };
  },
});

function pauseNow(p: PlatformRow | null, now: number): boolean {
  return !!p?.pause && (p.pause.until === undefined || p.pause.until > now);
}

/** Ask for a run now; one already going takes another round. */
async function kick(ctx: MutationCtx, platform: DonationPlatformId) {
  await ctx.scheduler.runAfter(0, internal.configDonations.run, { platform });
}

export const saveSettings = internalMutation({
  args: {
    platform: platformValidator,
    enabled: v.optional(v.boolean()),
    token: v.optional(v.string()),
    adsUrl: v.optional(v.string()),
    tierId: v.optional(v.string()),
    nodeIds: v.optional(v.array(v.string())),
    target: v.optional(v.number()),
    dailyLimit: v.optional(v.number()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a): Promise<null> => {
    const cur = await platformRow(ctx.db, a.platform);
    const whole = (n: number | undefined, min: number, max: number, what: string) => {
      if (n === undefined) return undefined;
      if (!Number.isInteger(n) || n < min || n > max)
        throw invalid(`${what} must be a whole number from ${min} to ${max}`);
      return n;
    };
    const token = a.token?.trim() ? a.token.trim() : undefined;
    if (token && !/^[\x21-\x7e]{8,512}$/.test(token)) throw invalid('That is not an API token');
    let adsUrl = cur?.adsUrl;
    if (a.adsUrl !== undefined) {
      const clean = a.adsUrl.trim() === '' ? undefined : cleanAdsUrl(a.adsUrl);
      if (clean === null)
        throw invalid('Enter a channel or site like t.me/your_channel, without https:// or @');
      adsUrl = clean;
    }
    let tierId = cur?.tierId;
    if (a.tierId !== undefined) {
      const id = ctx.db.normalizeId('tiers', a.tierId);
      const tier = id ? await ctx.db.get(id) : null;
      if (!tier || !tier.isActive || tier.backend !== 'remnawave')
        throw invalid('Pick an active tier of the Remnawave backend');
      tierId = tier._id;
    }
    let nodeIntentIds = cur?.nodeIntentIds ?? [];
    if (a.nodeIds !== undefined) {
      if (a.nodeIds.length > DONATION_MAX_NODES)
        throw invalid(`At most ${DONATION_MAX_NODES} nodes`);
      nodeIntentIds = [];
      for (const raw of new Set(a.nodeIds)) {
        const id = ctx.db.normalizeId('panelNodeIntents', raw);
        if (!id || !(await ctx.db.get(id))) throw invalid('One of those nodes no longer exists');
        nodeIntentIds.push(id);
      }
    }
    const next = {
      enabled: a.enabled ?? cur?.enabled ?? false,
      token: token ?? cur?.token,
      adsUrl,
      tierId,
      nodeIntentIds,
      target:
        whole(a.target, 0, DONATION_MAX_TARGET, 'The number to keep live') ?? cur?.target ?? 0,
      dailyLimit:
        whole(a.dailyLimit, 1, DONATION_MAX_DAILY, 'The daily limit') ?? cur?.dailyLimit ?? 5,
    };
    if (next.enabled) {
      if (!next.token) throw invalid('Save the platform’s API token first');
      if (!next.adsUrl) throw invalid('Enter the link shown with your configs first');
      if (!next.tierId) throw invalid('Pick a tier first');
      if (next.nodeIntentIds.length === 0) throw invalid('Pick at least one node first');
    }
    const now = Date.now();
    const fields = {
      ...next,
      // A new token answers a refused one.
      ...(token ? { pause: undefined, remoteAfter: undefined } : {}),
      updatedAt: now,
    };
    if (cur) await ctx.db.patch(cur._id, fields);
    else await ctx.db.insert('donationPlatforms', { platform: a.platform, ...fields });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId,
      action: 'admin.config_donation.settings',
      targetType: 'donation_platform',
      targetId: a.platform,
      payload: {
        platform: a.platform,
        enabled: next.enabled,
        target: next.target,
        dailyLimit: next.dailyLimit,
        nodeCount: next.nodeIntentIds.length,
        tokenChanged: token !== undefined,
      },
    });
    await kick(ctx, a.platform);
    return null;
  },
});

/** The admin's "Check now": also ends a pause and lets a held node be tried again. */
export const checkNow = internalMutation({
  args: { platform: platformValidator, actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { platform, actorAdminId }): Promise<null> => {
    const p = await platformRow(ctx.db, platform);
    if (!p) return null;
    await ctx.db.patch(p._id, {
      pause: undefined,
      remoteAfter: undefined,
      lastHealthAt: undefined,
      resumedAt: Date.now(),
      heldNodeIds: undefined,
      updatedAt: Date.now(),
    });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId,
      action: 'admin.config_donation.check',
      targetType: 'donation_platform',
      targetId: platform,
      payload: { platform },
    });
    await kick(ctx, platform);
    return null;
  },
});

async function startWithdrawal(ctx: MutationCtx, row: Row, reason: DonationWithdrawReason) {
  if (row.state === 'withdrawing' || row.state === 'done' || row.state === 'failed') return;
  await ctx.db.patch(row._id, {
    state: 'withdrawing',
    withdrawReason: reason,
    problem: undefined,
    attempts: 0,
    retryAfter: undefined,
    updatedAt: Date.now(),
  });
}

/** Withdraw one config (`id`), or every one: then none are kept live until the admin asks again. */
export const withdraw = internalMutation({
  args: {
    platform: platformValidator,
    id: v.optional(v.string()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { platform, id, actorAdminId }): Promise<{ found: boolean }> => {
    let rows: Row[];
    if (id !== undefined) {
      const rowId = ctx.db.normalizeId('donatedConfigs', id);
      const row = rowId ? await ctx.db.get(rowId) : null;
      if (!row || row.platform !== platform) return { found: false };
      rows = [row];
    } else {
      rows = await rowsIn(ctx.db, platform, OPEN_STATES);
      const p = await platformRow(ctx.db, platform);
      if (p) await ctx.db.patch(p._id, { target: 0, updatedAt: Date.now() });
    }
    for (const row of rows) await startWithdrawal(ctx, row, 'admin');
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId,
      action: 'admin.config_donation.withdraw',
      targetType: 'donation_platform',
      targetId: platform,
      payload: { platform, count: rows.length, all: id === undefined },
    });
    await kick(ctx, platform);
    return { found: true };
  },
});

/** A retiring node takes its donated configs with it; how many are still there. */
export const withdrawForIntent = internalMutation({
  args: { nodeIntentId: v.id('panelNodeIntents') },
  handler: async (ctx, { nodeIntentId }): Promise<{ outstanding: number }> => {
    // Read them all before any moves on: a row marked withdrawing would be found again.
    const rows = (
      await Promise.all(
        OPEN_STATES.map((state) =>
          ctx.db
            .query('donatedConfigs')
            .withIndex('by_intent_state', (q) =>
              q.eq('nodeIntentId', nodeIntentId).eq('state', state),
            )
            .take(DONATION_MAX_TARGET * 5),
        ),
      )
    ).flat();
    for (const row of rows) await startWithdrawal(ctx, row, 'node_retired');
    const outstanding = rows.length;
    const platforms = new Set(rows.map((r) => r.platform));
    for (const p of await ctx.db.query('donationPlatforms').collect())
      if (p.nodeIntentIds.includes(nodeIntentId))
        await ctx.db.patch(p._id, {
          nodeIntentIds: p.nodeIntentIds.filter((x) => x !== nodeIntentId),
          updatedAt: Date.now(),
        });
    for (const p of platforms) await kick(ctx, p as DonationPlatformId);
    return { outstanding };
  },
});

export const storedToken = internalQuery({
  args: { platform: platformValidator },
  handler: async (ctx, { platform }): Promise<string | null> =>
    (await platformRow(ctx.db, platform))?.token ?? null,
});

/** Try a token (the one typed, else the saved one) without changing anything. */
export const testConnection = internalAction({
  args: { platform: platformValidator, token: v.optional(v.string()) },
  handler: async (ctx, { platform, token }): Promise<DonationTestResult> => {
    const use =
      token?.trim() || (await ctx.runQuery(internal.configDonations.storedToken, { platform }));
    if (!use) return { ok: false, code: 'no_token' };
    // A header value: anything else is no token, and `fetch` would throw on it.
    if (!/^[\x21-\x7e]{8,512}$/.test(use)) return { ok: false, code: 'auth' };
    try {
      return { ok: true, ...(await DONATION_ADAPTERS[platform].client(use).check()) };
    } catch (err) {
      return { ok: false, code: err instanceof DonationError ? err.code : 'unreachable' };
    }
  },
});

// --- one run: its reads and writes ----------------------------------------------------------------

export const claimRun = internalMutation({
  args: { platform: platformValidator, runId: v.string() },
  handler: async (ctx, { platform, runId }): Promise<boolean> => {
    const p = await platformRow(ctx.db, platform);
    if (!p) return false;
    const now = Date.now();
    if (p.run && p.run.expiresAt > now) {
      if (!p.run.again) await ctx.db.patch(p._id, { run: { ...p.run, again: true } });
      return false;
    }
    await ctx.db.patch(p._id, {
      run: { id: runId, expiresAt: now + LEASE_MS, again: false },
      lastRunAt: now,
    });
    return true;
  },
});

export const endRun = internalMutation({
  args: { platform: platformValidator, runId: v.string(), more: v.boolean() },
  handler: async (ctx, { platform, runId, more }): Promise<null> => {
    const p = await platformRow(ctx.db, platform);
    if (!p || p.run?.id !== runId) return null;
    await ctx.db.patch(p._id, { run: undefined });
    if (more || p.run.again) await kick(ctx, platform);
    return null;
  },
});

interface RunPlatform {
  token: string | null;
  /** Paused at the platform's limit for this donor. */
  full: boolean;
  adsUrl: string;
  healthDue: boolean;
}

export const runContext = internalQuery({
  args: { platform: platformValidator },
  handler: async (ctx, { platform }): Promise<RunPlatform | null> => {
    const p = await platformRow(ctx.db, platform);
    if (!p) return null;
    const now = Date.now();
    // A refused token and an asked-for silence stop every call; the donor
    // limit stops only new configs (applyPlan).
    const silent = (p.pause?.code === 'auth' && pauseNow(p, now)) || (p.remoteAfter ?? 0) > now;
    return {
      token: silent ? null : (p.token ?? null),
      full: pauseNow(p, now) && p.pause!.code === 'quota',
      adsUrl: p.adsUrl ?? '',
      healthDue: now - (p.lastHealthAt ?? 0) >= CHECK_EVERY_MS,
    };
  },
});

/** The rows of some states whose next try is due, oldest first. */
export const dueRows = internalQuery({
  args: {
    platform: platformValidator,
    states: v.array(
      v.union(
        v.literal('issuing'),
        v.literal('submitting'),
        v.literal('live'),
        v.literal('withdrawing'),
      ),
    ),
  },
  handler: async (ctx, { platform, states }): Promise<Row[]> => {
    const now = Date.now();
    return (await rowsIn(ctx.db, platform, states))
      .filter((r) => (r.retryAfter ?? 0) <= now)
      .sort((a, b) => a._creationTime - b._creationTime);
  },
});

/** What changes a donated link: the node's delivery token, the node's name and the advert. */
async function renderTokenOf(
  ctx: Parameters<typeof renderContextOf>[0],
  row: Row,
  nodeName: string,
  adsUrl: string,
): Promise<string> {
  const { token } = await renderContextOf(ctx, row.backendServerId, nodeName);
  return [token ?? '-', nodeName, adsUrl].join('|');
}

/** The live configs whose link may have changed: the token moved, or an hour passed. */
export const liveToCheck = internalQuery({
  args: { platform: platformValidator },
  handler: async (ctx, { platform }): Promise<Row[]> => {
    const now = Date.now();
    const adsUrl = (await platformRow(ctx.db, platform))?.adsUrl ?? '';
    const tokens = new Map<string, Promise<string>>();
    const out: Row[] = [];
    for (const row of await rowsIn(ctx.db, platform, ['live'])) {
      if ((row.retryAfter ?? 0) > now) continue;
      const intent = await ctx.db.get(row.nodeIntentId);
      if (!intent) continue;
      let token = tokens.get(row.nodeIntentId);
      if (!token)
        tokens.set(row.nodeIntentId, (token = renderTokenOf(ctx, row, intent.name, adsUrl)));
      if (
        row.linkHash === undefined ||
        row.renderToken !== (await token) ||
        now - (row.renderedAt ?? 0) >= CHECK_EVERY_MS
      )
        out.push(row);
    }
    // The longest without a fresh link first: a round cut short never skips the same ones.
    return out.sort((a, b) => (a.renderedAt ?? 0) - (b.renderedAt ?? 0));
  },
});

type RenderPlan =
  | { ok: false; problem: DonationProblem }
  | { ok: true; nodeName: string; token: string; decision: SubscriptionRenderDecision };

/** How this config's body must be rendered now, judged like a member's but for the open lane only. */
export const renderPlan = internalQuery({
  args: { id: v.id('donatedConfigs') },
  handler: async (ctx, { id }): Promise<RenderPlan> => {
    const row = await ctx.db.get(id);
    const intent = row ? await ctx.db.get(row.nodeIntentId) : null;
    if (!row || !intent) return { ok: false, problem: 'node_closed' };
    const place = await donationPlaceOf(ctx, intent, await ctx.db.get(row.backendServerId));
    if (place.reason !== null) return { ok: false, problem: 'node_closed' };
    const platform = row.platform as DonationPlatformId;
    const adsUrl = (await platformRow(ctx.db, platform))?.adsUrl ?? '';
    const decision = await decideForSubject(
      ctx,
      {
        key: {
          backend: row.backend,
          backendPlacement: place.groupUuid ?? undefined,
          backendServerId: row.backendServerId,
        },
        renderKey: row.renderKey,
        // Whatever the tier: the platform hands the config to anyone, so it may
        // only name addresses anyone may be handed (lib/edges/lanes.ts).
        lane: async () => 'open',
        // No country's own addresses either, for the same reason; the ones
        // blocked where the platform's users are go last.
        storedCountry: async () => ({
          storedEdgeCountry: null,
          storedAvoidBlockedIn: [...DONATION_ADAPTERS[platform].audienceCountries],
        }),
      },
      // FCP cannot tell which app reads it: the plainest rule, never VLESS Encryption.
      { family: 'other', node: intent.name, encryptionCap: 'plain' },
    );
    return {
      ok: true,
      nodeName: intent.name,
      token: await renderTokenOf(ctx, row, intent.name, adsUrl),
      decision,
    };
  },
});

export const noteIssueStarted = internalMutation({
  args: { id: v.id('donatedConfigs') },
  handler: async (ctx, { id }): Promise<boolean> => {
    const row = await ctx.db.get(id);
    if (row?.state !== 'issuing') return false;
    await ctx.db.patch(id, { issueStartedAt: Date.now(), updatedAt: Date.now() });
    return true;
  },
});

/** The backend user exists. A row withdrawn meanwhile keeps its state and learns what to delete. */
export const markIssued = internalMutation({
  args: {
    id: v.id('donatedConfigs'),
    backendUserId: v.string(),
    backendShortId: v.string(),
    subscriptionUrl: v.string(),
  },
  handler: async (ctx, { id, ...issued }): Promise<null> => {
    const row = await ctx.db.get(id);
    if (!row) return null;
    await ctx.db.patch(id, {
      ...issued,
      ...(row.state === 'issuing'
        ? { state: 'submitting' as const, problem: undefined, attempts: 0, retryAfter: undefined }
        : {}),
      updatedAt: Date.now(),
    });
    return null;
  },
});

/** The backend refused the user outright: nothing was made. */
export const markIssueRefused = internalMutation({
  args: { id: v.id('donatedConfigs') },
  handler: async (ctx, { id }): Promise<null> => {
    const row = await ctx.db.get(id);
    if (!row || row.backendUserId) return null;
    await ctx.db.patch(id, {
      state: 'failed',
      problem: 'issue_refused',
      withdrawReason: 'refused',
      updatedAt: Date.now(),
    });
    return null;
  },
});

export const notePosting = internalMutation({
  args: { id: v.id('donatedConfigs'), started: v.boolean() },
  handler: async (ctx, { id, started }): Promise<boolean> => {
    const row = await ctx.db.get(id);
    if (row?.state !== 'submitting') return false;
    await ctx.db.patch(id, {
      postStartedAt: started ? Date.now() : undefined,
      updatedAt: Date.now(),
    });
    return true;
  },
});

export const markLive = internalMutation({
  args: {
    id: v.id('donatedConfigs'),
    ref: refValidator,
    /** Absent for one found on the platform: what link it holds is not known. */
    linkHash: v.optional(v.string()),
    renderToken: v.optional(v.string()),
  },
  handler: async (ctx, { id, ref, linkHash, renderToken }): Promise<null> => {
    const row = await ctx.db.get(id);
    if (!row) return null;
    const now = Date.now();
    await ctx.db.patch(id, {
      remoteId: ref.id ?? undefined,
      remoteHash: ref.hash ?? undefined,
      submittedAt: row.submittedAt ?? now,
      updatedAt: now,
    });
    // Withdrawn while the answer was on its way: only what to remove is learned.
    if (row.state !== 'submitting') return null;
    await ctx.db.patch(id, {
      state: 'live',
      postStartedAt: undefined,
      linkHash,
      renderToken,
      renderedAt: linkHash ? now : undefined,
      problem: undefined,
      attempts: 0,
      retryAfter: undefined,
    });
    await writeAuditLog(ctx, {
      actorType: 'system',
      action: 'config_donation.donated',
      targetType: 'donated_config',
      targetId: id,
      payload: { platform: row.platform },
    });
    return null;
  },
});

/** The platform holds this link now (sent, or already the same). */
export const noteRendered = internalMutation({
  args: {
    id: v.id('donatedConfigs'),
    linkHash: v.string(),
    renderToken: v.string(),
    ref: v.optional(refValidator),
  },
  handler: async (ctx, { id, linkHash, renderToken, ref }): Promise<null> => {
    const row = await ctx.db.get(id);
    if (row?.state !== 'live') return null;
    await ctx.db.patch(id, {
      linkHash,
      renderToken,
      renderedAt: Date.now(),
      ...(ref ? { remoteId: ref.id ?? undefined, remoteHash: ref.hash ?? undefined } : {}),
      problem: undefined,
      attempts: 0,
      retryAfter: undefined,
      updatedAt: Date.now(),
    });
    return null;
  },
});

/** Something kept a config from moving on: say what, and wait longer each time. */
export const noteProblem = internalMutation({
  args: { id: v.id('donatedConfigs'), problem: problemValidator },
  handler: async (ctx, { id, problem }): Promise<null> => {
    const row = await ctx.db.get(id);
    if (!row || row.state === 'done' || row.state === 'failed') return null;
    const attempts = row.attempts + 1;
    await ctx.db.patch(id, {
      problem,
      attempts,
      // A live one is tried again sooner: its old address may be going away.
      // Never at once, or the same failures would fill every round.
      retryAfter:
        Date.now() +
        (row.state === 'live'
          ? Math.min(backoffMs(attempts) / 2, LIVE_RETRY_MAX_MS)
          : backoffMs(attempts)),
      updatedAt: Date.now(),
    });
    return null;
  },
});

export const refuse = internalMutation({
  args: { id: v.id('donatedConfigs'), reason: v.union(v.literal('refused'), v.literal('dropped')) },
  handler: async (ctx, { id, reason }): Promise<null> => {
    const row = await ctx.db.get(id);
    if (row) await startWithdrawal(ctx, row, reason);
    return null;
  },
});

export const settleWithdrawal = internalMutation({
  args: { id: v.id('donatedConfigs'), remoteGone: v.boolean(), backendGone: v.boolean() },
  handler: async (ctx, { id, remoteGone, backendGone }): Promise<null> => {
    const row = await ctx.db.get(id);
    if (row?.state !== 'withdrawing') return null;
    const now = Date.now();
    if (backendGone && !row.backendGone && row.backendUserId)
      await bumpServerKeyCount(ctx, row.backendServerId, -1);
    const attempts = row.attempts + 1;
    // The key is what matters: once it is gone the platform's entry is a dead
    // link its own tests drop, so FCP does not chase it forever.
    const gaveUp = backendGone && !remoteGone && attempts >= REMOTE_REMOVE_ATTEMPTS;
    if ((remoteGone && backendGone) || gaveUp) {
      await ctx.db.patch(id, {
        state: 'done',
        remoteGone,
        backendGone,
        problem: gaveUp ? 'remote_left' : undefined,
        subscriptionUrl: undefined,
        backendShortId: undefined,
        attempts,
        retryAfter: undefined,
        updatedAt: now,
      });
      await writeAuditLog(ctx, {
        actorType: 'system',
        action: 'config_donation.withdrawn',
        targetType: 'donated_config',
        targetId: id,
        payload: { platform: row.platform, reason: row.withdrawReason, remoteLeft: gaveUp },
      });
      return null;
    }
    await ctx.db.patch(id, {
      remoteGone,
      backendGone,
      problem: backendGone ? 'platform_unreachable' : 'backend_unreachable',
      attempts,
      retryAfter: now + backoffMs(attempts),
      updatedAt: now,
    });
    return null;
  },
});

/** The platform refused a call in a way that concerns every config. */
export const notePlatform = internalMutation({
  args: {
    platform: platformValidator,
    pause: v.optional(v.union(v.literal('auth'), v.literal('quota'))),
    waitMs: v.optional(v.number()),
  },
  handler: async (ctx, { platform, pause, waitMs }): Promise<null> => {
    const p = await platformRow(ctx.db, platform);
    if (!p) return null;
    const now = Date.now();
    if (waitMs !== undefined) await ctx.db.patch(p._id, { remoteAfter: now + waitMs });
    if (!pause || (pauseNow(p, now) && p.pause!.code === pause)) return null;
    await ctx.db.patch(p._id, {
      pause: { code: pause, ...(pause === 'quota' ? { until: now + QUOTA_PAUSE_MS } : {}) },
      updatedAt: now,
    });
    await writeAuditLog(ctx, {
      actorType: 'system',
      action: 'config_donation.paused',
      targetType: 'donation_platform',
      targetId: platform,
      payload: { platform, code: pause },
    });
    return null;
  },
});

/** What the platform says about every live config, from its own list. */
export const recordHealth = internalMutation({
  args: {
    platform: platformValidator,
    configs: v.array(
      v.object({
        id: v.union(v.string(), v.null()),
        hash: v.union(v.string(), v.null()),
        alias: v.union(v.string(), v.null()),
        active: v.boolean(),
        healthPercent: v.union(v.number(), v.null()),
        deliveries: v.union(v.number(), v.null()),
        tested: v.boolean(),
      }),
    ),
  },
  handler: async (ctx, { platform, configs }): Promise<null> => {
    const p = await platformRow(ctx.db, platform);
    if (!p) return null;
    const now = Date.now();
    const byAlias = new Map(configs.filter((c) => c.alias).map((c) => [c.alias!, c]));
    for (const row of await rowsIn(ctx.db, platform, ['live'])) {
      const c = byAlias.get(row.alias);
      // Once an hour at most, however often an admin asks for a check.
      const counts =
        now - (row.submittedAt ?? now) >= SETTLE_MS &&
        now - (row.inactiveAt ?? 0) >= CHECK_EVERY_MS - CHECK_SLACK_MS;
      const active = c?.active ?? false;
      await ctx.db.patch(row._id, {
        active,
        tested: c?.tested ?? row.tested ?? false,
        ...(active && c?.tested ? { passed: true } : {}),
        healthPercent: c?.healthPercent ?? undefined,
        deliveries: c?.deliveries ?? row.deliveries,
        ...(c?.id ? { remoteId: c.id } : {}),
        ...(c?.hash ? { remoteHash: c.hash } : {}),
        ...(active
          ? { inactiveChecks: 0, inactiveAt: undefined }
          : counts
            ? { inactiveChecks: row.inactiveChecks + 1, inactiveAt: now }
            : {}),
        updatedAt: now,
      });
    }
    await ctx.db.patch(p._id, { lastHealthAt: now });
    return null;
  },
});

/** The live configs whose traffic is due a look, with the limits their tier has now. */
export const usageToCheck = internalQuery({
  args: { platform: platformValidator },
  handler: async (ctx, { platform }) => {
    const p = await platformRow(ctx.db, platform);
    const tier = p?.tierId ? await ctx.db.get(p.tierId) : null;
    const now = Date.now();
    return (await rowsIn(ctx.db, platform, ['live']))
      .filter((r) => now - (r.usageAt ?? 0) >= CHECK_EVERY_MS && r.backendUserId)
      .map((r) => {
        const limits = tier
          ? {
              tierId: tier._id,
              trafficLimitBytes: resolveTrafficLimitBytes(tier, 0),
              trafficStrategy: tier.trafficStrategy,
            }
          : null;
        const moved =
          !!limits &&
          (limits.trafficLimitBytes !== r.trafficLimitBytes ||
            limits.trafficStrategy !== r.trafficStrategy ||
            limits.tierId !== r.tierId);
        return {
          id: r._id,
          backend: r.backend,
          backendServerId: r.backendServerId,
          backendUserId: r.backendUserId!,
          limits: moved ? limits : null,
        };
      });
  },
});

/** What a key used could not be read: it waits its hour like the others. */
export const noteUsageUnread = internalMutation({
  args: { id: v.id('donatedConfigs') },
  handler: async (ctx, { id }): Promise<null> => {
    if (await ctx.db.get(id)) await ctx.db.patch(id, { usageAt: Date.now() });
    return null;
  },
});

export const recordUsage = internalMutation({
  args: {
    id: v.id('donatedConfigs'),
    usedBytes: v.number(),
    outOfTraffic: v.boolean(),
    limits: v.optional(
      v.object({
        tierId: v.id('tiers'),
        trafficLimitBytes: v.union(v.number(), v.null()),
        trafficStrategy: v.union(
          v.literal('NO_RESET'),
          v.literal('DAY'),
          v.literal('WEEK'),
          v.literal('MONTH'),
        ),
      }),
    ),
  },
  handler: async (ctx, { id, usedBytes, outOfTraffic, limits }): Promise<null> => {
    const row = await ctx.db.get(id);
    if (row?.state !== 'live') return null;
    await ctx.db.patch(id, {
      usedBytes,
      outOfTraffic,
      // The cap refilled: the platform gets its two checks to see it work again.
      ...(row.outOfTraffic && !outOfTraffic ? { inactiveChecks: 0 } : {}),
      ...(limits ?? {}),
      usageAt: Date.now(),
      updatedAt: Date.now(),
    });
    return null;
  },
});

/**
 * Decide and write down what comes next (lib/configDonations/plan.ts), in one
 * transaction with the rows it counted. `seeds`: random strings from the
 * action, one per config that could be made.
 */
export const applyPlan = internalMutation({
  args: { platform: platformValidator, seeds: v.array(v.string()) },
  handler: async (ctx, { platform, seeds }): Promise<{ made: number; withdrawn: number }> => {
    const p = await platformRow(ctx.db, platform);
    if (!p) return { made: 0, withdrawn: 0 };
    const now = Date.now();
    const tier = p.tierId ? await ctx.db.get(p.tierId) : null;
    const nodes: { id: string; usable: boolean; groupUuid: string | null }[] = [];
    const intents = new Map<string, Doc<'panelNodeIntents'>>();
    for (const id of p.nodeIntentIds) {
      const intent = await ctx.db.get(id);
      if (!intent) continue;
      const server = await ctx.db.get(intent.backendServerId);
      const place = await donationPlaceOf(ctx, intent, server);
      intents.set(id, intent);
      nodes.push({
        id,
        groupUuid: place.groupUuid,
        usable: place.reason === null && !!server && serverAllowsTier(server, p.tierId),
      });
    }
    const rows = await rowsIn(ctx.db, platform, [...OPEN_STATES, 'done', 'failed']);
    const today = dayOf(now);
    const madeToday = p.made?.day === today ? p.made.count : 0;
    const plan = planDonations({
      open: p.enabled && !!p.token && !!p.adsUrl && !!tier?.isActive && !pauseNow(p, now),
      target: p.target,
      budget: Math.min(p.dailyLimit - madeToday, seeds.length),
      nodes,
      resumedAt: p.resumedAt ?? 0,
      rows: rows.map((r): PlanRow => ({
        id: r._id,
        nodeId: r.nodeIntentId,
        state: r.state,
        createdAt: r._creationTime,
        inactiveChecks: r.inactiveChecks,
        outOfTraffic: r.outOfTraffic ?? false,
        refills: r.trafficStrategy !== 'NO_RESET',
        passed: r.passed ?? false,
        withdrawReason: r.withdrawReason as DonationWithdrawReason | undefined,
        deliveries: r.deliveries ?? 0,
      })),
    });
    const siteName = await resolveSubscriptionSiteName(ctx.db);
    const byId = new Map(rows.map((r) => [r._id as string, r]));
    for (const w of plan.withdraw) await startWithdrawal(ctx, byId.get(w.id)!, w.reason);
    for (const [i, nodeId] of plan.create.entries()) {
      const intent = intents.get(nodeId)!;
      const seed = seeds[i]!;
      await ctx.db.insert('donatedConfigs', {
        platform,
        nodeIntentId: intent._id,
        backendServerId: intent.backendServerId,
        backend: 'remnawave',
        tierId: tier!._id,
        trafficLimitBytes: resolveTrafficLimitBytes(tier!, 0),
        trafficStrategy: tier!.trafficStrategy,
        username: boundedUsername('fcp-donated-', intent.name, seed.slice(0, 8)),
        alias: `${siteName} ${seed.slice(8, 16).toUpperCase()}`,
        renderKey: seed.slice(16),
        state: 'issuing',
        inactiveChecks: 0,
        attempts: 0,
        updatedAt: now,
      });
    }
    const held = plan.heldNodeIds;
    const heldMoved = JSON.stringify(held) !== JSON.stringify(p.heldNodeIds ?? []);
    if (plan.create.length > 0 || heldMoved)
      await ctx.db.patch(p._id, {
        ...(plan.create.length > 0
          ? { made: { day: today, count: madeToday + plan.create.length } }
          : {}),
        heldNodeIds: held.length > 0 ? held : undefined,
      });
    // The oldest ended rows leave; a run clears more than a day can add.
    for (const state of ['done', 'failed'] as const)
      for (const r of await ctx.db
        .query('donatedConfigs')
        .withIndex('by_state_updated', (q) =>
          q.eq('state', state).lt('updatedAt', now - ENDED_KEEP_MS),
        )
        .take(50))
        await ctx.db.delete(r._id);
    return { made: plan.create.length, withdrawn: plan.withdraw.length };
  },
});

// --- one run --------------------------------------------------------------------------------------

type Remote<T> = { ok: true; value: T } | { ok: false; code: DonationErrorCode | 'skipped' };

/** The platform for one run: it stops asking once the platform said to, or stopped answering. */
class RemotePlatform {
  private silent = 0;
  constructor(
    /** It takes nothing new from this donor for now; what it holds can still be changed. */
    public full: boolean,
    private readonly ctx: ActionCtx,
    private readonly platform: DonationPlatformId,
    private client: DonationClient | null,
  ) {}

  async call<T>(fn: (c: DonationClient) => Promise<T>): Promise<Remote<T>> {
    if (!this.client) return { ok: false, code: 'skipped' };
    try {
      const value = await fn(this.client);
      this.silent = 0;
      return { ok: true, value };
    } catch (err) {
      const code = err instanceof DonationError ? err.code : 'unreachable';
      if (code === 'auth' || code === 'quota')
        await this.ctx.runMutation(internal.configDonations.notePlatform, {
          platform: this.platform,
          pause: code,
        });
      if (code === 'rate_limited')
        await this.ctx.runMutation(internal.configDonations.notePlatform, {
          platform: this.platform,
          waitMs: (err as DonationError).retryAfterMs ?? MIN,
        });
      if (code === 'quota') this.full = true;
      if (code === 'unreachable') this.silent++;
      if (code === 'auth' || code === 'rate_limited' || this.silent >= UNREACHABLE_STOP)
        this.client = null;
      return { ok: false, code };
    }
  }
}

/** Whether a failed call still got an answer: an error status is one, about that key alone. */
function wasAnswered(err: unknown): boolean {
  if (err instanceof ConvexError) return true;
  const meta = (err as { meta?: { status?: unknown } } | null)?.meta;
  return typeof meta?.status === 'number';
}

/** Which backends stopped answering in this run: their other configs wait for the next one. */
class BackendAnswers {
  private readonly misses = new Map<string, number>();
  silent(id: Id<'backendServers'>): boolean {
    return (this.misses.get(id) ?? 0) >= BACKEND_SILENT_AFTER;
  }
  note(id: Id<'backendServers'>, answered: boolean): void {
    this.misses.set(id, answered ? 0 : (this.misses.get(id) ?? 0) + 1);
  }
}

interface Run {
  ctx: ActionCtx;
  platform: DonationPlatformId;
  remote: RemotePlatform;
  backends: BackendAnswers;
  adsUrl: string;
  deadline: number;
}

const problemOf: Record<DonationErrorCode | 'skipped', DonationProblem> = {
  auth: 'platform_auth',
  quota: 'platform_quota',
  rate_limited: 'platform_unreachable',
  duplicate: 'platform_refused',
  rejected: 'platform_refused',
  not_found: 'platform_refused',
  unreachable: 'platform_unreachable',
  skipped: 'platform_unreachable',
};

type Rendered =
  | { ok: false; problem: DonationProblem }
  | { ok: true; link: string; linkHash: string; token: string };

/** The one link this config is now, rendered as a member's body would be. */
async function renderLink(run: Run, row: Row): Promise<Rendered> {
  const { ctx, platform } = run;
  const plan = await ctx.runQuery(internal.configDonations.renderPlan, { id: row._id });
  if (!plan.ok) return plan;
  if (plan.decision.kind === 'unavailable') return { ok: false, problem: 'node_closed' };
  if (!row.backendShortId || !row.subscriptionUrl) return { ok: false, problem: 'issue_unknown' };
  if (run.backends.silent(row.backendServerId))
    return { ok: false, problem: 'backend_unreachable' };
  let body: string;
  try {
    const fetched = await fetchSubscriptionContentIn(ctx, {
      backend: row.backend,
      backendServerId: row.backendServerId,
      backendShortId: row.backendShortId,
      subscriptionUrl: row.subscriptionUrl,
      pinNode: plan.nodeName,
    });
    run.backends.note(row.backendServerId, true);
    body = fetched.content;
    // The backend's stand-in for a key that serves nothing: its cap is used up.
    if (placeholderBody(body)) return { ok: false, problem: 'out_of_traffic' };
    // Another node's entries are not this config's, whatever they are.
    if (fetched.pinnedNode !== plan.nodeName) return { ok: false, problem: 'render_failed' };
  } catch (err) {
    run.backends.note(row.backendServerId, wasAnswered(err));
    return { ok: false, problem: 'backend_unreachable' };
  }
  if (plan.decision.kind === 'render') {
    const rctx = plan.decision.context;
    const out = applyEdgeRender({ ...rctx, deliveryStyle: 'single-key' }, body, row.renderKey, {
      now: Date.now(),
      where: rctx.storedWhere,
      avoidBlockedIn: rctx.storedAvoidBlockedIn,
    });
    if (out.delivery.kind !== 'serve') return { ok: false, problem: 'render_failed' };
    body = out.body;
  }
  const link = donatedLink(body, DONATION_ADAPTERS[platform].linkSchemes, row.alias);
  if (!link) return { ok: false, problem: 'render_failed' };
  return {
    ok: true,
    link,
    linkHash: await sha256Hex(`${link}\n${run.adsUrl}`),
    token: plan.token,
  };
}

const problem = (run: Run, row: Row, p: DonationProblem) =>
  run.ctx.runMutation(internal.configDonations.noteProblem, { id: row._id, problem: p });

/** Make the backend user, or find the one an attempt without an answer made. */
async function issueOne(run: Run, row: Row): Promise<void> {
  const { ctx, backends } = run;
  if (backends.silent(row.backendServerId)) {
    await problem(run, row, 'backend_unreachable');
    return;
  }
  if (row.issueStartedAt !== undefined) {
    try {
      const found = await ctx.runAction(internal.backends.findUserByUsername, {
        backendServerId: row.backendServerId,
        username: row.username,
      });
      if (found) {
        await ctx.runMutation(internal.configDonations.markIssued, {
          id: row._id,
          backendUserId: found.backendUserId,
          backendShortId: found.backendShortId,
          subscriptionUrl: found.subscriptionUrl,
        });
        return;
      }
    } catch {
      backends.note(row.backendServerId, false);
      await problem(run, row, 'issue_unknown');
      return;
    }
  }
  const plan = await ctx.runQuery(internal.configDonations.issuePlace, { id: row._id });
  if (!plan) {
    await problem(run, row, 'node_closed');
    return;
  }
  if (!(await ctx.runMutation(internal.configDonations.noteIssueStarted, { id: row._id }))) return;
  let issued;
  try {
    issued = await ctx.runAction(internal.backends.issueUser, {
      backend: row.backend,
      pinServerId: row.backendServerId,
      tierId: row.tierId,
      spec: {
        username: row.username,
        trafficLimitBytes: row.trafficLimitBytes,
        trafficLimitStrategy: row.trafficStrategy,
        expireAt: farFutureExpiryIso(),
        // One link for many people: never a device limit.
        hwidDeviceLimit: null,
        tag: DONATED_TAG,
        description: 'FCP donated config (automated)',
        placement: plan.groupUuid,
      },
    });
  } catch (err) {
    // A typed refusal proves nothing was made; anything else may have landed.
    if (err instanceof ConvexError)
      await ctx.runMutation(internal.configDonations.markIssueRefused, { id: row._id });
    else {
      backends.note(row.backendServerId, false);
      await problem(run, row, 'issue_unknown');
    }
    return;
  }
  await ctx.runMutation(internal.configDonations.markIssued, {
    id: row._id,
    backendUserId: issued.backendUserId,
    backendShortId: issued.backendShortId,
    subscriptionUrl: issued.subscriptionUrl,
  });
}

/** The group a config still being made goes into; null when its node takes none now. */
export const issuePlace = internalQuery({
  args: { id: v.id('donatedConfigs') },
  handler: async (ctx, { id }): Promise<{ groupUuid: string } | null> => {
    const row = await ctx.db.get(id);
    const intent = row ? await ctx.db.get(row.nodeIntentId) : null;
    if (!row || !intent) return null;
    const place = await donationPlaceOf(ctx, intent, await ctx.db.get(row.backendServerId));
    return place.reason === null && place.groupUuid ? { groupUuid: place.groupUuid } : null;
  },
});

/** Give the platform a config it does not hold yet, or find the one it took without answering. */
async function submitOne(run: Run, row: Row): Promise<void> {
  const { ctx, remote } = run;
  const adopt = async (): Promise<'live' | 'none' | 'unknown'> => {
    const found = await remote.call((c) => c.findByAlias(row.alias));
    if (!found.ok) return 'unknown';
    if (!found.value) return 'none';
    const { id, hash } = found.value;
    await ctx.runMutation(internal.configDonations.markLive, { id: row._id, ref: { id, hash } });
    return 'live';
  };
  if (row.postStartedAt !== undefined) {
    const got = await adopt();
    if (got === 'live') return;
    if (got === 'unknown') {
      await problem(run, row, 'platform_unreachable');
      return;
    }
  }
  // Made before the platform's limit was hit: it waits its turn.
  if (remote.full) return;
  const out = await renderLink(run, row);
  if (!out.ok) {
    await problem(run, row, out.problem);
    return;
  }
  if (
    !(await ctx.runMutation(internal.configDonations.notePosting, { id: row._id, started: true }))
  )
    return;
  const res = await remote.call((c) => c.create({ link: out.link, adsUrl: run.adsUrl }));
  if (res.ok) {
    await ctx.runMutation(internal.configDonations.markLive, {
      id: row._id,
      ref: res.value,
      linkHash: out.linkHash,
      renderToken: out.token,
    });
    return;
  }
  // No answer: it may have landed, so the next try looks before it posts.
  if (res.code !== 'unreachable')
    await ctx.runMutation(internal.configDonations.notePosting, { id: row._id, started: false });
  if (res.code === 'duplicate' && (await adopt()) !== 'none') return;
  if (res.code === 'duplicate' || res.code === 'rejected')
    await ctx.runMutation(internal.configDonations.refuse, { id: row._id, reason: 'refused' });
  else await problem(run, row, problemOf[res.code]);
}

/** Bring the platform's copy up to date when the link moved. */
async function syncOne(run: Run, row: Row): Promise<void> {
  const { ctx, remote } = run;
  const out = await renderLink(run, row);
  if (!out.ok) {
    // The platform keeps the last link that worked.
    await problem(run, row, out.problem);
    return;
  }
  let ref: RemoteRef | undefined;
  if (out.linkHash !== row.linkHash) {
    const held = { id: row.remoteId ?? null, hash: row.remoteHash ?? null };
    const res = await remote.call((c) => c.update(held, { link: out.link, adsUrl: run.adsUrl }));
    if (!res.ok) {
      if (res.code === 'not_found' || res.code === 'rejected' || res.code === 'duplicate')
        await ctx.runMutation(internal.configDonations.refuse, {
          id: row._id,
          reason: res.code === 'not_found' ? 'dropped' : 'refused',
        });
      else await problem(run, row, problemOf[res.code]);
      return;
    }
    ref = res.value;
  }
  await ctx.runMutation(internal.configDonations.noteRendered, {
    id: row._id,
    linkHash: out.linkHash,
    renderToken: out.token,
    ...(ref ? { ref } : {}),
  });
}

/** Take the entry off the platform and the key off the backend, each as far as it goes. */
async function withdrawOne(run: Run, row: Row): Promise<void> {
  const { ctx, remote } = run;
  let remoteGone = row.remoteGone === true;
  if (!remoteGone) {
    let ref: RemoteRef | null = { id: row.remoteId ?? null, hash: row.remoteHash ?? null };
    if (!ref.id && !ref.hash) {
      // Never sent, or sent without an answer: then the platform is asked.
      if (row.postStartedAt === undefined) {
        ref = null;
        remoteGone = true;
      } else {
        const found = await remote.call((c) => c.findByAlias(row.alias));
        if (found.ok && !found.value) remoteGone = true;
        ref = found.ok ? found.value : null;
      }
    }
    if (ref) {
      const target = ref;
      remoteGone = (await remote.call((c) => c.remove(target))).ok;
    }
  }
  // The key goes now whatever the platform said: that is what ends access.
  let backendGone = row.backendGone === true;
  if (!backendGone && !run.backends.silent(row.backendServerId)) {
    try {
      let userId = row.backendUserId ?? null;
      if (!userId && row.issueStartedAt !== undefined)
        userId =
          (
            await ctx.runAction(internal.backends.findUserByUsername, {
              backendServerId: row.backendServerId,
              username: row.username,
            })
          )?.backendUserId ?? null;
      if (userId)
        await ctx.runAction(internal.backends.deleteUser, {
          backend: row.backend,
          backendUserId: userId,
          backendServerId: row.backendServerId,
        });
      backendGone = true;
    } catch {
      run.backends.note(row.backendServerId, false);
      console.warn('[configDonations] could not delete a donated key on its backend; will retry');
    }
  }
  await ctx.runMutation(internal.configDonations.settleWithdrawal, {
    id: row._id,
    remoteGone,
    backendGone,
  });
}

/** Read what each key used, and give it its tier's limits when those moved. */
async function checkUsage(run: Run): Promise<void> {
  const { ctx, platform } = run;
  const due = await ctx.runQuery(internal.configDonations.usageToCheck, { platform });
  await inLanes(
    due,
    LANES,
    async ({ id, limits, ...key }) => {
      if (run.backends.silent(key.backendServerId)) return;
      let state;
      try {
        if (limits)
          await ctx.runAction(internal.backends.updateUser, {
            ...key,
            patch: {
              trafficLimitBytes: limits.trafficLimitBytes,
              trafficLimitStrategy: limits.trafficStrategy,
            },
          });
        state = await ctx.runAction(internal.backends.getUser, key);
      } catch {
        // Looked at again in an hour, so a key that keeps failing never keeps
        // the others from their turn.
        run.backends.note(key.backendServerId, false);
        await ctx.runMutation(internal.configDonations.noteUsageUnread, { id });
        return;
      }
      run.backends.note(key.backendServerId, true);
      await ctx.runMutation(internal.configDonations.recordUsage, {
        id,
        usedBytes: state.usedTrafficBytes,
        outOfTraffic: state.status === 'limited',
        ...(limits ? { limits } : {}),
      });
    },
    stageEnd(run),
  );
}

/** When the work starting now must stop. */
const stageEnd = (run: Run) => Math.min(run.deadline, Date.now() + STAGE_SHARE_MS);

/** Each row in turn until this work's share of the run is up; whether any are left. */
async function eachDue(
  run: Run,
  rows: readonly Row[],
  work: (run: Run, row: Row) => Promise<void>,
): Promise<boolean> {
  const end = stageEnd(run);
  for (const row of rows) {
    if (Date.now() >= end) return true;
    await work(run, row);
  }
  return false;
}

async function withdrawDue(run: Run): Promise<boolean> {
  const rows = await run.ctx.runQuery(internal.configDonations.dueRows, {
    platform: run.platform,
    states: ['withdrawing'],
  });
  return eachDue(run, rows, withdrawOne);
}

/** Write down what comes next, and take back what is no longer wanted. Whether any of that is left. */
async function decideAndWithdraw(run: Run): Promise<boolean> {
  await run.ctx.runMutation(internal.configDonations.applyPlan, {
    platform: run.platform,
    seeds: Array.from({ length: DONATION_MAX_DAILY }, () => randomHex(40)),
  });
  return withdrawDue(run);
}

/** One run for one platform. Returns whether work is left that could not wait for the next tick. */
async function runPlatform(ctx: ActionCtx, platform: DonationPlatformId): Promise<boolean> {
  const c = await ctx.runQuery(internal.configDonations.runContext, { platform });
  if (!c) return false;
  const run: Run = {
    ctx,
    platform,
    adsUrl: c.adsUrl,
    remote: new RemotePlatform(
      c.full,
      ctx,
      platform,
      c.token ? DONATION_ADAPTERS[platform].client(c.token) : null,
    ),
    backends: new BackendAnswers(),
    deadline: Date.now() + RUN_BUDGET_MS,
  };
  // What to keep is decided first: a lowered number or a node taken off the
  // list must not wait behind work that may be stuck.
  let more = await decideAndWithdraw(run);
  const live = await ctx.runQuery(internal.configDonations.liveToCheck, { platform });
  more = (await eachDue(run, live, syncOne)) || more;
  await checkUsage(run);
  if (c.healthDue) {
    const list = await run.remote.call((client): Promise<RemoteConfig[]> => client.list());
    if (list.ok) {
      await ctx.runMutation(internal.configDonations.recordHealth, {
        platform,
        configs: list.value,
      });
      // What the platform just said may call for replacements.
      more = (await decideAndWithdraw(run)) || more;
    }
  }
  for (const [state, work] of [
    ['issuing', issueOne],
    ['submitting', submitOne],
  ] as const) {
    const rows = await ctx.runQuery(internal.configDonations.dueRows, {
      platform,
      states: [state],
    });
    more = (await eachDue(run, rows, work)) || more;
  }
  return more;
}

async function claimAndRun(ctx: ActionCtx, platform: DonationPlatformId): Promise<void> {
  const runId = randomHex(8);
  if (!(await ctx.runMutation(internal.configDonations.claimRun, { platform, runId }))) return;
  let more = false;
  try {
    more = await runPlatform(ctx, platform);
  } finally {
    await ctx.runMutation(internal.configDonations.endRun, { platform, runId, more });
  }
}

export const run = internalAction({
  args: { platform: platformValidator },
  handler: async (ctx, { platform }): Promise<null> => {
    await claimAndRun(ctx, platform);
    return null;
  },
});

/** The cron: every platform an admin ever set up (a switched-off one still withdraws and updates). */
export const cronRun = internalAction({
  args: {},
  handler: (ctx): Promise<null> =>
    runWithCronOutcome(ctx, 'config-donations', async () => {
      for (const platform of DONATION_PLATFORM_IDS) await claimAndRun(ctx, platform);
      return null;
    }),
});
