/**
 * The node-local DNS resolver (docs/servers.md "The node-local DNS
 * resolver"): members' DNS and Freedom's own lookups are answered by the
 * resolver the node role runs on each node's loopback (unbound on
 * 127.0.0.1:53), never by a resolver the member or FCP picked. Per backend:
 *
 *   off -> active: refused until every node on the backend's profile reported
 *     the resolver ready (`panelNodeIntents.nodeResolver`) at its current
 *     machine revision. There is no acknowledgement for a node no role runs
 *     (adopted, or not enrolled): a node without a resolver would answer no
 *     DNS at all, so such a node is handed to the role first. Then the
 *     backend's profile gets FCP's resolver block (lib/backend/resolverRoute.ts)
 *     through the backend-write ledger.
 *   active -> off: where the templates may have named the placeholder (the
 *     block was on the profile), the backend first DRAINS for
 *     `RESOLVER_DRAIN_MS`: the templates go back to the configured resolver at
 *     once, and the block stays, so apps still on a config that names the
 *     placeholder keep their DNS until they refresh. Then the block is
 *     stripped. `immediately` strips it now.
 *
 * The templates (convex/templateDns.ts `templateDnsFor`) name the placeholder
 * only while the backend is active AND its profile is seen carrying the block,
 * so no app is ever told to send DNS where nothing answers it.
 *
 * While a backend is active or draining, a node that has not reported the
 * resolver ready never passes machine verification (nodeIntents.verifyMachine),
 * so it never goes live with DNS that answers nothing.
 *
 * Every write goes through the ledger (`backendWrites.requestLoggingPatch`,
 * the op logging privacy and egress use) and therefore through
 * `servers.manage.enabled`. Each op carries the `resolver.revision` it was
 * planned at and is never sent once that moved. `resolverProfiles` tracks
 * every profile FCP wrote the block to, so a strip reaches it even on a
 * backend that is no longer active.
 */
import { ConvexError, v } from 'convex/values';
import {
  internalAction,
  internalMutation,
  internalQuery,
  type ActionCtx,
  type MutationCtx,
  type QueryCtx,
} from './_generated/server';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import { upsertSettingRow } from './appSettings';
import { runWithCronOutcome } from './cronHeartbeat';
import { writeAuditLog } from './lib/audit';
import { panelDigestKey } from './lib/backend/key';
import { RESOLVER_PORT, type ResolverRefusal } from './lib/backend/resolverRoute';
import {
  NODE_RESOLVER_PLACEHOLDER,
  TEMPLATE_DNS_KEYS,
  templateDnsFrom,
} from './lib/backend/subscriptionTemplates/dns';
import { shippedTemplateHashes } from './lib/backend/subscriptionTemplates';
import { capabilitiesOf } from './lib/backends/capabilities';
import { PROVIDERS, type BackendConfig } from './lib/backends/registry';
import {
  RESOLVER_DRAIN_MS,
  RESOLVER_KEYS,
  resolveResolverBackends,
  resolveResolverRevision,
  resolverBackend,
  resolverBackendKey,
  resolverBackendState,
  type ResolverBackendState,
} from './lib/resolverConfig';
import { resolveServerConfig } from './lib/serverConfig';

type Setup = Doc<'panelSetups'>;
type Intent = Doc<'panelNodeIntents'>;

const refuse = (code: string, message: string, data?: { nodes?: string[] }): never => {
  throw new ConvexError({ code, message, ...(data ? { data } : {}) });
};

async function setupOf(db: QueryCtx['db'], sid: Id<'backendServers'>): Promise<Setup | null> {
  return db
    .query('panelSetups')
    .withIndex('by_server', (q) => q.eq('backendServerId', sid))
    .unique();
}

async function bumpRevision(ctx: MutationCtx, actorAdminId?: Id<'adminUsers'>): Promise<number> {
  const next = (await resolveResolverRevision(ctx.db)) + 1;
  await upsertSettingRow(ctx, RESOLVER_KEYS.revision, JSON.stringify(next), actorAdminId);
  return next;
}

/** Whether the role reported the resolver ready on this node's current machine revision. */
export function resolverReported(intent: Intent): boolean {
  const r = intent.nodeResolver;
  return (
    !intent.adopted &&
    !!r &&
    r.ready &&
    r.port === RESOLVER_PORT &&
    r.appliedRevision === intent.appliedRevision &&
    intent.appliedRevision === intent.machineRevision
  );
}

/**
 * The machine-verification gate (nodeIntents.verifyMachine): null when the
 * node may pass, else the refusal code. Only a backend whose profile sends DNS
 * to its nodes (active, or draining) asks anything of its nodes.
 */
export async function resolverGateFor(
  ctx: { db: QueryCtx['db'] },
  intent: Intent,
): Promise<string | null> {
  if ((await resolverBackendState(ctx.db, intent.backendServerId, Date.now())) === 'off')
    return null;
  return resolverReported(intent) ? null : 'servers.resolver_not_ready';
}

/**
 * Turning a disabled node back on (backendWrites.requestNodeAction): a node
 * excluded from readiness while it was off must not rejoin a profile that
 * sends DNS to a resolver it has not reported. Null when it may.
 */
export async function resolverEnableGate(
  ctx: { db: QueryCtx['db'] },
  sid: Id<'backendServers'>,
  node: Pick<Doc<'panelNodes'>, 'nodeUuid' | 'configProfileUuid'>,
): Promise<string | null> {
  if ((await resolverBackendState(ctx.db, sid, Date.now())) === 'off') return null;
  const setup = await setupOf(ctx.db, sid);
  if (!setup?.profileUuid || node.configProfileUuid !== setup.profileUuid) return null;
  const intent = (
    await ctx.db
      .query('panelNodeIntents')
      .withIndex('by_server', (q) => q.eq('backendServerId', sid))
      .collect()
  ).find((i) => i.nodeUuid === node.nodeUuid && i.state !== 'retired' && i.state !== 'retiring');
  return intent && resolverReported(intent) ? null : 'servers.resolver_not_ready';
}

/**
 * The enabled nodes of a backend that run another profile than the one FCP
 * set up: the templates are backend-wide, and those nodes carry no resolver
 * block, so the placeholder would reach members whose node never answers it.
 */
async function nodesOnOtherProfiles(
  db: QueryCtx['db'],
  sid: Id<'backendServers'>,
  profileUuid: string,
): Promise<string[]> {
  return (
    await db
      .query('panelNodes')
      .withIndex('by_server', (q) => q.eq('backendServerId', sid))
      .collect()
  )
    .filter((n) => !n.isDisabled && n.configProfileUuid !== profileUuid)
    .map((n) => n.name);
}

/**
 * Whether the backend's templates name the placeholder (convex/templateDns.ts
 * `templateDnsFor`): only while it is active, its current profile is seen
 * carrying the block, the write that put it there has reached the nodes (the
 * ledger's queued node work is complete), and every enabled node of the
 * backend runs that profile. Otherwise no app is told to send DNS there.
 */
export async function nodeResolverAnswers(
  db: QueryCtx['db'],
  sid: Id<'backendServers'>,
): Promise<boolean> {
  if ((await resolverBackendState(db, sid, Date.now())) !== 'active') return false;
  const setup = await setupOf(db, sid);
  if (!setup?.profileUuid) return false;
  const row = await db
    .query('resolverProfiles')
    .withIndex('by_server', (q) =>
      q.eq('backendServerId', sid).eq('profileUuid', setup.profileUuid!),
    )
    .unique();
  // `pending` keeps a carried block (a re-write is on its way); a refusal or a
  // strip does not.
  if (!row || !row.carried || (row.state !== 'applied' && row.state !== 'pending')) return false;
  if (row.opId) {
    const op = await db.get(row.opId);
    if (!op || op.panelState !== 'observed') return false;
    if (op.asyncEffect !== 'complete' && op.asyncEffect !== 'none') return false;
  }
  return (await nodesOnOtherProfiles(db, sid, setup.profileUuid)).length === 0;
}

/**
 * Whether the backend's templates are back on the configured resolver: every
 * family recorded `matched` under the hash the setting gives. Until then the
 * block stays, Off, drained or not: apps that refresh still get a config
 * naming the placeholder.
 */
async function templatesBack(db: QueryCtx['db'], sid: Id<'backendServers'>): Promise<boolean> {
  const setup = await setupOf(db, sid);
  if (!setup) return true;
  const row = await db
    .query('appSettings')
    .withIndex('by_key', (q) => q.eq('key', TEMPLATE_DNS_KEYS.tunnel))
    .unique();
  let stored: unknown;
  try {
    stored = row ? JSON.parse(row.value) : undefined;
  } catch {
    stored = undefined;
  }
  const shipped = await shippedTemplateHashes(templateDnsFrom({ tunnel: stored }));
  return setup.templates.every(
    (t) => t.state === 'matched' && t.hash === (shipped as Record<string, string>)[t.family],
  );
}

/** The gate for one intent, read from an action (nodeIntents.verifyMachine). */
export const gateForIntent = internalQuery({
  args: { intentId: v.id('panelNodeIntents') },
  handler: async (ctx, { intentId }): Promise<string | null> => {
    const intent = await ctx.db.get(intentId);
    return intent ? resolverGateFor(ctx, intent) : null;
  },
});

// --- readiness ----------------------------------------------------------------------------------------

export interface ResolverNodeReadiness {
  name: string;
  /** `ready`: the resolver reported at the node's current revision. */
  state: 'ready' | 'waiting' | 'unverified';
  /** Why unverified: no role runs the machine. */
  reason?: 'adopted' | 'not_enrolled';
  verifiedAt: number | null;
}

/**
 * Every enabled node running the backend's profile, and whether its resolver
 * is known to be ready. `waiting`: a role-run node that has not reported it
 * at its current revision; `unverified`: a node no role runs.
 */
async function readinessOf(
  ctx: { db: QueryCtx['db'] },
  sid: Id<'backendServers'>,
  setup: Setup | null,
): Promise<ResolverNodeReadiness[]> {
  if (!setup?.profileUuid) return [];
  const [nodes, intents] = await Promise.all([
    ctx.db
      .query('panelNodes')
      .withIndex('by_server', (q) => q.eq('backendServerId', sid))
      .collect(),
    ctx.db
      .query('panelNodeIntents')
      .withIndex('by_server', (q) => q.eq('backendServerId', sid))
      .collect(),
  ]);
  const out: ResolverNodeReadiness[] = [];
  for (const n of nodes) {
    if (n.isDisabled || n.configProfileUuid !== setup.profileUuid) continue;
    const intent = intents.find(
      (i) => i.nodeUuid === n.nodeUuid && i.state !== 'retired' && i.state !== 'retiring',
    );
    if (!intent || intent.adopted) {
      out.push({
        name: intent?.name ?? n.name,
        state: 'unverified',
        reason: intent ? 'adopted' : 'not_enrolled',
        verifiedAt: null,
      });
      continue;
    }
    out.push({
      name: intent.name,
      state: resolverReported(intent) ? 'ready' : 'waiting',
      verifiedAt: intent.nodeResolver?.verifiedAt ?? null,
    });
  }
  return out;
}

// --- admin ----------------------------------------------------------------------------------------------

export const currentRevision = internalQuery({
  args: {},
  handler: async (ctx): Promise<number> => resolveResolverRevision(ctx.db),
});

/** A backend id from a path segment (null: not one). */
export const backendId = internalQuery({
  args: { id: v.string() },
  handler: async (ctx, { id }): Promise<Id<'backendServers'> | null> => {
    const sid = ctx.db.normalizeId('backendServers', id);
    return sid && (await ctx.db.get(sid)) ? sid : null;
  },
});

/** The card: per capable backend its state, its nodes and its profiles. */
export const view = internalQuery({
  args: {},
  handler: async (ctx) => {
    const states = await resolveResolverBackends(ctx.db, Date.now());
    const servers = (await ctx.db.query('backendServers').take(200)).filter(
      (s) => capabilitiesOf(s.backend).backendWrites,
    );
    const rows = await ctx.db.query('resolverProfiles').take(500);
    const backends = [];
    for (const s of servers) {
      const setup = await setupOf(ctx.db, s._id);
      const nodes = await readinessOf(ctx, s._id, setup);
      const b = states.get(s._id as string);
      const state: ResolverBackendState = b?.state ?? 'off';
      backends.push({
        id: s._id as string,
        name: s.name,
        slug: s.slug,
        state,
        drainUntil: b?.until ?? null,
        // The templates name the placeholder (active, and the block seen on the profile).
        templatesViaNode: await nodeResolverAnswers(ctx.db, s._id),
        setUp: !!setup?.profileUuid,
        nodes,
        // While DNS goes to the nodes: nodes whose resolver is not confirmed
        // (they cannot go live, and a live one answers no DNS until it is back).
        attention:
          state !== 'off' ? nodes.filter((n) => n.state !== 'ready').map((n) => n.name) : [],
        profiles: rows
          .filter((r) => r.backendServerId === s._id)
          .map((r) => ({
            state: r.state,
            carried: r.carried,
            reason: r.reason ?? null,
            updatedAt: r.updatedAt,
          })),
      });
    }
    return {
      address: '127.0.0.1',
      port: RESOLVER_PORT,
      placeholder: NODE_RESOLVER_PLACEHOLDER,
      drainMs: RESOLVER_DRAIN_MS,
      revision: await resolveResolverRevision(ctx.db),
      manageEnabled: (await resolveServerConfig(ctx.db)).manage.enabled,
      backends,
    };
  },
});

/**
 * One backend's state. `active` is refused until every node on its profile
 * reported the resolver ready; a node no role runs refuses it outright. `off`
 * from `active` drains first wherever the block is on a profile (apps may hold
 * a config naming the placeholder): the templates go back at once, the block
 * stays until `RESOLVER_DRAIN_MS` has passed. `immediately` skips the drain,
 * or ends one, and marks the profiles for a strip now.
 */
export const setBackendState = internalMutation({
  args: {
    backendServerId: v.id('backendServers'),
    state: v.union(v.literal('off'), v.literal('active')),
    immediately: v.optional(v.boolean()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    if (!(await resolveServerConfig(ctx.db)).manage.enabled)
      refuse('servers.manage_disabled', 'Server changes are switched off in Servers settings');
    const server = await ctx.db.get(a.backendServerId);
    if (!server) return refuse('not_found', 'Backend server not found');
    if (!capabilitiesOf(server.backend).backendWrites)
      refuse('servers.unsupported_backend', 'This backend type cannot be managed here');
    const sid = a.backendServerId;
    const now = Date.now();
    const current = await resolverBackend(ctx.db, sid, now);
    const from: ResolverBackendState = current?.state ?? 'off';
    const rows = await ctx.db
      .query('resolverProfiles')
      .withIndex('by_server', (q) => q.eq('backendServerId', sid))
      .collect();
    let to: ResolverBackendState;
    let value: unknown;
    if (a.state === 'active') {
      if (from === 'active') return { state: from, revision: null };
      const setup = await setupOf(ctx.db, sid);
      if (!setup?.profileUuid) refuse('resolver.not_set_up', 'FCP has not set up this backend');
      const nodes = await readinessOf(ctx, sid, setup);
      const unverified = nodes.filter((n) => n.state === 'unverified').map((n) => n.name);
      if (unverified.length)
        refuse(
          'resolver.unverified_nodes',
          'Some nodes are not run by the node role, so their resolver cannot be confirmed',
          { nodes: unverified },
        );
      const waiting = nodes.filter((n) => n.state === 'waiting').map((n) => n.name);
      if (waiting.length)
        refuse('resolver.not_ready', 'The resolver is not ready on every node yet', {
          nodes: waiting,
        });
      // The templates are backend-wide: a node on another profile would get the
      // placeholder with no resolver block behind it.
      const others = await nodesOnOtherProfiles(ctx.db, sid, setup!.profileUuid!);
      if (others.length)
        refuse(
          'resolver.other_profiles',
          'Some nodes run another profile, which would not answer DNS sent to them',
          { nodes: others },
        );
      to = 'active';
      value = 'active';
    } else {
      // Apps may hold a config naming the placeholder wherever the block was on a profile.
      const mayHoldPlaceholder = rows.some((r) => r.carried);
      if (from === 'off' || (from === 'draining' && !a.immediately))
        return { state: from, revision: null };
      if (from === 'active' && mayHoldPlaceholder && !a.immediately) {
        to = 'draining';
        value = { state: 'draining', until: now + RESOLVER_DRAIN_MS };
      } else {
        to = 'off';
        value = 'off';
        for (const r of rows)
          if (r.state === 'refused' && !r.carried) await ctx.db.delete(r._id);
          else await ctx.db.patch(r._id, { state: 'removing', updatedAt: now });
      }
    }
    await upsertSettingRow(ctx, resolverBackendKey(sid), JSON.stringify(value), a.actorAdminId);
    const revision = await bumpRevision(ctx, a.actorAdminId);
    const drainUntil = to === 'draining' ? (value as { until: number }).until : undefined;
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'admin.resolver.backend',
      targetType: 'backend',
      targetId: sid,
      payload: { from, to, revision, ...(drainUntil ? { drainUntil } : {}) },
    });
    await ctx.scheduler.runAfter(0, internal.nodeResolver.run, {});
    // The templates follow the state at once (convex/templateDns.ts `templateDnsFor`).
    await ctx.scheduler.runAfter(0, internal.backendSetup.resyncTemplates, {});
    return { state: to, revision, ...(drainUntil ? { drainUntil } : {}) };
  },
});

// --- the run ------------------------------------------------------------------------------------------------

export interface ResolverTarget {
  backendServerId: Id<'backendServers'>;
  profileUuid: string;
  desired: boolean;
  /** FCP's record says it may have written the block there (its pieces are ours). */
  owned: boolean;
}

/**
 * What one run writes, at one revision: the profile of every active backend
 * FCP set up gets the block; every tracked profile that is not such a target
 * gets a strip (a backend no longer active, or a profile it no longer runs).
 */
export const planRun = internalQuery({
  args: { now: v.number() },
  handler: async (ctx, { now }): Promise<{ revision: number; targets: ResolverTarget[] }> => {
    const revision = await resolveResolverRevision(ctx.db);
    // Draining keeps the block: apps may still hold a config naming the placeholder.
    const active = new Set((await resolveResolverBackends(ctx.db, now)).keys());
    const rows = await ctx.db.query('resolverProfiles').take(500);
    // Pieces under our names are FCP's only where its record says it may have
    // written them: a refusal never claims them (it records `carried` only for
    // a profile FCP already owned).
    const ownedRow = (r: Doc<'resolverProfiles'>) => r.carried || r.state !== 'refused';
    const ownedBy = (sid: Id<'backendServers'>, profileUuid: string) =>
      rows.some((r) => r.backendServerId === sid && r.profileUuid === profileUuid && ownedRow(r));
    const targets: ResolverTarget[] = [];
    // An active backend whose setup is being changed (or failed): its profile
    // is left as it is, neither written nor stripped, until the setup is ready.
    const held: { sid: Id<'backendServers'>; profileUuid: string }[] = [];
    for (const sid of active) {
      const id = ctx.db.normalizeId('backendServers', sid);
      if (!id) continue;
      const setup = await setupOf(ctx.db, id);
      if (!setup?.profileUuid) continue;
      if (setup.state !== 'ready') {
        held.push({ sid: id, profileUuid: setup.profileUuid });
        continue;
      }
      targets.push({
        backendServerId: id,
        profileUuid: setup.profileUuid,
        desired: true,
        owned: ownedBy(id, setup.profileUuid),
      });
    }
    // Not stripped from a backend whose templates may still name the
    // placeholder: apps that refresh would get it with nothing answering.
    const back = new Map<string, boolean>();
    const templatesBackFor = async (sid: Id<'backendServers'>) => {
      if (!back.has(sid)) back.set(sid, await templatesBack(ctx.db, sid));
      return back.get(sid)!;
    };
    for (const r of rows) {
      const covered =
        targets.some(
          (t) => t.backendServerId === r.backendServerId && t.profileUuid === r.profileUuid,
        ) ||
        held.some((h) => h.sid === r.backendServerId && h.profileUuid === r.profileUuid) ||
        (r.carried &&
          !active.has(r.backendServerId) &&
          !(await templatesBackFor(r.backendServerId)));
      // A row still `pending` may have been written: a strip is owed unless
      // wanted. A refusal that never carried the block owes nothing.
      if (!covered && ownedRow(r) && (r.carried || r.state === 'removing' || r.state === 'pending'))
        targets.push({
          backendServerId: r.backendServerId,
          profileUuid: r.profileUuid,
          desired: false,
          owned: true,
        });
    }
    return { revision, targets };
  },
});

/**
 * Record what a run saw on one profile, only while the revision it planned at
 * still holds. A profile that does not carry the block and is not refused
 * needs no row.
 */
export const recordProfile = internalMutation({
  args: {
    backendServerId: v.id('backendServers'),
    profileUuid: v.string(),
    revision: v.number(),
    carried: v.boolean(),
    refused: v.optional(v.string()),
    /** The ledger op that wrote the block on this run (kept from before when absent). */
    opId: v.optional(v.id('panelOps')),
  },
  handler: async (ctx, a) => {
    if ((await resolveResolverRevision(ctx.db)) !== a.revision) return { recorded: false };
    const row = await ctx.db
      .query('resolverProfiles')
      .withIndex('by_server', (q) =>
        q.eq('backendServerId', a.backendServerId).eq('profileUuid', a.profileUuid),
      )
      .unique();
    // Whether the templates may name the placeholder moved: re-sync them now
    // rather than at the next sweep (convex/templateDns.ts `templateDnsFor`).
    const resync = () => ctx.scheduler.runAfter(0, internal.backendSetup.resyncTemplates, {});
    if (!a.carried && !a.refused) {
      if (row) {
        await ctx.db.delete(row._id);
        if (row.carried) await resync();
      }
      return { recorded: true };
    }
    const fields = {
      state: a.refused ? ('refused' as const) : ('applied' as const),
      carried: a.carried,
      revision: a.revision,
      reason: a.refused,
      ...(a.opId ? { opId: a.opId } : {}),
      updatedAt: Date.now(),
    };
    if (row) await ctx.db.patch(row._id, fields);
    else
      await ctx.db.insert('resolverProfiles', {
        backendServerId: a.backendServerId,
        profileUuid: a.profileUuid,
        ...fields,
      });
    if (!row || row.carried !== fields.carried || row.state !== fields.state) await resync();
    return { recorded: true };
  },
});

/**
 * Before a write that puts the block in: record that the profile may carry it
 * (`pending`), so a strip is owed whatever happens to the run afterwards.
 * Only while the revision the run planned at still holds; false = do not send.
 */
export const markPending = internalMutation({
  args: {
    backendServerId: v.id('backendServers'),
    profileUuid: v.string(),
    revision: v.number(),
  },
  handler: async (ctx, a): Promise<boolean> => {
    if ((await resolveResolverRevision(ctx.db)) !== a.revision) return false;
    const row = await ctx.db
      .query('resolverProfiles')
      .withIndex('by_server', (q) =>
        q.eq('backendServerId', a.backendServerId).eq('profileUuid', a.profileUuid),
      )
      .unique();
    const now = Date.now();
    if (!row)
      await ctx.db.insert('resolverProfiles', {
        backendServerId: a.backendServerId,
        profileUuid: a.profileUuid,
        state: 'pending',
        carried: false,
        revision: a.revision,
        updatedAt: now,
      });
    else if (row.state !== 'removing')
      await ctx.db.patch(row._id, { state: 'pending', revision: a.revision, updatedAt: now });
    return true;
  },
});

/** A ledger refusal that means "another change holds it": left for the next run. */
const HELD_CODES = new Set(['servers.op_running', 'servers.op_uncertain']);
const codeOf = (err: unknown): string | null =>
  err instanceof ConvexError ? ((err.data as { code?: string })?.code ?? null) : null;

export interface ResolverRunRow {
  backendServerId: string;
  profileUuid: string;
  outcome: 'unchanged' | 'written' | 'refused' | 'held' | 'skipped' | 'failed';
  reason?: string;
}

async function runTarget(
  ctx: ActionCtx,
  t: ResolverTarget,
  revision: number,
): Promise<ResolverRunRow> {
  const row = (outcome: ResolverRunRow['outcome'], reason?: string): ResolverRunRow => ({
    backendServerId: t.backendServerId as string,
    profileUuid: t.profileUuid,
    outcome,
    ...(reason ? { reason } : {}),
  });
  const server = await ctx.runQuery(internal.backendServers.getById, { id: t.backendServerId });
  if (!server) return row('skipped', 'not_found');
  const writes = PROVIDERS[server.backend].backendWrites;
  if (!writes) return row('skipped', 'unsupported_backend');
  // Through the ledger only: changes off, or a backend FCP has not set up, is left alone.
  const ledger = await ctx.runQuery(internal.backendServers.loggingThroughLedger, {
    backendServerId: t.backendServerId,
  });
  if (!ledger) return row('skipped', 'manage_off');
  const config = server.config as BackendConfig;
  const digestKey = (await panelDigestKey()).key;
  const record = (carried: boolean, refused?: ResolverRefusal) =>
    ctx.runMutation(internal.nodeResolver.recordProfile, {
      backendServerId: t.backendServerId,
      profileUuid: t.profileUuid,
      revision,
      carried,
      refused,
    });
  const resolver = { desired: t.desired, owned: t.owned };
  const preview = await writes.previewLoggingPatch(
    config,
    t.profileUuid,
    digestKey,
    undefined,
    resolver,
  );
  if (preview.resolverRefused) {
    // Refused as it is now: whatever an earlier write left stays (and is
    // reported). Pieces under our names count as carried only where FCP owned
    // them already: an operator's own never become FCP's by being seen.
    await record(t.owned && preview.resolverCarried, preview.resolverRefused);
    return row('refused', preview.resolverRefused);
  }
  if (!preview.resolverChanged) {
    await record(preview.resolverCarried);
    return row('unchanged');
  }
  // The cleanup obligation is recorded BEFORE anything is sent.
  if (
    t.desired &&
    !(await ctx.runMutation(internal.nodeResolver.markPending, {
      backendServerId: t.backendServerId,
      profileUuid: t.profileUuid,
      revision,
    }))
  )
    return row('held', 'resolver.stale');
  const claim = {
    backendServerId: t.backendServerId,
    profileUuid: t.profileUuid,
    baseToken: preview.baseToken,
    expectedToken: preview.expectedToken,
    inboundUuids: preview.inboundUuids,
    resolver: { ...resolver, revision },
    actorRun: 'cron:node-resolver',
  };
  let opId: Id<'panelOps'>;
  try {
    ({ opId } = await ctx.runMutation(internal.backendWrites.requestLoggingPatch, claim));
  } catch (err) {
    if (HELD_CODES.has(codeOf(err) ?? '')) return row('held');
    if (codeOf(err) !== 'not_found') throw err;
    await ctx.runAction(internal.backendObserve.refresh, { backendServerId: t.backendServerId });
    ({ opId } = await ctx.runMutation(internal.backendWrites.requestLoggingPatch, claim));
  }
  await ctx.runAction(internal.backendWrites.run, { opId });
  const op = await ctx.runQuery(internal.backendLedger.getForRun, { opId });
  // Done only once the ledger SAW the expected profile; anything else is the
  // next run's to look at again.
  if (op?.request === 'acknowledged' && op.panelState === 'observed') {
    await ctx.runMutation(internal.nodeResolver.recordProfile, {
      backendServerId: t.backendServerId,
      profileUuid: t.profileUuid,
      revision,
      carried: preview.resolverCarried,
      opId,
    });
    return row('written');
  }
  return row('held', op?.errorCode ?? undefined);
}

/** One run over every target; a failure on one profile never stops the rest. */
async function runAll(ctx: ActionCtx): Promise<ResolverRunRow[]> {
  const plan = await ctx.runQuery(internal.nodeResolver.planRun, { now: Date.now() });
  const out: ResolverRunRow[] = [];
  for (const t of plan.targets) {
    try {
      out.push(await runTarget(ctx, t, plan.revision));
    } catch (err) {
      out.push({
        backendServerId: t.backendServerId,
        profileUuid: t.profileUuid,
        outcome: HELD_CODES.has(codeOf(err) ?? '') ? 'held' : 'failed',
        ...(HELD_CODES.has(codeOf(err) ?? '') ? {} : { reason: codeOf(err) ?? 'error' }),
      });
    }
  }
  return out;
}

/** After a state change (scheduled at once), and the cron's body. */
export const run = internalAction({
  args: {},
  handler: async (ctx): Promise<{ rows: ResolverRunRow[] }> => ({ rows: await runAll(ctx) }),
});

/** The `node-resolver` cron (hourly): keep every target in its desired state. */
export const cronRun = internalAction({
  args: {},
  handler: async (ctx): Promise<{ rows: ResolverRunRow[] }> =>
    runWithCronOutcome(ctx, 'node-resolver', async () => ({ rows: await runAll(ctx) })),
});
