/**
 * Egress routes (docs/servers.md "Egress routes"): send an admin-chosen list
 * of sites from Freedom transports out through a local Cloudflare WARP proxy
 * on the node, because some sites (Google among them) refuse datacenter
 * addresses. Staged per backend:
 *
 *   off -> provision: the bootstrap answer of the backend's Freedom nodes
 *     carries `egress.warp`; the node role installs WARP on its next run and
 *     reports it (`panelNodeIntents.egressWarp`).
 *   provision -> active: refused until every role-run Freedom node reported
 *     WARP ready on the fixed port at its current machine revision; nodes no
 *     role runs (adopted, or not enrolled) need an explicit acknowledgement.
 *     Then the backend's profile gets FCP's egress block
 *     (lib/backend/egressRoute.ts) through the backend-write ledger.
 *   active -> provision: the block is stripped; `off` is refused until the
 *     strip was SEEN, so WARP never goes before the routes that use it.
 *
 * Every write goes through the ledger (`backendWrites.requestLoggingPatch`,
 * the same op as logging privacy, so both land in one send), and therefore
 * through `servers.manage.enabled`. Each op carries the `egress.revision` it
 * was planned at and is never sent once that moved. `egressProfiles` tracks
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
import type { EgressDesired, EgressRefusal } from './lib/backend/egressRoute';
import { capabilitiesOf } from './lib/backends/capabilities';
import { PROVIDERS, type BackendConfig } from './lib/backends/registry';
import { resolveModeCatalog } from './lib/connectionModes';
import { FREEDOM_FAMILY } from './lib/edges/freedomDelivery';
import {
  egressAckKey,
  egressAcknowledged,
  EGRESS_KEYS,
  EGRESS_WARP_PORT,
  egressBackendKey,
  egressBackendState,
  parseEgressRule,
  resolveEgressBackendStates,
  resolveEgressConfig,
  sanitizeProbeUrl,
  type EgressBackendState,
  type EgressConfig,
  EGRESS_MAX_RULES,
  EGRESS_DEFAULT_RULES,
} from './lib/egressConfig';
import { resolveServerConfig } from './lib/serverConfig';

type Setup = Doc<'panelSetups'>;
type Catalog = Awaited<ReturnType<typeof resolveModeCatalog>>;

const refuse = (
  code: string,
  message: string,
  data?: { nodes?: string[]; refused?: { line: number; error: string }[] },
): never => {
  throw new ConvexError({ code, message, ...(data ? { data } : {}) });
};

/** The Freedom-family mode slugs of the catalog (an invariant: nothing else is ever routed). */
const freedomSlugs = (catalog: Catalog): Set<string> =>
  new Set(catalog.modes.filter((m) => m.family === FREEDOM_FAMILY).map((m) => m.id));

/** The tags of a setup's Freedom transports, their encrypted twins included. */
export function freedomTagsOf(setup: Setup, freedom: Set<string>): string[] {
  const tags: string[] = [];
  for (const m of setup.modes) {
    if (!freedom.has(m.slug)) continue;
    if (m.shape.transport === 'hysteria') continue;
    if (!tags.includes(m.tag)) tags.push(m.tag);
    if (m.twin && !m.twin.detaching && !tags.includes(m.twin.tag)) tags.push(m.twin.tag);
  }
  return tags;
}

/** The uuids of a setup's Freedom transports (a node serving one needs WARP). */
function freedomTransportUuidsOf(setup: Setup, freedom: Set<string>): Set<string> {
  const out = new Set<string>();
  for (const m of setup.modes) {
    if (!freedom.has(m.slug)) continue;
    if (m.transport?.uuid) out.add(m.transport.uuid);
    if (m.twin?.uuid) out.add(m.twin.uuid);
  }
  return out;
}

export function desiredFor(cfg: EgressConfig, inboundTags: string[]): EgressDesired {
  return {
    inboundTags,
    rules: [...cfg.rules],
    dropQuic: cfg.dropQuic,
    probeUrl: cfg.probeUrl,
    port: EGRESS_WARP_PORT,
  };
}

async function setupOf(db: QueryCtx['db'], sid: Id<'backendServers'>): Promise<Setup | null> {
  return db
    .query('panelSetups')
    .withIndex('by_server', (q) => q.eq('backendServerId', sid))
    .unique();
}

async function bumpRevision(ctx: MutationCtx, actorAdminId?: Id<'adminUsers'>): Promise<number> {
  const next = (await resolveEgressConfig(ctx.db)).revision + 1;
  await upsertSettingRow(ctx, EGRESS_KEYS.revision, JSON.stringify(next), actorAdminId);
  return next;
}

// --- the node role's side ---------------------------------------------------------------------------

/**
 * Whether a panel node on the backend's profile serves a Freedom transport
 * (its active inbounds): the one test both WARP provisioning and readiness
 * use, so a node counted as needing WARP is always told to set it up. A
 * Privacy-mode node can serve Freedom transports too (an adopted node keeps
 * every inbound it served when adopted).
 */
function servesFreedomTransport(
  node: Pick<Doc<'panelNodes'>, 'isDisabled' | 'configProfileUuid' | 'activeInboundUuids'>,
  setup: Setup,
  uuids: Set<string>,
): boolean {
  return (
    !node.isDisabled &&
    !!setup.profileUuid &&
    node.configProfileUuid === setup.profileUuid &&
    node.activeInboundUuids.some((u) => uuids.has(u))
  );
}

/**
 * What a node's bootstrap answer carries for egress: the WARP proxy to set up,
 * on a role-run node of a backend that is provisioned or active, when the
 * node's mode is a Freedom mode or its panel node serves a Freedom transport.
 * Null otherwise (the role then removes WARP if it set it up before).
 */
export async function bootstrapEgressFor(
  ctx: { db: QueryCtx['db'] },
  intent: Doc<'panelNodeIntents'>,
): Promise<{ warp: { port: number } } | null> {
  if (intent.adopted) return null;
  const state = await egressBackendState(ctx.db, intent.backendServerId);
  if (state === 'off') return null;
  const freedom = freedomSlugs(await resolveModeCatalog(ctx.db));
  const byMode =
    freedom.has(intent.mode) ||
    (intent.extraModes ?? []).some((m) => m.state !== 'removing' && freedom.has(m.slug));
  if (byMode) return { warp: { port: EGRESS_WARP_PORT } };
  if (!intent.nodeUuid) return null;
  const setup = await setupOf(ctx.db, intent.backendServerId);
  if (!setup) return null;
  const node = await ctx.db
    .query('panelNodes')
    .withIndex('by_server_uuid', (q) =>
      q.eq('backendServerId', intent.backendServerId).eq('nodeUuid', intent.nodeUuid!),
    )
    .unique();
  return node && servesFreedomTransport(node, setup, freedomTransportUuidsOf(setup, freedom))
    ? { warp: { port: EGRESS_WARP_PORT } }
    : null;
}

// --- readiness ----------------------------------------------------------------------------------------

export interface EgressNodeReadiness {
  name: string;
  nodeUuid: string;
  /** `ready`: WARP reported on the fixed port at the node's current revision. */
  state: 'ready' | 'waiting' | 'unverified';
  /** Why unverified: no role runs the machine. */
  reason?: 'adopted' | 'not_enrolled';
  /** An unverified node an admin acknowledged when routing went on. */
  acknowledged?: boolean;
  verifiedAt: number | null;
}

/**
 * Every enabled node running the backend's profile that serves a Freedom
 * transport, and whether WARP is known to be on it. `waiting`: a role-run
 * node that has not reported it; `unverified`: a node no role runs.
 */
async function readinessOf(
  ctx: { db: QueryCtx['db'] },
  sid: Id<'backendServers'>,
  setup: Setup | null,
  freedom: Set<string>,
  ack: Set<string> = new Set(),
): Promise<EgressNodeReadiness[]> {
  if (!setup?.profileUuid) return [];
  const uuids = freedomTransportUuidsOf(setup, freedom);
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
  const out: EgressNodeReadiness[] = [];
  for (const n of nodes) {
    if (!servesFreedomTransport(n, setup, uuids)) continue;
    const intent = intents.find(
      (i) => i.nodeUuid === n.nodeUuid && i.state !== 'retired' && i.state !== 'retiring',
    );
    const unverified = (name: string, reason: 'adopted' | 'not_enrolled') =>
      out.push({
        name,
        nodeUuid: n.nodeUuid,
        state: 'unverified',
        reason,
        acknowledged: ack.has(n.nodeUuid),
        verifiedAt: null,
      });
    if (!intent) {
      unverified(n.name, 'not_enrolled');
      continue;
    }
    if (intent.adopted) {
      unverified(intent.name, 'adopted');
      continue;
    }
    const w = intent.egressWarp;
    const ready =
      !!w &&
      w.ready &&
      w.port === EGRESS_WARP_PORT &&
      w.appliedRevision === intent.appliedRevision &&
      intent.appliedRevision === intent.machineRevision;
    out.push({
      name: intent.name,
      nodeUuid: n.nodeUuid,
      state: ready ? 'ready' : 'waiting',
      verifiedAt: w?.verifiedAt ?? null,
    });
  }
  return out;
}

// --- admin ----------------------------------------------------------------------------------------------

/** A backend id from a path segment (null: not one). */
export const backendId = internalQuery({
  args: { id: v.string() },
  handler: async (ctx, { id }): Promise<Id<'backendServers'> | null> => {
    const sid = ctx.db.normalizeId('backendServers', id);
    return sid && (await ctx.db.get(sid)) ? sid : null;
  },
});

export const currentRevision = internalQuery({
  args: {},
  handler: async (ctx): Promise<number> => (await resolveEgressConfig(ctx.db)).revision,
});

/** The card: the settings, and per capable backend its state, nodes and profiles. */
export const view = internalQuery({
  args: {},
  handler: async (ctx) => {
    const cfg = await resolveEgressConfig(ctx.db);
    const states = await resolveEgressBackendStates(ctx.db);
    const freedom = freedomSlugs(await resolveModeCatalog(ctx.db));
    const servers = (await ctx.db.query('backendServers').take(200)).filter(
      (s) => capabilitiesOf(s.backend).backendWrites,
    );
    const rows = await ctx.db.query('egressProfiles').take(500);
    const backends = [];
    for (const s of servers) {
      const setup = await setupOf(ctx.db, s._id);
      const ack = await egressAcknowledged(ctx.db, s._id);
      const nodes = await readinessOf(ctx, s._id, setup, freedom, ack);
      const state = states.get(s._id as string) ?? ('off' as EgressBackendState);
      backends.push({
        id: s._id as string,
        name: s.name,
        slug: s.slug,
        state,
        setUp: !!setup?.profileUuid,
        freedomTransports: setup ? freedomTagsOf(setup, freedom).length : 0,
        nodes: nodes.map(({ nodeUuid: _uuid, ...n }) => n),
        // While routing: nodes that joined without WARP confirmed (they send
        // the sites out directly until WARP answers on them).
        attention:
          state === 'active'
            ? nodes
                .filter(
                  (n) => n.state === 'waiting' || (n.state === 'unverified' && !n.acknowledged),
                )
                .map((n) => n.name)
            : [],
        profiles: rows
          .filter((r) => r.backendServerId === s._id)
          .map((r) => ({
            state: r.state,
            carried: r.carried,
            reason: r.reason ?? null,
            unsniffed: r.unsniffed ?? [],
            updatedAt: r.updatedAt,
          })),
      });
    }
    return {
      config: {
        rules: cfg.rules,
        dropQuic: cfg.dropQuic,
        probeUrl: cfg.probeUrl,
        revision: cfg.revision,
      },
      defaults: { rules: [...EGRESS_DEFAULT_RULES] },
      port: EGRESS_WARP_PORT,
      maxRules: EGRESS_MAX_RULES,
      manageEnabled: (await resolveServerConfig(ctx.db)).manage.enabled,
      backends,
    };
  },
});

/**
 * Change the settings. Rules are refused line by line (the whole change is
 * refused, with every reason, rather than half-applied). Bumps the revision
 * and schedules a run, so an active backend picks the change up at once.
 */
export const patchConfig = internalMutation({
  args: {
    rules: v.optional(v.array(v.string())),
    dropQuic: v.optional(v.boolean()),
    probeUrl: v.optional(v.string()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    if (!(await resolveServerConfig(ctx.db)).manage.enabled)
      refuse('servers.manage_disabled', 'Server changes are switched off in Servers settings');
    const changedKeys: string[] = [];
    if (a.rules !== undefined) {
      const rules: string[] = [];
      const refused: { line: number; error: string }[] = [];
      a.rules.forEach((raw, i) => {
        if (!raw.trim()) return;
        const p = parseEgressRule(raw);
        if ('error' in p) refused.push({ line: i + 1, error: p.error });
        else if (!rules.includes(p.rule)) rules.push(p.rule);
      });
      if (refused.length) refuse('egress.rules_invalid', 'Some sites are not usable', { refused });
      if (rules.length > EGRESS_MAX_RULES)
        refuse('egress.rules_invalid', `At most ${EGRESS_MAX_RULES} sites`);
      await upsertSettingRow(ctx, EGRESS_KEYS.rules, JSON.stringify(rules), a.actorAdminId);
      changedKeys.push('rules');
    }
    if (a.dropQuic !== undefined) {
      await upsertSettingRow(ctx, EGRESS_KEYS.dropQuic, JSON.stringify(a.dropQuic), a.actorAdminId);
      changedKeys.push('dropQuic');
    }
    if (a.probeUrl !== undefined) {
      const url = sanitizeProbeUrl(a.probeUrl);
      if (!url) refuse('validation', 'The check address must be an https URL');
      await upsertSettingRow(ctx, EGRESS_KEYS.probeUrl, JSON.stringify(url), a.actorAdminId);
      changedKeys.push('probeUrl');
    }
    if (!changedKeys.length) return { changedKeys, revision: null };
    const revision = await bumpRevision(ctx, a.actorAdminId);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'admin.egress.change',
      targetType: 'app_settings',
      payload: { changedKeys, revision },
    });
    await ctx.scheduler.runAfter(0, internal.egress.run, {});
    return { changedKeys, revision };
  },
});

/**
 * One backend's state. `active` is refused until every role-run Freedom node
 * reported WARP ready, and until the admin acknowledged the nodes no role
 * runs. `off` is refused while a profile of the backend still carries (or may
 * carry) the block. Leaving `active` marks its profiles for a strip.
 */
export const setBackendState = internalMutation({
  args: {
    backendServerId: v.id('backendServers'),
    state: v.union(v.literal('off'), v.literal('provision'), v.literal('active')),
    acknowledgeUnverified: v.optional(v.boolean()),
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
    const from = await egressBackendState(ctx.db, sid);
    if (from === a.state) return { state: from, revision: null };
    const setup = await setupOf(ctx.db, sid);
    if (a.state !== 'off' && !setup?.profileUuid)
      refuse('egress.not_set_up', 'FCP has not set up this backend');
    const rows = await ctx.db
      .query('egressProfiles')
      .withIndex('by_server', (q) => q.eq('backendServerId', sid))
      .collect();
    if (a.state === 'active') {
      const freedom = freedomSlugs(await resolveModeCatalog(ctx.db));
      if (freedomTagsOf(setup!, freedom).length === 0)
        refuse('egress.no_freedom_transports', 'This backend serves no Freedom mode');
      const nodes = await readinessOf(ctx, sid, setup, freedom);
      const waiting = nodes.filter((n) => n.state === 'waiting').map((n) => n.name);
      if (waiting.length)
        refuse('egress.not_ready', 'WARP is not ready on every node yet', { nodes: waiting });
      const unverified = nodes.filter((n) => n.state === 'unverified');
      if (unverified.length && !a.acknowledgeUnverified)
        refuse('egress.unverified_nodes', 'Some nodes cannot report WARP', {
          nodes: unverified.map((n) => n.name),
        });
      await upsertSettingRow(
        ctx,
        egressAckKey(sid),
        JSON.stringify(unverified.map((n) => n.nodeUuid)),
        a.actorAdminId,
      );
    } else await upsertSettingRow(ctx, egressAckKey(sid), JSON.stringify([]), a.actorAdminId);
    if (a.state === 'off' && rows.some((r) => r.carried || r.state !== 'refused'))
      refuse('egress.still_routed', 'Stop routing first, then turn WARP off once that is done');
    if (from === 'active' && a.state !== 'active')
      for (const r of rows)
        if (r.state === 'refused' && !r.carried) await ctx.db.delete(r._id);
        else await ctx.db.patch(r._id, { state: 'removing', updatedAt: Date.now() });
    await upsertSettingRow(ctx, egressBackendKey(sid), JSON.stringify(a.state), a.actorAdminId);
    const revision = await bumpRevision(ctx, a.actorAdminId);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'admin.egress.backend',
      targetType: 'backend',
      targetId: sid,
      payload: {
        from,
        to: a.state,
        revision,
        ...(a.state === 'active' ? { acknowledgedUnverified: !!a.acknowledgeUnverified } : {}),
      },
    });
    if (a.state === 'active' || from === 'active')
      await ctx.scheduler.runAfter(0, internal.egress.run, {});
    return { state: a.state, revision };
  },
});

// --- the run ------------------------------------------------------------------------------------------------

export interface EgressTarget {
  backendServerId: Id<'backendServers'>;
  profileUuid: string;
  desired: EgressDesired | null;
  /** FCP's record says it may have written the block there (its pieces are ours). */
  owned: boolean;
}

/**
 * What one run writes, at one revision: the profile of every active backend
 * that FCP set up gets the block; every tracked profile that is not such a
 * target gets a strip (a backend no longer active, or a profile it no
 * longer runs).
 */
export const planRun = internalQuery({
  args: {},
  handler: async (ctx): Promise<{ revision: number; targets: EgressTarget[] }> => {
    const cfg = await resolveEgressConfig(ctx.db);
    const states = await resolveEgressBackendStates(ctx.db);
    const freedom = freedomSlugs(await resolveModeCatalog(ctx.db));
    const rows = await ctx.db.query('egressProfiles').take(500);
    // Pieces under our names are FCP's only where its record says it may have
    // written them (anything but a refusal that never carried the block).
    const ownedRow = (r: Doc<'egressProfiles'>) => r.carried || r.state !== 'refused';
    const ownedBy = (sid: Id<'backendServers'>, profileUuid: string) =>
      rows.some((r) => r.backendServerId === sid && r.profileUuid === profileUuid && ownedRow(r));
    const targets: EgressTarget[] = [];
    // An active backend whose setup is being changed (or failed): its profile
    // is left as it is, neither written nor stripped, until the setup is ready.
    const held: { sid: Id<'backendServers'>; profileUuid: string }[] = [];
    for (const [sid, state] of states) {
      if (state !== 'active') continue;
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
        desired: desiredFor(cfg, freedomTagsOf(setup, freedom)),
        owned: ownedBy(id, setup.profileUuid),
      });
    }
    for (const r of rows) {
      const covered =
        targets.some(
          (t) => t.backendServerId === r.backendServerId && t.profileUuid === r.profileUuid,
        ) || held.some((h) => h.sid === r.backendServerId && h.profileUuid === r.profileUuid);
      // A row still `pending` may have been written: a strip is owed unless
      // wanted. A refusal that never carried the block owes nothing.
      if (!covered && ownedRow(r) && (r.carried || r.state === 'removing' || r.state === 'pending'))
        targets.push({
          backendServerId: r.backendServerId,
          profileUuid: r.profileUuid,
          desired: null,
          owned: true,
        });
    }
    return { revision: cfg.revision, targets };
  },
});

/**
 * Record what a run saw on one profile, only while the revision it planned at
 * still holds (a stale run's view is the next run's to record). A profile
 * that does not carry the block and is not refused needs no row.
 */
export const recordProfile = internalMutation({
  args: {
    backendServerId: v.id('backendServers'),
    profileUuid: v.string(),
    revision: v.number(),
    carried: v.boolean(),
    refused: v.optional(v.string()),
    unsniffed: v.optional(v.array(v.string())),
  },
  handler: async (ctx, a) => {
    if ((await resolveEgressConfig(ctx.db)).revision !== a.revision) return { recorded: false };
    const row = await ctx.db
      .query('egressProfiles')
      .withIndex('by_server', (q) =>
        q.eq('backendServerId', a.backendServerId).eq('profileUuid', a.profileUuid),
      )
      .unique();
    const now = Date.now();
    if (!a.carried && !a.refused) {
      if (row) await ctx.db.delete(row._id);
      return { recorded: true };
    }
    const fields = {
      state: a.refused ? ('refused' as const) : ('applied' as const),
      carried: a.carried,
      revision: a.revision,
      reason: a.refused,
      unsniffed: a.unsniffed?.length ? a.unsniffed : undefined,
      updatedAt: now,
    };
    if (row) await ctx.db.patch(row._id, fields);
    else
      await ctx.db.insert('egressProfiles', {
        backendServerId: a.backendServerId,
        profileUuid: a.profileUuid,
        ...fields,
      });
    return { recorded: true };
  },
});

/**
 * Before a write that puts the block in: record that the profile may carry it
 * (`pending`), so a strip is owed whatever happens to the run afterwards (a
 * stale record, a lost answer, a backend that stops being active). Only while
 * the revision the run planned at still holds; false = do not send.
 */
export const markPending = internalMutation({
  args: {
    backendServerId: v.id('backendServers'),
    profileUuid: v.string(),
    revision: v.number(),
  },
  handler: async (ctx, a): Promise<boolean> => {
    if ((await resolveEgressConfig(ctx.db)).revision !== a.revision) return false;
    const row = await ctx.db
      .query('egressProfiles')
      .withIndex('by_server', (q) =>
        q.eq('backendServerId', a.backendServerId).eq('profileUuid', a.profileUuid),
      )
      .unique();
    const now = Date.now();
    if (!row)
      await ctx.db.insert('egressProfiles', {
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

export interface EgressRunRow {
  backendServerId: string;
  profileUuid: string;
  outcome: 'unchanged' | 'written' | 'refused' | 'held' | 'skipped' | 'failed';
  reason?: string;
}

async function runTarget(ctx: ActionCtx, t: EgressTarget, revision: number): Promise<EgressRunRow> {
  const row = (outcome: EgressRunRow['outcome'], reason?: string): EgressRunRow => ({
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
  const record = (carried: boolean, refused?: EgressRefusal, unsniffed?: string[]) =>
    ctx.runMutation(internal.egress.recordProfile, {
      backendServerId: t.backendServerId,
      profileUuid: t.profileUuid,
      revision,
      carried,
      refused,
      unsniffed,
    });
  const egress = { desired: t.desired, owned: t.owned };
  const preview = await writes.previewLoggingPatch(config, t.profileUuid, digestKey, egress);
  if (preview.egressRefused) {
    // Refused as it is now: whatever an earlier write left stays (and is
    // reported). Pieces under our names count as carried only where FCP owned
    // them already: an operator's own never become FCP's by being seen.
    await record(t.owned && preview.egressCarried, preview.egressRefused);
    return row('refused', preview.egressRefused);
  }
  if (!preview.egressChanged) {
    await record(preview.egressCarried, undefined, preview.egressUnsniffed);
    return row('unchanged');
  }
  // The cleanup obligation is recorded BEFORE anything is sent.
  if (
    t.desired &&
    !(await ctx.runMutation(internal.egress.markPending, {
      backendServerId: t.backendServerId,
      profileUuid: t.profileUuid,
      revision,
    }))
  )
    return row('held', 'egress.stale');
  const claim = {
    backendServerId: t.backendServerId,
    profileUuid: t.profileUuid,
    baseToken: preview.baseToken,
    expectedToken: preview.expectedToken,
    inboundUuids: preview.inboundUuids,
    egress: { ...egress, revision },
    actorRun: 'cron:egress-routes',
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
    await record(preview.egressCarried, undefined, preview.egressUnsniffed);
    return row('written');
  }
  return row('held', op?.errorCode ?? undefined);
}

/** One run over every target; a failure on one profile never stops the rest. */
async function runAll(ctx: ActionCtx): Promise<EgressRunRow[]> {
  const plan = await ctx.runQuery(internal.egress.planRun, {});
  const out: EgressRunRow[] = [];
  for (const t of plan.targets) {
    try {
      out.push(await runTarget(ctx, t, plan.revision));
    } catch (err) {
      if (HELD_CODES.has(codeOf(err) ?? '')) {
        out.push({
          backendServerId: t.backendServerId,
          profileUuid: t.profileUuid,
          outcome: 'held',
        });
        continue;
      }
      out.push({
        backendServerId: t.backendServerId,
        profileUuid: t.profileUuid,
        outcome: 'failed',
        reason: codeOf(err) ?? 'error',
      });
    }
  }
  return out;
}

/** After a settings change (scheduled at once), and the cron's body. */
export const run = internalAction({
  args: {},
  handler: async (ctx): Promise<{ rows: EgressRunRow[] }> => ({ rows: await runAll(ctx) }),
});

/** The `egress-routes` cron (hourly): keep every target in its desired state. */
export const cronRun = internalAction({
  args: {},
  handler: async (ctx): Promise<{ rows: EgressRunRow[] }> =>
    runWithCronOutcome(ctx, 'egress-routes', async () => ({ rows: await runAll(ctx) })),
});
