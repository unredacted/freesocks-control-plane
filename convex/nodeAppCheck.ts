/**
 * FCP's app check on a DIRECT node (docs/servers.md "Node lifecycle"): the
 * proof that replaces the operator's hand test. Real client engines (the
 * `edge-client-check` service, edgeClientCheck.ts) connect through the node's
 * own test links, one per server name, and fetch the egress page; the verdict
 * (lib/backend/directAppCheck.ts) passes when every name gets a member through
 * and out of THIS node. A pass records `direct_confirmed` exactly as the tick
 * did (nodeActivation.recordDirectConfirmation, the binding recomputed from
 * live rows), so the approval and the commit see no difference.
 *
 * It starts by itself when a direct REALITY node reaches `machine_ready`
 * (nodeIntents.verifyMachine) and again on "Check again"
 * (`POST {slug}/nodes/intents/{id}/app-check`). The hand tick stays only as the
 * fallback where the check cannot run (`handTestAllowed`).
 *
 * Kept: `panelNodeIntents.appCheck` (state, a code word, the revisions it was
 * taken for). Never a link, an address, an egress IP or an engine's output.
 */
import { ConvexError, v } from 'convex/values';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { internalAction, internalMutation, internalQuery } from './_generated/server';
import type { ActionCtx } from './_generated/server';
import { writeAuditLog } from './lib/audit';
import {
  APP_CHECK_LEASE_MS,
  appCheckOf,
  directCheckEngines,
  judgeDirectAppCheck,
  type DirectAppCheckOutcome,
  type LinkAnswer,
} from './lib/backend/directAppCheck';
import { clientCheckService } from './lib/edges/clientCheck/client';
import { outboundsForLink } from './lib/edges/clientCheck/outbound';
import { canonicalIp } from './lib/edges/ip';
import {
  CLIENT_CHECK_BUDGET_MS,
  MIN_CALL_MS,
  REALITY_FAMILY_ENGINE,
  runEngines,
  serviceEngines,
} from './edgeClientCheck';
import type { ClientCheckEngine } from '../src/shared/contracts/edgeCodes';
import { setupReady } from './backendSetup';
import {
  isDirect,
  modeEntry,
  modeSlug,
  originAddressOf,
  originHostnameOf,
  transportFor,
} from './nodeIntents';
import { relayForBackendNode } from './relays';
import { checkTransports } from './edgeRealityClients';
import { directBindingV, recordDirectConfirmation, type DirectBindingArg } from './nodeActivation';

/** The stages where a direct node waits for its proof. */
const CHECKABLE = new Set(['machine_ready', 'candidates_verified', 'awaiting_approval']);

/** What the check needs besides the links: the node's egress, the predicted refusals, the engines. */
export const context = internalQuery({
  args: { intentId: v.id('panelNodeIntents') },
  handler: async (ctx, { intentId }) => {
    const intent = await ctx.db.get(intentId);
    if (!intent) return null;
    const setup = await ctx.db
      .query('panelSetups')
      .withIndex('by_server', (q) => q.eq('backendServerId', intent.backendServerId))
      .unique();
    if (!setupReady(setup)) return null;
    const shape = modeEntry(setup, modeSlug(intent)).shape;
    const relay = await relayForBackendNode(ctx.db, intent.backendServerId, intent.name);
    const hostname = originHostnameOf(intent, setup);
    const expectedEgress = [
      originAddressOf(intent, hostname),
      intent.observed.publicIps.v4,
      intent.observed.publicIps.v6,
      ...(relay?.nodeAddresses ?? []),
    ]
      .map((a) => (a ? canonicalIp(a) : null))
      .filter((a): a is string => !!a);
    const checkable = isDirect(shape) && shape.transport === 'reality';
    return {
      checkable,
      expectedEgress: [...new Set(expectedEgress)],
      // An origin's cached verdict, where the node has one; `run` adds the
      // node's own prediction, read live (a fresh node has no origin).
      relayRefusals: (relay?.realityClients?.refusals ?? []).flatMap((r) => r.refuses),
      transport:
        checkable && setup.profileUuid
          ? {
              backendServerId: intent.backendServerId,
              ...(intent.nodeUuid ? { nodeUuid: intent.nodeUuid } : {}),
              nodeName: intent.name,
              profileUuid: setup.profileUuid,
              tag: transportFor(setup, modeSlug(intent)).tag,
            }
          : null,
      engines: await serviceEngines(ctx.db),
    };
  },
});

/**
 * Claims the check for the revisions the node serves now. Not claimed: the
 * node is not a direct REALITY node at a stage that waits for its proof, a
 * check is already running, or (without `force`) one already answered for
 * these revisions.
 */
export const start = internalMutation({
  args: { intentId: v.id('panelNodeIntents'), force: v.optional(v.boolean()) },
  handler: async (ctx, { intentId, force }) => {
    const intent = await ctx.db.get(intentId);
    if (!intent) return { started: false as const, code: 'not_found' };
    if (!CHECKABLE.has(intent.activation.stage) || intent.state === 'retiring')
      return { started: false as const, code: 'servers.stage' };
    const now = Date.now();
    const c = appCheckOf(intent);
    if (c?.state === 'running' && now - c.at < APP_CHECK_LEASE_MS)
      return { started: false as const, code: 'servers.app_check_running' };
    if (c && c.state !== 'running' && !force)
      return { started: false as const, code: 'servers.app_check_done' };
    const revisions = {
      machineRevision: intent.machineRevision,
      ...(intent.configRevision !== undefined ? { configRevision: intent.configRevision } : {}),
    };
    await ctx.db.patch(intent._id, { appCheck: { state: 'running', at: now, ...revisions } });
    return { started: true as const, ...revisions };
  },
});

/**
 * The outcome, for the revisions the check was taken for. A pass records the
 * confirmation (its binding recomputed from live rows: a node that moved
 * meanwhile is not confirmed, and the check says so).
 */
export const finish = internalMutation({
  args: {
    intentId: v.id('panelNodeIntents'),
    machineRevision: v.number(),
    configRevision: v.optional(v.string()),
    state: v.union(v.literal('passed'), v.literal('failed'), v.literal('unchecked')),
    code: v.union(v.string(), v.null()),
    binding: v.optional(directBindingV),
  },
  handler: async (ctx, a) => {
    const intent = await ctx.db.get(a.intentId);
    if (!intent) return null;
    let state = a.state;
    let code = a.code;
    if (state === 'passed' && a.binding) {
      try {
        await recordDirectConfirmation(ctx, intent, a.binding, {
          by: 'app_check',
        });
      } catch (err) {
        if (!(err instanceof ConvexError)) throw err;
        state = 'failed';
        code = String((err.data as { code?: string }).code ?? 'servers.confirmation_stale');
      }
    }
    const fresh = (await ctx.db.get(a.intentId))!;
    await ctx.db.patch(intent._id, {
      appCheck: {
        state,
        ...(code ? { code } : {}),
        at: Date.now(),
        machineRevision: a.machineRevision,
        ...(a.configRevision !== undefined ? { configRevision: a.configRevision } : {}),
      },
      updatedAt: Math.max(fresh.updatedAt, Date.now()),
    });
    const server = await ctx.db.get(intent.backendServerId);
    await writeAuditLog(ctx, {
      actorType: 'system',
      action: 'servers.node.app_check',
      targetType: 'panel_node_intent',
      targetId: intent._id,
      payload: { backendSlug: server?.slug ?? '', name: intent.name, state, code: code ?? '' },
    });
    return { state, code };
  },
});

/** Runs the check once (see the module header). `force`: again, even after an answer. */
export const run = internalAction({
  args: { intentId: v.id('panelNodeIntents'), force: v.optional(v.boolean()) },
  handler: async (ctx, { intentId, force }): Promise<DirectAppCheckOutcome | null> => {
    const c = await ctx.runQuery(internal.nodeAppCheck.context, { intentId });
    if (!c?.checkable) return null;
    const claim = await ctx.runMutation(internal.nodeAppCheck.start, {
      intentId,
      ...(force ? { force: true } : {}),
    });
    if (!claim.started) return null;
    const done = (o: DirectAppCheckOutcome, binding?: DirectBindingArg) =>
      ctx.runMutation(internal.nodeAppCheck.finish, {
        intentId,
        machineRevision: claim.machineRevision,
        ...(claim.configRevision !== undefined ? { configRevision: claim.configRevision } : {}),
        state: o.state,
        code: o.code,
        ...(binding ? { binding } : {}),
      });
    try {
      const svc = clientCheckService(process.env);
      if (!svc) return await done({ state: 'unchecked', code: 'not_configured' });
      let built;
      try {
        built = await ctx.runAction(internal.nodeActivation.buildDirectTestLink, { intentId });
      } catch (err) {
        if (!(err instanceof ConvexError)) throw err;
        return await done({ state: 'unchecked', code: 'link_unavailable' });
      }
      const deadline = Date.now() + CLIENT_CHECK_BUDGET_MS;
      const links: Array<{ sni: string; answer: LinkAnswer }> = [];
      for (const [i, l] of built.links.entries()) {
        const conv = outboundsForLink(l.link);
        const engines = directCheckEngines(i, c.engines);
        if (!conv || engines.length === 0) {
          links.push({ sni: l.sni, answer: { ok: false, code: 'no_engine' } });
          break;
        }
        if (deadline - Date.now() < MIN_CALL_MS) {
          links.push({ sni: l.sni, answer: { ok: false, code: 'out_of_time' } });
          break;
        }
        const runs = await runEngines(svc, conv, engines, deadline);
        links.push({
          sni: l.sni,
          answer: runs.ok ? { ok: true, runs: runs.value } : { ok: false, code: runs.code },
        });
        if (!runs.ok) break;
      }
      const outcome = judgeDirectAppCheck({
        links,
        expectedEgress: c.expectedEgress,
        expectedRefusals: await expectedRefusals(ctx, c),
      });
      const { intentId: _i, issuedAt: _at, ...binding } = built.binding;
      return await done(outcome, outcome.state === 'passed' ? binding : undefined);
    } catch (err) {
      // Never left "running": an unexpected error is a check that said nothing.
      await done({ state: 'unchecked', code: 'unavailable' });
      throw err;
    }
  },
});

/**
 * The engines this node's REALITY transport is predicted to refuse: its own
 * client bounds against its Xray version, read from the panel now (as an
 * origin's reconcile does), plus an origin's cached verdict where it has one.
 * Predicting a refusal only excuses that engine; it never fails a pass.
 */
async function expectedRefusals(
  ctx: Pick<ActionCtx, 'runQuery'>,
  c: {
    relayRefusals: readonly string[];
    transport: {
      backendServerId: Id<'backendServers'>;
      nodeUuid?: string;
      nodeName: string;
      profileUuid: string;
      tag: string;
    } | null;
  },
): Promise<ClientCheckEngine[]> {
  const own = c.transport
    ? await checkTransports(ctx, {
        backendServerId: c.transport.backendServerId,
        ...(c.transport.nodeUuid ? { nodeUuid: c.transport.nodeUuid } : {}),
        nodeName: c.transport.nodeName,
        transports: [{ key: 'node', profileUuid: c.transport.profileUuid, tag: c.transport.tag }],
      })
    : [];
  return [
    ...new Set(
      [...c.relayRefusals, ...own.flatMap((t) => t.refusal?.refuses ?? [])]
        .map((f) => REALITY_FAMILY_ENGINE[f])
        .filter((e): e is ClientCheckEngine => !!e),
    ),
  ];
}
