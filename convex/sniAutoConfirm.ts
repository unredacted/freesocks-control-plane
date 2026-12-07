/**
 * FCP's own test of a send (docs/edges.md "FCP's own test of a send"): once the
 * backend is seen to hold a rollout's names, FCP's client check proves them on
 * each node the way an operator's "Test one name" does, and a pass is that
 * node's receipt. Switch `edge.sni.autoConfirm`, off by default: off, nothing
 * here runs and a receipt comes only from a person.
 *
 * The test is the operator's, run by real engines:
 *
 *   - the same receipt (`sniRollouts.receiptContextOf`): the newest rollout,
 *     confirmed on the backend, through an L4 address of that node whose
 *     endpoint confirmation is current (an operator's tick first; a check's
 *     only while it stands for publication), presenting the witness when there
 *     is one (one test proves the whole send), else one waiting name;
 *   - the same test link (`edgeTestLinks.build` with the name), with the
 *     check's own credential, run by every engine the client-check service
 *     holds (sing-box, Xray, Mihomo);
 *   - judged against a control that tells the name from the node: the same
 *     address with a name members get now (`edgeClientCheck.checkWithControl`).
 *     An engine the node refuses whatever the name (sing-box against an Xray
 *     that wants an ML-KEM key share) is not the name's doing. The control's
 *     egress proves nothing here (it went the same way): a session must come
 *     out of one of the node's own addresses;
 *   - confirmed by the same function as an operator's tick
 *     (`sniRollouts.acceptReceipt`, every guard again from the live rows), as
 *     the system: audit `edge.sni.names.accepted` with `by: client_check`.
 *
 * A test that does not pass changes nothing for members: the receipt is
 * `failed` with the verdict or the code, the node's page says why, and the
 * operator's "Test one name" stays where it was. It is tried again on the
 * `sni-qualify` cron's cadence, at most `AUTO_MAX_FAILURES` times in a round
 * per send and node; after that a person may ask for another round
 * (`testAgain`), and FCP starts one by itself once
 * `edge.sni.autoTest.retryAfterHours` have passed (0: never). A node with no
 * such address stays manual (its page says so): the check never dials a node's
 * own address.
 */
import { ConvexError, v, type Infer } from 'convex/values';
import { internal } from './_generated/api';
import type { Doc } from './_generated/dataModel';
import {
  internalAction,
  internalMutation,
  internalQuery,
  type MutationCtx,
  type QueryCtx,
} from './_generated/server';
import {
  CLIENT_CHECK_BUDGET_MS,
  checkWithControl,
  clientCheckServiceReady,
} from './edgeClientCheck';
import { writeAuditLog } from './lib/audit';
import { clientCheckService } from './lib/edges/clientCheck/client';
import { clientCheckEngineVerdictV, clientCheckVerdictV } from './lib/edges/clientCheck/validators';
import { edgeLayerOf } from './lib/edges/providers/capabilities';
import { liveEdgesOfRelay } from './lib/edges/relayGuards';
import {
  AUTO_PER_SWEEP,
  AUTO_RECEIPT_TTL_MS,
  AUTO_STAGGER_MS,
  autoRetryDue,
  autoTestDue,
  autoTestOf,
} from './lib/edges/sni/autoTest';
import { clientConfirmationStands } from './lib/edges/assignedLocation';
import { verificationCurrent } from './lib/edges/verification';
import { verificationListenerOf } from './lib/edges/verificationContext';
import { resolveSniConfig } from './lib/sniConfig';
import { acceptReceipt, boundListeners, receiptContextOf } from './sniRollouts';
import { routerPending } from './sniRouter';

/**
 * Rollouts one page of a sweep looks at. A sweep walks every send still
 * confirmed on its backend (one per binding at most: a newer send supersedes
 * the last) a page at a time, the next page scheduled, until it has started
 * its tests or seen them all.
 */
const SWEEP_PAGE = 25;

/**
 * The address a test goes through: an L4 address of the listener that is in
 * use, whose endpoint confirmation is current and stands for publication (a
 * check's confirmation only while its switch is on and its location ticked),
 * an operator's tick first. Null: the node has none, and stays manual.
 */
export async function testAddress(
  ctx: { db: QueryCtx['db'] },
  relay: Doc<'relays'>,
  listener: Doc<'relayListeners'>,
): Promise<Doc<'edges'> | null> {
  const vl = await verificationListenerOf(ctx.db, listener);
  const out: Doc<'edges'>[] = [];
  for (const e of await liveEdgesOfRelay(ctx.db, relay._id))
    if (
      e.listenerId === listener._id &&
      e.status === 'active' &&
      (e.layer ?? edgeLayerOf(e.provider)) === 'l4' &&
      verificationCurrent(e, vl) &&
      (await clientConfirmationStands(ctx.db, e))
    )
      out.push(e);
  out.sort(
    (a, b) =>
      Number(b.verification?.by === 'admin') - Number(a.verification?.by === 'admin') ||
      Number(b.publication === 'published') - Number(a.publication === 'published') ||
      (a.poolIndex ?? 99) - (b.poolIndex ?? 99),
  );
  return out[0] ?? null;
}

/**
 * Start FCP's test of every send that waits on a node (the `sni-qualify` cron,
 * and once per send a minute after the backend is seen to hold it): one
 * receipt per node that is due (`autoTestDue`), then its run, the runs
 * `AUTO_STAGGER_MS` apart (the service runs one session at a time), at most
 * `AUTO_PER_SWEEP` per sweep. A node it started is not due again for minutes,
 * so the next sweep reaches the ones after it. Nothing while either switch is
 * off, the send's name list is off, or the service is not set up and answering.
 *
 * Where FCP stopped testing a send on a node and its wait is over
 * (`autoRetryDue`), the sweep starts another round as "Test again" does, as
 * the system: the round's tries set aside (`setAsideRound`), audit
 * `edge.sni.names.auto_retry`, and the first test of the new round, all in one
 * write, so the next sweep sees a test running and never starts a second
 * round. Only once a test can start (an address, a receipt), so a wait that
 * ends while nothing can test is not used up.
 */
export const sweep = internalMutation({
  args: {
    rolloutId: v.optional(v.id('sniRollouts')),
    // With `rolloutId`: only this node's listener ("Test again" on one node).
    listenerId: v.optional(v.id('relayListeners')),
    // The next page of a sweep, and the tests it has started so far.
    cursor: v.optional(v.string()),
    started: v.optional(v.number()),
  },
  handler: async (ctx, { rolloutId, listenerId, cursor, started: before }) => {
    const cfg = await resolveSniConfig(ctx.db);
    if (!cfg.enabled || !cfg.autoConfirm) return { started: 0, why: 'off' as const };
    if (!clientCheckService(process.env)) return { started: 0, why: 'not_configured' as const };
    if (!(await clientCheckServiceReady(ctx.db))) return { started: 0, why: 'unhealthy' as const };
    const now = Date.now();
    const retryAfterMs = cfg.autoTestRetryAfterHours * 3_600_000;
    let next: string | null = null;
    let rollouts: Doc<'sniRollouts'>[];
    if (rolloutId)
      rollouts = [await ctx.db.get(rolloutId)].filter((r): r is Doc<'sniRollouts'> => !!r);
    else {
      const page = await ctx.db
        .query('sniRollouts')
        .withIndex('by_phase_updated', (q) => q.eq('phase', 'panel_confirmed'))
        .paginate({ cursor: cursor ?? null, numItems: SWEEP_PAGE });
      rollouts = page.page;
      if (!page.isDone) next = page.continueCursor;
    }
    let started = before ?? 0;
    for (const r of rollouts) {
      if (started >= AUTO_PER_SWEEP) break;
      if (r.phase !== 'panel_confirmed') continue;
      const b = await ctx.db.get(r.bindingId);
      if (!b || b.generation !== r.generation) continue;
      // A name list switched off sends nothing new: no test either.
      if (!(await ctx.db.get(b.familyId))?.enabled) continue;
      // The family's usable names of the send: a receipt activates nothing else.
      const usable = new Set(
        (
          await ctx.db
            .query('sniNames')
            .withIndex('by_family_seq', (q) => q.eq('familyId', b.familyId))
            .collect()
        )
          .filter((n) => n.status === 'active' && n.qualification.state === 'ok')
          .map((n) => n.name),
      );
      const all = await ctx.db
        .query('sniAcceptanceReceipts')
        .withIndex('by_rollout', (q) => q.eq('rolloutId', r._id))
        .collect();
      const receipts = all.filter((x) => x.evidenceKind === 'client_check');
      for (const { relay, listener } of await boundListeners(ctx, b)) {
        if (started >= AUTO_PER_SWEEP) break;
        if (listenerId && listener._id !== listenerId) continue;
        const mine = receipts.filter((x) => x.listenerId === listener._id);
        // A run that died leaves its receipt `issued`: it lapses here.
        for (const x of mine)
          if (x.state === 'issued' && now > x.expiresAt)
            await ctx.db.patch(x._id, {
              state: 'expired',
              check: { at: now, verdict: null, code: 'lapsed', engines: [], control: false },
            });
        const active = new Set(
          (listener.tlsNames ?? []).filter((n) => n.status === 'active').map((n) => n.name),
        );
        // A cover-site router (convex/sniRouter.ts): a name is tested on a node
        // only after its own through-node check there, and a held name is
        // tested again while its conversion proves it.
        // A Re-prove (sniRouter.reprove) asks for fresh receipts of names the
        // node already offers: each is tested again until this rollout holds a
        // confirmed receipt for it (a witness one covers the generation, except
        // under a router, where every name is proven on its own).
        const reprove =
          r.kind === 'reprove'
            ? {
                // Whoever proved it: FCP's test or a person's test link.
                proven: new Set(
                  all
                    .filter((x) => x.listenerId === listener._id && x.state === 'confirmed')
                    .flatMap((x) => (x.isWitness && !b.router?.written ? r.names : [x.sni])),
                ),
              }
            : undefined;
        const pending = b.router?.written
          ? await routerPending(
              ctx.db,
              b,
              listener,
              r.names.filter((n) => usable.has(n)),
              reprove,
            )
          : reprove
            ? r.names.filter((n) => usable.has(n) && !reprove.proven.has(n))
            : r.names.filter((n) => usable.has(n) && !active.has(n));
        if (pending.length === 0) continue;
        const restart = autoRetryDue(mine, now, retryAfterMs);
        if (!restart && !autoTestDue(mine, now)) continue;
        const edge = await testAddress(ctx, relay, listener);
        if (!edge) continue;
        const sni = r.witness && pending.includes(r.witness) ? r.witness : pending[0]!;
        let c: Awaited<ReturnType<typeof receiptContextOf>>;
        try {
          c = await receiptContextOf(ctx.db, { rolloutId: r._id, edgeId: edge._id, sni });
        } catch (err) {
          if (err instanceof ConvexError) continue;
          throw err;
        }
        if (restart) {
          const count = await setAsideRound(ctx, mine, now);
          await writeAuditLog(ctx, {
            actorType: 'system',
            action: 'edge.sni.names.auto_retry',
            targetType: 'relay_listener',
            targetId: listener._id,
            payload: {
              relaySlug: relay.slug,
              listenerKey: listener.listenerKey,
              generation: r.generation,
              count,
              hours: cfg.autoTestRetryAfterHours,
            },
          });
        }
        const receiptId = await ctx.db.insert('sniAcceptanceReceipts', {
          rolloutId: r._id,
          generation: c.generation,
          relayId: c.relayId,
          listenerId: c.listenerId,
          edgeId: edge._id,
          sni: c.sni,
          isWitness: c.isWitness,
          expectedToken: c.expectedToken,
          endpoint: c.binding.endpoint,
          listenerRevision: c.binding.listenerRevision,
          configHash: c.binding.configHash,
          evidenceKind: 'client_check',
          state: 'issued',
          issuedAt: now,
          expiresAt: now + AUTO_RECEIPT_TTL_MS,
        });
        await ctx.scheduler.runAfter(started * AUTO_STAGGER_MS, internal.sniAutoConfirm.run, {
          receiptId,
        });
        started++;
      }
    }
    if (next !== null && started < AUTO_PER_SWEEP)
      await ctx.scheduler.runAfter(0, internal.sniAutoConfirm.sweep, { cursor: next, started });
    return { started: started - (before ?? 0), why: null };
  },
});

/**
 * Set a stopped round of FCP's tries aside ("Test again", by a person or by
 * FCP after its wait): they stay as history, marked `setAsideAt`, and no
 * longer count. History stays bounded: one earlier round kept (the one set
 * aside now), any round set aside before it deleted (the audit row says how
 * many it held). A run that died left its receipt `issued` past its expiry: it
 * counted as a try, so it lapses and is set aside too. Stopped means none is
 * running. Returns how many were set aside.
 */
async function setAsideRound(
  ctx: MutationCtx,
  rows: readonly Doc<'sniAcceptanceReceipts'>[],
  now: number,
): Promise<number> {
  let setAside = 0;
  for (const x of rows) {
    if (x.setAsideAt !== undefined) {
      await ctx.db.delete(x._id);
      continue;
    }
    if (x.state === 'issued' && now <= x.expiresAt) continue;
    await ctx.db.patch(x._id, {
      setAsideAt: now,
      ...(x.state === 'issued'
        ? {
            state: 'expired' as const,
            check: { at: now, verdict: null, code: 'lapsed', engines: [], control: false },
          }
        : {}),
    });
    setAside++;
  }
  return setAside;
}

/**
 * "Test again" on a node where FCP stopped testing a send: the tries it used are
 * set aside (kept as history, no longer counted) and a sweep of the send starts
 * now, so the node gets `AUTO_MAX_FAILURES` more (and FCP's own wait for its
 * next round starts over from wherever this one stops). Only while testing by FCP is
 * on and the send is still the one the backend holds; only where it stopped
 * (a test still running or still due needs nothing). The test is the same as
 * the sweep's, with every guard: this only gives it more tries.
 */
export const testAgain = internalMutation({
  args: {
    rolloutId: v.id('sniRollouts'),
    relaySlug: v.string(),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { rolloutId, relaySlug, actorAdminId }) => {
    const no = (code: string, message: string): never => {
      throw new ConvexError({ code, message });
    };
    const cfg = await resolveSniConfig(ctx.db);
    if (!cfg.enabled || !cfg.autoConfirm)
      return no('edge.sni.auto_test_off', 'Testing by FCP is switched off');
    const r = await ctx.db.get(rolloutId);
    if (!r) return no('not_found', 'No such send');
    const b = await ctx.db.get(r.bindingId);
    if (r.phase !== 'panel_confirmed' || !b || b.generation !== r.generation)
      return no('conflict', 'This send is no longer the one the backend holds');
    const mine = (await boundListeners(ctx, b)).find((x) => x.relay.slug === relaySlug);
    if (!mine) return no('not_found', 'This node does not serve the transport of this send');
    const now = Date.now();
    const rows = (
      await ctx.db
        .query('sniAcceptanceReceipts')
        .withIndex('by_rollout', (q) => q.eq('rolloutId', rolloutId))
        .collect()
    ).filter((x) => x.evidenceKind === 'client_check' && x.listenerId === mine.listener._id);
    const before = autoTestOf(rows, now);
    if (before?.state !== 'stopped')
      return no('conflict', 'FCP has not stopped testing this send on this node');
    const setAside = await setAsideRound(ctx, rows, now);
    await writeAuditLog(ctx, {
      ...(actorAdminId
        ? { actorType: 'admin' as const, actorId: actorAdminId }
        : { actorType: 'system' as const }),
      action: 'edge.sni.names.test_again',
      targetType: 'relay_listener',
      targetId: mine.listener._id,
      payload: {
        relaySlug,
        listenerKey: mine.listener.listenerKey,
        generation: r.generation,
        count: setAside,
      },
    });
    // This node's test, not the first three due elsewhere on the send.
    await ctx.scheduler.runAfter(0, internal.sniAutoConfirm.sweep, {
      rolloutId,
      listenerId: mine.listener._id,
    });
    return { ok: true as const, setAside };
  },
});

/** The receipt a run tests, while it is still FCP's and still open. */
export const runContext = internalQuery({
  args: { receiptId: v.id('sniAcceptanceReceipts') },
  handler: async (ctx, { receiptId }) => {
    const rc = await ctx.db.get(receiptId);
    if (!rc || rc.evidenceKind !== 'client_check' || rc.state !== 'issued') return null;
    if (Date.now() > rc.expiresAt) return null;
    return { edgeId: rc.edgeId, sni: rc.sni };
  },
});

const bindingV = v.object({
  endpoint: v.string(),
  listenerKey: v.string(),
  listenerRevision: v.number(),
  configHash: v.string(),
});

const resultV = v.union(
  v.object({ checked: v.literal(false), code: v.string(), detail: v.optional(v.string()) }),
  v.object({
    checked: v.literal(true),
    verdict: clientCheckVerdictV,
    ok: v.boolean(),
    engines: v.array(clientCheckEngineVerdictV),
    control: v.boolean(),
    binding: bindingV,
  }),
);

/**
 * One test of a send's name on one node: the receipt's test link through its
 * address, by every engine the service holds, against the same address with a
 * name members get now. Records the outcome on the receipt (`settle`).
 */
export const run = internalAction({
  args: { receiptId: v.id('sniAcceptanceReceipts') },
  handler: async (ctx, { receiptId }): Promise<{ state: string | null }> => {
    const rc = await ctx.runQuery(internal.sniAutoConfirm.runContext, { receiptId });
    if (!rc) return { state: null };
    const settle = (result: Infer<typeof resultV>) =>
      ctx.runMutation(internal.sniAutoConfirm.settle, { receiptId, result });
    const svc = clientCheckService(process.env);
    if (!svc) return settle({ checked: false, code: 'not_configured' });
    const deadline = Date.now() + CLIENT_CHECK_BUDGET_MS;
    const c = await ctx.runQuery(internal.edgeClientCheck.context, { edgeId: rc.edgeId });
    if (!c) return settle({ checked: false, code: 'link_unavailable', detail: 'not_found' });
    if (c.layer === 'l7') return settle({ checked: false, code: 'not_l4' });
    const j = await checkWithControl(ctx, {
      svc,
      deadline,
      engines: c.engines,
      expectedEgress: c.expectedEgress,
      expectedRefusals: c.expectedRefusals,
      candidate: { edgeId: rc.edgeId, opts: { candidateSni: rc.sni } },
      // The same address: it tells the name from the node's own refusals, and
      // says nothing about where the address leads (a misrouted address takes
      // both sessions to the same wrong node), so the egress must be the node's.
      control: { edgeId: rc.edgeId },
      controlEgress: false,
    });
    return settle(
      j.checked
        ? {
            checked: true,
            verdict: j.verdict,
            ok: j.ok,
            engines: j.engines,
            control: j.control,
            binding: j.binding,
          }
        : { checked: false, code: j.code, ...(j.detail ? { detail: j.detail } : {}) },
    );
  },
});

/**
 * A run's outcome. A pass confirms the receipt through `acceptReceipt` (every
 * guard of an operator's tick, again, from the live rows) only while both
 * switches are still on and the sessions proved the configuration the receipt
 * is bound to; anything else leaves it for a person and says why.
 */
export const settle = internalMutation({
  args: { receiptId: v.id('sniAcceptanceReceipts'), result: resultV },
  handler: async (ctx, { receiptId, result }): Promise<{ state: string | null }> => {
    const rc = await ctx.db.get(receiptId);
    if (!rc || rc.evidenceKind !== 'client_check' || rc.state !== 'issued')
      return { state: rc?.state ?? null };
    const now = Date.now();
    const check = result.checked
      ? {
          at: now,
          verdict: result.verdict,
          code: null,
          engines: result.engines.map((e) => ({
            engine: e.engine,
            code: e.code,
            engineVersion: e.engineVersion,
          })),
          control: result.control,
        }
      : {
          at: now,
          verdict: null,
          // `link_unavailable` carries the link's refusal (`edge.test_account_used_up`).
          code: result.detail ? `${result.code}:${result.detail}` : result.code,
          engines: [],
          control: false,
        };
    const engines = check.engines.map((e) => `${e.engine}:${e.code}`).join(' ');
    const relay = await ctx.db.get(rc.relayId);
    const listener = await ctx.db.get(rc.listenerId);
    const noted = async (
      state: 'failed' | 'superseded' | 'expired',
      outcome: 'failed' | 'could_not_check' | 'voided',
      code: string | null,
    ) => {
      await ctx.db.patch(rc._id, { state, check: { ...check, code: code ?? check.code } });
      await writeAuditLog(ctx, {
        actorType: 'system',
        action: 'edge.sni.names.tested',
        targetType: 'relay_listener',
        targetId: rc.listenerId,
        payload: {
          relaySlug: relay?.slug ?? '',
          listenerKey: listener?.listenerKey ?? '',
          generation: rc.generation,
          outcome,
          verdict: check.verdict ?? '',
          code: code ?? check.code ?? '',
          engines,
        },
      });
      return { state };
    };
    if (!result.checked) return noted('failed', 'could_not_check', null);
    if (!result.ok)
      return noted(
        'failed',
        result.verdict === 'node_unreachable' ? 'could_not_check' : 'failed',
        null,
      );
    // The sessions proved the configuration the link was built from: the receipt's, or nothing.
    if (
      result.binding.endpoint !== rc.endpoint ||
      result.binding.listenerRevision !== rc.listenerRevision ||
      result.binding.configHash !== rc.configHash
    )
      return noted('superseded', 'voided', 'edge.sni.binding_changed');
    const cfg = await resolveSniConfig(ctx.db);
    if (!cfg.enabled || !cfg.autoConfirm) return noted('superseded', 'voided', 'switched_off');
    // The name list switched off while the test ran: it sends nothing new.
    const rollout = await ctx.db.get(rc.rolloutId);
    const binding = rollout ? await ctx.db.get(rollout.bindingId) : null;
    const family = binding ? await ctx.db.get(binding.familyId) : null;
    if (binding && !family?.enabled) return noted('superseded', 'voided', 'list_off');
    const out = await acceptReceipt(ctx, rc, { kind: 'client_check', engines });
    if (!out.ok) return noted(out.state ?? 'superseded', 'voided', out.code);
    // A person proved it first: theirs stands, this one writes nothing.
    if (out.already) return noted('superseded', 'voided', 'already_proven');
    await ctx.db.patch(rc._id, { check });
    // A name that proves only itself: the node's next waiting name is tested next.
    if (!rc.isWitness)
      await ctx.scheduler.runAfter(AUTO_STAGGER_MS, internal.sniAutoConfirm.sweep, {
        rolloutId: rc.rolloutId,
      });
    return { state: 'confirmed' };
  },
});

/**
 * Before deploying a build from before FCP's own test of a send: its schema has
 * no `client_check` receipts, no `failed` state and no `check`, so a push is
 * refused while any row holds one. FCP's receipts are deleted (what they
 * activated stays on the listeners; an operator's receipts are untouched), a
 * page per run, the rest scheduled. Run with no arguments; run it again if the
 * push is still refused.
 */
export const clearForRollback = internalMutation({
  args: { cursor: v.optional(v.union(v.string(), v.null())) },
  handler: async (ctx, { cursor }) => {
    const page = await ctx.db
      .query('sniAcceptanceReceipts')
      .paginate({ cursor: cursor ?? null, numItems: 200 });
    let cleared = 0;
    for (const rc of page.page)
      if (rc.evidenceKind === 'client_check' || rc.state === 'failed' || rc.check !== undefined) {
        await ctx.db.delete(rc._id);
        cleared++;
      }
    if (!page.isDone)
      await ctx.scheduler.runAfter(0, internal.sniAutoConfirm.clearForRollback, {
        cursor: page.continueCursor,
      });
    return { cleared, done: page.isDone };
  },
});
