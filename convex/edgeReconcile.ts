/**
 * Origin reconcile cron (`edge-reconcile`): the recovery loop that makes the
 * rotation machine safe to interrupt anywhere.
 *
 *  1. re-kick rotations whose next step went stale (a crashed action);
 *  2. settle edges with an unknown external outcome — an expired op claim or an
 *     `unresolved` step — by DISCOVERING (never by re-running the step);
 *  3. non-destructive health refresh for live managed edges; a published edge
 *     the provider no longer has is dropped from the pool (drift audit);
 *  4. drained / failed / cancelled edges become destroy runs; each child
 *     resource walks `present → delete_requested → confirmed_gone` under a
 *     claim, reverse allocation order; the edge is `destroyed` only when every
 *     child is confirmed gone; the attempt cap parks it as `needs_operator`;
 *  5. pool upkeep (config-gated: `edge.enabled` AND the per-action flag —
 *     `autoPublishStandby` / `autoProvisionToDesired`; a manual `start` runs
 *     regardless; a `setupOwned` origin is skipped): listener-aware — first
 *     every deployed, enabled listener without a template edge gets its own
 *     standby published or a provision FOR IT (after `ensureCapacity` raised /
 *     expanded `desiredPublished`), then the origin-wide fill to the
 *     wanted count (`desiredPublished`, or what the locations ask for on a node
 *     whose pool follows them: lib/edges/poolCapacity.ts), then spares (`standbyPerRelay` origin-wide plus
 *     `standbyPerListener` per coverage listener). No address is bought to
 *     fill a slot while a spare that would take it awaits its test (or, with
 *     `autoPublishStandby` off, the operator's publish), nor one that could
 *     not take it (`upkeepFillRefusal`: the slot is held for a set location
 *     automatic work cannot use yet), nor one the account's monthly cap would
 *     refuse (no run is started only to fail);
 *  6. finish origin deletes once every managed edge is destroyed.
 *
 * A quarantined origin is hands-off: nothing here describes, drops, destroys or
 * publishes on it until the operator resolves the quarantine.
 *
 * Every provider call runs under an edge op claim; every DB change is a
 * mutation in edges / origins / edgeRotations / edgeReconcileMutations.
 */
import { staleCountDue } from './edgeOwnPools';
import { ConvexError } from 'convex/values';
import { internalAction } from './_generated/server';
import type { ActionCtx } from './_generated/server';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import { runWithCronOutcome } from './cronHeartbeat';
import {
  EDGE_PLUMBING,
  originPolicy,
  qualificationRenewLeadMs,
  type EdgeConfig,
} from './lib/edgeConfig';
import { isDiscoverable } from './edges';
import {
  EDGE_LIVE_STATUSES,
  coverageListeners,
  freeSlotCount,
  publishedCount,
  uncoveredListeners,
} from './lib/edges/pool';
import { hasPublishableAddress } from './lib/edges/ip';
import { heldCandidate } from './lib/edges/drainHold';
import { parseIntent } from './lib/edges/intent';
import type { EdgeFailure } from './lib/edges/rotation';
import { sharedTeardownLockKey, stepLockKey } from './edgeRotations';
import { setupRunsPass } from './edgeSetupRuns';
import { EDGE_PROVIDER_CAPABILITIES } from './lib/edges/providers/capabilities';
import { PLANS_PER_TICK } from './lib/edges/pricing';
import type {
  Discovery,
  EdgeDescription,
  DestroyOutcome,
  ResourceStep,
} from './lib/edges/providers/types';

type Edge = Doc<'edges'>;

/**
 * Every non-destroyed edge of the fleet, a page at a time per status (each
 * page a query of its own, so no single read nears Convex's limit however
 * large the fleet). The pages are not one snapshot: an edge that changed
 * status between two pages is kept once, as last read; one missed that way
 * is picked up next tick.
 */
async function allLiveEdges(ctx: ActionCtx): Promise<Edge[]> {
  const byId = new Map<string, Edge>();
  for (const status of EDGE_LIVE_STATUSES) {
    let cursor: string | null = null;
    for (;;) {
      const res: { page: Edge[]; isDone: boolean; continueCursor: string } = await ctx.runQuery(
        internal.edges.listLive,
        { status, cursor },
      );
      for (const e of res.page) byId.set(e._id as string, e);
      if (res.isDone) break;
      cursor = res.continueCursor;
    }
  }
  return [...byId.values()];
}

const MAX_DISCOVER_ATTEMPTS = 3;
/**
 * Consecutive `unresolved` confirmDestroyed passes on one resource before the
 * idempotent delete is re-issued (a thrown runDestroy may never have reached the
 * provider, so confirming alone could wait forever).
 */
export const MAX_CONFIRM_ATTEMPTS = 3;

export interface ReconcileReport {
  rekicked: number;
  settled: number;
  described: number;
  dropped: number;
  destroying: number;
  destroyed: number;
  started: number;
  published: number;
  finalizedDeletes: number;
  /** Drained L7 fronts kept up this pass for apps that have not refreshed (convex/edgeDrainHolds.ts). */
  drainHeld: number;
  errors: number;
}

/**
 * Short, body-free text for a thrown error. Provider ops cross the action
 * boundary as `ConvexError<EdgeProviderOpsFailure>` (edgeProviderOps.ts): the
 * code is `err.data.code` (a timeout shows as its own code). Anything else
 * contributes only its message.
 */
function errText(err: unknown): string {
  if (err instanceof ConvexError) {
    const d = err.data as { code?: string; message?: string; timedOut?: boolean } | string;
    if (typeof d === 'string') return d.slice(0, 120);
    return (d.code ?? (d.timedOut ? 'timeout' : d.message) ?? 'error').slice(0, 120);
  }
  return (err instanceof Error ? err.message : String(err)).slice(0, 120);
}

/**
 * A failed destroy call as the edge records it: the code, and with it the
 * provider's HTTP status and its own (already scrubbed) words when the call
 * was refused. They outlive the walk: `destroyExhausted` keeps them on the
 * parked edge, where they are the reason the operator needs to read.
 */
export function destroyFailure(err: unknown): EdgeFailure {
  const d =
    err instanceof ConvexError && typeof err.data === 'object' && err.data !== null
      ? (err.data as { status?: unknown; detail?: unknown })
      : {};
  return {
    step: 'destroy',
    code: errText(err),
    ...(typeof d.status === 'number' ? { status: d.status } : {}),
    ...(typeof d.detail === 'string' && d.detail ? { detail: d.detail } : {}),
  };
}

/**
 * The provider-facing spec; `transport` rides along so a udp slot is refused
 * before any call. An L7 edge's hostname and origin transport come from its
 * FROZEN intent, so a settings edit since the edge was planned cannot make
 * discovery look for a different host than the one that was created.
 */
function specOf(edge: Edge) {
  const intent = parseIntent(edge.provisionIntent);
  return {
    name: edge.name,
    listeners: edge.listeners.map((l) => ({
      edgePort: l.edgePort,
      members: [{ address: l.originAddress, port: l.originPort }],
      ...(l.transport ? { transport: l.transport } : {}),
    })),
    ...(intent ? { hostname: intent.hostname, originTransport: intent.originTransport } : {}),
  };
}

/**
 * The ledger `deleteState` after a destroy outcome. `still_present` = the
 * delete never landed → back to `present` so the next pass RE-ISSUES the
 * delete instead of confirming forever; `unresolved` keeps whatever the walk
 * had (a never-issued delete stays `present`, a requested one stays requested).
 */
export function deleteStateAfter(
  prior: Edge['resources'][number]['deleteState'],
  out: DestroyOutcome,
): Edge['resources'][number]['deleteState'] {
  switch (out.status) {
    case 'confirmed_gone':
      return 'confirmed_gone';
    case 'delete_requested':
      return 'delete_requested';
    case 'still_present':
      return 'present';
    default:
      return prior;
  }
}

function ledgerOf(edge: Edge) {
  return { steps: edge.steps, resources: edge.resources };
}

function stepOf(s: Edge['steps'][number]): ResourceStep {
  return {
    id: s.stepId,
    kind: s.kind as ResourceStep['kind'],
    resourceName: s.resourceName,
    discoverability: s.discoverability ?? 'by_name',
  };
}

export const run = internalAction({
  args: {},
  handler: async (ctx): Promise<ReconcileReport> =>
    runWithCronOutcome(ctx, 'edge-reconcile', () => reconcile(ctx)),
});

export async function reconcile(ctx: ActionCtx): Promise<ReconcileReport> {
  const report: ReconcileReport = {
    rekicked: 0,
    settled: 0,
    described: 0,
    dropped: 0,
    destroying: 0,
    destroyed: 0,
    started: 0,
    published: 0,
    finalizedDeletes: 0,
    drainHeld: 0,
    errors: 0,
  };
  const cfg = await ctx.runQuery(internal.edgeReconcileMutations.configSnapshot, {});
  const now = Date.now();

  // 0. Record the action runtime's Node version (dashboard; the deploy guard enforces the floor).
  // Hourly, not every tick: reading it starts a Node action.
  try {
    if (await ctx.runQuery(internal.edgeReconcileMutations.runtimeCheckDue, { now })) {
      const info = await ctx.runAction(internal.edgeProviderOps.runtimeInfo, {});
      await ctx.runMutation(internal.edgeReconcileMutations.recordRuntime, {
        nodeVersion: info.nodeVersion,
      });
    }
  } catch (err) {
    console.warn(`[edge-reconcile] runtimeInfo unavailable: ${errText(err)}`);
  }

  // 1. Re-kick stale rotations.
  const stale = await ctx.runQuery(internal.edgeRotations.listStale, { now });
  for (const rotationId of stale) {
    await ctx.runMutation(internal.edgeRotations.rekick, { rotationId });
    report.rekicked++;
  }

  // 1a. Guided setup runs: re-kick a run whose step never ran, re-fire a
  // terminal hook that never landed (the run machine's own crash safety).
  try {
    const r = await setupRunsPass(ctx);
    report.rekicked += r.rekicked + r.hooked;
  } catch (err) {
    report.errors++;
    console.warn(`[edge-reconcile] setup runs: ${errText(err)}`);
  }

  // 1b. L7 auto-trust: an unqualified L7 account whose active edge now holds
  // a current proof for its effective template is trusted (bounded: the
  // accounts table is operator-scale; L4 accounts are never looked at).
  try {
    await ctx.runMutation(internal.edgeProviderAccounts.reconcileAutoQualification, {});
  } catch (err) {
    report.errors++;
    console.warn(`[edge-reconcile] auto-qualification sweep: ${errText(err)}`);
  }

  // 1c. A system `partial` rung that no longer describes the live configuration
  // (re-addressed edge, changed listener, no probe settled since) is cleared.
  try {
    let cursor: string | null = null;
    for (;;) {
      const res: { isDone: boolean; continueCursor: string } = await ctx.runMutation(
        internal.edgeVerification.reconcilePartialRungs,
        { cursor },
      );
      if (res.isDone) break;
      cursor = res.continueCursor;
    }
  } catch (err) {
    report.errors++;
    console.warn(`[edge-reconcile] partial-rung sweep: ${errText(err)}`);
  }

  const edges = await allLiveEdges(ctx);
  const origins = await ctx.runQuery(internal.relays.listAll, {});
  const rotatingOrigins = new Set(
    origins.filter((o) => o.activeRotationId).map((o) => o._id as string),
  );
  const quarantinedOrigins = new Set(
    origins.filter((o) => o.quarantine).map((o) => o._id as string),
  );

  // Published L7 fronts whose proof is due for RENEWAL this tick. An expired
  // qualification makes the edge ineligible for rendering the instant it
  // lapses (`edgeRender.publishedEdgesOf`), so renewing only after the expiry
  // would flap a healthy front out of every new body until the next tick. The
  // ones closest to expiry go first, and the tick's budget is config-driven
  // because each proof is an outbound session.
  const renewLead = qualificationRenewLeadMs();
  const expiryOf = (e: Edge) => e.frontQualification?.expiresAt ?? 0;
  const requalifyDue = new Set(
    edges
      .filter(
        (e) =>
          (e.layer ?? 'l4') === 'l7' &&
          e.publication === 'published' &&
          e.managed &&
          !!e.accountId &&
          ['active', 'draining'].includes(e.status) &&
          !quarantinedOrigins.has(e.relayId as string) &&
          !rotatingOrigins.has(e.relayId as string) &&
          expiryOf(e) - now <= renewLead,
      )
      .sort((a, b) => expiryOf(a) - expiryOf(b))
      .slice(0, EDGE_PLUMBING.l7MaxRequalifyPerTick)
      .map((e) => e._id as string),
  );

  for (const edge of edges) {
    // Nothing bypasses a quarantine: no describe, drop, destroy or forget.
    if (quarantinedOrigins.has(edge.relayId as string)) continue;
    const inRotation = rotatingOrigins.has(edge.relayId as string);
    // A drained edge is removed only while no rotation runs on its origin: the
    // edge a replace swapped out is what its rollback puts back, so its drain
    // ending mid-run (a stuck flip) must not destroy it under the rollback.
    const drained =
      edge.status === 'draining' &&
      edge.drainUntil !== undefined &&
      edge.drainUntil <= now &&
      !inRotation;
    if (!edge.managed || !edge.accountId) {
      // Observe-only edges: nothing to discover, describe or destroy. A failed /
      // cancelled adopted row is simply forgotten, and so is a DRAINING one once
      // its drain has elapsed: FCP never calls a provider for it, so without
      // this it would stay `draining` for good, keep its origin's delete from
      // finishing and keep counting against the account's live-edge cap.
      if (drained || ['failed', 'cancelled', 'destroying'].includes(edge.status)) {
        await ctx.runMutation(internal.edges.patchEdge, {
          edgeId: edge._id,
          status: 'destroyed',
        });
        report.destroyed++;
      }
      continue;
    }
    try {
      // 2. Settle unknown outcomes (outside a running rotation, which does this itself).
      if (!inRotation && isDiscoverable(edge, now)) {
        await settleEdge(ctx, cfg, edge, report);
        continue;
      }
      // 4. Destroy runs.
      if (edge.status === 'destroying') {
        await destroyStep(ctx, cfg, edge, report);
        continue;
      }
      // An edge that becomes `destroying` starts its walk in the same pass.
      const destroyNow = async () => {
        await ctx.runMutation(internal.edges.patchEdge, {
          edgeId: edge._id,
          status: 'destroying',
        });
        report.destroying++;
        const fresh = await ctx.runQuery(internal.edges.get, { id: edge._id });
        if (fresh?.status === 'destroying') await destroyStep(ctx, cfg, fresh, report);
      };
      if (drained) {
        // A drained L7 front may be held up while apps that fetched during its
        // published window still hold it (lib/edges/drainHold.ts); a held one
        // goes on to the health refresh below like any live edge.
        const held =
          heldCandidate(edge, now) &&
          (await ctx.runMutation(internal.edgeDrainHolds.judge, { edgeId: edge._id })).hold;
        if (!held) {
          await destroyNow();
          continue;
        }
        report.drainHeld++;
      }
      if ((edge.status === 'failed' || edge.status === 'cancelled') && !inRotation) {
        // Only once every step is settled (done or confirmed absent): unresolved
        // steps went through settleEdge above. And never while a call is still
        // out (a run cancelled during a create): what it builds is recorded by
        // its settle, which a destroy now would clear and lose.
        if (
          !edge.currentOp &&
          !edge.steps.some((s) =>
            ['requested', 'unresolved', 'ambiguous', 'needs_operator'].includes(s.state),
          )
        )
          await destroyNow();
        continue;
      }
      // 3. Health refresh for live edges (non-destructive).
      if (['active', 'draining'].includes(edge.status) && !inRotation) {
        const staleHealth = (edge.lastHealthAt ?? 0) + EDGE_PLUMBING.pollMs * 10 <= now;
        // The proof has its own clock: a front whose health was refreshed a
        // minute ago still has to be re-proven before its qualification lapses.
        if (!staleHealth && !requalifyDue.has(edge._id as string)) continue;
        if (staleHealth) {
          const desc: EdgeDescription = await ctx.runAction(internal.edgeProviderOps.describe, {
            accountId: edge.accountId,
            ledger: ledgerOf(edge),
            edgeId: edge._id,
          });
          // A `gone` describe acts (status transition + pool drop + epoch bump,
          // in that ONE mutation) only on the second consecutive observation.
          const rec = await ctx.runMutation(internal.edges.recordDescribe, {
            edgeId: edge._id,
            state: desc.state,
            addresses: desc.addresses,
            health: desc.health,
            resources: desc.resources,
            // L7 adapters report DNS + certificate readiness; the `front`
            // dimension follows the stored qualification, not the adapter.
            readiness: desc.readiness,
            ...(desc.edgePort !== undefined ? { edgePort: desc.edgePort } : {}),
          });
          report.described++;
          if (rec?.dropped) report.dropped++;
        }
        // A published L7 front's proof is renewed BEFORE it lapses, so a
        // healthy front never drops out of the rendered pool waiting for the
        // next tick. A re-proof that FAILS still takes it out at once: the
        // stored `ok:false` is what the renderer reads.
        if (requalifyDue.has(edge._id as string))
          await ctx.runAction(internal.frontQualifyOps.run, { edgeId: edge._id });
      }
    } catch (err) {
      report.errors++;
      console.warn(`[edge-reconcile] edge ${edge._id}: ${errText(err)}`);
    }
  }

  // 4b. Backend Host operations: re-observe unresolved creates/deletes, remove the
  // FCP-owned Hosts of retired listeners and deleting origins (read-back confirmed),
  // settle the direct-Host hide ledger and re-observe bound guided origins.
  try {
    await ctx.runAction(internal.hostOps.reconcileHosts, {});
  } catch (err) {
    report.errors++;
    console.warn(`[edge-reconcile] host ops: ${errText(err)}`);
  }

  // 4c. Restore workflows (edgeRestore.ts): one phase per origin per tick.
  try {
    await ctx.runAction(internal.edgeRestore.reconcilePass, {});
  } catch (err) {
    report.errors++;
    console.warn(`[edge-reconcile] restore: ${errText(err)}`);
  }

  // 4d. Temporary test credentials: remove expired or released keys (a durable
  // obligation independent of any setup run; bounded retries, then attention).
  try {
    await ctx.runAction(internal.edgeTestCredentials.sweep, {});
  } catch (err) {
    report.errors++;
    console.warn(`[edge-reconcile] test credential sweep: ${errText(err)}`);
  }

  // 4d'. FCP's own client check (edgeClientCheck.ts): a trusted location whose
  // owner ticked an address there gets that tick as its evidence (shown on the
  // account page), and the service is asked how it is, so
  // attention says when it stopped answering (nothing when it is not set up).
  try {
    await ctx.runMutation(internal.edgeVerification.fillTickedEvidence, {});
  } catch (err) {
    report.errors++;
    console.warn(`[edge-reconcile] ticked evidence: ${errText(err)}`);
  }
  try {
    await ctx.runAction(internal.edgeClientCheck.refreshHealth, {});
  } catch (err) {
    report.errors++;
    console.warn(`[edge-reconcile] client check health: ${errText(err)}`);
  }

  // 4e. Shared certificates (one wildcard per account and zone, docs/edges.md
  // § "L7 edges"): its state on the zone's location, so a renewal or a
  // failure is visible (and raised) without a rotation having to wait on it.
  try {
    const zones = await ctx.runQuery(internal.edgeProviderAccounts.listForSharedCertificates, {
      now,
    });
    for (const { accountId, locationId } of zones) {
      try {
        await ctx.runAction(internal.edgeProviderOps.refreshSharedCertificate, {
          accountId,
          locationId,
        });
      } catch (err) {
        report.errors++;
        console.warn(`[edge-reconcile] shared certificate ${locationId}: ${errText(err)}`);
      }
    }
  } catch (err) {
    report.errors++;
    console.warn(`[edge-reconcile] shared certificates: ${errText(err)}`);
  }

  // 4f. Plans and prices (docs/edges.md § "Plans and prices"): a few locations
  // per pass whose plans are a day old are read again (a failed read waits an
  // hour), so a price change shows before the next edge is created.
  try {
    const due = await ctx.runQuery(internal.edgePlans.staleForRefresh, {
      now,
      limit: PLANS_PER_TICK,
    });
    for (const { accountId, locationId } of due)
      await ctx.runAction(internal.edgeProviderOps.refreshPlans, { accountId, locationId });
  } catch (err) {
    report.errors++;
    console.warn(`[edge-reconcile] plans: ${errText(err)}`);
  }

  // 4g. Names for load balancer addresses (edgeNames.ts): every name being
  // made, moved or removed gets a pass, a live one whose address changed is
  // written again, and an address that wants a name and has none gets one.
  try {
    await namesPass(ctx, edges, report);
  } catch (err) {
    report.errors++;
    console.warn(`[edge-reconcile] names: ${errText(err)}`);
  }

  // 5. Pool upkeep + 6. origin deletes. While the maintenance switch is on,
  // upkeep (new provisioning / publishing) is not admitted; deletes still finish.
  const maintenance = await ctx.runQuery(internal.edgeMaintenance.state, {});
  let starts = 0;
  for (const origin of origins) {
    try {
      if (origin.deleting) {
        const r = await ctx.runMutation(internal.relays.finalizeDelete, { id: origin._id });
        if (r.removed) report.finalizedDeletes++;
        continue;
      }
      // A country on its own addresses: once an hour, how many of its keys
      // still hold a body from before its cutover (counts only).
      if (staleCountDue(origin, now))
        await ctx.scheduler.runAfter(0, internal.edgeOwnPools.countStale, { relayId: origin._id });
      // A country's default picks: written onto a ready node (or taken away);
      // the next pass fills their counts from the set as it now stands.
      const defaults = await ctx.runMutation(internal.edgeCountryDefaults.applyToNode, {
        relayId: origin._id,
      });
      if (defaults.changed) continue;
      // A pool that follows its locations is sized from them before any switch
      // that holds automatic work back (it buys nothing, only writes the count),
      // unless a run, a quarantine, a setup or a restore holds the pool still.
      if (!origin.quarantine && !origin.activeRotationId && !origin.setupOwned && !origin.restore)
        await ctx.runMutation(internal.relays.followPoolLocations, { relayId: origin._id });
      if (!origin.enabled || origin.quarantine || origin.activeRotationId) continue;
      // A guided setup owns the origin: nothing here publishes or provisions on it.
      if (origin.setupOwned) continue;
      // A restore workflow holds the pool still until it finishes.
      if (origin.restore) continue;
      // Automatic pool actions need the master switch; a manual start does not.
      if (!cfg.enabled) continue;
      if (maintenance.frozen) continue;
      if (starts >= EDGE_PLUMBING.maxReconcileStartsPerTick) continue;
      const originEdges = edges.filter((e) => e.relayId === origin._id);
      // A spare made for some countries is theirs (step 5W fills their count
      // with it): never one of the fills of what everyone is handed.
      const standbys = originEdges.filter(
        (e) =>
          e.status === 'active' &&
          e.publication === 'unpublished' &&
          hasPublishableAddress(e) &&
          !e.audienceIntent?.length,
      );
      const standbysOf = (listenerId: string) =>
        standbys.filter((e) => (e.listenerId as string) === listenerId);
      const provision = async (
        listenerId: string | null,
        publishOnDone: boolean,
        onlyLocationId?: Id<'edgeLocations'>,
        audience?: string[],
      ) => {
        // An automatic provision that just failed is not started again every
        // tick (each attempt pays for what it built before the failing step).
        if (
          await ctx.runQuery(internal.edgeRotations.autoProvisionBackingOff, {
            relayId: origin._id,
            now,
          })
        )
          return;
        // Nor is an address bought to fill a slot it could not take: every free
        // slot is held for a location of the set automatic work cannot use yet
        // (an untrusted one gets its first address by hand, tested; one outside
        // what the node was approved for needs a new review). Nor is a run
        // started that would only fail on the account's monthly cap: nothing
        // fails, so the first pass with room under the cap starts it
        // (attention `pool_below_desired` says what holds it meanwhile).
        if (
          await ctx.runQuery(internal.edgeRotations.upkeepFillRefusal, {
            relayId: origin._id,
            publishOnDone,
            ...(listenerId ? { listenerId: listenerId as Id<'relayListeners'> } : {}),
            ...(onlyLocationId ? { onlyLocationId } : {}),
            ...(audience?.length ? { audience } : {}),
          })
        )
          return;
        await ctx.runMutation(internal.edgeRotations.start, {
          relayId: origin._id,
          kind: 'provision',
          trigger: 'reconcile',
          publishOnDone,
          ...(listenerId ? { listenerId: listenerId as Id<'relayListeners'> } : {}),
          ...(onlyLocationId ? { onlyLocationId } : {}),
          ...(audience?.length ? { audience } : {}),
        });
        report.started++;
        starts++;
      };
      // Coverage first: `desiredPublished` follows the deployed listeners (raised
      // or expanded within the cap; at the cap the operator rebalances).
      const capacity = await ctx.runMutation(internal.relays.ensureCapacity, {
        relayId: origin._id,
      });
      const desired = capacity?.to ?? origin.desiredPublished;
      // How many addresses the node keeps in use: what its locations ask for
      // when its pool follows them (lib/edges/poolCapacity.ts), else `desired`.
      // A following node never buys an address only because a slot is empty:
      // it fills while its count is short or a location has nothing in use.
      const wanted = capacity?.wanted ?? desired;
      const followShort = (capacity?.followDeficit ?? 0) > 0;
      const listeners = await ctx.runQuery(internal.relayListeners.listByRelay, {
        relayId: origin._id,
      });
      const uncovered = uncoveredListeners(listeners);
      const publishedNow = publishedCount(origin.publishedEdgeIds);
      const free = freeSlotCount(origin.publishedEdgeIds, desired);
      // 5a. Listener-aware upkeep: every deployed, enabled listener without a
      // template edge gets its OWN standby published, else a provision FOR IT.
      // One listener per tick (each action occupies the origin).
      const target = free > 0 ? uncovered[0] : undefined;
      if (target) {
        const own = standbysOf(target.id);
        if (own.length > 0) {
          const res = await ctx.runMutation(internal.edgeReconcileMutations.publishStandby, {
            relayId: origin._id,
            candidates: own.map((e) => e._id),
            publish: cfg.autoPublishStandby,
          });
          if (res.published) {
            report.published++;
            continue;
          }
          if (res.rotationId) {
            report.started++;
            starts++;
            continue;
          }
          // The listener already has a spare that only the operator's endpoint
          // confirmation (or, spares going in use by hand, the operator's
          // publish) keeps out of the pool: do not pile up another one.
          if (res.awaitingVerification || res.ready) continue;
        }
        if (cfg.autoProvisionToDesired) {
          await provision(target.id, true);
          continue;
        }
        // Nothing automatic can cover it this tick; fall through to the origin-wide rules.
      }
      // 5L. Lanes (convex/edgeLanes.ts): the pool size follows them; an old open
      // address above target leaves once its transport's trusted lane is full;
      // a transport short of a lane gets a fitting spare, else a provision for
      // it (the lane is decided where the address is first published). The
      // origin-wide fill below is the lanes' job while they are on.
      const lanes =
        uncovered.length === 0
          ? await ctx.runMutation(internal.edgeLanes.reconcileLanes, { relayId: origin._id })
          : ({ kind: 'off' } as const);
      if (lanes.kind === 'retired') {
        report.published++;
        continue;
      }
      if (lanes.kind === 'short') {
        if (lanes.spares.length > 0) {
          const res = await ctx.runMutation(internal.edgeReconcileMutations.publishStandby, {
            relayId: origin._id,
            candidates: lanes.spares,
            publish: cfg.autoPublishStandby,
          });
          if (res.published) {
            report.published++;
            continue;
          }
          if (res.rotationId) {
            report.started++;
            starts++;
            continue;
          }
          if (res.awaitingVerification || res.ready) continue;
        }
        if (cfg.autoProvisionToDesired) {
          await provision(lanes.listenerId, true);
          continue;
        }
      }
      // 5W. Addresses per location (convex/edgePickWants.ts), lanes on or off: a
      // pick whose count a transport is short of gets a spare of it there, else
      // a provision for it at that location only (selection keeps every rule:
      // cooling, a refused location, trust, the account's cap; nothing is
      // bought where one of them holds it back, or with no free slot for it).
      // Some countries' own addresses (a pick's `audiences`) are counted here
      // too, over every pick holding them, and made for them.
      if (
        uncovered.length === 0 &&
        origin.providerSet?.some((p) => p.want !== undefined || p.audiences?.length)
      ) {
        const gap = await ctx.runQuery(internal.edgePickWants.nextCountGap, {
          relayId: origin._id,
        });
        if (gap && gap.spares.length > 0) {
          const res = await ctx.runMutation(internal.edgeReconcileMutations.publishStandby, {
            relayId: origin._id,
            candidates: gap.spares,
            publish: cfg.autoPublishStandby,
          });
          if (res.published) {
            report.published++;
            continue;
          }
          if (res.rotationId) {
            report.started++;
            starts++;
            continue;
          }
          if (res.awaitingVerification || res.ready) continue;
        }
        // A free slot is what it needs: at the cap part of the deficit may be
        // blocked while one more address still fits.
        if (gap?.mayProvision && cfg.autoProvisionToDesired && free > 0) {
          await provision(gap.listenerId, true, gap.locationId, gap.audience);
          continue;
        }
      }
      // 5O. Addresses only for some countries (edgeReconcileMutations.renewOutOfDate):
      // after an edit of an only location's countries, an address contained to
      // the old ones is renewed in its own slot (the pool never grows for it):
      // it leaves when current ones there are more than the count, else a tested
      // spare there takes its slot, else one spare is made there (one per pass).
      if (origin.providerSet) {
        const out = await ctx.runMutation(internal.edgeReconcileMutations.renewOutOfDate, {
          relayId: origin._id,
          publish: cfg.autoPublishStandby,
        });
        if (out.kind === 'retired' || out.kind === 'renewed') {
          report.published++;
          continue;
        }
        if (out.kind === 'needs_spare' && cfg.autoProvisionToDesired) {
          await provision(out.listenerId, false, out.locationId);
          continue;
        }
      }
      if (
        lanes.kind === 'off' &&
        (publishedNow < wanted || followShort) &&
        uncovered.length === 0
      ) {
        // 5b. Origin-wide fill (every listener covered): any publishable standby, else a provision.
        if (standbys.length > 0) {
          const res = await ctx.runMutation(internal.edgeReconcileMutations.publishStandby, {
            relayId: origin._id,
            candidates: standbys.map((e) => e._id),
            publish: cfg.autoPublishStandby,
          });
          if (res.published) {
            report.published++;
            continue;
          }
          if (res.rotationId) {
            report.started++;
            starts++;
            continue;
          }
          // A spare that only the operator's endpoint confirmation keeps out of
          // the pool (attention `spare_untested`), or, with spares going in use
          // by hand, one ready for the operator's publish: provisioning another
          // would pile up candidates every tick.
          if (res.awaitingVerification || res.ready) continue;
        }
        if (cfg.autoProvisionToDesired) {
          await provision(null, true);
          continue;
        }
      } else if (
        (lanes.kind === 'off' ? publishedNow >= wanted : lanes.kind === 'full') &&
        cfg.autoProvisionToDesired
      ) {
        // 5c. Spares: the origin-wide reserve (`standbyPerRelay`) plus
        // `standbyPerListener` verified standbys per coverage listener.
        const policy = originPolicy(origin, cfg);
        if (standbys.length < policy.standbyPerRelay) {
          await provision(null, false);
          continue;
        }
        const perListener = policy.standbyPerListener;
        const short = coverageListeners(listeners).find(
          (l) => standbysOf(l.id).length < perListener,
        );
        if (short) await provision(short.id, false);
      }
    } catch (err) {
      report.errors++;
      console.warn(`[edge-reconcile] origin ${origin.slug}: ${errText(err)}`);
    }
  }
  return report;
}

/** Discover the first unsettled step (or the expired op's target) and record what is there. */
async function settleEdge(ctx: ActionCtx, cfg: EdgeConfig, edge: Edge, report: ReconcileReport) {
  const accountId = edge.accountId!;
  const now = Date.now();
  // An expired claim on a destroy step: the delete may or may not have landed → confirm.
  if (edge.currentOp && edge.currentOp.expiresAt < now && edge.currentOp.kind === 'destroy_step') {
    const target = edge.resources.find((r) => r.resourceId === edge.currentOp!.target);
    const cl = await ctx.runMutation(internal.edges.claimOp, {
      edgeId: edge._id,
      kind: 'discover',
      target: edge.currentOp.target,
      claimMs: EDGE_PLUMBING.opClaimMs,
    });
    if (!cl.ok) return;
    if (!target) {
      await ctx.runMutation(internal.edges.settleOp, { edgeId: edge._id, opId: cl.opId });
      return;
    }
    const out: DestroyOutcome = await ctx.runAction(internal.edgeProviderOps.confirmDestroyed, {
      accountId,
      resource: target,
      ledger: ledgerOf(edge),
      edgeId: edge._id,
    });
    await ctx.runMutation(internal.edges.settleOp, {
      edgeId: edge._id,
      opId: cl.opId,
      resourceDeleteState: [
        {
          resourceId: target.resourceId,
          // An expired delete claim confirms against `delete_requested`: gone /
          // still deleting / not deleting (→ `present`, re-issued next pass).
          deleteState: deleteStateAfter('delete_requested', out),
        },
      ],
    });
    report.settled++;
    return;
  }
  const pending =
    edge.steps.find((s) => s.state === 'requested' || s.state === 'unresolved') ??
    (edge.currentOp ? edge.steps.find((s) => s.stepId === edge.currentOp!.target) : undefined);
  if (!pending) {
    // Only an expired non-destroy op with nothing pending: release it.
    if (edge.currentOp) {
      const cl = await ctx.runMutation(internal.edges.claimOp, {
        edgeId: edge._id,
        kind: 'discover',
        target: edge.currentOp.target,
        claimMs: EDGE_PLUMBING.opClaimMs,
      });
      if (cl.ok)
        await ctx.runMutation(internal.edges.settleOp, { edgeId: edge._id, opId: cl.opId });
    }
    return;
  }
  const cl = await ctx.runMutation(internal.edges.claimOp, {
    edgeId: edge._id,
    kind: 'discover',
    target: pending.stepId,
    claimMs: EDGE_PLUMBING.opClaimMs,
  });
  if (!cl.ok) return;
  // Discovery attempts live on the step, not the claim: every pass settles and
  // clears the claim, and adapters need ≥2 quiet looks before `confirmed_absent`.
  const discoverAttempt = (pending.discoverAttempts ?? 0) + 1;
  let disc: Discovery;
  try {
    disc = await ctx.runAction(internal.edgeProviderOps.discover, {
      accountId,
      spec: specOf(edge),
      step: stepOf(pending),
      ledger: ledgerOf(edge),
      attempt: discoverAttempt,
      edgeId: edge._id,
      // Never `undefined`: without a reference time an adapter cannot prove its
      // settle floor elapsed, and a slow compound create would be re-run.
      stepStartedAt: pending.startedAt ?? edge.currentOp?.claimedAt ?? edge._creationTime,
    });
  } catch (err) {
    await ctx.runMutation(internal.edges.settleOp, { edgeId: edge._id, opId: cl.opId });
    throw err;
  }
  const failedRun = edge.status === 'failed' || edge.status === 'cancelled';
  // Once discovery has ANSWERED, the shared object's state is known again: the
  // lock a lost write left behind (e.g. a zone's ruleset) is released here, as
  // the in-rotation path does. A cancelled or timed-out run is settled by this
  // path only, so without this the expired lock would block every later write
  // on that shared object.
  const discoveryLockKey = stepLockKey(edge, pending.kind);
  const releaseAfterDiscovery = async () => {
    if (discoveryLockKey)
      await ctx.runMutation(internal.edges.releaseExternalLocksOf, {
        edgeId: edge._id,
        keys: [discoveryLockKey],
      });
  };
  if (disc.status === 'found') {
    await ctx.runMutation(internal.edges.settleOp, {
      edgeId: edge._id,
      opId: cl.opId,
      stepPatch: { stepId: pending.stepId, state: 'done', opRef: null, finished: true },
      addResources: disc.resources,
      addresses: disc.addresses,
    });
    await releaseAfterDiscovery();
  } else if (disc.status === 'confirmed_absent') {
    // Nothing exists for this step. A failed run marks it done-with-nothing so the
    // destroy can proceed; a live run may retry (the rotation machine owns retries).
    await ctx.runMutation(internal.edges.settleOp, {
      edgeId: edge._id,
      opId: cl.opId,
      stepPatch: failedRun
        ? { stepId: pending.stepId, state: 'done', opRef: null, finished: true }
        : { stepId: pending.stepId, state: 'pending', opRef: null, attempt: pending.attempt + 1 },
    });
    if (!failedRun && pending.attempt + 1 > MAX_DISCOVER_ATTEMPTS) {
      await ctx.runMutation(internal.edges.patchEdge, {
        edgeId: edge._id,
        status: 'failed',
        failure: { step: pending.stepId, code: 'step_retries_exhausted' },
      });
    }
    await releaseAfterDiscovery();
  } else if (disc.status === 'ambiguous') {
    await ctx.runMutation(internal.edges.settleOp, {
      edgeId: edge._id,
      opId: cl.opId,
      stepPatch: { stepId: pending.stepId, state: 'ambiguous' },
      addResources: disc.candidates.map((c) => ({ ...c, ownership: 'adopted' as const })),
      status: 'needs_operator',
    });
    // Ambiguity is an answer too (an operator now decides); the lock must not
    // outlive it or the zone stays frozen for everyone.
    await releaseAfterDiscovery();
  } else {
    await ctx.runMutation(internal.edges.settleOp, {
      edgeId: edge._id,
      opId: cl.opId,
      stepPatch: {
        stepId: pending.stepId,
        state: pending.state,
        discoverAttempts: discoverAttempt,
      },
    });
    if ((pending.startedAt ?? edge._creationTime) + EDGE_PLUMBING.discoveryTimeoutMs < now) {
      await ctx.runMutation(internal.edges.patchEdge, {
        edgeId: edge._id,
        status: 'needs_operator',
        stepStates: [{ stepId: pending.stepId, state: 'needs_operator' }],
      });
    }
  }
  report.settled++;
}

/**
 * Whether the next pass on a `delete_requested` resource should RE-ISSUE the
 * idempotent delete instead of only confirming: always for a provider without
 * async-delete confirmation (its "confirm" is the delete anyway), and after
 * MAX_CONFIRM_ATTEMPTS consecutive `unresolved` confirms on the same resource
 * (a thrown runDestroy may never have reached the provider). Exported for tests.
 */
export function shouldReissueDelete(
  edge: Pick<Edge, 'provider' | 'destroyConfirm'>,
  resourceId: string,
): boolean {
  const caps = edge.provider ? EDGE_PROVIDER_CAPABILITIES[edge.provider] : undefined;
  if (caps && !caps.asyncDelete) return true;
  const c = edge.destroyConfirm;
  return !!c && c.resourceId === resourceId && c.attempts >= MAX_CONFIRM_ATTEMPTS;
}

/** The persisted shared-teardown state of an edge in the shape the action takes. */
function sharedStateOf(edge: Edge): {
  phase: string;
  serviceId: string;
  fromVersion?: number;
  workVersion?: number;
  code?: string;
  extra?: string;
} | null {
  const s = edge.sharedTeardown;
  if (!s) return null;
  return {
    phase: s.phase,
    serviceId: s.serviceId,
    fromVersion: s.fromVersion,
    ...(s.workVersion !== undefined ? { workVersion: s.workVersion } : {}),
    ...(edge.sharedTeardownState ? { extra: edge.sharedTeardownState } : {}),
  };
}

/**
 * Drive at most ONE phase of a shared-resource teardown, or report that the
 * edge has none (`false`, the ordinary destroy walk then runs).
 *
 * The workflow rewrites a version chain that every other adopted hostname on
 * the same service also rewrites, so the per-edge op claim is not enough: the
 * SERVICE is locked for the pass. A terminal `done` marks the children FCP owns
 * on that service gone (the walk then completes the edge); `needs_operator`
 * parks the edge with the driver's code. Every pass counts toward
 * `destroyAttempts`, so a workflow that never converges parks at the cap.
 */
async function sharedTeardownPass(
  ctx: ActionCtx,
  cfg: EdgeConfig,
  edge: Edge,
  ledger: { steps: Edge['steps']; resources: Edge['resources'] },
): Promise<boolean> {
  const accountId = edge.accountId!;
  let state = sharedStateOf(edge);
  // Only an L7 front can sit on a resource shared with other hostnames; asking
  // every L4 edge's adapter on every pass would be a round trip for a constant.
  if (!state && (edge.layer ?? 'l4') !== 'l7') return false;
  if (!state) {
    const planned = await ctx.runAction(internal.edgeProviderOps.planSharedTeardown, {
      accountId,
      ledger,
      edgeId: edge._id,
      opId: `st-${edge._id as string}`,
    });
    // Nothing shared here: an exclusively owned resource is deleted outright.
    if (!planned) return false;
    state = planned;
    await ctx.runMutation(internal.edgeReconcileMutations.recordSharedTeardown, {
      edgeId: edge._id,
      state,
    });
  }
  // A terminal state has already acted (the children are `confirmed_gone`, or
  // the edge is parked): let the ordinary walk finish, or stay parked.
  if (state.phase === 'done' || state.phase === 'needs_operator') return false;
  const cl = await ctx.runMutation(internal.edges.claimOp, {
    edgeId: edge._id,
    kind: 'destroy_step',
    target: state.serviceId,
    claimMs: EDGE_PLUMBING.opClaimMs,
  });
  if (!cl.ok) return true;
  const lockKey = `fastly-service:${state.serviceId}`;
  const lk = await ctx.runMutation(internal.edges.claimExternalLock, {
    key: lockKey,
    edgeId: edge._id,
    opId: cl.opId,
    ttlMs: EDGE_PLUMBING.opClaimMs,
  });
  if (!lk.ok) {
    await ctx.runMutation(internal.edges.settleOp, { edgeId: edge._id, opId: cl.opId });
    return true;
  }
  let next;
  try {
    next = await ctx.runAction(internal.edgeProviderOps.sharedTeardownStep, {
      accountId,
      edgeId: edge._id,
      state,
    });
  } catch (err) {
    // An unknown outcome keeps the persisted phase: the next pass re-observes
    // what the clone or the activation actually did before touching anything.
    await ctx.runMutation(internal.edges.settleExternalLock, { key: lockKey, opId: cl.opId });
    await ctx.runMutation(internal.edges.settleOp, { edgeId: edge._id, opId: cl.opId });
    await ctx.runMutation(internal.edges.patchEdge, {
      edgeId: edge._id,
      destroyAttemptsDelta: 1,
    });
    throw err;
  }
  await ctx.runMutation(internal.edges.settleExternalLock, { key: lockKey, opId: cl.opId });
  await ctx.runMutation(internal.edges.settleOp, { edgeId: edge._id, opId: cl.opId });
  await ctx.runMutation(internal.edgeReconcileMutations.recordSharedTeardown, {
    edgeId: edge._id,
    state: next,
    countAttempt: true,
  });
  await ctx.runMutation(internal.edges.patchEdge, { edgeId: edge._id, destroyAttemptsDelta: 1 });
  return true;
}

/**
 * One destroy pass: walk the plan in the provider's kind order, confirming
 * requested deletes (re-issuing the delete where confirmation cannot make
 * progress) and requesting present ones, and move on to the next resource in
 * the SAME pass as soon as this one is confirmed gone (an async-delete
 * provider's delete is read back at once). The walk stops at the first
 * resource still going away: a later kind may need it gone first (a
 * certificate before its validation record, a version before its service),
 * so the next pass picks up there. At most `maxDestroyStepsPerPass` resources.
 * Every pass, however many resources it walked, counts ONE toward
 * `destroyAttempts` (a throw, an `unresolved` answer: adapters give it for a
 * resource kind they do not know, never `confirmed_gone`; a `still_present`
 * read-back), so an edge whose children never confirm parks as
 * `needs_operator` at the cap.
 */
async function destroyStep(ctx: ActionCtx, cfg: EdgeConfig, edge: Edge, report: ReconcileReport) {
  if (edge.destroyAttempts >= EDGE_PLUMBING.maxDestroyAttempts) {
    await ctx.runMutation(internal.edgeReconcileMutations.destroyExhausted, { edgeId: edge._id });
    return;
  }
  // Names first: the address goes back to the provider, and no name may still
  // point at it when it does.
  if (await namesFirst(ctx, edge)) return;
  let current = edge;
  for (let walked = 0; walked < EDGE_PLUMBING.maxDestroyStepsPerPass; walked++) {
    const ledger = ledgerOf(current);
    const plan =
      current.resources.length > 0
        ? ((await ctx.runAction(internal.edgeProviderOps.planDestroy, {
            accountId: current.accountId!,
            ledger,
            edgeId: current._id,
          })) as Edge['resources'])
        : [];
    const remaining = plan.filter((r) => r.deleteState !== 'confirmed_gone');
    if (remaining.length === 0) {
      await ctx.runMutation(internal.edgeReconcileMutations.markDestroyed, {
        edgeId: current._id,
      });
      report.destroyed++;
      return;
    }
    // A SHARED external resource cannot be deleted at all: removing ONE hostname
    // from it is a persisted, serialised version workflow the adapter drives. When
    // the ledger describes such a resource, that workflow IS this edge's destroy
    // until it reports `done` (which marks the children FCP owns gone and lets the
    // ordinary walk below finish) or `needs_operator`. One phase per pass.
    if (await sharedTeardownPass(ctx, cfg, current, ledger)) return;
    const gone = await destroyResource(ctx, current, remaining[0], ledger, walked === 0);
    if (!gone) return;
    if (remaining.length === 1) {
      await ctx.runMutation(internal.edgeReconcileMutations.markDestroyed, {
        edgeId: current._id,
      });
      report.destroyed++;
      return;
    }
    const fresh = await ctx.runQuery(internal.edges.get, { id: current._id });
    if (!fresh || fresh.status !== 'destroying') return;
    current = fresh;
  }
}

/**
 * Delete or confirm ONE resource of a destroying edge under its op claim.
 * Returns whether it is now confirmed gone (the walk may go on). `counted`:
 * this is the pass's first resource, the one `destroyAttempts` counts.
 */
async function destroyResource(
  ctx: ActionCtx,
  edge: Edge,
  target: Edge['resources'][number],
  ledger: { steps: Edge['steps']; resources: Edge['resources'] },
  counted: boolean,
): Promise<boolean> {
  const accountId = edge.accountId!;
  const attemptsDelta = counted ? 1 : 0;
  const cl = await ctx.runMutation(internal.edges.claimOp, {
    edgeId: edge._id,
    kind: 'destroy_step',
    target: target.resourceId,
    claimMs: EDGE_PLUMBING.opClaimMs,
  });
  if (!cl.ok) return false;
  // A SHARED-service teardown (an adopted domain on a service FCP does not own)
  // rewrites that service's version chain, which other adopted domains on the
  // same service also rewrite. The per-edge claim cannot serialise that, so the
  // service itself is locked; an expired unsettled lock blocks until its holder
  // re-observes what its clone or activation did.
  const sharedLockKey = sharedTeardownLockKey(edge);
  if (sharedLockKey) {
    const lk = await ctx.runMutation(internal.edges.claimExternalLock, {
      key: sharedLockKey,
      edgeId: edge._id,
      opId: cl.opId,
      ttlMs: EDGE_PLUMBING.opClaimMs,
    });
    if (!lk.ok) {
      await ctx.runMutation(internal.edges.settleOp, { edgeId: edge._id, opId: cl.opId });
      return false;
    }
  }
  const releaseShared = async () => {
    if (sharedLockKey)
      await ctx.runMutation(internal.edges.settleExternalLock, {
        key: sharedLockKey,
        opId: cl.opId,
      });
  };
  const confirming =
    target.deleteState === 'delete_requested' && !shouldReissueDelete(edge, target.resourceId);
  const priorConfirms =
    edge.destroyConfirm?.resourceId === target.resourceId ? edge.destroyConfirm.attempts : 0;
  let out: DestroyOutcome;
  try {
    out = confirming
      ? await ctx.runAction(internal.edgeProviderOps.confirmDestroyed, {
          accountId,
          resource: target,
          ledger,
          edgeId: edge._id,
        })
      : await ctx.runAction(internal.edgeProviderOps.runDestroy, {
          accountId,
          resource: target,
          ledger,
          edgeId: edge._id,
        });
  } catch (err) {
    // Unknown outcome: keep the claim's target as `delete_requested`; the next
    // pass confirms — or re-issues the delete once confirming cannot progress.
    await ctx.runMutation(internal.edges.settleOp, {
      edgeId: edge._id,
      opId: cl.opId,
      resourceDeleteState: [{ resourceId: target.resourceId, deleteState: 'delete_requested' }],
      failure: destroyFailure(err),
    });
    await ctx.runMutation(internal.edges.patchEdge, {
      edgeId: edge._id,
      destroyAttemptsDelta: attemptsDelta,
      destroyConfirm: confirming
        ? { resourceId: target.resourceId, attempts: priorConfirms + 1 }
        : { resourceId: target.resourceId, attempts: 0 },
    });
    throw err;
  }
  // Most deletes land in the call itself: an async-delete provider's is read
  // back at once, so the walk can go on to the next kind in this pass. Only a
  // read-back that says gone counts; anything else (or a throw) leaves the
  // delete requested for the next pass to confirm, as before.
  if (!confirming && out.status === 'delete_requested' && asyncDeleteOf(edge)) {
    try {
      const back: DestroyOutcome = await ctx.runAction(internal.edgeProviderOps.confirmDestroyed, {
        accountId,
        resource: { ...target, deleteState: 'delete_requested' },
        ledger,
        edgeId: edge._id,
      });
      if (back.status === 'confirmed_gone') out = back;
    } catch {
      // The next pass confirms.
    }
  }
  await releaseShared();
  await ctx.runMutation(internal.edges.settleOp, {
    edgeId: edge._id,
    opId: cl.opId,
    resourceDeleteState: [
      {
        resourceId: target.resourceId,
        // A confirm answers against `delete_requested`; a (re-)issued delete
        // against the state the walk had (`unresolved` from runDestroy = the
        // adapter never issued it, so a `present` resource stays present).
        deleteState: deleteStateAfter(confirming ? 'delete_requested' : target.deleteState, out),
      },
    ],
  });
  await ctx.runMutation(internal.edges.patchEdge, {
    edgeId: edge._id,
    destroyAttemptsDelta: attemptsDelta,
    // A confirm that could not resolve counts; a (re-)issued delete, a gone
    // resource or a `still_present` read-back (re-issued next pass) resets the
    // counter for whatever the walk targets next.
    destroyConfirm:
      confirming && out.status === 'unresolved'
        ? { resourceId: target.resourceId, attempts: priorConfirms + 1 }
        : null,
  });
  return out.status === 'confirmed_gone';
}

/**
 * A destroying address's names are removed (or moved off it) before any of
 * its provider resources: one pass each, then whether any still points at it
 * (the walk waits; a name that cannot be removed parks after its tries and
 * stops holding it).
 */
async function namesFirst(ctx: ActionCtx, edge: Edge): Promise<boolean> {
  const pending = await ctx.runMutation(internal.edgeNames.retireForDestroy, {
    edgeId: edge._id,
  });
  if (pending.length === 0) return false;
  for (const nameId of pending) await ctx.runAction(internal.edgeNameOps.work, { nameId });
  return (await ctx.runQuery(internal.edgeNames.pendingForDestroy, { edgeId: edge._id })) > 0;
}

/** Name passes per tick (each is a few DNS calls). */
const NAMES_PER_TICK = 20;
/** Pages of live names (200 each) looked at for drift per tick. */
const NAME_DRIFT_PAGES = 50;

async function namesPass(ctx: ActionCtx, edges: Edge[], report: ReconcileReport) {
  const candidates = edges
    .filter(
      (e) =>
        e.nameWanted === true &&
        e.managed &&
        e.status === 'active' &&
        (e.layer ?? 'l4') === 'l4' &&
        !!e.addresses.v4,
    )
    .map((e) => e._id);
  // Every candidate is looked at, 200 per read, until a tick's worth want one.
  const plan = await ctx.runQuery(internal.edgeNames.upkeepPlan, {
    candidates: candidates.slice(0, 200),
    limit: NAMES_PER_TICK,
  });
  for (let i = 200; i < candidates.length && plan.edgeIds.length < NAMES_PER_TICK; i += 200) {
    const more = await ctx.runQuery(internal.edgeNames.upkeepPlan, {
      candidates: candidates.slice(i, i + 200),
      limit: NAMES_PER_TICK - plan.edgeIds.length,
      rows: false,
    });
    plan.edgeIds.push(...more.edgeIds);
  }
  // Live names whose records no longer match their address, every page of them.
  const work = [...plan.nameIds];
  let cursor: string | null = null;
  for (let page = 0; page < NAME_DRIFT_PAGES; page++) {
    const drift: { nameIds: Id<'edgeNames'>[]; cursor: string | null } = await ctx.runQuery(
      internal.edgeNames.liveDrift,
      { cursor },
    );
    for (const id of drift.nameIds) if (!work.includes(id)) work.push(id);
    if (!drift.cursor) break;
    cursor = drift.cursor;
  }
  for (const nameId of work.slice(0, NAMES_PER_TICK * 2)) {
    try {
      await ctx.runAction(internal.edgeNameOps.work, { nameId });
    } catch (err) {
      report.errors++;
      console.warn(`[edge-reconcile] name ${nameId}: ${errText(err)}`);
    }
  }
  for (const edgeId of plan.edgeIds) {
    try {
      await ctx.runAction(internal.edgeNameOps.work, { edgeId });
    } catch (err) {
      report.errors++;
      console.warn(`[edge-reconcile] name for ${edgeId}: ${errText(err)}`);
    }
  }
}

/** Whether the edge's provider confirms deletes by reading them back (`confirmDestroyed`). */
function asyncDeleteOf(edge: Pick<Edge, 'provider'>): boolean {
  const caps = edge.provider ? EDGE_PROVIDER_CAPABILITIES[edge.provider] : undefined;
  return !!caps?.asyncDelete;
}
