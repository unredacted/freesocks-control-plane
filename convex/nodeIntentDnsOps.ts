/**
 * Origin DNS records of front nodes, through the zone's DNS client
 * (obligations persisted before every call, discovery by name and marker after
 * an uncertain one). Split from nodeIntentOps.ts so the DNS clients run in the
 * V8 isolate; the public resolution and front ingress checks, which need
 * sockets, stay there. Nothing here writes a workflow row directly: every
 * outcome goes through the fenced mutations in nodeIntents.ts.
 */
import { v } from 'convex/values';
import type { ActionCtx } from './_generated/server';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import { dnsClientForAccount } from './lib/edges/dnsAccountClient';
import { netAction } from './lib/edges/netPort';
import { CLAIM_LEASE_MS } from './lib/backend/fencing';
import { blocksIdentity } from './lib/backend/obligations';
import { originMarker, planRecord, type DesiredRecord } from './lib/backend/originDns';

const fence = { intentId: v.id('panelNodeIntents'), generation: v.number(), attemptId: v.string() };

/**
 * Ensure the A (and, when published, AAAA) record of a front node's origin
 * name. Per record: an obligation is opened before the call; a conflict at
 * the name (a foreign record, a CNAME) is reported, never replaced; FCP's own
 * record with other content is replaced (delete, then create, each its own
 * obligation step); an uncertain answer leaves the obligation unresolved and
 * the next run discovers by name + marker before anything is sent again.
 */
export const ensureOriginDns = netAction({
  args: fence,
  handler: async (
    ctx,
    f,
  ): Promise<{ state: 'created' | 'kept' | 'conflict' | 'unresolved' | 'none' }> => {
    const c = await ctx.runQuery(internal.nodeIntents.loadForRun, f);
    if (!c) return { state: 'none' };
    const zone = c.setup.originDns;
    const managed = !!zone && c.intent.settings.originHostnameSource === 'managed' && !!c.hostname;
    // The marker names the node as it was enrolled: a rename never makes FCP's
    // own record read as somebody else's.
    const marker = originMarker(c.server.slug, c.intent.formerNames?.[0] ?? c.intent.name);
    const desired: DesiredRecord[] = [];
    if (managed && c.intent.observed.publicIps.v4)
      desired.push({ type: 'A', name: c.hostname!, content: c.intent.observed.publicIps.v4 });
    if (managed && c.intent.settings.publishV6 && c.intent.observed.publicIps.v6)
      desired.push({ type: 'AAAA', name: c.hostname!, content: c.intent.observed.publicIps.v6 });

    // A record FCP owns, or may have written, that is no longer desired (v6
    // withdrawn, an address family gone from the observations, the node given
    // a hostname of its own) is deleted first, so what resolves is exactly
    // what is desired.
    const owned = await ctx.runQuery(internal.backendObligations.listForOwner, {
      ownerKind: 'intent',
      ownerId: f.intentId,
    });
    let withdrawn = false;
    for (const o of owned) {
      if (desired.some((d) => `${d.type}:${d.name}` === o.identity)) continue;
      const out = await withdrawHeld(ctx, o);
      if (out === 'unresolved') return { state: 'unresolved' };
      if (out === 'removed') withdrawn = true;
    }
    if (!managed) {
      if (withdrawn)
        await ctx.runMutation(internal.nodeIntents.progress, {
          ...f,
          patch: { origin: { hostname: c.hostname, address: c.originAddress, dns: 'none' } },
        });
      return { state: 'none' };
    }
    const z = zone!;
    const client = await dnsClientForAccount(ctx, z.accountId, z);
    if (!client) {
      await ctx.runMutation(internal.nodeIntents.progress, {
        ...f,
        patch: { origin: { hostname: c.hostname, address: c.originAddress, dns: 'conflict' } },
      });
      return { state: 'conflict' };
    }
    if (desired.length === 0) return { state: 'none' };

    let created = false;
    for (const d of desired) {
      const identity = `${d.type}:${d.name}`;
      // Discovery FIRST: it settles the previous attempt on this identity, if any.
      const existing = await client.findRecordsByName(d.name);
      const blocking = await ctx.runQuery(internal.backendObligations.blockingFor, {
        backendServerId: c.server._id,
        kind: 'dns.record',
        identity,
      });
      const plan = planRecord(existing, d, marker);
      if (blocking) {
        const mine = existing.find((r) => r.type === d.type && r.comment === marker);
        const settle = (patch: {
          state: 'confirmed' | 'failed';
          code?: string;
          recordId?: string;
        }) =>
          ctx.runMutation(internal.backendObligations.mark, {
            id: blocking._id,
            ...patch,
            ...(patch.recordId ? { resourceRef: patch.recordId } : {}),
          });
        if (blocking.verb === 'delete') {
          // A delete whose answer was lost: the record's ABSENCE is its
          // postcondition; its presence means the delete never applied (a
          // fresh delete may run, the same action after discovery).
          if (mine && mine.id === blocking.dns?.recordId)
            await settle({ state: 'failed', code: 'servers.delete_not_applied' });
          else await settle({ state: 'confirmed' });
        } else if (mine) {
          await settle({ state: 'confirmed', recordId: mine.id });
        } else if (plan.action === 'conflict') {
          await settle({ state: 'failed', code: `servers.origin_name_taken:${plan.reason}` });
        } else {
          // A create whose answer was lost and whose record the zone does not
          // hold (the listing is read-after-write): it never landed. Settled,
          // so a fresh create may run; never a second create on an unknown.
          await settle({ state: 'failed', code: 'servers.create_not_observed' });
        }
      }
      if (plan.action === 'conflict') {
        await ctx.runMutation(internal.nodeIntents.progress, {
          ...f,
          patch: { origin: { hostname: c.hostname, address: c.originAddress, dns: 'conflict' } },
        });
        return { state: 'conflict' };
      }
      if (plan.action === 'keep') continue;
      if (plan.action === 'replace') {
        const del = await ctx.runMutation(internal.backendObligations.open, {
          backendServerId: c.server._id,
          ownerKind: 'intent',
          ownerId: f.intentId,
          ownerGeneration: f.generation,
          attemptId: f.attemptId,
          kind: 'dns.record',
          identity,
          verb: 'delete',
          ownership: 'created',
          intent: JSON.stringify({ ...d, deleteId: plan.deleteId }),
          dns: { ...z, marker, recordId: plan.deleteId },
        });
        if (!del.ok) return { state: 'unresolved' };
        await ctx.runMutation(internal.backendObligations.mark, { id: del.id, state: 'sent' });
        try {
          await client.deleteRecord(plan.deleteId);
          await ctx.runMutation(internal.backendObligations.mark, {
            id: del.id,
            state: 'confirmed',
          });
          // The create obligation that owned the replaced record is settled
          // with it: retirement must not try to delete a record twice.
          for (const o of owned)
            if (ownsRecord(o) && o.dns?.recordId === plan.deleteId)
              await ctx.runMutation(internal.backendObligations.mark, {
                id: o._id,
                state: 'failed',
                code: 'replaced',
              });
        } catch {
          await ctx.runMutation(internal.backendObligations.mark, {
            id: del.id,
            state: 'unresolved',
          });
          return { state: 'unresolved' };
        }
      }
      const ob = await ctx.runMutation(internal.backendObligations.open, {
        backendServerId: c.server._id,
        ownerKind: 'intent',
        ownerId: f.intentId,
        ownerGeneration: f.generation,
        attemptId: f.attemptId,
        kind: 'dns.record',
        identity,
        verb: 'create',
        ownership: 'created',
        intent: JSON.stringify(d),
        dns: { ...z, marker },
      });
      if (!ob.ok) return { state: 'unresolved' };
      await ctx.runMutation(internal.backendObligations.mark, { id: ob.id, state: 'sent' });
      try {
        const rec = await client.createRecord({ ...d, proxied: false, comment: marker });
        await ctx.runMutation(internal.backendObligations.mark, {
          id: ob.id,
          state: 'confirmed',
          resourceRef: rec.id,
          recordId: rec.id,
        });
        created = true;
      } catch {
        await ctx.runMutation(internal.backendObligations.mark, { id: ob.id, state: 'unresolved' });
        return { state: 'unresolved' };
      }
    }
    // Proof that the name resolves holds while FCP's records stay what they
    // were when it was taken: every role run reconciles again, and a kept
    // record never sends the node back to `created` (the role waits on
    // `resolves`). A record written or withdrawn here asks for it again.
    const proven =
      !created &&
      !withdrawn &&
      c.intent.origin.dns === 'resolves' &&
      c.intent.origin.hostname === c.hostname;
    await ctx.runMutation(internal.nodeIntents.progress, {
      ...f,
      patch: {
        origin: {
          hostname: c.hostname,
          address: c.originAddress,
          dns: proven ? 'resolves' : 'created',
        },
      },
    });
    return { state: created ? 'created' : 'kept' };
  },
});

type Obligation = Doc<'backendObligations'>;

/** A confirmed create obligation holding a record id: FCP owns that record. */
function ownsRecord(o: Obligation): boolean {
  return (
    o.kind === 'dns.record' && o.verb === 'create' && o.state === 'confirmed' && !!o.dns?.recordId
  );
}

/**
 * The client an obligation's record is reached with: in the obligation's OWN
 * zone, through its own account or, once that account is gone (another account
 * holding the same zone replaced it, and it was removed), through the account
 * the backend's setup uses for that zone now. Whichever account wrote a
 * record, the marker is what makes it FCP's.
 */
async function clientFor(ctx: ActionCtx, o: Obligation) {
  const d = o.dns!;
  const own = await dnsClientForAccount(ctx, d.accountId, d);
  if (own) return own;
  const now = await ctx.runQuery(internal.nodeIntents.originZoneOf, {
    backendServerId: o.backendServerId,
  });
  if (!now || now.zoneId !== d.zoneId) return null;
  return await dnsClientForAccount(ctx, now.accountId, d);
}

/**
 * Delete a record an obligation owns. Ownership (the marker) is re-checked in
 * the obligation's OWN zone (`clientFor`), never the setup's current one; a
 * record already gone counts as withdrawn.
 */
async function withdrawRecord(ctx: ActionCtx, o: Obligation): Promise<'removed' | 'unresolved'> {
  const d = o.dns!;
  const client = await clientFor(ctx, o);
  if (!client) return 'unresolved';
  const rec = await client.getRecord(d.recordId!);
  if (rec && rec.comment !== d.marker) return 'unresolved';
  if (rec) {
    try {
      await client.deleteRecord(d.recordId!);
    } catch {
      return 'unresolved';
    }
  }
  await ctx.runMutation(internal.backendObligations.mark, {
    id: o._id,
    state: 'failed',
    code: 'withdrawn',
  });
  return 'removed';
}

/**
 * A record write whose outcome was never settled (its attempt died, or its
 * answer was lost): whatever landed under the name with FCP's marker is
 * deleted, and the write is settled as withdrawn.
 */
async function withdrawUnsettled(ctx: ActionCtx, o: Obligation): Promise<'removed' | 'unresolved'> {
  const client = await clientFor(ctx, o);
  if (!client) return 'unresolved';
  const want = JSON.parse(o.intent) as { type: string; name: string };
  try {
    for (const r of await client.findRecordsByName(want.name))
      if (r.type === want.type && r.comment === o.dns!.marker) await client.deleteRecord(r.id);
  } catch {
    return 'unresolved';
  }
  await ctx.runMutation(internal.backendObligations.mark, {
    id: o._id,
    state: 'failed',
    code: 'withdrawn',
  });
  return 'removed';
}

/**
 * Withdraw what one obligation of a node may hold in DNS: the record it owns
 * (ownership re-checked first), or, for a record write never settled, what
 * landed. Such a write may land yet while the attempt that opened it can still
 * be running (a lease): it is waited for, then looked for by name and marker.
 * Null: it holds nothing.
 */
async function withdrawHeld(
  ctx: ActionCtx,
  o: Obligation,
): Promise<'removed' | 'unresolved' | null> {
  if (ownsRecord(o)) return withdrawRecord(ctx, o);
  if (o.kind !== 'dns.record' || !o.dns || !blocksIdentity(o)) return null;
  return Date.now() - o.updatedAt < CLAIM_LEASE_MS ? 'unresolved' : withdrawUnsettled(ctx, o);
}

/** Delete the origin records an intent's obligations hold (retirement): `withdrawHeld`, each. */
export const withdrawOriginDns = netAction({
  args: { intentId: v.id('panelNodeIntents') },
  handler: async (ctx, { intentId }): Promise<{ removed: number; unresolved: number }> => {
    const rows = await ctx.runQuery(internal.backendObligations.listForOwner, {
      ownerKind: 'intent',
      ownerId: intentId,
    });
    let removed = 0;
    let unresolved = 0;
    for (const o of rows) {
      const out = await withdrawHeld(ctx, o);
      if (out === 'removed') removed++;
      else if (out === 'unresolved') unresolved++;
    }
    return { removed, unresolved };
  },
});
