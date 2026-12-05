/**
 * A transport's allowlist as the next rollout would write it, and what an
 * operator's preferences add to it (docs/edges.md "Names for the member's
 * country"). Read by the rollout plan (`convex/sniRollouts.ts`) and by the
 * preference view (`convex/sniPreferences.ts`, which tells "waiting for room"
 * from the other steps), so both answer from the same plan.
 */
import type { Doc, Id } from '../../../_generated/dataModel';
import type { QueryCtx } from '../../../_generated/server';
import { resolveSniConfig } from '../../sniConfig';
import { listenersOfTransport } from '../networkScope';
import { planAllowlist } from './family';
import { bestRanks, EVERYWHERE } from './preferences';
import { adoptionOf } from '../../backend/adoption';

type Db = QueryCtx['db'];

/**
 * The preference rows that can still reach a member: Everywhere's, and those
 * of a country still on the censored-country list (an order for a country
 * taken off it is kept, but no member is given it), less a country's row for
 * a name known blocked in that country (no member under that order can be
 * handed it). What a transport's allowlist ranks by.
 */
export async function effectivePreferences(db: Db): Promise<Doc<'sniPreferences'>[]> {
  // Small operator table: a few countries times at most `MAX_SNI_PREFERENCES`.
  const rows = await db.query('sniPreferences').collect();
  if (rows.length === 0) return rows;
  const curated = new Set((await resolveSniConfig(db)).curatedCountries);
  const out: Doc<'sniPreferences'>[] = [];
  for (const r of rows) {
    if (r.country !== EVERYWHERE) {
      if (!curated.has(r.country)) continue;
      const mark = await db
        .query('sniNameCountry')
        .withIndex('by_name_country', (q) => q.eq('name', r.name).eq('country', r.country))
        .unique();
      if (mark?.state === 'blocked') continue;
    }
    out.push(r);
  }
  return out;
}

/**
 * What `planAllowlist` needs about preferences for one family's transport:
 * each name's best rank in any order that can still reach a member, and which
 * retained family names are proven somewhere (those are never drained for
 * room). Nothing more is read when no name is preferred.
 */
export async function preferenceInputs(
  db: Db,
  family: readonly Doc<'sniNames'>[],
  retained: readonly string[],
): Promise<{ preferred: Map<string, number>; proven: Set<string> }> {
  const preferred = bestRanks(await effectivePreferences(db));
  const proven = new Set<string>();
  if (preferred.size === 0) return { preferred, proven };
  const mine = new Set(family.map((n) => n.name));
  for (const name of new Set(retained)) {
    if (!mine.has(name)) continue;
    const marks = await db
      .query('sniNameCountry')
      .withIndex('by_name', (q) => q.eq('name', name))
      .collect();
    if (marks.some((m) => m.state === 'proven')) proven.add(name);
  }
  return { preferred, proven };
}

/** Whether a rollout of this transport is draining the name for room. */
export function displacedOn(
  n: Pick<Doc<'sniNames'>, 'displacedOn'>,
  bindingId: Id<'sniInboundBindings'>,
): boolean {
  return (n.displacedOn ?? []).some((d) => d.bindingId === bindingId);
}

/**
 * What a binding's allowlist is now and what its next rollout would make it
 * (`planAllowlist`), from the live rows: the names the backend lists, the ones
 * an origin or an address still holds, and the family's own. Null when the
 * transport is not on the backend as last read. `plan` and the preference view
 * (`sniPreferences.ts`, "waiting for room") both read it.
 */
export async function allowlistOf(
  db: QueryCtx['db'],
  b: Doc<'sniInboundBindings'>,
  names: readonly Doc<'sniNames'>[],
) {
  const profile = await db
    .query('panelProfiles')
    .withIndex('by_server_uuid', (q) =>
      q.eq('backendServerId', b.backendServerId).eq('profileUuid', b.profileUuid),
    )
    .unique();
  const onPanel =
    profile?.inbounds.find((i) => i.inboundUuid === b.inboundUuid)?.reality?.serverNames ?? null;
  if (!onPanel) return null;
  // A name stays on the backend for as long as an origin hands it out or it is
  // still draining, whoever it belongs to and whatever its family says now.
  const now = Date.now();
  const inUse = new Set<string>();
  // How many listeners hand each name out now (what a displacement drains first).
  const handedOut = new Map<string, number>();
  for (const listener of await listenersOfTransport(db, b.backendServerId, b.inboundUuid))
    for (const n of listener.tlsNames ?? []) {
      if (n.status === 'active') handedOut.set(n.name, (handedOut.get(n.name) ?? 0) + 1);
      if (n.status === 'active' || (n.drainUntil !== undefined && n.drainUntil > now))
        inUse.add(n.name);
    }
  // So does a name an address members hold presents: the node refuses every
  // connection presenting a name its transport no longer lists. An address
  // FCP writes per name (an enrolled node's own) is removed once its name
  // has left, so it holds nothing; an adopted node's and an operator's are
  // never rewritten.
  const perName = new Set<string>();
  for (const i of await db
    .query('panelNodeIntents')
    .withIndex('by_server', (q) => q.eq('backendServerId', b.backendServerId))
    .collect())
    if (!adoptionOf(i)) for (const u of i.addressUuids ?? []) perName.add(u);
  const presented = new Set<string>();
  for (const h of await db
    .query('panelHosts')
    .withIndex('by_server', (q) => q.eq('backendServerId', b.backendServerId))
    .collect())
    if (
      !h.isDisabled &&
      h.configProfileInboundUuid === b.inboundUuid &&
      h.sni &&
      !perName.has(h.hostUuid)
    )
      presented.add(h.sni.toLowerCase());
  const retained = onPanel.filter((n) => inUse.has(n) || presented.has(n.toLowerCase()));
  const offered = new Set(
    names.filter((n) => n.status === 'active' && n.qualification.state === 'ok').map((n) => n.name),
  );
  const planned = planAllowlist(
    names.map((n) => ({
      name: n.name,
      seq: n.seq,
      status: n.status,
      qualified: n.qualification.state === 'ok',
      ...(displacedOn(n, b._id) ? { displaced: true } : {}),
    })),
    retained,
    { ...(await preferenceInputs(db, names, retained)), handedOut },
  );
  return { onPanel, planned, retained, inUse, offered };
}
