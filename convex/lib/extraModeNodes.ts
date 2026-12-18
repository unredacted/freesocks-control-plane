/**
 * Which nodes a key of a mode served beside a node's own (an extra mode: a
 * Hysteria mode, or a mode with a backup mode, docs/backends.md "A key in two
 * groups") may be pinned to, in order of preference:
 *  1. the nodes serving the key's own mode beside their own
 *     (nodeExtraModes.ts, state `serving`);
 *  2. for a key also in a backup's group, while none does (its address is
 *     closed for a re-check), the nodes of the backup mode: the member keeps
 *     the backup's entry. A Hysteria key carries no backup (one transport per
 *     mode), so this tier is empty for it.
 * Names are the intents' current names; the pinner adds the former ones.
 */
import type { DatabaseReader } from '../_generated/server';
import type { Doc } from '../_generated/dataModel';
import { formerNamesByName } from './backend/nodeAliases';
import { poolFromConfig } from './remnawavePlacement';
import { isHysteriaMode } from '../../src/shared/hysteriaModes';

export interface ExtraModeTiers {
  /** Nodes serving the key's own mode as an extra mode. */
  serving: string[];
  /** Nodes whose own mode is one of the key's backup groups' modes. */
  backup: string[];
}

/**
 * Null for a key whose own group is no mode's, or whose mode is neither a
 * Hysteria mode nor one naming a backup mode: a key of a bundle ("Automatic",
 * lib/bundleIssue.ts) is in several groups too, but each of its modes is
 * served on its own nodes, never one beside another. The backup tier reads
 * the key's other groups only when its mode names a backup.
 */
export async function extraModeTiersOf(
  db: DatabaseReader,
  sub: Pick<
    Doc<'subscriptions'>,
    'backend' | 'backendServerId' | 'backendPlacement' | 'backendExtraPlacements'
  >,
): Promise<ExtraModeTiers | null> {
  const backendServerId = sub.backendServerId;
  if (!backendServerId || !sub.backendPlacement) return null;
  const extras = sub.backendExtraPlacements ?? [];
  const rows = await db
    .query('modePlacements')
    .withIndex('by_backend', (q) => q.eq('backend', sub.backend))
    .collect();
  const modeOf = (placement: string) =>
    rows.find((r) => poolFromConfig(r.config).includes(placement))?.modeSlug;
  const slug = modeOf(sub.backendPlacement);
  if (!slug) return null;
  const own = await db
    .query('connectionModes')
    .withIndex('by_slug', (q) => q.eq('slug', slug))
    .unique();
  if (!own?.fallbackModeSlug && !isHysteriaMode(slug)) return null;
  const backupModes = new Set(
    own?.fallbackModeSlug ? extras.map(modeOf).filter((m): m is string => !!m) : [],
  );
  const intents = await db
    .query('panelNodeIntents')
    .withIndex('by_server', (q) => q.eq('backendServerId', backendServerId))
    .collect();
  // A node whose delivery gate is closed is never a candidate (nodeIntents
  // `blockedNamesOf`; the pinner also skips the held names).
  const open = intents.filter((i) => i.delivery.disposition === 'live' && !i.maintenance);
  return {
    serving: open
      .filter((i) => (i.extraModes ?? []).some((m) => m.slug === slug && m.state === 'serving'))
      .map((i) => i.name),
    backup: open.filter((i) => backupModes.has(i.mode)).map((i) => i.name),
  };
}

/** The first tier with a node outside `blocked`, else null (nothing narrows). */
export function preferredTier(
  tiers: ExtraModeTiers,
  blocked: ReadonlySet<string>,
): string[] | null {
  for (const tier of [tiers.serving, tiers.backup]) {
    const open = tier.filter((n) => !blocked.has(n));
    if (open.length > 0) return open;
  }
  return null;
}

/**
 * Whether a key of an extra mode is without its own mode's entry right now: no
 * node serves its mode, or the node it is pinned to does not (its address
 * closed for a re-check). A Hysteria key then has no entry to connect with; a
 * key with a backup gets only the backup's. The account view says so ("UDP
 * unavailable right now").
 */
export async function extraModeDegradedOf(
  db: DatabaseReader,
  sub: Parameters<typeof extraModeTiersOf>[1] & Pick<Doc<'subscriptions'>, 'pinnedNode'>,
): Promise<boolean> {
  const tiers = await extraModeTiersOf(db, sub);
  if (!tiers) return false;
  const pinned = await pinnedNameOf(db, sub);
  return pinned ? !tiers.serving.includes(pinned) : tiers.serving.length === 0;
}

/**
 * The current name of the node a key is pinned to: a pin recorded under a
 * name the node had before a rename (kept until the rename drains its pins)
 * is that node's.
 */
async function pinnedNameOf(
  db: DatabaseReader,
  sub: Pick<Doc<'subscriptions'>, 'pinnedNode' | 'backendServerId'>,
): Promise<string | null> {
  if (!sub.pinnedNode || !sub.backendServerId) return sub.pinnedNode ?? null;
  for (const [name, formers] of await formerNamesByName(db, sub.backendServerId))
    if (formers.includes(sub.pinnedNode)) return name;
  return sub.pinnedNode;
}

/**
 * The nodes "Switch server" may move an extra-mode key's pin to: those of the
 * tier the pinner picks from, other than the key's pin. Null for any other key
 * (its group's node count decides).
 */
export async function otherPinTargetsOf(
  db: DatabaseReader,
  sub: Parameters<typeof extraModeTiersOf>[1] & Pick<Doc<'subscriptions'>, 'pinnedNode'>,
): Promise<string[] | null> {
  const tiers = await extraModeTiersOf(db, sub);
  if (!tiers) return null;
  const pinned = await pinnedNameOf(db, sub);
  return (preferredTier(tiers, new Set()) ?? []).filter((n) => n !== pinned);
}
