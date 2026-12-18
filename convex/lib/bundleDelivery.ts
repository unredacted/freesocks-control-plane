/**
 * What delivery needs to know about a key of a bundle mode ("Automatic",
 * docs/auto-mode-design.md): the modes its groups belong to, main one first,
 * and the modes each node of its backend serves. The pinner cuts the body
 * into one slice per mode with them (lib/nodePinning.ts `pinBundleSlices`).
 */
import type { DatabaseReader } from '../_generated/server';
import type { Doc, Id } from '../_generated/dataModel';
import { formerNamesByName } from './backend/nodeAliases';
import { poolFromConfig } from './remnawavePlacement';

/**
 * The modes of a bundle key's groups, its main group's first, each once; null
 * for any other key. A key is a bundle key when it is in groups of two or more
 * modes and its main group's mode names no backup mode (a Hysteria key's
 * REALITY group is a backup, lib/extraModeNodes.ts, never a bundle).
 */
export async function bundleModesOf(
  db: DatabaseReader,
  sub: Pick<Doc<'subscriptions'>, 'backend' | 'backendPlacement' | 'backendExtraPlacements'>,
): Promise<string[] | null> {
  if (!sub.backendPlacement || !sub.backendExtraPlacements?.length) return null;
  const rows = await db
    .query('modePlacements')
    .withIndex('by_backend', (q) => q.eq('backend', sub.backend))
    .collect();
  const modeOf = (placement: string) =>
    rows.find((r) => poolFromConfig(r.config).includes(placement))?.modeSlug;
  const main = modeOf(sub.backendPlacement);
  if (!main) return null;
  const own = await db
    .query('connectionModes')
    .withIndex('by_slug', (q) => q.eq('slug', main))
    .unique();
  if (own?.fallbackModeSlug) return null;
  const modes = [main];
  for (const p of sub.backendExtraPlacements) {
    const m = modeOf(p);
    if (m && !modes.includes(m)) modes.push(m);
  }
  return modes.length >= 2 ? modes : null;
}

/**
 * The modes each enrolled node of a backend server serves (its own and the
 * extra modes it serves now), under its current name and every former name a
 * key may still hold. A node FCP does not enroll serves no mode it knows of.
 */
export async function nodeModesOf(
  db: DatabaseReader,
  backendServerId: Id<'backendServers'>,
): Promise<Record<string, string[]>> {
  const intents = await db
    .query('panelNodeIntents')
    .withIndex('by_server', (q) => q.eq('backendServerId', backendServerId))
    .collect();
  const formers = await formerNamesByName(db, backendServerId);
  const out: Record<string, string[]> = {};
  for (const i of intents) {
    const modes = [
      i.mode,
      ...(i.extraModes ?? []).filter((x) => x.state === 'serving').map((x) => x.slug),
    ];
    for (const name of [i.name, ...(formers.get(i.name) ?? [])]) out[name] = modes;
  }
  return out;
}

/**
 * The cache token of a bundle key's body: the main part's token, then each
 * other part's mode, node and token, in body order. Built the same way from
 * the key's stored pins when a request looks for a cached body, so any part's
 * place moving (or a mode's node changing) misses the cache.
 */
export function bundleCacheToken(
  main: string | null,
  others: readonly { mode: string; node: string | null; token: string | null }[],
): string {
  return [main ?? '-', ...others.map((o) => `${o.mode}@${o.node ?? '-'}=${o.token ?? '-'}`)].join(
    '|',
  );
}

/**
 * The modes of a bundle key's groups that no node of its backend serves right
 * now (none open for delivery, or each in maintenance): the account view says
 * so, and the member's app uses the others meanwhile. [] for any other key.
 */
export async function bundleUnavailableOf(
  db: DatabaseReader,
  sub: Pick<
    Doc<'subscriptions'>,
    'backend' | 'backendServerId' | 'backendPlacement' | 'backendExtraPlacements'
  >,
): Promise<string[]> {
  if (!sub.backendServerId) return [];
  const modes = await bundleModesOf(db, sub);
  if (!modes) return [];
  const backendServerId = sub.backendServerId;
  const intents = await db
    .query('panelNodeIntents')
    .withIndex('by_server', (q) => q.eq('backendServerId', backendServerId))
    .collect();
  const serving = new Set<string>();
  for (const i of intents) {
    if (i.delivery.disposition !== 'live' || i.maintenance) continue;
    serving.add(i.mode);
    for (const x of i.extraModes ?? []) if (x.state === 'serving') serving.add(x.slug);
  }
  return modes.filter((m) => !serving.has(m));
}
