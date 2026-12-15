/**
 * One row per cause (pure). The server lists every signal on its own, which
 * is right for the alerts it sends, but on a page two rows about one cause
 * read as two problems. This folds the pairs that always share a cause into
 * the row that names it, and keeps the folded one's facts on that row:
 *
 *   billable_idle (code needs_operator) -> the node's needs_operator rows:
 *       the stuck addresses ARE what is billed; each row gains `billed`.
 *   edge_unreachable -> the node's block_suspected row, when the suspicion
 *       names that address (or names none and only one is unreachable): the failing country checks are the
 *       evidence of the block; the row gains `unreachableIn` (and the folded
 *       rows' `nameBlockedIn` / `domainBlockedIn`).
 *
 * The folded items leave the list. Order is the server's, unchanged. Items
 * the rules do not touch come back as they were (same objects).
 *
 * Exports: foldAttention(items), FOLDED_FACTS
 */
import type { AttentionItem } from '../../shared/contracts/edges';

/** The facts a folded row gains (routes/admin/edges/lib/attention.ts words them). */
export const FOLDED_FACTS = ['billed', 'unreachableIn', 'folded'] as const;

export function foldAttention<T extends AttentionItem>(items: readonly T[]): T[] {
  const gone = new Set<string>();
  const extra = new Map<string, Record<string, unknown>>();
  const add = (id: string, facts: Record<string, unknown>, foldedId: string) => {
    const prev = extra.get(id) ?? {};
    const folded = Array.isArray(prev.folded) ? (prev.folded as string[]) : [];
    extra.set(id, { ...prev, ...facts, folded: [...folded, foldedId] });
  };

  for (const idle of items) {
    if (idle.kind !== 'billable_idle' || idle.code !== 'needs_operator' || !idle.relayId) continue;
    const stuck = items.filter((i) => i.kind === 'needs_operator' && i.relayId === idle.relayId);
    if (stuck.length === 0) continue;
    for (const s of stuck) add(s.id, { billed: true }, idle.id);
    gone.add(idle.id);
  }

  for (const block of items) {
    if (block.kind !== 'block_suspected' || !block.relayId) continue;
    const unreachable = items.filter(
      (i) =>
        i.kind === 'edge_unreachable' &&
        i.relayId === block.relayId &&
        (block.edgeId === null || i.edgeId === block.edgeId),
    );
    // A suspicion that names no address folds only a lone unreachable one:
    // several are separate decisions, each with its own address to open.
    if (unreachable.length === 0 || (block.edgeId === null && unreachable.length > 1)) continue;
    const countries = [
      ...new Set(
        unreachable.flatMap((u) =>
          Array.isArray(u.facts.countries)
            ? u.facts.countries.filter((c): c is string => typeof c === 'string')
            : [],
        ),
      ),
    ];
    // Where only a front's name is blocked, and where its whole domain is: kept,
    // they say whether another name under the same domain would fail too.
    const codesOf = (k: 'nameBlockedIn' | 'domainBlockedIn') => [
      ...new Set(
        unreachable.flatMap((u) =>
          Array.isArray(u.facts[k])
            ? (u.facts[k] as unknown[]).filter((c): c is string => typeof c === 'string')
            : [],
        ),
      ),
    ];
    const blocks: Record<string, unknown> = {};
    for (const k of ['nameBlockedIn', 'domainBlockedIn'] as const) {
      const codes = codesOf(k);
      if (codes.length > 0) blocks[k] = codes;
    }
    for (const u of unreachable) gone.add(u.id);
    add(block.id, { unreachableIn: countries, ...blocks }, unreachable[0]!.id);
    for (const u of unreachable.slice(1)) add(block.id, {}, u.id);
  }

  if (gone.size === 0) return [...items];
  return items
    .filter((i) => !gone.has(i.id))
    .map((i) => {
      const more = extra.get(i.id);
      return more ? { ...i, facts: { ...i.facts, ...more } } : i;
    });
}
