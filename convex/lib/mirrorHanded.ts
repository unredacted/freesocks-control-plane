/**
 * The mirror providers a key has ever been handed (`subscriptions.
 * mirrorProvidersHanded`) plus the ones it lists now. The per-key mirror cap
 * and the "next untried provider" choice count THIS set, not the current list:
 * removing every mirror (DELETE /api/v1/mirror) empties the list, and counting
 * the list alone would let a member walk the whole provider catalog by asking
 * and removing in a loop. A provider an admin removes is dropped from both
 * (`stripMirror`), so the member may ask for another in its place. A key
 * that listed no copy on that provider when it went is never visited by the
 * removal, so the cap and the choice also count only providers that still
 * exist and are not being removed (`liveOnly`); the stale name is pruned the
 * next time a mirror is added.
 *
 * Rows written before the field existed have no remembered set; their current
 * list is folded in whenever it is read or cleared.
 */
export function handedProviders(row: {
  mirrorProvidersHanded?: readonly string[];
  subscriptionMirrors: readonly { provider: string }[];
}): string[] {
  return union(
    row.mirrorProvidersHanded ?? [],
    row.subscriptionMirrors.map((m) => m.provider),
  );
}

/** The names in `handed` that are in `live` (providers that still exist). */
export function liveOnly(handed: readonly string[], live: ReadonlySet<string>): string[] {
  return handed.filter((p) => live.has(p));
}

/** Order-preserving union of provider names, without duplicates. */
export function union(...lists: readonly (readonly string[])[]): string[] {
  return [...new Set(lists.flat())];
}
