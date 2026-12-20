/**
 * The mirror providers a key has ever been handed (`subscriptions.
 * mirrorProvidersHanded`) plus the ones it lists now. The per-key mirror cap
 * and the "next untried provider" choice count THIS set, not the current list:
 * removing every mirror (DELETE /api/v1/mirror) empties the list, and counting
 * the list alone would let a member walk the whole provider catalog by asking
 * and removing in a loop. A provider an admin removes is dropped from both
 * (`stripMirror`), so the member may ask for another in its place.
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

/** Order-preserving union of provider names, without duplicates. */
export function union(...lists: readonly (readonly string[])[]): string[] {
  return [...new Set(lists.flat())];
}
