/**
 * Which keys the fronted subscription route (GET /api/v1/sub/<token>) may
 * serve: one rule for the row and one for its owner, read by
 * `deliveryContext.keyForToken` / `forKey` and `subscriptions.bySubToken`.
 *
 * - The row must be `active`. A superseded key (`disabled`, in its 24 h
 *   tombstone grace) keeps ROUTING at the backend so apps that already loaded
 *   it stay connected, but its URL stops answering at once: regenerate exists
 *   to retire a link that may have leaked. A `deleted` row was never served.
 * - The owner's status must be `active` or `grace`. `grace` is a lapsed
 *   membership still inside its tier's window: the backend key is enabled
 *   until the grace sweep disables it (convex/lifecycle.ts), so the member is
 *   still served. `disabled` (lapsed past the window, or an admin action),
 *   `inactive` (idle free key reclaimed) and `deleted` are not, and neither is
 *   an account whose deletion was requested. A lift back to `active` (renewal,
 *   returning lapsed member) serves the same URL again with no re-import.
 *
 * Refused keys answer exactly like an unknown token, so a retired link
 * confirms nothing to whoever holds it.
 */
import type { Doc } from '../_generated/dataModel';

/** The row may be served (see the file comment). */
export function rowServesKey(row: Pick<Doc<'subscriptions'>, 'state'> | null): boolean {
  return row?.state === 'active';
}

/** The owner may receive keys (see the file comment). */
export function ownerReceivesKeys(
  user: Pick<Doc<'users'>, 'status' | 'deletionRequestedAt'> | null,
): boolean {
  if (!user || user.deletionRequestedAt !== undefined) return false;
  return user.status === 'active' || user.status === 'grace';
}
