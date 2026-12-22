/**
 * Donated configs that still exist somewhere: what removing a node, a backend
 * server or a tier waits for. Apart from the job (convex/configDonations.ts),
 * so the guards that ask do not load it.
 */
import type { DatabaseReader } from '../../_generated/server';
import type { Doc, Id } from '../../_generated/dataModel';

type Row = Doc<'donatedConfigs'>;

/** Every state but the ended ones: a key may exist, or the platform may hold an entry. */
export const OPEN_STATES = ['issuing', 'submitting', 'live', 'withdrawing'] as const;

/** The donated configs a node, backend server or tier still has: what its removal waits for. */
export async function openDonationsOf(
  db: DatabaseReader,
  by:
    | { nodeIntentId: Id<'panelNodeIntents'> }
    | { backendServerId: Id<'backendServers'> }
    | { tierId: Id<'tiers'> },
): Promise<Row | null> {
  for (const state of OPEN_STATES) {
    const q = db.query('donatedConfigs');
    const row = await (
      'nodeIntentId' in by
        ? q.withIndex('by_intent_state', (x) =>
            x.eq('nodeIntentId', by.nodeIntentId).eq('state', state),
          )
        : 'backendServerId' in by
          ? q.withIndex('by_server_state', (x) =>
              x.eq('backendServerId', by.backendServerId).eq('state', state),
            )
          : q.withIndex('by_tier_state', (x) => x.eq('tierId', by.tierId).eq('state', state))
    ).first();
    if (row) return row;
  }
  return null;
}
