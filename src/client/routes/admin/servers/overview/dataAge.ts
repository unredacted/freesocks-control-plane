import type { NodeView, ServerTree } from '@shared/contracts/servers';
import { STALE_READ_MS } from '../lib/nodesPageWords';
import { oldestRead } from './overviewModel';

export interface Observation {
  slug: string;
  name: string;
  observedAt: number;
  statsAt: number;
  trafficAt: number;
  attemptedAt: number;
  problem: 'reload' | 'failed' | 'unread' | null;
  canRefresh: boolean;
}

const timestamp = (iso: string | null | undefined) => (iso && Date.parse(iso)) || 0;

/** Only the returned tree describes the snapshot on screen. A newer summary,
 * provider check, failed attempt or cache read cannot date these numbers. */
export function observation(
  slug: string,
  name: string,
  tree:
    | {
        state: Pick<ServerTree['state'], 'observedAt' | 'attemptedAt' | 'ok'>;
        nodes: readonly Pick<NodeView, 'isDisabled' | 'numbers'>[];
      }
    | undefined,
  reloadFailed: boolean,
  canRefresh: boolean,
): Observation {
  const observedAt = timestamp(tree?.state.observedAt);
  const nodes = observedAt ? (tree?.nodes ?? []) : [];
  return {
    name,
    slug,
    observedAt,
    canRefresh,
    attemptedAt: timestamp(tree?.state.attemptedAt),
    statsAt: oldestRead(
      nodes.map((n) => (n.numbers.online && !n.isDisabled ? timestamp(n.numbers.statsAt) : 0)),
    ),
    trafficAt: oldestRead(nodes.map((n) => timestamp(n.numbers.trafficToday?.at))),
    problem: reloadFailed
      ? 'reload'
      : tree?.state.ok === false
        ? 'failed'
        : !tree?.state.ok || !observedAt
          ? 'unread'
          : null,
  };
}

export function observationSummary(sources: readonly Observation[], now: number) {
  const oldest = oldestRead(sources.flatMap((s) => [s.observedAt, s.statsAt, s.trafficAt]));
  const stale = oldest > 0 && now - oldest > STALE_READ_MS;
  const partial = sources.some((s) => s.problem !== null);
  return { oldest, stale, partial };
}

/** Provider account tests run independently of the backend observer. */
export function providerChecks(
  accounts: readonly { enabled: boolean; lastTestOkAt: string | null }[],
) {
  const active = accounts.filter((a) => a.enabled);
  if (!active.length) return null;
  const times = active.map((a) => timestamp(a.lastTestOkAt)).filter(Boolean);
  if (!times.length) return 'No successful provider checks recorded.';
  return `Oldest successful provider check · ${new Date(oldestRead(times)).toLocaleString('en', { dateStyle: 'medium', timeStyle: 'short' })} · ${times.length} of ${active.length} accounts`;
}
