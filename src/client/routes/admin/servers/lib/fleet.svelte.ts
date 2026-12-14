/**
 * The fleet as the Servers top bar sees it (components/ServersTopbar.svelte):
 * every observable backend's tree and enrolled nodes, the edge rows and the
 * server's status of each origin, joined into the Nodes table's rows
 * (nodesTable.ts `buildNodeRows`), plus each node's view by
 * `<backend slug>:<uuid>` and the censored countries.
 *
 * Every query here is one the Overview and Nodes tabs already read under the
 * same keys, so the top bar adds no request of its own on those tabs.
 */
import type { NodeView } from '@shared/contracts/servers';
import { attentionQuery, countryViewSummaryQuery, edgeSummaryQuery } from '@client/lib/edgesApi';
import { intentsListsQuery, serverSummaryQuery, serverTreesQuery } from '@client/lib/serversApi';
import { statusIndex } from '../../edges/overview/derive';
import { acknowledgedOrigins } from './alerts';
import { useAcknowledgments } from './acknowledgments.svelte';
import { nodeKey } from '../overview/fleetModel';
import { buildNodeRows, type BackendInput, type NodeRow } from './nodesTable';

export interface Fleet {
  /** Every row, as on the Nodes tab (empty until read). */
  readonly rows: NodeRow[];
  readonly nodes: ReadonlyMap<string, NodeView>;
  /** The censored countries' codes. */
  readonly countries: string[];
  /** Nothing read yet (the chip stays out until then). */
  readonly pending: boolean;
}

export function fleetReader(): Fleet {
  const prefs = useAcknowledgments();
  const summary = serverSummaryQuery();
  const edgeSummary = edgeSummaryQuery();
  const attention = attentionQuery();
  const countries = countryViewSummaryQuery();
  const observable = $derived((summary.data?.instances ?? []).filter((i) => i.observable));
  const slugs = $derived(observable.map((i) => i.slug));
  const trees = serverTreesQuery(() => slugs);
  const intents = intentsListsQuery(() => slugs);

  const backends = $derived<BackendInput[]>(
    observable.flatMap((instance, idx) => {
      const tree = trees[idx]?.data;
      if (!tree) return [];
      return [
        {
          instance: { id: instance.id, slug: instance.slug, name: instance.name },
          nodes: tree.nodes,
          intents: intents[idx]?.data?.intents ?? [],
        },
      ];
    }),
  );
  const rows = $derived(
    buildNodeRows({
      backends,
      origins: edgeSummary.data?.relays ?? [],
      statuses: statusIndex(attention.data?.origins),
      acknowledged: acknowledgedOrigins(attention.data?.items ?? [], prefs()),
    }),
  );
  const nodes = $derived(
    new Map(
      backends.flatMap((b) =>
        b.nodes.map((n) => [nodeKey(b.instance.slug, n.nodeUuid), n] as const),
      ),
    ),
  );
  const codes = $derived((countries.data?.countries ?? []).map((c) => c.country));

  return {
    get rows() {
      return rows;
    },
    get nodes() {
      return nodes;
    },
    get countries() {
      return codes;
    },
    get pending() {
      return summary.isPending || (slugs.length > 0 && trees.every((t) => t.isPending));
    },
  };
}
