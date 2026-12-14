import type {
  CountryViewListener,
  CountryViewName,
  CountryViewOrigin,
  CountryViewResponse,
  CountryViewSni,
} from '@shared/contracts/edges';
import { STATE_WORDS } from './words';
import type { PillKind } from '../../servers/ui/parts';

interface Entry {
  node: CountryViewOrigin;
  transport: CountryViewListener;
  sni: CountryViewName;
}

interface SniGroup {
  summary: CountryViewSni | null;
  entries: Entry[];
}

export function nodeTitle(node: CountryViewOrigin) {
  return node.label ?? node.nodeName ?? node.slug;
}

/**
 * Keep the API's country-wide order. Include names seen only on individual
 * nodes (e.g. draining names and countries outside the curated list).
 * A filtered node must never inherit a share or scope from a different node.
 */
export function countrySniRows(view: CountryViewResponse, nodeId = '') {
  const groups = new Map<string, SniGroup>();
  if (!nodeId && view.curated) {
    for (const summary of view.snis) groups.set(summary.name, { summary, entries: [] });
  }
  for (const node of view.origins) {
    if (nodeId && node.relayId !== nodeId) continue;
    for (const transport of node.listeners) {
      for (const sni of transport.names) {
        const group = groups.get(sni.name) ?? { summary: null, entries: [] };
        group.entries.push({ node, transport, sni });
        groups.set(sni.name, group);
      }
    }
  }
  return [...groups].map(([name, { summary, entries }]) => {
    const source = summary ?? entries[0]!.sni;
    const mixed = entries.some(
      ({ sni }) => sni.state !== source.state || sni.basis !== source.basis,
    );
    const suggested = source.basis === 'checks';
    const label = mixed
      ? 'Mixed'
      : suggested
        ? source.state === 'blocked'
          ? 'May be blocked'
          : 'May work'
        : STATE_WORDS[source.state].label;
    const kind: PillKind =
      mixed || suggested
        ? 'warn'
        : source.state === 'blocked'
          ? 'bad'
          : source.state === 'proven'
            ? 'ok'
            : 'muted';
    const coverFailed = entries.some(({ sni }) => sni.qualified === false);
    return {
      name,
      summary,
      entries,
      source,
      label,
      kind,
      draining: !summary && entries.every(({ sni }) => sni.status === 'retired'),
      coverFailed,
      review: mixed || suggested || !!summary?.preferDoubt || coverFailed,
    };
  });
}

export type CountrySniRow = ReturnType<typeof countrySniRows>[number];
