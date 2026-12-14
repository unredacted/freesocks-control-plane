import type {
  CountryViewListener,
  CountryViewName,
  CountryViewOrigin,
  CountryViewResponse,
  CountryViewSni,
} from '@shared/contracts/edges';
import type { PillKind } from '../../servers/ui/parts';
import {
  SNI_STATUS_WORDS,
  factsOfCountryName,
  sniStatus,
  type SniStatusTone,
} from '../lib/sniStatus';

const KIND: Record<SniStatusTone, PillKind> = { ok: 'ok', bad: 'bad', warn: 'warn', none: 'muted' };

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
    // One word per SNI and country, by the rule the SNIs page reads
    // (../lib/sniStatus.ts). Transports that disagree keep that word and say so.
    const reported = entries.some(({ sni }) => sni.reports?.suspect);
    const status = sniStatus(factsOfCountryName(source, reported));
    const { label, tone } = SNI_STATUS_WORDS[status];
    const mixed = entries.some(
      ({ sni }) => sni.state !== source.state || sni.basis !== source.basis,
    );
    const coverFailed = entries.some(({ sni }) => sni.qualified === false);
    return {
      name,
      summary,
      entries,
      source,
      status,
      label,
      kind: KIND[tone],
      mixed,
      draining: !summary && entries.every(({ sni }) => sni.status === 'retired'),
      coverFailed,
      review: tone === 'warn' || mixed || !!summary?.preferDoubt || coverFailed,
    };
  });
}

export type CountrySniRow = ReturnType<typeof countrySniRows>[number];
