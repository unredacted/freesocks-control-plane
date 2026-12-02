/**
 * The words for a CDN front's block read against its base domain
 * (docs/edges.md § "A front's base domain"): only the name is blocked in a
 * country, or the whole domain is. The labels and explanations are the shared
 * code copy (`EDGE_CODE_COPY`); this adds the short form a country badge
 * carries and the one-line summary the drawer, the detector card and the
 * attention row use.
 */
import type { NameBlockKind } from '../../../../../shared/contracts/edgeCodes';
import { codeLabel } from '../../../../lib/edgeCodes';

export interface NameBlock {
  country: string;
  block: NameBlockKind;
}

/** What a country badge adds after its verdict. */
export const NAME_BLOCK_SHORT: Record<NameBlockKind, string> = {
  subdomain_blocked: 'name only',
  domain_blocked: 'whole domain',
};

/** A whole domain is worse: a new name under it would fail too. */
export const NAME_BLOCK_TONE: Record<NameBlockKind, 'warning' | 'danger'> = {
  subdomain_blocked: 'warning',
  domain_blocked: 'danger',
};

/** The block kind of one country, or null when its evidence says neither. */
export function nameBlockIn(
  blocks: readonly NameBlock[] | undefined,
  country: string,
): NameBlockKind | null {
  return blocks?.find((b) => b.country === country)?.block ?? null;
}

/** The countries per kind, from separate lists (the detector's evidence, an attention row's facts). */
export function nameBlocksFrom(lists: {
  nameBlocked?: readonly string[] | null;
  domainBlocked?: readonly string[] | null;
}): NameBlock[] {
  return [
    ...(lists.nameBlocked ?? []).map((country) => ({
      country,
      block: 'subdomain_blocked' as const,
    })),
    ...(lists.domainBlocked ?? []).map((country) => ({
      country,
      block: 'domain_blocked' as const,
    })),
  ];
}

/** "Whole domain blocked in IR, CN", "Name blocked in RU": the whole domain first. */
export function nameBlockLines(
  blocks: readonly NameBlock[] | undefined,
): Array<{ kind: NameBlockKind; text: string }> {
  const order: NameBlockKind[] = ['domain_blocked', 'subdomain_blocked'];
  return order.flatMap((kind) => {
    const countries = [
      ...new Set((blocks ?? []).filter((b) => b.block === kind).map((b) => b.country)),
    ].sort();
    return countries.length > 0
      ? [{ kind, text: `${codeLabel(kind)} in ${countries.join(', ')}` }]
      : [];
  });
}
