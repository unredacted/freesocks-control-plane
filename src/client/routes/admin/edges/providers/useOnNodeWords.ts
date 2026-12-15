/**
 * "Use on a node" (UseOnNodeDialog.svelte): the fronted nodes a provider
 * account (or one of its locations) can be added to, and the dialog's words.
 */
import type { RelayOrigin } from '@shared/contracts/edges';

export interface OriginLike {
  slug: string;
  label: string | null;
  origin: RelayOrigin;
  deleting: boolean;
}

/**
 * The backend nodes already fronted, by name: the ones a location can be
 * added to. An origin added by hand has no provider set, and one being
 * removed takes nothing new.
 */
export function frontedNodes(
  origins: readonly OriginLike[],
): Array<{ slug: string; name: string }> {
  return origins
    .flatMap((o) =>
      o.origin.kind === 'panel-node' && !o.deleting
        ? [{ slug: o.slug, name: o.label ?? o.origin.nodeName }]
        : [],
    )
    .sort((a, b) => a.name.localeCompare(b.name));
}

export const USE_ON_NODE_WORDS = {
  title: (place: string) => `Use ${place} on a node`,
  lead: 'Pick the node that should get addresses here. Its first address is tested before members get it, and passing makes this place trusted. Charges may apply.',
  fronted: 'Nodes fronted already',
  noneFronted: 'No node is fronted yet.',
  notFronted: 'A node that is not fronted yet gets this place when you front it.',
  frontNew: 'Front a node',
} as const;
