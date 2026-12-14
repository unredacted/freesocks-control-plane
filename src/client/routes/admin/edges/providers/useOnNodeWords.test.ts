import { expect, test } from 'vitest';
import { frontedNodes, type OriginLike } from './useOnNodeWords';

const panel = (slug: string, nodeName: string, over: Partial<OriginLike> = {}): OriginLike => ({
  slug,
  label: null,
  deleting: false,
  origin: {
    kind: 'panel-node',
    backendServerId: 'b1',
    nodeName,
    nodeUuid: null,
  } as OriginLike['origin'],
  ...over,
});

test('fronted backend nodes by name; hand-added and removing ones are left out', () => {
  const out = frontedNodes([
    panel('s-b', 'node-b'),
    panel('s-a', 'node-a', { label: 'Alpha' }),
    panel('s-gone', 'node-gone', { deleting: true }),
    { slug: 's-hand', label: 'By hand', deleting: false, origin: { kind: 'manual' } as never },
  ]);
  expect(out).toEqual([
    { slug: 's-a', name: 'Alpha' },
    { slug: 's-b', name: 'node-b' },
  ]);
});
