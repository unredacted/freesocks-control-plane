import { describe, expect, test } from 'vitest';
import {
  addNodeSteps,
  doneNextSteps,
  doneWords,
  isReach,
  modesFor,
  reachChoices,
  reachOfShape,
  resolveReach,
  stepNote,
} from './addNodeWords';
import { frontNote } from './frontNodeWords';

type Fronting = 'direct' | 'edge-l4' | 'edge-l7';
const mode = (slug: string, fronting: Fronting, placement = 'bound') =>
  ({
    slug,
    shape: { transport: fronting === 'edge-l7' ? 'ws' : 'reality', fronting },
    placement,
  }) as const as {
    slug: string;
    shape: { transport: 'ws' | 'reality'; fronting: Fronting };
    placement: 'bound' | 'pending' | 'skipped';
  };

const direct = mode('privacy-reality', 'direct');
const l4 = mode('freedom-reality', 'edge-l4');
const ws = mode('freedom-ws', 'edge-l7');
const pendingWs = mode('freedom-ws', 'edge-l7', 'pending');

describe('how members reach the node', () => {
  test('a mode answers for itself: anything not direct is behind fronts', () => {
    expect(reachOfShape(direct.shape)).toBe('direct');
    expect(reachOfShape(l4.shape)).toBe('fronted');
    expect(reachOfShape(ws.shape)).toBe('fronted');
    expect(isReach('both')).toBe(true);
    expect(isReach('Freedom-Reality')).toBe(false);
    expect(isReach(null)).toBe(false);
  });

  test('each answer offers its own modes; Both sets up the direct one first', () => {
    const all = [direct, l4, ws];
    expect(modesFor('direct', all).map((m) => m.slug)).toEqual(['privacy-reality']);
    expect(modesFor('fronted', all).map((m) => m.slug)).toEqual(['freedom-reality', 'freedom-ws']);
    expect(modesFor('both', all).map((m) => m.slug)).toEqual(['privacy-reality']);
  });

  test('a card can be picked only when a placed mode backs it, else it says why', () => {
    const cards = reachChoices([direct, pendingWs]);
    expect(cards.map((c) => [c.id, c.available])).toEqual([
      ['direct', true],
      ['fronted', false],
      ['both', false],
    ]);
    expect(cards[1]!.why).toMatch(/pool/);
    expect(cards[2]!.why).toMatch(/direct mode and a mode behind fronts/);
    expect(reachChoices([direct, ws]).every((c) => c.available && c.why === null)).toBe(true);
  });

  test('the step opens on the URL, then the chosen mode, then the only answer', () => {
    expect(resolveReach('fronted', null, [direct, ws])).toBe('fronted');
    // An answer that cannot be picked here is not kept.
    expect(resolveReach('fronted', null, [direct])).toBe('direct');
    // An older link names only the mode.
    expect(resolveReach('', ws, [direct, ws])).toBe('fronted');
    expect(resolveReach(null, null, [direct, ws])).toBeNull();
    // Both is never chosen for the operator.
    expect(resolveReach(null, null, [direct, pendingWs])).toBe('direct');
  });
});

describe('the steps', () => {
  test('behind fronts adds Fronts; the flow on its own ends on Done', () => {
    expect(addNodeSteps({ fronted: false, framed: false })).toEqual([
      'serves',
      'name',
      'run',
      'online',
      'done',
    ]);
    expect(addNodeSteps({ fronted: true, framed: false })).toEqual([
      'serves',
      'name',
      'run',
      'online',
      'front',
      'done',
    ]);
    // Set up FCP fronts the node in its own step and has its own Done.
    expect(addNodeSteps({ fronted: true, framed: true })).toEqual([
      'serves',
      'name',
      'run',
      'online',
    ]);
  });

  test('the note on an outer rail counts this node’s own steps', () => {
    const framed = addNodeSteps({ fronted: true, framed: true });
    expect(stepNote('name', framed)).toBe('Name, 2 of 4');
    expect(stepNote('serves', addNodeSteps({ fronted: true, framed: false }))).toBe(
      'How members reach it, 1 of 6',
    );
    expect(stepNote('front', framed)).toBe('Fronts');
  });

  test('inside Add a node, Front a node counts Where, Review and Run', () => {
    expect(frontNote('node')).toBe('Reading the node');
    expect(frontNote('where')).toBe('Where, 1 of 3');
    expect(frontNote('run')).toBe('Run, 3 of 3');
  });
});

describe('the done page', () => {
  const base = { nodeName: 'cedar-02', modeName: 'Freedom Mode · WebSocket', backendName: 'east' };

  test('says what members get, or what still holds them', () => {
    expect(doneWords({ ...base, reach: 'fronted', fronted: true, live: true })).toEqual({
      heading: 'cedar-02 is ready',
      line: 'Members can now use Freedom Mode · WebSocket through cedar-02 on east.',
    });
    expect(doneWords({ ...base, reach: 'fronted', fronted: true, live: false }).heading).toBe(
      'Fronts set up',
    );
  });

  test('a node behind fronts goes on to its addresses, a location and countries', () => {
    const steps = doneNextSteps({
      reach: 'fronted',
      fronted: true,
      nodeUuid: 'n-1',
      backend: 'east',
    });
    expect(steps.map((s) => s.id)).toEqual(['addresses', 'location', 'countries']);
    expect(steps[0]!.href).toBe('/admin/servers/nodes/n-1?backend=east&tab=ways');
    expect(steps[1]!.href).toBe(
      '/admin/servers/nodes/n-1?backend=east&tab=ways&wayAction=location',
    );
    expect(steps[2]!.href).toBe('/admin/servers/countries');
  });

  test('Both puts the node behind fronts first; a direct node opens its page', () => {
    const steps = doneNextSteps({
      reach: 'both',
      fronted: false,
      nodeUuid: 'n-1',
      backend: 'east',
    });
    expect(steps.map((s) => s.id)).toEqual(['second', 'node', 'countries']);
    expect(steps[0]!.href).toBeNull();
    expect(
      doneNextSteps({ reach: 'direct', fronted: false, nodeUuid: null, backend: 'east' }).map(
        (s) => s.id,
      ),
    ).toEqual(['countries']);
  });
});
