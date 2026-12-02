import { describe, expect, test } from 'vitest';
import {
  keyWords,
  outcomeOf,
  probeTargetOf,
  recordedRows,
  relatedHeading,
  setupRunOf,
  startedByWords,
} from './eventDetails';

const run = (phase: string, terminal: boolean) => ({
  id: 'rot1',
  kind: 'replace' as const,
  trigger: 'detector' as const,
  phase,
  terminal,
  outcome: null,
  reason: null,
  burn: false,
  hostsPlanned: 0,
  startedAt: '2026-11-30T11:59:00.000Z',
  finishedAt: null,
});

describe('startedByWords', () => {
  test('an admin by name, or plain', () => {
    expect(startedByWords({ actorType: 'admin' }, { adminName: 'Op', trigger: null })).toBe(
      'An admin (Op)',
    );
    expect(startedByWords({ actorType: 'admin' }, { adminName: null, trigger: 'manual' })).toBe(
      'An admin',
    );
  });

  test("FCP's own work says which job", () => {
    const sys = { actorType: 'system' as const };
    expect(startedByWords(sys, { adminName: null, trigger: 'detector' })).toBe(
      'Automatic replacement (the block detector)',
    );
    expect(startedByWords(sys, { adminName: null, trigger: 'reconcile' })).toBe(
      'FCP upkeep (the reconcile job)',
    );
    expect(startedByWords(sys, { adminName: null, trigger: 'api' })).toBe(
      'An API token or automation',
    );
    expect(startedByWords(sys, { adminName: 'Op', trigger: 'manual' })).toBe(
      'FCP, for a run an admin started (Op)',
    );
    expect(startedByWords(sys, { adminName: null, trigger: null })).toBe(
      'FCP, on its own schedule',
    );
  });
});

describe('outcomeOf', () => {
  test("a failure says why, with the provider's words", () => {
    expect(
      outcomeOf(
        { action: 'edge.rotation_failed', payload: { code: 'quota_exceeded', answer: 'No room' } },
        null,
      ),
    ).toEqual({
      tone: 'danger',
      words: expect.stringContaining('The provider answered: No room.'),
    });
  });

  test('a hold is a warning; a done step is a success', () => {
    expect(outcomeOf({ action: 'edge.publish_held', payload: {} }, null)?.tone).toBe('warning');
    expect(outcomeOf({ action: 'edge.rotated', payload: {} }, null)).toEqual({
      tone: 'success',
      words: 'Done.',
    });
  });

  test('what FCP only saw is no failure or hold', () => {
    expect(outcomeOf({ action: 'edge.block_suspected', payload: {} }, null)).toEqual({
      tone: 'warning',
      words: 'Signs of a block were seen.',
    });
    expect(
      outcomeOf({ action: 'edge.drift', payload: { mismatched: 1 } }, null)?.words,
    ).not.toMatch(/held back|did not go through/);
  });

  test('a blocked probe verdict is a failure', () => {
    expect(outcomeOf({ action: 'probe.verdict', payload: { verdict: 'blocked' } }, null)).toEqual({
      tone: 'danger',
      words: 'Blocked',
    });
  });

  test('any other row of a run says where the run stands', () => {
    expect(outcomeOf({ action: 'edge.name.moved', payload: {} }, run('flipping', false))).toEqual({
      tone: 'muted',
      words: expect.stringMatching(/^Its run is still going: /),
    });
    expect(outcomeOf({ action: 'edge.name.moved', payload: {} }, run('failed', true))?.tone).toBe(
      'danger',
    );
    expect(outcomeOf({ action: 'edge.name.moved', payload: {} }, run('done', true))?.tone).toBe(
      'success',
    );
  });

  test('a plain record has none', () => {
    expect(outcomeOf({ action: 'relay.update', payload: { slug: 'n' } }, null)).toBeNull();
  });
});

describe('recordedRows', () => {
  test('leaves out what the sheet links to and words the rest', () => {
    const rows = recordedRows({
      relaySlug: 'node-one',
      edgeId: 'e1',
      rotationId: 'rot1',
      listenerKey: 'a',
      trigger: 'detector',
      hostsFlipped: 2,
      durationMs: 90_000,
      burn: true,
      code: 'edge.quota_exceeded',
      remarks: ['one', 'two'],
      empty: '',
    });
    expect(rows.map((r) => r.label)).toEqual([
      'Hosts re-pointed',
      'Took',
      'Burned',
      'Code',
      'Host entries',
    ]);
    expect(rows.find((r) => r.label === 'Burned')?.value).toBe('Yes');
    expect(rows.find((r) => r.label === 'Host entries')?.value).toBe('one, two');
    expect(rows.find((r) => r.label === 'Code')?.value).not.toContain('edge.');
  });

  test('countries by name', () => {
    expect(recordedRows({ country: 'IR', countries: ['RU', 'CN'] }).map((r) => r.value)).toEqual([
      'Iran',
      'Russia, China',
    ]);
  });

  test('a pool place counts from one', () => {
    expect(recordedRows({ poolIndex: 0 })).toEqual([{ label: 'Pool place', value: '1' }]);
  });

  test('nothing for no payload', () => {
    expect(recordedRows(null)).toEqual([]);
    expect(recordedRows(['x'])).toEqual([]);
  });

  test('a key with no words of its own is split', () => {
    expect(keyWords('drainEndedEarly')).toBe('Drain ended early');
    expect(keyWords('poolIndex')).toBe('Pool place');
  });
});

describe('links', () => {
  test('a probe row names its target, from the row or the payload', () => {
    const base = { action: 'probe.verdict', actorType: 'system' as const, payload: null };
    expect(probeTargetOf({ ...base, targetType: 'probe_target', targetId: 'edge:e1' })).toBe(
      'edge:e1',
    );
    expect(
      probeTargetOf({
        ...base,
        targetType: 'relay',
        targetId: 'r1',
        payload: { targetKey: 'edge:e2' },
      }),
    ).toBe('edge:e2');
    expect(probeTargetOf({ ...base, targetType: 'relay', targetId: 'r1' })).toBeNull();
  });

  test('a setup run id, and the related heading', () => {
    expect(setupRunOf({ payload: { runId: 'run1' } })).toBe('run1');
    expect(setupRunOf({ payload: {} })).toBeNull();
    expect(relatedHeading('rotation')).toBe('Other steps of this run');
    expect(relatedHeading('edge')).toBe('Recent events for this address');
  });
});
