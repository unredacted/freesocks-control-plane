import { describe, expect, test } from 'vitest';
import { addBackendSteps, checkLines, type AddBackendState } from './addBackendWords';

const state = (over: Partial<AddBackendState> = {}): AddBackendState => ({
  name: 'eu-1',
  test: { phase: 'idle' },
  added: 'no',
  read: { phase: 'idle' },
  setup: 'idle',
  ...over,
});

describe('addBackendSteps', () => {
  test('a Remnawave panel has three steps; Outline has two', () => {
    expect(addBackendSteps('remnawave', state()).map((s) => s.title)).toEqual([
      'Connect',
      'Check',
      'Set up modes',
    ]);
    expect(addBackendSteps('outline', state()).map((s) => s.title)).toEqual(['Connect', 'Check']);
  });

  test('done steps keep a summary', () => {
    const steps = addBackendSteps(
      'remnawave',
      state({
        test: { phase: 'ok', keyCount: 3 },
        added: 'yes',
        read: { phase: 'done', nodes: 6 },
        setup: 'done',
      }),
    );
    expect(steps.map((s) => s.summary)).toEqual([
      'Remnawave panel · eu-1',
      'reachable · 6 nodes',
      'set up',
    ]);
    expect(
      addBackendSteps('remnawave', state({ test: { phase: 'ok', keyCount: 3 } }))[1]!.summary,
    ).toBe('reachable');
  });
});

describe('checkLines', () => {
  test('before anything: reach is running, the rest wait', () => {
    expect(
      checkLines('remnawave', state({ test: { phase: 'running' } })).map((l) => l.state),
    ).toEqual(['running', 'todo', 'todo']);
  });

  test('reached, added and read, each with its fact', () => {
    const lines = checkLines(
      'remnawave',
      state({
        test: { phase: 'ok', keyCount: 1284 },
        added: 'yes',
        read: { phase: 'done', nodes: 1 },
      }),
    );
    expect(lines.map((l) => [l.label, l.state, l.fact])).toEqual([
      ['FCP reaches it', 'done', null],
      ['Added to FCP', 'done', null],
      ['Read its nodes', 'done', '1 node'],
    ]);
  });

  test('a failed test says why; a failed read is not the end', () => {
    const failed = checkLines(
      'remnawave',
      state({ test: { phase: 'failed', error: 'Unauthorized' } }),
    );
    expect(failed[0]).toMatchObject({ state: 'bad', fact: 'Unauthorized' });
    const read = checkLines('remnawave', state({ added: 'yes', read: { phase: 'failed' } }));
    expect(read[2]).toMatchObject({ state: 'bad', fact: 'FCP reads it again within ten minutes' });
  });

  test('Outline is not read for nodes, and says its key count', () => {
    expect(checkLines('outline', state()).map((l) => l.id)).toEqual(['reach', 'add']);
    expect(checkLines('outline', state({ test: { phase: 'ok', keyCount: 1284 } }))[0]!.fact).toBe(
      '1,284 keys',
    );
  });
});
