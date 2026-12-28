import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { mountWithQuery } from '../../testing/mountWithQuery';
import ReturnQuestionCard from './ReturnQuestionCard.svelte';

/** The returning-member totals: rare counts masked, no share from a handful. */
let summary: Record<string, unknown> = {};
vi.mock('../../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../lib/api')>()),
  apiClient: { get: () => Promise.resolve(summary) },
}));

let app: ReturnType<typeof mountWithQuery> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

async function show(on: boolean | null, value: Record<string, unknown>) {
  summary = value;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  app = mountWithQuery(client, ReturnQuestionCard, { on });
  for (let i = 0; i < 6; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await tick();
  }
  flushSync();
  return (document.body.textContent ?? '').replace(/\s+/g, ' ');
}
const none = { since: null, totals: {}, byLanguage: [] };

describe('ReturnQuestionCard', () => {
  test('off, and on with nothing yet', async () => {
    expect(await show(false, none)).toContain('The question is off.');
    unmount(app!);
    app = null;
    document.body.innerHTML = '';
    expect(await show(true, none)).toContain('No answers yet.');
  });

  test('a handful: counts under 5 masked, no shares', async () => {
    const text = await show(true, {
      since: '2026-12-21',
      totals: { shown: 40, skipped: 6, 'too-slow': 7, 'no-need': 2 },
      byLanguage: [{ language: 'en', totals: {} }],
    });
    expect(text).toContain(
      'shown 40, skipped 6, answered 7, not counting reasons picked fewer than 5 times.',
    );
    expect(text).toContain('fewer than 5');
    expect(text).not.toContain('%');
  });

  test('enough answers: shares, their margin, and the two groups', async () => {
    const totals = {
      shown: 1000,
      skipped: 300,
      'could-not-connect': 20,
      'stopped-working': 30,
      'too-slow': 10,
      'no-need': 20,
      'prefer-other': 10,
      'not-sure-safe': 5,
      other: 5,
    };
    const text = await show(true, {
      since: '2026-10-05',
      totals,
      byLanguage: [
        { language: 'en', totals },
        { language: 'fa', totals: { 'too-slow': 3 } },
      ],
    });
    expect(text).toContain('right to within about 10 points');
    expect(text).toContain('It failed them: 60%');
    expect(text).toContain('They moved on without a fault: 30%');
    expect(text).toContain('answered 100.');
    expect(text).toContain('en 100 or more, fa under 10');
  });

  test('a hidden count changes nothing else on the card', async () => {
    const read = async (safe: number, need: number) => {
      const totals = { shown: 90, 'stopped-working': 12, 'too-slow': 8, 'no-need': need };
      const text = await show(true, {
        since: '2026-10-05',
        totals: { ...totals, 'not-sure-safe': safe },
        byLanguage: [{ language: 'en', totals }],
      });
      unmount(app!);
      app = null;
      document.body.innerHTML = '';
      return text;
    };
    const one = await read(1, 1);
    expect(one).toContain('answered 20, not counting');
    expect(one).toContain('60%');
    expect(one).not.toContain('5%');
    for (const [safe, need] of [
      [4, 1],
      [1, 4],
      [3, 2],
    ] as const)
      expect(await read(safe, need)).toBe(one);
  });
});
