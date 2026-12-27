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
    expect(text).toContain('shown 40, skipped 6, answered 9.');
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
    expect(text).toContain('en 100, fa fewer than 5');
  });
});
