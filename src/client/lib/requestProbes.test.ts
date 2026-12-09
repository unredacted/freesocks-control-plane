import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiCallError, apiClient } from './api';

// edgesApi's wrappers need the Svelte adapter; requestProbes does not.
vi.mock('@tanstack/svelte-query', () => ({ createQuery: () => ({}), createQueries: () => ({}) }));
const { PROBE_REQUEST_MAX, requestProbes } = await import('./edgesApi');

const keys = (n: number) => Array.from({ length: n }, (_, i) => `edge:e${i}`);

afterEach(() => vi.restoreAllMocks());

describe('requestProbes', () => {
  it('sends at most 50 targets a request and joins the answers', async () => {
    const post = vi.spyOn(apiClient, 'post').mockImplementation(async (_path, body) => {
      const t = (body as { targets: string[] }).targets;
      return { runIds: t.map((k) => `run-${k}`), skipped: [] } as never;
    });
    // 120 keys with duplicates: 120 unique after dedup.
    const res = await requestProbes([...keys(120), 'edge:e0', 'edge:e1']);
    expect(PROBE_REQUEST_MAX).toBe(50);
    expect(post).toHaveBeenCalledTimes(3);
    expect(post.mock.calls.map((c) => (c[1] as { targets: string[] }).targets.length)).toEqual([
      50, 50, 20,
    ]);
    expect(res.runIds).toHaveLength(120);
    expect(res.skipped).toEqual([]);
  });

  it('keeps the runs already asked when a later batch is refused', async () => {
    let n = 0;
    vi.spyOn(apiClient, 'post').mockImplementation(async (_path, body) => {
      if (n++ === 1)
        throw new ApiCallError(409, {
          error: { code: 'probe.budget_exhausted', message: 'spent' },
        });
      const t = (body as { targets: string[] }).targets;
      return { runIds: t.map((k) => `run-${k}`), skipped: [] } as never;
    });
    const res = await requestProbes(keys(120));
    expect(res.runIds).toHaveLength(50);
    expect(res.skipped).toHaveLength(70);
    expect(res.skipped[0]).toBe('edge:e50: probe.budget_exhausted');
  });

  it('throws when the first batch is refused', async () => {
    vi.spyOn(apiClient, 'post').mockRejectedValue(
      new ApiCallError(409, { error: { code: 'probe.budget_exhausted', message: 'spent' } }),
    );
    await expect(requestProbes(keys(3))).rejects.toBeInstanceOf(ApiCallError);
  });
});
