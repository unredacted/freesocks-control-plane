import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { attentionQuery, relayProvidersQuery } from '@client/lib/edgesApi';
import { ProviderSetView } from '@shared/contracts/edges';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import NodeLocationsCard from './NodeLocationsCard.svelte';

vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  relayProvidersQuery: vi.fn(),
  attentionQuery: vi.fn(),
}));

let app: ReturnType<typeof mountWithQuery> | null = null;

const pick = (locationId: string, label: string, inUse: number, spare: number) => ({
  locationId,
  accountId: `a-${locationId}`,
  accountName: `Account ${label}`,
  provider: 'upcloud',
  label,
  usable: true,
  qualified: true,
  inUse,
  spare,
  coolingUntil: null,
  addedAt: '2026-11-01T00:00:00.000Z',
});

const view = ProviderSetView.parse({
  hasSet: true,
  picks: [pick('l1', 'Chicago', 2, 1), pick('l2', 'Frankfurt', 1, 0)],
  reduced: [],
  coolingOnly: [],
  uncarried: [],
  deficit: 0,
  available: [],
});

function mount(opts: { runId?: string | null; busy?: boolean } = {}): string {
  vi.mocked(relayProvidersQuery).mockReturnValue({
    isPending: false,
    isError: false,
    data: view,
  } as never);
  vi.mocked(attentionQuery).mockReturnValue({
    data: { origins: [{ relaySlug: 'node-a', status: { runId: opts.runId ?? null } }] },
  } as never);
  app = mountWithQuery(new QueryClient(), NodeLocationsCard, {
    relay: { id: 'r1', slug: 'node-a' },
    busy: opts.busy ?? false,
  } as never);
  flushSync();
  return (document.body.textContent ?? '').replace(/\s+/g, ' ');
}

const removeButtons = () =>
  [...document.querySelectorAll('button')].filter((b) => b.textContent?.trim() === 'Remove');

afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

describe('NodeLocationsCard', () => {
  test('counts come from the provider set, not the edges list', () => {
    const text = mount();
    expect(text).toContain('2 in use, 1 spare.');
    expect(text).toContain('1 in use, 0 spares.');
    expect(text).not.toContain('No address in use');
  });

  test('Remove is offered per location while nothing holds the node', () => {
    mount();
    expect(removeButtons()).toHaveLength(2);
    expect(removeButtons().every((b) => !b.disabled)).toBe(true);
  });

  test('a live setup run holds Remove and says why', () => {
    const text = mount({ runId: 'run-1' });
    expect(removeButtons().every((b) => b.disabled)).toBe(true);
    expect(text).toContain('A setup run is working on this node');
  });

  test('a busy origin holds Remove', () => {
    mount({ busy: true });
    expect(removeButtons().every((b) => b.disabled)).toBe(true);
  });
});
