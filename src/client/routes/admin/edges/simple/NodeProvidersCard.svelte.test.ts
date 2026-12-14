import { QueryClient } from '@tanstack/svelte-query';
import { createRawSnippet, flushSync, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { providersQuery, relayProvidersQuery, templatesQuery } from '@client/lib/edgesApi';
import { ProviderSetView } from '@shared/contracts/edges';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import NodeProvidersCard from './NodeProvidersCard.svelte';

vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  relayProvidersQuery: vi.fn(),
  providersQuery: vi.fn(),
  templatesQuery: vi.fn(),
}));

let app: ReturnType<typeof mountWithQuery> | null = null;

/** The node's address rows, as a caller may hand them (one line per call here). */
const calls: Array<[string | null, string[]]> = [];
const rows = createRawSnippet((location: () => string | null, known: () => string[]) => {
  calls.push([location(), known()]);
  return { render: () => `<ul><li>row for ${location() ?? 'every address'}</li></ul>` };
});

function mount(set: Record<string, unknown>, extra: Record<string, unknown> = {}): string {
  vi.mocked(relayProvidersQuery).mockReturnValue(set as never);
  vi.mocked(providersQuery).mockReturnValue({ data: { accounts: [], optionSchemas: {} } } as never);
  vi.mocked(templatesQuery).mockReturnValue({ data: { templates: [] } } as never);
  app = mountWithQuery(new QueryClient(), NodeProvidersCard, {
    relay: { id: 'r1', slug: 'node-a' },
    busy: false,
    onRunStarted: () => {},
    rows,
    ...extra,
  } as never);
  flushSync();
  return (document.body.textContent ?? '').replace(/\s+/g, ' ');
}

afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
  calls.length = 0;
});

describe('NodeProvidersCard without its locations', () => {
  test('while the locations load, every address is listed ungrouped', () => {
    const text = mount({ isPending: true, isError: false, data: undefined });
    expect(text).toContain('Loading the locations');
    expect(text).toContain('row for every address');
    expect(calls).toEqual([[null, []]]);
  });

  test('when the locations cannot be read, the addresses and a retry both show', () => {
    const refetch = vi.fn();
    const text = mount({
      isPending: false,
      isError: true,
      error: new Error('boom'),
      data: undefined,
      refetch,
    });
    expect(text).toContain('row for every address');
    const retry = [...document.querySelectorAll('button')].find((b) =>
      /try again|retry/i.test(b.textContent ?? ''),
    );
    expect(retry).toBeTruthy();
  });
});

const pick = (locationId: string, label: string) => ({
  locationId,
  accountId: `a-${locationId}`,
  accountName: `Account ${label}`,
  provider: 'upcloud',
  label,
  usable: true,
  qualified: true,
  inUse: 1,
  spare: 0,
  coolingUntil: null,
  addedAt: '2026-11-01T00:00:00.000Z',
});

describe('NodeProvidersCard removal', () => {
  const view = ProviderSetView.parse({
    hasSet: true,
    picks: [pick('l1', 'Chicago'), pick('l2', 'Frankfurt')],
    reduced: [],
    coolingOnly: [],
    uncarried: [],
    deficit: 0,
    available: [],
  });

  test('no location is removed here, even with several', () => {
    mount({ isPending: false, isError: false, data: view }, { onAdd: () => {} });
    const labels = [...document.querySelectorAll('button')].map((b) => b.textContent?.trim());
    expect(labels).not.toContain('Remove');
    expect(labels).toContain('Add a location');
  });

  test('"Add a location" opens the guided flow; without it there is no button', () => {
    const onAdd = vi.fn();
    mount({ isPending: false, isError: false, data: view }, { onAdd });
    [...document.querySelectorAll('button')]
      .find((b) => b.textContent?.trim() === 'Add a location')!
      .click();
    expect(onAdd).toHaveBeenCalledOnce();
    if (app) unmount(app);
    app = null;
    document.body.innerHTML = '';
    mount({ isPending: false, isError: false, data: view });
    const labels = [...document.querySelectorAll('button')].map((b) => b.textContent?.trim());
    expect(labels).not.toContain('Add a location');
  });

  test('"Retire or remove" goes to Technical details', () => {
    const onRetireRemove = vi.fn();
    mount({ isPending: false, isError: false, data: view }, { onRetireRemove });
    const go = [...document.querySelectorAll('button')].find(
      (b) => b.textContent?.trim() === 'Retire or remove',
    )!;
    go.click();
    expect(onRetireRemove).toHaveBeenCalledOnce();
  });

  test('the button shows while the locations load too', () => {
    mount({ isPending: true, isError: false, data: undefined }, { onRetireRemove: () => {} });
    expect(document.body.textContent).toContain('Retire or remove');
  });
});
