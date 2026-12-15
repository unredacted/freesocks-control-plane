import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import {
  locationOptions,
  providerCatalogQuery,
  providersQuery,
  templatesQuery,
} from '@client/lib/edgesApi';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import LocationPicker from './LocationPicker.svelte';

vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  providersQuery: vi.fn(),
  templatesQuery: vi.fn(),
  providerCatalogQuery: vi.fn(),
  locationOptions: vi.fn(),
}));

let app: ReturnType<typeof mountWithQuery> | null = null;

afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
  vi.clearAllMocks();
});

const cdn = { id: 'cdn', name: 'CDN account', provider: 'cloudflare', settings: {}, locations: [] };

/** A Spectrum account's location form, the provider answering `zones`. */
async function open(
  settings: Record<string, unknown>,
  zones: Array<{ id: string; label: string }>,
) {
  const tcp = { id: 'tcp', name: 'TCP', provider: 'cloudflareSpectrum', settings, locations: [] };
  vi.mocked(providersQuery).mockReturnValue({
    data: { accounts: [cdn, tcp], optionSchemas: {} },
  } as never);
  vi.mocked(templatesQuery).mockReturnValue({ data: { templates: [], schemas: {} } } as never);
  vi.mocked(providerCatalogQuery).mockReturnValue({ data: undefined } as never);
  vi.mocked(locationOptions).mockResolvedValue({ zones } as never);
  app = mountWithQuery(new QueryClient(), LocationPicker, {
    accountId: 'tcp',
    provider: 'cloudflareSpectrum',
    onCreated: () => {},
  } as never);
  flushSync();
  await vi.waitFor(() => expect(locationOptions).toHaveBeenCalled());
  await tick();
  flushSync();
  return () => (document.body.textContent ?? '').replace(/\s+/g, ' ');
}

describe("a Cloudflare Spectrum account's location form", () => {
  test("on another account's token, it says whose zones are listed", async () => {
    const text = await open({ tokenAccountId: 'cdn' }, [{ id: 'z1', label: 'example.net' }]);
    await vi.waitFor(() => expect(text()).toContain('This account uses the token of CDN account'));
    expect(text()).toContain('Replace credentials');
  });

  test('on its own token, no such note', async () => {
    const text = await open({}, [{ id: 'z1', label: 'example.net' }]);
    await vi.waitFor(() => expect(text()).toContain('Zone'));
    expect(text()).not.toContain('uses the token of');
  });

  test('with no zone that can take a front, it says what the account needs', async () => {
    const text = await open({}, []);
    await vi.waitFor(() => expect(text()).toContain('reaches no zone on Pro or Business'));
    expect(text()).not.toContain('The provider returned no list');
  });
});
