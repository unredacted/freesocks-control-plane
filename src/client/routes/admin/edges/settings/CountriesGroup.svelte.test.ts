/**
 * Settings -> Advanced -> Countries: the censored-country list editor and the
 * Delivery card, moved here from the Countries tab's old `?manage=1` view.
 * Mounted on their own (the Advanced page renders them as they are).
 */
import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { apiClient } from '@client/lib/api';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import CensoredCountriesCard from './CensoredCountriesCard.svelte';
import CountryDeliveryCard from './CountryDeliveryCard.svelte';
import { DELIVERY_SAVED_KEYS } from '../countries/delivery';

const loaded = <T>(data: T) => ({
  isPending: false,
  isError: false,
  error: null,
  data,
  refetch: () => Promise.resolve(),
});

const SETTINGS = {
  'delivery.country.detect': false,
  'delivery.country.ask': false,
  'delivery.country.steer': true,
  'delivery.country.latency': false,
  'delivery.country.stickyDays': 30,
  'delivery.country.refreshHours': 6,
  'delivery.country.ownExitRanges': [],
  'delivery.country.exits': [],
  'subscription.siteName': 'Svc',
};

vi.mock('@client/lib/queries', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/queries')>()),
  adminCensoredCountriesQuery: () =>
    loaded({
      countries: [{ code: 'AA', checkEdges: true, checkNamesInside: false }],
      stored: true,
      max: 40,
      legacyChanged: [],
    }),
  appSettingsQuery: () => loaded(SETTINGS),
  configQuery: () => loaded({ locations: [{ code: 'loc-a', label: 'Alpha' }] }),
}));

let apps: Array<ReturnType<typeof mountWithQuery>> = [];
afterEach(() => {
  for (const a of apps) unmount(a);
  apps = [];
  vi.restoreAllMocks();
  document.body.innerHTML = '';
});

const button = (label: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === label);

function mountBoth() {
  const qc = new QueryClient();
  apps = [
    mountWithQuery(qc, CensoredCountriesCard, { id: 'censored-countries' }),
    mountWithQuery(qc, CountryDeliveryCard, { id: 'country-delivery' }),
  ];
  flushSync();
}

describe('Settings, Countries group', () => {
  test('holds the list editor, with what the list drives, and the Delivery card', () => {
    mountBoth();
    const text = document.body.textContent ?? '';
    expect(text).toContain('Censored countries');
    expect(text).toContain('Check SNIs from inside');
    expect(text).toContain('Delivery: where members connect from');
    expect(text).toContain('Exit location for each country');
    expect(button('Review & save')).toBeUndefined();
    // Go directly to the relevant SNI controls.
    const sniLink = [...document.querySelectorAll('a')].find(
      (a) => a.textContent?.trim() === 'SNIs',
    );
    expect(sniLink?.getAttribute('href')).toBe(
      '/admin/servers/settings/advanced?field=sni.vantage',
    );
  });

  test('Delivery saves only its own settings', async () => {
    const patch = vi.spyOn(apiClient, 'patch').mockResolvedValue({ settings: SETTINGS } as never);
    mountBoth();
    const ask = [...document.querySelectorAll('label')].find((l) =>
      l.textContent?.includes('Ask members where they connect from'),
    );
    ask!.querySelector<HTMLButtonElement>('button[role="checkbox"]')!.click();
    flushSync();
    button('Review & save')!.click();
    flushSync();
    expect(patch).not.toHaveBeenCalled();
    button('Save')!.click();
    await vi.waitFor(() => expect(patch).toHaveBeenCalled());
    const body = patch.mock.calls[0]![1] as Record<string, unknown>;
    expect(Object.keys(body).sort()).toEqual([...DELIVERY_SAVED_KEYS].sort());
    expect(body['delivery.country.ask']).toBe(true);
  });
});
