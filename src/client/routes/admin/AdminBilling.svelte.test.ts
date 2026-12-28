/**
 * The orders list on Admin → Billing pages back past the newest orders, so an
 * operator can still grant one whose payment cleared days later.
 */
import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { apiClient } from '@client/lib/api';
import {
  AdminBillingOverview,
  type AdminBillingOverview as Overview,
} from '../../../shared/contracts/billing';
import { mountWithQuery } from '../../testing/mountWithQuery';
import AdminBilling from './AdminBilling.svelte';

vi.mock('@client/lib/api', async (importOriginal) => {
  const real = await importOriginal<typeof import('@client/lib/api')>();
  return { ...real, apiClient: { ...real.apiClient, get: vi.fn(), post: vi.fn() } };
});

let client: QueryClient;
let app: ReturnType<typeof mountWithQuery> | null = null;
const text = () => document.body.textContent ?? '';
const button = (label: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === label);

function page(refPrefix: string, nextCursor: string | null): Overview {
  return AdminBillingOverview.parse({
    config: {
      enabled: true,
      rails: { nowpayments: false, stripe: true, paypal: false },
      currency: 'USD',
      tierSlug: 'member',
      durations: [{ months: 1, amountCents: 500 }],
      cryptoMinMonths: 3,
    },
    secretStatus: {
      publicBaseUrl: '',
      nowpayments: { apiKey: false, ipnSecret: false, apiUrl: '' },
      stripe: { apiKey: true, webhookSecret: true },
      paypal: { clientId: false, secret: false, webhookId: false, apiBase: '' },
    },
    orders: [
      {
        id: `id-${refPrefix}`,
        processor: 'stripe',
        refPrefix,
        userId: 'u1',
        status: 'expired',
        amountCents: 500,
        currency: 'USD',
        durationDays: 30,
        processorRef: null,
        createdAt: '2026-01-01T00:00:00.000Z',
        paidAt: null,
      },
    ],
    nextCursor,
  });
}

beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  vi.mocked(apiClient.get).mockImplementation((url: string) => {
    const [path, qs] = url.split('?');
    if (path !== '/api/v1/admin/billing') return new Promise(() => {});
    const older = new URLSearchParams(qs).get('cursor') === 'c1';
    return Promise.resolve((older ? page('older111', null) : page('newest11', 'c1')) as never);
  });
});
afterEach(() => {
  if (app) unmount(app);
  app = null;
  client.clear();
  document.body.innerHTML = '';
});

async function until(check: () => void) {
  await vi.waitFor(async () => {
    await tick();
    flushSync();
    check();
  });
}

test('Load more adds the older orders, each with its Grant button', async () => {
  app = mountWithQuery(client, AdminBilling, {});
  await until(() => expect(text()).toContain('newest11'));
  expect(text()).not.toContain('older111');
  button('Load more')!.click();
  await until(() => expect(text()).toContain('older111'));
  expect(text()).toContain('newest11');
  expect(
    [...document.querySelectorAll('button')].filter((b) => b.textContent?.trim() === 'Grant'),
  ).toHaveLength(2);
  expect(button('Load more')).toBeUndefined();
});
