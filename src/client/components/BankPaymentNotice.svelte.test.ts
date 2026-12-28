/**
 * The wording around paying from a bank account (ACH): discouraged before the
 * payment, and "wait, don't pay again" for the days after it.
 */
import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { apiClient } from '@client/lib/api';
import { queryKeys } from '@client/lib/queries';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../testing/mountWithQuery';
import Account from '../routes/Account.svelte';
import Donate from '../routes/Donate.svelte';
import BankPaymentNotice from './BankPaymentNotice.svelte';
import DonateCard from './DonateCard.svelte';
import GiftCodes from './GiftCodes.svelte';
import UpgradeMembership from './UpgradeMembership.svelte';

vi.mock('@client/lib/api', async (importOriginal) => {
  const real = await importOriginal<typeof import('@client/lib/api')>();
  return { ...real, apiClient: { ...real.apiClient, get: vi.fn(), post: vi.fn() } };
});

let client: QueryClient;
let app: ReturnType<typeof mountWithQuery> | null = null;
const text = () => (document.body.textContent ?? '').replace(/\s+/g, ' ');

beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  vi.mocked(apiClient.get).mockReturnValue(new Promise(() => {}));
});
afterEach(() => {
  if (app) unmount(app);
  app = null;
  client.clear();
  document.body.innerHTML = '';
  router.navigate('/', { replace: true });
});

const CONFIG = {
  tiers: [],
  captcha: { apiEndpoint: '/cap', siteKey: '' },
  billing: {
    enabled: true,
    currency: 'USD',
    tierSlug: 'member',
    cryptoMinMonths: 3,
    btcpayMinMonths: 1,
    rails: { nowpayments: false, btcpay: false, stripe: true, paypal: true },
    durations: [{ months: 1, amountCents: 500 }],
    donation: { enabled: true, suggestedAmountsCents: [1000], minAmountCents: 100 },
  },
};

describe('BankPaymentNotice', () => {
  test.each([
    ['self', 'Your membership time is added by itself'],
    ['gift', 'Your gift codes appear on your account page'],
    ['donation', 'Your donation is counted by itself'],
  ] as const)('%s: be patient, do not pay again, what happens next', (kind, next) => {
    app = mountWithQuery(client, BankPaymentNotice, { kind });
    flushSync();
    expect(text()).toContain('Bank payments are slow.');
    expect(text()).toContain("you don't need to pay again");
    expect(text()).toContain(next);
    expect(text()).not.toMatch(/crypto|ACH|—/i);
  });
});

describe('before paying, a card is recommended over a bank account', () => {
  const NOTE = 'Paying from a US bank account can take a week or longer';

  test.each([
    ['membership', UpgradeMembership],
    ['gift', GiftCodes],
    ['donation', DonateCard],
  ] as const)('%s checkout: with the card method only', (_name, component) => {
    client.setQueryData(queryKeys.config, CONFIG);
    app = mountWithQuery(client, component as typeof UpgradeMembership, {});
    flushSync();
    expect(text()).toContain(NOTE);
    const paypal = [...document.querySelectorAll('button')].find((b) =>
      b.textContent?.trim().startsWith('PayPal'),
    )!;
    paypal.click();
    flushSync();
    expect(text()).not.toContain(NOTE);
  });
});

describe('the donation return page', () => {
  const show = async (order: Record<string, unknown>) => {
    client.setQueryData(queryKeys.config, { ...CONFIG, billing: { enabled: false } });
    vi.mocked(apiClient.get).mockImplementation((url: string) =>
      url.includes('/billing/order/')
        ? Promise.resolve({ kind: 'donation', payment: null, giftCodes: [], ...order } as never)
        : new Promise(() => {}),
    );
    router.navigate('/donate?order=ref-1', { replace: true });
    app = mountWithQuery(client, Donate, {});
    await vi.waitFor(async () => {
      await tick();
      flushSync();
      expect(client.getQueryData(queryKeys.billingOrder('ref-1'))).toBeTruthy();
    });
    await tick();
    flushSync();
  };

  test('a bank payment asks for patience', async () => {
    await show({ status: 'confirming', bankPayment: true });
    expect(text()).toContain('Bank payments are slow.');
    expect(text()).not.toContain('Crypto can take a few minutes');
  });

  test('a crypto payment keeps the short wait', async () => {
    await show({ status: 'confirming', bankPayment: false });
    expect(text()).toContain('Crypto can take a few minutes');
    expect(text()).not.toContain('Bank payments are slow.');
  });
});

describe('the account page on a later visit, without the return link', () => {
  const ACCOUNT = {
    user: {
      supportId: null,
      status: 'active',
      tier: { slug: 'free', name: 'Free', monthlyTrafficGb: 50, deviceLimit: 1 },
      membership: null,
    },
    subscription: null,
    suggestedModeIds: [],
    pendingGiftOrderRef: null,
    profileSettings: { ownResolver: false },
  };

  test.each([
    ['gift', true],
    [null, false],
  ])('pendingBankOrderKind %s', async (pendingBankOrderKind, shown) => {
    client.setQueryData(queryKeys.config, { ...CONFIG, billing: { enabled: false } });
    client.setQueryData(queryKeys.me, { authenticated: true, isMember: true });
    client.setQueryData(queryKeys.account, { ...ACCOUNT, pendingBankOrderKind });
    app = mountWithQuery(client, Account, {});
    await tick();
    flushSync();
    expect(text()).toContain('Your account');
    expect(text().includes('Your gift codes appear on your account page')).toBe(shown);
  });
});
