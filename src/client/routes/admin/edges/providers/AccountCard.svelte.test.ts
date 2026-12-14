import { flushSync, mount, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import AccountCard from './AccountCard.svelte';

let app: ReturnType<typeof mount> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

const account = (o: Record<string, unknown> = {}) => ({
  id: 'acc-a',
  provider: 'upcloud',
  name: 'LB account A',
  enabled: true,
  qualified: true,
  frontsTraffic: false,
  fake: false,
  lastTestOkAt: '2026-12-08T00:00:00.000Z',
  lastTestError: null,
  locations: [{ id: 'l', label: 'Sample', enabled: true, qualified: o.qualified ?? true }],
  cost: {
    paid: 'list',
    perEdgeMonthly: null,
    currency: 'EUR',
    note: null,
    monthlyCap: 80,
    spend: {
      totals: [{ currency: 'EUR', monthly: 41 }],
      unpriced: 0,
      plusTraffic: false,
      edges: 5,
      monthly: 41,
      atCap: false,
    },
  },
  ...o,
});

const show = (props: Record<string, unknown>) => {
  app = mount(AccountCard, { target: document.body, props: props as never });
  flushSync();
  return document.querySelector('[data-testid="account-card"]') as HTMLElement;
};

describe('AccountCard', () => {
  test('a trusted account: pill, kind, in use with spares, this month against its limit, a bar', () => {
    const card = show({
      account: account(),
      counts: { published: 5, standby: 2, draining: 0 },
    });
    const text = card.textContent!.replace(/\s+/g, ' ');
    expect(text).toContain('LB account A');
    expect(text).toContain('Trusted');
    expect(text).toContain('Credentials Verified');
    expect(text).toContain('Sample Trusted');
    expect(text).toContain('In use 5 +2 spare');
    expect(text).toContain('Monthly cost 41 EUR');
    expect(text).toContain('Monthly limit 80 EUR');
    expect(card.querySelector('[role="img"]')?.getAttribute('aria-label')).toBe(
      '41 of 80 EUR this month',
    );
    expect(card.querySelector('a')?.getAttribute('href')).toBe('/admin/servers/providers/acc-a');
    expect(card.querySelector('button')).toBeNull();
  });

  test('shows usage and the limit even when blocked and links to the fix', () => {
    const card = show({ account: account({ provider: 'projectShield', hostnamePool: [] }) });
    expect(card.textContent).toContain('No free names');
    expect(card.textContent).toContain('Monthly limit 80 EUR');
    expect(card.querySelector('a[href*="part=pool"]')).not.toBeNull();
    expect(card.querySelector('button')).toBeNull();
  });

  test('an interrupted credential test remains visible alongside the saved result', () => {
    const card = show({ account: account(), interrupted: true });
    expect(card.querySelector('[role=alert]')?.textContent).toContain(
      'Credential check interrupted',
    );
  });

  test('a card that is not trusted says one line and has one button', () => {
    const onNext = vi.fn();
    const card = show({ account: account({ qualified: false, cost: null }), onNext });
    const text = card.textContent!.replace(/\s+/g, ' ');
    expect(text).toContain('Not trusted');
    expect(text).toContain('Test an address through a node');
    expect(text).toContain('Monthly limit unknown');
    const buttons = card.querySelectorAll('button');
    expect(buttons).toHaveLength(1);
    buttons[0]!.click();
    expect(onNext).toHaveBeenCalledWith('address');
  });
});
