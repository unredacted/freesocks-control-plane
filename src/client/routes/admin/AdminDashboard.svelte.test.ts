import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { describe, expect, test, vi } from 'vitest';
import { apiClient } from '@client/lib/api';
import { queryKeys } from '@client/lib/queries';
import { mountWithQuery } from '@client/testing/mountWithQuery';
import { AdminStatusSummary } from '@shared/contracts/admin';
import AdminDashboard from './AdminDashboard.svelte';

const base = {
  users: { active: 1, grace: 0, disabled: 0, deleted: 0, inactive: 0 },
  totals: { backends: 0, activeBackends: 0, healthyBackends: 0, keys: 0 },
  backends: [],
  healthcheck: { ok: true, lastOkAt: null, staleSeconds: null },
  generatedAt: '2031-06-10T12:00:00.000Z',
};

async function render(extra: Record<string, unknown>) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const status = AdminStatusSummary.parse({ ...base, ...extra });
  client.setQueryData(queryKeys.adminStatus, status);
  // Only the status snapshot answers; every other query the layout runs stays
  // pending, so it renders its loading state instead of a wrong-shaped payload.
  vi.spyOn(apiClient, 'get').mockImplementation(((path: string) =>
    path === '/api/v1/admin/status'
      ? Promise.resolve(status)
      : new Promise(() => {})) as typeof apiClient.get);
  const app = mountWithQuery(client, AdminDashboard, {});
  flushSync();
  await tick();
  return { app, text: () => (document.body.textContent ?? '').replace(/\s+/g, ' ') };
}

const pop = {
  required: false,
  activeSessions: 5,
  bound: 3,
  unbound: 2,
  unboundMember: 2,
  unboundAdmin: 0,
  readyToEnable: false,
  unboundLogins: { days: 7, total: 4, byReason: { storage: 3, timeout: 1, crypto: 0 } },
};

describe('admin dashboard security posture', () => {
  test('production: both HPKE off-states are loud; the unbound reasons are listed', async () => {
    const { app, text } = await render({
      environment: 'production',
      pop,
      hpke: {
        required: false,
        admin: {
          required: false,
          lastSealedAt: '2031-06-10T11:00:00.000Z',
          lastUnsealedAt: '2031-06-09T11:00:00.000Z',
          readyToEnable: false,
        },
      },
    });
    try {
      expect(text()).toContain('Production is in HPKE dual-mode');
      expect(text()).toContain('Production accepts unsealed admin requests');
      expect(text()).toContain('Not ready: an admin page made an unsealed call');
      expect(text()).toMatch(/4 sign-ins in the last 7 days got a cookie-only session/);
      expect(text()).toMatch(/3\s*browser storage blocked/);
      expect(text()).toMatch(/1\s*signer too slow/);
      expect(text()).not.toContain('WebCrypto key generation failed'); // zero rows hidden
      expect(document.querySelectorAll('.text-destructive').length).toBeGreaterThanOrEqual(2);
    } finally {
      unmount(app);
    }
  });

  test('elsewhere: amber, and a ready admin knob says so', async () => {
    const { app, text } = await render({
      environment: 'development',
      pop: { ...pop, unboundLogins: { days: 7, total: 0, byReason: {} } },
      hpke: {
        required: true,
        admin: {
          required: false,
          lastSealedAt: '2031-06-10T11:00:00.000Z',
          lastUnsealedAt: null,
          readyToEnable: true,
        },
      },
    });
    try {
      expect(text()).toContain('This deployment accepts unsealed admin requests');
      expect(text()).toContain('Safe to enable - the CMS seals');
      expect(text()).not.toContain('got a cookie-only session');
    } finally {
      unmount(app);
    }
  });

  test('enforced, and a backend that cannot tell', async () => {
    const on = await render({
      hpke: {
        required: true,
        admin: { required: true, lastSealedAt: null, lastUnsealedAt: null, readyToEnable: false },
      },
    });
    try {
      expect(on.text()).toContain('Enforced - the CMS must seal admin secrets');
    } finally {
      unmount(on.app);
    }
    const old = await render({ hpke: { required: true } });
    try {
      expect(old.text()).toContain('The backend does not report admin sealing yet');
    } finally {
      unmount(old.app);
    }
  });
});

describe('admin dashboard backends', () => {
  const row = (nodesOnline: number | null, nodesTotal: number | null) => ({
    backends: [
      {
        slug: 'panel-a',
        backend: 'remnawave',
        isActive: true,
        keyCount: 10,
        healthy: true,
        lastHealthOkAt: null,
        lastHealthRttMs: null,
        fleetStats: {
          onlineNow: 412,
          nodesOnline,
          nodesTotal,
          distinctCountries: 3,
          monthTrafficBytes: 0,
          lifetimeTrafficBytes: 0,
          panelVersion: '3.4.11',
        },
      },
    ],
  });

  test('says how many nodes are online, or that it does not know', async () => {
    const known = await render(row(2, 3));
    try {
      expect(known.text()).toContain('412 online · 2/3 nodes · 3 countries');
    } finally {
      unmount(known.app);
    }
    const unknown = await render(row(null, null));
    try {
      expect(unknown.text()).toContain('412 online · nodes unknown · 3 countries');
    } finally {
      unmount(unknown.app);
    }
  });
});
