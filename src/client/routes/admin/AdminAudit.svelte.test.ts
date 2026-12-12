import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, expect, test, vi } from 'vitest';
import { apiClient } from '@client/lib/api';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '@client/testing/mountWithQuery';
import AdminAudit from './AdminAudit.svelte';
import { accountAuditHref, backendAuditHref, serverAuditContext } from './servers/lib/serverAudit';

vi.mock('./servers/setup/setupAutoOpen.svelte', () => ({ useSetupAutoOpen: () => {} }));
vi.mock('@client/lib/queries', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/queries')>()),
  adminStatusQuery: () => ({ data: undefined }),
  configQuery: () => ({ data: undefined }),
}));

let app: ReturnType<typeof mountWithQuery> | undefined;
const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
afterEach(async () => {
  if (app) await unmount(app);
  app = undefined;
  client.clear();
  vi.restoreAllMocks();
});

const entry = {
  id: 'first',
  action: 'servers.change',
  actorType: 'admin',
  actorId: 'operator',
  targetType: 'backend_server',
  targetId: 'a',
  requestId: 'one',
  createdAt: '2026-01-02T00:00:00.000Z',
  payload: { nested: [{ token: 'hidden-value' }] },
};
const button = (text: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === text)!;

test('server context survives filters, pagination, global scope and clearing', async () => {
  const get = vi.spyOn(apiClient, 'get').mockImplementation(async (url) => {
    const p = new URL(url, location.href).searchParams;
    if (!p.has('targetType')) return { entries: [entry], nextCursor: null };
    if (p.has('cursor')) return { entries: [entry], nextCursor: null };
    return {
      entries: [
        { ...entry, id: 'second', actorType: 'system', requestId: 'wrong actor' },
        { ...entry, id: 'third', action: 'servers.other', requestId: 'wrong action' },
      ],
      nextCursor: 'older',
    };
  });
  const href = backendAuditHref('node/a', { slug: 'dev & test', id: 'a' });
  router.navigate(href + '&action=servers.change&actorType=admin&since=2026-01-01', {
    scroll: false,
  });
  app = mountWithQuery(client, AdminAudit, {});
  await vi.waitFor(() => expect(document.body.textContent).toContain('Load more'));
  expect(document.body.textContent).not.toContain('wrong');
  expect(get.mock.calls[0]?.[0]).toBe(
    '/api/v1/admin/audit?targetType=backend_server&targetId=a&since=1767225600000',
  );
  button('Load more').click();
  await vi.waitFor(() => expect(document.body.textContent).toContain('[REDACTED]'));
  expect(document.body.textContent).not.toContain('hidden-value');
  expect(get.mock.calls.at(-1)?.[0]).toContain('cursor=older');
  button('All targets').click();
  await vi.waitFor(() =>
    expect(get.mock.calls.at(-1)?.[0]).toBe(
      '/api/v1/admin/audit?action=servers.change&since=1767225600000',
    ),
  );
  expect(router.searchParams.get('actorType')).toBe('admin');
  button('This backend').click();
  flushSync();
  button('Clear').click();
  flushSync();
  expect(router.pathname + router.search).toBe(href);
  expect(document.querySelector('a[href*="/nodes/"]')?.getAttribute('href')).toBe(
    '/admin/servers/nodes/node%2Fa?backend=dev%20%26%20test&tab=activity',
  );
});

test('account returns use the route builder and ignore arbitrary destinations', () => {
  const params = new URL(accountAuditHref('account/a'), location.href).searchParams;
  params.set('returnTo', 'https://example.invalid');
  expect(serverAuditContext(params)?.back.href).toBe('/admin/servers/providers/account%2Fa');
  params.delete('targetId');
  expect(serverAuditContext(params)).toBeNull();
  expect(serverAuditContext(new URLSearchParams('targetType=other&targetId=a'))).toBeNull();
});
