import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { expect, test, vi } from 'vitest';
import { apiClient } from '@client/lib/api';
import { queryKeys } from '@client/lib/queries';
import { serverKeys } from '@client/lib/serversApi';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '@client/testing/mountWithQuery';
import AdminConnectionModes from './AdminConnectionModes.svelte';

test('member availability is separate from the Xray pool, and changing the default requires confirmation', async () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const mode = {
    family: 'test',
    enabled: true,
    availableBackends: ['remnawave'],
    backends: ['remnawave'],
    placements: [{ backendId: 'remnawave', bound: true, boundCount: 3, hasNode: true }],
    servedNodes: 2,
  };
  client.setQueryData(queryKeys.adminConnectionModes, {
    families: [{ id: 'test', label: 'Travel', enabled: true }],
    modes: [
      { ...mode, id: 'first', label: 'First', isDefault: true, configuredDefault: true },
      {
        ...mode,
        id: 'second',
        label: 'Second',
        isDefault: false,
        configuredDefault: false,
        backends: ['remnawave', 'outline'],
        availableBackends: ['outline'],
        placements: [{ backendId: 'remnawave', bound: false, boundCount: 0, hasNode: false }],
      },
      { ...mode, id: 'third', label: 'Third', enabled: false, availableBackends: [] },
    ],
  });
  client.setQueryData(queryKeys.config, { locations: [] });
  client.setQueryData(queryKeys.adminSettings, {});
  client.setQueryData(queryKeys.adminCensoredCountries, { countries: [] });
  client.setQueryData(queryKeys.adminStatus, { testTools: { blockSimulator: false } });
  client.setQueryData(serverKeys.summary, { instances: [{ slug: 'one' }] });
  const patch = vi
    .spyOn(apiClient, 'patch')
    .mockRejectedValueOnce(new Error('Unavailable'))
    .mockResolvedValue({ ok: true });
  vi.spyOn(client, 'invalidateQueries').mockResolvedValue();
  router.navigate('/admin/connection-modes?mode=second', { scroll: false });
  const app = mountWithQuery(client, AdminConnectionModes, {});
  try {
    flushSync();
    await tick();
    const second = document.querySelector('#mode-second')!;
    expect(document.activeElement).toBe(second);
    expect(second.textContent).toMatch(/Enabled.*Available.*Outline.*Unassigned/s);
    expect(second.querySelector('a')?.getAttribute('href')).toBe(
      '/admin/servers/settings/backends?tab=pools&mode=second',
    );
    expect(document.querySelector('#mode-third')?.textContent).toMatch(
      /Disabled.*Unavailable.*3 groups/s,
    );
    expect(document.querySelector('#mode-third')?.textContent).not.toContain('Make default');
    const click = async (parent: Element, name: string) => {
      const button = [...parent.querySelectorAll('button')].find(
        (b) => b.textContent.trim() === name,
      );
      expect(button, name).toBeDefined();
      button!.click();
      await tick();
    };
    const dialog = () => document.querySelector('[role=alertdialog]')!;
    await click(second, 'Make default');
    await vi.waitFor(() =>
      expect(dialog()?.textContent).toMatch(/Travel · First.*Travel · Second/s),
    );
    await click(dialog(), 'Cancel');
    await vi.waitFor(() => expect(dialog()).toBeNull());
    expect(patch).not.toHaveBeenCalled();
    await click(second, 'Make default');
    await vi.waitFor(() => expect(dialog()).toBeTruthy());
    await click(dialog(), 'Make default');
    await vi.waitFor(() => expect(dialog()?.querySelector('[role=alert]')).toBeTruthy());
    await click(dialog(), 'Make default');
    await vi.waitFor(() => expect(dialog()).toBeNull());
    expect(patch).toHaveBeenCalledTimes(2);
    expect(patch.mock.calls[1]?.slice(0, 2)).toEqual([
      '/api/v1/admin/connection-modes/second',
      { makeDefault: true },
    ]);
  } finally {
    await unmount(app);
    client.clear();
    vi.restoreAllMocks();
    router.navigate('/', { scroll: false });
  }
});
