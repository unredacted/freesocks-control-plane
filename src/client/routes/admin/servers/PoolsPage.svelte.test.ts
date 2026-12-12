import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { expect, test, vi } from 'vitest';
import { apiClient } from '@client/lib/api';
import { queryKeys } from '@client/lib/queries';
import { serverKeys } from '@client/lib/serversApi';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '@client/testing/mountWithQuery';
import PoolsPage from './PoolsPage.svelte';
import { serversPaths } from './lib/routes';

test('mode handoff, retained pools, group choice, failed save and retry', async () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const id = 'sample';
  const groupUuid = '12345678-1111-2222-3333-000000000001';
  const group = { name: 'Travel', groupUuid, membersCount: 0 };
  const instance = { name: 'Example', slug: 'example', observable: true };
  const mode = {
    id,
    family: 'test',
    label: 'Sample',
    backends: ['remnawave'],
    placements: [],
    availableBackends: [],
    enabled: true,
  };
  client.setQueryData(queryKeys.adminConnectionModes, {
    families: [{ id: 'test', label: 'Test', enabled: true }],
    modes: [
      mode,
      { ...mode, id: 'other', label: 'Other' },
      { ...mode, id: 'past', label: 'Prior', backends: ['outline'] },
    ],
  });
  client.setQueryData(queryKeys.adminNodeStats, {
    nodes: [],
    placements: [{ modeId: 'past', boundCount: 2 }],
  });
  client.setQueryData(serverKeys.summary, { instances: [instance] });
  client.setQueryData(serverKeys.tree(instance.slug), {
    instance,
    modeGroups: [group],
    nodes: [{ nodeUuid: 'one', name: 'Example node', transports: [{ modeGroups: [group] }] }],
  });
  client.setQueryData(serverKeys.placements(instance.slug), { observedAt: null, modes: [] });
  const patch = vi
    .spyOn(apiClient, 'patch')
    .mockRejectedValueOnce(new Error('Try again'))
    .mockResolvedValue({ bound: [id] });
  const invalidate = vi.spyOn(client, 'invalidateQueries').mockResolvedValue();
  router.navigate(serversPaths.pools() + '?mode=sample', { scroll: false });
  const app = mountWithQuery(client, PoolsPage, {});
  try {
    flushSync();
    await tick();
    const button = (name: string) =>
      Array.from(document.querySelectorAll('button')).find((b) => b.textContent.trim() === name)!;
    const input = document.querySelector('textarea')!;
    expect(document.querySelectorAll('textarea')).toHaveLength(1);
    expect(document.body.textContent).toMatch(/Prior keeps\s+2/);
    expect(document.body.textContent).toContain('Some backend checks are missing');
    expect(document.querySelector('a[href$="one?backend=example&tab=transports"]')).toBeTruthy();
    expect(document.querySelector('a[href$="backends?backend=example"]')).toBeTruthy();
    input.value = ',';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    expect(button('Save pool').disabled).toBe(true);
    input.value = '';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    button('Use group').click();
    await tick();
    expect(input.value).toBe(groupUuid);
    button('Save pool').click();
    await vi.waitFor(() => expect(document.querySelector('[role=alert]')).toBeTruthy());
    expect(input.value).toBe(groupUuid);
    expect(patch.mock.calls[0]?.[1]).toEqual({ modes: { sample: { groupUuids: [groupUuid] } } });
    button('Save pool').click();
    await vi.waitFor(() => expect(document.querySelector('textarea')).toBeNull());
    expect(invalidate).toHaveBeenCalledWith({ queryKey: queryKeys.adminConnectionModes });
  } finally {
    await unmount(app);
    client.clear();
    vi.restoreAllMocks();
    router.navigate('/', { scroll: false });
  }
});
