import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, expect, test, vi } from 'vitest';
import { apiClient } from '@client/lib/api';
import { queryKeys } from '@client/lib/queries';
import { serverKeys } from '@client/lib/serversApi';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '@client/testing/mountWithQuery';
import PoolsPage from './PoolsPage.svelte';
import { serversPaths } from './lib/routes';

const known = 'abcdefab-1111-2222-3333-000000000001';
const unknown = '12345678-1111-2222-3333-000000000002';
const stored = '12345678-1111-2222-3333-000000000003';
const mode = {
  id: 'sample',
  family: 'test',
  label: 'Sample',
  backends: ['remnawave'],
  placements: [{ backendId: 'remnawave', bound: true, boundCount: 3, hasNode: true }],
  availableBackends: ['remnawave'],
  enabled: true,
};
const catalog = {
  families: [{ id: 'test', label: 'Test', enabled: true }],
  modes: [
    mode,
    { ...mode, id: 'other', label: 'Other', enabled: false, availableBackends: [], placements: [] },
    { ...mode, id: 'past', label: 'Prior', backends: ['outline'], placements: [] },
  ],
};
let app: ReturnType<typeof mountWithQuery>;
let client: QueryClient;
async function show(id = 'sample') {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const group = {
    name: 'Travel',
    groupUuid: known,
    membersCount: 0,
    transportUuids: ['transport'],
  };
  const instance = { name: 'Example', slug: 'example', observable: true };
  client.setQueryData(queryKeys.adminConnectionModes, catalog);
  client.setQueryData(queryKeys.adminNodeStats, {
    nodes: [{ placement: stored, online: true, usersOnline: 4 }],
    placements: [{ modeId: 'past', boundCount: 2 }],
  });
  client.setQueryData(serverKeys.summary, { instances: [instance] });
  client.setQueryData(serverKeys.tree(instance.slug), {
    instance,
    modeGroups: [group],
    state: { observedAt: 'today', ok: true },
    nodes: [
      {
        nodeUuid: 'one',
        name: 'Example node',
        countryCode: 'US',
        transports: [{ modeGroups: [group] }, { modeGroups: [group], twin: true }],
      },
    ],
  });
  client.setQueryData(serverKeys.placements(instance.slug), { observedAt: null, modes: [] });
  const patch = vi.spyOn(apiClient, 'patch').mockResolvedValue({ bound: [id] });
  const invalidate = vi.spyOn(client, 'invalidateQueries').mockResolvedValue();
  router.navigate(serversPaths.pools() + (id ? '?mode=' + id : ''), { scroll: false });
  app = mountWithQuery(client, PoolsPage, {});
  flushSync();
  await tick();
  return { patch, invalidate };
}

afterEach(async () => {
  await unmount(app);
  client.clear();
  vi.restoreAllMocks();
  router.navigate('/', { scroll: false });
});
const button = (name: string) =>
  Array.from(document.querySelectorAll('button')).find((b) => b.textContent.trim() === name);
async function click(name: string) {
  const el = button(name);
  expect(el, name).toBeDefined();
  el!.click();
  await tick();
}
const manual = () => document.querySelector('textarea')!;
async function type(value: string, input: HTMLInputElement | HTMLTextAreaElement = manual()) {
  input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  await tick();
}

test('mode handoff, private counts, named choice and review before replacing three groups with one', async () => {
  const { patch, invalidate } = await show();
  patch.mockRejectedValueOnce(new Error('Try again'));
  expect(document.activeElement?.id).toBe('pool-editor');
  expect(document.body.textContent).toContain('3 groups');
  expect(document.body.textContent).toContain('Some backend checks are missing');
  expect(document.body.textContent).toContain('Could not verify saved groups on Example');
  expect(document.body.textContent).toContain('Encrypted twin');
  expect(
    document.querySelector('a[href$="one?backend=example&tab=transports"]')?.getAttribute('target'),
  ).toBe('_blank');
  expect(document.querySelector('a[href$="backends?backend=example"]')).toBeTruthy();
  expect(manual().closest('details')?.open).toBe(false);
  expect(manual().value).toBe('');
  const search = document.querySelector<HTMLInputElement>('[type=search]')!;
  await type('zzz', search);
  expect(document.body.textContent).toContain('No matching groups');
  await click('Clear search');
  await type('example node', search);
  const checkbox = document.querySelector<HTMLInputElement>('[type=checkbox]')!;
  expect(checkbox.checked).toBe(false);
  checkbox.click();
  await tick();
  expect(manual().value).toBe(known);
  expect(
    document.querySelector('a[href$="connection-modes?mode=sample"]')?.getAttribute('target'),
  ).toBe('_blank');
  await click('Review replacement');
  expect(patch).not.toHaveBeenCalled();
  expect(document.body.textContent).toContain('Travel');
  expect(document.body.textContent).toContain('1 group');
  expect(document.body.textContent).toMatch(/Existing keys stay on their\s+nodes/);
  expect(document.body.textContent).not.toContain(stored);
  await click('Replace pool');
  await vi.waitFor(() => expect(document.querySelector('[role=alert]')).toBeTruthy());
  expect(patch.mock.calls[0]?.[1]).toEqual({ modes: { sample: { groupUuids: [known] } } });
  await click('Back to editing');
  expect(manual().value).toBe(known);
  await click('Review replacement');
  await click('Replace pool');
  await vi.waitFor(() => expect(button('Replace pool')).toBeTruthy());
  await vi.waitFor(() => expect(document.querySelector('#pool-list')).toBeTruthy());
  expect(invalidate).toHaveBeenCalledWith({ queryKey: queryKeys.adminConnectionModes });
  expect(document.body.textContent).toMatch(/Prior\s*keeps\s+2/);
  expect(document.body.textContent).not.toContain(stored);
});

test('empty and invalid drafts never submit, duplicates count once, unknown IDs remain reviewable', async () => {
  const { patch } = await show('other');
  expect(document.body.textContent).toContain('Saving leaves this mode disabled');
  expect(document.body.textContent).toContain('Unassigned');
  for (const text of [', ,', 'malformed', known + ',bad']) {
    await type(text);
    expect(button('Review assignment')?.disabled).toBe(true);
  }
  await type(' \n');
  expect(button('Review assignment')).toBeUndefined();
  expect(patch).not.toHaveBeenCalled();
  await type([known, known.toUpperCase(), unknown, unknown].join(','));
  expect(document.body.textContent).toContain('2 duplicate entries ignored');
  await click('Review assignment');
  expect(document.body.textContent).toContain('Unknown ID');
  expect(document.body.textContent).toContain(unknown);
  await click('Assign groups');
  await vi.waitFor(() => expect(patch).toHaveBeenCalledOnce());
  expect(patch.mock.calls[0]?.[1]).toEqual({ modes: { other: { groupUuids: [known, unknown] } } });
});

test('preserves drafts for a batch and refuses to save a changed scope', async () => {
  const { patch } = await show();
  await type(known);
  await click('Keep draft');
  expect(button('Resume draft')).toBeTruthy();
  await click('Assign groups');
  await type(unknown);
  await click('Review 2 pools');
  expect(document.body.textContent).toContain('Test · Sample');
  expect(document.body.textContent).toContain('Test · Other');
  expect(button('Save 2 pools')?.disabled).toBe(false);
  client.setQueryData(queryKeys.adminConnectionModes, {
    ...catalog,
    modes: [{ ...mode, placements: [] }, ...catalog.modes.slice(1)],
  });
  await vi.waitFor(() => expect(button('Save 2 pools')?.disabled).toBe(true));
  expect(patch).not.toHaveBeenCalled();
  await click('Back to editing');
  await click('Review 2 pools');
  await click('Save 2 pools');
  await vi.waitFor(() => expect(patch).toHaveBeenCalledOnce());
  expect(patch.mock.calls[0]?.[1]).toEqual({
    modes: { sample: { groupUuids: [known] }, other: { groupUuids: [unknown] } },
  });
});
