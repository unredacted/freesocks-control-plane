import { ApiCallError } from '@client/lib/api';
import { QueryClient } from '@tanstack/svelte-query';
import { tick, unmount } from 'svelte';
import { afterEach, expect, test, vi } from 'vitest';
import {
  applyProfilePatch,
  observeOp,
  previewProfilePatch,
  refreshServer,
  fetchOps,
} from '@client/lib/serversApi';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import NamesDialog from './NamesDialog.svelte';

vi.mock('@client/lib/serversApi', async (original) => ({
  ...(await original<typeof import('@client/lib/serversApi')>()),
  previewProfilePatch: vi.fn(),
  applyProfilePatch: vi.fn(),
  observeOp: vi.fn(),
  refreshServer: vi.fn(),
  fetchOps: vi.fn(),
}));

const preview = {
  changed: true,
  profileName: 'Shared',
  restartsNodes: ['first', 'second'],
  affectedRelays: [],
  changes: [
    { field: 'serverNames', transportTag: 'DEMO', before: ['one.example'], after: ['two.example'] },
  ],
};
let app: ReturnType<typeof mountWithQuery>;
const button = (name: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === name);
async function click(name: string) {
  button(name)!.click();
  await tick();
  await tick();
}
async function fill(element: HTMLInputElement | HTMLTextAreaElement, text: string) {
  element.value = text;
  element.dispatchEvent(new Event('input', { bubbles: true }));
  await tick();
}
async function review() {
  vi.mocked(previewProfilePatch).mockResolvedValue(preview as never);
  app = mountWithQuery(new QueryClient(), NamesDialog, {
    open: true,
    slug: 'one',
    profileUuid: 'p',
    inbound: { tag: 'DEMO', serverNames: ['one.example'] },
  } as never);
  await vi.waitFor(() => expect(document.querySelector('textarea')).toBeTruthy());
  await fill(document.querySelector('textarea')!, 'two.example');
  await click('Preview');
  const text = document.body.textContent?.replace(/\s+/g, ' ');
  expect(text).toContain('first');
  expect(text).toContain('second');
  expect(text).toContain('2 nodes restart');
  expect(button('Apply')?.disabled).toBe(true);
  await fill(document.querySelector('input')!, 'DEMO');
}
afterEach(async () => {
  await unmount(app);
  document.body.innerHTML = '';
  vi.resetAllMocks();
});
test('cancelling a shared edit discards the preview without submitting', async () => {
  await review();
  await click('Cancel');
  expect(applyProfilePatch).not.toHaveBeenCalled();
});
test('a stale edit keeps the draft but discards the previous confirmation', async () => {
  await review();
  vi.mocked(applyProfilePatch).mockResolvedValue({
    state: 'refused',
    errorCode: 'servers.profile_changed',
  } as never);
  await click('Apply');
  expect(document.body.textContent).toContain('Preview again');
  expect(document.querySelector('textarea')?.value).toBe('two.example');
  await click('Preview');
  expect(button('Apply')?.disabled).toBe(true);
  expect(applyProfilePatch).toHaveBeenCalledExactlyOnceWith('one', 'p', preview, 'hold');
});
test('unknown remains blocked and only observes the submitted operation', async () => {
  await review();
  vi.mocked(applyProfilePatch).mockResolvedValue({ state: 'outcome_unknown', id: 'id' } as never);
  vi.mocked(observeOp)
    .mockResolvedValueOnce({ state: 'waiting_for_nodes', id: 'id' } as never)
    .mockResolvedValueOnce({ state: 'done', id: 'id' } as never);
  await click('Apply');
  expect(document.body.textContent).toContain('Outcome unknown');
  expect(button('Apply')).toBeUndefined();
  await click('Recheck');
  expect(observeOp).toHaveBeenCalledWith('one', 'id');
  expect(document.body.textContent).toContain('Applying');
  await click('Recheck');
  expect(document.body.textContent).toContain('Verified');
  expect(button('Recheck')).toBeUndefined();
  expect(applyProfilePatch).toHaveBeenCalledTimes(1);
});
test('a lost reply cannot be verified by another successful profile write', async () => {
  await review();
  vi.mocked(applyProfilePatch).mockRejectedValue(
    new ApiCallError(0, { error: { code: 'network.offline', message: 'raw failure' } }),
  );
  vi.mocked(fetchOps).mockResolvedValue({
    ops: [
      {
        kind: 'profile',
        label: 'Shared',
        id: 'other',
        state: 'done',
        createdAt: new Date().toISOString(),
      },
    ],
  } as never);
  await click('Apply');
  await click('Recheck');
  await vi.waitFor(() => expect(document.body.textContent).toContain('Backend refreshed'));
  expect(refreshServer).toHaveBeenCalledWith('one');
  expect(observeOp).not.toHaveBeenCalled();
  expect(document.body.textContent).toContain('Outcome unknown');
  expect(document.body.textContent).not.toContain('raw failure');
  expect(button('Preview')).toBeUndefined();
  expect(applyProfilePatch).toHaveBeenCalledTimes(1);
});
