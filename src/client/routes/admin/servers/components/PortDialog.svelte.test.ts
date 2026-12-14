import { QueryClient } from '@tanstack/svelte-query';
import { tick, unmount } from 'svelte';
import { afterEach, expect, test, vi } from 'vitest';
import { ApiCallError } from '@client/lib/api';
import { previewProfilePatch, stagePortChange } from '@client/lib/serversApi';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import PortDialog from './PortDialog.svelte';

vi.mock('@client/lib/serversApi', async (original) => ({
  ...(await original<typeof import('@client/lib/serversApi')>()),
  previewProfilePatch: vi.fn(),
  stagePortChange: vi.fn(),
}));

const preview = {
  changed: true,
  profileName: 'Example',
  restartsNodes: ['one', 'two'],
  affectedRelays: [],
  otherAddresses: [],
  movedAddresses: [],
  firewall: {
    port: 8443,
    nodes: [
      { name: 'one', confirmedBy: 'role', enrolled: true },
      { name: 'two', confirmedBy: 'operator', enrolled: false },
    ],
  },
};
let app: ReturnType<typeof mountWithQuery>;
const button = (name: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === name);
const input = () => document.querySelector<HTMLInputElement>('[role="dialog"] input')!;
async function type(text: string) {
  input().value = text;
  input().dispatchEvent(new Event('input', { bubbles: true }));
  await tick();
}
async function click(name: string) {
  button(name)!.click();
  await tick();
  await tick();
}
async function review() {
  vi.mocked(previewProfilePatch).mockResolvedValue(preview as never);
  app = mountWithQuery(new QueryClient(), PortDialog, {
    open: true,
    slug: 'example',
    profileUuid: 'p',
    inbound: { tag: 'TEST', port: 443 },
  } as never);
  await vi.waitFor(() => expect(input()).toBeTruthy());
  await type('8443');
  await click('Preview');
  expect(previewProfilePatch).toHaveBeenCalledWith('example', 'p', [
    { op: 'setInboundPort', transportTag: 'TEST', port: 8443 },
  ]);
  expect(button('Stage change')?.disabled).toBe(true);
}
afterEach(async () => {
  if (app) await unmount(app);
  document.body.innerHTML = '';
  vi.resetAllMocks();
});
test('a preview can be edited and cancelled without staging a port change', async () => {
  await review();
  await click('Back');
  expect(input().value).toBe('8443');
  await click('Preview');
  await click('Cancel');
  expect(stagePortChange).not.toHaveBeenCalled();
});
test('a profile conflict keeps the proposed port and requires fresh confirmation', async () => {
  await review();
  vi.mocked(stagePortChange).mockRejectedValue(
    new ApiCallError(409, { error: { code: 'servers.profile_changed', message: 'raw error' } }),
  );
  await type('TEST');
  await click('Stage change');
  expect(stagePortChange).toHaveBeenCalledWith('example', 'p', preview, 'hold');
  expect(document.body.textContent).toContain('Preview again');
  expect(document.body.textContent).not.toContain('raw error');
  expect(input().value).toBe('8443');
  await click('Preview');
  expect(input().value).toBe('');
  expect(button('Stage change')?.disabled).toBe(true);
});
test('a lost write response gives recovery instructions instead of a second submit', async () => {
  await review();
  vi.mocked(stagePortChange).mockRejectedValue(new Error('raw error'));
  await type('TEST');
  await click('Stage change');
  expect(document.body.textContent).toContain('Recent changes');
  expect(document.body.textContent).not.toContain('raw error');
  expect(button('Preview')).toBeUndefined();
  expect(button('Stage change')).toBeUndefined();
});
