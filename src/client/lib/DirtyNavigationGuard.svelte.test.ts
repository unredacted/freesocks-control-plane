import { flushSync, mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { router } from '../stores/router.svelte';
import DirtyNavigationGuard from './DirtyNavigationGuard.svelte';

let guard: ReturnType<typeof mountGuard>;
const discard = vi.fn();
const button = (name: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === name);
const hardExit = () => window.dispatchEvent(new Event('beforeunload', { cancelable: true }));

function mountGuard(saving: boolean) {
  return mount(DirtyNavigationGuard, {
    target: document.body,
    props: { dirty: true, label: 'List checks', saving, onDiscard: discard },
  });
}
function protect(saving = false) {
  guard = mountGuard(saving);
  flushSync();
}

beforeEach(() => {
  window.scrollTo = vi.fn() as never;
  discard.mockClear();
  router.navigate('/editor?group=lists', { replace: true });
});
afterEach(async () => {
  await unmount(guard);
  expect(hardExit()).toBe(true);
  document.body.innerHTML = '';
});

test('Stay and Escape cancel, Discard follows only the latest request', async () => {
  protect();
  expect(hardExit()).toBe(false);
  router.navigate('/first');
  await vi.waitFor(() => expect(document.activeElement).toBe(button('Stay')));
  expect(router.pathname).toBe('/editor');
  button('Stay')!.click();
  await tick();
  router.navigate('/second');
  await tick();
  document.activeElement!.dispatchEvent(
    new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }),
  );
  await vi.waitFor(() => expect(button('Stay')).toBeUndefined());
  expect(discard).not.toHaveBeenCalled();
  expect(location.search).toBe('?group=lists');
  router.navigate('/editor?group=other', { replace: true });
  await tick();
  button('Discard')!.click();
  expect(discard).toHaveBeenCalledOnce();
  expect(router.search).toBe('?group=other');
});

test('Back restores the current history entry and replays only on discard', async () => {
  router.navigate('/topic');
  const entry = history.state;
  const length = history.length;
  protect();
  history.back();
  await vi.waitFor(() => expect(button('Stay')).toBeTruthy());
  expect(history.state).toEqual(entry);
  expect(location.pathname).toBe('/topic');
  button('Stay')!.click();
  await vi.waitFor(() => expect(button('Stay')).toBeUndefined());
  history.back();
  await vi.waitFor(() => expect(button('Discard')).toBeTruthy());
  button('Discard')!.click();
  await vi.waitFor(() => expect(router.pathname).toBe('/editor'));
  expect(history.length).toBe(length);
  expect(discard).toHaveBeenCalledOnce();
});

test('local close actions use the guard and saving cannot be discarded', async () => {
  protect(true);
  const close = vi.fn();
  guard.request(close);
  await tick();
  expect(button('Stay')).toBeTruthy();
  expect(button('Discard')).toBeUndefined();
  expect(hardExit()).toBe(false);
  button('Stay')!.click();
  expect(close).not.toHaveBeenCalled();
  expect(discard).not.toHaveBeenCalled();
});
