import { flushSync, mount, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import AccountNumberReveal from './AccountNumberReveal.svelte';

const NUMBER = '12345678901234567890123456789012';
let app: ReturnType<typeof mount> | null = null;
const onClose = vi.fn();
const writeText = vi.fn(async () => {});

beforeEach(() => {
  onClose.mockReset();
  Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
  app = mount(AccountNumberReveal, {
    target: document.body,
    props: { open: true, accountId: NUMBER, onClose },
  });
  flushSync();
});
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

const byId = (id: string) => document.querySelector<HTMLButtonElement>(`[data-testid="${id}"]`)!;
const button = (label: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.includes(label))!;
const click = (el: HTMLElement) => {
  el.click();
  flushSync();
};
const leaving = () => {
  const e = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(e);
  return e.defaultPrevented;
};

describe('saving the account number', () => {
  test('one step: copy it, tick the box, continue', async () => {
    expect(byId('account-number').textContent).toContain('1234 5678');
    expect(byId('reveal-done').disabled).toBe(true);
    expect(leaving(), 'leaving is intercepted until it is saved').toBe(true);
    click(button('Copy'));
    await vi.waitFor(() => expect(document.body.textContent).toContain('Paste it into your notes'));
    expect(writeText).toHaveBeenCalledWith(NUMBER);
    // A copy alone is not saved: the key is what gets copied next.
    expect(byId('reveal-done').disabled).toBe(true);
    click(byId('reveal-saved'));
    expect(leaving()).toBe(false);
    click(byId('reveal-done'));
    expect(onClose).toHaveBeenCalledOnce();
  });

  test('ticked with nothing saved or copied: it asks once, then takes their word', () => {
    click(byId('reveal-saved'));
    click(byId('reveal-done'));
    expect(onClose).not.toHaveBeenCalled();
    expect(document.querySelector('[role="alert"]')?.textContent).toContain('all 32 digits');
    click(byId('reveal-done'));
    expect(onClose).toHaveBeenCalledOnce();
  });
});
