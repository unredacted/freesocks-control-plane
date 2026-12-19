import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, beforeAll, describe, expect, test } from 'vitest';
import { mountWithQuery } from '../testing/mountWithQuery';
import DeleteAccountModal from './DeleteAccountModal.svelte';

// jsdom has no Web Animations: the dialog's transitions finish at once.
beforeAll(() => {
  Element.prototype.animate ??= function () {
    const animation = {
      onfinish: null as null | (() => void),
      cancel() {},
      finished: Promise.resolve(),
      currentTime: 0,
    };
    setTimeout(() => animation.onfinish?.(), 0);
    return animation as unknown as Animation;
  };
});

let app: ReturnType<typeof mountWithQuery> | null = null;
let confirmed = 0;

function mount(paidUntil: string | null) {
  confirmed = 0;
  const props = $state({ open: true });
  app = mountWithQuery(new QueryClient(), DeleteAccountModal, {
    get open() {
      return props.open;
    },
    set open(v: boolean) {
      props.open = v;
    },
    paidUntil,
    onCancel: () => {},
    onConfirm: () => {
      confirmed++;
    },
    busy: false,
  } as never);
  flushSync();
  const input = () => document.body.querySelector<HTMLInputElement>('#delete-account-word')!;
  const submit = () =>
    [...document.body.querySelectorAll<HTMLButtonElement>('button[type="submit"]')][0]!;
  return {
    type(value: string) {
      input().value = value;
      input().dispatchEvent(new Event('input', { bubbles: true }));
      flushSync();
    },
    submit,
    text: () => (document.body.textContent ?? '').replace(/\s+/g, ' '),
  };
}

afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

describe('DeleteAccountModal', () => {
  test('the delete button stays off until the confirm word is typed', () => {
    const m = mount(null);
    expect(m.text()).toContain('Delete your account?');
    expect(m.text()).not.toContain('paid membership');
    expect(m.submit().disabled).toBe(true);
    m.type('delet');
    expect(m.submit().disabled).toBe(true);
    m.type(' Delete ');
    expect(m.submit().disabled).toBe(false);
    m.submit().click();
    flushSync();
    expect(confirmed).toBe(1);
  });

  test('a current paid membership is named, with its end date', () => {
    const m = mount('Jan 30, 2027');
    expect(m.text()).toContain('Your paid membership runs until Jan 30, 2027');
  });
});
