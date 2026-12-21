import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, beforeAll, describe, expect, test } from 'vitest';
import { mountWithQuery } from '../testing/mountWithQuery';
import RotateAccountIdModal from './RotateAccountIdModal.svelte';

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

function mount(hasKey: boolean, busy = false) {
  const props = $state({ open: true, replaceKey: true });
  app = mountWithQuery(new QueryClient(), RotateAccountIdModal, {
    get open() {
      return props.open;
    },
    set open(v: boolean) {
      props.open = v;
    },
    get replaceKey() {
      return props.replaceKey;
    },
    set replaceKey(v: boolean) {
      props.replaceKey = v;
    },
    hasKey,
    onCancel: () => {},
    onConfirm: () => {},
    busy,
  } as never);
  flushSync();
  return {
    props,
    box: () => document.body.querySelector<HTMLInputElement>('#rotate-replace-key'),
    text: () => (document.body.textContent ?? '').replace(/\s+/g, ' '),
  };
}

afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

describe('RotateAccountIdModal', () => {
  test('a member with a key is offered to replace it, ticked by default', () => {
    const { box, text } = mount(true);
    expect(box()).not.toBeNull();
    expect(box()!.checked).toBe(true);
    expect(text()).toContain('Also replace my key');
  });

  test('unticking the box reaches the caller', () => {
    const { box, props } = mount(true);
    box()!.click();
    flushSync();
    expect(props.replaceKey).toBe(false);
  });

  test('no key: no checkbox', () => {
    const { box, text } = mount(false);
    expect(box()).toBeNull();
    expect(text()).not.toContain('Also replace my key');
  });

  test('the box cannot change while the rotation runs', () => {
    const { box } = mount(true, true);
    expect(box()!.disabled).toBe(true);
  });
});
