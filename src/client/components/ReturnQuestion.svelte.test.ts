import { flushSync, mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import ReturnQuestion from './ReturnQuestion.svelte';
import { RETURN_ASKED_KEY } from '../lib/returnQuestion';

const sent: string[] = [];
let accept = true;
vi.mock('../lib/returnQuestion', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/returnQuestion')>()),
  sendReturnCount: (value: string) => {
    sent.push(value);
    return Promise.resolve(accept);
  },
}));

let app: ReturnType<typeof mount> | null = null;
beforeEach(() => {
  localStorage.clear();
  sent.length = 0;
  accept = true;
});
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
  vi.restoreAllMocks();
});

function show(initial: { ask: boolean; onHelp?: () => void }) {
  const props = $state(initial);
  app = mount(ReturnQuestion, { target: document.body, props });
  flushSync();
  return props;
}
const text = () => document.body.textContent ?? '';
const button = (label: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === label);
async function answer(value: string) {
  document.querySelector<HTMLInputElement>(`input[value="${value}"]`)!.click();
  flushSync();
  button('Send answer')!.click();
  await tick();
  await new Promise((r) => setTimeout(r, 0));
  flushSync();
}

describe('ReturnQuestion', () => {
  test('shows nothing, counts nothing and keeps nothing when it is not asked', () => {
    show({ ask: false });
    expect(text()).toBe('');
    expect(sent).toEqual([]);
    expect(localStorage.getItem(RETURN_ASKED_KEY)).toBeNull();
  });

  test('seven answers, none picked, and it starts resting as soon as it shows', () => {
    show({ ask: true });
    expect(text()).toContain('You have not used this key for a while.');
    expect(document.querySelectorAll('input[type="radio"]')).toHaveLength(7);
    expect(document.querySelector('input:checked')).toBeNull();
    expect(button('Send answer')!.disabled).toBe(true);
    expect(sent).toEqual(['shown']);
    expect(localStorage.getItem(RETURN_ASKED_KEY)).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(text()).not.toContain('\u2014');
  });

  test('stays while it is being answered, even once the rules no longer hold', () => {
    const props = show({ ask: true });
    props.ask = false;
    flushSync();
    expect(document.querySelectorAll('input[type="radio"]')).toHaveLength(7);
    props.ask = true;
    flushSync();
    expect(sent).toEqual(['shown']);
  });

  test('skip closes it at once and asks nothing else', () => {
    show({ ask: true });
    button('Skip')!.click();
    flushSync();
    expect(text()).toBe('');
    expect(sent).toEqual(['shown', 'skipped']);
  });

  test('an answer about a fault offers the help on this page', async () => {
    const onHelp = vi.fn();
    show({ ask: true, onHelp });
    await answer('stopped-working');
    expect(sent).toEqual(['shown', 'stopped-working']);
    expect(text()).toContain('Your answer was counted.');
    expect(document.activeElement?.id).toBe('return-question-title');
    button('Get help connecting')!.click();
    expect(onHelp).toHaveBeenCalledOnce();
  });

  test('any other answer only says thank you', async () => {
    show({ ask: true, onHelp: vi.fn() });
    await answer('no-need');
    expect(text()).toContain('Thank you');
    expect(button('Get help connecting')).toBeUndefined();
  });

  test('a failed send says so, keeps the choice and can be sent again', async () => {
    show({ ask: true });
    accept = false;
    await answer('other');
    expect(document.querySelector('[role="alert"]')?.textContent).toContain('was not sent');
    expect(document.querySelector<HTMLInputElement>('input:checked')?.value).toBe('other');
    accept = true;
    button('Send answer')!.click();
    await new Promise((r) => setTimeout(r, 0));
    flushSync();
    expect(text()).toContain('Your answer was counted.');
  });

  test('a browser that keeps nothing is never asked: it would be asked every visit', () => {
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('blocked');
    });
    show({ ask: true });
    expect(text()).toBe('');
    expect(sent).toEqual([]);
  });
});
