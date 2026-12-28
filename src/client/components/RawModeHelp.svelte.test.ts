import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, expect, test, vi } from 'vitest';
import { mountWithQuery } from '../testing/mountWithQuery';
import type { PickerMode } from '../lib/connectionModeGroups';
import RawModeHelp from './RawModeHelp.svelte';

const mode = (id: string, family: string, available = true): PickerMode => ({
  id,
  family,
  available,
  availableBackends: ['remnawave'],
  deliveryStyle: family === 'privacy' ? 'rawConfig' : 'url',
  description: null,
  isDefault: false,
  isFamilyDefault: false,
  label: null,
});

let app: ReturnType<typeof mountWithQuery> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
});
const show = (props: Record<string, unknown>) => {
  app = mountWithQuery(new QueryClient(), RawModeHelp, {
    modeId: 'privacy-reality',
    families: [{ id: 'freedom' }, { id: 'privacy' }],
    modes: [
      mode('freedom-ws', 'freedom'),
      mode('freedom-xhttp', 'freedom'),
      mode('privacy-reality', 'privacy'),
      mode('privacy-hysteria', 'privacy'),
    ],
    ...props,
  } as never);
  flushSync();
};
const buttons = () => [...document.querySelectorAll('button')];

test("offers the country's Freedom mode, never the other Privacy one", () => {
  const onTryMode = vi.fn();
  show({ onTryMode, ranking: ['freedom-xhttp'], onReportIssue: vi.fn() });
  expect(buttons()).toHaveLength(2);
  buttons()
    .find((b) => b.textContent?.includes('Switch to Freedom Mode'))!
    .click();
  expect(onTryMode).toHaveBeenCalledWith('freedom-xhttp');
});

test('no other mode to use: the report button alone', () => {
  show({
    onTryMode: vi.fn(),
    onReportIssue: vi.fn(),
    modes: [mode('freedom-ws', 'freedom', false), mode('privacy-reality', 'privacy')],
  });
  expect(document.querySelector('[data-testid="try-mode"]')).toBeNull();
  expect(buttons()).toHaveLength(1);
});

test('neither: nothing at all', () => {
  show({ modes: [mode('privacy-reality', 'privacy')] });
  expect(document.body.textContent?.trim()).toBe('');
});

test('a key with a backup names the two entries the app lists', () => {
  const entry = (label: string, role: string) => ({ label, role, family: 'name' });
  show({
    onReportIssue: vi.fn(),
    node: {
      online: true,
      relay: {
        refreshSuggested: false,
        connections: [entry('Spruce', 'primary'), entry('Birch', 'backup')],
      },
    },
  });
  expect(document.body.textContent).toContain('Your app lists “Spruce” and “Birch”.');
});
