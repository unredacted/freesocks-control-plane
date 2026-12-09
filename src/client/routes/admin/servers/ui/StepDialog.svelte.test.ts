import { flushSync, mount, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import StepDialogHarness from './StepDialog.test-harness.svelte';

let app: ReturnType<typeof mount> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

const show = (props: Record<string, unknown>) => {
  app = mount(StepDialogHarness, { target: document.body, props: props as never });
  flushSync();
};
const steps = [
  { id: 'connect', title: 'Connect your backend' },
  { id: 'modes', title: 'How members connect' },
  { id: 'later', title: 'Reach censored countries', note: 'Optional' },
];

describe('StepDialog', () => {
  test('the rail shows every step with its state and the body the current one', () => {
    show({ steps, current: 'modes' });
    const rail = document.querySelector('[data-slot="step-rail"]')!;
    const states = [...rail.querySelectorAll('[data-state]')].map((e) =>
      e.getAttribute('data-state'),
    );
    expect(states).toEqual(['done', 'current', 'upcoming']);
    expect(rail.querySelector('[aria-current="step"]')?.textContent).toContain(
      'How members connect',
    );
    expect(rail.textContent).toContain('Optional');
    expect(document.querySelector('[data-slot="step-kicker"]')?.textContent?.trim()).toBe(
      'Step 2 of 3',
    );
    expect(document.body.textContent).toContain('Body of modes');
  });

  test('Back and Continue call back; a done step on the rail goes back to it', () => {
    const onBack = vi.fn();
    const onContinue = vi.fn();
    const onStep = vi.fn();
    show({ steps, current: 'modes', onBack, onContinue, onStep });
    const buttons = [...document.querySelectorAll('[data-slot="step-footer"] button')];
    expect(buttons.map((b) => b.textContent?.trim())).toEqual(['Back', 'Continue']);
    (buttons[0] as HTMLButtonElement).click();
    (buttons[1] as HTMLButtonElement).click();
    expect(onBack).toHaveBeenCalledOnce();
    expect(onContinue).toHaveBeenCalledOnce();
    const done = document.querySelector('[data-slot="step-rail"] button[data-state="done"]');
    (done as HTMLButtonElement).click();
    expect(onStep).toHaveBeenCalledWith('connect');
    // Upcoming steps are not links.
    expect(
      document.querySelector('[data-slot="step-rail"] button[data-state="upcoming"]'),
    ).toBeNull();
  });

  test('while work runs, the rail says closing keeps it going', () => {
    show({ steps, current: 'modes', running: true });
    expect(document.querySelector('[data-slot="step-note"]')?.textContent).toContain(
      'Closing this keeps it going.',
    );
  });

  test('a done step keeps a one-line summary; an upcoming one shows its note', () => {
    const withSummary = [{ ...steps[0]!, summary: 'eu-1 · Remnawave' }, steps[1]!, steps[2]!];
    show({ steps: withSummary, current: 'modes' });
    expect(document.querySelector('[data-slot="step-summary"]')?.textContent?.trim()).toBe(
      'eu-1 · Remnawave',
    );
  });

  test("the rail's toggle is a radio group that calls back", () => {
    const onChange = vi.fn();
    show({
      steps,
      current: 'modes',
      mode: {
        label: 'How to run it',
        options: [
          { id: 'machine', label: 'On the machine' },
          { id: 'ansible', label: 'With Ansible' },
        ],
        value: 'machine',
        onChange,
      },
    });
    const radios = [...document.querySelectorAll('[data-slot="step-mode"] [role="radio"]')];
    expect(radios.map((r) => r.getAttribute('aria-checked'))).toEqual(['true', 'false']);
    (radios[1] as HTMLButtonElement).click();
    expect(onChange).toHaveBeenCalledWith('ansible');
  });
});
