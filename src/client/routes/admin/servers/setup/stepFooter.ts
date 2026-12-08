/**
 * What a Set up FCP step puts in the dialog's footer (./SetupPage.svelte draws
 * it): one primary button, more buttons before it, Back (or its own word) on
 * the left, and a muted note. Each step component fills one through a
 * bindable `footer` prop.
 */
export interface StepButton {
  label: string;
  run: () => void;
  disabled?: boolean;
  busy?: boolean;
}

export interface StepFooter {
  primary: StepButton | null;
  /** Before the primary button ("Test connection"). */
  extras: Array<StepButton & { variant?: 'outline' | 'ghost' }>;
  /** Left: Back, or the step's own word ("Other backend types", "Later"). */
  back: StepButton | null;
  /** Muted words before the buttons ("Checking the SNIs…"). */
  note: string | null;
}

export const EMPTY_FOOTER: StepFooter = { primary: null, extras: [], back: null, note: null };
