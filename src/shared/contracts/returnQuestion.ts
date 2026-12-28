/**
 * The returning-member question: one optional question on the account page for
 * someone back on a key they have not used for two weeks (docs/privacy.md §7c).
 * CLOSED sets, shared by the route's validator, the stored totals, the card and
 * the admin card, so they can't drift (the ./issueReasons.ts rule).
 *
 * Fixed answers only, never free text. Adding an answer = add it here + a label
 * in messages/en.json (`returnQuestion.answer.*`) + its group below.
 *
 * Zod-free on purpose: the Convex backend imports it. The admin response shape
 * is in ./telemetry.ts.
 */
export const RETURN_ANSWERS = [
  /** Never got a connection with it. */
  'could-not-connect',
  /** Worked, then stopped or kept dropping (also when they then moved to another VPN). */
  'stopped-working',
  'too-slow',
  /** The need went away for a while. */
  'no-need',
  /** It WORKED and another VPN is simply preferred: kept apart from stopped-working on purpose. */
  'prefer-other',
  'not-sure-safe',
  'other',
] as const;
export type ReturnAnswer = (typeof RETURN_ANSWERS)[number];

/** Answers that say the service failed the member (the card offers help after these). */
export const RETURN_ANSWERS_FAILED: readonly ReturnAnswer[] = [
  'could-not-connect',
  'stopped-working',
  'too-slow',
];
/** Answers that say the member moved on without a fault. */
export const RETURN_ANSWERS_MOVED_ON: readonly ReturnAnswer[] = ['no-need', 'prefer-other'];

/** What is counted: the answers, plus how often the card was shown and skipped. */
export const RETURN_COUNTED = ['shown', 'skipped', ...RETURN_ANSWERS] as const;
export type ReturnCounted = (typeof RETURN_COUNTED)[number];

/**
 * The page languages the card may show in. A language joins this list only once
 * a native speaker has written every `returnQuestion.*` message in it: a card
 * falling back to English would skew the totals towards people who read
 * English (returnQuestion.test.ts fails a listed language with a gap).
 */
export const RETURN_QUESTION_LOCALES = ['en'] as const;
export type ReturnQuestionLocale = (typeof RETURN_QUESTION_LOCALES)[number];

export const RETURN_QUESTION_PATH = '/api/v1/return-question';

export function isReturnCounted(v: unknown): v is ReturnCounted {
  return typeof v === 'string' && (RETURN_COUNTED as readonly string[]).includes(v);
}
export function isReturnQuestionLocale(v: unknown): v is ReturnQuestionLocale {
  return typeof v === 'string' && (RETURN_QUESTION_LOCALES as readonly string[]).includes(v);
}
