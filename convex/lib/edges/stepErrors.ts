/**
 * Errors a guided setup step (convex/edgeSetupRuns.ts `step`) rides out by
 * running the step again, instead of ending the run (pure; unit-tested).
 *
 * A step is re-entrant by design (the stale-run rekick already runs one again
 * from scratch), so a step that threw before its write can simply be run
 * again. Only errors that say nothing about the run are retried: a write
 * conflict another function kept winning (Convex gives up after its own
 * retries), or a temporary system error. A `ConvexError` is a refusal FCP
 * raised on purpose and always ends the step as before.
 *
 * Exports:
 *   TRANSIENT_STEP_RETRIES        how many times in a row a step is run again
 *   isTransientStepError(err)     whether `err` is worth running the step again
 *   transientStepClass(err)       a short word for the event log
 *   transientRetryDelayMs(n)      the wait before the n-th retry (1-based)
 */
import { ConvexError } from 'convex/values';

/** Six tries over about four and a half minutes. */
export const TRANSIENT_STEP_RETRIES = 6;

const BASE_DELAY_MS = 5_000;
const MAX_DELAY_MS = 120_000;

/** Convex's message when a mutation lost every retry to concurrent writers. */
const WRITE_CONFLICT = /changed while this mutation was being run/i;
/** Convex's temporary failures (the platform asks to try later). */
const SYSTEM = /\b(transient error|system error|try again later|timed out)\b/i;

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : typeof err === 'string' ? err : '';
}

export function isTransientStepError(err: unknown): boolean {
  if (err instanceof ConvexError) return false;
  const m = messageOf(err);
  return WRITE_CONFLICT.test(m) || SYSTEM.test(m);
}

export function transientStepClass(err: unknown): 'write_conflict' | 'system_error' {
  return WRITE_CONFLICT.test(messageOf(err)) ? 'write_conflict' : 'system_error';
}

export function transientRetryDelayMs(attempt: number): number {
  const n = Math.max(1, Math.floor(attempt));
  return Math.min(MAX_DELAY_MS, BASE_DELAY_MS * 2 ** (n - 1));
}
