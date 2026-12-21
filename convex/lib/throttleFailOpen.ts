/**
 * Run a rate-limit check that is DoS hygiene, not access control, and let the
 * request through when the check itself fails.
 *
 * The case this exists for: several subscription fetches from one IP arrive at
 * the same moment and all increment the same `rateLimits` row. Convex retries
 * the conflicting mutations, and when one conflicts on every retry it throws;
 * without this the whole `/api/v1/sub/` request answered 500 and the member's
 * app went without its config until its next poll. A counter that could not be
 * bumped under contention is no reason to refuse the request: the requests it
 * raced with were counted, and the route's real access control (the token) and
 * its per-token limit still apply.
 *
 * The same holds for the per-member read limits behind the account page (its
 * view, usage graph and node-status poll: a focus refetch racing a poll, or two
 * tabs) and the per-token subscription bucket (one member's devices fetching at
 * once): each guards a hot loop, and the member is already authenticated.
 *
 * Only the policies in FAIL_OPEN_POLICIES may use this (throttleFailOpen.test.ts
 * checks every call site): a limit that guards guessing, sign-up or issuance
 * must keep failing closed.
 *
 * Returns the check's result, or null when the check threw (treat as allowed).
 */
export const FAIL_OPEN_POLICIES = [
  'subscription.fetch',
  'subscription.fetch.token',
  'account.read',
  'account.usage',
  'account.node-status',
] as const;

export type FailOpenPolicy = (typeof FAIL_OPEN_POLICIES)[number];

export async function throttleFailOpen<T extends { allowed: boolean }>(
  label: FailOpenPolicy,
  check: () => Promise<T>,
): Promise<T | null> {
  try {
    return await check();
  } catch {
    // The label only: the error text carries row ids, nothing a reader needs.
    console.warn(`[${label}] rate-limit counter could not be updated; request allowed`);
    return null;
  }
}
