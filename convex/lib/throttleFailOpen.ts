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
 * Returns the check's result, or null when the check threw (treat as allowed).
 */
export async function throttleFailOpen<T extends { allowed: boolean }>(
  label: string,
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
