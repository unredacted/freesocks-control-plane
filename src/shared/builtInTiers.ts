/**
 * The plan names and descriptions a new deployment starts with. The seed
 * (`convex/seed.ts`) stores them; the member site shows its translation of a
 * text that is still the built-in one (`src/client/lib/tierCopy.ts`).
 */
export const BUILT_IN_TIER_TEXT = {
  freeName: 'Free',
  freeBody: 'Anonymous, captcha-gated access for users in censored regions',
  memberName: 'FreeSocks Membership',
  memberBody: 'Unlimited bandwidth and devices for FreeSocks supporters',
} as const;
