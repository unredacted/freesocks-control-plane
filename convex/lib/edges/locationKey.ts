/**
 * A place's account-agnostic identity, apart from `locations.ts` (which
 * re-exports it) so the member delivery path does not load the provider
 * templates on every call (docs/convex-self-hosting.md "Module weight").
 */
import type { EdgeProviderId } from '../edgeProviderIds';

/** `<provider>:<placeKey>`: the account-agnostic identity of a place. */
export function locationKeyOf(provider: EdgeProviderId | string, placeKey: string): string {
  return `${provider}:${placeKey}`;
}
