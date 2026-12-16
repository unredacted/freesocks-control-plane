/**
 * The set of relay-edge PROVIDER ids (the cloud load-balancer and CDN APIs FCP
 * can drive; L4 forwarders and L7 fronts alike, see capabilities.ts `layer`),
 * the single source of truth, deliberately zod-free so Convex code can
 * VALUE-import it. Everything else derives from this tuple:
 *   - the zod enum in ./relays.ts (client contracts),
 *   - the Convex validator in convex/lib/edgeProviderIds.ts (schema + fn args),
 *   - the capability record in convex/lib/edges/providers/capabilities.ts,
 *   - the adapter registry in convex/lib/edges/providers/registry.ts.
 * Adding a provider starts HERE; the derived `Record<EdgeProviderId, ...>`
 * maps then fail to compile until every per-provider surface has an entry.
 */
export const EDGE_PROVIDER_IDS = [
  'gcore',
  'upcloud',
  'scaleway',
  'ovh',
  'cloudflare',
  'fastly',
  'cloudfront',
  'gandi',
  'edgeone',
  'cloudflareSpectrum',
  'projectShield',
  'localtonet',
] as const;
export type EdgeProviderId = (typeof EDGE_PROVIDER_IDS)[number];

export function isRelayProviderId(v: unknown): v is EdgeProviderId {
  return typeof v === 'string' && (EDGE_PROVIDER_IDS as readonly string[]).includes(v);
}
