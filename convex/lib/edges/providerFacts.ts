/**
 * Per-provider facts the member delivery path reads (what a new edge's intent
 * freezes, which placement values an observed account fact may stand in for),
 * apart from `accountSettings.ts` (which re-exports them) so that path does
 * not build the account-settings zod schemas on every call
 * (docs/convex-self-hosting.md "Module weight"). No zod here.
 */
import type { EdgeProviderId } from '../edgeProviderIds';

/**
 * How the provider is driven, frozen into every NEW edge's intent: `planned`
 * unless the account's setting of the same name says otherwise (an intent
 * default the operator may set, `domainModel`), while an intent without the
 * key predates it and keeps `legacy`. `edgeProviderOps.loadAdapter` gives the
 * adapter the account's choice (else `planned`) when it plans, and the edge's
 * own value (else `legacy`) afterwards.
 */
export const EDGE_INTENT_FACTS: Record<
  EdgeProviderId,
  Readonly<Record<string, { planned: string; legacy: string }>>
> = {
  gcore: {},
  upcloud: {},
  scaleway: {},
  ovh: {},
  cloudflare: {},
  // A versionless (Domain Management) domain instead of a version's domain;
  // and on the zone's wildcard, a versionless domain the front activates on
  // the wildcard's certificate (`activated`) instead of a classic one, which
  // every wildcard front planned before it keeps (`classic`).
  fastly: {
    domainModel: { planned: 'versionless', legacy: 'classic' },
    wildcardDomain: { planned: 'activated', legacy: 'classic' },
  },
  cloudfront: {},
  gandi: {},
  edgeone: {},
  cloudflareSpectrum: {},
  projectShield: {},
  localtonet: {},
};

/**
 * Placement values a location may leave empty because the provider has a
 * default of its own that the credential test reads and the account keeps as
 * an observed fact (`observedSettings`, never a secret): the adapter config
 * takes the fact in the value's place, and a location with neither is not
 * offered (`missing`, `placeProblemOf`), so a create never goes out without it.
 */
export const EDGE_OBSERVED_PLACEMENT: Record<
  EdgeProviderId,
  Readonly<Record<string, { fact: string; missing: string }>>
> = {
  gcore: {},
  upcloud: {},
  // The API key's default project (IAM), for a location with no Project id.
  scaleway: { projectId: { fact: 'defaultProjectId', missing: 'project_unresolved' } },
  ovh: {},
  cloudflare: {},
  fastly: {},
  cloudfront: {},
  gandi: {},
  edgeone: {},
  cloudflareSpectrum: {},
  projectShield: {},
  localtonet: {},
};
