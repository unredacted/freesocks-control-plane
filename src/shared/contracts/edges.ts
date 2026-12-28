/**
 * Relay-edge contracts (admin surface `/api/v1/admin/edges/*`): the zod shapes
 * the SPA parses. The provider id enum derives from EDGE_PROVIDER_IDS so it can
 * never drift from the Convex validator. Every route under the prefix is
 * HPKE-sealed by verb class (src/shared/crypto/envelope.ts).
 */
import { z } from 'zod';
import { AuditEntry } from './admin';
import {
  ATTENTION_ACTIONS,
  ATTENTION_KINDS,
  ATTENTION_SEVERITIES,
  CLIENT_CHECK_ENGINES,
  CLIENT_CHECK_SESSION_CODES,
  CLIENT_CHECK_UNCHECKED_CODES,
  CLIENT_CHECK_VERDICTS,
  COUNTRY_GROUP_GRADES,
  COUNTRY_LIST_MARK_STATES,
  COUNTRY_ROUND_RESULTS,
  COUNTRY_STATE_FROM,
  COUNTRY_TRACK_STATES,
  COUNTRY_VIEW_ADDRESS_BASES,
  COUNTRY_VIEW_HANDED_REASONS,
  COUNTRY_VIEW_NAME_BASES,
  FREEDOM_WITHHELD_REASONS,
  REAL_HOST_READINGS,
  INBOUND_UNSUPPORTED_CODES,
  NAME_BLOCKS,
  PREFLIGHT_KINDS,
  RESTORE_PHASES,
  RESTORE_PURPOSES,
  SETUP_RUN_STAGES,
  SETUP_RUN_STATES,
  SETUP_STEP_IDS,
  SETUP_STEP_STATUSES,
} from './edgeCodes';
import { EDGE_PROVIDER_IDS } from './edgeProviderIds';
import { MAX_LIVE_EDGES_CEILING } from './edgeLimits';
import { RealityClientRefusal } from './realityClients';
import { CheckBars, ModeFronting } from './servers';
import {
  LISTENER_PROTOCOL_IDS,
  LISTENER_SECURITY_IDS,
  LISTENER_STREAM_TRANSPORT_IDS,
} from './edgeProtocolIds';

export { EDGE_PROVIDER_IDS, isRelayProviderId } from './edgeProviderIds';
export type EdgeProviderId = import('./edgeProviderIds').EdgeProviderId;
export const EdgeProviderId = z.enum(EDGE_PROVIDER_IDS);

const iso = z.string();
const isoN = z.string().nullable();

// --- provider accounts and their locations ----------------------------------------

/** How a trust was taken (ids and dates only, never an endpoint). */
const TrustRecord = z
  .object({
    by: z.enum(['admin', 'auto']),
    at: iso,
    edgeId: z.string().nullable().default(null),
    proofCheckedAt: isoN.default(null),
  })
  .nullable()
  .default(null);

// --- plans and prices (docs/edges.md § "Plans and prices") ------------------------

/** What a plan's traffic costs (`unlimited`, `included` GB then `perGb`, `per_gb`, `unknown`). */
export const EdgePlanTraffic = z.object({
  kind: z.enum(['unlimited', 'included', 'per_gb', 'unknown']),
  includedGb: z.number().nullable().default(null),
  perGb: z.number().nullable().default(null),
});
export type EdgePlanTraffic = z.infer<typeof EdgePlanTraffic>;

/** What one edge costs a month (lib/edges/pricing.ts `EdgeCost`): what is paid, next to the list price. */
export const EdgeCostView = z.object({
  /** Null: not known (no price read, or a CDN account with none set). */
  monthly: z.number().nullable(),
  currency: z.string().nullable(),
  /** `list` price, `free` (credits), the operator's `amount`, or `unset` (a CDN with none set). */
  basis: z.enum(['list', 'free', 'amount', 'unset']),
  /** Traffic is charged on top (per GB, or past an allowance). */
  plusTraffic: z.boolean(),
  listMonthly: z.number().nullable(),
  listCurrency: z.string().nullable(),
});
export type EdgeCostView = z.infer<typeof EdgeCostView>;

/**
 * One load balancer size at one location (convex/edgePlans.ts `planAdmin`):
 * its list price (`perMonth` = the provider's monthly figure, else hourly ×
 * 730), traffic terms, bandwidth, whether it takes a node outside the
 * provider, and why FCP refuses it there (`refusal`: `size_not_multicloud`).
 */
export const EdgePlanAdmin = z.object({
  size: z.string(),
  label: z.string(),
  perHour: z.number().nullable(),
  perMonth: z.number().nullable(),
  currency: z.string().nullable(),
  traffic: EdgePlanTraffic,
  bandwidthMbps: z.number().nullable(),
  acceptsOutsideNode: z.boolean().nullable(),
  refusal: z.string().nullable().default(null),
  /** `api`: the provider's own price list; `catalog`: FCP's dated table (`catalogAsOf`). */
  source: z.enum(['api', 'catalog']),
  catalogAsOf: z.string().nullable().default(null),
  pricedAt: iso,
  /** What one edge of this size there costs a month (the account's choice laid over the list price). */
  cost: EdgeCostView.nullable().default(null),
});
export type EdgePlanAdmin = z.infer<typeof EdgePlanAdmin>;

/** A location's plans, and what one edge there costs with the size it builds now. */
export const EdgeLocationPricing = z.object({
  /** The size the location builds (its template and regional values); null for a CDN. */
  size: z.string().nullable(),
  plan: EdgePlanAdmin.nullable(),
  cost: EdgeCostView,
  plans: z.array(EdgePlanAdmin).default([]),
  plansAt: isoN,
  plansError: z.string().nullable().default(null),
});
export type EdgeLocationPricing = z.infer<typeof EdgeLocationPricing>;

/** Monthly amounts per currency; `unpriced` edges have no known cost. */
export const EdgeCostTotal = z.object({
  totals: z.array(z.object({ currency: z.string(), monthly: z.number() })),
  unpriced: z.number(),
  plusTraffic: z.boolean(),
});
export type EdgeCostTotal = z.infer<typeof EdgeCostTotal>;

/** What the operator says an account costs, and its monthly estimate over its live edges. */
export const EdgeAccountCost = z.object({
  /** Null: the default (a load balancer account pays the list price; a CDN has none set). */
  paid: z.enum(['list', 'free', 'amount']).nullable(),
  perEdgeMonthly: z.number().nullable(),
  currency: z.string().nullable(),
  note: z.string().nullable(),
  /** The monthly cap that stops new edges (null: none, the default). */
  monthlyCap: z.number().nullable(),
  spend: EdgeCostTotal.extend({
    edges: z.number(),
    /** The estimate in the cap's currency. */
    monthly: z.number(),
    atCap: z.boolean(),
  }),
});
export type EdgeAccountCost = z.infer<typeof EdgeAccountCost>;

/** `POST …/providers/{id}/cost {cost}`: what the account costs (`null` = back to the default). */
export const EdgeAccountCostRequest = z.object({
  cost: z
    .object({
      paid: z.enum(['list', 'free', 'amount']),
      perEdgeMonthly: z.number().min(0).max(1_000_000).optional(),
      currency: z
        .string()
        .regex(/^[A-Z]{3}$/)
        .optional(),
      note: z.string().max(120).optional(),
      monthlyCap: z.number().positive().max(1_000_000).optional(),
    })
    .nullable(),
});
export type EdgeAccountCostRequest = z.infer<typeof EdgeAccountCostRequest>;

/** `POST …/providers/{id}/locations/{locationId}/plans/refresh`: the plans read again. */
export const EdgePlansRefreshResponse = z.object({
  refreshed: z.boolean(),
  error: z.string().nullable(),
});
export type EdgePlansRefreshResponse = z.infer<typeof EdgePlansRefreshResponse>;

/**
 * One account's place to create edges in (docs/edges.md § "Provider accounts
 * and locations"): the placement (region / zone / project / network, or a
 * CDN's DNS zone; admin data), the provider's own id for the region
 * (`placeKey`, `anycast` for every CDN zone), and the trust taken there.
 */
export const EdgeLocationAdmin = z.object({
  id: z.string(),
  accountId: z.string(),
  provider: EdgeProviderId,
  placeKey: z.string(),
  /** `<provider>:<placeKey>`: the account-agnostic identity of the place. */
  locationKey: z.string(),
  label: z.string(),
  placement: z.record(z.string(), z.unknown()),
  enabled: z.boolean(),
  isDefault: z.boolean(),
  qualified: z.boolean(),
  qualifiedTemplateHash: z.string().nullable(),
  qualification: TrustRecord,
  autoQualifyHold: z.boolean().default(false),
  /** The listed countries this place is meant for (docs/edges.md "Locations meant for a country"). */
  meantFor: z.array(z.string()).default([]),
  /**
   * Addresses made here from then on are handed only to members in `meantFor`
   * (docs/edges.md "Addresses only for some countries").
   */
  onlyForMeant: z.boolean().default(false),
  /**
   * Where members are told its addresses are (docs/edges.md "Names in apps"):
   * the place name and country typed for members, null when unset.
   */
  memberPlace: z
    .object({ name: z.string().nullable(), country: z.string().nullable() })
    .default({ name: null, country: null }),
  defaultTemplateId: z.string().nullable(),
  /** The location's own values of the template's regional fields (a flavor). */
  regionalParams: z.record(z.string(), z.string()).default({}),
  maxLiveEdges: z.number().nullable(),
  liveEdges: z.number(),
  costNote: z.string().nullable(),
  inventoryAt: isoN,
  /** What the last check of this place observed (a CDN zone: `zoneSslMode`, `websockets`, `zoneStatus`). */
  observed: z.record(z.string(), z.string()).nullable().default(null),
  observedAt: isoN.default(null),
  /** The last check refused the place (no new edge is planned there until one passes). */
  checkError: z.string().nullable().default(null),
  checkErrorDetail: z.string().nullable().default(null),
  /** The wildcard certificate the fronts in this zone share, as last read at the provider. */
  sharedCertificate: z
    .object({
      name: z.string(),
      state: z.string(),
      code: z.string().nullable(),
      notAfter: isoN,
      checkedAt: iso,
      edges: z.number(),
      /** An edge of the account ordered it: only then can it be removed (per zone). */
      orderedByFcp: z.boolean().default(false),
    })
    .nullable()
    .default(null),
  /** Its plans and prices, and what one edge here costs now. */
  pricing: EdgeLocationPricing.nullable().default(null),
  /**
   * The network its addresses come from (docs/edges.md "Networks"): set by an
   * operator, or learned from the addresses of its edges.
   */
  network: z
    .object({ slug: z.string(), label: z.string(), source: z.enum(['operator', 'address']) })
    .nullable()
    .default(null),
  createdAt: iso,
  updatedAt: iso,
});
export type EdgeLocationAdmin = z.infer<typeof EdgeLocationAdmin>;
export const EdgeLocationList = z.array(EdgeLocationAdmin);

/**
 * POST …/providers/{id}/locations: add a location (a placement the provider
 * offers this key). `fill`: a placement naming its region is completed from
 * what the key reaches (the project, a private network where one is needed);
 * a value no default fills is `edge.location_options_needed`.
 */
export const EdgeLocationCreateRequest = z.object({
  placement: z.record(z.string(), z.unknown()),
  fill: z.boolean().optional(),
  regionalParams: z.record(z.string(), z.string()).optional(),
  maxLiveEdges: z.number().int().min(1).max(MAX_LIVE_EDGES_CEILING).optional(),
  costNote: z.string().max(120).optional(),
});
export type EdgeLocationCreateRequest = z.infer<typeof EdgeLocationCreateRequest>;
export const EdgeLocationCreateResponse = z.object({ id: z.string(), created: z.boolean() });

/** POST …/providers/{id}/locations/{locationId}/check: the provider asked about the place again. */
export const EdgeLocationCheckResponse = z.object({
  ok: z.boolean(),
  code: z.string().optional(),
  detail: z.string().optional(),
  observed: z.record(z.string(), z.string()).optional(),
});
export type EdgeLocationCheckResponse = z.infer<typeof EdgeLocationCheckResponse>;

/** PATCH …/providers/{id}/locations/{locationId}. */
export const EdgeLocationUpdateRequest = z.object({
  enabled: z.boolean().optional(),
  label: z.string().max(80).optional(),
  maxLiveEdges: z.number().int().min(1).max(MAX_LIVE_EDGES_CEILING).nullable().optional(),
  costNote: z.string().max(120).nullable().optional(),
  regionalParams: z.record(z.string(), z.string()).optional(),
  defaultTemplateId: z.string().nullable().optional(),
  makeDefault: z.boolean().optional(),
});
export type EdgeLocationUpdateRequest = z.infer<typeof EdgeLocationUpdateRequest>;

/** `POST providers/{id}/locations/{locationId}/only/preview`: what switching would do, or why not. */
export const EdgeLocationOnlyPreview = z.object({
  only: z.boolean(),
  /** Why it may not be switched on now (null: it may), as the save would refuse it. */
  refusal: z.object({ code: z.string(), message: z.string() }).nullable(),
  /** Addresses there that are contained now (switching off makes them everyone's). */
  contained: z.number(),
});
export type EdgeLocationOnlyPreview = z.infer<typeof EdgeLocationOnlyPreview>;

export const EdgeLocationOnlyResponse = z.object({
  ok: z.literal(true),
  changed: z.boolean(),
  widened: z.number(),
  nodes: z.number(),
});
export type EdgeLocationOnlyResponse = z.infer<typeof EdgeLocationOnlyResponse>;
/**
 * POST …/providers/{id}/locations/{locationId}/countries: the countries a
 * location is meant for (listed codes, at most 8; empty clears it).
 */
export const EdgeLocationCountriesRequest = z.object({ codes: z.array(z.string()).max(8) });
export type EdgeLocationCountriesRequest = z.infer<typeof EdgeLocationCountriesRequest>;
export const EdgeLocationCountriesResponse = z.object({
  ok: z.literal(true),
  changed: z.boolean(),
  codes: z.array(z.string()),
  /** Nodes with an address in use there: their members' order moves at their next refresh. */
  nodes: z.number(),
});
export type EdgeLocationCountriesResponse = z.infer<typeof EdgeLocationCountriesResponse>;

/** POST …/locations/{id}/member-place: where members are told the location is. */
export const EdgeLocationMemberPlaceResponse = z.object({
  ok: z.literal(true),
  changed: z.boolean(),
  name: z.string().nullable(),
  country: z.string().nullable(),
  /** Nodes with an address in use there: their members' names change at their next refresh. */
  nodes: z.number(),
});
export type EdgeLocationMemberPlaceResponse = z.infer<typeof EdgeLocationMemberPlaceResponse>;

/**
 * POST …/countries/estimate: what saving those codes would move, before it is
 * saved. Per country added or removed, per node with an address in use there,
 * how many sampled members steered by that country get a different first
 * address. Empty while steering is off (nothing moves then).
 */
export const EdgeLocationCountriesEstimate = z.object({
  valid: z.boolean(),
  code: z.enum(['meant_for_unlisted', 'meant_for_too_many']).nullable(),
  steering: z.boolean(),
  countries: z.array(
    z.object({
      country: z.string(),
      nodes: z.array(
        z.object({
          relaySlug: z.string(),
          label: z.string().nullable(),
          sampled: z.number(),
          moved: z.number(),
        }),
      ),
    }),
  ),
});
export type EdgeLocationCountriesEstimate = z.infer<typeof EdgeLocationCountriesEstimate>;

/**
 * Country preferences (docs/edges.md "Country preferences"): one country's
 * exit locations (`delivery.country.exits`) and every edge location with
 * whether it is meant for the country.
 */
export const CountryPreferenceLocation = z.object({
  locationId: z.string(),
  accountId: z.string(),
  accountName: z.string(),
  provider: z.string(),
  label: z.string(),
  /** The country the operator says the place is in (a flag), else null. */
  place: z.string().nullable(),
  enabled: z.boolean(),
  /** Addresses in use there now. */
  inUse: z.number(),
  meantFor: z.boolean(),
  /** The other countries it is meant for. */
  others: z.array(z.string()),
  /** Its addresses are only for its countries. */
  only: z.boolean(),
  /** Why the box cannot change for this country (null: it can). */
  locked: z.enum(['only_last', 'full', 'unlisted']).nullable(),
});
export type CountryPreferenceLocation = z.infer<typeof CountryPreferenceLocation>;

export const CountryPreferencesView = z.object({
  country: z.string(),
  listed: z.boolean(),
  steering: z.boolean(),
  /** Exit location codes, in order ([] = least loaded). */
  exits: z.array(z.string()),
  /** The member catalog's locations, to pick exits from. */
  exitChoices: z.array(z.object({ code: z.string(), label: z.string(), online: z.boolean() })),
  maxExits: z.number(),
  maxMeantFor: z.number(),
  edgeLocations: z.array(CountryPreferenceLocation),
});
export type CountryPreferencesView = z.infer<typeof CountryPreferencesView>;

export const CountryPreferencesSummary = z.object({
  steering: z.boolean(),
  countries: z.array(
    z.object({
      country: z.string(),
      listed: z.boolean(),
      exits: z.array(z.object({ code: z.string(), label: z.string() })),
      edgeLocations: z.array(
        z.object({
          locationId: z.string(),
          accountId: z.string(),
          accountName: z.string(),
          label: z.string(),
        }),
      ),
    }),
  ),
});
export type CountryPreferencesSummary = z.infer<typeof CountryPreferencesSummary>;

export const CountryPreferencesSaveResponse = z.object({
  ok: z.literal(true),
  exitsChanged: z.boolean(),
  locationsChanged: z.number(),
  /** Nodes whose members' addresses may reorder at their next refresh. */
  nodes: z.number(),
});
export type CountryPreferencesSaveResponse = z.infer<typeof CountryPreferencesSaveResponse>;

export const CountryPreferencesEstimate = z.object({
  steering: z.boolean(),
  listed: z.boolean(),
  /** Locations whose countries would change. */
  changed: z.number(),
  nodes: z.array(
    z.object({
      relaySlug: z.string(),
      label: z.string().nullable(),
      sampled: z.number(),
      moved: z.number(),
    }),
  ),
});
export type CountryPreferencesEstimate = z.infer<typeof CountryPreferencesEstimate>;

export const EdgeProviderAccountAdmin = z.object({
  id: z.string(),
  provider: EdgeProviderId,
  name: z.string(),
  /** The account's own settings (identifiers, intent defaults); never a place (that is a location's). */
  settings: z.record(z.string(), z.unknown()),
  /** Defaults for the provider's certificate options, copied into a node when it is protected. */
  optionDefaults: z.record(z.string(), z.unknown()).default({}),
  credentialsSet: z.record(z.string(), z.boolean()),
  defaultTemplateId: z.string().nullable(),
  /** The location pickers preselect. */
  defaultLocationId: z.string().nullable().default(null),
  locations: EdgeLocationList.default([]),
  enabled: z.boolean(),
  /**
   * Whether the account fronts member traffic: always for an edge provider's;
   * for a DNS provider's (Cloudflare), only when set to DNS and fronting.
   */
  frontsTraffic: z.boolean().default(false),
  /** Trusted in at least one enabled location (the rest read the default location's). */
  qualified: z.boolean(),
  qualifiedTemplateHash: z.string().nullable(),
  /** How the default location was trusted and, from an endpoint, which edge (ids and dates only). */
  qualification: TrustRecord,
  /** A manual untrust holds the automatic trust rules off until an operator trusts again. */
  autoQualifyHold: z.boolean().default(false),
  priority: z.number(),
  dailyAllocationBudget: z.number(),
  allocationsToday: z.number(),
  maxLiveEdges: z.number(),
  lastTestOkAt: isoN,
  lastTestError: z.string().nullable(),
  /** What the provider answered on the failing test: redacted and capped, for debugging. */
  lastTestErrorDetail: z.string().nullable().default(null),
  /** What the last credential test OBSERVED at the provider (e.g. `zoneSslMode`). */
  observedSettings: z.record(z.string(), z.string()).nullable().default(null),
  observedAt: isoN.default(null),
  inventoryAt: isoN,
  /**
   * The one certificate the account's fronts share (Fastly's `*.<zone>`
   * wildcard) as last read at the provider: its state (`pending`, `issued`,
   * `renewing`, `failed`, or `absent` / `ambiguous`), what it waits on (a code),
   * when it expires and how many live edges front through it.
   */
  sharedCertificate: z
    .object({
      name: z.string(),
      state: z.string(),
      code: z.string().nullable(),
      notAfter: isoN,
      checkedAt: iso,
      edges: z.number(),
      /** An edge of this account ordered it: only then can it be removed from the account page. */
      orderedByFcp: z.boolean().default(false),
    })
    .nullable()
    .default(null),
  /** Dev only: the adapter behind this account is the in-memory fake (never true outside development). */
  fake: z.boolean().default(false),
  /**
   * A provider whose fronts are named from a list the operator keeps
   * (`settings.hostnames`): each name, and whether a new front can still take
   * it (`taken`: a front took it before; `other_zone`: it is not one label
   * under any of the account's zones). Null for every other provider.
   */
  hostnamePool: z
    .array(
      z.object({
        hostname: z.string(),
        state: z.enum(['free', 'taken', 'other_zone']),
      }),
    )
    .nullable()
    .default(null),
  /** What the operator says the account costs, and its monthly estimate. */
  cost: EdgeAccountCost.nullable().default(null),
  createdAt: iso,
  updatedAt: iso,
});
export type EdgeProviderAccountAdmin = z.infer<typeof EdgeProviderAccountAdmin>;
export const EdgeProviderAccountList = z.array(EdgeProviderAccountAdmin);

/**
 * One provider OPTION as the forms see it (convex/lib/edges/providers/options.ts
 * `OptionField`): one settable field of one resource, with its type, bounds,
 * default and where it may be chosen.
 */
export const EdgeTemplateField = z.object({
  key: z.string(),
  label: z.string(),
  type: z.enum(['string', 'number', 'boolean', 'select', 'string-list', 'key-value']),
  help: z.string().optional(),
  options: z.array(z.object({ value: z.string(), label: z.string() })).optional(),
  required: z.boolean().optional(),
  /** The value differs per region: each location can set its own. */
  regional: z.boolean().optional(),
  /** The resource it configures, as the form heads its section. */
  group: z.string().optional(),
  unit: z.string().optional(),
  /** Folded away until the operator asks for every option. */
  advanced: z.boolean().optional(),
  /** Offered first when choosing for one node. */
  prominent: z.boolean().optional(),
  /** Kept only so stored templates parse as before: never shown. */
  hidden: z.boolean().optional(),
  /** A key/value field stored as `[{key, value}]`. */
  pairs: z.boolean().optional(),
  /** `certificate`: an account default, frozen in a front's intent. Absent = tuning (a template's). */
  kind: z.enum(['tuning', 'certificate']).optional(),
  min: z.number().optional(),
  max: z.number().optional(),
  pattern: z.string().optional(),
  maxItems: z.number().optional(),
  /** What applies when nothing sets a value. */
  default: z.unknown().optional(),
  /** Shown only while another option holds one of these values. */
  when: z
    .object({ key: z.string(), in: z.array(z.union([z.string(), z.number(), z.boolean()])) })
    .optional(),
  /** A select filled from the location's offered sizes. */
  from: z.literal('flavors').optional(),
  /** The provider API field it fills (admin information). */
  wire: z
    .object({
      resource: z.string(),
      field: z.string(),
      scale: z.number().optional(),
      manual: z.boolean().optional(),
    })
    .optional(),
  /** What a change would take on a live resource (FCP never applies one). */
  live: z.enum(['in_place', 'new_version', 'rebuild']).optional(),
});
export type EdgeTemplateField = z.infer<typeof EdgeTemplateField>;

export const EdgeCredentialFields = z.record(z.string(), z.array(z.string()));

/**
 * Every option of each provider (convex/lib/edges/providers/templates.ts): the
 * tuning ones a template holds and the certificate ones an account defaults,
 * with the values that apply when nothing sets one.
 */
export const EdgeOptionSchemas = z.record(
  z.string(),
  z.object({
    fields: z.array(EdgeTemplateField),
    defaults: z.record(z.string(), z.unknown()),
    /** What a NEW account's defaults start from where they differ (a new Fastly account: wildcard). */
    newAccountDefaults: z.record(z.string(), z.unknown()).default({}),
  }),
);
export type EdgeOptionSchemas = z.infer<typeof EdgeOptionSchemas>;

export const EdgeProviderAccountsResponse = z.object({
  accounts: EdgeProviderAccountList,
  credentialFields: EdgeCredentialFields,
  optionSchemas: EdgeOptionSchemas.default({}),
});
export type EdgeProviderAccountsResponse = z.infer<typeof EdgeProviderAccountsResponse>;

/** POST …/providers/{id}/locations/{loc}/shared-certificate/remove: whether a certificate was there to delete. */
export const EdgeSharedCertificateRemoveResponse = z.object({
  ok: z.literal(true),
  removed: z.boolean(),
});
export type EdgeSharedCertificateRemoveResponse = z.infer<
  typeof EdgeSharedCertificateRemoveResponse
>;

export const EdgeTestCredentialsResponse = z.object({
  ok: z.boolean(),
  code: z.string().nullable(),
  /** The provider's (redacted) answer on a failure. */
  detail: z.string().nullable().default(null),
  regions: z.array(z.object({ id: z.string(), label: z.string() })),
});
export type EdgeTestCredentialsResponse = z.infer<typeof EdgeTestCredentialsResponse>;

/**
 * POST …/providers/{id}/rotate-credentials: the new secret is tested first and
 * applied only on a pass (qualification kept). Booleans only, never a value.
 */
export const EdgeRotateCredentialsResponse = z.union([
  z.object({
    ok: z.literal(true),
    qualified: z.boolean(),
    credentialsChanged: z.boolean(),
    identifiersChanged: z.boolean(),
  }),
  z.object({ ok: z.literal(false), code: z.string(), detail: z.string().optional() }),
]);
export type EdgeRotateCredentialsResponse = z.infer<typeof EdgeRotateCredentialsResponse>;

const DiscoverOption = z.object({
  id: z.string(),
  label: z.string(),
  /** Short facts shown next to the choice (a zone's `status`). */
  facts: z.record(z.string(), z.string()).optional(),
});
/**
 * POST …/providers/discover (the account form, credentials + partial settings)
 * and POST …/providers/{id}/locations/options (the location form, a stored
 * account + the placement chosen so far): the choice lists.
 */
export const EdgeDiscoverResponse = z.object({
  projects: z.array(DiscoverOption).optional(),
  regions: z.array(DiscoverOption).optional(),
  networks: z.array(DiscoverOption.extend({ subnets: z.array(DiscoverOption) })).optional(),
  /** Load balancer flavors of the chosen region (a location's regional template value). */
  flavors: z.array(DiscoverOption).optional(),
  /** L7: DNS zones (Cloudflare) and TLS configurations (Fastly). */
  zones: z.array(DiscoverOption).optional(),
  tlsConfigurations: z.array(DiscoverOption).optional(),
  errors: z.record(z.string(), z.string()).optional(),
  /** Per failed list, the provider's (redacted) answer. */
  errorDetails: z.record(z.string(), z.string()).optional(),
  /** Lists that stopped at their cap (more exist than are listed). */
  truncated: z.array(z.string()).optional(),
  /** Location options asked with `defaults`: the region's pick, completed (project, network). */
  defaults: z.record(z.string(), z.unknown()).optional(),
  /** With `defaults`: the placement keys no default could fill. */
  missing: z.array(z.string()).optional(),
  /** The location form: the chosen region's plans, read live (lib/edges/pricing.ts `ProviderPlan`). */
  plans: z
    .array(
      z.object({
        size: z.string(),
        label: z.string(),
        perHour: z.number().nullable(),
        perMonth: z.number().nullable(),
        currency: z.string().nullable(),
        traffic: EdgePlanTraffic,
        bandwidthMbps: z.number().nullable(),
        acceptsOutsideNode: z.boolean().nullable(),
        source: z.enum(['api', 'catalog']),
        catalogAsOf: z.string().optional(),
      }),
    )
    .optional(),
});
export type EdgeDiscoverResponse = z.infer<typeof EdgeDiscoverResponse>;

/** One kind of what an account's credentials reach, as last listed. */
export const EdgeCatalogEntry = z.object({
  items: z.array(DiscoverOption),
  truncated: z.boolean(),
  refreshedAt: z.number().nullable(),
  error: z.string().nullable(),
  errorDetail: z.string().nullable(),
});
export type EdgeCatalogEntry = z.infer<typeof EdgeCatalogEntry>;

/**
 * GET …/providers/{id}/catalog: what the account's credentials reach (its
 * zones, regions, projects, TLS configurations), the location pickers' menu.
 * POST …/catalog/refresh lists it again (`{refreshed: false}` when it just was).
 */
export const EdgeCatalogView = z.object({
  accountId: z.string(),
  kinds: z.object({
    zones: EdgeCatalogEntry.optional(),
    regions: EdgeCatalogEntry.optional(),
    projects: EdgeCatalogEntry.optional(),
    tlsConfigurations: EdgeCatalogEntry.optional(),
  }),
  /** A picker asks for a refresh when the catalog is older than this. */
  staleAfterMs: z.number(),
});
export type EdgeCatalogView = z.infer<typeof EdgeCatalogView>;
export const EdgeCatalogRefreshResponse = z.object({ refreshed: z.boolean() });

export const EdgeInventory = z.object({
  loadBalancers: z.array(
    z.object({
      id: z.string(),
      name: z.string(),
      status: z.string().optional(),
      addresses: z.object({
        v4: z.string().optional(),
        v6: z.string().optional(),
        hostname: z.string().optional(),
      }),
      createdAt: z.string().optional(),
      /** True when no edge ledger references this resource (an unowned LB). */
      unowned: z.boolean().optional(),
      /** L7 import: what the front dials (must equal the relay's origin to be owned). */
      content: z.string().optional(),
      /** L7 import: every hostname the resource serves (ownership boundary). */
      hostnames: z.array(z.string()).optional(),
    }),
  ),
  ips: z.array(
    z.object({ id: z.string(), address: z.string(), attachedTo: z.string().nullable().optional() }),
  ),
  flavors: z.array(z.object({ id: z.string(), label: z.string() })),
});
export const EdgeInventoryResponse = z.object({
  /** The location the inventory is of (inventory is per region); null before one exists. */
  locationId: z.string().nullable().default(null),
  inventory: EdgeInventory.nullable(),
  inventoryAt: isoN,
});
export type EdgeInventoryResponse = z.infer<typeof EdgeInventoryResponse>;

// --- templates --------------------------------------------------------------------------

export const EdgeTemplateAdmin = z.object({
  id: z.string(),
  provider: EdgeProviderId,
  accountId: z.string().nullable(),
  name: z.string(),
  params: z.unknown(),
  paramsHash: z.string(),
  isDefault: z.boolean(),
  /** When it was created: the provisioning fallback takes the earliest unscoped one. */
  createdAt: iso.optional(),
  updatedAt: iso,
});
export type EdgeTemplateAdmin = z.infer<typeof EdgeTemplateAdmin>;

export const EdgeTemplatesResponse = z.object({
  templates: z.array(EdgeTemplateAdmin),
  schemas: z.record(
    z.string(),
    z.object({ fields: z.array(EdgeTemplateField), defaults: z.record(z.string(), z.unknown()) }),
  ),
});
export type EdgeTemplatesResponse = z.infer<typeof EdgeTemplatesResponse>;

export const EdgeTemplateValidateResponse = z.union([
  z.object({ ok: z.literal(true), params: z.unknown(), paramsHash: z.string() }),
  z.object({ ok: z.literal(false), issues: z.array(z.string()) }),
]);
export type EdgeTemplateValidateResponse = z.infer<typeof EdgeTemplateValidateResponse>;

// --- listener catalogue -------------------------------------------------------------------------

export const ListenerProtocolId = z.enum(LISTENER_PROTOCOL_IDS);
export const ListenerStreamTransport = z.enum(LISTENER_STREAM_TRANSPORT_IDS);
export const ListenerSecurity = z.enum(LISTENER_SECURITY_IDS);
export type ListenerProtocolId = z.infer<typeof ListenerProtocolId>;
export type ListenerStreamTransport = z.infer<typeof ListenerStreamTransport>;
export type ListenerSecurity = z.infer<typeof ListenerSecurity>;

// --- relays / listeners / edges / rotations ----------------------------------------------------

/** The restore workflow (docs/edges.md § "Direct-Host hides and the restore workflow") in progress on a relay. */
export const RelayRestore = z.object({
  purpose: z.enum(RESTORE_PURPOSES),
  phase: z.enum(RESTORE_PHASES),
  startedAt: z.string(),
  attempt: z.number(),
  lastError: z.string().nullable().default(null),
});
export type RelayRestore = z.infer<typeof RelayRestore>;

export const RelaySuspicion = z.object({
  state: z.enum(['clear', 'suspected']),
  hintLevel: z.enum(['none', 'reports', 'probes', 'corroborated']),
  score: z.number(),
  reportScore: z.number(),
  loadScore: z.number(),
  probeScore: z.number(),
  scope: z.enum(['global', 'regional']).nullable(),
  countries: z.array(z.object({ code: z.string(), count: z.number() })),
  edgeEvidence: z.array(
    z.object({
      edgeId: z.string(),
      source: z.enum(['reports', 'probes']),
      countries: z.array(z.string()),
      /** Probe evidence that counts by sustained unreachability (never reached from there). */
      neverReached: z.array(z.string()).optional(),
      /** A front's countries where only its name is blocked (its base domain gets through). */
      nameBlocked: z.array(z.string()).optional(),
      /** A front's countries where its whole domain is blocked. */
      domainBlocked: z.array(z.string()).optional(),
    }),
  ),
  firstSeenAt: isoN,
  lastEvalAt: iso,
  quietEvals: z.number(),
  baselineWarm: z.boolean(),
  veto: z.string().nullable(),
  hint: z.string().optional(),
  lastRotateError: z.string().optional(),
});

/** Where a relay's origin is (lib/edges/origin.ts). */
export const RelayOrigin = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('panel-node'),
    backendServerId: z.string(),
    nodeName: z.string(),
    nodeUuid: z.string().nullable(),
  }),
  z.object({ kind: z.literal('backend-server'), backendServerId: z.string() }),
  z.object({ kind: z.literal('manual') }),
]);
export type RelayOrigin = z.infer<typeof RelayOrigin>;
export const HOST_MODE_IDS = ['fcp', 'operator', 'none'] as const;
export const HostMode = z.enum(HOST_MODE_IDS);
export type HostMode = z.infer<typeof HostMode>;

export const OriginAdmin = z.object({
  id: z.string(),
  slug: z.string(),
  label: z.string().nullable().default(null),
  origin: RelayOrigin,
  originAddress: z.string(),
  locationCode: z.string().nullable(),
  /** Who writes the client-facing panel Hosts: FCP, the operator, or nobody (no Host). */
  hostMode: HostMode,
  delivery: z.literal('edge-required'),
  enabled: z.boolean(),
  autoRotate: z.boolean(),
  probeNode: z.boolean().default(false),
  /** An L7 front-qualification credential is minted for this relay. */
  qualificationCredential: z.boolean().default(false),
  qualificationModeSlug: z.string().nullable().default(null),
  reachability: z
    .object({ byCountry: z.array(z.unknown()), updatedAt: isoN })
    .nullable()
    .default(null),
  providerPreference: EdgeProviderId.nullable(),
  desiredPublished: z.number(),
  /**
   * How many addresses upkeep keeps in use: what the node's locations ask for
   * when its pool follows them (`poolFollowsLocations`), else `desiredPublished`.
   */
  wantedPublished: z.number(),
  poolFollowsLocations: z.boolean().default(false),
  /**
   * The five per-origin knobs (`standbyPerRelay`, `standbyPerListener`,
   * `cooldownMinutes`, `maxRotationsPerDay`, `drainMinutes`) are EFFECTIVE
   * values: the origin's own override, else the fleet setting. `overrides`
   * names the ones this origin sets itself; a PATCH with `null` clears one.
   */
  standbyPerRelay: z.number(),
  /** Verified standbys kept per coverage listener. */
  standbyPerListener: z.number().default(0),
  /** The delivery binding is deferred to go-live (a guided relay): members still get the raw body. */
  bindingDeferred: z.boolean().default(false),
  /** A guided setup owns the relay: upkeep and automatic replacement skip it. */
  setupOwned: z.boolean().default(false),
  /**
   * Transports whose automatic replacement is held: until the operator resumes it
   * (`replacement_reblocked`: a replacement blocked again soon after going into use),
   * or, with `countries` and `until`, for those countries until then
   * (`fresh_name_blocked`: a new name blocked there before anyone received it;
   * `transport_blocked`: every address in use blocked there, and a new one too).
   */
  autoReplaceHolds: z
    .array(
      z.object({
        listenerId: z.string(),
        code: z.string(),
        at: iso,
        countries: z.array(z.string()).nullable().default(null),
        until: isoN.default(null),
      }),
    )
    .default([]),
  /**
   * How members' addresses are picked from the pool: `hrw1` (rendezvous: a
   * blocked address's holders scatter) or null (the legacy modulus walk).
   */
  edgePick: z.literal('hrw1').nullable().default(null),
  /** Address lanes per transport (null = off) and when they were last switched on. */
  lanes: z.object({ open: z.number(), trusted: z.number() }).nullable().default(null),
  lanesSince: isoN.default(null),
  cooldownMinutes: z.number(),
  maxRotationsPerDay: z.number(),
  drainMinutes: z.number(),
  overrides: z.array(z.string()).default([]),
  publicationEpoch: z.number(),
  publishedEdgeIds: z.array(z.string().nullable()),
  publishedCount: z.number(),
  standbyEdgeIds: z.array(z.string()),
  activeRotationId: z.string().nullable(),
  cooldownUntil: isoN,
  rotationsToday: z.number(),
  lastRotatedAt: isoN,
  lastRegisteredAt: isoN.default(null),
  quarantine: z.object({ rotationId: z.string(), since: iso, reason: z.string() }).nullable(),
  deleting: z.boolean(),
  /** The persisted restore workflow in progress (hides settled, binding released, direct Hosts back), if any. */
  restore: RelayRestore.nullable().default(null),
  suspicion: RelaySuspicion.nullable(),
  updatedAt: iso,
});
export type OriginAdmin = z.infer<typeof OriginAdmin>;

export const EDGE_LAYER_IDS = ['l4', 'l7'] as const;
export const EdgeLayer = z.enum(EDGE_LAYER_IDS);
export type EdgeLayer = z.infer<typeof EdgeLayer>;
/** How a listener's inbound is reached behind an L7 front (declared by the node role). */
export const ListenerOriginTransport = z.object({
  scheme: z.enum(['http', 'https']),
  certPublic: z.boolean(),
  certNames: z.array(z.string()),
  acceptsHostHeader: z.enum(['any', 'names']),
});
export type ListenerOriginTransport = z.infer<typeof ListenerOriginTransport>;
export const ListenerMatchRule = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('remark'), remark: z.string() }),
  z.object({ kind: z.literal('address') }),
  z.object({ kind: z.literal('whole-body') }),
]);
export type ListenerMatchRule = z.infer<typeof ListenerMatchRule>;
export const ListenerName = z.object({
  name: z.string(),
  status: z.enum(['active', 'retired']),
  retiredAt: isoN,
  drainUntil: isoN,
  retiredBy: z.enum(['admin', 'role']).nullable().default(null),
});
export const LISTENER_HOST_STATES = [
  'absent',
  'creating',
  'present',
  'deleting',
  'unresolved',
  'ambiguous',
] as const;
export const ListenerHostState = z.enum(LISTENER_HOST_STATES);

/** One listener as the CMS sees it. */
export const RelayListenerAdmin = z.object({
  id: z.string(),
  relayId: z.string(),
  listenerKey: z.string(),
  protocol: ListenerProtocolId,
  streamTransport: ListenerStreamTransport,
  security: ListenerSecurity,
  label: z.string().optional(),
  transport: z.enum(['tcp', 'udp']),
  originPort: z.number(),
  tlsNames: z.array(ListenerName),
  realityTarget: z.object({ address: z.string(), port: z.number() }).nullable(),
  transportParams: z
    .object({
      path: z.string().optional(),
      host: z.string().optional(),
      serviceName: z.string().optional(),
      upgradeToken: z.string().optional(),
      /** XHTTP: `auto` | `packet-up` | `stream-up` | `stream-one`. */
      mode: z.string().optional(),
    })
    .nullable(),
  originTransport: ListenerOriginTransport.nullable(),
  providerScope: z
    .object({ provider: EdgeProviderId, accountId: z.string().nullable() })
    .nullable(),
  matchRule: ListenerMatchRule,
  panelBinding: z
    .object({
      inboundTag: z.string(),
      configProfileUuid: z.string(),
      configProfileInboundUuid: z.string(),
    })
    .nullable(),
  host: z
    .object({
      state: ListenerHostState,
      uuid: z.string().nullable(),
      ownership: z.enum(['fcp', 'adopted']).nullable(),
      pendingOp: z.object({ kind: z.enum(['create', 'delete']), attempts: z.number() }).nullable(),
    })
    .nullable(),
  legacyHosts: z.array(z.object({ uuid: z.string(), remark: z.string() })).default([]),
  templateEdgeId: z.string().nullable(),
  templateHostRemark: z.string().nullable(),
  source: z.enum(['role', 'admin']),
  /** Layers that can front this listener given its complete chain, and why the others cannot. */
  layers: z.array(EdgeLayer),
  excluded: z.record(z.string(), z.string()).default({}),
  enabled: z.boolean(),
  deployed: z.boolean(),
  deployedAt: isoN,
  retired: z.boolean(),
  revision: z.number(),
  namesRevision: z.number().optional(),
  sniPick: z.literal('hrw1').nullish(),
  updatedAt: iso,
});
export type RelayListenerAdmin = z.infer<typeof RelayListenerAdmin>;

/** One listener as a registration body (the node role's PUT, the admin form) carries it. */
export const ListenerSpec = z.object({
  listenerKey: z.string(),
  protocol: ListenerProtocolId,
  streamTransport: ListenerStreamTransport,
  security: ListenerSecurity,
  originPort: z.number().int(),
  tlsNames: z.array(z.string()).nullish(),
  realityTarget: z.object({ address: z.string(), port: z.number().int() }).nullish(),
  transportParams: z
    .object({
      path: z.string().optional(),
      host: z.string().optional(),
      serviceName: z.string().optional(),
      upgradeToken: z.string().optional(),
      /** XHTTP: `auto` | `packet-up` | `stream-up` | `stream-one`. */
      mode: z.string().optional(),
    })
    .nullish(),
  originTransport: ListenerOriginTransport.nullish(),
  panelBinding: z
    .object({
      inboundTag: z.string(),
      configProfileUuid: z.string(),
      configProfileInboundUuid: z.string(),
    })
    .nullish(),
  matchRule: ListenerMatchRule.nullish(),
  providerScope: z.object({ provider: EdgeProviderId, accountId: z.string().optional() }).nullish(),
  deployed: z.boolean().optional(),
});
export type ListenerSpec = z.infer<typeof ListenerSpec>;

/** An origin named by backend SLUG (the setup draft), not by id. */
export const RelayWireOrigin = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('panel-node'),
    backendSlug: z.string(),
    nodeName: z.string(),
    nodeUuid: z.string().nullish(),
  }),
  z.object({ kind: z.literal('backend-server'), backendSlug: z.string() }),
  z.object({ kind: z.literal('manual') }),
]);
/** Edge addresses: IP literals for an L4 edge, the fronted hostname for an L7 edge. */
export const EdgeAddresses = z.object({
  v4: z.string().nullable(),
  v6: z.string().nullable(),
  hostname: z.string().nullable().default(null),
});
export type EdgeAddresses = z.infer<typeof EdgeAddresses>;

export const EdgeStep = z.object({
  stepId: z.string(),
  kind: z.string(),
  state: z.string(),
  attempt: z.number().optional(),
  startedAt: isoN,
  finishedAt: isoN,
});
export const ProbeReachabilityCountry = z.object({
  country: z.string(),
  /** The IPv4 path's verdict (IPv6 only when the edge was probed over v6 alone). */
  verdict: z.enum(['reachable', 'unreachable', 'mixed', 'unknown']),
  /** The IPv6 path, when the edge has one and it was probed. */
  v6Verdict: z.enum(['reachable', 'unreachable', 'mixed', 'unknown']).optional(),
  /**
   * The by-name path, when the target was also probed by hostname. A hostname
   * (L7) target has no family of its own: there the name path IS `verdict` and
   * this stays absent.
   */
  nameVerdict: z.enum(['reachable', 'unreachable', 'mixed', 'unknown']).optional(),
  okVantages: z.number(),
  failVantages: z.number(),
  lastAt: iso,
});
/**
 * FCP's own client check (docs/edges.md § "FCP's own client check"): what one
 * engine's session through the address answered. `excused`: refused here and
 * through the control address too (the node's doing, not the address's).
 */
export const ClientCheckEngineVerdict = z.object({
  engine: z.enum(CLIENT_CHECK_ENGINES),
  code: z.enum(CLIENT_CHECK_SESSION_CODES),
  engineVersion: z.string().nullable(),
  egress: z.enum(['matched', 'mismatch']).nullable(),
  excused: z.boolean(),
});
export type ClientCheckEngineVerdict = z.infer<typeof ClientCheckEngineVerdict>;

/** The newest client check of an address (see `EdgeAdmin.clientCheck`). */
export const EdgeClientCheck = z.object({
  at: iso,
  verdict: z.enum(CLIENT_CHECK_VERDICTS),
  ok: z.boolean(),
  engines: z.array(ClientCheckEngineVerdict),
  /** A control address was checked too; the verdict is relative to it. */
  control: z.boolean(),
  by: z.enum(['admin', 'system']),
  /** Taken against the configuration the address holds now (null: unknown). */
  current: z.boolean().nullable(),
});
export type EdgeClientCheck = z.infer<typeof EdgeClientCheck>;

/** `POST edges/{id}/client-check`: a verdict, or why none was reached. */
export const EdgeClientCheckOutcome = z.discriminatedUnion('checked', [
  z.object({
    checked: z.literal(false),
    code: z.enum(CLIENT_CHECK_UNCHECKED_CODES),
    /** The test link's own refusal code when it could not be built. */
    detail: z.string().optional(),
  }),
  z.object({
    checked: z.literal(true),
    at: z.number(),
    verdict: z.enum(CLIENT_CHECK_VERDICTS),
    ok: z.boolean(),
    engines: z.array(ClientCheckEngineVerdict),
    control: z.boolean(),
    /** The check confirmed the address for publication (a ticked location, the switch on). */
    confirmed: z.boolean().default(false),
  }),
]);
export type EdgeClientCheckOutcome = z.infer<typeof EdgeClientCheckOutcome>;

/** `GET client-check`: whether the deployment has the service, and its last health answer. */
export const EdgeClientCheckStatus = z.object({
  configured: z.boolean(),
  health: z
    .object({
      at: z.number(),
      ok: z.boolean(),
      code: z.string().nullable(),
      engines: z.array(z.object({ engine: z.string(), version: z.string().nullable() })),
      egressHost: z.string().nullable(),
    })
    .nullable(),
});
export type EdgeClientCheckStatus = z.infer<typeof EdgeClientCheckStatus>;

/** The L4 endpoint-verification view an admin edge carries (see `EdgeAdmin.verification`). */
export const EdgeVerificationView = z.object({
  required: z.boolean(),
  /** Null when the listener could not be read (the view was built without it). */
  current: z.boolean().nullable(),
  stale: z.boolean().nullable(),
  record: z
    .object({
      rung: z.enum(['partial', 'verified']),
      by: z.enum(['admin', 'system']),
      at: iso,
      /**
       * `probe` = the system's `partial` rung from probe evidence (never satisfies the gate);
       * `client_check` = FCP's own client check in a location the owner ticked.
       */
      method: z.enum(['test_link', 'named_connection', 'l7_proof', 'probe', 'client_check']),
      listenerKey: z.string(),
      listenerRevision: z.number(),
    })
    .nullable(),
  /**
   * An address the provider reported after the endpoint was confirmed: not
   * served until it is tested on its own (the served addresses keep their
   * confirmation meanwhile). Absent from an older server.
   */
  learnedAddress: z.string().nullable().optional(),
});
export type EdgeVerificationView = z.infer<typeof EdgeVerificationView>;

/**
 * `GET edges/{id}/verification-binding`: what the operator is about to test.
 * `POST edges/{id}/verify` must echo `endpoint`, `listenerRevision` and
 * `configHash` exactly; the server recomputes them and refuses a mismatch.
 */
export const EdgeVerificationBinding = z.object({
  edgeId: z.string(),
  layer: EdgeLayer,
  endpoint: z.string(),
  listenerKey: z.string(),
  listenerRevision: z.number(),
  configHash: z.string(),
  verification: EdgeVerificationView,
  /** The gate would pass once this endpoint is confirmed (nothing else blocks it). */
  publishableAfter: z.boolean(),
  /** The other blocker, when one exists (a `checkPublishable` code). */
  blocker: z.string().nullable(),
});
export type EdgeVerificationBinding = z.infer<typeof EdgeVerificationBinding>;

/**
 * `GET edges/{id}/test-link`: the isolated test link for an L4 candidate (the
 * candidate connection only, rendered from the test credential's own body)
 * plus the binding `POST edges/{id}/verify` must echo (the same one
 * `verification-binding` derives).
 */
export const EdgeTestLinkResponse = z.object({
  link: z.string(),
  format: z.literal('links'),
  binding: z.object({
    edgeId: z.string(),
    endpoint: z.string(),
    listenerKey: z.string(),
    listenerRevision: z.number(),
    configHash: z.string(),
    issuedAt: iso,
  }),
  /** The temporary credential behind the link (Outline), released when the sheet closes. */
  credentialId: z.string().nullable(),
});
export type EdgeTestLinkResponse = z.infer<typeof EdgeTestLinkResponse>;

export const EdgeVerifyRequest = z.object({
  endpoint: z.string(),
  listenerRevision: z.number(),
  configHash: z.string(),
  method: z.enum(['test_link', 'named_connection']).default('test_link'),
});
export type EdgeVerifyRequest = z.infer<typeof EdgeVerifyRequest>;

export const EdgeVerifyResponse = z.object({
  ok: z.literal(true),
  edgeId: z.string(),
  verifiedAt: iso,
  /** The first confirmed endpoint of an untrusted account also trusted the account. */
  accountTrusted: z.boolean(),
  /**
   * Why the account was NOT trusted by this tick (null when it was, or when
   * the edge has no account): `already_qualified`, `hold`, `account_untested`,
   * `tested_before_credential_change`, `template_mismatch`, `account_not_found`.
   */
  accountTrustReason: z.string().nullable().default(null),
});
export type EdgeVerifyResponse = z.infer<typeof EdgeVerifyResponse>;

export const EdgeAdmin = z.object({
  id: z.string(),
  relayId: z.string(),
  listenerId: z.string(),
  /** Address lanes: `trusted` (handed only to trusted members), or null for an open address. */
  lane: z.literal('trusted').nullable().default(null),
  /**
   * Addresses only for some countries (docs/edges.md): the countries it is
   * handed to; empty for an address everyone may be handed.
   */
  audience: z.array(z.string()).default([]),
  accountId: z.string().nullable(),
  /** The location the edge was created in (frozen; null for an import without an account). */
  locationId: z.string().nullable().default(null),
  placeKey: z.string().nullable().default(null),
  templateId: z.string().nullable(),
  templateHash: z.string().nullable(),
  /** The node's provider options it was built with, frozen at plan time (null: from before options). */
  choices: z.record(z.string(), z.unknown()).nullable().default(null),
  provider: EdgeProviderId.nullable(),
  managed: z.boolean(),
  name: z.string(),
  steps: z.array(EdgeStep),
  resources: z.array(
    z.object({
      stepId: z.string(),
      kind: z.string(),
      resourceId: z.string(),
      ownership: z.enum(['created', 'adopted']),
      deleteState: z.enum(['present', 'delete_requested', 'confirmed_gone']),
    }),
  ),
  currentOp: z
    .object({
      opId: z.string(),
      kind: z.string(),
      target: z.string(),
      attempt: z.number(),
      claimedAt: iso,
      expiresAt: iso,
    })
    .nullable(),
  listeners: z.array(
    z.object({ edgePort: z.number(), originAddress: z.string(), originPort: z.number() }),
  ),
  addresses: EdgeAddresses,
  layer: EdgeLayer.default('l4'),
  /**
   * What an L7 edge froze about its front when it was planned (its intent):
   * the zone, the DNS account writing its records (an account id), the TLS
   * configuration (null = the provider's default) and the certificate
   * authority. Null for an L4 edge or one without a readable intent.
   */
  front: z
    .object({
      zoneName: z.string(),
      dnsAccountId: z.string().nullable(),
      tlsConfigurationId: z.string().nullable(),
      certificateAuthority: z.string().nullable(),
    })
    .nullable()
    .default(null),
  readiness: z
    .object({
      dns: z.enum(['ready', 'pending', 'failed', 'unknown']),
      certificate: z.enum(['ready', 'pending', 'failed', 'unknown']),
      front: z.enum(['ready', 'pending', 'failed', 'unknown']),
      checkedAt: iso,
    })
    .nullable()
    .default(null),
  frontQualification: z
    .object({
      ok: z.boolean(),
      code: z.string().nullable(),
      checkedAt: iso,
      expiresAt: iso,
      /** True when the binding still matches the current listener/intent and has not expired. */
      current: z.boolean(),
    })
    .nullable()
    .default(null),
  /**
   * L4 endpoint verification (the operator's per-endpoint confirmation, bound
   * to the listener revision + configuration hash). `required` is false for an
   * L7 edge (verified by its proof); `current` is what the publication gate
   * reads; `stale` = a record exists but no longer describes the live
   * configuration (a retest is due).
   */
  verification: EdgeVerificationView.default({
    required: true,
    current: null,
    stale: null,
    record: null,
  }),
  /** FCP's own client check, newest result (null: never checked, or an L7 edge). */
  clientCheck: EdgeClientCheck.nullable().default(null),
  publication: z.enum(['unpublished', 'published', 'draining']),
  poolIndex: z.number().nullable(),
  publishedAt: isoN,
  status: z.string(),
  statusChangedAt: iso,
  health: z.enum(['online', 'offline', 'degraded', 'unknown']),
  lastHealthAt: isoN,
  liveAt: isoN,
  reachability: z
    .object({ byCountry: z.array(ProbeReachabilityCountry), updatedAt: iso })
    .nullable(),
  /** A CDN front's base domain (null: an L4 edge, or a front that is its own registrable domain). */
  baseDomain: z.string().nullable().default(null),
  /** Countries where only the front's name, or its whole domain, is blocked. */
  nameBlocks: z.array(z.object({ country: z.string(), block: z.enum(NAME_BLOCKS) })).default([]),
  destroyAttempts: z.number(),
  failure: z
    .object({
      step: z.string(),
      code: z.string().optional(),
      status: z.number().optional(),
      /** The provider's own words on the refusal (redacted, the edge's names scrubbed). */
      detail: z.string().optional(),
    })
    .nullable(),
  /**
   * What a new edge waits on while it is made, when the provider says (a
   * certificate's record, the agent on the node: `agent_not_connected`).
   * Absent from an older server: nothing.
   */
  waiting: z.object({ step: z.string(), code: z.string(), since: iso }).nullable().default(null),
  burnedAt: isoN,
  drainUntil: isoN,
  /** A drained L7 front kept up for apps that have not refreshed (absent from an older server: none). */
  drainHold: z
    .object({
      until: iso,
      /** Keys that may still hold it at the last count (null = not counted yet). */
      holders: z.number().nullable(),
      keys: z.number().nullable(),
      countedAt: isoN,
    })
    .nullable()
    .default(null),
  destroyedAt: isoN,
  progress: z.object({ done: z.number(), total: z.number(), percent: z.number() }),
  createdAt: iso,
  updatedAt: iso,
});
export type EdgeAdmin = z.infer<typeof EdgeAdmin>;

export const EdgeLive = z.object({
  summary: z
    .object({
      status: z.string().optional(),
      operatingStatus: z.string().optional(),
      flavor: z.string().optional(),
      region: z.string().optional(),
      createdAt: z.string().optional(),
      addresses: z.object({
        v4: z.string().optional(),
        v6: z.string().optional(),
        hostname: z.string().optional(),
      }),
      members: z.array(
        z.object({ address: z.string(), port: z.number(), health: z.string().optional() }),
      ),
      listeners: z.array(z.object({ port: z.number(), protocol: z.string().optional() })),
      stats: z
        .object({
          connections: z.number().optional(),
          bytesIn: z.number().optional(),
          bytesOut: z.number().optional(),
        })
        .optional(),
    })
    .passthrough(),
  /**
   * The provider's own describe() payload as recorded by the last live pull.
   * Operator-only diagnostics: the CMS never renders it by default (the summary
   * is the view); it sits behind an explicit "show raw" toggle. The server is
   * expected to prune it to a curated key set before storing — treat it as
   * potentially containing provider-internal identifiers, never credentials.
   */
  raw: z.unknown(),
  liveAt: iso,
});
export type EdgeLive = z.infer<typeof EdgeLive>;
/** The last probe runs against one edge, as the detail view lists them. */
export const EdgeDetailProbe = z.object({
  id: z.string(),
  source: z.string(),
  status: z.string(),
  requestedAt: iso,
  okVantages: z.number().int(),
  failVantages: z.number().int(),
});
/** An L4 address's name (names for load balancer addresses); null = it is handed out by IP. */
export const EdgeAddressName = z.object({
  fqdn: z.string(),
  state: z.enum(['creating', 'live', 'moving', 'removing', 'gone', 'parked']),
  zoneLocationId: z.string(),
  moves: z.number(),
  movedAt: z.string().nullable(),
  /** It came to this address from the one this address replaced. */
  movedHere: z.boolean(),
  failure: z.object({ code: z.string(), at: z.string() }).nullable(),
  /** A name of this address FCP gave up on is still open (Dismiss once removed by hand). */
  stuck: z.boolean().default(false),
});
export type EdgeAddressName = z.infer<typeof EdgeAddressName>;

export const EdgeDetail = z.object({
  edge: EdgeAdmin,
  live: EdgeLive.nullable(),
  probes: z.array(EdgeDetailProbe),
  /** Absent from an older server. */
  name: EdgeAddressName.nullable().default(null),
});
export type EdgeDetail = z.infer<typeof EdgeDetail>;
export const EdgeLiveResponse = z.object({ live: EdgeLive.nullable() });

/**
 * An edge's DDoS protection at its provider (`POST .../edges/<id>/ddos/refresh`;
 * capability `ddosProtection`). `available` null = the provider did not say;
 * `unread` names the lists it could not read.
 */
export const EdgeDdosView = z.object({
  available: z.boolean().nullable(),
  templates: z.array(
    z.object({
      id: z.number(),
      name: z.string(),
      description: z.string().nullable(),
      /** Required settings without a default: FCP cannot make a profile of this template. */
      fieldsNeeded: z.array(z.string()).default([]),
    }),
  ),
  profiles: z.array(
    z.object({
      id: z.string(),
      address: z.string(),
      active: z.boolean().nullable(),
      bgp: z.boolean().nullable(),
      status: z.string().nullable(),
      error: z.string().nullable(),
      templateId: z.number().nullable(),
      templateName: z.string().nullable(),
    }),
  ),
  addresses: z.object({ v4: z.string().optional(), v6: z.string().optional() }),
  price: z
    .object({
      feature: z.string().nullable(),
      per30d: z.number().nullable(),
      currency: z.string().nullable(),
    })
    .nullable(),
  unread: z.array(z.string()),
});
export type EdgeDdosView = z.infer<typeof EdgeDdosView>;
export const EdgeDdosAction = z.enum(['enable', 'disable', 'remove']);
export type EdgeDdosAction = z.infer<typeof EdgeDdosAction>;
/** `POST .../edges/<id>/ddos`: what the change did, and the protection read again after it. */
export const EdgeDdosChangeResponse = z.object({
  state: z.enum(['done', 'pending', 'unchanged']),
  view: EdgeDdosView.nullable(),
});
export type EdgeDdosChangeResponse = z.infer<typeof EdgeDdosChangeResponse>;

/**
 * `POST .../edges/<id>/agent-command {reveal?}`: what to run on the node of an
 * edge served by an agent there (LocalToNet). The lines carry the node's token
 * only when `revealed`. `not_agent`: the provider needs no agent; `no_tunnel`:
 * nothing made yet says what to dial; `no_token`: FCP holds no token for the
 * node on that account.
 */
export const EdgeAgentCommand = z.discriminatedUnion('state', [
  z.object({ state: z.enum(['not_agent', 'no_tunnel', 'no_token']) }),
  z.object({
    state: z.literal('ready'),
    tokenName: z.string(),
    revealed: z.boolean(),
    lines: z.array(z.string()),
    check: z.string(),
    image: z.string(),
    localIp: z.string(),
    localPort: z.number(),
    waiting: z.boolean(),
  }),
]);
export type EdgeAgentCommand = z.infer<typeof EdgeAgentCommand>;

export const EdgeRotationAdmin = z.object({
  id: z.string(),
  relayId: z.string(),
  kind: z.enum(['provision', 'publish', 'replace']),
  trigger: z.enum(['manual', 'detector', 'api', 'reconcile']),
  burn: z.boolean(),
  force: z.boolean(),
  targetEdgeId: z.string().nullable(),
  toEdgeId: z.string().nullable(),
  phase: z.string(),
  terminal: z.boolean(),
  stepVersion: z.number(),
  cancelRequested: z.boolean(),
  /** Whether a cancel would be accepted right now (the server's own rule). */
  cancellable: z.boolean().default(false),
  /** The listener the run is for; null when it names none. */
  listenerKey: z.string().nullable().default(null),
  outcome: z.string().nullable(),
  reason: z.string().nullable(),
  /**
   * A run that ended with its edge still a standby because of the pool: `pool_reserved` (the
   * free slots are held for what the node still lacks) or `pool_full`. Null otherwise.
   */
  standbyReason: z.enum(['pool_reserved', 'pool_full']).nullable().default(null),
  steps: z.array(EdgeStep),
  progress: z.object({ done: z.number(), total: z.number(), percent: z.number() }),
  events: z.array(
    z.object({
      at: iso,
      level: z.enum(['info', 'warn', 'error']),
      code: z.string(),
      detail: z.string().nullable(),
    }),
  ),
  edge: z
    .object({
      id: z.string(),
      provider: EdgeProviderId.nullable(),
      addresses: EdgeAddresses,
      health: z.string(),
      status: z.string(),
    })
    .nullable(),
  hostPlanSize: z.number(),
  flipAttempts: z.number(),
  /** A detector start: the countries its evidence named for the target (the L7 gate proves the new front there). */
  affectedCountries: z.array(z.string()).nullable().default(null),
  /** Started by test block evidence (a simulated block on a test deployment). */
  simulated: z.boolean().default(false),
  rollbackAttempts: z.number(),
  startedAt: iso,
  provisionedAt: isoN,
  flippedAt: isoN,
  finishedAt: isoN,
  updatedAt: iso,
});
export type EdgeRotationAdmin = z.infer<typeof EdgeRotationAdmin>;
/** One rotation with its merged audit trail (rotation-, relay- and edge-targeted rows). */
export const EdgeRotationDetail = EdgeRotationAdmin.extend({
  audit: z.array(AuditEntry).default([]),
});
export type EdgeRotationDetail = z.infer<typeof EdgeRotationDetail>;

// --- probes -------------------------------------------------------------------------------------

export const PROBE_TARGET_KINDS = ['edge', 'relay', 'custom', 'domain'] as const;
export const ProbeTargetKind = z.enum(PROBE_TARGET_KINDS);
export type ProbeTargetKind = z.infer<typeof ProbeTargetKind>;
export const ProbeTargetRef = z.object({ kind: ProbeTargetKind, ref: z.string(), key: z.string() });

export const ProbeReachabilitySummary = z.object({
  byCountry: z.array(ProbeReachabilityCountry),
  updatedAt: isoN,
});
export type ProbeReachabilitySummary = z.infer<typeof ProbeReachabilitySummary>;

export const ProbeRunAdmin = z.object({
  id: z.string(),
  target: ProbeTargetRef,
  source: z.enum(['globalping', 'checkhost', 'ripeatlas', 'internal']),
  /** Observed address family; null when probed by name. */
  ipVersion: z
    .union([z.literal(4), z.literal(6)])
    .nullable()
    .default(null),
  addressKind: z.enum(['ip', 'name']).default('ip'),
  probeProtocol: z.enum(['tcp', 'tls', 'https', 'tls-sni']).default('tcp'),
  /** The family FCP asked for; `any` for a name (the vantage's resolver picks). */
  requestedFamily: z.union([z.literal(4), z.literal(6), z.literal('any')]).default(4),
  /** The listener port this run probed (a multi-port edge gets one run per port). */
  port: z.number().int().nullable().optional(),
  status: z.enum(['requested', 'running', 'finished', 'failed', 'timeout']),
  trigger: z.enum(['cron', 'manual', 'detector', 'qualification']),
  requestedAt: iso,
  finishedAt: isoN,
  /** Vantages of the checked countries only (control vantages are counted apart). */
  okVantages: z.number(),
  failVantages: z.number(),
  /** The round this run belongs to (every run one request made for one target); null before rounds. */
  roundId: z.string().nullable().default(null),
  /** Globalping vantage points the run asked for (the hourly tests budget); null for other sources. */
  tests: z.number().nullable().default(null),
  /** Control countries asked in the same measurement (uncensored, one vantage each). */
  controls: z.array(z.string()).default([]),
  /** Why the run could not measure, as a short class (`PROBE_FAILURE_CLASSES`); null when it did. */
  error: z.string().nullable().default(null),
  results: z.array(
    z.object({
      /** A control vantage: it feeds only the round verdict, never the target's reachability. */
      control: z.boolean().default(false),
      country: z.string(),
      asn: z.string().nullable(),
      network: z.string().nullable(),
      vantageClass: z.enum(['eyeball', 'datacenter', 'unknown']),
      ok: z.boolean(),
      rttMs: z.number().nullable(),
      error: z.string().nullable(),
    }),
  ),
});
export type ProbeRunAdmin = z.infer<typeof ProbeRunAdmin>;

export const ProbeMatrixTarget = z.object({
  key: z.string(),
  kind: ProbeTargetKind,
  ref: z.string(),
  label: z.string(),
  /** What a page shows for it: an edge's name or IP, a node's own address, a domain, a host (null: none yet). */
  address: z.string().nullable().default(null),
  /** The node behind it (an edge or a node's own address); null for a domain or custom target. */
  node: z.string().nullable().default(null),
  detail: z.string(),
  /** Scheduled by the cron (published edge, opted-in relay node, enabled custom target). */
  enabled: z.boolean(),
  reachability: ProbeReachabilitySummary,
});
export type ProbeMatrixTarget = z.infer<typeof ProbeMatrixTarget>;
/**
 * Globalping's own answer about FCP's allowance, as last read from its
 * `/v1/limits` answer or a create's headers (lib/edges/probes/globalpingAccount.ts).
 */
export const GlobalpingAccountView = z.object({
  /** When Globalping last answered. */
  at: z.string(),
  /** `user` with a token, `ip` without one; null when not told. */
  type: z.enum(['user', 'ip']).nullable(),
  /** Free tests in Globalping's hour window. */
  limit: z.number(),
  /** Free tests left now (the whole allowance once the window has reset). */
  remaining: z.number(),
  /** When the open window resets; null when none is open. */
  resetAt: isoN,
  /** Credits left; null when Globalping did not say (no token, or never asked). */
  credits: z.number().nullable(),
  creditsAt: isoN,
  /** Credits FCP's requests spent since 00:00 UTC, and on the last full UTC day. */
  spentToday: z.number(),
  spentYesterday: z.number(),
  /** Whole days the credits last at the last full day's pace; null when it spent none. */
  runwayDays: z.number().nullable(),
});
export type GlobalpingAccountView = z.infer<typeof GlobalpingAccountView>;

/**
 * Whether one enabled probe source is bringing back evidence (lib/edges/country/sourceHealth.ts):
 * a failing source makes every country it alone covers read "not known".
 */
export const ProbeSourceHealth = z.object({
  source: z.string(),
  /** Settled runs among its newest ones. */
  runs: z.number(),
  withEvidence: z.number(),
  failed: z.number(),
  empty: z.number(),
  /** Settled runs in a row, newest first, that brought nothing. */
  streak: z.number(),
  lastOkAt: isoN,
  lastFailAt: isoN,
  /** The newest failure's class (`PROBE_FAILURE_CLASSES`). */
  lastError: z.string().nullable(),
  failing: z.boolean(),
  /**
   * Globalping only: its hourly cap (`probe.globalpingTestsPerHour`, every
   * Globalping test FCP asks in an hour) against the probes asked in the last
   * hour, the name checks' share of it (`reserved`: the probe rounds may use
   * `perHour - reserved`), what one run of an edge asks, and the last hour's
   * cron rounds with how many ran without Globalping. A round that would pass
   * the probes' part runs without it (no failed run). `account` is what
   * Globalping itself last said about the allowance (null before any answer).
   */
  cap: z
    .object({
      used: z.number(),
      perHour: z.number(),
      reserved: z.number().default(0),
      perRun: z.number(),
      rounds: z.number().default(0),
      skipped: z.number().default(0),
      account: GlobalpingAccountView.nullable().default(null),
    })
    .nullable()
    .default(null),
});
export type ProbeSourceHealth = z.infer<typeof ProbeSourceHealth>;
/** `GET probes/sources`. */
export const ProbeSourcesResponse = z.object({ sources: z.array(ProbeSourceHealth) });
export type ProbeSourcesResponse = z.infer<typeof ProbeSourcesResponse>;

export const ProbeReachabilityMatrix = z.object({
  countries: z.array(z.string()),
  targets: z.array(ProbeMatrixTarget),
  sources: z.array(ProbeSourceHealth).default([]),
});
export type ProbeReachabilityMatrix = z.infer<typeof ProbeReachabilityMatrix>;

/**
 * `GET probes/history`: the last 24 hours of checks by country (convex/checkHistory.ts
 * `byCountry`, the rule in convex/lib/checkHistory.ts). 48 half-hour marks each, oldest
 * first; anything with no result in the window is left out (a page hides that line).
 */
const CountryBarsZ = z.object({ country: z.string(), bars: CheckBars });
export const ProbeHistoryResponse = z.object({
  from: z.string(),
  countries: z.array(CountryBarsZ),
  targets: z.array(
    z.object({
      targetKind: z.enum(['edge', 'relay']),
      targetRef: z.string(),
      countries: z.array(CountryBarsZ),
    }),
  ),
  app: z.array(
    z.object({ targetKind: z.enum(['edge', 'relay']), targetRef: z.string(), bars: CheckBars }),
  ),
  truncated: z.boolean().default(false),
});
export type ProbeHistoryResponse = z.infer<typeof ProbeHistoryResponse>;

// --- checks from each country (docs/edges.md "Checks from each country") ------------------------

const CountryTrackState = z.enum(COUNTRY_TRACK_STATES);
const CountryRoundResult = z.enum(COUNTRY_ROUND_RESULTS);

/** One edge in one checked country: its two tracks, the last round, and what it counts as. */
export const EdgeCountryRow = z.object({
  country: z.string(),
  /** The edge's own tracks combined. */
  combined: CountryTrackState,
  /** When its own state turned blocked there (null: not blocked, or not on record). */
  blockedSince: isoN.default(null),
  /** What the edge counts as there (a mark, the group's block, its own state); null = not known. */
  effective: z
    .object({
      country: z.string(),
      state: z.enum(['proven', 'blocked']),
      from: z.enum(COUNTRY_STATE_FROM),
      /** Epoch ms the state stands until (absent for a mark). */
      until: z.number().optional(),
      /** Blocked over IPv4 while its own IPv6 is proven there: served over IPv6 (until when). */
      v6Works: z.object({ until: z.number().optional() }).optional(),
    })
    .nullable(),
  address: z.object({
    state: CountryTrackState,
    reason: z.string().nullable(),
    decidedAt: isoN,
    until: isoN,
    blockedRounds: z.number(),
    repeatAt: isoN,
  }),
  handshake: z.object({
    state: z.enum(['blocked', 'none']),
    reason: z.string().nullable(),
    until: isoN,
    pathBatches: z.number(),
    lastBatchAt: isoN,
  }),
  lastRound: z
    .object({
      /** The round (`ProbeRunAdmin.roundId`) this result came from. */
      roundId: z.string().nullable().default(null),
      at: isoN,
      result: CountryRoundResult,
      reason: z.string().nullable(),
      ok: z.number(),
      fail: z.number(),
      networks: z.number(),
      controlsOk: z.number(),
      v6Result: CountryRoundResult.nullable(),
    })
    .nullable(),
});
export type EdgeCountryRow = z.infer<typeof EdgeCountryRow>;

export const EdgeCountriesEdge = z.object({
  edgeId: z.string(),
  relaySlug: z.string().nullable(),
  /** `<provider>:<placeKey>`, `<provider>:global` (a CDN front), `adopted:<id>` / `edge:<id>` (its own). */
  groupKey: z.string(),
  provider: z.string().nullable(),
  status: z.string(),
  publication: z.string().nullable(),
  countries: z.array(EdgeCountryRow),
});
export type EdgeCountriesEdge = z.infer<typeof EdgeCountriesEdge>;

/** A provider location's grade in one country, from its edges' own states. */
export const CountryGroupGradeRow = z.object({
  groupKey: z.string(),
  provider: z.string().nullable(),
  country: z.string(),
  state: z.enum(COUNTRY_GROUP_GRADES),
  counts: z.object({ edges: z.number(), proven: z.number(), blocked: z.number() }),
  until: isoN,
});
export type CountryGroupGradeRow = z.infer<typeof CountryGroupGradeRow>;

/** An operator's word about an edge or a location in one country (never expires; wins over checks). */
export const CountryMarkRow = z.object({
  scope: z.enum(['edge', 'group']),
  edgeId: z.string().nullable(),
  groupKey: z.string().nullable(),
  country: z.string(),
  state: z.enum(['proven', 'blocked']),
  at: isoN,
});
export type CountryMarkRow = z.infer<typeof CountryMarkRow>;

/** `GET countries`: everything the checks know. Never an address. */
export const EdgeCountriesResponse = z.object({
  /** `edge.country.enabled`. */
  enabled: z.boolean(),
  /** The checked countries (the censored-country list's edge-check countries). */
  countries: z.array(z.string()),
  /** The control countries asked beside them. */
  controls: z.array(z.string()),
  groups: z.array(CountryGroupGradeRow),
  edges: z.array(EdgeCountriesEdge),
  marks: z.array(CountryMarkRow),
  sources: z.array(ProbeSourceHealth).default([]),
});
export type EdgeCountriesResponse = z.infer<typeof EdgeCountriesResponse>;

/** `POST countries/marks {scope, ref, country, state | null}`. */
export const CountryMarkRequest = z.object({
  scope: z.enum(['edge', 'group']),
  /** The edge id, or the group key. */
  ref: z.string(),
  country: z.string(),
  /** null removes the mark (the checks decide again). */
  state: z.enum(['proven', 'blocked']).nullable(),
});
export type CountryMarkRequest = z.infer<typeof CountryMarkRequest>;
export const CountryMarkResponse = z.object({ ok: z.literal(true), edges: z.number() });

// --- the country view (docs/edges.md "The country view") ----------------------------------------
// Times are epoch ms. Addresses and names are shown (an admin page); see convex/edgeCountryView.ts.

const ViewState = z.enum(COUNTRY_TRACK_STATES);
const RealHostReadingZ = z.enum(REAL_HOST_READINGS);

/** What the real-host controls of the newest batch said about a name (docs/edges.md "Real-host controls"). */
export const CountryViewNameRealHost = z.object({
  at: z.number(),
  /** FCP's address the batch measured (`<kind>:<ref>:<address>:<port>`). */
  target: z.string(),
  /** The real site's address the vantages dialled. */
  realAddress: z.string().nullable(),
  reading: RealHostReadingZ,
  counts: z.object({
    works: z.number(),
    nameBlocked: z.number(),
    addressBlocked: z.number(),
    ipNameMatch: z.number(),
    oursOnly: z.number(),
    inconclusive: z.number(),
  }),
  vantages: z.number(),
  networks: z.number(),
  /**
   * Medians over the pairs where both handshakes completed with phase timings:
   * the TLS phase beyond one round trip (the TCP connect) on FCP's address and
   * on the real site, and their per-vantage difference (what the target adds).
   */
  timing: z
    .object({ pairs: z.number(), oursMs: z.number(), realMs: z.number(), addsMs: z.number() })
    .nullable()
    .default(null),
});
export type CountryViewNameRealHost = z.infer<typeof CountryViewNameRealHost>;

/**
 * How much longer a handshake takes from one country on FCP's addresses than on
 * the names' real sites (`flagged`: a proposed threshold). `addresses`: a
 * transport's figure only, how its addresses' own figures differ.
 */
export const CountryViewTargetAdds = z.object({
  ms: z.number(),
  oursMs: z.number(),
  realMs: z.number(),
  pairs: z.number(),
  names: z.number(),
  at: z.number(),
  flagged: z.boolean(),
  addresses: z
    .object({ timed: z.number(), lowMs: z.number(), highMs: z.number(), clear: z.number() })
    .nullable()
    .default(null),
});
export type CountryViewTargetAdds = z.infer<typeof CountryViewTargetAdds>;

/** The real-host readings of the names checked on one address. */
export const CountryViewAddressRealHost = z.object({
  at: z.number(),
  names: z.array(z.object({ name: z.string(), reading: RealHostReadingZ })),
  /** The handshake gap on this address alone (null: no timed pair on it). */
  timing: CountryViewTargetAdds.nullable().default(null),
});
export type CountryViewAddressRealHost = z.infer<typeof CountryViewAddressRealHost>;
const reachVerdict = z.enum(['reachable', 'unreachable', 'mixed', 'unknown']);

/** The address-level probes from one country (the edge's or origin's reachability summary). */
export const CountryViewProbes = z.object({
  country: z.string(),
  verdict: reachVerdict,
  v6Verdict: reachVerdict.optional(),
  nameVerdict: reachVerdict.optional(),
  okVantages: z.number(),
  failVantages: z.number(),
  lastAt: z.number(),
  wasReachable: z.boolean().optional(),
  neverReached: z
    .object({ checks: z.number(), networks: z.number(), since: z.number(), lastAt: z.number() })
    .optional(),
  /** A front: only its name, or its whole domain, is blocked there. */
  nameBlock: z.enum(NAME_BLOCKS).optional(),
});

/**
 * One outside probe source's newest answer from a country (`probeReachability.updatedAt`),
 * and whether it is recent enough to count (two probe intervals).
 */
export const CountryViewSourceAnswer = z.object({
  source: z.string(),
  lastAt: z.number().nullable(),
  fresh: z.boolean(),
});
export type CountryViewSourceAnswer = z.infer<typeof CountryViewSourceAnswer>;

/** One address (an edge, or the origin itself) of one transport, from one country. */
export const CountryViewAddress = z.object({
  edgeId: z.string().nullable(),
  kind: z.enum(['edge', 'origin']),
  layer: z.enum(['l4', 'l7']),
  provider: z.string().nullable(),
  /** The provider location's label (admin display). */
  location: z.string().nullable(),
  publication: z.string().nullable(),
  poolIndex: z.number().nullable(),
  /** The hostname of an L7 front, else IPv4, else IPv6. */
  address: z.string(),
  /** The IPv6 address beside an IPv4 one, with its own state from there (null = not known). */
  v6: z
    .object({
      address: z.string(),
      state: ViewState.nullable(),
      /** Blocked here over IPv4 while this IPv6 is proven here: a working address (IPv6 first). */
      serves: z.boolean().default(false),
    })
    .nullable(),
  state: ViewState,
  basis: z.enum(COUNTRY_VIEW_ADDRESS_BASES),
  /** How long a graded state holds (null: a mark, or not graded). */
  until: z.number().nullable(),
  evidence: z.object({
    mark: z
      .object({
        state: z.enum(['proven', 'blocked']),
        at: z.number(),
        scope: z.enum(['edge', 'location']),
      })
      .nullable(),
    grade: z
      .object({
        state: z.string(),
        counts: z.object({ edges: z.number(), proven: z.number(), blocked: z.number() }),
        until: z.number().optional(),
      })
      .nullable(),
    address: z
      .object({
        state: ViewState,
        reason: z.string().optional(),
        decidedAt: z.number().optional(),
        until: z.number().optional(),
        blockedRounds: z.number(),
      })
      .nullable(),
    handshake: z
      .object({
        state: z.enum(['blocked', 'none']),
        reason: z.string().optional(),
        until: z.number().optional(),
        lastBatchAt: z.number().optional(),
        batches: z.number(),
      })
      .nullable(),
    round: z
      .object({
        at: z.number(),
        result: z.string(),
        reason: z.string().optional(),
        ok: z.number(),
        fail: z.number(),
        networks: z.number(),
        controlsOk: z.number(),
        v6Result: z.string().optional(),
      })
      .nullable(),
    probes: CountryViewProbes.nullable(),
    /** Each outside source's newest answer about it from there, fresh or not. */
    answers: z.array(CountryViewSourceAnswer).default([]),
    realHost: CountryViewAddressRealHost.nullable().default(null),
  }),
  /** Shares (0..1) of the sampled members there holding it as primary / backup. */
  handed: z.object({ primary: z.number(), backup: z.number() }),
  /**
   * What this country's watched allowlists say about its addresses (docs/edges.md
   * "Edge addresses against allowlists"): `at` is since when it is listed, or when it left.
   */
  lists: z
    .array(
      z.object({
        label: z.string(),
        family: z.enum(['v4', 'v6']),
        state: z.enum(COUNTRY_LIST_MARK_STATES),
        at: z.number().nullable(),
      }),
    )
    .default([]),
  /**
   * Latency ordering on (docs/edges.md "Latency over the whole path"): the
   * whole path from this country through it to the node, in ms; `measured`
   * when the member's leg was timed from there. Null: no figure, or it is off.
   */
  path: z.object({ ms: z.number(), measured: z.boolean() }).nullable().default(null),
});
export type CountryViewAddress = z.infer<typeof CountryViewAddress>;

/** One server name of one transport, from one country. */
export const CountryViewName = z.object({
  name: z.string(),
  family: z.string().nullable(),
  /** Its name list's label (null: not a family name). */
  familyLabel: z.string().nullable().default(null),
  status: z.enum(['active', 'retired']),
  drainUntil: z.number().nullable(),
  /** Its family's target serves it (null: not a family name). */
  qualified: z.boolean().nullable(),
  state: ViewState,
  basis: z.enum(COUNTRY_VIEW_NAME_BASES),
  markAt: z.number().nullable(),
  /** A member there may be offered it (on an `hrw1` transport never one blocked there). */
  offered: z.boolean(),
  /** An allowlist that prefers its SNIs puts it first for members there. */
  preferred: z.boolean().default(false),
  /** The other censored countries it is blocked in (the transport's copies). */
  blockedElsewhere: z.array(z.string()).default([]),
  checks: z
    .object({
      latest: z.enum(['ok', 'failing', 'mixed', 'none']),
      okVantages: z.number(),
      okNetworks: z.number(),
      failVantages: z.number(),
      failNetworks: z.number(),
      pathFailures: z.number(),
      suggestion: z.enum(['proven', 'blocked']).nullable(),
      reason: z.string().nullable(),
      lastAt: z.number().nullable(),
      lastOkAt: z.number().nullable(),
    })
    .nullable(),
  reports: z.object({ weight: z.number(), suspect: z.boolean() }).nullable(),
  realHost: CountryViewNameRealHost.nullable().default(null),
  /** What the country lists for this country say about the name (a block list's suggestion too). */
  lists: z
    .object({
      allow: z.boolean(),
      block: z.boolean(),
      suggestion: z.enum(['blocked']).nullable(),
    })
    .nullable()
    .default(null),
  /** Share of the sampled members there handed it on their primary address. */
  handed: z.number(),
});
export type CountryViewName = z.infer<typeof CountryViewName>;

/**
 * Where a server name is used, seen from one censored country
 * (lib/edges/country/view.ts `SniScope`): `shared` (blocked in no other
 * listed country), `some` (blocked in some), `only_here` (blocked in every
 * other one), `not_here` (members there never get it).
 */
export const COUNTRY_VIEW_SNI_SCOPES = ['shared', 'some', 'only_here', 'not_here'] as const;
export type CountryViewSniScope = (typeof COUNTRY_VIEW_SNI_SCOPES)[number];

/** One server name (SNI) of one country, once over every node and transport. */
export const CountryViewSni = z.object({
  name: z.string(),
  family: z.string().nullable(),
  familyLabel: z.string().nullable(),
  state: ViewState,
  basis: z.enum(COUNTRY_VIEW_NAME_BASES),
  scope: z.enum(COUNTRY_VIEW_SNI_SCOPES),
  blockedElsewhere: z.array(z.string()),
  /** The largest share of sampled members there handed it, over its transports. */
  handed: z.number(),
  /** Transports in use offering it to members there. */
  transports: z.number(),
  /** An allowlist that prefers its SNIs puts it first for members there. */
  preferred: z.boolean().default(false),
  /** What speaks against that and waits for a person: the checks from inside, or members' reports. */
  preferDoubt: z.enum(['checks', 'reports']).nullable().default(null),
});
export type CountryViewSni = z.infer<typeof CountryViewSni>;

const CountryViewShare = z.object({ id: z.string(), share: z.number() });

/** What a freedom-family member there is handed on one transport (the assignment over a sample). */
export const CountryViewHanded = z.object({
  computed: z.boolean(),
  reason: z.enum(COUNTRY_VIEW_HANDED_REASONS).nullable(),
  /** Addresses ordered by this country (`delivery.country.steer`). */
  steered: z.boolean(),
  /** Names chosen for this country (an `hrw1` transport). */
  namesByCountry: z.boolean(),
  sample: z.number(),
  primary: z.array(CountryViewShare),
  backup: z.array(CountryViewShare),
  names: z.array(CountryViewShare),
  none: z.number(),
  /** Members holding an address blocked there, as their first address or their backup. */
  onBlockedAddress: z.number(),
  /** Members whose first address is blocked there (part of `onBlockedAddress`). */
  onBlockedFirst: z.number(),
  /** Members holding a server name blocked there, on either address. */
  onBlockedName: z.number(),
  /** Members whose first address is at a location meant for this country (steered only). */
  onMeantFirst: z.number().default(0),
  /** Members handed IPv6 first on an address blocked here over IPv4 (served over IPv6; not blocked). */
  onV6First: z.number().default(0),
});
export type CountryViewHanded = z.infer<typeof CountryViewHanded>;

/**
 * A location meant for this country (docs/edges.md "Locations meant for a
 * country"): its grade and mark there, whether it counts as blocked there, and
 * its addresses in use per node.
 */
export const CountryViewMeantFor = z.object({
  locationId: z.string(),
  accountId: z.string(),
  label: z.string(),
  provider: z.string(),
  grade: z.string().nullable(),
  mark: z.enum(['proven', 'blocked']).nullable(),
  blocked: z.boolean(),
  nodes: z.array(
    z.object({
      relaySlug: z.string(),
      label: z.string().nullable(),
      /** Addresses in use there. */
      published: z.number(),
      /** Of those, blocked from this country. */
      blocked: z.number(),
    }),
  ),
});
export type CountryViewMeantFor = z.infer<typeof CountryViewMeantFor>;

export const CountryViewListener = z.object({
  listenerId: z.string(),
  key: z.string(),
  protocol: ListenerProtocolId,
  streamTransport: ListenerStreamTransport,
  security: ListenerSecurity,
  usable: z.boolean(),
  addresses: z.array(CountryViewAddress),
  names: z.array(CountryViewName),
  members: CountryViewHanded,
  /** With address lanes on: what an open member there (a new or suspected account) is handed. */
  openMembers: CountryViewHanded.nullable().default(null),
  targetAdds: CountryViewTargetAdds.nullable().default(null),
});
export type CountryViewListener = z.infer<typeof CountryViewListener>;

export const CountryViewOrigin = z.object({
  relayId: z.string(),
  slug: z.string(),
  label: z.string().nullable(),
  kind: z.string(),
  nodeName: z.string().nullable(),
  enabled: z.boolean(),
  listeners: z.array(CountryViewListener),
  direct: CountryViewAddress.nullable(),
  /** Every published address of it is blocked there. */
  atRisk: z.boolean(),
});
export type CountryViewOrigin = z.infer<typeof CountryViewOrigin>;

const CountryViewCounts = z.object({
  proven: z.number(),
  blocked: z.number(),
  unknown: z.number(),
});
export const CountryViewTotals = z.object({
  /** Published addresses (one served over IPv6 there counts as proven). */
  addresses: CountryViewCounts,
  /** Published addresses blocked there over IPv4 but served over IPv6 (part of `proven`). */
  servedOverV6: z.number().default(0),
  /** Active names, each counted once. */
  names: CountryViewCounts,
  originsAtRisk: z.number(),
  lastEvidenceAt: z.number().nullable(),
});
export type CountryViewTotals = z.infer<typeof CountryViewTotals>;

/** What feeds the view, switched on or not. */
export const CountryViewSwitches = z.object({
  probes: z.boolean(),
  countryChecks: z.boolean(),
  steering: z.boolean(),
  render: z.boolean(),
  names: z.boolean(),
  nameChecks: z.boolean(),
  /** Real-host controls run beside the name checks. */
  realHost: z.boolean().default(false),
});
export type CountryViewSwitches = z.infer<typeof CountryViewSwitches>;

const CountryViewListed = z.object({
  checkEdges: z.boolean(),
  checkNamesInside: z.boolean(),
  /** Name checks actually run from there (switch on, a usable source, opted in). */
  nameChecksRun: z.boolean(),
});

/**
 * Which outside probe sources answer from a country (lib/edges/country/coverage.ts):
 * each source in use with its newest answer from there over the addresses shown.
 */
export const CountryViewCoverage = z.object({
  /** The probes ask vantages there (probes on, "check edges" on for the country). */
  asked: z.boolean(),
  /** How long an answer counts (two probe intervals, like the reachability summaries). */
  windowMs: z.number(),
  sources: z.array(CountryViewSourceAnswer),
});
export type CountryViewCoverage = z.infer<typeof CountryViewCoverage>;
const noCoverage = { asked: false, windowMs: 0, sources: [] };

/**
 * Which Globalping probes the newest name-check batch from one country asked
 * for: `eyeball` home-network probes only, `topped_up` with data-centre ones
 * (too few home-network probes for a verdict), `any` probe. `eyeball` /
 * `total` = the country's home-network / all probes in Globalping's listing
 * then, `limit` = asked for, `needs` = the vantages a verdict needs,
 * `networks` = the network setting then (`edge.probe.networks`). Only
 * while it still describes the checks (lib/edges/sni/namePool.ts).
 */
export const CountryViewNamePool = z.object({
  at: z.number(),
  mode: z.enum(['eyeball', 'topped_up', 'any']),
  eyeball: z.number(),
  total: z.number(),
  limit: z.number(),
  needs: z.number(),
  networks: z.enum(['home', 'home_first', 'any']),
});
export type CountryViewNamePool = z.infer<typeof CountryViewNamePool>;

/**
 * How many Freedom-family keys are set to one country (docs/edges.md "Keys by
 * country"): by the member's own answer, and by the stored guess. Counts
 * only, never a key, a member or a node.
 */
export const CountryKeyCounts = z.object({ answered: z.number(), guessed: z.number() });
export type CountryKeyCounts = z.infer<typeof CountryKeyCounts>;
const noKeys = { answered: 0, guessed: 0 };

/** The key counts no country owns, and whether anything was counted yet. */
export const CountryKeyTotals = z.object({
  /** A full count has finished (the first runs after a deploy). */
  counted: z.boolean(),
  /** When the last full count finished: `neither` is as of then. */
  countedAt: z.number().nullable(),
  /** Keys whose member chose the opt-out. */
  optOut: z.number(),
  /** Freedom keys with no answer and no guess, counted once a day. */
  neither: z.number(),
  /** Keys guessed in a country that is not on the list. */
  otherGuessed: z.number(),
});
export type CountryKeyTotals = z.infer<typeof CountryKeyTotals>;
const noKeyTotals = { counted: false, countedAt: null, optOut: 0, neither: 0, otherGuessed: 0 };

/** One country's key counts on its own page. */
export const CountryViewKeys = CountryKeyCounts.extend({
  counted: z.boolean(),
  countedAt: z.number().nullable(),
});
export type CountryViewKeys = z.infer<typeof CountryViewKeys>;

/** `GET countries/summary`: every listed country with its totals. */
export const CountryViewSummaryResponse = z.object({
  generatedAt: z.number(),
  switches: CountryViewSwitches,
  controls: z.array(z.string()),
  origins: z.number(),
  countries: z.array(
    z.object({
      country: z.string(),
      listed: CountryViewListed,
      probes: CountryViewCoverage.default(noCoverage),
      totals: CountryViewTotals,
      affectedDigest: z.string().optional(),
      /** The worst share of members there on an address blocked there (null: nothing rendered). */
      worstOnBlocked: z.number().nullable(),
      /** Locations meant for it, and how many of them are blocked there. */
      meantFor: z.object({ locations: z.number(), blocked: z.number() }).default({
        locations: 0,
        blocked: 0,
      }),
      /** SNIs members there may get, and how many of them only there. */
      snis: z
        .object({ used: z.number(), onlyHere: z.number(), preferred: z.number().default(0) })
        .default({ used: 0, onlyHere: 0, preferred: 0 }),
      /** Keys set to it, by the member's answer and by the stored guess. */
      keys: CountryKeyCounts.default(noKeys),
    }),
  ),
  /** The key counts no country owns (the opt-out, Freedom keys with neither). */
  keys: CountryKeyTotals.default(noKeyTotals),
  /** Each probe source in use: working, failing, Globalping's cap (`GET probes/sources`). */
  sources: z.array(ProbeSourceHealth).default([]),
});
export type CountryViewSummaryResponse = z.infer<typeof CountryViewSummaryResponse>;

/** `GET countries/{CC}`: one country in full. */
export const CountryViewResponse = z.object({
  country: z.string(),
  generatedAt: z.number(),
  /** Null: not on the censored-country list (nothing is checked from there). */
  listed: CountryViewListed.nullable(),
  probes: CountryViewCoverage.default(noCoverage),
  switches: CountryViewSwitches,
  controls: z.array(z.string()),
  curated: z.boolean(),
  totals: CountryViewTotals,
  origins: z.array(CountryViewOrigin),
  /** Every SNI of the transports in use, once, with where it is used (empty off the list). */
  snis: z.array(CountryViewSni).default([]),
  /** The locations meant for this country. */
  meantFor: z.array(CountryViewMeantFor).default([]),
  /**
   * Exit location by country (`delivery.country.exits`): where new keys on
   * Automatic of members who chose this country go, in order. No member counts.
   */
  exits: z.array(z.object({ code: z.string(), label: z.string() })).default([]),
  /** How many keys are set to this country (docs/edges.md "Keys by country"). Counts only. */
  keys: CountryViewKeys.default({ ...noKeys, counted: false, countedAt: null }),
  /**
   * How the newest name-check batch from here found its Globalping probes
   * (lib/edges/sni/namePool.ts): null until one ran.
   */
  namePool: CountryViewNamePool.nullable().default(null),
  sources: z.array(ProbeSourceHealth).default([]),
});
export type CountryViewResponse = z.infer<typeof CountryViewResponse>;

export const ProbeRunsResponse = z.object({ runs: z.array(ProbeRunAdmin) });

/** GET …/probes/summary?window=<ms> (or ?from=&to=): the Telemetry → Probes chart data. */
const okFail = z.object({ ok: z.number().int(), fail: z.number().int() });
export const ProbeSummary = z.object({
  sinceMs: z.number(),
  untilMs: z.number(),
  bucketMs: z.number(),
  buckets: z.array(
    z.object({
      start: z.number(),
      ok: z.number().int(),
      fail: z.number().int(),
      runs: z.number().int(),
      byCountry: z.record(z.string(), okFail),
    }),
  ),
  totals: z.object({ runs: z.number().int(), ok: z.number().int(), fail: z.number().int() }),
  byCountry: z.array(okFail.extend({ country: z.string() })),
  bySource: z.array(okFail.extend({ source: z.string(), runs: z.number().int() })),
  truncated: z.boolean(),
});
export type ProbeSummary = z.infer<typeof ProbeSummary>;
export type ProbeRunsResponse = z.infer<typeof ProbeRunsResponse>;

export const ProbeTargetAdmin = z.object({
  id: z.string(),
  key: z.string(),
  label: z.string(),
  address: z.string(),
  port: z.number(),
  /** What the probe speaks against this target; `tcp` (a bare connect) by default. (`tls-sni` is derived for edges only, never a custom-target choice.) */
  probeProtocol: z.enum(['tcp', 'tls', 'https']).default('tcp'),
  display: z.string(),
  enabled: z.boolean(),
  notes: z.string().nullable(),
  /** The CDN provider this is a reference site for (lib/edges/referenceSites.ts), or null. */
  referenceFor: EdgeProviderId.nullable().default(null),
  reachability: ProbeReachabilitySummary,
  updatedAt: iso,
});
export type ProbeTargetAdmin = z.infer<typeof ProbeTargetAdmin>;
export const ProbeTargetsResponse = z.object({ targets: z.array(ProbeTargetAdmin) });
export type ProbeTargetsResponse = z.infer<typeof ProbeTargetsResponse>;
export const ProbeTargetCreatedResponse = z.object({ id: z.string(), key: z.string() });

export const ProbeAuditResponse = z.object({ entries: z.array(AuditEntry) });
export type ProbeAuditResponse = z.infer<typeof ProbeAuditResponse>;

export const ProbeManyRequestedResponse = z.object({
  runIds: z.array(z.string()),
  skipped: z.array(z.string()),
});
export type ProbeManyRequestedResponse = z.infer<typeof ProbeManyRequestedResponse>;

// --- summary / endpoints / preview / config -------------------------------------------------------

export const RelayPoolEntry = z.object({
  poolIndex: z.number(),
  edgeId: z.string(),
  provider: EdgeProviderId.nullable(),
  managed: z.boolean(),
  addresses: EdgeAddresses,
  layer: EdgeLayer.default('l4'),
  listenerId: z.string().optional(),
  health: z.string(),
  status: z.string(),
  unreachableIn: z.array(z.string()),
  mixedIn: z.array(z.string()),
  /** The provider account and location it lives in (null: adopted by hand, or older rows). */
  accountId: z.string().nullable().default(null),
  locationId: z.string().nullable().default(null),
});
export const RelayPoolSummary = z.object({
  relay: OriginAdmin,
  pool: z.array(RelayPoolEntry),
  standbys: z.number(),
  draining: z.number(),
  needsOperator: z.number(),
  rotation: z
    .object({ id: z.string(), kind: z.string(), phase: z.string(), percent: z.number() })
    .nullable(),
});
export const EdgeSummary = z.object({
  counts: z.object({
    relays: z.number(),
    published: z.number(),
    suspected: z.number(),
    rotating: z.number(),
    quarantined: z.number(),
    unreachableEdges: z.number(),
    needsOperator: z.number(),
  }),
  relays: z.array(RelayPoolSummary),
  generatedAt: iso,
});
export type EdgeSummary = z.infer<typeof EdgeSummary>;

export const RelayPublishedEndpoint = z.object({
  poolIndex: z.number(),
  edgeId: z.string(),
  provider: z.string(),
  listenerKey: z.string(),
  templateHostRemark: z.string().nullable().default(null),
  protocol: ListenerProtocolId,
  streamTransport: ListenerStreamTransport,
  security: ListenerSecurity,
  port: z.number(),
  addresses: EdgeAddresses,
  layer: EdgeLayer.default('l4'),
  /** L7: the fronted hostname (address, SNI and Host header alike). */
  hostname: z.string().nullable().default(null),
  /** What the template Host must present: the SNI and the HTTP Host header (null = none / clear). */
  sni: z.string().nullable().default(null),
  hostHeader: z.string().nullable().default(null),
  /** Empty for a listener that presents no name; for an L7 edge the hostname is the only name. */
  activeNames: z.array(z.string()),
});
export type RelayPublishedEndpoint = z.infer<typeof RelayPublishedEndpoint>;
export const RelayEndpointsResponse = z.object({
  relaySlug: z.string(),
  epoch: z.number(),
  published: z.array(RelayPublishedEndpoint),
  /** An anonymous sample assignment (a fixed sample key), so the operator sees one rendering. */
  sample: z.object({
    primary: z.object({ edgeId: z.string(), sni: z.string().nullable() }).nullable(),
    backup: z.object({ edgeId: z.string(), sni: z.string().nullable() }).nullable(),
  }),
});
export type RelayEndpointsResponse = z.infer<typeof RelayEndpointsResponse>;

/** What a client must dial per listener (every origin kind; a manual origin lives off this). */
export const RelayConnectionPlanEntry = z.object({
  listenerKey: z.string(),
  address: z.string(),
  port: z.number(),
  sni: z.string().nullable(),
  host: z.string().nullable(),
});
/** The Hosts the OPERATOR must create/keep when hostMode is `operator`. */
export const RelayHostsPlan = z.object({
  mode: HostMode,
  hosts: z.array(
    RelayConnectionPlanEntry.extend({
      remark: z.string(),
      inbound: z.object({ configProfileUuid: z.string(), configProfileInboundUuid: z.string() }),
    }),
  ),
});
/** The CMS view of a relay's listeners + what is published for them. */
/**
 * Test block evidence on one origin (`GET relays/{id}/simulations`,
 * convex/edgeSimulations.ts): whether this deployment accepts it at all
 * (`EDGE_SIMULATOR_ALLOW`), the live ones and the last few that ended.
 */
export const EdgeSimulationsView = z.object({
  available: z.boolean(),
  live: z.array(
    z.object({
      id: z.string(),
      edgeId: z.string(),
      country: z.string(),
      reporters: z.number(),
      startedAt: iso,
      expiresAt: iso,
    }),
  ),
  recent: z
    .array(
      z.object({
        id: z.string(),
        edgeId: z.string(),
        country: z.string(),
        endReason: z.enum(['ended', 'expired', 'consumed', 'disabled']),
        endedAt: iso,
        rotationId: z.string().nullable(),
      }),
    )
    .default([]),
});
export type EdgeSimulationsView = z.infer<typeof EdgeSimulationsView>;
/** `POST edges/{id}/simulate-block`. */
export const EdgeSimulationStartedResponse = z.object({
  ok: z.boolean(),
  simulationId: z.string(),
});
/** `POST edges/{id}/simulate-block/end`. */
export const EdgeSimulationEndedResponse = z.object({ ok: z.boolean(), ended: z.number() });

export const RelayListenersResponse = z.object({
  listeners: z.array(RelayListenerAdmin),
  publishedEndpoints: z.array(RelayPublishedEndpoint),
  connectionPlan: z.array(RelayConnectionPlanEntry),
  hostsPlan: RelayHostsPlan,
});
export type RelayListenersResponse = z.infer<typeof RelayListenersResponse>;

/** Panel nodes the relay picker offers (inventory cache), with any relay already bound. */
export const RelayNodeCandidate = z.object({
  nodeUuid: z.string(),
  name: z.string(),
  address: z.string().nullable(),
  port: z.number().nullable(),
  countryCode: z.string().nullable(),
  online: z.boolean(),
  usersOnline: z.number(),
  relaySlug: z.string().nullable(),
  /** The origin is one an earlier guided setup left half set up: a new protect picks it up. */
  leftover: z.boolean(),
});
export type RelayNodeCandidate = z.infer<typeof RelayNodeCandidate>;
export const RelayNodeCandidatesResponse = z.object({
  fetchedAt: isoN,
  nodes: z.array(RelayNodeCandidate),
});
export type RelayNodeCandidatesResponse = z.infer<typeof RelayNodeCandidatesResponse>;

/**
 * `GET relays/inbound-candidates?backendServerId=&nodeUuid=`: the node's
 * inbounds mapped to listener candidates (docs/edges.md § "Listener
 * catalogue", discovery), with `originTransport` filled where the origin probe
 * succeeded and `layers` recomputed from it. Nothing is registered by this call.
 */
export const TransportCandidate = z.object({
  listenerSpec: ListenerSpec,
  /** The layers that can front the candidate, and why the others cannot (`LAYER_EXCLUSION_CODES`). */
  layers: z.object({
    layers: z.array(EdgeLayer),
    excluded: z.record(z.string(), z.string()).default({}),
  }),
  formats: z.object({ links: z.boolean(), singbox: z.boolean(), clash: z.boolean() }),
  needsName: z.boolean(),
  sourceTag: z.string(),
  originTransport: ListenerOriginTransport.nullable(),
  /** The origin probe's verdict (HTTP-transport candidates only); `reason` is a short code, never an address. */
  probe: z.object({ ok: z.boolean(), reason: z.string().nullable() }).nullable(),
});
export type TransportCandidate = z.infer<typeof TransportCandidate>;
export const InboundCandidatesResponse = z.object({
  node: z.object({ nodeUuid: z.string(), name: z.string(), address: z.string().nullable() }),
  originAddress: z.string(),
  /** The relay already registered on this node, when one exists. */
  relaySlug: z.string().nullable(),
  candidates: z.array(TransportCandidate),
  unsupported: z.array(
    z.object({
      tag: z.string(),
      reason: z.enum(INBOUND_UNSUPPORTED_CODES),
      detail: z.string().optional(),
    }),
  ),
  probedAt: iso,
});
export type InboundCandidatesResponse = z.infer<typeof InboundCandidatesResponse>;

/**
 * `GET …/relays/by-slug/{slug}`: an origin's MINIMAL projection (the setup's
 * Host plan reads it). No detector state, no rotation limits, no pool-wide
 * provider names. `lastRegisteredAt` is the stamp the retired node-role
 * registration left on older origins (null otherwise).
 */
export const RelayBySlugResponse = z.object({
  relay: z.object({
    id: z.string(),
    slug: z.string(),
    hostMode: HostMode,
    delivery: z.literal('edge-required'),
    enabled: z.boolean(),
    deleting: z.boolean(),
    publicationEpoch: z.number(),
    originAddress: z.string(),
    lastRegisteredAt: isoN,
  }),
  listeners: z.array(
    z.object({
      listenerKey: z.string(),
      protocol: ListenerProtocolId,
      streamTransport: ListenerStreamTransport,
      security: ListenerSecurity,
      transport: z.enum(['tcp', 'udp']),
      originPort: z.number(),
      layers: z.array(EdgeLayer),
      excluded: z.record(z.string(), z.string()).default({}),
      deployed: z.boolean(),
      retired: z.boolean(),
      templateHostRemark: z.string().nullable(),
    }),
  ),
  publishedEndpoints: z.array(
    z.object({
      listenerKey: z.string(),
      poolIndex: z.number(),
      layer: EdgeLayer.default('l4'),
      port: z.number(),
      addresses: EdgeAddresses,
      sni: z.string().nullable().default(null),
      hostHeader: z.string().nullable().default(null),
    }),
  ),
  connectionPlan: z.array(RelayConnectionPlanEntry),
  hostsPlan: RelayHostsPlan,
});
export type RelayBySlugResponse = z.infer<typeof RelayBySlugResponse>;

export const RENDER_CLIENT_FAMILY_IDS = [
  'singbox',
  'mihomo',
  'xray-links',
  'happ',
  'hiddify',
  'streisand',
  'v2rayng',
  'other',
] as const;
export const RenderClientFamily = z.enum(RENDER_CLIENT_FAMILY_IDS);
export type RenderClientFamily = z.infer<typeof RenderClientFamily>;

/**
 * Why an endpoint was picked "as a member in <country>", beyond its tier:
 * `meantFor`, its location is meant for that country; `latency`, while
 * latency ordering is on, the band of its whole path (member, address, node)
 * and the path in ms (null: no figure, it ranks with the nearest), `measured`
 * when the member's leg was timed from that country.
 */
export const EdgeRenderPreviewWhy = z.object({
  meantFor: z.boolean(),
  /** The endpoint is only for these countries (docs/edges.md "Addresses only for some countries"). */
  audience: z.array(z.string()).optional(),
  latency: z
    .object({
      band: z.enum(['near', 'medium', 'far']),
      ms: z.number().nullable(),
      measured: z.boolean(),
    })
    .nullable()
    .optional(),
});
export type EdgeRenderPreviewWhy = z.infer<typeof EdgeRenderPreviewWhy>;

export const EdgeRenderPreviewResponse = z.object({
  family: RenderClientFamily,
  format: z.enum(['links', 'singbox-json', 'clash-yaml']),
  input: z.string(),
  body: z.string(),
  applied: z.boolean(),
  reason: z.string().nullable(),
  emitted: z.number(),
  /** The edge-required verdict this render would get on the fronted route. */
  delivery: z
    .discriminatedUnion('kind', [
      z.object({ kind: z.literal('serve') }),
      z.object({ kind: z.literal('unavailable'), reason: z.string() }),
    ])
    .optional(),
  /**
   * The names members' apps list for the body (docs/edges.md "Names in apps"):
   * its entries and its groups, in body order. Empty when it is not served.
   */
  names: z
    .object({ entries: z.array(z.string()), groups: z.array(z.string()) })
    .default({ entries: [], groups: [] }),
  /** Per listener, whether its template entry resolved in the preview body. */
  listeners: z
    .array(
      z.object({ listenerKey: z.string(), matched: z.boolean(), reason: z.string().optional() }),
    )
    .default([]),
  /** "As a member in <country>": the country rendered for (null = no country). */
  country: z.string().nullable().optional(),
  /** Addresses were ordered by that country (delivery by country is on). */
  steered: z.boolean().optional(),
  /** The tier each endpoint came from there: 0 works there, 1 not known, 2 blocked there. */
  primaryTier: z.number().nullable().optional(),
  backupTier: z.number().nullable().optional(),
  /**
   * Why each endpoint was picked there beyond its tier (null: no country, or no
   * such endpoint): `meantFor`, its location is meant for that country.
   */
  primaryWhy: EdgeRenderPreviewWhy.nullable().optional(),
  backupWhy: EdgeRenderPreviewWhy.nullable().optional(),
});
export type EdgeRenderPreviewResponse = z.infer<typeof EdgeRenderPreviewResponse>;

export const ClientRenderRule = z
  .object({
    enabled: z.boolean(),
    autoGroup: z.boolean(),
    includeBackup: z.boolean(),
    ipv6Mode: z.enum(['inherit', 'off', 'auto-group-only', 'both']),
    order: z.enum(['primary-first', 'backup-first']),
    maxEntries: z.number(),
    dropTemplateEntries: z.boolean(),
    // Which entry a family gets where a connection has an encrypted twin.
    encryption: z.enum(['prefer', 'only', 'plain']),
  })
  .passthrough();
export type ClientRenderRule = z.infer<typeof ClientRenderRule>;

/** The relay config namespace as the admin sees it (server-sanitized; nested passthrough
 *  so a newer backend can add knobs without breaking an older SPA). */
export const EdgeConfigView = z.object({
  config: z
    .object({
      enabled: z.boolean(),
      autoRotate: z.boolean(),
      desiredPublishedDefault: z.number(),
      standbyPerRelay: z.number(),
      standbyPerListener: z.number().default(0),
      drainMinutes: z.number(),
      burnedDrainMinutes: z.number(),
      updateIntervalHours: z.number().default(1),
      sniDrainMinutes: z.number(),
      cooldownMinutes: z.number(),
      maxRotationsPerRelayPerDay: z.number(),
      maxConcurrentRotations: z.number(),
      autoPublishStandby: z.boolean(),
      autoProvisionToDesired: z.boolean(),
      requireProviderHealth: z.boolean(),
      refreshMirrorsAfterFlip: z.boolean(),
      detect: z.record(z.string(), z.unknown()),
      /** FCP's own client check confirms and replaces (absent from an older server: off). */
      clientCheck: z.object({ enabled: z.boolean() }).default({ enabled: false }),
      replacement: z
        .object({ reblockHours: z.number(), freshBlockHours: z.number().default(24) })
        .default({ reblockHours: 24, freshBlockHours: 24 }),
      /** Drained L7 fronts kept up for apps that have not refreshed (absent from an older server: the defaults). */
      drainHold: z
        .object({ enabled: z.boolean(), maxDays: z.number(), releaseAtKeys: z.number() })
        .default({ enabled: true, maxDays: 30, releaseAtKeys: 10 }),
      /** Address lanes (absent from an older server: the defaults). */
      trust: z
        .object({
          promoteAfterDays: z.number(),
          windowDays: z.number().default(7),
          firstWaveHours: z.number().default(24),
          maxFreshHolders: z.number().default(50),
          strikeSpacingHours: z.number().default(24),
          strikesToSuspect: z.number().default(3),
          strikeDays: z.number().default(30),
        })
        .default({
          promoteAfterDays: 14,
          windowDays: 7,
          firstWaveHours: 24,
          maxFreshHolders: 50,
          strikeSpacingHours: 24,
          strikesToSuspect: 3,
          strikeDays: 30,
        }),
      lanes: z
        .object({ openReplacesPerDay: z.number(), openReplacesPerFleetDay: z.number() })
        .default({ openReplacesPerDay: 1, openReplacesPerFleetDay: 10 }),
      /** Names for load balancer addresses (absent from an older server: off). */
      names: z
        .object({
          enabled: z.boolean(),
          zones: z.array(z.string()),
          moveQuietDays: z.number(),
        })
        .default({ enabled: false, zones: [], moveQuietDays: 30 }),
      render: z
        .object({
          enabled: z.boolean(),
          namesPerEndpoint: z.number().default(3),
          backupNames: z.number().default(1),
          ipv6Mode: z.enum(['off', 'auto-group-only', 'both']),
          preferDistinctProviders: z.boolean(),
          clients: z.record(z.string(), ClientRenderRule),
        })
        .passthrough(),
      probe: z
        .object({
          enabled: z.boolean(),
          sources: z.object({
            globalping: z.boolean(),
            checkhost: z.boolean(),
            ripeatlas: z.boolean(),
            internal: z.boolean(),
          }),
          countries: z.array(z.string()),
          intervalMinutes: z.number(),
          suspectedIntervalMinutes: z.number(),
          perCountryLimit: z.number(),
          hourlyBudget: z.number(),
          agreementVantages: z.number(),
          networks: z.enum(['home', 'home_first', 'any']),
        })
        .passthrough(),
    })
    .passthrough(),
  secrets: z.object({ globalpingToken: z.boolean(), ripeAtlasKey: z.boolean() }),
  families: z.array(z.string()),
  /** Per integer / ratio knob (flat path, e.g. `detect.windowMinutes`): the bounds the server clamps to. */
  bounds: z.record(z.string(), z.object({ min: z.number(), max: z.number() })).default({}),
  /** The compiled defaults (same flat paths), for the reset-to-default affordance. */
  defaults: z.record(z.string(), z.unknown()).default({}),
  /**
   * The zones a name for an address can go in: every zone location of a DNS
   * account (`names.zones` holds the chosen ids). Absent from an older server.
   */
  nameZones: z
    .array(z.object({ id: z.string(), zone: z.string(), account: z.string() }))
    .default([]),
  /** The censored-country list's codes (a country's own replacement budget). Absent from an older server. */
  censoredCountries: z.array(z.string()).default([]),
});
export type EdgeConfigView = z.infer<typeof EdgeConfigView>;

export const EdgeConfigPatchResponse = z.object({
  changedKeys: z.array(z.string()),
  /** `edge.<code>` notices about what was saved (SETTINGS_WARNING_CODES); never a refusal. */
  warnings: z.array(z.string()).default([]),
});

// --- small responses -------------------------------------------------------------------------------

/**
 * `{ ok }` plus whatever the mutation adds. `ok:false` with a 200 is a refusal
 * the mutation chose not to throw (e.g. retry-destroy on a published edge, which
 * adds `code`); the CMS must read `ok` and surface `code`, never assume success.
 */
export const EdgeOkResponse = z
  .object({
    ok: z.boolean(),
    code: z.string().optional(),
    /** `edge.<code>` notices about what was saved (e.g. an origin's short drain). */
    warnings: z.array(z.string()).optional(),
  })
  .passthrough();
/** Seed the compiled adapter defaults as template rows (`POST templates/ensure-defaults`). */
export const EdgeTemplatesSeedResponse = z.object({ created: z.number().int() });
export const EdgeIdResponse = z.object({ id: z.string() }).passthrough();
export const EdgeRotationStartedResponse = z.object({ rotationId: z.string() });
export const EdgeAdoptResponse = z.object({
  edgeId: z.string(),
  poolIndex: z.number().nullable(),
  /**
   * Why the import was NOT published (an L7 front is never published without a
   * current end-to-end proof: `front_unqualified`). The edge exists either way.
   */
  code: z.string().nullable().default(null),
});
export const ProbeRequestedResponse = z.object({ runIds: z.array(z.string()) });
export const RelayListenerUpsertResponse = z.object({
  id: z.string(),
  created: z.boolean(),
  changed: z.boolean(),
  templateHostRemark: z.string().nullable(),
});

// --- operator endpoints (guided setup, preflight, attention, quarantine, timeline, usage) ------------

export const SetupStepId = z.enum(SETUP_STEP_IDS);
export type SetupStepId = z.infer<typeof SetupStepId>;
export const SetupStepStatus = z.enum(SETUP_STEP_STATUSES);
export type SetupStepStatus = z.infer<typeof SetupStepStatus>;

/** One reason a step is not done. `subject` names the thing (slug, account name, listener key); `detail` is a short server hint. */
export const SetupBlocker = z.object({
  code: z.string(),
  subject: z.string().nullable().default(null),
  detail: z.string().nullable().default(null),
});
export type SetupBlocker = z.infer<typeof SetupBlocker>;

export const SetupStep = z.object({
  id: SetupStepId,
  status: SetupStepStatus,
  blockers: z.array(SetupBlocker),
  warnings: z.array(SetupBlocker).default([]),
  /** Small facts the step body renders (counts, names, flags). Never secrets, never addresses of a deployment. */
  facts: z.record(z.string(), z.unknown()).default({}),
});
export type SetupStep = z.infer<typeof SetupStep>;

/** What the wizard has selected so far (server-derived: the relay's own rows, or the best candidate). */
export const SetupContext = z.object({
  relaySlug: z.string().nullable(),
  relayId: z.string().nullable(),
  originKind: z.enum(['panel-node', 'backend-server', 'manual']).nullable(),
  backendServerId: z.string().nullable(),
  accountId: z.string().nullable(),
  templateId: z.string().nullable(),
  listenerKey: z.string().nullable(),
  edgeId: z.string().nullable(),
});
export type SetupContext = z.infer<typeof SetupContext>;

/** A relay the wizard could resume (fleet scope). */
export const SetupResumeEntry = z.object({
  relaySlug: z.string(),
  relayId: z.string(),
  currentStep: SetupStepId.nullable(),
  complete: z.boolean(),
});

/**
 * What members of one origin get right now, judged by the server
 * (`convex/lib/edges/originStatus.ts`): `manual` (a manual origin serves no
 * subscription), `direct` (no delivery binding yet: members get the node's own
 * address), `serving` (edges only), `degraded` (serving, but a sample
 * subscription did not render cleanly; only the per-origin setup status can
 * tell), `dark` (bound, and nothing can be served). `code` names the reason
 * (`empty_pool`, `relay_disabled`, `render_disabled`, a render reason).
 */
export const ORIGIN_DELIVERY_KINDS = ['manual', 'direct', 'serving', 'degraded', 'dark'] as const;
export const OriginDelivery = z.object({
  kind: z.enum(ORIGIN_DELIVERY_KINDS),
  code: z.string().nullable(),
});
export type OriginDelivery = z.infer<typeof OriginDelivery>;

/**
 * `GET setup-status[?relay=<slug>]` / `POST setup-status { draft }`: the guided
 * setup judged for ONE relay (or a draft before the relay exists). Without a
 * relay it is the fleet aggregation: the overview checklist plus relays with an
 * incomplete setup to resume.
 */
export const SetupStatusResponse = z.object({
  scope: z.enum(['relay', 'draft', 'fleet']),
  steps: z.array(SetupStep),
  /** The first step that is not done or skipped (null = complete). */
  currentStep: SetupStepId.nullable(),
  complete: z.boolean(),
  context: SetupContext,
  resume: z.array(SetupResumeEntry).default([]),
  /**
   * Relay scope: what members get (the same judgement as the attention
   * response's `origins[].status.delivery`, plus `degraded` from the sample
   * render this view computes). Null for draft and fleet scope.
   */
  delivery: OriginDelivery.nullable().default(null),
  generatedAt: iso,
});
export type SetupStatusResponse = z.infer<typeof SetupStatusResponse>;

/** The draft the wizard posts before the relay row exists (steps 1 to 3 judge layer compatibility against it). */
export const SetupDraft = z.object({
  origin: RelayWireOrigin.nullable(),
  listeners: z
    .array(
      z.object({
        protocol: ListenerProtocolId,
        streamTransport: ListenerStreamTransport,
        security: ListenerSecurity,
        originPort: z.number().int().optional(),
        originTransport: ListenerOriginTransport.optional(),
        tlsNames: z.array(z.string()).optional(),
      }),
    )
    .default([]),
});
export type SetupDraft = z.infer<typeof SetupDraft>;

export const PreflightKind = z.enum(PREFLIGHT_KINDS);
export type PreflightKind = z.infer<typeof PreflightKind>;

/** `POST relays/{id}/preflight`: a dry run of the operation it names (writes nothing). */
export const PreflightRequest = z.object({
  kind: PreflightKind,
  edgeId: z.string().optional(),
  listenerKey: z.string().optional(),
  accountId: z.string().optional(),
  /** An explicit location (its account implied); the account's default location otherwise. */
  locationId: z.string().optional(),
  /** `replace`: an explicit spare (that one or nothing). */
  spareEdgeId: z.string().optional(),
  templateId: z.string().optional(),
  /** `provision` only: false checks an unpublished spare, as `provision {publish: false}` starts it. */
  publish: z.boolean().optional(),
  trigger: z.enum(['manual', 'detector', 'api', 'reconcile']).optional(),
});
export type PreflightRequest = z.infer<typeof PreflightRequest>;

export const PreflightIssue = z.object({
  code: z.string(),
  detail: z.string().nullable().default(null),
});
export const PreflightResponse = z.object({
  ok: z.boolean(),
  blockers: z.array(PreflightIssue),
  warnings: z.array(PreflightIssue),
  /** What the machine would pick (null when blocked before selection, or when the kind needs no pick). */
  wouldSelect: z
    .object({
      listenerKey: z.string().nullable(),
      standbyEdgeId: z.string().nullable(),
      accountId: z.string().nullable(),
      accountName: z.string().nullable(),
      locationId: z.string().nullable().default(null),
      locationLabel: z.string().nullable().default(null),
      provider: EdgeProviderId.nullable(),
      layer: EdgeLayer.nullable(),
      templateId: z.string().nullable(),
      /**
       * `provision` of a new address: whether putting it in use once it is tested would get it
       * a pool slot as the pool stands now (false: it would stay a spare, the free slots are
       * held for what the node still lacks). Null when not asked.
       */
      takesSlot: z.boolean().nullable().default(null),
    })
    .nullable(),
});
export type PreflightResponse = z.infer<typeof PreflightResponse>;

/** `POST relays/{id}/test-provision`: the explicit bootstrap provision (a tested but unqualified account is allowed). */
export const TestProvisionRequest = z.object({
  /** The account (its default location), or `locationId` (its account implied). */
  accountId: z.string().optional(),
  locationId: z.string().optional(),
  listenerKey: z.string(),
  templateId: z.string().optional(),
});
export type TestProvisionRequest = z.infer<typeof TestProvisionRequest>;

/** `POST automation {on}`: the keys the switch wrote (`edge.*` appSettings keys). */
export const EdgeAutomationResponse = z.object({
  on: z.boolean(),
  changedKeys: z.array(z.string()),
});
export type EdgeAutomationResponse = z.infer<typeof EdgeAutomationResponse>;

/** `GET relays/{id}/edge-pick`: the origin's address pick and what switching would move. */
export const EdgePickView = z.object({
  relaySlug: z.string(),
  edgePick: z.literal('hrw1').nullable(),
  published: z.number(),
  switchTo: z.literal('hrw1').nullable(),
  /** Synthetic seats sampled, and how many of them are handed at least one different address. */
  sampled: z.number(),
  moved: z.number(),
  /** Client families render with and without a backup: `moved` is the larger share. */
  upTo: z.boolean().default(false),
});
export type EdgePickView = z.infer<typeof EdgePickView>;

/** `GET relays/{id}/lanes`: the targets and, per transport, what each lane holds. */
export const LanesView = z.object({
  relaySlug: z.string(),
  edgePick: z.literal('hrw1').nullable(),
  lanes: z.object({ open: z.number(), trusted: z.number() }).nullable(),
  since: isoN,
  transports: z.array(
    z.object({
      listenerId: z.string(),
      listenerKey: z.string(),
      open: z.number(),
      trusted: z.number(),
      openExcess: z.number(),
      trustedDeficit: z.number(),
      openDeficit: z.number(),
    }),
  ),
  openReplacesToday: z.number(),
  openReplacesPerDay: z.number(),
});
export type LanesView = z.infer<typeof LanesView>;

/** `GET trust`: address suspicion as counts only (docs/edges.md "Address enumeration"). */
export const TrustSummary = z.object({
  suspected: z.number(),
  withStrikes: z.number(),
  strikesToday: z.number(),
  demotionsToday: z.number(),
  since: isoN,
});
export type TrustSummary = z.infer<typeof TrustSummary>;

/** `POST relays/{id}/lanes`. */
export const LanesResponse = z.object({
  ok: z.literal(true),
  lanes: z.object({ open: z.number(), trusted: z.number() }).nullable(),
  tainted: z.number(),
});
export type LanesResponse = z.infer<typeof LanesResponse>;

/** `POST relays/{id}/edge-pick`. */
export const EdgePickResponse = z.object({
  ok: z.literal(true),
  changed: z.boolean(),
  edgePick: z.literal('hrw1').nullable(),
});
export type EdgePickResponse = z.infer<typeof EdgePickResponse>;

/** `POST relays/{id}/rebalance`: the duplicate that went back to standby. */
export const RelayRebalanceResponse = z.object({
  ok: z.literal(true),
  edgeId: z.string(),
  poolIndex: z.number().nullable(),
  epoch: z.number(),
});
export type RelayRebalanceResponse = z.infer<typeof RelayRebalanceResponse>;

export const AttentionKind = z.enum(ATTENTION_KINDS);
export const AttentionSeverity = z.enum(ATTENTION_SEVERITIES);
export const AttentionAction = z.enum(ATTENTION_ACTIONS);
export const AttentionItem = z.object({
  /** Stable per item: `<kind>:<subject id>`, for dismiss-free rendering keys. */
  id: z.string(),
  kind: AttentionKind,
  severity: AttentionSeverity,
  relaySlug: z.string().nullable(),
  relayId: z.string().nullable(),
  edgeId: z.string().nullable().default(null),
  listenerKey: z.string().nullable().default(null),
  /** The backend transport the listener is (its inbound tag); null: not a backend transport. */
  listenerTag: z.string().nullable().default(null),
  accountId: z.string().nullable().default(null),
  rotationId: z.string().nullable().default(null),
  /** A short code the CMS maps to words (a veto, a failure code, a Host state); never free text from a provider. */
  code: z.string().nullable().default(null),
  /**
   * Small facts for the row. Keys per kind (all optional; the CMS renders only these):
   * `pool_below_desired` published, desired, standbys (code `pool_reserved`: the spare it
   * names would stay a spare, its free slots are held for what the node still lacks) ·
   * `members_dark` published ·
   * `host_unresolved` op (create|delete|null), attempts · `rotation_failed` kind, phase, spare (a provision not meant
   * for use, no setup run's), answer (the provider's redacted words during that run) ·
   * `block_suspected` score, hintLevel, countries[], heldBack (FCP would replace it but for a
   * hold: the operator alert) · `edge_unreachable` countries[] ·
   * `needs_operator` provider, layer · `account_untested` / `account_unqualified` name, provider ·
   * `list_address_left` list (its label), country, addressFamily (v4|v6) ·
   * `location_short` name (the account), location, wanted (its count), inUse (the fewest
   * in use of a transport there), count (transports short), countries[] (when the count is
   * some countries' own addresses, `relays.providerSet[].audiences`).
   */
  facts: z.record(z.string(), z.unknown()).default({}),
  action: AttentionAction,
  since: isoN.default(null),
});
export type AttentionItem = z.infer<typeof AttentionItem>;

/** The kinds of one origin's status, most urgent judged first (the CMS words each). */
export const ORIGIN_STATUS_KINDS = [
  'protected',
  'setting-up',
  'needs-you',
  'not-live',
  'removing',
  'paused',
  'off',
  'unprotected',
] as const;
export const STATUS_DOTS = ['green', 'amber', 'red', 'blue', 'grey'] as const;
export type StatusDot = (typeof STATUS_DOTS)[number];

/**
 * One origin's status: the ONE judgement every page reads (the Edges home, the
 * node page, All origins, the Servers node page). Codes and counts only; the
 * CMS turns them into a sentence.
 */
export const OriginStatus = z.object({
  kind: z.enum(ORIGIN_STATUS_KINDS),
  dot: z.enum(STATUS_DOTS),
  /**
   * Why, when it is not plain `protected`: a setup run's need code
   * (`node_not_approved`, `try_it`, ...) for a run that waits on the operator,
   * the attention kind behind `needs-you`, `offline` for offline addresses,
   * `restore` / `deleting` for `removing`.
   */
  code: z.string().nullable(),
  /** The live guided setup run of the origin, if any. */
  runId: z.string().nullable(),
  runKind: z.enum(['protect', 'reprotect']).nullable(),
  /** The plain step (1..4) of that run. */
  step: z.number().nullable(),
  published: z.number(),
  /** Active unpublished edges (spares). */
  standbys: z.number(),
  /** Published edges whose provider health is `offline`. */
  offline: z.number(),
  /** The worst health of the published edges (null when nothing is published). */
  worstHealth: z.string().nullable(),
  /** The layers of the published pool, L4 first. */
  layers: z.array(EdgeLayer),
  /** At least one attention item names this origin. */
  attention: z.boolean(),
  delivery: OriginDelivery,
  /** The origin's newest guided setup run when it failed (no run is live): its sheet has Try again. */
  failedRunId: z.string().nullable(),
  /** The enrolled node is fronted: its connection mode gives members no direct address. */
  fronted: z.boolean(),
});
export type OriginStatus = z.infer<typeof OriginStatus>;

export const OriginStatusRow = z.object({
  relayId: z.string(),
  relaySlug: z.string(),
  status: OriginStatus,
});
export type OriginStatusRow = z.infer<typeof OriginStatusRow>;

/**
 * The fleet in one judgement: what matters most, then the count of origins
 * in that state (`count`), of all origins (`total`) and of protected ones.
 */
export const FLEET_STATUS_KINDS = [
  'empty',
  'needs-you',
  'setting-up',
  'not-live',
  'protected',
  'partial',
] as const;
export const FleetStatus = z.object({
  kind: z.enum(FLEET_STATUS_KINDS),
  dot: z.enum(STATUS_DOTS),
  count: z.number(),
  total: z.number(),
  protected: z.number(),
});
export type FleetStatus = z.infer<typeof FleetStatus>;

export const AttentionResponse = z.object({
  items: z.array(AttentionItem),
  /** One status per origin (deleting origins included), in slug order. */
  origins: z.array(OriginStatusRow).default([]),
  fleet: FleetStatus.nullable().default(null),
  generatedAt: iso,
});
export type AttentionResponse = z.infer<typeof AttentionResponse>;

/** A client-facing Host as a tuple (what the panel serves for a listener). */
export const HostTuple = z.object({
  address: z.string(),
  port: z.number(),
  sni: z.string().nullable(),
  host: z.string().nullable(),
});
export type HostTuple = z.infer<typeof HostTuple>;

/**
 * `GET relays/{id}/quarantine` (+ `POST …/quarantine/inspect` for the live
 * column): both recorded bindings as Host tuples and, per listener, the Host
 * the panel serves right now and which binding it matches.
 */
export const QuarantineView = z.object({
  quarantine: z.object({ rotationId: z.string(), since: iso, reason: z.string() }).nullable(),
  rotation: EdgeRotationAdmin.nullable(),
  listeners: z.array(
    z.object({
      listenerKey: z.string(),
      remark: z.string().nullable(),
      /** The binding the rotation replaced (rollback target). */
      previous: HostTuple.extend({ edgeId: z.string().nullable() }).nullable(),
      /** The binding the rotation wrote (or meant to write). */
      current: HostTuple.extend({ edgeId: z.string().nullable() }).nullable(),
      /** What the panel serves for this listener's remark; null until inspected or when absent. */
      live: HostTuple.extend({ uuid: z.string() }).nullable(),
      match: z.enum(['previous', 'current', 'neither', 'absent', 'unknown']),
    }),
  ),
  /** Hosts the panel serves under this relay's remarks that no listener claims (duplicates, legacy variants). */
  extraHosts: z.array(HostTuple.extend({ uuid: z.string(), remark: z.string() })).default([]),
  inspectedAt: isoN.default(null),
});
export type QuarantineView = z.infer<typeof QuarantineView>;

/** One merged timeline row: an audit row and which subject it came from. */
export const TimelineEntry = AuditEntry.extend({
  /** Which row the entry came from (for the icon and the link). */
  subject: z.enum(['relay', 'edge', 'rotation', 'probe', 'listener', 'other']),
});
export type TimelineEntry = z.infer<typeof TimelineEntry>;

/** `GET relays/{id}/timeline`: merged audit rows (relay, non-destroyed edges, rotations, probe verdicts), newest first. */
export const TimelineResponse = z.object({
  entries: z.array(TimelineEntry),
  /** More rows exist beyond the cap. */
  truncated: z.boolean().default(false),
});
export type TimelineResponse = z.infer<typeof TimelineResponse>;

const RotationTrigger = z.enum(['manual', 'detector', 'api', 'reconcile']);

/**
 * `GET relays/{id}/timeline/{auditId}`: one timeline row with what it was
 * about (the node page's Activity details). 404 when the row is not this origin's.
 * The payload is the stored one, already cut to the action's audit allowlist.
 */
export const TimelineEventDetail = z.object({
  entry: TimelineEntry,
  actor: z.object({
    /** The admin who did it, or who started its run; null for FCP's own work. */
    adminName: z.string().nullable(),
    /** What started it: the row's own `trigger`, else its run's; null when neither names one. */
    trigger: RotationTrigger.nullable(),
  }),
  /** The run the row belongs to (its target or its payload's `rotationId`). */
  rotation: z
    .object({
      id: z.string(),
      kind: z.enum(['provision', 'publish', 'replace']),
      trigger: RotationTrigger,
      phase: z.string(),
      terminal: z.boolean(),
      outcome: z.string().nullable(),
      reason: z.string().nullable(),
      burn: z.boolean(),
      /** Host entries the run planned to re-point. */
      hostsPlanned: z.number(),
      startedAt: iso,
      finishedAt: isoN,
    })
    .nullable(),
  /** The addresses it names: `subject` (acted on), `from` (replaced), `to` (put in). */
  edges: z.array(
    z.object({
      id: z.string(),
      role: z.enum(['subject', 'from', 'to']),
      name: z.string(),
      addresses: z.object({
        v4: z.string().nullable(),
        v6: z.string().nullable(),
        hostname: z.string().nullable(),
      }),
      layer: z.enum(['l4', 'l7']),
      status: z.string(),
      provider: z.string().nullable(),
    }),
  ),
  /** The transport it names (or its run's); null when none. */
  listener: z
    .object({
      id: z.string(),
      listenerKey: z.string(),
      protocol: ListenerProtocolId,
      streamTransport: ListenerStreamTransport,
      security: ListenerSecurity,
      originPort: z.number(),
      retired: z.boolean(),
    })
    .nullable(),
  /** The run's other rows, or (with no run) the address's recent rows; oldest first. */
  related: z.array(TimelineEntry),
  relatedBy: z.enum(['rotation', 'edge']).nullable(),
  /** More related rows exist than were read. */
  relatedTruncated: z.boolean(),
});
export type TimelineEventDetail = z.infer<typeof TimelineEventDetail>;

/** `GET providers/usage`: capacity and budget per account, desired vs published per relay. */
export const ProvidersUsageResponse = z.object({
  accounts: z.array(
    z.object({
      id: z.string(),
      name: z.string(),
      provider: EdgeProviderId,
      layer: EdgeLayer,
      enabled: z.boolean(),
      qualified: z.boolean(),
      tested: z.boolean(),
      fake: z.boolean().default(false),
      liveEdges: z.number(),
      maxLiveEdges: z.number(),
      allocationsToday: z.number(),
      dailyAllocationBudget: z.number(),
      published: z.number(),
      standby: z.number(),
      draining: z.number(),
      /** Per location: its live edges against its own cap, and its trust. */
      locations: z
        .array(
          z.object({
            id: z.string(),
            label: z.string(),
            placeKey: z.string(),
            enabled: z.boolean(),
            qualified: z.boolean(),
            liveEdges: z.number(),
            maxLiveEdges: z.number().nullable(),
            /** The account's in use / spare / retiring split, per location (same rule as the account's). */
            published: z.number().default(0),
            standby: z.number().default(0),
            draining: z.number().default(0),
          }),
        )
        .default([]),
    }),
  ),
  relays: z.array(
    z.object({
      id: z.string(),
      slug: z.string(),
      desiredPublished: z.number(),
      published: z.number(),
      standby: z.number(),
      draining: z.number(),
      /** Edges the reconcile cron would provision if `autoProvisionToDesired` were on. */
      plannedIfAutoProvision: z.number(),
    }),
  ),
  totals: z.object({
    liveEdges: z.number(),
    published: z.number(),
    standby: z.number(),
    draining: z.number(),
    plannedIfAutoProvision: z.number(),
  }),
  generatedAt: iso,
});
export type ProvidersUsageResponse = z.infer<typeof ProvidersUsageResponse>;

/** `POST relays/{id}/listeners/{key}/adopt-host { hostUuid }`: take over an operator-created Host. */
export const AdoptHostRequest = z.object({ hostUuid: z.string() });
export const AdoptHostResponse = z.object({
  ok: z.boolean(),
  listenerKey: z.string(),
  host: z.object({ uuid: z.string(), ownership: z.literal('adopted') }),
});
export type AdoptHostResponse = z.infer<typeof AdoptHostResponse>;

/** `POST relays/{id}/resolve-quarantine { keep, reason? }` (the reason is audited, never free-form provider text). */
export const ResolveQuarantineRequest = z.object({
  keep: z.enum(['current', 'previous']),
  reason: z.string().max(200).optional(),
});

/** `GET edges/delivery-bindings`: bindings without a live relay (a `keep-dark` left behind, to release). */
export const DeliveryBindingAdmin = z.object({
  id: z.string(),
  backendServerId: z.string(),
  nodeName: z.string().nullable(),
  relaySlug: z.string(),
  /** True when a relay row still claims this binding. */
  relayPresent: z.boolean(),
  policyVersion: z.number(),
  state: z.enum(['active', 'released']),
  updatedAt: iso,
});
export const DeliveryBindingsResponse = z.object({ bindings: z.array(DeliveryBindingAdmin) });
export type DeliveryBindingAdmin = z.infer<typeof DeliveryBindingAdmin>;

// --- guided setup runs (Autopilot) ------------------------------------------------------------------

export const SetupRunStage = z.enum(SETUP_RUN_STAGES);
export const SetupRunState = z.enum(SETUP_RUN_STATES);
export type SetupRunStage = z.infer<typeof SetupRunStage>;
export type SetupRunState = z.infer<typeof SetupRunState>;

/** One discovered inbound in the plan: frontable ones become the required listeners. */
export const SetupPlanInbound = z.object({
  listenerKey: z.string(),
  sourceTag: z.string(),
  listenerSpec: z.unknown().nullable(),
  layers: z.array(EdgeLayer),
  frontable: z.boolean(),
  formats: z.object({ links: z.boolean(), singbox: z.boolean(), clash: z.boolean() }),
  needsName: z.boolean(),
  /** An `INBOUND_UNSUPPORTED_CODES` reason, `needs_names`, or a layer exclusion. */
  reason: z.string().optional(),
  detail: z.string().optional(),
  /** The origin probe got no answer for this HTTP transport (a short reason): L4-only until asked again. */
  probeFailed: z.string().optional(),
  /** No test link could be made for a load balancer address of it (`test_link_unavailable`). */
  noTestLink: z.boolean().optional(),
  /** The clients this REALITY transport refuses (`reality_refuses_clients`, a warning). */
  refusesClients: RealityClientRefusal.optional(),
  /**
   * The network its server-name family is on (docs/edges.md "Networks"): only
   * a location on it may front the transport.
   */
  networkId: z.string().optional(),
});
export const SetupPlanDirectHost = z.object({
  uuid: z.string(),
  remark: z.string(),
  inboundUuid: z.string(),
  /** Its inbound is frontable in every format (hidden without consent); else the operator consents by uuid. */
  covered: z.boolean(),
});
/** One location of an account the plan offers (an untrusted one is offered: its first tested address trusts it). */
export const SetupPlanLocation = z.object({
  id: z.string(),
  label: z.string(),
  placeKey: z.string(),
  isDefault: z.boolean(),
  qualified: z.boolean(),
  compatible: z.boolean(),
  /** `SETUP_ACCOUNT_REASONS` codes. */
  reasons: z.array(z.string()),
  /**
   * Why a front on the account's default certificate gets none here (a
   * `SETUP_ACCOUNT_REASONS` code: CAA, the zone's wildcard). The location stays
   * pickable: a node may choose another certificate under its Options.
   */
  certificateRefusal: z.string().nullable().default(null),
  /** The network its addresses come from, when known (docs/edges.md "Networks"). */
  networkId: z.string().nullable().default(null),
});
export type SetupPlanLocation = z.infer<typeof SetupPlanLocation>;
export const SetupPlanAccount = z.object({
  id: z.string(),
  name: z.string(),
  provider: EdgeProviderId,
  layer: EdgeLayer,
  compatible: z.boolean(),
  /** `SETUP_ACCOUNT_REASONS` codes. */
  reasons: z.array(z.string()),
  /** Where the run would create its addresses. */
  locations: z.array(SetupPlanLocation).default([]),
  /** The required transports it can front (a pick of a set need not carry them all). */
  carries: z.array(z.string()).default([]),
  /**
   * Regions its key reaches that are no location yet: picking one creates it (load balancers),
   * in the project it was listed in (`project`, where the provider has projects).
   */
  regions: z
    .array(z.object({ id: z.string(), label: z.string(), project: z.string().optional() }))
    .default([]),
  /** Its fronts send the node its own name as Host (a carried transport answers only to it). */
  originHost: z.boolean().default(false),
});

/** `GET relays/{id}/providers`: the node's provider set as its Providers card shows it. */
export const ProviderSetView = z.object({
  /** False: no set recorded (any trusted location; the picks shown are implied). */
  hasSet: z.boolean(),
  /** A WebSocket node: CDN locations only, a load balancer never fronts it (an older one is left unused). */
  websocketNode: z.boolean().default(false),
  picks: z.array(
    z.object({
      locationId: z.string(),
      accountId: z.string(),
      accountName: z.string(),
      provider: z.string(),
      label: z.string(),
      /** Switched on, its account enabled and tested. */
      usable: z.boolean(),
      qualified: z.boolean(),
      inUse: z.number(),
      spare: z.number(),
      /** A burn here: automatic work keeps away until then. */
      coolingUntil: iso.nullable(),
      /** The provider refused to create one of this node's addresses here: automatic work keeps away until then. */
      refusedUntil: iso.nullable().default(null),
      addedAt: iso,
      /** The provider options its addresses are built with (null: from before options). */
      options: z.record(z.string(), z.unknown()).nullable().default(null),
      /**
       * Addresses per transport asked for here (docs/edges.md "Addresses per
       * location"); null: at least one address of any transport.
       */
      want: z.number().nullable().default(null),
      /** The node's transports this location carries (what a count counts). */
      carries: z.array(z.string()).default([]),
    }),
  ),
  /**
   * Locations holding an address of this node (in use or spare) that are not in
   * its set: the set changes only when a run goes live, so a re-protect that
   * failed leaves its new spare outside it.
   */
  outside: z
    .array(
      z.object({
        locationId: z.string(),
        accountId: z.string(),
        accountName: z.string(),
        provider: z.string(),
        label: z.string(),
        qualified: z.boolean(),
        inUse: z.number(),
        spare: z.number(),
      }),
    )
    .default([]),
  /** Transports with no backup in another failure domain. */
  reduced: z.array(z.object({ listenerKey: z.string(), reason: z.literal('one_group') })),
  coolingOnly: z.array(z.string()),
  uncarried: z.array(z.string()),
  /** Addresses the set still needs (0 = complete). */
  deficit: z.number(),
  /**
   * What the set still lacks, one entry per missing address (`deficit` entries):
   * a transport, and the location of the set it is wanted in (null: any location).
   * `trusted` false: no address there was tested yet, so automatic upkeep adds
   * none there; its first one is made and tested by hand.
   */
  missing: z
    .array(
      z.object({
        listenerKey: z.string(),
        locationId: z.string().nullable(),
        label: z.string().nullable(),
        accountName: z.string().nullable(),
        trusted: z.boolean().optional(),
      }),
    )
    .default([]),
  /**
   * The pool: addresses wanted in use, in use, free slots, and how many of the
   * free slots are held for `missing` (reserved allocation: only an address that
   * fills one may take a held slot).
   */
  pool: z
    .object({ wanted: z.number(), inUse: z.number(), free: z.number(), held: z.number() })
    .nullable()
    .default(null),
  /** Each spare (and retiring address): whether putting it in use now would get it a slot. */
  spares: z.array(z.object({ edgeId: z.string(), takesSlot: z.boolean() })).default([]),
  /**
   * Why automatic upkeep starts no new address for `missing` (null: it does):
   * `account_spend_cap_reached` with how many addresses the account's monthly
   * cap fits and how many are wanted there, `outside_approved_shape` (a missing
   * location is outside what the node was approved for), or `pool_reserved`.
   */
  upkeepHold: z
    .object({
      code: z.string(),
      capFits: z.number().optional(),
      capWanted: z.number().optional(),
    })
    .nullable()
    .default(null),
  /** Locations that could be added (they carry at least one transport of the node). */
  available: z.array(
    z.object({
      locationId: z.string(),
      accountId: z.string(),
      accountName: z.string(),
      provider: z.string(),
      label: z.string(),
      qualified: z.boolean(),
      carries: z.array(z.string()),
    }),
  ),
  /** Regions a load balancer account reaches that are no location yet: picking one creates it. */
  regions: z
    .array(
      z.object({
        accountId: z.string(),
        accountName: z.string(),
        provider: EdgeProviderId,
        regionId: z.string(),
        label: z.string(),
        /** The project the region was listed in (the pick creates there). */
        project: z.string().optional(),
        carries: z.array(z.string()),
      }),
    )
    .default([]),
});
export type ProviderSetView = z.infer<typeof ProviderSetView>;

/**
 * `POST relays/{id}/providers/{locationId}/want/preview {want}`: what one
 * pick's count adds before it is saved. `adds` new addresses in use (per
 * transport it carries, beyond what is published and asked for already),
 * `each` the monthly price of one there (null: not known), `fits` how many of
 * them the account's monthly cap still allows (`adds` without a cap), `total`
 * the addresses the whole set then asks for, `tooLarge` past what one node
 * publishes (saving is refused `edge.set_too_large`).
 */
export const PickWantPreview = z.object({
  want: z.number().nullable(),
  carries: z.array(z.string()),
  adds: z.number(),
  fits: z.number(),
  each: EdgeCostView.nullable(),
  total: z.number(),
  tooLarge: z.boolean(),
});
export type PickWantPreview = z.infer<typeof PickWantPreview>;

export const PickWantResponse = z.object({
  ok: z.literal(true),
  changed: z.boolean(),
  want: z.number().nullable(),
  adds: z.number(),
});
export type PickWantResponse = z.infer<typeof PickWantResponse>;
/** `POST relays/{id}/providers {add?, remove?}`. */
export const ProviderSetChangeResponse = z.object({
  ok: z.literal(true),
  /** The `add` run started on a live enrolled node (null: the set was saved). */
  runId: z.string().nullable(),
  drained: z.number(),
});
export type ProviderSetChangeResponse = z.infer<typeof ProviderSetChangeResponse>;

/** What a chosen set of picks makes (docs/edges.md § "Provider sets"). */
export const SetupPlanSet = z.object({
  picks: z.array(
    z.object({
      locationId: z.string(),
      accountId: z.string(),
      provider: z.string(),
      locationKey: z.string(),
      label: z.string(),
      /** The provider options this node gets here (chosen, with the account's certificate defaults). */
      options: z.record(z.string(), z.unknown()).optional(),
    }),
  ),
  /** The (transport, pick) addresses the run creates: the fewest that meet the requirement. */
  targets: z.array(z.object({ listenerKey: z.string(), locationId: z.string() })),
  /** Transports whose picks give no backup in another failure domain. */
  reduced: z.array(z.object({ listenerKey: z.string(), reason: z.literal('one_group') })),
  /** Required transports no pick can carry (`edge.set_uncovered_listener`). */
  uncovered: z.array(z.string()),
  /** More addresses than one origin publishes (`edge.set_too_large`). */
  tooLarge: z.boolean(),
  problems: z.array(
    z.object({ locationId: z.string(), reason: z.string(), detail: z.string().optional() }),
  ),
  /** What the run creates costs a month, before anything exists (per pick, and the total). */
  cost: z
    .object({
      lines: z.array(
        z.object({
          locationId: z.string(),
          count: z.number(),
          size: z.string().nullable(),
          label: z.string().nullable(),
          cost: EdgeCostView,
          source: z.enum(['api', 'catalog']).nullable(),
          catalogAsOf: z.string().nullable(),
          pricedAt: isoN,
        }),
      ),
      total: EdgeCostTotal,
    })
    .optional(),
});
export type SetupPlanSet = z.infer<typeof SetupPlanSet>;

/** `POST setup-runs/plan {backendServerId, nodeUuid, listenerKeys?, picks?}`: the read-only snapshot + its hash. */
export const SetupPlanResponse = z.object({
  backendServerId: z.string(),
  backend: z.string(),
  nodeUuid: z.string(),
  nodeName: z.string(),
  originAddress: z.string(),
  /**
   * Where `originAddress` comes from: an earlier run's origin, an enrolled node's
   * intent, the public address the operator gave (`originAddress` on the request)
   * for a node FCP does not manage, or the address the panel lists for the node.
   */
  originSource: z.enum(['relay', 'enrolled', 'given', 'panel']).default('panel'),
  /** The origin is a private, loopback or reserved IP: no load balancer is offered. */
  originPrivate: z.boolean().default(false),
  /** The origin is a name: a load balancer forwards to an IP, so none is offered. */
  originName: z.boolean().default(false),
  /** The address the panel lists for the node when the operator gave another (the node's too). */
  managementAddress: z.string().optional(),
  /** The node's earlier protection is still being removed (a run is refused until it is gone). */
  originDeleting: z.boolean().default(false),
  /**
   * An enrolled node not fronted yet whose mode is a direct one: its approval
   * never covers fronted addresses, so a run is refused (`edge.node_mode_direct`).
   */
  directMode: z.object({ slug: z.string(), label: z.string().nullable() }).nullable().default(null),
  relaySlug: z.string(),
  inbounds: z.array(SetupPlanInbound),
  requiredListeners: z.array(z.string()),
  tooManyInbounds: z.boolean(),
  directHosts: z.array(SetupPlanDirectHost),
  /** Hosts on a protected transport that dial neither the node nor FCP: a front the operator built. */
  frontHosts: z.array(z.object({ uuid: z.string(), remark: z.string() })).default([]),
  accounts: z.array(SetupPlanAccount),
  renderGlobal: z.object({ willEnable: z.boolean(), affectedRelays: z.array(z.string()) }),
  familiesDisabled: z.array(z.string()),
  emptyNode: z.boolean(),
  existingRelay: z
    .object({ id: z.string(), slug: z.string(), setupStage: z.string().nullable() })
    .nullable(),
  activeRunId: z.string().nullable(),
  /** An enrolled node: goes live through its approval; keep-direct does not exist for it. */
  enrolled: z.boolean().default(false),
  /** The connection modes the node serves that members cannot pick yet (turned off). */
  modesOff: z.array(z.object({ slug: z.string(), label: z.string().nullable() })).default([]),
  /** What the named picks make (a plan asked with `picks`); null otherwise. */
  set: SetupPlanSet.nullable().default(null),
  planHash: z.string(),
  generatedAt: iso,
});
export type SetupPlanResponse = z.infer<typeof SetupPlanResponse>;

/** `POST setup-runs`: the consent the run persists (the exact uncovered Host uuids, or keep them). */
export const SetupRunCreateRequest = z.object({
  backendServerId: z.string(),
  nodeUuid: z.string(),
  /** The set: locations in set order (the plan must have been shown with the same `picks`). */
  picks: z.array(z.string()).optional(),
  /** One pick the old way: a location (its account implied), or an account (its default location). */
  accountId: z.string().optional(),
  locationId: z.string().optional(),
  planHash: z.string(),
  approvedHideUuids: z.array(z.string()).default([]),
  keepDirect: z.boolean().optional(),
  /** The transports to protect, when the plan had `tooManyInbounds` (the same keys the plan was shown with). */
  listenerKeys: z.array(z.string()).optional(),
  /** Provider options per pick (location id -> the values chosen; the plan was shown with the same). */
  pickOptions: z.record(z.string(), z.record(z.string(), z.unknown())).optional(),
  /** The public address of a node FCP does not manage (the plan was shown with the same). */
  originAddress: z.string().optional(),
});
export type SetupRunCreateRequest = z.infer<typeof SetupRunCreateRequest>;
export const SetupRunCreatedResponse = z.object({ runId: z.string(), stage: SetupRunStage });
export type SetupRunCreatedResponse = z.infer<typeof SetupRunCreatedResponse>;

/** The binding a `try_it` tick echoes back (what the card showed). */
export const SetupRunTestLink = z.object({
  edgeId: z.string(),
  listenerKey: z.string(),
  /** Empty for a `named_connection` retest of an already published address. */
  link: z.string(),
  format: z.string(),
  method: z.enum(['test_link', 'named_connection']),
  binding: z.object({
    endpoint: z.string(),
    listenerRevision: z.number(),
    configHash: z.string(),
    issuedAt: iso,
  }),
  /**
   * A REALITY line: the clients its transport refuses when the card was built
   * (null = sing-box and Mihomo get in too). Absent: not REALITY, or the panel could not say.
   */
  realityClients: RealityClientRefusal.nullable().optional(),
});
export type SetupRunTestLink = z.infer<typeof SetupRunTestLink>;

/** `GET setup-runs/{id}`: the run as the progress view polls it. */
export const SetupRunAdmin = z.object({
  id: z.string(),
  relayId: z.string().nullable(),
  relaySlug: z.string(),
  backendServerId: z.string(),
  nodeName: z.string(),
  nodeUuid: z.string(),
  /** The run's pick: its account and location (null on a run from before locations). */
  accountId: z.string(),
  locationId: z.string().nullable().default(null),
  stage: SetupRunStage,
  state: SetupRunState,
  /** The interruption (`SETUP_RUN_NEEDS`) when `state === 'needs_you'`. */
  need: z
    .object({
      code: z.string(),
      detail: z.string().nullable(),
      /** The provider's own words on the refused create that ended the run (redacted). */
      providerAnswer: z.string().nullable().default(null),
    })
    .nullable(),
  generation: z.number(),
  planRevision: z.number(),
  keepDirect: z.boolean(),
  /**
   * `protect`: a node that is not live behind edges yet. `reprotect`: a live,
   * bound node protected again (`POST relays/{id}/reprotect`): members keep
   * the committed delivery throughout, a cancel drops only the run's own
   * candidates, and a failure leaves the node live.
   */
  kind: z.enum(['protect', 'reprotect']).default('protect'),
  /**
   * The enrolled node this run protects (docs/servers.md "Node lifecycle"):
   * its backend slug and intent, for the approval card at `node_not_approved`.
   * Null for a node FCP does not manage.
   */
  enrolled: z
    .object({ slug: z.string(), intentId: z.string(), stage: z.string() })
    .nullable()
    .default(null),
  /** The activation run this setup run is bound to once the node was approved. */
  activationRunId: z.string().nullable().default(null),
  listeners: z.array(
    z.object({
      listenerKey: z.string(),
      /** The target's pick: a transport has one address per pick of the set. */
      locationId: z.string().nullable().default(null),
      layer: EdgeLayer,
      edgeId: z.string().nullable(),
      verify: z.enum(['pending', 'partial', 'verified', 'unreachable']),
      published: z.boolean(),
      /**
       * Address families no outside source could test when the outside check
       * passed it ("Not checked from outside over IPv6"): unknown, not failed.
       */
      notChecked: z.array(z.union([z.literal(4), z.literal(6)])).default([]),
      /** What it carries (from the plan), for naming it in words; null on older runs. */
      transport: z
        .object({
          protocol: ListenerProtocolId,
          streamTransport: ListenerStreamTransport,
          security: ListenerSecurity,
          originPort: z.number().nullable(),
        })
        .nullable()
        .default(null)
        .catch(null),
    }),
  ),
  /** The set's picks with their words (one on a single-pick run). */
  picks: z
    .array(
      z.object({
        locationId: z.string().nullable(),
        accountId: z.string().nullable(),
        accountName: z.string().nullable(),
        provider: z.string().nullable(),
        label: z.string().nullable(),
      }),
    )
    .default([]),
  /** Transports whose picks give no backup in another failure domain. */
  reduced: z
    .array(z.object({ listenerKey: z.string(), reason: z.literal('one_group') }))
    .default([]),
  testLinks: z.array(SetupRunTestLink).default([]),
  testedEndpoints: z
    .array(z.object({ edgeId: z.string(), listenerKey: z.string(), endpoint: z.string(), at: iso }))
    .default([]),
  /** Uncovered direct Hosts found at stage 6 that the consent did not name (`review_changed`). */
  reviewDelta: z.array(z.object({ uuid: z.string(), remark: z.string() })).default([]),
  rehearsal: z
    .object({
      at: iso,
      attempts: z.number(),
      hostsObservationAt: iso,
      darkCohortKeys: z.array(z.string()),
    })
    .nullable(),
  plan: z.object({
    requiredListeners: z.array(z.string()),
    directHosts: z.array(SetupPlanDirectHost),
    renderGlobal: z.object({ willEnable: z.boolean(), affectedRelays: z.array(z.string()) }),
    familiesDisabled: z.array(z.string()),
    emptyNode: z.boolean(),
    /** The accounts the plan judged; `retry {accountId, locationId}` accepts only a compatible one. */
    accounts: z
      .array(
        z.object({
          id: z.string(),
          name: z.string(),
          provider: z.string(),
          compatible: z.boolean(),
          /** The transports it can front (null on runs from before sets). */
          carries: z.array(z.string()).nullable().default(null),
          locations: z
            .array(z.object({ id: z.string(), label: z.string(), compatible: z.boolean() }))
            .default([]),
        }),
      )
      .default([]),
  }),
  approvedHideUuids: z.array(z.string()),
  events: z.array(
    z.object({
      at: iso,
      level: z.enum(['info', 'warn', 'error']),
      code: z.string(),
      detail: z.string().nullable(),
    }),
  ),
  startedAt: iso,
  /** When the current attempt began (a retry starts one); `startedAt` for the first. */
  attemptStartedAt: iso,
  updatedAt: iso,
  finishedAt: isoN,
});
export type SetupRunAdmin = z.infer<typeof SetupRunAdmin>;
export const SetupRunsResponse = z.object({ runs: z.array(SetupRunAdmin), generatedAt: iso });
export type SetupRunsResponse = z.infer<typeof SetupRunsResponse>;

/** `POST setup-runs/{id}/retry`: the card's secondary buttons. */
export const SetupRunRetryRequest = z.object({
  tryAnotherAddress: z.boolean().optional(),
  /** With `tryAnotherAddress` at `try_it`: the one line that does not work (only it is replaced). */
  edgeId: z.string().optional(),
  /** At `address_unreachable` / `blocked_in`: check the same address again (fresh evidence only). */
  checkAgain: z.boolean().optional(),
  acceptPartial: z.boolean().optional(),
  accountId: z.string().optional(),
  /** Another location (of `accountId`, or of the run's account). */
  locationId: z.string().optional(),
  /** Replace one pick of the set (before its addresses are published; `edge.pick_switch_late` after). */
  replacePick: z.object({ from: z.string(), to: z.string() }).optional(),
});
export type SetupRunRetryRequest = z.infer<typeof SetupRunRetryRequest>;
export const SetupRunRetryResponse = z.object({
  ok: z.literal(true),
  generation: z.number(),
  stage: SetupRunStage,
});

/** `POST setup-runs/{id}/continue`: ticks, a replaced consent, or keep-direct. */
export const SetupRunContinueRequest = z.object({
  confirmations: z
    .array(
      z.object({
        edgeId: z.string(),
        endpoint: z.string(),
        listenerRevision: z.number(),
        configHash: z.string(),
      }),
    )
    .optional(),
  approvedHideUuids: z.array(z.string()).optional(),
  keepDirect: z.boolean().optional(),
});
export type SetupRunContinueRequest = z.infer<typeof SetupRunContinueRequest>;
export const SetupRunContinueResponse = z.object({
  ok: z.literal(true),
  state: z.enum(['running', 'done_unbound']),
  accountTrusted: z.boolean(),
});

/**
 * `POST setup-runs/{id}/cancel`. `candidates`: a re-protect run dropped its own
 * candidate addresses; the node keeps serving what members already have.
 */
export const SetupRunCancelResponse = z.object({
  ok: z.literal(true),
  disposition: z.enum(['deleted', 'restore', 'candidates', 'none']),
});

/** `POST relays/{id}/require-edges`: pending endpoints instead of a binding when an L4 edge is untested. */
export const RequireEdgesResponse = z.object({
  runId: z.string(),
  stage: SetupRunStage,
  state: SetupRunState,
  pending: z.array(
    z.object({
      edgeId: z.string(),
      listenerKey: z.string(),
      endpoint: z.string(),
      listenerRevision: z.number(),
      configHash: z.string(),
    }),
  ),
});
export type RequireEdgesResponse = z.infer<typeof RequireEdgesResponse>;

/** `GET maintenance` / `POST maintenance/{freeze|thaw}`: the "pause new edge work" switch (docs/edges.md). */
export const EdgeMaintenanceView = z.object({
  frozen: z.boolean(),
  reason: z.string().nullable().default(null),
  since: isoN.default(null),
});
export type EdgeMaintenanceView = z.infer<typeof EdgeMaintenanceView>;

/**
 * `GET freedom` / `POST freedom {on, confirm?}`: freedom modes only through edges
 * (`edge.freedom.edgesOnly`, docs/edges.md). `since`: when it last changed (null: never set).
 */
export const FreedomDeliveryView = z.object({
  on: z.boolean(),
  since: isoN.default(null),
});
export type FreedomDeliveryView = z.infer<typeof FreedomDeliveryView>;

export const FreedomWithheldReason = z.enum(FREEDOM_WITHHELD_REASONS);

/** One freedom mode on one backend in the preview: its nodes and its members. */
export const FreedomPreviewMode = z.object({
  serverSlug: z.string(),
  mode: z.string(),
  label: z.string().nullable(),
  fronting: ModeFronting.nullable(),
  nodes: z.object({ total: z.number(), servable: z.number(), withheld: z.number() }),
  withheldNodes: z.array(
    z.object({
      node: z.string(),
      nodeUuid: z.string().nullable(),
      enrolled: z.boolean(),
      reason: FreedomWithheldReason,
    }),
  ),
  /**
   * Active keys of the mode on that backend; those pinned to a withheld node;
   * those that would get nothing (`cutOff`: no node that may serve them is known
   * to serve their group); those that move to one that does (`moved`), at their
   * next refresh.
   */
  members: z.object({
    total: z.number(),
    onWithheld: z.number(),
    cutOff: z.number(),
    moved: z.number(),
  }),
});
export type FreedomPreviewMode = z.infer<typeof FreedomPreviewMode>;

/** `GET freedom/preview`: what turning freedom delivery through edges on would close (read-only; totals count each key once). */
export const FreedomPreview = z.object({
  on: z.boolean(),
  modes: z.array(FreedomPreviewMode),
  totals: z.object({
    withheldNodes: z.number(),
    affectedMembers: z.number(),
    cutOffMembers: z.number(),
  }),
  /** A count stopped at its cap: the member figures are lower bounds. */
  approximate: z.boolean(),
});
export type FreedomPreview = z.infer<typeof FreedomPreview>;
