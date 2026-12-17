/**
 * What each provider account's settings hold and where each value comes from
 * (pure; unit-tested). The server returns the credential field NAMES per
 * provider (`credentialFields` of the accounts response) but no descriptor for
 * the non-secret settings, so the account form's field table lives here and is
 * pinned against EDGE_PROVIDER_IDS by a test.
 *
 *  - `select` fields are filled from the discovery lists (projects, regions,
 *    networks, subnets, zones, TLS configurations), from the accounts already
 *    added (the DNS account) or from a fixed list;
 *  - `text` fields are public identifiers the operator types;
 *  - `step` says which stepper step shows the field: identifiers a provider
 *    needs on every request belong with the credentials, the rest is placement.
 *  - `location` marks the fields of a LOCATION (region / zone / project /
 *    network, or a CDN's DNS zone, the DNS account a front writes through and
 *    its TLS configuration): an account is the whole provider account, a
 *    location is where its edges live (docs/edges.md § "Provider accounts and
 *    locations"). The account form's placement step may name the account's
 *    first location with them, never must: an account is its credentials, and
 *    a location is chosen when a node is protected or an address added
 *    (`RegionPicks` offers the regions the key reaches). The location form
 *    (`LocationPicker`) adds any other.
 *
 * Exports:
 *   PROVIDER_FIELDS, CREDENTIAL_LABELS, CREDENTIAL_HELP, DEFAULT_SETTINGS
 *   fieldsFor(provider, step), optionsFor(field, ctx), settingsBody(provider, values)
 *   missingRequired(provider, values, step?, opts?), applyDiscovery(provider, values, ctx, opts?)
 *   locationStarted(provider, values)
 *   locationFields, hasLocations, placementBody, regionLabelOf, regionPlacement
 *   locationFieldChange(provider, values, field, value, ctx)
 */
import type {
  EdgeDiscoverResponse,
  EdgeProviderAccountAdmin,
  EdgeProviderId,
} from '@shared/contracts/edges';
import { EDGE_PROVIDER_META } from '@client/lib/edgeProviderMeta';

export type FieldSource =
  | 'projects'
  | 'regions'
  | 'networks'
  | 'subnets'
  | 'zones'
  | 'tlsConfigurations'
  | 'dnsAccounts'
  | 'dnsZones'
  | 'tokenAccounts'
  | 'fixed';

export interface ProviderField {
  key: string;
  label: string;
  kind: 'text' | 'select';
  step: 'credentials' | 'placement';
  from?: FieldSource;
  options?: Array<{ id: string; label: string }>;
  required: boolean;
  advanced?: boolean;
  help?: string;
  placeholder?: string;
  /** Stored as a number. */
  numeric?: boolean;
  /** Derived from another field; shown, never typed. */
  readOnly?: boolean;
  /** A location's field (where edges live), never the account's own. */
  location?: boolean;
  /** What an optional select says for "nothing chosen" (default "None"). */
  noneLabel?: string;
  /** What the location form says when the provider answered with an empty list. */
  emptyHelp?: string;
}

export const PROVIDER_FIELDS: Record<EdgeProviderId, ProviderField[]> = {
  gcore: [
    {
      key: 'projectId',
      label: 'Project',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'projects',
      required: true,
      numeric: true,
    },
    {
      key: 'regionId',
      label: 'Region',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'regions',
      required: true,
      numeric: true,
    },
    {
      key: 'networkId',
      label: 'Private network',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'networks',
      required: false,
      advanced: true,
      help: 'Leave empty for a public address. Pick a network and subnet for a private address with a floating IP.',
    },
    {
      key: 'subnetId',
      label: 'Subnet',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'subnets',
      required: false,
      advanced: true,
    },
  ],
  upcloud: [
    {
      key: 'zone',
      label: 'Zone',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'regions',
      required: true,
    },
  ],
  localtonet: [
    {
      key: 'serverCode',
      label: 'Server',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'regions',
      required: true,
      help: 'Where the public address is. Members dial this server, which forwards to the agent on the node.',
    },
  ],
  scaleway: [
    {
      key: 'accessKey',
      label: 'Access key (public id)',
      kind: 'text',
      step: 'credentials',
      required: true,
      help: 'The public id paired with the secret key. Not a secret.',
    },
    {
      key: 'zone',
      label: 'Zone',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'regions',
      required: true,
    },
    {
      key: 'projectId',
      label: 'Project id',
      kind: 'text',
      step: 'placement',
      location: true,
      required: false,
      advanced: true,
      help: "Leave empty to use the API key's default project, read when the account is tested. Fill it in if the key cannot read it.",
    },
  ],
  ovh: [
    {
      key: 'applicationKey',
      label: 'Application key (public id)',
      kind: 'text',
      step: 'credentials',
      required: true,
    },
    {
      key: 'endpoint',
      label: 'API endpoint',
      kind: 'select',
      step: 'credentials',
      from: 'fixed',
      options: [
        { id: 'ovh-eu', label: 'Europe' },
        { id: 'ovh-ca', label: 'Canada' },
        { id: 'ovh-us', label: 'United States' },
      ],
      required: true,
    },
    {
      key: 'serviceName',
      label: 'Public Cloud project',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'projects',
      required: true,
    },
    {
      key: 'regionName',
      label: 'Region',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'regions',
      required: true,
    },
    {
      key: 'networkId',
      label: 'Private network',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'networks',
      required: true,
      help: 'The network the balancer address lives in.',
    },
    {
      key: 'subnetId',
      label: 'Subnet',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'subnets',
      required: true,
    },
    {
      key: 'gatewayId',
      label: 'Existing gateway id',
      kind: 'text',
      step: 'placement',
      location: true,
      required: false,
      advanced: true,
      help: 'Leave empty to let each address create its own gateway.',
    },
  ],
  cloudflare: [
    {
      key: 'zoneId',
      label: 'DNS zone',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'zones',
      required: true,
      help: 'A zone the token reaches.',
    },
    {
      key: 'zoneName',
      label: 'Zone name',
      kind: 'text',
      step: 'placement',
      location: true,
      required: true,
      readOnly: true,
      help: 'Filled from the chosen zone.',
      placeholder: 'front.example',
    },
    {
      key: 'accountId',
      label: 'Account id',
      kind: 'text',
      step: 'placement',
      required: false,
      advanced: true,
      help: 'Only needed for an account API token that reaches no zone yet. Not a secret.',
    },
  ],
  cloudflareSpectrum: [
    {
      key: 'tokenAccountId',
      label: 'API token',
      kind: 'select',
      step: 'credentials',
      from: 'tokenAccounts',
      required: false,
      noneLabel: 'Its own token',
      help: "A Cloudflare CDN account's token works here too once it has the permissions below. FCP keeps this account on that token, through every rotation.",
    },
    {
      key: 'zoneId',
      label: 'Zone',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'zones',
      required: true,
      help: 'A Pro or Business zone the token reaches. It takes one application, so each address needs its own zone.',
      emptyHelp:
        'The token reaches no zone on Pro or Business, and a Spectrum front needs one: a Free zone takes no Worker application. Move a zone of that Cloudflare account to Pro or Business, or give this account the token of the Cloudflare account that holds one.',
    },
    {
      key: 'zoneName',
      label: 'Zone name',
      kind: 'text',
      step: 'placement',
      location: true,
      required: true,
      readOnly: true,
      help: 'Filled from the chosen zone.',
      placeholder: 'relay.example',
    },
    {
      key: 'accountId',
      label: 'Account id',
      kind: 'text',
      step: 'placement',
      required: false,
      advanced: true,
      help: 'Only needed for an account API token that reaches no zone yet. Not a secret.',
    },
  ],
  fastly: [
    {
      key: 'dnsAccountId',
      label: 'DNS account',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'dnsAccounts',
      required: true,
      help: "A DNS provider account whose zone holds this front's hostnames and certificate challenges.",
    },
    {
      key: 'zoneId',
      label: 'DNS zone',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'dnsZones',
      required: true,
      help: 'A zone the DNS account reaches.',
    },
    {
      key: 'zoneName',
      label: 'Zone name',
      kind: 'text',
      step: 'placement',
      location: true,
      required: true,
      readOnly: true,
      help: 'Filled from the chosen zone.',
      placeholder: 'front.example',
    },
    {
      key: 'domainModel',
      label: 'Domains',
      kind: 'select',
      step: 'placement',
      from: 'fixed',
      options: [
        { id: 'versionless', label: 'Its own domain, linked to the service (recommended)' },
        { id: 'classic', label: 'A domain on the service version (classic)' },
      ],
      required: true,
      advanced: true,
      help: 'How a new front’s hostname is attached to its service. Classic domains exist only on accounts created before September 2025. Pick classic if the provider refuses the other kind. A front on the shared wildcard certificate always gets a classic domain.',
    },
    {
      key: 'tlsConfigurationId',
      label: 'TLS configuration',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'tlsConfigurations',
      required: false,
      advanced: true,
      help: 'Leave empty for the account default.',
    },
  ],
  cloudfront: [
    {
      key: 'accessKeyId',
      label: 'Access key id (public id)',
      kind: 'text',
      step: 'credentials',
      required: true,
      placeholder: 'AKIA...',
      help: 'The public id paired with the secret access key. Not a secret.',
    },
    {
      key: 'dnsAccountId',
      label: 'DNS account',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'dnsAccounts',
      required: true,
      help: "A DNS provider account whose zone holds this front's hostnames and certificate validation record. Prefer a zone your other CDN's fronts do not use.",
    },
    {
      key: 'zoneId',
      label: 'DNS zone',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'dnsZones',
      required: true,
      help: 'A zone the DNS account reaches.',
    },
    {
      key: 'zoneName',
      label: 'Zone name',
      kind: 'text',
      step: 'placement',
      location: true,
      required: true,
      readOnly: true,
      help: 'Filled from the chosen zone.',
      placeholder: 'front.example',
    },
  ],
  edgeone: [
    {
      key: 'secretId',
      label: 'SecretId (public id)',
      kind: 'text',
      step: 'credentials',
      required: true,
      help: 'The public id paired with the SecretKey, as the API key page shows it. Not a secret.',
    },
    {
      key: 'site',
      label: 'Tencent Cloud site',
      kind: 'select',
      step: 'credentials',
      from: 'fixed',
      options: [
        { id: 'intl', label: 'International (tencentcloud.com)' },
        { id: 'china', label: 'China (cloud.tencent.com)' },
      ],
      required: true,
      help: 'Where the account was created. Its API host follows it.',
    },
    {
      key: 'zoneId',
      label: 'EdgeOne zone',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'zones',
      required: true,
      help: 'A site in EdgeOne that the key reaches.',
    },
    {
      key: 'zoneName',
      label: 'Zone name',
      kind: 'text',
      step: 'placement',
      location: true,
      required: true,
      readOnly: true,
      help: 'Filled from the chosen zone.',
      placeholder: 'front.example',
    },
    {
      key: 'dnsAccountId',
      label: 'DNS account',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'dnsAccounts',
      required: false,
      help: "Only for a zone connected to EdgeOne by CNAME: the DNS account whose zone gets each front's CNAME. Leave it empty when EdgeOne hosts the zone's DNS.",
    },
    {
      key: 'dnsZoneId',
      label: 'DNS zone',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'dnsZones',
      required: false,
      help: "The DNS account's zone for the same domain.",
    },
  ],
  projectShield: [
    {
      key: 'siteId',
      label: 'Site id',
      kind: 'text',
      step: 'credentials',
      required: true,
      placeholder: '1234567890123456',
      help: "The number in the API URLs on the site's API Control page. One account is one site, and a site fronts one node.",
    },
    {
      key: 'hostnames',
      label: 'Hostnames on the site',
      kind: 'text',
      step: 'credentials',
      required: false,
      placeholder: 'one.example.org, two.example.org',
      help: 'The hostnames you added to the site in the Project Shield dashboard, separated by commas or spaces. Each new front takes the next one, once. You can change the list later on the account page.',
    },
    {
      key: 'dnsAccountId',
      label: 'DNS account',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'dnsAccounts',
      required: true,
      help: "A DNS provider account whose zone holds the site's hostnames. FCP writes each front's address records there.",
    },
    {
      key: 'zoneId',
      label: 'DNS zone',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'dnsZones',
      required: true,
      help: 'The zone the listed hostnames sit directly under.',
    },
    {
      key: 'zoneName',
      label: 'Zone name',
      kind: 'text',
      step: 'placement',
      location: true,
      required: true,
      readOnly: true,
      help: 'Filled from the chosen zone.',
      placeholder: 'front.example',
    },
    {
      key: 'ipv4',
      label: 'Project Shield IPv4',
      kind: 'text',
      step: 'placement',
      location: true,
      required: true,
      placeholder: '203.0.113.10',
      help: "The IPv4 address the Project Shield dashboard shows for the site. Every hostname's A record points at it.",
    },
    {
      key: 'ipv6',
      label: 'Project Shield IPv6',
      kind: 'text',
      step: 'placement',
      location: true,
      required: false,
      placeholder: '2001:db8::10',
      help: 'The IPv6 address the dashboard shows, if any. Leave it empty to write no AAAA record.',
    },
  ],
  gandi: [
    {
      key: 'zoneId',
      label: 'Domain',
      kind: 'select',
      step: 'placement',
      location: true,
      from: 'zones',
      required: true,
      help: 'A domain in Gandi LiveDNS that the token reaches.',
    },
    {
      key: 'zoneName',
      label: 'Domain name',
      kind: 'text',
      step: 'placement',
      location: true,
      required: true,
      readOnly: true,
      help: 'Filled from the chosen domain.',
      placeholder: 'front.example',
    },
  ],
};

/** Secret field names as the server lists them, in words. Unknown names are humanised by the form. */
export const CREDENTIAL_LABELS: Record<string, string> = {
  apiKey: 'API key',
  token: 'API token',
  secretKey: 'Secret key',
  applicationSecret: 'Application secret',
  consumerKey: 'Consumer key',
  apiToken: 'API token',
  secretAccessKey: 'Secret access key',
  sessionToken: 'Session token',
};

/** Secrets a provider takes but does not require (an STS key pair's session token). */
export const OPTIONAL_CREDENTIALS: Partial<Record<EdgeProviderId, string[]>> = {
  edgeone: ['sessionToken'],
};

/** What each provider's token must be allowed to do. */
export const CREDENTIAL_HELP: Partial<Record<EdgeProviderId, string>> = {
  cloudflare:
    'A user or account API token scoped to the zone, with Zone Read and Zone DNS Edit. Add Zone Settings Read and SSL and Certificates Read so the test can report zone settings. Add Transform Rules Edit and Origin Rules Edit only if this account also fronts traffic.',
  fastly:
    'A global-scope API token from a dedicated automation user. The account also needs the WebSockets product entitlement.',
  gandi:
    "A personal access token of the organization that owns the domains, limited to them, allowed to see and change their DNS records (LiveDNS). The older API key is not accepted. Gandi tokens expire, so rotate this account's credentials before the date you set.",
  edgeone:
    "A key of a CAM sub-user, never the root account's. Its policy allows only the teo actions docs/edges.md lists (EdgeOne), limited to the zones FCP uses. A session token is needed only for a temporary STS key, which stops working when it expires.",
  projectShield:
    "The API key from the site's API Control page in the Project Shield dashboard, with API usage switched on. Before adding the account, set up the site there by hand: point it at this node's address, each hostname is added to the site with the ownership record the dashboard shows, and reCAPTCHA is off. FCP cannot do any of that: it only writes each front's address records and checks that the site serves the name.",
  cloudflareSpectrum:
    "A user or account API token with Zone Read and Zone Settings Edit (Spectrum) on the zones, and Workers Scripts Edit on their account. A Cloudflare CDN account can share its token: give that token these permissions too and choose that account as this one's token. Each zone must be on Pro or Business: a Free zone cannot take a Worker application.",
  localtonet:
    'The API key from the LocalToNet dashboard (API Key card). The account needs a balance: a tunnel made on the free plan stops after 30 minutes and never keeps its port. FCP makes one agent token per node and shows the command to run on the node.',
  cloudfront:
    'An access key of a dedicated IAM user. Its policy allows cloudfront:CreateDistribution, GetDistribution, GetDistributionConfig, UpdateDistribution, DeleteDistribution, ListDistributions, CreateOriginRequestPolicy, ListOriginRequestPolicies and ListDistributionsByOriginRequestPolicyId, and acm:RequestCertificate, DescribeCertificate, ListCertificates and DeleteCertificate in us-east-1. No IAM or Lambda permissions.',
};

/** The few settings with a sensible value before the operator picks anything. */
export const DEFAULT_SETTINGS: Partial<Record<EdgeProviderId, Record<string, string>>> = {
  ovh: { endpoint: 'ovh-eu' },
  fastly: { domainModel: 'versionless' },
  edgeone: { site: 'intl' },
};

export function credentialLabel(name: string): string {
  return (
    CREDENTIAL_LABELS[name] ??
    name.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/^./, (c) => c.toUpperCase())
  );
}

export function fieldsFor(provider: EdgeProviderId, step?: ProviderField['step']): ProviderField[] {
  const all = PROVIDER_FIELDS[provider];
  return step ? all.filter((f) => f.step === step) : all;
}

/** A location's fields (where its edges live: a region, or a CDN's DNS zone). */
export function locationFields(provider: EdgeProviderId): ProviderField[] {
  return PROVIDER_FIELDS[provider].filter((f) => f.location);
}

/** Whether a provider has places at all (every provider does: a region, or a CDN's zone). */
export function hasLocations(provider: EdgeProviderId): boolean {
  return locationFields(provider).length > 0;
}

/** Only the location's keys of the form values (numbers where the adapter wants them). */
export function placementBody(
  provider: EdgeProviderId,
  values: Record<string, string>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of locationFields(provider)) {
    const raw = (values[f.key] ?? '').trim();
    if (!raw) continue;
    out[f.key] = f.numeric ? Number(raw) : raw;
  }
  return out;
}

/**
 * A location named by its region (a region the key reaches, picked when a node
 * is protected) and the project it was listed in, when the provider has
 * projects: their keys with their ids, numbers where the adapter wants them.
 * The server completes the rest (`fill`). Null for a provider with no region
 * field (a CDN: its place is a zone).
 */
export function regionPlacement(
  provider: EdgeProviderId,
  regionId: string,
  project?: string,
): Record<string, unknown> | null {
  const fields = locationFields(provider);
  const f = fields.find((x) => x.from === 'regions');
  if (!f) return null;
  const p = project ? fields.find((x) => x.from === 'projects') : undefined;
  return {
    [f.key]: f.numeric ? Number(regionId) : regionId,
    ...(p && project ? { [p.key]: p.numeric ? Number(project) : project } : {}),
  };
}

/** The provider's name for the chosen region or zone (the location's label). */
export function regionLabelOf(
  provider: EdgeProviderId,
  values: Record<string, string>,
  discovered: EdgeDiscoverResponse | null,
): string | undefined {
  const f = locationFields(provider).find((x) => x.from === 'regions');
  if (!f) return undefined;
  return discovered?.regions?.find((o) => o.id === values[f.key])?.label;
}

export interface OptionsContext {
  discovered: EdgeDiscoverResponse | null;
  accounts: readonly Pick<EdgeProviderAccountAdmin, 'id' | 'name' | 'provider'>[];
  values: Record<string, string>;
  /** The zones the chosen DNS account reaches (a front's `dnsZones` field). */
  dnsZones?: ReadonlyArray<{ id: string; label: string }>;
}

export function optionsFor(
  f: ProviderField,
  ctx: OptionsContext,
): Array<{ id: string; label: string }> {
  if (f.from === 'fixed') return f.options ?? [];
  if (f.from === 'dnsAccounts')
    return ctx.accounts
      .filter((a) => EDGE_PROVIDER_META[a.provider].providesDns)
      .map((a) => ({ id: a.id, label: a.name }));
  if (f.from === 'dnsZones') return [...(ctx.dnsZones ?? [])];
  if (f.from === 'tokenAccounts')
    return ctx.accounts
      .filter((a) => Object.values(EDGE_PROVIDER_META).some((m) => m.tokenFrom === a.provider))
      .map((a) => ({ id: a.id, label: a.name }));
  const d = ctx.discovered;
  if (!d) return [];
  switch (f.from) {
    case 'projects':
      return d.projects ?? [];
    case 'regions':
      return d.regions ?? [];
    case 'zones':
      return d.zones ?? [];
    case 'tlsConfigurations':
      return d.tlsConfigurations ?? [];
    case 'networks':
      return (d.networks ?? []).map((n) => ({ id: n.id, label: n.label }));
    case 'subnets':
      return (d.networks ?? []).find((n) => n.id === ctx.values['networkId'])?.subnets ?? [];
    default:
      return [];
  }
}

/**
 * The location form's values after one field changes (pure): a zone names the
 * location from the very list the field offered (a load balancer's live
 * listing, a CDN's catalog, a front's DNS account), another DNS account clears
 * the zone it held, another network the subnet.
 */
export function locationFieldChange(
  provider: EdgeProviderId,
  values: Record<string, string>,
  f: ProviderField,
  value: string,
  ctx: OptionsContext,
): Record<string, string> {
  const meta = EDGE_PROVIDER_META[provider];
  const next = { ...values, [f.key]: value };
  if (f.from === 'networks') next['subnetId'] = '';
  // The location's zone names it (a DNS account's zone only where that is the front's zone).
  if (f.from === 'zones' || (f.from === 'dnsZones' && meta.needsDnsAccount))
    next['zoneName'] = optionsFor(f, ctx).find((o) => o.id === value)?.label ?? '';
  if (f.from === 'dnsAccounts') {
    if (meta.needsDnsAccount) {
      next['zoneId'] = '';
      next['zoneName'] = '';
    } else next['dnsZoneId'] = '';
  }
  return next;
}

/**
 * Whether the account form's optional first location is started: by a field it
 * needs (an optional one alone, a project id or a network, starts nothing).
 */
export function locationStarted(provider: EdgeProviderId, values: Record<string, string>): boolean {
  return locationFields(provider).some(
    (f) => f.required && !f.readOnly && (values[f.key] ?? '').trim() !== '',
  );
}

/**
 * The settings object the server validates (numbers where the adapter wants them, blanks dropped).
 * `firstLocation`: the account form's create, which leaves out a first location it never
 * started (`locationStarted`), so an optional location value alone is not sent as a place.
 */
export function settingsBody(
  provider: EdgeProviderId,
  values: Record<string, string>,
  opts: { firstLocation?: boolean } = {},
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const skipLocation = opts.firstLocation === true && !locationStarted(provider, values);
  for (const f of PROVIDER_FIELDS[provider]) {
    if (skipLocation && f.location) continue;
    const raw = (values[f.key] ?? '').trim();
    if (!raw) continue;
    out[f.key] = f.numeric ? Number(raw) : raw;
  }
  return out;
}

/** Labels of required fields still empty (optionally only those of one step). */
export function missingRequired(
  provider: EdgeProviderId,
  values: Record<string, string>,
  step?: ProviderField['step'],
  opts: { firstLocation?: boolean } = {},
): string[] {
  const filled = (f: ProviderField) => (values[f.key] ?? '').trim() !== '';
  // The account form's first location is optional for every provider: all of
  // it or none of it (`locationStarted`).
  const skipLocation = opts.firstLocation === true && !locationStarted(provider, values);
  return fieldsFor(provider, step)
    .filter((f) => f.required && !filled(f) && !(skipLocation && f.location))
    .map((f) => f.label);
}

/**
 * After a discovery: pre-select every select that has exactly one choice, keep
 * the zone name in step with the zone, and drop a choice the new lists no
 * longer offer (a subnet of another network).
 */
export function applyDiscovery(
  provider: EdgeProviderId,
  values: Record<string, string>,
  ctx: Omit<OptionsContext, 'values'>,
  opts: { firstLocation?: boolean } = {},
): Record<string, string> {
  const next = { ...values };
  // The account form's optional first location is the operator's to start:
  // a single choice is never picked for them.
  const pickFor = (f: ProviderField) => !(opts.firstLocation === true && f.location);
  for (const f of PROVIDER_FIELDS[provider]) {
    if (f.kind !== 'select' || f.from === 'fixed') continue;
    const choices = optionsFor(f, { ...ctx, values: next });
    const current = next[f.key] ?? '';
    if (current && choices.length > 0 && !choices.some((o) => o.id === current)) next[f.key] = '';
    if (!next[f.key] && choices.length === 1 && choices[0] && pickFor(f))
      next[f.key] = choices[0].id;
    if (f.from === 'zones' || f.from === 'dnsZones') {
      const chosen = choices.find((o) => o.id === next[f.key]);
      // The name follows the zone, also when the zone is no longer offered.
      next['zoneName'] = chosen ? chosen.label : next[f.key] ? (next['zoneName'] ?? '') : '';
    }
  }
  return next;
}
