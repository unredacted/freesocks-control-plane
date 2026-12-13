'use node';
/**
 * Google Project Shield L7 edge adapter: one hostname of a site an operator
 * made by hand, in front of one WebSocket origin.
 *
 * Model. Shield is Google's reverse proxy for a site. Everything about the
 * site is set in its dashboard and nowhere else: the site, the origin it
 * dials, each hostname it answers for (no wildcards), the certificate (Shield
 * issues one for a hostname once the operator's ownership record verifies) and
 * the Host it sends the origin. Its API reads and sets only reCAPTCHA, address
 * lists, the cache and traffic figures (./projectShield/api.ts). So FCP builds
 * nothing at Shield. A front is one of the hostnames the operator added to
 * the site and listed on the account (the pool, lib/edges/hostnamePool.ts),
 * and a provisioned edge is:
 *
 *  1. `create_dns_record` (`dns-a`): the hostname's A record, pointing at the
 *     site's Shield IPv4 (the location's `ipv4`), written through the
 *     location's DNS account, never proxied, commented with the edge's name.
 *     Shield takes no CNAME: each hostname needs its own address records.
 *  2. `create_dns_record` (`dns-aaaa`): its AAAA record, when the location
 *     names the site's Shield IPv6.
 *  3. `await_tls`: wait until Shield answers a TLS handshake for the hostname
 *     at that address with a certificate valid for it. Until then the step
 *     reports `hostname_not_served`: the name is not on the site yet, its
 *     ownership record is missing, or the certificate is still being issued.
 *
 * A pool name loses its records when the front is destroyed. Before a front
 * takes it, it has no record, or the one its operator made while adding the
 * name at Shield (Shield's own setup asks for it).
 *
 * What FCP cannot see. The site's origin and its Host switch are not readable.
 * A site fronts ONE origin, so an account is good for one node; the front
 * qualification (a real tunnel through the front, to this node) is what
 * proves the site dials it. WebSocket is not in Shield's documentation either:
 * the same tunnel decides. Measured on a live site: the upgrade passes, and
 * Shield closes every upgraded connection 30 seconds after it opened,
 * whatever crosses it (docs/edges.md § "Google Project Shield fronts").
 *
 * Ownership. A record is this edge's only when its comment is the edge's
 * name. One record is taken over (given that comment): the hand-made record
 * of a listed name, which is the only record of its type at the name, already
 * points at the site address and carries no comment. Anything else at the
 * name (another comment, another address, a second record, a CNAME) is never
 * adopted, changed or deleted.
 */
import type {
  ChildResource,
  CredentialTestResult,
  Discovery,
  DnsZoneConfig,
  EdgeDescription,
  EdgeProvider,
  EdgeSpec,
  InspectResult,
  Inventory,
  Ledger,
  LedgerResource,
  LocationCheckResult,
  ProjectShieldConfig,
  ReadinessState,
  ResourceStep,
  StepOutcome,
} from './types';
import { metaOf, resourcesOfKind } from './types';
import { EdgeProviderError, credentialTestFailure, refusedCreate } from './http';
import { isFirstLevelUnder, normalizeZoneName } from '../hostname';
import { addressFamily } from '../ip';
import { sameAddress as sameHostAddress } from '../hosts';
import type { DnsClient, DnsRecord, DnsRecordType } from './dns/types';
import { readAllowlistCount, readRecaptcha, readTraffic } from './projectShield/api';
import {
  ProjectShieldTemplate,
  PROJECT_SHIELD_TEMPLATE_FIELDS,
  type ProjectShieldTemplateParams,
} from './templates';
import { deepMerge, defaultsOf } from './options';

export { ProjectShieldTemplate, PROJECT_SHIELD_TEMPLATE_FIELDS } from './templates';
export type { ProjectShieldTemplateParams } from './templates';

// --- DNS client and serving probe injection ---------------------------------------------------

type DnsClientFactory = (cfg: DnsZoneConfig) => DnsClient | Promise<DnsClient>;
let dnsFactory: DnsClientFactory | null = null;
/** Test seam: an in-memory DnsClient. */
export function __setProjectShieldDnsClientFactory(f: DnsClientFactory | null): void {
  dnsFactory = f;
}

async function dnsClientFor(cfg: ProjectShieldConfig): Promise<DnsClient> {
  const dns = cfg.dns;
  if (!dns)
    throw refusal('dns', 'dns_account_missing', 'the referenced DNS account is not resolved');
  if (dnsFactory) return await dnsFactory(dns);
  const mod = await import('./dns/clients');
  return mod.dnsClientForZone(dns);
}

/**
 * Whether Shield serves a hostname: one TLS handshake at the site's address
 * with the hostname as SNI. `ready` = the chain verifies and names the
 * hostname; `pending` = it answered otherwise (another certificate, or the
 * handshake was refused: the name is not served yet); `unknown` = no answer.
 */
export type ShieldServingProbe = (opts: {
  address: string;
  hostname: string;
  timeoutMs: number;
}) => Promise<ReadinessState>;

const tlsServingProbe: ShieldServingProbe = async ({ address, hostname, timeoutMs }) => {
  const tls = await import('node:tls');
  return new Promise<ReadinessState>((resolve) => {
    let settled = false;
    const done = (r: ReadinessState) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(r);
    };
    // The chain is checked by hand so a certificate for another name reads as
    // "not served yet" instead of a thrown error.
    const socket = tls.connect(
      {
        host: address,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
        ALPNProtocols: ['http/1.1'],
      },
      () => {
        const cert = socket.getPeerCertificate();
        const named = !!cert && tls.checkServerIdentity(hostname, cert) === undefined;
        done(socket.authorized && named ? 'ready' : 'pending');
      },
    );
    socket.setTimeout(timeoutMs, () => done('unknown'));
    // A refused handshake (no certificate for this name) is an answer.
    socket.on('error', (err: NodeJS.ErrnoException) =>
      done(
        err.code === 'ETIMEDOUT' || err.code === 'ENETUNREACH' || err.code === 'EHOSTUNREACH'
          ? 'unknown'
          : 'pending',
      ),
    );
  });
};

let servingProbe: ShieldServingProbe = tlsServingProbe;
/** Test seam: answer the serving probe without opening a socket. */
export function __setProjectShieldServingProbe(f: ShieldServingProbe | null): void {
  servingProbe = f ?? tlsServingProbe;
}

const SERVING_PROBE_TIMEOUT_MS = 8_000;

// --- small helpers ---------------------------------------------------------------------------

function refusal(step: string, code: string, why: string, retryable = false): EdgeProviderError {
  return new EdgeProviderError(`projectShield ${step}: ${why}`, {
    provider: 'projectShield',
    step,
    code,
    retryable,
    timedOut: false,
  });
}

/**
 * Whether a record's content is that address, however either is written: a
 * DNS provider may store an IPv6 in its compressed form (Gandi does) while the
 * location holds it expanded.
 */
const sameAddress = (a: string | undefined, b: string | undefined) =>
  !!a && !!b && sameHostAddress(a, b);

function requireHostname(spec: EdgeSpec, step: string): string {
  if (!spec.hostname) throw refusal(step, 'hostname_missing', 'the spec carries no hostname');
  return normalizeZoneName(spec.hostname);
}

/** The template with every option the operator left unset at its declared default. */
export function effectiveProjectShieldParams(
  tpl: Partial<ProjectShieldTemplateParams>,
): ProjectShieldTemplateParams & Required<Pick<ProjectShieldTemplateParams, 'overrideHost'>> {
  return deepMerge(defaultsOf(PROJECT_SHIELD_TEMPLATE_FIELDS), tpl) as ProjectShieldTemplateParams &
    Required<Pick<ProjectShieldTemplateParams, 'overrideHost'>>;
}

/**
 * The refusals decided before any call: the front's name sits one label under
 * the location's zone, the location names the site's address, an origin
 * transport is declared, and a node that receives its own address as Host is
 * addressed by a name (an address literal is no Host a node's certificate names).
 */
export function assertProjectShieldPlan(
  cfg: ProjectShieldConfig,
  spec: EdgeSpec,
  tpl: Partial<ProjectShieldTemplateParams>,
  step = 'plan',
): void {
  const hostname = requireHostname(spec, step);
  if (!cfg.zoneName || !isFirstLevelUnder(hostname, cfg.zoneName))
    throw refusal(step, 'hostname_not_in_zone', 'the hostname is not one label under the zone');
  if (!cfg.ipv4 || addressFamily(cfg.ipv4) !== 'v4')
    throw refusal(step, 'shield_address_missing', 'the location names no Project Shield IPv4');
  if (!spec.originTransport)
    throw refusal(step, 'origin_transport_missing', 'the slot declares no origin transport');
  const address = spec.listeners[0]?.members[0]?.address;
  if (!address) throw refusal(step, 'spec_invalid', 'the spec has no origin member');
  if (
    effectiveProjectShieldParams(tpl).overrideHost === 'origin' &&
    addressFamily(address.trim().replace(/^\[|\]$/g, '')) !== null
  )
    throw refusal(step, 'origin_not_a_name', 'the node address sent as Host is not a name');
}

const candidateOf = (r: ChildResource): ChildResource => ({
  ...r,
  meta: { ...(r.meta ?? {}), candidate: true },
});

function recordResource(
  record: DnsRecord,
  dns: DnsClient,
  ownership: 'created' | 'adopted' = 'created',
): ChildResource {
  return {
    kind: 'dns_record',
    resourceId: record.id,
    ownership,
    meta: {
      role: 'traffic',
      type: record.type,
      dnsAccountId: dns.accountId,
      zoneId: dns.zoneId,
      recordId: record.id,
      name: record.name,
      content: record.content,
    },
  };
}

/** The edge's own records (a candidate discovery could not prove its own is never one). */
function ownRecords(ledger: Ledger): LedgerResource[] {
  return resourcesOfKind(ledger, 'dns_record').filter((r) => metaOf(r).candidate !== true);
}

/** The front's hostname as the ledger records it. */
export function projectShieldHostnameOf(ledger: Ledger): string | undefined {
  for (const r of ownRecords(ledger)) {
    const name = metaOf(r).name;
    if (typeof name === 'string' && name) return normalizeZoneName(name);
  }
  return undefined;
}

// --- steps -----------------------------------------------------------------------------------

const STEP_IDS = { a: 'dns-a', aaaa: 'dns-aaaa', await: 'await-tls' } as const;

function planSteps(cfg: ProjectShieldConfig, spec: EdgeSpec): ResourceStep[] {
  const hostname = requireHostname(spec, 'plan');
  const record = (id: string): ResourceStep => ({
    id,
    kind: 'create_dns_record',
    resourceName: hostname,
    discoverability: 'by_name',
  });
  return [
    record(STEP_IDS.a),
    ...(cfg.ipv6 ? [record(STEP_IDS.aaaa)] : []),
    { id: STEP_IDS.await, kind: 'await_tls', resourceName: hostname, discoverability: 'by_name' },
  ];
}

/** The record a DNS step writes: its type and the site address it points at. */
function recordOf(
  cfg: ProjectShieldConfig,
  step: ResourceStep,
): { type: DnsRecordType; content: string } {
  if (step.id === STEP_IDS.aaaa) {
    if (!cfg.ipv6 || addressFamily(cfg.ipv6) !== 'v6')
      throw refusal(step.id, 'shield_address_missing', 'the location names no Project Shield IPv6');
    return { type: 'AAAA', content: cfg.ipv6 };
  }
  if (!cfg.ipv4 || addressFamily(cfg.ipv4) !== 'v4')
    throw refusal(step.id, 'shield_address_missing', 'the location names no Project Shield IPv4');
  return { type: 'A', content: cfg.ipv4 };
}

/**
 * What sits at the name for one record type: this edge's own record (by its
 * comment), and the records that would answer instead of or beside it (the
 * same type, or a CNAME, which excludes every other type).
 */
async function recordsAt(
  dns: DnsClient,
  hostname: string,
  type: DnsRecordType,
  marker: string,
): Promise<{ ours: DnsRecord | undefined; foreign: DnsRecord[] }> {
  const all = await dns.findRecordsByName(hostname);
  const ours = all.find((r) => r.type === type && r.comment === marker);
  const foreign = all.filter(
    (r) => r !== ours && (r.type === type || r.type === 'CNAME') && r.comment !== marker,
  );
  return { ours, foreign };
}

/**
 * The record the operator made by hand for this name, when that is all that
 * stands in the step's way: one record, of the step's type, at the site
 * address, with no marker. A record with a marker is somebody's (another
 * edge's, another deployment's) and one at another address serves something
 * else, so neither is ever this.
 */
function handMadeRecord(foreign: DnsRecord[], content: string): DnsRecord | undefined {
  const [only] = foreign;
  if (!only || foreign.length !== 1) return undefined;
  if (only.type === 'CNAME' || only.comment) return undefined;
  return sameAddress(only.content, content) ? only : undefined;
}

async function writeAddressRecord(
  cfg: ProjectShieldConfig,
  step: ResourceStep,
  spec: EdgeSpec,
  tpl: Partial<ProjectShieldTemplateParams>,
): Promise<StepOutcome> {
  const hostname = requireHostname(spec, step.id);
  const { type, content } = recordOf(cfg, step);
  const ttl = typeof tpl.dnsTtl === 'number' && tpl.dnsTtl >= 60 ? tpl.dnsTtl : undefined;
  const dns = await dnsClientFor(cfg);
  const { ours, foreign } = await recordsAt(dns, hostname, type, spec.name);
  const args = {
    type,
    name: hostname,
    content,
    // Never through the DNS provider's own proxy: the name must reach Shield.
    proxied: false,
    comment: spec.name,
    ...(ttl ? { ttl } : {}),
  };
  if (ours) {
    if (sameAddress(ours.content, content))
      return {
        status: 'done',
        resources: [recordResource(ours, dns, 'adopted')],
        addresses: { hostname },
      };
    if (!dns.updateRecord)
      return { status: 'partial', resources: [], code: 'dns_record_exists', refused: true };
    const moved = await dns.updateRecord(ours.id, args);
    return { status: 'done', resources: [recordResource(moved, dns)], addresses: { hostname } };
  }
  // The operator's own record for this name becomes the edge's: marked, and
  // taken off the DNS provider's proxy if it was put behind it.
  const handMade = handMadeRecord(foreign, content);
  if (handMade && dns.updateRecord) {
    const taken = await dns.updateRecord(handMade.id, args);
    return {
      status: 'done',
      resources: [recordResource(taken, dns, 'adopted')],
      addresses: { hostname },
    };
  }
  if (foreign.length > 0)
    return { status: 'partial', resources: [], code: 'dns_record_exists', refused: true };
  let record: DnsRecord;
  try {
    record = await dns.createRecord(args);
  } catch (e) {
    const refused = refusedCreate(e, 'create_refused');
    if (refused) return refused;
    throw e;
  }
  return { status: 'done', resources: [recordResource(record, dns)], addresses: { hostname } };
}

/** One look at whether Shield serves the name; the step stays requested until it does. */
async function awaitServing(cfg: ProjectShieldConfig, hostname: string): Promise<StepOutcome> {
  if (!cfg.ipv4) throw refusal(STEP_IDS.await, 'shield_address_missing', 'no Project Shield IPv4');
  const state = await servingProbe({
    address: cfg.ipv4,
    hostname,
    timeoutMs: SERVING_PROBE_TIMEOUT_MS,
  });
  if (state === 'ready') return { status: 'done', resources: [], addresses: { hostname } };
  return { status: 'requested', opRef: hostname, resources: [], code: 'hostname_not_served' };
}

// --- the adapter -----------------------------------------------------------------------------

export const projectShieldProvider: EdgeProvider<ProjectShieldConfig, ProjectShieldTemplateParams> =
  {
    id: 'projectShield',
    templateSchema: ProjectShieldTemplate(),
    templateFields: PROJECT_SHIELD_TEMPLATE_FIELDS,
    defaultTemplate: ProjectShieldTemplate().parse({}),

    /**
     * The key is the site's: it reads the site's allowlists and its reCAPTCHA
     * switch. Shield answers a wrong key, a wrong site id and a site with API
     * access switched off with one sentence, kept as the test's detail.
     */
    async testCredentials(cfg): Promise<CredentialTestResult> {
      try {
        const allowlists = await readAllowlistCount(cfg, 'test');
        const recaptcha = await readRecaptcha(cfg, 'test');
        return {
          ok: true,
          detail: `recaptcha=${recaptcha ? 'on' : 'off'}; allowlists=${allowlists}`,
          observed: { shieldRecaptcha: recaptcha ? 'on' : 'off' },
        };
      } catch (e) {
        return credentialTestFailure(e);
      }
    },

    /**
     * One location is usable: the key reads the site; the DNS account reads
     * the zone (active, the name the location recorded); and the site's
     * reCAPTCHA is off (a member's app is not a browser: it cannot pass the
     * challenge, so no tunnel gets through a site that has it on). How many
     * pool names sit under this zone is recorded.
     */
    async checkLocation(cfg): Promise<LocationCheckResult> {
      const detail: string[] = [];
      try {
        await readAllowlistCount(cfg, 'location');
        const recaptcha = await readRecaptcha(cfg, 'location');
        const dns = await dnsClientFor(cfg);
        const zone = await dns.readZone();
        const zoneName = normalizeZoneName(zone.name);
        const pool = (cfg.hostnames ?? []).filter((h) => isFirstLevelUnder(h, zoneName));
        const observed: Record<string, string> = {
          zoneStatus: zone.status,
          shieldRecaptcha: recaptcha ? 'on' : 'off',
          shieldHostnames: String(pool.length),
          ...(zone.plan ? { zonePlan: zone.plan } : {}),
        };
        const out = (code?: string): LocationCheckResult => ({
          ok: !code,
          ...(code ? { code } : {}),
          detail: detail.join(' '),
          observed,
          label: zoneName,
          zoneName,
        });
        if (cfg.zoneName && zoneName !== normalizeZoneName(cfg.zoneName))
          return out('zone_name_mismatch');
        if (zone.paused || zone.status !== 'active') return out('zone_not_active');
        if (recaptcha) {
          detail.push('reCAPTCHA is on for the site: an app cannot pass its challenge.');
          return out('shield_recaptcha_on');
        }
        if (pool.length === 0)
          detail.push('No hostname listed on the account sits one label under this zone.');
        return out();
      } catch (e) {
        const failed = credentialTestFailure(e);
        if (failed.code === 'error' || !(e instanceof EdgeProviderError) || e.meta.retryable)
          throw e;
        return { ok: false, code: failed.code, detail: failed.detail };
      }
    },

    planProvision(cfg, spec, tpl) {
      assertProjectShieldPlan(cfg, spec, tpl ?? {}, 'plan');
      return planSteps(cfg, spec);
    },

    async runStep(cfg, step, spec, tpl): Promise<StepOutcome> {
      switch (step.kind) {
        case 'create_dns_record':
          return writeAddressRecord(cfg, step, spec, tpl ?? {});
        case 'await_tls':
          return awaitServing(cfg, requireHostname(spec, step.id));
        default:
          throw refusal(step.id, 'unknown_step', `unknown step kind ${step.kind}`);
      }
    },

    /** The wait for Shield to serve the name. */
    async pollStep(cfg, step, opRef): Promise<StepOutcome> {
      if (step.kind === 'await_tls') return awaitServing(cfg, opRef);
      throw refusal(step.id, 'unknown_step', 'not a polled step');
    },

    async discover(cfg, step, spec, ledger): Promise<Discovery> {
      const hostname = spec.hostname
        ? normalizeZoneName(spec.hostname)
        : projectShieldHostnameOf(ledger);
      if (!hostname) return { status: 'confirmed_absent' };
      switch (step.kind) {
        case 'create_dns_record': {
          const { type, content } = recordOf(cfg, step);
          const dns = await dnsClientFor(cfg);
          // The listing by exact name is authoritative: absent is safe to act on.
          const { ours, foreign } = await recordsAt(dns, hostname, type, spec.name);
          if (ours) {
            // Ours but pointing elsewhere: not done, the step moves it.
            if (!sameAddress(ours.content, content)) return { status: 'confirmed_absent' };
            return {
              status: 'found',
              resources: [recordResource(ours, dns, 'adopted')],
              addresses: { hostname },
            };
          }
          if (foreign.length === 0) return { status: 'confirmed_absent' };
          // A hand-made record the step takes over is not the edge's yet.
          if (dns.updateRecord && handMadeRecord(foreign, content))
            return { status: 'confirmed_absent' };
          return {
            status: 'ambiguous',
            candidates: foreign.map((r) => candidateOf(recordResource(r, dns, 'adopted'))),
          };
        }
        case 'await_tls': {
          if (!cfg.ipv4) return { status: 'unresolved' };
          const state = await servingProbe({
            address: cfg.ipv4,
            hostname,
            timeoutMs: SERVING_PROBE_TIMEOUT_MS,
          });
          return state === 'ready'
            ? { status: 'found', resources: [], addresses: { hostname } }
            : { status: 'unresolved' };
        }
        default:
          return { status: 'confirmed_absent' };
      }
    },

    async describe(cfg, ledger): Promise<EdgeDescription> {
      const own = ownRecords(ledger);
      const hostname = projectShieldHostnameOf(ledger);
      if (own.length === 0 || !hostname)
        return { state: 'pending', addresses: {}, health: 'unknown', code: 'no_service_yet' };
      const dns = await dnsClientFor(cfg);
      const live: DnsRecord[] = [];
      for (const r of own) {
        const id = metaOf(r).recordId;
        const rec = await dns.getRecord(typeof id === 'string' ? id : r.resourceId);
        if (rec) live.push(rec);
      }
      if (live.length === 0) return { state: 'gone', addresses: {}, health: 'unknown' };
      // Every record the edge made is there and still points at the site.
      const points =
        live.length === own.length &&
        live.every((r) => sameAddress(r.content, r.type === 'AAAA' ? cfg.ipv6 : cfg.ipv4));
      const certificate: ReadinessState = cfg.ipv4
        ? await servingProbe({
            address: cfg.ipv4,
            hostname,
            timeoutMs: SERVING_PROBE_TIMEOUT_MS,
          })
        : 'unknown';
      const ready = points && certificate === 'ready';
      return {
        state: ready ? 'active' : 'pending',
        addresses: { hostname },
        // The records and the certificate say nothing about the origin (memberHealth false).
        health: 'unknown',
        ...(certificate === 'pending' ? { code: 'hostname_not_served' } : {}),
        readiness: { dns: points ? 'ready' : 'pending', certificate },
      };
    },

    /**
     * The front's records as the DNS account holds them, and the SITE's last
     * hour of traffic (every hostname of the site together; Shield allows 30
     * such reads a day, so a refused one is reported, not retried).
     */
    async inspect(cfg, ledger): Promise<InspectResult> {
      const hostname = projectShieldHostnameOf(ledger);
      if (!hostname) throw refusal('inspect', 'ledger_incomplete', 'no record yet');
      const dns = await dnsClientFor(cfg);
      const records = (await dns.findRecordsByName(hostname)).map((r) => ({
        type: r.type,
        name: r.name,
        content: r.content,
      }));
      let recaptcha: boolean | string;
      try {
        recaptcha = await readRecaptcha(cfg, 'inspect');
      } catch (e) {
        recaptcha = e instanceof EdgeProviderError ? (e.meta.code ?? 'unread') : 'unread';
      }
      let traffic: Awaited<ReturnType<typeof readTraffic>> | string;
      try {
        traffic = await readTraffic(cfg, 'inspect');
      } catch (e) {
        traffic =
          e instanceof EdgeProviderError
            ? e.meta.status === 429
              ? 'rate_limited'
              : (e.meta.code ?? 'unread')
            : 'unread';
      }
      return {
        summary: {
          status: records.length > 0 ? 'records_present' : 'no_records',
          addresses: { hostname },
          // The origin is the site's own setting: Shield does not report it.
          members: [],
          listeners: [{ port: 443, protocol: 'https' }],
        },
        raw: { records, site: { recaptcha, trafficLastHour: traffic } },
      };
    },

    /** Nothing to list: Shield reports no site, hostname or origin. */
    async inventory(): Promise<Inventory> {
      return { loadBalancers: [], ips: [], flavors: [] };
    },

    /** The edge's own records, newest first; a candidate is never destroyed. */
    planDestroy(_cfg, ledger) {
      return ledger.resources
        .filter((r) => r.deleteState !== 'confirmed_gone' && metaOf(r).candidate !== true)
        .reverse();
    },

    /**
     * A delete answers at once; the dispatcher runs this again to confirm, and
     * a record no longer there is `confirmed_gone`. The hostname itself stays
     * on the Shield site: only its operator can remove it there.
     */
    async runDestroy(cfg, r) {
      if (metaOf(r).candidate === true) return { status: 'confirmed_gone' };
      if (r.kind !== 'dns_record') return { status: 'unresolved' };
      const dns = await dnsClientFor(cfg);
      const meta = metaOf(r);
      const id = typeof meta.recordId === 'string' ? meta.recordId : r.resourceId;
      if ((await dns.getRecord(id)) === null) return { status: 'confirmed_gone' };
      await dns.deleteRecord(id);
      return { status: 'delete_requested' };
    },
  };
