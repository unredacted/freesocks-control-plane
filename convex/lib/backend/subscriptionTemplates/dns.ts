/**
 * The DNS resolvers the subscription templates name (pure; unit-tested). They
 * are settings, not template text: the `templates.dns.*` rows of `appSettings`
 * (read by convex/templateDns.ts), with the values below when nothing is stored.
 *
 *  - `direct`: the resolvers an app asks in plain DNS on the member's OWN
 *    network, outside the tunnel, for the address of a server's name (nothing
 *    else can be asked there: the tunnel is not up yet). Mihomo and Stash list
 *    them as `proxy-server-nameserver` (that lookup) and `nameserver`; Mihomo's
 *    `respect-rules` and Stash's `follow-rule` send the `nameserver` queries
 *    through the tunnel. The
 *    legacy Clash core only has `nameserver`. sing-box asks the first. Mihomo
 *    asks every listed resolver at once, so each one added is another query
 *    per lookup: the default is one.
 *  - `tunnel`: the resolver a sing-box app asks THROUGH the tunnel, over DNS
 *    over TLS, for every query that is not an address lookup (address lookups
 *    get a fake address and are resolved at the far end).
 *
 * Every value is a public IPv4 literal. A name would need a resolver of its
 * own before it could be asked, and an address an app cannot reach leaves it
 * unable to find any server, so a write that is anything else is refused
 * (`parseTemplateDns`) and a stored value that is anything else reads as the
 * default (`templateDnsFrom`): a bad row never reaches a member's config.
 */
import { isIpv4Literal, isPublicIpLiteral } from '../../edges/ip';

export interface TemplateDns {
  /** Asked on the member's own network for a server's address. Ordered, no repeats. */
  direct: string[];
  /** Asked through the tunnel (DNS over TLS) for everything but address lookups. */
  tunnel: string;
}

export const TEMPLATE_DNS_DEFAULTS: TemplateDns = {
  direct: ['1.1.1.1'],
  tunnel: '1.1.1.1',
};

export const TEMPLATE_DNS_KEYS = {
  direct: 'templates.dns.direct',
  tunnel: 'templates.dns.tunnel',
} as const;

export const TEMPLATE_DNS_BOUNDS = { direct: { min: 1, max: 4 } } as const;

/** A resolver address as stored: a public IPv4 literal, trimmed; else null. */
export function resolverAddress(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const s = v.trim();
  return isIpv4Literal(s) && isPublicIpLiteral(s) ? s : null;
}

export type TemplateDnsField = keyof TemplateDns;
export type ParsedTemplateDns =
  { ok: true; value: TemplateDns } | { ok: false; field: TemplateDnsField; message: string };

const NOT_AN_ADDRESS = 'is not a public IPv4 address';

/** A write, checked strictly: the whole input is taken or none of it. */
export function parseTemplateDns(input: { direct?: unknown; tunnel?: unknown }): ParsedTemplateDns {
  const B = TEMPLATE_DNS_BOUNDS.direct;
  if (!Array.isArray(input.direct) || input.direct.length < B.min || input.direct.length > B.max)
    return { ok: false, field: 'direct', message: `Enter ${B.min} to ${B.max} resolvers` };
  const direct: string[] = [];
  for (const raw of input.direct) {
    const a = resolverAddress(raw);
    if (!a) return { ok: false, field: 'direct', message: `"${shown(raw)}" ${NOT_AN_ADDRESS}` };
    if (direct.includes(a))
      return { ok: false, field: 'direct', message: `${a} is listed more than once` };
    direct.push(a);
  }
  const tunnel = resolverAddress(input.tunnel);
  if (!tunnel)
    return { ok: false, field: 'tunnel', message: `"${shown(input.tunnel)}" ${NOT_AN_ADDRESS}` };
  return { ok: true, value: { direct, tunnel } };
}

/** What a refusal quotes back: short, and never more than the admin typed. */
function shown(v: unknown): string {
  return typeof v === 'string' ? v.trim().slice(0, 45) : '';
}

/**
 * What is stored, read fail-safe: a field that does not parse is the default
 * for that field alone, so one bad row cannot take the other with it.
 */
export function templateDnsFrom(raw: { direct?: unknown; tunnel?: unknown }): TemplateDns {
  const D = TEMPLATE_DNS_DEFAULTS;
  const direct = parseTemplateDns({ direct: raw.direct, tunnel: D.tunnel });
  return {
    direct: direct.ok ? direct.value.direct : [...D.direct],
    tunnel: resolverAddress(raw.tunnel) ?? D.tunnel,
  };
}

export function sameTemplateDns(a: TemplateDns, b: TemplateDns): boolean {
  return a.tunnel === b.tunnel && a.direct.join(',') === b.direct.join(',');
}

/** The entries of a YAML `nameserver` list, at the indent the templates use. */
export function nameserverLines(dns: TemplateDns, indent = '    '): string {
  return dns.direct.map((a) => `${indent}- ${a}`).join('\n');
}
