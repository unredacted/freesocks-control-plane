/**
 * DNS in the subscription templates (pure; unit-tested).
 *
 * The templates never name a resolver for the member's own network. The one
 * lookup an app has to make there, the address of a server's name (the tunnel
 * is not up yet), uses the device's own DNS: Mihomo and Stash
 * `proxy-server-nameserver: [system]`, sing-box a `local` server. Whatever the
 * member set up (their network's resolver, Private DNS, dnscrypt) answers it.
 *
 * The one setting is `tunnel` (the `templates.dns.tunnel` row of
 * `appSettings`, read by convex/templateDns.ts): the resolver an app asks
 * THROUGH the tunnel for what it cannot answer with a made-up address. The
 * query leaves from the node, never from the member's network. sing-box asks
 * it over DNS over TLS; Mihomo and Stash in plain DNS inside the tunnel.
 *
 * On a backend whose nodes answer DNS themselves (Node DNS on), every
 * template names `NODE_RESOLVER_PLACEHOLDER` instead, in plain DNS: the node
 * answers it, and nothing else ever could.
 *
 * The value is a public IPv4 literal: a name would need a resolver of its own
 * before it could be asked. A write that is anything else is refused
 * (`parseTemplateDns`) and a stored value that is anything else reads as the
 * default (`templateDnsFrom`).
 */
import { isIpv4Literal, isPublicIpLiteral } from '../../edges/ip';

export interface TemplateDns {
  /** Asked through the tunnel for everything but address lookups. */
  tunnel: string;
  /**
   * The backend's nodes answer every port-53 query themselves (Node DNS on,
   * convex/nodeResolver.ts): `tunnel` is then `NODE_RESOLVER_PLACEHOLDER`, and
   * sing-box asks it in plain DNS, which the node's rule catches (DNS over TLS
   * is not DNS to Xray and would pass it by).
   */
  viaNode?: boolean;
}

/**
 * What the templates name on a backend whose nodes answer DNS themselves: an
 * address with nothing behind it (RFC 5737 TEST-NET-1). The node's port-53
 * rule catches the query whatever address it was sent to; where that rule is
 * missing, the query reaches nothing, so tunnel DNS fails instead of going to
 * a public resolver. Never stored, never a setting.
 */
export const NODE_RESOLVER_PLACEHOLDER = '192.0.2.53';

/** The templates' DNS for a backend whose nodes answer it. */
export function viaNodeResolver(): TemplateDns {
  return { tunnel: NODE_RESOLVER_PLACEHOLDER, viaNode: true };
}

export const TEMPLATE_DNS_DEFAULTS: TemplateDns = { tunnel: '1.1.1.1' };

export const TEMPLATE_DNS_KEYS = { tunnel: 'templates.dns.tunnel' } as const;

/**
 * The retired on-device resolver list. Nothing reads it: a stored row is left
 * alone and never reaches a config.
 */
export const RETIRED_DIRECT_KEY = 'templates.dns.direct';

/** What the Clash-format templates (Mihomo, Stash) name for the device's own DNS. */
export const DEVICE_DNS = 'system';

/** A resolver address as stored: a public IPv4 literal, trimmed; else null. */
export function resolverAddress(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const s = v.trim();
  return isIpv4Literal(s) && isPublicIpLiteral(s) ? s : null;
}

export type ParsedTemplateDns = { ok: true; value: TemplateDns } | { ok: false; message: string };

/** A write, checked strictly. */
export function parseTemplateDns(input: { tunnel?: unknown }): ParsedTemplateDns {
  const tunnel = resolverAddress(input.tunnel);
  if (!tunnel)
    return { ok: false, message: `"${shown(input.tunnel)}" is not a public IPv4 address` };
  return { ok: true, value: { tunnel } };
}

/** What a refusal quotes back: short, and never more than the admin typed. */
function shown(v: unknown): string {
  return typeof v === 'string' ? v.trim().slice(0, 45) : '';
}

/** What is stored, read fail-safe: a value that does not parse is the default. */
export function templateDnsFrom(raw: { tunnel?: unknown }): TemplateDns {
  return { tunnel: resolverAddress(raw.tunnel) ?? TEMPLATE_DNS_DEFAULTS.tunnel };
}

export function sameTemplateDns(a: TemplateDns, b: TemplateDns): boolean {
  return a.tunnel === b.tunnel && !!a.viaNode === !!b.viaNode;
}
