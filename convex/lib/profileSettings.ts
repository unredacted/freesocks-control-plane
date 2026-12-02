/**
 * A member's own profile settings (the account page's "Advanced settings"),
 * and what they change in the configuration the member's apps fetch (pure;
 * unit-tested).
 *
 * Only settings FCP itself controls belong here: a value the app writes over
 * the profile would be a switch that does nothing. The apps write their own
 * TUN block (Clash Verge Rev, Clash Meta for Android, Clash Party and FlClash
 * all replace the profile's `tun.dns-hijack` with their own setting), so TUN
 * DNS hijacking is not one of them; the DNS section is.
 *
 *  - `ownResolver`: the member runs their own DNS resolver on the device
 *    (dnscrypt-proxy, a local DNS-over-HTTPS client and the like). A
 *    Clash-format body (Clash, Mihomo, Stash) then answers DNS with real
 *    addresses (`dns.enhanced-mode: redir-host`) instead of addresses from the
 *    fake-ip range. The app's TUN still answers what it hijacks, so the
 *    resolver's own lookups through the tunnel (its start-up resolvers, its
 *    network check) get real addresses it can keep, never fake ones that stop
 *    working once the app restarts.
 *
 * Applied when a body is SERVED, after the per-User-Agent cache
 * (lib/subscriptionBodies.ts keeps the body without them), so a change takes
 * effect on the next fetch and the answer's ETag moves with it. A mirror's
 * objects are rendered with them (convex/storage.ts). Fail-open: a body it
 * cannot read, or one already as the settings want it, comes back verbatim.
 */
import YAML from 'yaml';

export interface ProfileSettings {
  /** The member runs their own DNS resolver: real addresses, no fake-ip range. */
  ownResolver: boolean;
}

export const DEFAULT_PROFILE_SETTINGS: ProfileSettings = { ownResolver: false };

/** The stored shape (`users.profileSettings`): every key optional, unset = default. */
export interface StoredProfileSettings {
  ownResolver?: boolean;
}

/** The settings a stored row means (an absent row or key is the default). */
export function profileSettingsOf(
  stored: StoredProfileSettings | null | undefined,
): ProfileSettings {
  return { ownResolver: stored?.ownResolver === true };
}

/** Whether any setting differs from the default (nothing to apply otherwise). */
export function hasProfileSettings(settings: ProfileSettings | null | undefined): boolean {
  return settings?.ownResolver === true;
}

/** The DNS mode a body gets for a member with their own resolver. */
export const OWN_RESOLVER_DNS_MODE = 'redir-host';

/** The `dns` keys that only mean something in fake-ip mode. */
const FAKE_IP_KEYS = ['fake-ip-range', 'fake-ip-range6', 'fake-ip-filter', 'fake-ip-filter-mode'];

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Whether the text is a Clash-format body (the same test the other finishers use). */
function looksClash(trimmed: string): boolean {
  return !!trimmed && !/^[{[<]/.test(trimmed) && /^proxies:/m.test(trimmed);
}

/** Set a body's `dns` section to real addresses. True when it changed. */
function useRealAddresses(doc: Obj): boolean {
  const dns = doc.dns;
  // No DNS section, or one that is off: the app resolves without fake-ip anyway.
  if (!isObj(dns) || dns.enable === false) return false;
  let changed = false;
  if (dns['enhanced-mode'] !== OWN_RESOLVER_DNS_MODE) {
    dns['enhanced-mode'] = OWN_RESOLVER_DNS_MODE;
    changed = true;
  }
  for (const key of FAKE_IP_KEYS) {
    if (key in dns) {
      delete dns[key];
      changed = true;
    }
  }
  return changed;
}

/**
 * The body a member with these settings is handed. Default settings, any body
 * that is not Clash-format (links, sing-box or Xray JSON, an HTML page) and any
 * parse failure come back verbatim.
 */
export function applyProfileSettings(
  content: string,
  settings: ProfileSettings | null | undefined,
): string {
  if (!hasProfileSettings(settings)) return content;
  try {
    const trimmed = content.trim();
    if (!looksClash(trimmed)) return content;
    const doc = YAML.parse(trimmed) as unknown;
    if (!isObj(doc)) return content;
    const changed = settings!.ownResolver ? useRealAddresses(doc) : false;
    return changed ? YAML.stringify(doc, { lineWidth: 0 }) : content;
  } catch {
    return content;
  }
}
