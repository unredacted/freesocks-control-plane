/**
 * The Providers tab and an account's page in words (pure; unit-tested in
 * providerWords.test.ts). One rule per fact, so the list card, the account
 * header and the account's tabs never disagree:
 *
 *   in use  = the account's published addresses   (providers/usage `published`)
 *   spare   = its standby addresses               (`standby`)
 *   retiring = its draining addresses             (`draining`)
 *
 * and a location's three numbers are the same split of the same addresses
 * (they add up to the account's).
 *
 * Exports:
 *   accountPill(account)            the ONE state pill: Off / Can't connect / Not tested / At its limit / Trusted / Not trusted
 *   accountNext(account)            what a card that is not trusted asks: one line and its button
 *   kindLine(account)               "Load balancers · 4 locations", "CDN names · 1 zone"
 *   inUseWords(counts)              { value, unit } for "5 +2 spare"
 *   monthWords(cost)                { value, unit } for "41 of 80 EUR" (null: nothing known)
 *   capShare(cost)                  the bar under it: share of the monthly limit and its tone (null: no limit)
 *   amount(n)                       a whole number from 10 up, one decimal below
 *   headerLine(accounts)            "3 accounts · about 64 EUR this month"
 *   accountVerdict(account, counts) the account header's one sentence
 *   accountProblems(account)        Action needed rows on the account Overview
 *   locationPill(location)          a location's ONE pill
 *   locationFacts(counts, max)      "2 in use · 1 spare · limit 8"
 *   poolPill(entry)                 an address in use: In use / Offline / Blocked in N countries
 *   addressOf(addresses)            the hostname, else IPv4, else IPv6
 */
import type { EdgeProviderId } from '../../../../../shared/contracts/edgeProviderIds';
import { codeLabel } from '../../../../lib/edgeCodes';
import { EDGE_PROVIDER_META } from '../../../../lib/edgeProviderMeta';
import type { PillKind, UiTone } from '../../servers/ui/parts';
import { holdsAddresses } from './accountWords';

export interface Pill {
  kind: PillKind;
  label: string;
}

interface AccountLike {
  provider: EdgeProviderId;
  enabled: boolean;
  qualified: boolean;
  frontsTraffic?: boolean;
  lastTestOkAt: string | null;
  lastTestError: string | null;
  locations: readonly unknown[];
  cost?: CostLike | null;
}

export interface Counts {
  published: number;
  standby: number;
  draining: number;
}

interface CostLike {
  monthlyCap: number | null;
  currency: string | null;
  spend: {
    totals: readonly { currency: string; monthly: number }[];
    unpriced: number;
    edges: number;
    monthly: number;
    atCap: boolean;
  };
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** Writes DNS records only: trust and addresses do not apply to it. */
const dnsOnly = (a: AccountLike): boolean => !holdsAddresses(a);

export function accountPill(a: AccountLike): Pill {
  if (!a.enabled) return { kind: 'muted', label: 'Off' };
  if (a.lastTestError !== null) return { kind: 'bad', label: "Can't connect" };
  if (a.lastTestOkAt === null) return { kind: 'warn', label: 'Not tested' };
  if (a.cost?.spend.atCap) return { kind: 'warn', label: 'At its limit' };
  if (dnsOnly(a)) return { kind: 'ok', label: 'Connected' };
  return a.qualified ? { kind: 'ok', label: 'Trusted' } : { kind: 'warn', label: 'Not trusted' };
}

export type NextAction = 'enable' | 'credentials' | 'address';

/** A card that is not ready says one line and offers one button (null: nothing to do). */
export function accountNext(
  a: AccountLike,
): { line: string; action: NextAction; button: string } | null {
  if (!a.enabled)
    return { line: 'Off, so it makes no new addresses.', action: 'enable', button: 'Turn on' };
  if (a.lastTestError !== null)
    return {
      line: 'Its credentials did not work on the last test.',
      action: 'credentials',
      button: 'Test again',
    };
  if (a.lastTestOkAt === null)
    return { line: 'Test its credentials first.', action: 'credentials', button: 'Test it' };
  if (dnsOnly(a) || a.qualified) return null;
  return { line: 'Make one test address to trust it.', action: 'address', button: 'Test it' };
}

export function kindLine(a: AccountLike): string {
  const meta = EDGE_PROVIDER_META[a.provider];
  const zones = meta.layer === 'l7';
  const kind = dnsOnly(a) ? 'DNS records' : zones ? 'CDN names' : 'Load balancers';
  const n = a.locations.length;
  const where =
    n === 0
      ? zones
        ? 'no zone yet'
        : 'no location yet'
      : zones
        ? plural(n, 'zone')
        : plural(n, 'location');
  return `${kind} · ${where}`;
}

export function inUseWords(c: Counts | null | undefined): { value: string; unit?: string } {
  if (!c) return { value: '0' };
  return c.standby > 0
    ? { value: String(c.published), unit: `+${c.standby} spare` }
    : { value: String(c.published) };
}

export function amount(n: number): string {
  if (n >= 10 || Number.isInteger(n)) return String(Math.round(n));
  return String(Math.round(n * 10) / 10);
}

export function monthWords(
  cost: CostLike | null | undefined,
): { value: string; unit?: string } | null {
  if (!cost) return null;
  const s = cost.spend;
  if (cost.monthlyCap !== null && cost.currency)
    return { value: amount(s.monthly), unit: `of ${amount(cost.monthlyCap)} ${cost.currency}` };
  if (s.totals.length === 0) return null;
  const [first, ...rest] = s.totals;
  return {
    value: amount(first!.monthly),
    unit: rest.length > 0 ? `${first!.currency} and more` : first!.currency,
  };
}

export function capShare(
  cost: CostLike | null | undefined,
): { share: number; tone: UiTone; label: string } | null {
  if (!cost || cost.monthlyCap === null || !cost.currency || cost.monthlyCap <= 0) return null;
  const share = Math.min(1, Math.max(0, cost.spend.monthly / cost.monthlyCap));
  const tone: UiTone = cost.spend.atCap ? 'bad' : share >= 0.8 ? 'warn' : 'ok';
  return {
    share,
    tone,
    label: `${amount(cost.spend.monthly)} of ${amount(cost.monthlyCap)} ${cost.currency} this month`,
  };
}

export function headerLine(accounts: readonly { cost?: CostLike | null }[]): string {
  const sums = new Map<string, number>();
  for (const a of accounts)
    for (const t of a.cost?.spend.totals ?? [])
      sums.set(t.currency, (sums.get(t.currency) ?? 0) + t.monthly);
  const money = [...sums]
    .sort(([x], [y]) => x.localeCompare(y))
    .map(([cur, n]) => `${amount(n)} ${cur}`);
  const count = plural(accounts.length, 'account');
  return money.length > 0 ? `${count} · about ${money.join(' and ')} this month` : count;
}

export function accountVerdict(a: AccountLike, c: Counts | null | undefined): string {
  if (!a.enabled) return 'Off: its addresses in use keep working, and it makes no new ones.';
  if (a.lastTestError !== null) return 'Its credentials did not work on the last test.';
  if (a.lastTestOkAt === null) return 'Its credentials have not been tested yet.';
  if (a.cost?.spend.atCap) return 'At its monthly limit, so it makes no new addresses.';
  if (dnsOnly(a)) return 'Works: it writes the address names in its DNS zones.';
  if (!a.qualified) return 'Not trusted yet: its first test address trusts it.';
  const n = c?.published ?? 0;
  const where = a.locations.length;
  return n === 0
    ? 'Trusted, with nothing in use yet.'
    : `Works: ${plural(n, 'address', 'addresses')} in use across ${plural(where, 'location')}.`;
}

export interface AccountProblem {
  key: string;
  tone: UiTone;
  title: string;
  fact: string;
  action: 'credentials' | 'limit' | 'location' | 'address';
  button: string;
  /** The location a location problem is about. */
  locationId?: string;
}

interface LocationLike {
  id: string;
  label: string;
  enabled: boolean;
  qualified: boolean;
  autoQualifyHold?: boolean;
  checkError: string | null;
}

export function accountProblems(
  a: AccountLike & { locations: readonly LocationLike[] },
): AccountProblem[] {
  const out: AccountProblem[] = [];
  if (a.lastTestError !== null)
    out.push({
      key: 'credentials',
      tone: 'bad',
      title: 'Its credentials did not work',
      fact: codeLabel(a.lastTestError.replace(/^edge\./, '')),
      action: 'credentials',
      button: 'Test again',
    });
  if (a.enabled && a.cost?.spend.atCap)
    out.push({
      key: 'limit',
      tone: 'warn',
      title: 'At its monthly limit',
      fact: 'No new address is made here until the month turns or the limit is raised.',
      action: 'limit',
      button: 'Change the limit',
    });
  for (const l of a.locations)
    if (l.enabled && l.checkError)
      out.push({
        key: `check-${l.id}`,
        tone: 'bad',
        title: `${l.label}: the last check failed`,
        fact: codeLabel(l.checkError),
        action: 'location',
        button: 'Open',
        locationId: l.id,
      });
  return out;
}

export function locationPill(l: LocationLike): Pill {
  if (!l.enabled) return { kind: 'muted', label: 'Off' };
  if (l.checkError) return { kind: 'bad', label: 'Check failed' };
  if (l.qualified) return { kind: 'ok', label: 'Trusted' };
  if (l.autoQualifyHold) return { kind: 'warn', label: 'Trust removed' };
  return { kind: 'warn', label: 'Not trusted' };
}

export function locationFacts(c: Counts | null | undefined, max: number | null): string {
  const parts: string[] = [];
  const used = c ?? { published: 0, standby: 0, draining: 0 };
  if (used.published + used.standby + used.draining === 0) parts.push('Nothing in use');
  else {
    parts.push(`${used.published} in use`);
    if (used.standby > 0) parts.push(`${used.standby} spare`);
    if (used.draining > 0) parts.push(`${used.draining} retiring`);
  }
  if (max !== null) parts.push(`limit ${max}`);
  return parts.join(' · ');
}

export function poolPill(e: { health: string; unreachableIn: readonly string[] }): Pill {
  if (e.health === 'offline') return { kind: 'bad', label: 'Offline' };
  if (e.unreachableIn.length > 0)
    return {
      kind: 'warn',
      label:
        e.unreachableIn.length === 1
          ? `Blocked in ${e.unreachableIn[0]}`
          : `Blocked in ${plural(e.unreachableIn.length, 'country', 'countries')}`,
    };
  return { kind: 'ok', label: 'In use' };
}

export function addressOf(x: {
  hostname?: string | null;
  v4?: string | null;
  v6?: string | null;
}): string {
  return x.hostname ?? x.v4 ?? x.v6 ?? '';
}
